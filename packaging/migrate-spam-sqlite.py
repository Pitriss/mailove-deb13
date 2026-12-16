#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-3.0-or-later
"""Offline, verified migration of Mailove's native classifier databases.

Only external model files are converted; Mailove's training ledger stays in
mailove.db. Never run this concurrently with Mailove or another model writer.
"""
import argparse
import configparser
import hashlib
import os
from pathlib import Path
import re
import shutil
import signal
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
import uuid
from contextlib import closing, contextmanager

# SQLite-compatible version-3 Bayes schema (see upstream t/bayessql.t).
# SQL's token/msgid columns use binary comparison; the upstream SQL store
# performs the actual token encoding and all database writes.
SCHEMA = """
CREATE TABLE bayes_expire(id INTEGER PRIMARY KEY, runtime INTEGER NOT NULL DEFAULT 0);
CREATE TABLE bayes_global_vars(variable TEXT PRIMARY KEY NOT NULL, value TEXT NOT NULL);
INSERT INTO bayes_global_vars VALUES('VERSION','3');
CREATE TABLE bayes_seen(id INTEGER NOT NULL DEFAULT 0, msgid TEXT NOT NULL DEFAULT '' COLLATE BINARY,
 flag TEXT NOT NULL DEFAULT '', PRIMARY KEY(id,msgid));
CREATE TABLE bayes_token(id INTEGER NOT NULL DEFAULT 0, token TEXT NOT NULL DEFAULT '' COLLATE BINARY,
 spam_count INTEGER NOT NULL DEFAULT 0, ham_count INTEGER NOT NULL DEFAULT 0,
 atime INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(id,token));
CREATE INDEX idx_id_atime ON bayes_token(id,atime);
CREATE TABLE bayes_vars(id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL DEFAULT '',
 spam_count INTEGER NOT NULL DEFAULT 0, ham_count INTEGER NOT NULL DEFAULT 0,
 token_count INTEGER NOT NULL DEFAULT 0, last_expire INTEGER NOT NULL DEFAULT 0,
 last_atime_delta INTEGER NOT NULL DEFAULT 0, last_expire_reduce INTEGER NOT NULL DEFAULT 0,
 oldest_token_age INTEGER NOT NULL DEFAULT 2147483647, newest_token_age INTEGER NOT NULL DEFAULT 0);
CREATE UNIQUE INDEX idx_username ON bayes_vars(username);
"""
ENGINES = ('spamassassin', 'bogofilter')
DEFAULT_TIMEOUT = 600
PROGRESS_INTERVAL = 30
MAGIC = b'SQLite format 3\x00'
# The generic SQL backend in SA 4.0.1 uses SUBSTR(token || '     ',1,5).
# SQLite treats that as text: embedded NUL and multibyte sequences break the
# five-byte binary tokens. Preserve the exact bytes for both backup and scans.
# Scope the override to this child process; do not edit the installed module.
# Keep the binary projection in sync with src/localspam.cpp. The optional
# restore-only connection settings must never be used for normal mail scanning
# or learning; the candidate can be discarded and rebuilt on failure.
SA_SQLITE_RUNNER = r"""
my $mode = shift @ARGV;
($mode eq 'normal' || $mode eq 'candidate-restore') or die "Invalid migration mode";
my $script = shift @ARGV;
($script) = $script =~ m{\A(/[^\0\r\n]+)\z} or die "Invalid tool path";
$0 = $script;
require Mail::SpamAssassin;
require Mail::SpamAssassin::BayesStore::SQL;
{
    no warnings 'redefine';
    *Mail::SpamAssassin::BayesStore::SQL::_token_select_string = sub { 'CAST(token AS BLOB)' };
    if ($mode eq 'candidate-restore') {
        grep($_ eq '--restore', @ARGV) or die "Fast mode requires restore";
        my $connect = \&Mail::SpamAssassin::BayesStore::SQL::_connect_db;
        *Mail::SpamAssassin::BayesStore::SQL::_connect_db = sub {
            my $ok = $connect->(@_);
            return $ok unless $ok;
            my $dbh = $_[0]->{_dbh};
            # Native restore issues multiple autocommitted statements per
            # token. Avoid disk journal/fsync overhead on this disposable DB.
            # Reapply on each connection (restore clears/reopens its store).
            my ($journal) = $dbh->selectrow_array('PRAGMA journal_mode=MEMORY');
            die "Cannot configure candidate journal" unless defined($journal) && lc($journal) eq 'memory';
            defined($dbh->do('PRAGMA synchronous=OFF')) or die "Cannot configure candidate sync";
            my ($sync) = $dbh->selectrow_array('PRAGMA synchronous');
            die "Candidate sync mode not applied" unless defined($sync) && $sync == 0;
            return $ok;
        };
    }
}
$! = 0;
my $result = do $script;
die $@ if $@;
die "Could not run SpamAssassin tool: $!" unless defined $result;
exit 0;
"""


class MigrationError(Exception):
    pass


def need(ok, message):
    if not ok:
        raise MigrationError(message)


def exists(path):
    return path.exists() or path.is_symlink()


def regular(path):
    return path.is_file() and not path.is_symlink()


def command(name):
    path = shutil.which(name)
    need(path, f'Missing executable: {name}')
    return path


def progress(message):
    print(message, flush=True)


def run(args, cwd, data=None, accepted=(0,), synthetic=False,
        timeout=DEFAULT_TIMEOUT, stage='external command'):
    env = dict(os.environ, HOME=str(cwd), LC_ALL='C')
    # The migration reads native dumps, never production raw mail. Do not
    # expose output on failure: model tokens/IDs are private, too.
    label = f'{stage} ({Path(args[0]).name})'
    progress(f'  {label}: starting; timeout={timeout}s')
    started = time.monotonic()
    deadline = started + timeout
    # File-backed input allows repeated timed waits without resending or
    # truncating a large Bogofilter dump. The file is private and anonymous.
    # The child has a separate process group so interruption/timeout can
    # also stop any descendants before the temporary model is removed.
    with tempfile.TemporaryFile(dir=cwd) as stdin:
        if data is not None:
            stdin.write(data)
            stdin.seek(0)
        with subprocess.Popen(args, cwd=cwd, env=env, stdin=stdin,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              start_new_session=True) as proc:
            try:
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise MigrationError(f'{label}: timed out after {timeout}s; candidate discarded')
                    try:
                        stdout, stderr = proc.communicate(timeout=min(PROGRESS_INTERVAL, remaining))
                        break
                    except subprocess.TimeoutExpired:
                        elapsed = time.monotonic() - started
                        if elapsed >= timeout:
                            raise MigrationError(f'{label}: timed out after {timeout}s; candidate discarded') from None
                        progress(f'  {label}: still running ({elapsed:.0f}s elapsed)')
            except BaseException:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.communicate()
                raise
            if proc.returncode not in accepted:
                if synthetic:
                    print(stderr.decode(errors='replace'), file=sys.stderr)
                raise MigrationError(f'{label}: failed (exit {proc.returncode})')
    progress(f'  {label}: completed in {time.monotonic() - started:.1f}s')
    return stdout


def sa_args(directory, sql=False, fast_restore=False):
    need(sql or not fast_restore, 'Fast restore requires SQLite candidate')
    prefs = directory / 'migration-prefs'
    if not exists(prefs):
        prefs.write_text('# Isolated Mailove migration\n', encoding='ascii')
    args = [command('sa-learn'), '--local', '--prefspath', str(prefs)]
    lines = ['use_bayes 1', 'bayes_auto_learn 0', 'bayes_auto_expire 0',
             'use_auto_whitelist 0', 'use_txrep 0']
    if sql:
        args = [command('perl'), '-T', '-MDBI', '-MDBD::SQLite',
                '-e', SA_SQLITE_RUNNER, '--',
                'candidate-restore' if fast_restore else 'normal'] + args
        lines += ['bayes_store_module Mail::SpamAssassin::BayesStore::SQL',
                  'bayes_sql_dsn DBI:SQLite:dbname=bayes.sqlite',
                  'bayes_sql_username mailove', 'bayes_sql_password none',
                  'bayes_sql_override_username mailove']
    else:
        lines += ['bayes_store_module Mail::SpamAssassin::BayesStore::DBM',
                  'bayes_path ' + str(directory / 'bayes')]
    for line in lines:
        args += ['--cf', line]
    return args


def sqlite_check(path):
    need(regular(path), 'SQLite model is missing or unsafe')
    with path.open('rb') as f:
        need(f.read(16) == MAGIC, 'Invalid SQLite model header')
    with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)) as db:
        need(db.execute('PRAGMA integrity_check').fetchall() == [('ok',)],
             'SQLite integrity check failed')


def stage_sqlite_model(source, destination):
    """Publish only a verified, self-contained SQLite model, not tool HOME."""
    # Native tools may create directories, caches and SQLite side files in
    # their working directory. They are private temporary artifacts, not part
    # of the published model. A raw file copy could miss committed WAL pages.
    need(not exists(destination), 'SQLite staging destination already exists')
    for suffix in ('-wal', '-shm', '-journal'):
        sidecar = source.with_name(source.name + suffix)
        need(not exists(sidecar) or regular(sidecar), 'Unsafe SQLite model side file')
    sqlite_check(source)
    with closing(sqlite3.connect(source.as_uri() + '?mode=ro', uri=True)) as src:
        with closing(sqlite3.connect(destination)) as dst:
            src.backup(dst)
            need(dst.execute('PRAGMA journal_mode=DELETE').fetchone() == ('delete',),
                 'Cannot finalize standalone SQLite model')
    sqlite_check(destination)
    need(set(destination.parent.iterdir()) == {destination},
         'Unexpected files in clean SQLite staging directory')


def sa_contents(data, stage='backup'):
    # Canonicalize the official backup format by content, not export order.
    # Ignore atime (storage migration can legitimately normalize token ages).
    # The learned token counts, message counts and seen flags must match.
    lines = data.splitlines()
    need(lines and re.match(rb'^v\s+3\s+db_version(?:\s|$)', lines[0]),
         'Missing/unsupported SpamAssassin backup version')
    counts, tokens, seen = {}, {}, {}
    for line_number, line in enumerate(lines[1:], 2):
        if not line.strip():
            continue
        parts = line.split(None, 4)
        kind = parts[0]
        if kind == b'v':
            fields = line.split(None, 2)
            need(len(fields) == 3, 'Malformed Bayes count')
            if fields[2] in (b'num_spam', b'num_nonspam'):
                need(fields[2] not in counts and fields[1].isdigit(), 'Invalid Bayes count')
                counts[fields[2]] = int(fields[1])
        elif kind == b't':
            # Report only the record shape, never learned tokens or mail IDs.
            need(len(parts) == 5, f'{stage}: malformed Bayes token at line {line_number} (fields={len(parts)})')
            need(all(x.isdigit() for x in parts[1:4]),
                 f'{stage}: invalid Bayes token counts/time at line {line_number}')
            need(re.fullmatch(rb'[0-9a-fA-F]{10}', parts[4]),
                 f'{stage}: invalid Bayes token at line {line_number} (hex length={len(parts[4])}, expected 10)')
            key = parts[4].lower()
            value = (int(parts[1]), int(parts[2]))
            # Official restore skips zero-count tokens.
            if value != (0, 0):
                need(key not in tokens, 'Duplicate Bayes token')
                tokens[key] = value
        elif kind == b's':
            fields = line.split(None, 2)
            need(len(fields) == 3 and fields[1] in (b'h', b's') and fields[2] not in seen,
                 'Invalid Bayes seen record')
            seen[fields[2]] = fields[1]
        else:
            raise MigrationError('Unexpected SpamAssassin backup record')
    need(set(counts) == {b'num_spam', b'num_nonspam'}, 'Missing learned message counts')
    return counts, tokens, seen


# bogoutil 1.2.5 load_wordlist() skips these non-count meta-tokens
# (is_count()). The SQLite backend stores keys and values as BLOBs; the
# latter are two uint32 counts and an optional uint32 date in the byte
# order recorded by .ENDIAN32. Restore only these known omitted records.
BOGO_NONCOUNT = {b'.WORDLIST_VERSION', b'.ROBX'}


def bogo_contents(data):
    records = {}
    for number, line in enumerate(data.split(b'\n'), 1):
        if not line.strip():
            continue
        fields = line.split()
        need(len(fields) in (3, 4) and all(f.isdigit() for f in fields[1:]),
             f'Malformed Bogofilter dump record at line {number}')
        key = fields[0]
        need(b'\x00' not in key and key != b'.ENDIAN32' and key not in records,
             f'Invalid or duplicate Bogofilter dump key at line {number}')
        values = tuple(int(f) for f in fields[1:])
        need(all(v <= 0xffffffff for v in values),
             f'Bogofilter dump value out of range at line {number}')
        # bogoutil omits a zero timestamp when dumping. Normalize only
        # that representation, never an actual nonzero date or count.
        records[key] = values if len(values) == 3 else values + (0,)
    need(b'.MSG_COUNT' in records, 'Bogofilter dump has no message counts')
    return records


def bogo_difference(original, check):
    missing = original.keys() - check.keys()
    extra = check.keys() - original.keys()
    shared = original.keys() & check.keys()
    counts = sum(original[k][:2] != check[k][:2] for k in shared)
    dates = sum(original[k][2] != check[k][2] for k in shared)
    # Never expose tokens, message identifiers or actual token values.
    return (f'missing={len(missing)}, extra={len(extra)}, '
            f'changed_counts={counts}, changed_dates={dates}, '
            f'missing_known_metadata={len(missing & BOGO_NONCOUNT)}')


def restore_bogo_metadata(path, original, check):
    missing = original.keys() - check.keys()
    # Only the exact omissions documented by bogoutil's is_count() are
    # repairable. An altered ordinary record or unknown key is a failure.
    need(missing <= BOGO_NONCOUNT and not (check.keys() - original.keys())
         and all(original[k] == check[k] for k in check),
         'Bogofilter round-trip differs before metadata restoration ('
         + bogo_difference(original, check) + ')')
    if not missing:
        return
    sqlite_check(path)
    with closing(sqlite3.connect(path.as_uri() + '?mode=rw', uri=True)) as db:
        columns = db.execute('PRAGMA table_info(bogofilter)').fetchall()
        need([(c[1], c[2].upper(), c[5]) for c in columns] ==
             [('key', 'BLOB', 1), ('value', 'BLOB', 0)],
             'Unsupported Bogofilter SQLite schema; original preserved')
        row = db.execute('SELECT value FROM bogofilter WHERE key=?',
                         (b'.ENDIAN32',)).fetchone()
        marker = row[0] if row else None
        order = {b'\x04\x03\x02\x01' * 2: '<',
                 b'\x01\x02\x03\x04' * 2: '>'}.get(marker)
        need(order is not None, 'Unsupported Bogofilter SQLite byte order marker')
        with db:
            for key in sorted(missing):
                spam, ham, date = original[key]
                values = (spam, ham, date) if date else (spam, ham)
                # INSERT, not REPLACE: refuse any unexpected existing row.
                db.execute('INSERT INTO bogofilter(key,value) VALUES(?,?)',
                           (key, struct.pack(order + 'I' * len(values), *values)))


def bogo_source(path):
    need(regular(path), 'Missing Bogofilter wordlist')
    with path.open('rb') as f:
        header = f.read(32)
    if header.startswith(MAGIC):
        return command('bogoutil-sqlite')
    if header[12:16].hex() in ('62310500', '00053162', '61150600', '00061561'):
        return command('bogoutil-bdb')
    if header.startswith(b'ToKyO CaBiNeT'):
        return command('bogoutil-tokyocabinet')
    raise MigrationError('Unknown Bogofilter wordlist format; original preserved')


def copy_native(source, work, engine):
    # Copy only native model files; all conversions and DB recovery attempts
    # are on the copy, not the user's original files.
    if engine == 'spamassassin':
        items = list(source.glob('bayes_*'))
    else:
        items = [source / 'wordlist.db'] + list(source.glob('__db.*')) + list(source.glob('log.*'))
        items += [p for p in (source / 'wordlist.db-wal', source / 'wordlist.db-shm',
                              source / 'wordlist.db-journal') if exists(p)]
    for item in items:
        need(regular(item), 'Native model has an unsafe file')
        shutil.copy2(item, work / item.name)


def convert(source, dest, work, engine, synthetic=False, timeout=DEFAULT_TIMEOUT):
    progress('  Copying original model into isolated workspace')
    copy_native(source, work, engine)

    def native(args, directory, stage, **kwargs):
        return run(args, directory, synthetic=synthetic, timeout=timeout, stage=stage, **kwargs)
    if engine == 'spamassassin':
        args = sa_args(work)
        native(args + ['--sync'], work, 'DBM journal synchronization')
        dump = native(args + ['--backup'], work, 'DBM export')
        original = sa_contents(dump, 'DBM export')
        dumpfile = work / 'export.txt'
        dumpfile.write_bytes(dump)
        with closing(sqlite3.connect(dest / 'bayes.sqlite')) as db:
            db.executescript(SCHEMA)
            db.commit()
        sql = sa_args(dest, True)
        progress(f'  Export contains {len(original[1])} learned tokens, {len(original[2])} seen entries')
        native(sa_args(dest, True, fast_restore=True) + ['--restore', str(dumpfile)],
               dest, 'Bayes SQLite import (temporary fast mode)')
        check = sa_contents(native(sql + ['--backup'], dest, 'Bayes SQLite verification export'), 'SQLite verification export')
        need(check == original, 'SpamAssassin round-trip counts/tokens/seen differ')
        sqlite_check(dest / 'bayes.sqlite')
        (dest / 'migration-prefs').unlink()
        return f'{len(check[1])} tokens, {len(check[2])} seen entries verified'
    tool = bogo_source(work / 'wordlist.db')
    dump = native([tool, '-C', '-d', str(work / 'wordlist.db')], work, 'Bogofilter export')
    original = bogo_contents(dump)
    sql = command('bogoutil-sqlite')
    new = dest / 'wordlist.db'
    # Preserve missing/zero dates: bogoutil otherwise replaces them with today.
    progress(f'  Export contains {len(original)} wordlist records')
    native([sql, '-C', '-y', '0', '-l', str(new)], dest, 'Bogofilter SQLite import', data=dump)
    check = bogo_contents(native([sql, '-C', '-d', str(new)], dest, 'Bogofilter SQLite verification export'))
    restore_bogo_metadata(new, original, check)
    # Verify again using the real native reader, including restored metadata.
    check = bogo_contents(native([sql, '-C', '-d', str(new)], dest, 'Bogofilter final verification export'))
    need(check == original, 'Bogofilter round-trip tokens/counts/dates differ ('
         + bogo_difference(original, check) + ')')
    sqlite_check(new)
    return f'{len(check)} wordlist records verified'


def account_hash(account):
    return hashlib.sha256(account.encode('utf-8')).hexdigest()


def ledger(db, directory, engine):
    sources = [r for r in db.execute('SELECT account,generation,revision FROM spam_training_sources WHERE engine=?', (engine,))
               if account_hash(r[0]) == directory.parent.name]
    need(len(sources) <= 1, 'Ambiguous training ledger')
    marker = directory / 'training.sqlite-v1'
    if not sources:
        need(not exists(marker), 'Missing matching SQL training ledger; restore consistent backup')
        old = directory / 'training.ini'
        if exists(old):
            need(regular(old), 'Unsafe legacy training ledger')
            cfg = configparser.ConfigParser(interpolation=None)
            cfg.read(old, encoding='utf-8')
            states = list(cfg['learned'].values()) if cfg.has_section('learned') else []
            need(all(v in ('1', '2') for v in states), 'Interrupted or invalid legacy training')
            return None, bool(states)
        return None, False
    source = sources[0]
    need(regular(marker) and marker.read_text(encoding='ascii').strip() == source[1],
         'SQL training ledger and model generation do not match')
    states = db.execute('SELECT state, COUNT(*) FROM spam_training WHERE account=? AND engine=? GROUP BY state',
                        (source[0], engine)).fetchall()
    need(all(state in (1, 2) for state, _ in states), 'Interrupted training; resolve before migration')
    return source, bool(states)


def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_marker(path):
    with path.open('x', encoding='ascii') as f:
        f.write('backend=sqlite\n')
        f.flush()
        os.fsync(f.fileno())
    fsync_dir(path.parent)


@contextmanager
def migration_lock(directory):
    path = directory / 'native-sqlite-migration.lock'
    # Mailove checks this after acquiring its normal operation.lock.
    # If an earlier process was already active, do not touch the model.
    with path.open('x', encoding='ascii') as f:
        f.write(f'pid={os.getpid()}\n')
    try:
        need(not exists(directory / 'operation.lock'), 'Classifier operation.lock exists; close Mailove')
        yield
    finally:
        path.unlink()


def migrate_one(db, directory, engine, apply, synthetic=False, timeout=DEFAULT_TIMEOUT):
    need(directory.is_dir() and not directory.is_symlink(), 'Unsafe model directory')
    dest = directory / 'native-sqlite'
    marker = directory / 'native-sqlite-v1'
    source, learned = ledger(db, directory, engine)
    label = f'{directory.parent.name[:12]} {engine}'
    if exists(dest) or exists(marker):
        need(dest.is_dir() and not dest.is_symlink() and regular(marker),
             'Incomplete/missing migrated model; do not fall back to stale original')
        need(marker.stat().st_size <= 128, 'Invalid native SQLite activation marker')
        contents = marker.read_bytes()
        if contents == b'backend=sqlite\nuntrained=1\n':
            need(engine == 'bogofilter' and source is not None and source[2] == 0
                 and not learned and not any(dest.iterdir())
                 and not any(directory.glob('wordlist.db*'))
                 and not any(directory.glob('__db.*')) and not any(directory.glob('log.*')),
                 'Incomplete first SQLite learning; do not fall back or recreate the model')
            progress(f'{label}: SQLite selected; awaiting first training')
            return
        need(contents == b'backend=sqlite\n', 'Unknown native SQLite activation marker')
        sqlite_check(dest / ('bayes.sqlite' if engine == 'spamassassin' else 'wordlist.db'))
        progress(f'{label}: already SQLite')
        return
    has_model = (any(directory.glob('bayes_*')) if engine == 'spamassassin'
                 else exists(directory / 'wordlist.db'))
    if not has_model:
        need(not learned, 'Previously trained native model is missing')
        progress(f'{label}: no native model yet; skipped')
        return
    if not apply:
        progress(f'{label}: ready for verified conversion')
        return
    progress(f'{label}: starting migration')
    with migration_lock(directory):
        # Re-read after the migration lock, since learning might have finished
        # between the first inspection and acquiring the lock.
        source, _ = ledger(db, directory, engine)
        need(not exists(dest) and not exists(marker), 'Migration destination already exists')
        with tempfile.TemporaryDirectory(prefix='.sqlite-migration-', dir=directory) as tmp:
            tmp = Path(tmp)
            work, candidate, stage = tmp / 'source', tmp / 'candidate', tmp / 'model'
            work.mkdir(mode=0o700)
            candidate.mkdir(mode=0o700)
            stage.mkdir(mode=0o700)
            report = convert(directory, candidate, work, engine, synthetic, timeout=timeout)
            filename = 'bayes.sqlite' if engine == 'spamassassin' else 'wordlist.db'
            model = stage / filename
            progress('  Verifying and staging standalone SQLite model')
            stage_sqlite_model(candidate / filename, model)
            model.chmod(0o600)
            with model.open('rb') as f:
                os.fsync(f.fileno())
            fsync_dir(stage)
            if source:
                # Invalidate pre-migration cached scores before activation.
                # A crash here leaves the old model intact, only scores stale.
                with db:
                    changed = db.execute('UPDATE spam_training_sources SET revision=revision+1 '
                                         'WHERE account=? AND engine=? AND generation=? AND revision=?',
                                         (source[0], engine, source[1], source[2])).rowcount
                    need(changed == 1, 'Training model changed during migration')
            # The separate marker prevents fallback if the directory is later
            # lost. If interrupted after marker creation, fail closed.
            write_marker(marker)
            stage.rename(dest)
            fsync_dir(directory)
            progress(f'{label}: SQLite active; {report}; original retained')


def ensure_closed():
    for comm in Path('/proc').glob('[0-9]*/comm'):
        try:
            if comm.stat().st_uid == os.getuid() and comm.read_text().strip() == 'mailove':
                raise MigrationError('Close Mailove (including tray instance) first')
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            pass


def migrate(root, dbpath, apply, synthetic=False, timeout=DEFAULT_TIMEOUT):
    need(root.is_dir() and not root.is_symlink(), 'Antispam root not found or unsafe')
    need(regular(dbpath), 'Existing mailove.db is required')
    if not synthetic:
        need(os.getuid() != 0, 'Run as the Mailove desktop user, not root')
        ensure_closed()
    uri = dbpath.as_uri() + ('?mode=rw' if apply else '?mode=ro')
    with closing(sqlite3.connect(uri, uri=True, timeout=5)) as db:
        if apply:
            db.execute('PRAGMA synchronous=FULL')
        need({r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")} >=
             {'spam_training_sources', 'spam_training'},
             'Selected mailove.db lacks the SQLite training schema; open the upgraded Mailove once and close it. '
             'Tests use a separate database. Use --mail-db if the selected database is not the active one.')
        for account in sorted(root.iterdir()):
            if not re.fullmatch(r'[0-9a-f]{64}', account.name):
                continue
            need(account.is_dir() and not account.is_symlink(), 'Unsafe account directory')
            for engine in ENGINES:
                directory = account / engine
                if exists(directory):
                    try:
                        migrate_one(db, directory, engine, apply, synthetic, timeout=timeout)
                    except MigrationError as err:
                        raise MigrationError(f'{account.name[:12]} {engine}: {err}') from None


def test_binary_tokens(tmp, timeout=DEFAULT_TIMEOUT):
    # Deliberately include NUL bytes and a valid UTF-8 multibyte sequence.
    # The generic SQL text SUBSTR would truncate or pad these tokens.
    model = tmp / 'binary-token-model'
    model.mkdir(mode=0o700)
    fixture = (b'v\t3\tdb_version # first line\n'
               b'v\t2\tnum_spam\n' b'v\t1\tnum_nonspam\n'
               b't\t2\t0\t1\t1100223344\n'
               b't\t0\t1\t1\t0061626364\n'
               b't\t1\t1\t1\tc3a9616263\n'
               b's\th\t<synthetic@example.invalid>\n')
    # Exercise a production-sized model as well as binary edge cases.
    fixture += b''.join(f't\t1\t0\t1\t{i:010x}\n'.encode('ascii')
                        for i in range(47152))
    with closing(sqlite3.connect(model / 'bayes.sqlite')) as db:
        db.executescript(SCHEMA)
        db.commit()
    dump = tmp / 'binary-tokens.txt'
    dump.write_bytes(fixture)
    args = sa_args(model, True)
    run(sa_args(model, True, fast_restore=True) + ['--restore', str(dump)], model,
        synthetic=True, timeout=timeout, stage='Synthetic 47155-token fast import')
    restored = sa_contents(run(args + ['--backup'], model, synthetic=True, timeout=timeout, stage='Synthetic binary-token export'), 'binary-token verification export')
    need(restored == sa_contents(fixture), 'Binary-token restore/backup differs')
    with closing(sqlite3.connect(model / 'bayes.sqlite')) as db:
        raw = db.execute('SELECT hex(CAST(token AS BLOB)),spam_count,ham_count FROM bayes_token').fetchall()
    need({key.lower().encode('ascii'): (spam, ham) for key, spam, ham in raw} == restored[1],
         'SQLite stored token bytes differ')
    print('PASS: exact five-byte binary tokens survive SQLite restore and export (47155 tokens)')


def self_test(timeout=DEFAULT_TIMEOUT):
    with tempfile.TemporaryDirectory(prefix='mailove-native-sqlite-test-') as tmp:
        tmp = Path(tmp)
        test_binary_tokens(tmp, timeout=timeout)
        root = tmp / 'antispam'
        account = 'sqlite-synthetic@example.invalid'
        base = root / account_hash(account)
        dbpath = tmp / 'mailove.db'
        ham = b'From: test@example.invalid\nSubject: project meeting\nMessage-ID: <ham@example.invalid>\n\nAgenda planning calendar meeting\n'
        spam = b'From: test@example.invalid\nSubject: lottery prize\nMessage-ID: <spam@example.invalid>\n\nJackpot lottery prize advertising\n'
        extra = b'From: test@example.invalid\nSubject: another offer\nMessage-ID: <extra@example.invalid>\n\nSpecial promotion offer\n'
        with closing(sqlite3.connect(dbpath)) as db:
            db.executescript('CREATE TABLE spam_training_sources(account TEXT,engine TEXT,generation TEXT,revision INTEGER,PRIMARY KEY(account,engine));'
                             'CREATE TABLE spam_training(account TEXT,engine TEXT,fingerprint TEXT,state INTEGER,PRIMARY KEY(account,engine,fingerprint));')
            for engine in ENGINES:
                d = base / engine
                d.mkdir(parents=True, mode=0o700)
                if engine == 'spamassassin':
                    args = sa_args(d)
                    run(args + ['--ham', '--max-size', '0'], d, data=ham, synthetic=True, timeout=timeout)
                    run(args + ['--spam', '--max-size', '0'], d, data=spam, synthetic=True, timeout=timeout)
                else:
                    bogo = command('bogofilter-bdb')
                    run([bogo, '-C', '-d', str(d), '-n'], d, data=ham, synthetic=True, timeout=timeout)
                    run([bogo, '-C', '-d', str(d), '-s'], d, data=spam, synthetic=True, timeout=timeout)
                    # Native load of a dateless token tests preservation of
                    # zero timestamps alongside real dated training records.
                    run([command('bogoutil-bdb'), '-C', '-y', '0', '-l',
                         str(d / 'wordlist.db')], d,
                        data=b'mailove-synthetic-dateless 1 0\n', synthetic=True, timeout=timeout)
                generation = uuid.uuid4().hex
                (d / 'training.sqlite-v1').write_text(generation + '\n')
                db.execute('INSERT INTO spam_training_sources VALUES(?,?,?,2)', (account, engine, generation))
                db.executemany('INSERT INTO spam_training VALUES(?,?,?,?)',
                               [(account, engine, hashlib.sha256(msg).hexdigest(), state)
                                for msg, state in ((ham, 2), (spam, 1))])
            db.commit()
        migrate(root, dbpath, True, synthetic=True, timeout=timeout)
        migrate(root, dbpath, True, synthetic=True, timeout=timeout)  # idempotent
        with closing(sqlite3.connect(dbpath)) as db:
            need(db.execute('SELECT revision FROM spam_training_sources ORDER BY engine').fetchall() == [(3,), (3,)],
                 'Migration must advance each revision once')
        sa = base / 'spamassassin' / 'native-sqlite'
        args = sa_args(sa, True)
        old = sa_contents(run(args + ['--backup'], sa, synthetic=True, timeout=timeout))[0][b'num_spam']
        run(args + ['--spam', '--max-size', '0'], sa, data=extra, synthetic=True, timeout=timeout)
        need(sa_contents(run(args + ['--backup'], sa, synthetic=True, timeout=timeout))[0][b'num_spam'] == old + 1,
             'Migrated SpamAssassin did not learn new mail')
        bogo = base / 'bogofilter' / 'native-sqlite'
        args = [command('bogofilter-sqlite'), '-C', '-d', str(bogo)]
        run(args + ['-s'], bogo, data=extra, synthetic=True, timeout=timeout)
        result = run(args + ['-T', '-o', '0.99,0.45'], bogo, data=extra, accepted=(0, 1, 2), synthetic=True, timeout=timeout)
        need(re.fullmatch(rb'[SHU]\s+[0-9.]+\s*', result), 'Migrated Bogofilter did not classify')
        print('PASS: isolated real DBM/BDB to SQLite migrations, round-trip checks and continued learning')


def positive_timeout(value):
    seconds = int(value)
    if seconds <= 0:
        raise argparse.ArgumentTypeError('timeout must be a positive number of seconds')
    return seconds


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--check', action='store_true', help='inspect existing models without changing them')
    mode.add_argument('--apply', action='store_true', help='convert and activate verified models offline')
    mode.add_argument('--self-test', action='store_true', help='test both migrations using synthetic messages only')
    parser.add_argument('--timeout', type=positive_timeout, default=DEFAULT_TIMEOUT,
                        help='maximum seconds per external command (default: %(default)s); not a total migration deadline')
    data = Path(os.environ.get('XDG_DATA_HOME') or Path.home() / '.local/share')
    parser.add_argument('--root', type=Path, default=data / 'mailove/antispam')
    parser.add_argument('--mail-db', type=Path, help='path to the existing Mailove SQLite database')
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.self_test:
            self_test(timeout=args.timeout)
        else:
            dbpath = args.mail_db
            if not dbpath:
                candidates = [p for p in (data / 'mailove/mailove.db', data / 'mailove/mailove/mailove.db') if regular(p)]
                need(len(candidates) == 1, 'Specify --mail-db explicitly (none or several candidate files found)')
                dbpath = candidates[0]
            migrate(args.root.absolute(), dbpath.absolute(), args.apply, timeout=args.timeout)
        return 0
    except KeyboardInterrupt:
        print('ERROR: Migration interrupted; inspect --check before retrying', file=sys.stderr)
        return 130
    except (MigrationError, OSError, sqlite3.Error, subprocess.TimeoutExpired, configparser.Error, ValueError) as err:
        # Print only our explicit diagnostics; native errors can contain data.
        print('ERROR:', str(err) if isinstance(err, MigrationError) else type(err).__name__, file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
