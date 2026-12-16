#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-3.0-or-later
"""Pure Python regression checks; no installed filters or production mail."""
from contextlib import closing, redirect_stdout
import importlib.util
import io
import re
from pathlib import Path
import sqlite3
import shutil
import subprocess
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('migration', Path(__file__).resolve().parents[1] / 'packaging/migrate-spam-sqlite.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class MigrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / 'antispam'
        self.account = 'synthetic@example.invalid'
        self.engine = self.root / m.account_hash(self.account) / 'bogofilter'
        self.engine.mkdir(parents=True)
        self.original = b'legacy-model-data'
        (self.engine / 'wordlist.db').write_bytes(self.original)
        (self.engine / 'training.sqlite-v1').write_text('generation\n')
        self.db = Path(self.tmp.name) / 'mailove.db'
        with closing(sqlite3.connect(self.db)) as db:
            db.executescript('CREATE TABLE spam_training_sources(account,engine,generation,revision);'
                             'CREATE TABLE spam_training(account,engine,fingerprint,state);')
            db.execute('INSERT INTO spam_training_sources VALUES(?,?,?,?)',
                       (self.account, 'bogofilter', 'generation', 7))
            db.execute('INSERT INTO spam_training VALUES(?,?,?,?)', (self.account, 'bogofilter', 'sample', 2))
            db.commit()

    def revision(self):
        with closing(sqlite3.connect(self.db)) as db:
            return db.execute('SELECT revision FROM spam_training_sources').fetchone()[0]

    def fake_convert(self, source, dest, work, engine, synthetic, timeout=m.DEFAULT_TIMEOUT):
        self.assertEqual(source, self.engine)
        self.assertEqual(engine, 'bogofilter')
        with closing(sqlite3.connect(dest / 'wordlist.db')) as db:
            db.execute('CREATE TABLE example(token TEXT)')
            db.commit()
        m.sqlite_check(dest / 'wordlist.db')
        return 'mock round-trip'

    def migrate(self, apply=True, timeout=m.DEFAULT_TIMEOUT):
        with redirect_stdout(io.StringIO()):
            m.migrate(self.root, self.db, apply, synthetic=True, timeout=timeout)

    def test_sa_fast_restore_is_opt_in_for_sqlite_only(self):
        directory = Path(self.tmp.name)
        with patch.object(m, 'command', side_effect=lambda name: '/usr/bin/' + name):
            normal = m.sa_args(directory, True)
            fast = m.sa_args(directory, True, fast_restore=True)
            self.assertEqual(normal[normal.index('--') + 1], 'normal')
            self.assertEqual(fast[fast.index('--') + 1], 'candidate-restore')
            self.assertNotIn('candidate-restore', m.sa_args(directory))
            with self.assertRaises(m.MigrationError):
                m.sa_args(directory, fast_restore=True)

    @unittest.skipUnless(shutil.which('perl'), 'Perl executable unavailable')
    def test_sa_restore_connection_override(self):
        # Execute the actual Perl wrapper against minimal fake SQL/DBI objects.
        # No installed SpamAssassin, DBI, or production models are required.
        root = Path(self.tmp.name)
        modules = root / 'modules'
        store = modules / 'Mail/SpamAssassin/BayesStore'
        store.mkdir(parents=True)
        (modules / 'Mail/SpamAssassin.pm').write_text('package Mail::SpamAssassin; 1;')
        (store / 'SQL.pm').write_text(r"""
package Mail::SpamAssassin::BayesStore::SQL;
sub _token_select_string { 'old' }
sub _connect_db {
    $_[0]->{_dbh} = bless { journal => 'delete', sync => 2 }, 'MockDB';
    return 1;
}
package MockDB;
sub selectrow_array {
    my ($self, $sql) = @_;
    if ($sql eq 'PRAGMA journal_mode=MEMORY') {
        return $self->{journal} = 'memory';
    }
    if ($sql eq 'PRAGMA synchronous') { return $self->{sync}; }
    die 'unexpected SQL';
}
sub do {
    my ($self, $sql) = @_;
    die 'unexpected SQL' unless $sql eq 'PRAGMA synchronous=OFF';
    $self->{sync} = 0;
    return '0E0';
}
1;
""")
        script = root / 'fake-sa-learn'
        script.write_text(r"""
my $store = bless {}, 'Mail::SpamAssassin::BayesStore::SQL';
for (1..2) {
    die 'connection failed' unless $store->_connect_db();
    print $store->{_dbh}->{journal}, ':', $store->{_dbh}->{sync}, "\n";
}
print $store->_token_select_string(), "\n";
1;
""")
        args = [shutil.which('perl'), '-T', '-I', str(modules), '-e', m.SA_SQLITE_RUNNER, '--']
        for mode, flag, expected in (
                ('normal', '--backup', b'delete:2\ndelete:2\nCAST(token AS BLOB)\n'),
                ('candidate-restore', '--restore', b'memory:0\nmemory:0\nCAST(token AS BLOB)\n')):
            with self.subTest(mode=mode):
                result = subprocess.run(args + [mode, str(script), flag], capture_output=True, timeout=5)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, expected)
        rejected = subprocess.run(args + ['candidate-restore', str(script), '--backup'],
                                  capture_output=True, timeout=5)
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn(b'Fast mode requires restore', rejected.stderr)

    def test_fast_candidate_is_staged_with_durable_defaults(self):
        root = Path(self.tmp.name)
        candidate, stage = root / 'fast-candidate', root / 'fast-stage'
        candidate.mkdir()
        stage.mkdir()
        source, target = candidate / 'bayes.sqlite', stage / 'bayes.sqlite'
        # Exercise the actual SQLite settings and the production staging code,
        # not just the fake Perl connection. Reopen for verification as SA does.
        rows = [(i.to_bytes(5, 'big'), i % 3 + 1) for i in range(47155)]
        with closing(sqlite3.connect(source, isolation_level=None)) as db:
            self.assertEqual(db.execute('PRAGMA journal_mode=MEMORY').fetchone(), ('memory',))
            db.execute('PRAGMA synchronous=OFF')
            self.assertEqual(db.execute('PRAGMA synchronous').fetchone(), (0,))
            db.execute('CREATE TABLE sample(token BLOB PRIMARY KEY, n INTEGER)')
            db.executemany('INSERT INTO sample VALUES(?,?)', rows)
        m.stage_sqlite_model(source, target)
        with closing(sqlite3.connect(target)) as db:
            self.assertEqual(db.execute('PRAGMA journal_mode').fetchone(), ('delete',))
            self.assertGreater(db.execute('PRAGMA synchronous').fetchone()[0], 0)
            self.assertEqual(db.execute('SELECT token,n FROM sample ORDER BY token').fetchall(), rows)

    def test_native_timeout_has_stage_and_no_private_output(self):
        log = io.StringIO()
        with redirect_stdout(log), patch.object(m, 'PROGRESS_INTERVAL', 0.05):
            with self.assertRaises(m.MigrationError) as caught:
                m.run([sys.executable, '-c',
                       'import sys,time; print("private-token", flush=True); '
                       'print("private-error", file=sys.stderr, flush=True); time.sleep(10)'],
                      Path(self.tmp.name), timeout=0.25, stage='DBM export')
        self.assertIn('DBM export', str(caught.exception))
        self.assertIn('timed out after 0.25s', str(caught.exception))
        self.assertIn('still running', log.getvalue())
        for secret in ('private-token', 'private-error'):
            self.assertNotIn(secret, log.getvalue() + str(caught.exception))

    def test_progress_does_not_duplicate_or_truncate_binary_input(self):
        payload = bytes(range(256)) * 4096
        log = io.StringIO()
        with redirect_stdout(log), patch.object(m, 'PROGRESS_INTERVAL', 0.05):
            result = m.run([sys.executable, '-c',
                            'import sys,time; time.sleep(0.15); '
                            'data=sys.stdin.buffer.read(); time.sleep(0.15); '
                            'sys.stdout.buffer.write(data)'],
                           Path(self.tmp.name), data=payload, timeout=5,
                           stage='Bogofilter SQLite import')
        self.assertEqual(result, payload)
        self.assertIn('still running', log.getvalue())
        self.assertIn('completed in', log.getvalue())

    def test_timed_out_model_can_be_retried_without_revision_change(self):
        def timeout_convert(source, dest, work, engine, synthetic, timeout):
            self.assertEqual(timeout, 0.25)
            (dest / 'wordlist.db').write_bytes(b'partial-candidate')
            m.run([sys.executable, '-c', 'import time; time.sleep(10)'],
                  work, timeout=timeout, stage='Bogofilter SQLite import')
        with patch.object(m, 'convert', side_effect=timeout_convert):
            with self.assertRaises(m.MigrationError) as caught:
                self.migrate(timeout=0.25)
        self.assertIn(self.engine.parent.name[:12] + ' bogofilter:', str(caught.exception))
        self.assertEqual(self.revision(), 7)
        self.assertEqual((self.engine / 'wordlist.db').read_bytes(), self.original)
        self.assertFalse((self.engine / 'native-sqlite-v1').exists())
        self.assertFalse((self.engine / 'native-sqlite').exists())
        self.assertFalse((self.engine / 'native-sqlite-migration.lock').exists())
        self.assertEqual(list(self.engine.glob('.sqlite-migration-*')), [])
        with patch.object(m, 'convert', side_effect=self.fake_convert) as converter:
            self.migrate(timeout=3600)
        self.assertEqual(converter.call_args.kwargs['timeout'], 3600)
        self.assertEqual(self.revision(), 8)

    def test_fresh_cpp_bayes_schema_matches_converter(self):
        source = (Path(__file__).resolve().parents[1] / 'src/localspam.cpp').read_text()
        schema = re.search(r'static const char schema\[\] = R"SQL\((.*?)\)SQL";', source, re.S)
        self.assertIsNotNone(schema)
        self.assertEqual(schema.group(1).strip(), m.SCHEMA.strip())
        with closing(sqlite3.connect(':memory:')) as db:
            db.executescript(schema.group(1))
            self.assertEqual(db.execute("SELECT value FROM bayes_global_vars WHERE variable='VERSION'").fetchone(), ('3',))
            self.assertEqual(db.execute('PRAGMA integrity_check').fetchall(), [('ok',)])

    def prepare_untrained_bogo(self):
        (self.engine / 'wordlist.db').unlink()
        (self.engine / 'native-sqlite').mkdir()
        marker = self.engine / 'native-sqlite-v1'
        marker.write_bytes(b'backend=sqlite\nuntrained=1\n')
        with closing(sqlite3.connect(self.db)) as db:
            db.execute('DELETE FROM spam_training')
            db.execute('UPDATE spam_training_sources SET revision=0')
            db.commit()
        return marker

    def test_untrained_sqlite_choice_is_not_migrated(self):
        marker = self.prepare_untrained_bogo()
        self.migrate(False)
        self.migrate(True)
        self.assertEqual(marker.read_bytes(), b'backend=sqlite\nuntrained=1\n')
        self.assertEqual(self.revision(), 0)
        self.assertEqual(list((self.engine / 'native-sqlite').iterdir()), [])

    def test_untrained_sqlite_choice_with_revision_refuses_restart(self):
        self.prepare_untrained_bogo()
        with closing(sqlite3.connect(self.db)) as db:
            db.execute('UPDATE spam_training_sources SET revision=1')
            db.commit()
        with self.assertRaisesRegex(m.MigrationError, 'Incomplete first SQLite learning'):
            self.migrate(False)

    def test_untrained_sqlite_choice_with_existing_files_refuses_restart(self):
        self.prepare_untrained_bogo()
        (self.engine / 'native-sqlite' / 'wordlist.db').write_bytes(b'partial')
        with self.assertRaisesRegex(m.MigrationError, 'Incomplete first SQLite learning'):
            self.migrate(True)

    def test_unknown_activation_marker_refuses_restart(self):
        marker = self.prepare_untrained_bogo()
        marker.write_bytes(b'unknown')
        with self.assertRaisesRegex(m.MigrationError, 'Unknown native SQLite activation marker'):
            self.migrate(False)

    def test_check_is_read_only(self):
        with patch.object(m, 'convert', side_effect=AssertionError('unexpected conversion')):
            self.migrate(False)
        self.assertEqual(self.revision(), 7)
        self.assertFalse((self.engine / 'native-sqlite-v1').exists())

    def test_publish_once(self):
        with patch.object(m, 'convert', side_effect=self.fake_convert) as converter:
            self.migrate()
            self.migrate()
            self.assertEqual(converter.call_count, 1)
        self.assertEqual(self.revision(), 8)
        self.assertEqual((self.engine / 'wordlist.db').read_bytes(), self.original)
        self.assertTrue((self.engine / 'native-sqlite-v1').is_file())
        m.sqlite_check(self.engine / 'native-sqlite/wordlist.db')
        self.assertFalse((self.engine / 'native-sqlite-migration.lock').exists())

    def test_native_tool_artifacts_are_not_published(self):
        def convert_with_artifacts(source, dest, work, engine, synthetic, timeout=m.DEFAULT_TIMEOUT):
            report = self.fake_convert(source, dest, work, engine, synthetic, timeout=timeout)
            # External tools may initialize their private HOME directory.
            (dest / '.spamassassin').mkdir()
            (dest / '.spamassassin' / 'user_prefs').write_text('temporary preferences')
            (dest / 'temporary.log').write_text('temporary log')
            return report
        with patch.object(m, 'convert', side_effect=convert_with_artifacts):
            self.migrate()
        model = self.engine / 'native-sqlite'
        self.assertEqual({p.name for p in model.iterdir()}, {'wordlist.db'})
        self.assertEqual(self.revision(), 8)
        self.assertEqual((self.engine / 'wordlist.db').read_bytes(), self.original)

    def test_stage_includes_committed_wal_pages(self):
        candidate = Path(self.tmp.name) / 'candidate'
        candidate.mkdir()
        stage = Path(self.tmp.name) / 'stage'
        stage.mkdir()
        source, target = candidate / 'wordlist.db', stage / 'wordlist.db'
        with closing(sqlite3.connect(source)) as db:
            self.assertEqual(db.execute('PRAGMA journal_mode=WAL').fetchone(), ('wal',))
            db.execute('PRAGMA wal_autocheckpoint=0')
            db.execute('CREATE TABLE example(token BLOB)')
            db.execute('INSERT INTO example VALUES(?)', (b'\x00\xfftoken',))
            db.commit()
            self.assertTrue(source.with_name(source.name + '-wal').exists())
            m.stage_sqlite_model(source, target)
            self.assertEqual(set(stage.iterdir()), {target})
            with closing(sqlite3.connect(target)) as copy:
                self.assertEqual(copy.execute('SELECT token FROM example').fetchall(), [(b'\x00\xfftoken',)])
                self.assertEqual(copy.execute('PRAGMA journal_mode').fetchone(), ('delete',))

    def test_unsafe_candidate_does_not_activate(self):
        def unsafe_convert(source, dest, work, engine, synthetic, timeout=m.DEFAULT_TIMEOUT):
            (dest / 'wordlist.db').symlink_to(self.db)
            return 'unsafe mock'
        with patch.object(m, 'convert', side_effect=unsafe_convert):
            with self.assertRaises(m.MigrationError):
                self.migrate()
        self.assertEqual(self.revision(), 7)
        self.assertFalse((self.engine / 'native-sqlite').exists())
        self.assertFalse((self.engine / 'native-sqlite-v1').exists())
        self.assertEqual((self.engine / 'wordlist.db').read_bytes(), self.original)

    def test_conversion_failure_leaves_original_active(self):
        with patch.object(m, 'convert', side_effect=m.MigrationError('round trip mismatch')):
            with self.assertRaises(m.MigrationError):
                self.migrate()
        self.assertEqual(self.revision(), 7)
        self.assertEqual((self.engine / 'wordlist.db').read_bytes(), self.original)
        self.assertFalse((self.engine / 'native-sqlite').exists())
        self.assertFalse((self.engine / 'native-sqlite-v1').exists())
        self.assertFalse((self.engine / 'native-sqlite-migration.lock').exists())

    def test_uncertain_learning_blocks_migration(self):
        with closing(sqlite3.connect(self.db)) as db:
            db.execute('UPDATE spam_training SET state=-1')
            db.commit()
        with patch.object(m, 'convert', side_effect=AssertionError('unexpected conversion')):
            with self.assertRaises(m.MigrationError):
                self.migrate()
        self.assertEqual(self.revision(), 7)

    def test_missing_activated_model_refuses_fallback(self):
        (self.engine / 'native-sqlite-v1').write_text('backend=sqlite\n')
        with patch.object(m, 'convert', side_effect=AssertionError('unexpected conversion')):
            with self.assertRaises(m.MigrationError):
                self.migrate()
        self.assertEqual(self.revision(), 7)
        self.assertEqual((self.engine / 'wordlist.db').read_bytes(), self.original)

    def test_running_filter_blocks_conversion(self):
        (self.engine / 'operation.lock').write_text('123\n')
        with patch.object(m, 'convert', side_effect=AssertionError('unexpected conversion')):
            with self.assertRaises(m.MigrationError):
                self.migrate()
        self.assertEqual(self.revision(), 7)
        self.assertFalse((self.engine / 'native-sqlite-migration.lock').exists())

    def test_sqlite_binary_token_projection(self):
        with closing(sqlite3.connect(':memory:')) as db:
            db.executescript(m.SCHEMA)
            tokens = [bytes.fromhex(value) for value in ('1100223344', '0061626364', 'c3a9616263')]
            for token in tokens:
                db.execute('INSERT INTO bayes_token(id,token,spam_count) VALUES(1,CAST(? AS TEXT),1)', (token,))
            old = {r[0] for r in db.execute("SELECT hex(SUBSTR(token || '     ', 1, 5)) FROM bayes_token")}
            fixed = {r[0] for r in db.execute('SELECT hex(CAST(token AS BLOB)) FROM bayes_token')}
            self.assertNotEqual(old, fixed)
            self.assertEqual(fixed, {token.hex().upper() for token in tokens})

    def test_invalid_export_diagnostics_do_not_leak_tokens(self):
        header = b'v 3 db_version\nv 2 num_spam\nv 1 num_nonspam\n'
        for record, reason in ((b't 1 0 1 abcd\n', 'hex length=4'),
                               (b't 1 0 1\n', 'fields=4'),
                               (b't x 0 1 abcdef1234\n', 'counts/time')):
            with self.assertRaises(m.MigrationError) as caught:
                m.sa_contents(header + record, 'SQLite verification export')
            self.assertIn('SQLite verification export', str(caught.exception))
            self.assertIn(reason, str(caught.exception))
            self.assertNotIn('abcdef1234', str(caught.exception))
            self.assertNotIn('abcd', str(caught.exception))

    def test_bogo_metadata_preserved_exactly(self):
        dump = (b'.MSG_COUNT 4 5 20261216\n.ENCODING 2 0\n'
                b'.WORDLIST_VERSION 20040500 0 20261101\n.ROBX 520000 0\n'
                b'ordinary 1 2 20261001\nno-date 0 1\n')
        original = m.bogo_contents(dump)
        partial = {k: v for k, v in original.items() if k not in m.BOGO_NONCOUNT}
        for order in ('<', '>'):
            with self.subTest(order=order):
                path = Path(self.tmp.name) / ('little.db' if order == '<' else 'big.db')
                with closing(sqlite3.connect(path)) as db:
                    db.execute('CREATE TABLE bogofilter(key BLOB PRIMARY KEY,value BLOB)')
                    db.execute('INSERT INTO bogofilter VALUES(?,?)',
                               (b'.ENDIAN32', struct.pack(order + 'II', 0x01020304, 0x01020304)))
                    for key, (spam, ham, date) in partial.items():
                        vals = (spam, ham, date) if date else (spam, ham)
                        db.execute('INSERT INTO bogofilter VALUES(?,?)',
                                   (key, struct.pack(order + 'I' * len(vals), *vals)))
                    db.commit()
                m.restore_bogo_metadata(path, original, partial)
                with closing(sqlite3.connect(path)) as db:
                    rows = db.execute('SELECT key,value FROM bogofilter WHERE key != ?',
                                      (b'.ENDIAN32',)).fetchall()
                restored = {}
                for key, blob in rows:
                    vals = struct.unpack(order + 'I' * (len(blob) // 4), blob)
                    restored[key] = vals if len(vals) == 3 else vals + (0,)
                self.assertEqual(restored, original)

    def test_bogo_metadata_does_not_mask_real_mismatches(self):
        original = m.bogo_contents(b'.MSG_COUNT 4 5\n.WORDLIST_VERSION 20040500 0\nprivate-token 1 2 20261001\n')
        for changes in ('missing', 'extra', 'counts', 'dates'):
            with self.subTest(changes=changes):
                check = dict(original)
                check.pop(b'.WORDLIST_VERSION')
                if changes == 'missing':
                    check.pop(b'private-token')
                elif changes == 'extra':
                    check[b'private-extra'] = (1, 0, 0)
                elif changes == 'counts':
                    check[b'private-token'] = (3, 2, 20261001)
                else:
                    check[b'private-token'] = (1, 2, 20261216)
                with self.assertRaises(m.MigrationError) as caught:
                    m.restore_bogo_metadata(self.engine / 'wordlist.db', original, check)
                self.assertNotIn('private-token', str(caught.exception))
                self.assertNotIn('private-extra', str(caught.exception))
                self.assertIn('missing_known_metadata=1', str(caught.exception))
                self.assertEqual((self.engine / 'wordlist.db').read_bytes(), self.original)

    def test_bogo_dump_zero_date_and_invalid_records(self):
        head = b'.MSG_COUNT 1 2\n'
        self.assertEqual(m.bogo_contents(head + b'word 1 2\n'),
                         m.bogo_contents(head + b'word 1 2 0\n'))
        self.assertNotEqual(m.bogo_contents(head + b'word 1 2\n'),
                            m.bogo_contents(head + b'word 1 2 20261216\n'))
        for bad in (b'word 1 2\nword 1 2\n', b'word -1 2\n',
                    b'word 4294967296 0\n', b'word 1\n', b'.ENDIAN32 1 2\n'):
            with self.assertRaises(m.MigrationError):
                m.bogo_contents(head + bad)

    def test_canonical_round_trip(self):
        header = b'v\t3\tdb_version # first line\nv\t2\tnum_spam\nv\t1\tnum_nonspam\n'
        a = header + b't\t2\t1\t1\tabcdef1234\ns\th\tmsg-id\n'
        b = header + b's h msg-id\nt 2 1 7 ABCDEF1234\n'
        self.assertEqual(m.sa_contents(a), m.sa_contents(b))
        self.assertNotEqual(m.sa_contents(a), m.sa_contents(b.replace(b't 2 1', b't 3 1')))
        self.assertEqual(m.bogo_contents(b'.MSG_COUNT 1 2 20261216\nhello 0 1 20261216\n'),
                         m.bogo_contents(b'hello 0 1 20261216\n.MSG_COUNT 1 2 20261216\n'))
        with self.assertRaises(m.MigrationError):
            m.sa_contents(b'')
        with self.assertRaises(m.MigrationError):
            m.bogo_contents(b'')


if __name__ == '__main__':
    unittest.main()
