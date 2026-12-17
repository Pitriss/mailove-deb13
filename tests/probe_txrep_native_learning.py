#!/usr/bin/env python3
"""Probe upstream native TxRep training/retraining in a disposable sandbox.

This is deliberately not the Mailove production learning path. No account,
mail cache, existing model, external service, or system configuration is used.
The output is diagnostic, not an assertion that upstream corrections are exact.
"""
from contextlib import closing
from email.utils import formatdate
import math
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'src/localspam.cpp').read_text()
BAYES = SOURCE.split('R"SQL(', 1)[1].split(')SQL"', 1)[0]
TXREP = SOURCE.split('R"TXSQL(', 1)[1].split(')TXSQL"', 1)[0]
RUNNER = r'''
my $script = shift @ARGV;
($script) = $script =~ m{\A(/[^\0\r\n]+)\z} or die 'Invalid path';
$0=$script;
require Mail::SpamAssassin;
require Mail::SpamAssassin::BayesStore::SQL;
require Mail::SpamAssassin::Plugin::TxRep;
my $original = \&Mail::SpamAssassin::new;
my $learn = \&Mail::SpamAssassin::Plugin::TxRep::learn_message;
my $calls = 0;
{
    no warnings 'redefine';
    *Mail::SpamAssassin::new = sub {
        $_[1]->{pre_config_text} = "loadplugin Mail::SpamAssassin::Plugin::TxRep\n" . ($_[1]->{pre_config_text} || '');
        return $original->(@_);
    };
    *Mail::SpamAssassin::BayesStore::SQL::_token_select_string = sub { 'CAST(token AS BLOB)' };
    *Mail::SpamAssassin::Plugin::TxRep::learn_message = sub { ++$calls; return $learn->(@_); };
}
END { print STDERR "\nPROBE_TXREP_LEARN_CALLS=$calls\n"; }
$! = 0;
my $ret = do $script;
die $@ if $@;
die "Tool failed: $!" unless defined $ret;
exit 0;
'''


def init(directory):
    directory.mkdir()
    for subdir in ('cache', 'config', 'data', 'tmp'):
        (directory/subdir).mkdir()
    (directory/'user_prefs').write_text('# isolated synthetic probe\n')
    for name, schema in [('bayes.sqlite', BAYES), ('txrep.sqlite', TXREP)]:
        with closing(sqlite3.connect(directory/name)) as db:
            db.executescript(schema)
            if name == 'txrep.sqlite':
                db.executescript('''CREATE TRIGGER mailove_txrep_last_hit AFTER UPDATE ON txrep
                    FOR EACH ROW WHEN NEW.last_hit <= OLD.last_hit BEGIN
                    UPDATE txrep SET last_hit=CURRENT_TIMESTAMP WHERE username=OLD.username
                    AND email=OLD.email AND signedby=OLD.signedby AND ip=OLD.ip; END;''')
            db.commit()


def copy_model(source, destination):
    init(destination)
    for name in ('bayes.sqlite', 'txrep.sqlite'):
        with closing(sqlite3.connect(source/name)) as a, closing(sqlite3.connect(destination/name)) as b:
            a.backup(b)


def state(directory):
    with closing(sqlite3.connect(directory/'txrep.sqlite')) as db:
        if db.execute('PRAGMA integrity_check').fetchone() != ('ok',):
            raise RuntimeError('SQLite integrity check failed')
        rows = db.execute('SELECT username,email,ip,signedby,msgcount,totscore FROM txrep ORDER BY 1,2,3,4').fetchall()
    if any(n < 0 or not math.isfinite(score) for *_, n, score in rows):
        raise RuntimeError('Invalid native reputation counters')
    return {tuple(row[:4]): tuple(row[4:]) for row in rows}


def changes(a, b):
    return sum(a.get(k) != b.get(k) for k in a.keys() | b.keys())


def report(label, rows):
    sender = [v for k, v in rows.items() if k[1] == 'probe@example.invalid']
    print(f'{label}: rows={len(rows)}, sender count={sum(v[0] for v in sender)}, sender score total={sum(v[1] for v in sender):.6f}', flush=True)


def command(directory, tool, action, raw):
    args = [shutil.which('perl'), '-T', '-MDBI', '-MDBD::SQLite', '-e', RUNNER, '--', tool,
            '--local', '--prefspath', str(directory/'user_prefs')]
    options = ['use_bayes 1', 'bayes_auto_learn 0', 'bayes_auto_expire 0',
               'bayes_store_module Mail::SpamAssassin::BayesStore::SQL',
               'bayes_sql_dsn DBI:SQLite:dbname=bayes.sqlite', 'bayes_sql_username mailove',
               'bayes_sql_password none', 'bayes_sql_override_username mailove',
               'use_auto_whitelist 0', 'use_auto_welcomelist 0', 'use_txrep 1',
               'txrep_factory Mail::SpamAssassin::SQLBasedAddrList', 'user_awl_dsn DBI:SQLite:dbname=txrep.sqlite',
               'user_awl_sql_username mailove', 'user_awl_sql_password none',
               'user_awl_sql_override_username mailove', 'user_awl_sql_table txrep', 'txrep_user2global_ratio 0',
               'txrep_welcomelist_out 0', 'txrep_autolearn 0', 'txrep_track_messages 1',
               'auto_welcomelist_distinguish_signed 1', 'txrep_dilution_factor 1', 'txrep_factor 0.25',
               'txrep_learn_penalty 20', 'txrep_learn_bonus 20', 'score TXREP 0.001']
    for item in options:
        args += ['--cf', item]
    if action:
        args += ['--'+action, '--max-size', '0']
    else:
        args += ['--nocreate-prefs', '--cf', 'report_safe 0']
    env = dict(os.environ, HOME=str(directory), LC_ALL='C', XDG_CACHE_HOME=str(directory/'cache'),
               XDG_CONFIG_HOME=str(directory/'config'), XDG_DATA_HOME=str(directory/'data'), TMPDIR=str(directory/'tmp'))
    proc = subprocess.run(args, cwd=directory, env=env, input=raw, capture_output=True, timeout=60)
    calls = re.findall(rb'^PROBE_TXREP_LEARN_CALLS=(\d+)$', proc.stderr, re.M)
    errors = any(x in proc.stderr.lower() for x in (b'plugin: eval failed', b'not a hash reference', b'dbd::sqlite', b'sql error:',
                 b'sql prepare error', b'failed to parse line', b'failed to parse plugin', b'could not open storages', b'cannot run when auto-welcomelist'))
    ok = proc.returncode == 0 and not errors and len(calls) == 1 and (not action or int(calls[0]) > 0)
    print(f'  {action or "scan"}: exit={proc.returncode}, native learn hooks={calls[0].decode() if calls else "missing"}, status={"OK" if ok else "ERROR"}', flush=True)
    if action:
        print('  '+proc.stdout.decode(errors='replace').strip(), flush=True)
    if not ok:
        # Only synthetic messages and disposable paths are used here.
        print(proc.stderr.decode(errors='replace')[-4000:], flush=True)
    return ok


def main():
    sa, learner = shutil.which('spamassassin'), shutil.which('sa-learn')
    if not all((sa, learner, shutil.which('perl'))):
        print('BLOCKED: installed spamassassin, sa-learn and Perl are required')
        return 2
    print('Native TxRep learning probe (synthetic only; production learning remains disabled)', flush=True)
    date = formatdate(time.time()-60, usegmt=True)
    messages = [(f'From: <probe@example.invalid>\r\nTo: <recipient@example.invalid>\r\nDate: {date}\r\n'
                 f'Message-ID: <native-learn-probe-{i}@example.invalid>\r\nSubject: Synthetic probe {i}\r\n'
                 f'MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nLocal test sample {i}.\r\n').encode('ascii') for i in range(1,4)]
    with tempfile.TemporaryDirectory(prefix='mailove-native-txrep-probe-') as tmp:
        root = Path(tmp); initial = root/'initial'; init(initial)
        for raw in messages:
            if not command(initial, sa, None, raw):
                print('BLOCKED: native reputation scan failed')
                return 2
        original = state(initial); report('Scanned three distinct messages', original)
        if not original:
            print('BLOCKED: native TxRep produced no records')
            return 2
        learned = root/'learned'; copy_model(initial, learned)
        ok_first = command(learned, learner, 'spam', messages[0]); first = state(learned); report('After SPAM training', first)
        repeat = root/'repeat'; copy_model(learned, repeat)
        ok_repeat = command(repeat, learner, 'spam', messages[0]); repeated = state(repeat); report('After repeating SPAM training', repeated)
        corrected = root/'corrected'; copy_model(learned, corrected)
        ok_correct = command(corrected, learner, 'ham', messages[0]); corrected_state = state(corrected); report('After SPAM -> HAM correction', corrected_state)
        direct = root/'direct'; copy_model(initial, direct)
        ok_direct = command(direct, learner, 'ham', messages[0]); direct_state = state(direct); report('After direct HAM training from identical scanned model', direct_state)
        print(f'First training changed {changes(original,first)} rows; repeated training changed {changes(first,repeated)} rows; correction differs from direct HAM in {changes(corrected_state,direct_state)} rows', flush=True)
        ok = (all((ok_first,ok_repeat,ok_correct,ok_direct)) and first != original and repeated == first and corrected_state == direct_state)
        print('PASS: observed native learning is idempotent and correction matches direct learning' if ok else 'BLOCKED: native learning/relearning requires a separate corrective implementation; keep production TxRep learning disabled', flush=True)
        return 0 if ok else 1


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, sqlite3.Error, RuntimeError, subprocess.TimeoutExpired) as exc:
        print(f'BLOCKED: {exc}')
        raise SystemExit(2)
