#!/usr/bin/env python3
"""Exercise the exact embedded SQL and Perl protocol without Qt or real mail.

The C++ storetest/localspamtest and native SQLite tests cover integration.
These checks deliberately do not claim to emulate SpamAssassin itself.
"""
import ast
from contextlib import closing
from pathlib import Path
import re
import shutil
import sqlite3
import struct
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
STORE = (ROOT / 'src/mailstore.cpp').read_text()
LEDGER = (ROOT / 'src/localspamschema.h').read_text()
SPAM = (ROOT / 'src/localspam.cpp').read_text()


def sql_in(source, start, end=None):
    body = source[source.index(start):]
    if end:
        body = body[:body.index(end)]
    strings = re.findall(r'QStringLiteral\(\s*((?:"(?:\\.|[^"\\])*"\s*)+)\)', body)
    return [''.join(ast.literal_eval(s) for s in re.findall(r'"(?:\\.|[^"\\])*"', chunk))
            for chunk in strings]


class FeedbackTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:')
        for sql in sql_in(LEDGER, 'inline bool ensure') + sql_in(STORE, 'bool migrateSpamResults(', 'bool ensureSpamFeedback(') + sql_in(STORE, 'bool ensureSpamFeedback(', 'bool writeSpamScanContext('):
            if sql.startswith('CREATE '):
                self.db.execute(sql)
        # Simulate the idempotent v6 upgrade on the v5 schema, not a fresh
        # schema that would conceal compatibility problems.
        for table in ('spam_filter_results', 'spam_feedback_predictions'):
            self.db.execute(f'ALTER TABLE {table} ADD COLUMN txrep_factor INTEGER')
            self.db.execute(f'ALTER TABLE {table} ADD COLUMN txrep_delta REAL')
        self.capture = sql_in(STORE, 'bool MailStore::recordLocalSpamFeedback(', 'QVariantMap MailStore::localSpamAccuracy(')
        self.context = sql_in(STORE, 'bool writeSpamScanContext(', '/// Whether')
        self.stats = sql_in(STORE, 'QVariantMap MailStore::localSpamAccuracy(', 'void MailStore::clearLocalSpamResults(')
        self.write = next(s for s in sql_in(STORE, 'bool writeSpamResultRows(', 'bool migrateSpamResults(') if s.startswith('INSERT '))

    def tearDown(self):
        self.db.close()

    def store(self, account, key, verdicts, override=False, combined='spam'):
        with self.db:
            for engine, verdict in verdicts.items():
                score = 8.0 if verdict == 'spam' else 1.0 if verdict == 'ham' else None
                self.db.execute(self.write, (account,key,engine,score,5.0,verdict,'',int(override),verdict,'generation',1,10))
            self.db.execute(next(s for s in self.context if s.startswith('DELETE ')),(account,key))
            self.db.execute(next(s for s in self.context if s.startswith('INSERT ')),(account,key,10,'any',1,'["sa","bogo"]',combined,int(not override)))

    def confirm(self, account, key, label, source='manual'):
        with self.db:
            cursor = self.db.execute(next(s for s in self.capture if s.startswith('INSERT OR IGNORE')), (account,key,label,source,20,20))
            if cursor.rowcount == 1:
                for sql in self.capture:
                    if sql.startswith('INSERT INTO spam_feedback_predictions'):
                        self.db.execute(sql,(account,key,20))
            elif source == 'manual':
                self.db.execute(next(s for s in self.capture if s.startswith('UPDATE ')),(label,21,account,key))

    def counts(self, account='a'):
        return {r[0]:r[1:] for r in self.db.execute(next(s for s in self.stats if s.startswith('SELECT p.engine')), (account,))}

    def test_original_prediction_is_immutable(self):
        self.store('a','1',{'sa':'spam','bogo':'ham'})
        self.confirm('a','1',1)
        self.store('a','1',{'sa':'ham','bogo':'spam'},combined='ham')
        self.confirm('a','1',1)
        self.assertEqual(self.counts()['sa'],(1,1,0,1,0,0,0,0,0))
        self.assertEqual(self.counts()['@combined'],(1,1,0,1,0,0,0,0,0))
        self.confirm('a','1',0)
        self.assertEqual(self.counts()['sa'],(1,0,1,0,0,1,0,0,0))
        self.assertEqual(self.counts()['bogo'],(1,0,1,0,1,0,0,0,0))

    def test_folder_labels_and_account_scope(self):
        self.store('a','1',{'sa':'spam','bogo':'unsure'})
        self.confirm('a','1',1,'folder')
        self.assertEqual(self.counts(),{})
        self.confirm('a','1',1)
        self.confirm('a','1',0,'folder')
        self.store('b','1',{'sa':'ham','bogo':'error'},combined='error')
        self.confirm('b','1',1)
        self.assertEqual(self.counts()['bogo'],(1,1,0,0,0,0,0,1,0))
        self.assertEqual(self.counts('b')['bogo'],(1,1,0,0,0,0,0,0,1))

    def test_prior_training_and_absent_prediction(self):
        self.confirm('a','absent',1)
        self.store('a','absent',{'sa':'spam'})
        self.confirm('a','absent',1)
        self.db.execute('INSERT INTO spam_training(account,engine,fingerprint,state) VALUES(?,?,?,1)',('a','sa','trained'))
        self.store('a','trained',{'sa':'spam','bogo':'ham'})
        self.confirm('a','trained',1)
        self.store('a','override',{'sa':'spam'},override=True)
        self.confirm('a','override',1)
        self.assertNotIn('sa',self.counts())
        self.assertNotIn('@combined',self.counts())
        self.assertEqual(self.counts()['bogo'],(1,1,0,0,0,0,1,0,0))

    def test_txrep_cohorts_and_immutable_adjustment(self):
        self.store('a','off',{'spamassassin':'ham'})
        self.confirm('a','off',0)
        self.store('a','on',{'spamassassin':'spam'})
        self.db.execute("UPDATE spam_filter_results SET txrep_factor=25,txrep_delta=1.5 WHERE fingerprint='on'")
        self.confirm('a','on',0)
        self.store('a','on',{'spamassassin':'ham'})
        self.confirm('a','on',0)
        q = next(x for x in self.stats if x.startswith('SELECT CASE WHEN p.txrep_factor'))
        rows = {r[0]:r[1:] for r in self.db.execute(q,('a',))}
        self.assertEqual(rows['off'][:6],(1,1,0,1,0,0))
        self.assertEqual(rows['on'],(1,0,0,1,0,1,1.5,1))
        self.assertEqual(self.db.execute("SELECT txrep_factor,txrep_delta FROM spam_feedback_predictions WHERE fingerprint='on' AND engine='spamassassin'").fetchone(),(25,1.5))

    def test_cache_clear_preserves_feedback(self):
        self.store('a','1',{'sa':'spam'})
        self.confirm('a','1',1)
        self.db.execute('DELETE FROM spam_filter_results')
        self.db.execute('DELETE FROM spam_scan_context')
        self.assertEqual(self.counts()['sa'][0],1)
        for sql in sql_in(STORE,'void MailStore::clearLocalSpamFeedback(','QList<qint64> MailStore::completeTrainingUids('):
            if sql.startswith('DELETE '): self.db.execute(sql,('a',))
        self.assertEqual(self.counts(),{})


class BodyIdentityTests(unittest.TestCase):
    def test_existing_cache_schema_and_scoped_fingerprint_lookup(self):
        with closing(sqlite3.connect(':memory:')) as db:
            db.execute('CREATE TABLE bodies(folder TEXT NOT NULL,uid INTEGER NOT NULL,raw BLOB,PRIMARY KEY(folder,uid))')
            db.execute('INSERT INTO bodies VALUES(?,?,?)', ('account-a\x1fSpam', 42, b'legacy-stub'))
            schema = sql_in(STORE, 'bool MailStore::open()', 'CREATE TABLE IF NOT EXISTS folders')
            upgrades = [s for s in schema if s.startswith('ALTER TABLE bodies ADD COLUMN spam_')]
            self.assertEqual(len(upgrades), 2)
            for sql in upgrades:
                db.execute(sql)
            lookup = next(s for s in sql_in(STORE, 'QByteArray MailStore::cachedSpamWireFingerprint(', 'void MailStore::storeParts(')
                          if s.startswith('SELECT spam_wire_fingerprint'))
            write = next(s for s in sql_in(STORE, 'void MailStore::writeBodiesOn(', 'void MailStore::removeBodyOnly(')
                         if s.startswith('INSERT OR REPLACE INTO bodies'))
            scope = 'account-a\x1fSpam'
            self.assertIsNone(db.execute(lookup, (scope, 42, 'cache-a')).fetchone())
            db.execute(write, (scope, 42, b'stub-a', 'wire-a', 'cache-a'))
            self.assertEqual(db.execute(lookup, (scope, 42, 'cache-a')).fetchone(), ('wire-a',))
            self.assertIsNone(db.execute(lookup, ('account-b\x1fSpam', 42, 'cache-a')).fetchone())
            self.assertIsNone(db.execute(lookup, (scope, 43, 'cache-a')).fetchone())
            db.execute(write, (scope, 42, b'stub-b', 'wire-b', 'cache-b'))
            self.assertIsNone(db.execute(lookup, (scope, 42, 'cache-a')).fetchone())
            self.assertEqual(db.execute(lookup, (scope, 42, 'cache-b')).fetchone(), ('wire-b',))
            db.execute('DELETE FROM bodies WHERE folder=? AND uid=?', (scope, 42))
            self.assertIsNone(db.execute(lookup, (scope, 42, 'cache-b')).fetchone())


class TxRepManualSqlTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:')
        self.db.execute('PRAGMA foreign_keys=ON')
        self.db.executescript(SPAM.split('R"TXSQL(',1)[1].split(')TXSQL"',1)[0])
        self.db.execute("INSERT INTO txrep(username,email,ip,signedby,msgcount,totscore) VALUES('mailove','probe@example.invalid','none','',3,0)")
        self.db.execute("INSERT INTO mailove_txrep_seen VALUES(?)",('c'*64,))
        self.db.commit()
        self.original = self.db.execute('SELECT * FROM txrep').fetchall()
        self.db.executescript(SPAM.split('R"TXMANUAL(',1)[1].split(')TXMANUAL"',1)[0])
        self.fp = 'a'*64
        # SQL is taken directly from the actual Perl checker, not a second
        # independently designed formula.
        lookup = SPAM.split('my ($n,$sum) = $tx_db->selectrow_array(',1)[1].split('undef,@values);',1)[0]
        pieces = re.findall(r"'([^']*)'", lookup)
        self.query = ''.join(pieces[:3]) + '{predicate}' + ''.join(pieces[3:])
        self.insert = re.search(r"\$tx_db->do\('(INSERT INTO mailove_txrep_manual\(fingerprint,label\)[^']+)'", SPAM).group(1)
        self.update = re.search(r"\$tx_db->do\('(UPDATE mailove_txrep_manual SET label=[^']+)'", SPAM).group(1)
        self.key = re.search(r"\$tx_db->do\('(INSERT INTO mailove_txrep_manual_keys[^']+)'", SPAM).group(1)

    def tearDown(self):
        self.db.close()

    def label(self, fp, label, keys):
        previous = self.db.execute('SELECT label FROM mailove_txrep_manual WHERE fingerprint=?',(fp,)).fetchone()
        with self.db:
            if previous is None:
                self.db.execute(self.insert,(fp,label))
                for key in keys:
                    self.db.execute(self.key,(fp,*key))
            elif previous[0] != label:
                self.db.execute(self.update,(label,fp))

    def effective(self, email='probe@example.invalid', ip='none', signers=()):
        if signers:
            predicate = 'k.signedby IN (' + ','.join('?' for _ in signers) + ')'
            args = (email,*signers)
        else:
            predicate = "k.signedby='' AND k.ip=?"
            args = (email,ip)
        return self.db.execute(self.query.format(predicate=predicate),args).fetchone()

    def snapshot(self):
        return (self.db.execute('SELECT * FROM txrep ORDER BY 1,2,3,4').fetchall(),
                self.db.execute('SELECT * FROM mailove_txrep_seen ORDER BY 1').fetchall(),
                self.db.execute('SELECT * FROM mailove_txrep_manual ORDER BY 1').fetchall(),
                self.db.execute('SELECT * FROM mailove_txrep_manual_keys ORDER BY 1,2,3,4').fetchall())

    def test_upgrade_duplicate_and_correction_equal_direct_ham(self):
        self.assertEqual(self.db.execute('PRAGMA user_version').fetchone(),(1,))
        keys = [('probe@example.invalid','none',''),('example.invalid','none','')]
        self.assertEqual(self.effective(),(0,0))
        self.label(self.fp,1,keys)
        self.assertEqual(self.effective(),(1,20))
        first = self.snapshot()
        self.label(self.fp,1,[])
        self.assertEqual(self.snapshot(),first)
        self.label(self.fp,2,[])
        self.assertEqual(self.effective(),(1,-20))
        corrected = self.snapshot()
        self.assertEqual(corrected[0],self.original)
        self.assertEqual(corrected[1],first[1])
        self.assertEqual(corrected[3],first[3])
        with self.db:
            self.db.execute('DELETE FROM mailove_txrep_manual')
        self.label(self.fp,2,keys)
        self.assertEqual(self.snapshot(),corrected)

    def test_signed_identity_deduplication_and_rollback(self):
        self.label(self.fp,1,[('probe@example.invalid','none','sig-a'),('probe@example.invalid','none','sig-b')])
        self.label('b'*64,2,[('probe@example.invalid','none','sig-b')])
        self.assertEqual(self.effective(signers=('sig-a','sig-b')),(2,0))
        self.assertEqual(self.effective(signers=('sig-a',)),(1,20))
        self.assertEqual(self.effective(signers=('sig-b',)),(2,0))
        self.assertEqual(self.effective(),(0,0))
        self.assertEqual(self.effective(email='other@example.invalid',signers=('sig-a',)),(0,0))
        before = self.snapshot()
        with self.assertRaises(sqlite3.IntegrityError), self.db:
            self.db.execute(self.update,(2,self.fp))
            self.db.execute(self.key,('f'*64,'probe@example.invalid','none','sig-a'))
        self.assertEqual(self.snapshot(),before)


@unittest.skipUnless(shutil.which('perl'), 'Perl unavailable')
class WrapperTests(unittest.TestCase):
    def test_actual_runner_reversed_ids_and_xs_toggle(self):
        code = SPAM.split('QString saRunner(',1)[1].split(')PERL"',1)[0].split('R"PERL(',1)[1]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            modules = {
                'DBI.pm': 'package DBI; 1;', 'DBD/SQLite.pm': 'package DBD::SQLite; 1;',
                'Mail/SpamAssassin.pm': 'package Mail::SpamAssassin; 1;',
                'Mail/SpamAssassin/BayesStore/SQL.pm': 'package Mail::SpamAssassin::BayesStore::SQL; sub _token_select_string { "bad" } 1;',
                'Mail/SpamAssassin/ArchiveIterator.pm': 'package Mail::SpamAssassin::ArchiveIterator; sub set_functions { $_[0]->{wanted}=$_[1]; } 1;',
                'Mail/SpamAssassin/Plugin/Rule2XSBody.pm': 'package Mail::SpamAssassin::Plugin::Rule2XSBody; sub setup_test_set { $_[1]->{zoom_ruletypes_available}->{body_0}=1; } sub run_body_fast_scan { 1; } 1;',
            }
            for name, body in modules.items():
                path = root/'lib'/name; path.parent.mkdir(parents=True,exist_ok=True); path.write_text(body)
            cli = root/'fake-sa'
            cli.write_text(r'''
use strict; use warnings;
require Mail::SpamAssassin::ArchiveIterator;
my $conf={}; my $plugin=bless {},'Mail::SpamAssassin::Plugin::Rule2XSBody';
$plugin->setup_test_set($conf);
die 'SQL token projection' unless Mail::SpamAssassin::BayesStore::SQL::_token_select_string() eq 'CAST(token AS BLOB)';
my $iter=bless {},'Mail::SpamAssassin::ArchiveIterator';
$iter->set_functions(sub {
    my ($class,$where)=@_;
    my ($id)=$where =~ /msg-([0-9]{8})\.eml/;
    $plugin->run_body_fast_scan({ruletype=>'body',priority=>0,permsgstatus=>{conf=>$conf},lines=>['body']});
    print 'X-Spam-Mailove-Result: abc No '.(0+$id).".0\r\n\r\nprivate body\n" or die 'output';
    return 1;
},sub {});
for my $id (3,1,2) { $iter->{wanted}->('h',sprintf('../.scan-test/msg-%08d.eml',$id)); }
close STDOUT or die 'close'; exit 0;
''')
            for xs in (0,1):
                command = ['perl','-T','-I',str(root/'lib'),'-MDBI','-MDBD::SQLite','-e',f'my ($sql,$learning,$batch,$compiled,$txrep) = (1,0,1,{xs},0);\n'+code,'--',str(cli)]
                proc = subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10,check=True)
                frames=[]; data=proc.stdout
                while data:
                    mid,calls,n=struct.unpack('!III',data[:12]); header=data[12:12+n]; data=data[12+n:]
                    self.assertEqual(calls,xs); self.assertNotIn(b'private body',header)
                    self.assertIn(f'No {mid}.0'.encode(),header); frames.append(mid)
                self.assertEqual(frames,[3,1,2])


    def test_txrep_transaction_and_exact_fingerprint(self):
        code = SPAM.split('QString saRunner(',1)[1].split(')PERL"',1)[0].split('R"PERL(',1)[1]
        # The real SQLite schema is also checked with SQLite itself. The
        # native process and DBI below are test doubles, not an SA benchmark.
        schema = SPAM.split('R"TXSQL(',1)[1].split(')TXSQL"',1)[0]
        with closing(sqlite3.connect(':memory:')) as db:
            db.executescript(schema)
            db.execute("INSERT INTO txrep(username,email,ip,signedby,msgcount,totscore) VALUES('mailove','example.invalid','none','',1,1.5)")
            db.commit()
            db.execute('BEGIN')
            db.execute("UPDATE txrep SET msgcount=9")
            db.execute("INSERT INTO mailove_txrep_seen VALUES(?)",('a'*64,))
            db.rollback()
            self.assertEqual(db.execute('SELECT msgcount FROM txrep').fetchone(),(1,))
            self.assertEqual(db.execute('SELECT COUNT(*) FROM mailove_txrep_seen').fetchone(),(0,))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            modules = {
                'DBI.pm': 'package DBI; 1;', 'DBD/SQLite.pm': 'package DBD::SQLite; 1;',
                'Mail/SpamAssassin.pm': 'package Mail::SpamAssassin; 1;',
                'Mail/SpamAssassin/BayesStore/SQL.pm': 'package Mail::SpamAssassin::BayesStore::SQL; sub _token_select_string { "bad" } 1;',
                'Mail/SpamAssassin/ArchiveIterator.pm': 'package Mail::SpamAssassin::ArchiveIterator; sub set_functions { $_[0]->{wanted}=$_[1]; } 1;',
                'Mail/SpamAssassin/SQLBasedAddrList.pm': r'''package Mail::SpamAssassin::SQLBasedAddrList;
sub new_checker { bless {dbh=>bless({changes=>0,seen=>{},native=>{}},'FakeDB')},__PACKAGE__ }
sub finish { die 'unexpected native disconnect' }
sub _unpack_addr { return split(/\|ip=/,$_[1]); }
sub get_addr_entry { return {msgcount=>3,totscore=>6,exists_p=>1}; }
sub add_score { my($self,$entry,$score)=@_; die 'overlay leaked into native write' unless $entry->{msgcount}==3 && $entry->{totscore}==6; ++$entry->{msgcount}; $entry->{totscore}+=$score; return $entry; }
package FakeDB;
sub sqlite_busy_timeout {1}
sub begin_work {$_[0]->{begun}=1;1}
sub selectrow_array { my($self,$sql,$attr,$id)=@_; return $self->{changes} if $sql eq 'SELECT total_changes()'; return ($ENV{MANUAL_OVERLAY}?1:0) if $sql =~ /^SELECT EXISTS/; return (1,-20) if $sql =~ /^SELECT COUNT/; return $self->{seen}->{$id} }
sub do { my($self,$sql,$attr,$id)=@_; if ($sql =~ /^INSERT/) {die 'double insert' if $self->{seen}->{$id}++; ++$self->{changes};} return 1; }
sub commit { my $self=shift; die 'not begun' unless $self->{begun}; open my $f,'>','tx-trace' or die; print $f 'commit:',scalar(keys %{$self->{seen}}),':',scalar(keys %{$self->{native}}); close $f; 1; }
sub rollback { open my $f,'>','tx-trace' or die; print $f 'rollback'; close $f; 1; }
sub disconnect {1}
1;''',
                'Mail/SpamAssassin/Plugin/TxRep.pm': r'''package Mail::SpamAssassin::Plugin::TxRep;
sub open_storages { my $self=shift; $self->{checker} ||= Mail::SpamAssassin::SQLBasedAddrList->new_checker({conf=>$self->{conf}}); }
sub check_reputations { my($self,$pms,$key,$id,$ip,$signer,$score)=@_; die 'unsafe ID' unless $id =~ /^mailove-sha256-[0-9a-f]{64}$/ && $signer eq 'mailove-sha256'; my $db=$self->{checker}->{dbh}; if (!$db->{native}->{$id}++ || $ENV{FORCE_DUPLICATE_WRITE}) {++$db->{changes};} }
sub check_senders_reputation { my($self,$pms)=@_; $self->check_reputations($pms,'MSG_ID','untrusted',undef,'untrusted',1);
if ($ENV{MANUAL_OVERLAY}) {
    my $entry=$self->{checker}->get_addr_entry('probe@example.invalid|ip=none',undef);
    die 'manual overlay missing' unless $entry->{msgcount}==4 && $entry->{totscore}==-14;
    $self->{checker}->add_score($entry,2);
    die 'manual overlay not restored' unless $entry->{msgcount}==5 && $entry->{totscore}==-12;
    my $id=$self->{checker}->get_addr_entry('mailove-sha256-id|ip=none','mailove-sha256');
    die 'manual overlay reached message tracking' unless $id->{msgcount}==3 && $id->{totscore}==6;
}
$pms->{score} += 0.25; $self->{checker}->finish; delete $self->{checker}; return 0; }
1;''',
            }
            for name, body in modules.items():
                path = root/'lib'/name; path.parent.mkdir(parents=True,exist_ok=True); path.write_text(body)
            cli = root/'fake-txrep'
            cli.write_text(r'''
use strict; use warnings;
require Mail::SpamAssassin::ArchiveIterator;
my $conf={use_txrep=>1,use_auto_welcomelist=>0,txrep_user2global_ratio=>0,txrep_welcomelist_out=>0,txrep_autolearn=>0,txrep_track_messages=>1,txrep_dilution_factor=>1,auto_welcomelist_distinguish_signed=>1,txrep_factory=>'Mail::SpamAssassin::SQLBasedAddrList',user_awl_dsn=>'DBI:SQLite:dbname=txrep.sqlite',user_awl_sql_table=>'txrep',user_awl_sql_override_username=>'mailove'};
my $plugin=bless {conf=>$conf},'Mail::SpamAssassin::Plugin::TxRep';
my $iter=bless {},'Mail::SpamAssassin::ArchiveIterator';
sub FakePMS::set_tag { $_[0]->{tag}=$_[2] }
$iter->set_functions(sub {
    my $pms=bless {score=>2},'FakePMS';
    eval { $plugin->check_senders_reputation($pms) }; # native plugin callback may catch exceptions
    print "X-Spam-Mailove-Result: abc No 2.25\nX-Spam-Mailove-TxRep: abc ",($pms->{tag}||'missing'),"\n\nprivate body\n";
    return 1;
},sub {});
for my $id (3,1,2) { $iter->{wanted}->('h',sprintf('../.scan-test/msg-%08d.eml',$id)); }
close STDOUT; exit($ENV{FORCE_BAD_EXIT} ? 4 : 0);
''')
            import os
            env=dict(os.environ,MAILOVE_TXREP_FINGERPRINTS=','.join(['a'*64,'b'*64,'a'*64]))
            cmd=['perl','-T','-I',str(root/'lib'),'-MDBI','-MDBD::SQLite','-e','my ($sql,$learning,$batch,$compiled,$txrep) = (1,0,1,0,1);\n'+code,'--',str(cli)]
            result=subprocess.run(cmd,cwd=root,env=env,capture_output=True,timeout=10)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertIn(b'MAILOVE_TXREP_COMMIT=3',result.stderr)
            self.assertEqual((root/'tx-trace').read_text(),'commit:2:2')
            self.assertEqual(result.stdout.count(b'abc 0.250000'),3)
            overlay=subprocess.run(cmd,cwd=root,env=dict(env,MANUAL_OVERLAY='1'),capture_output=True,timeout=10)
            self.assertEqual(overlay.returncode,0,overlay.stderr)
            self.assertIn(b'MAILOVE_TXREP_COMMIT=3',overlay.stderr)
            self.assertEqual((root/'tx-trace').read_text(),'commit:2:2')
            for flag in ('FORCE_DUPLICATE_WRITE','FORCE_BAD_EXIT'):
                result=subprocess.run(cmd,cwd=root,env=dict(env,**{flag:'1'}),capture_output=True,timeout=10)
                self.assertNotEqual(result.returncode,0,result.stderr)
                self.assertIn(b'MAILOVE_TXREP_FAILED',result.stderr)
                self.assertEqual((root/'tx-trace').read_text(),'rollback')


    def test_txrep_manual_runner_bypasses_native_mutations(self):
        code = SPAM.split('QString saRunner(',1)[1].split(')PERL"',1)[0].split('R"PERL(',1)[1]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            modules = {
                'DBI.pm': 'package DBI; 1;', 'DBD/SQLite.pm': 'package DBD::SQLite; 1;',
                'Mail/SpamAssassin.pm': 'package Mail::SpamAssassin; sub new { die "missing plugin" unless $_[1]->{pre_config_text} =~ /loadplugin.*TxRep/; bless {},__PACKAGE__ } 1;',
                'Mail/SpamAssassin/BayesStore/SQL.pm': 'package Mail::SpamAssassin::BayesStore::SQL; sub _token_select_string { "bad" } 1;',
                'Mail/SpamAssassin/SQLBasedAddrList.pm': r'''package Mail::SpamAssassin::SQLBasedAddrList;
sub new_checker { bless {dbh=>bless({writes=>[]},'FakeDB')},__PACKAGE__ }
sub finish { die 'unexpected native disconnect' }
sub get_addr_entry { die 'native read in manual mode' }
sub add_score { die 'native write in manual mode' }
package FakeDB;
sub sqlite_busy_timeout {1}
sub begin_work {$_[0]->{begun}=1;1}
sub selectrow_array { my($self,$sql,$attr,$id)=@_; return 0 if $sql =~ /^SELECT EXISTS/; die 'unexpected lookup' unless $sql =~ /^SELECT label/ && $id eq ('a'x64); return $ENV{PREVIOUS_LABEL} || undef; }
sub do { my($self,$sql,$attr,@args)=@_; return 1 if $sql =~ /^PRAGMA/; die 'unexpected write' unless $sql =~ /^(INSERT INTO|UPDATE) mailove_txrep_manual/; push @{$self->{writes}},join('|',@args); die 'simulated failed insert' if $ENV{FAIL_INSERT} && $sql =~ /manual_keys/; 1; }
sub commit { my $self=shift; die 'not begun' unless $self->{begun}; open my $f,'>','tx-trace' or die; print $f join("\n",'commit',@{$self->{writes}}); close $f; 1; }
sub rollback { open my $f,'>','tx-trace' or die; print $f 'rollback'; close $f; 1; }
sub disconnect {1}
1;''',
                'Mail/SpamAssassin/Plugin/TxRep.pm': r'''package Mail::SpamAssassin::Plugin::TxRep;
sub open_storages { my $self=shift; $self->{checker} ||= Mail::SpamAssassin::SQLBasedAddrList->new_checker({conf=>$self->{conf}}); }
sub pack_addr { my($self,$id,$ip)=@_; return lc($id).'|ip='.($ip||'none'); }
sub check_reputations { die 'native reputation mutation' }
sub forget_message { die 'native forgetting' }
sub check_senders_reputation { my($self,$pms)=@_; die 'MSG_ID lookup' if defined $self->check_reputations($pms,'MSG_ID','untrusted',undef,'untrusted',1); $self->check_reputations($pms,'EMAIL_IP','Probe@example.invalid',undef,undef,20); $self->check_reputations($pms,'EMAIL_IP','Probe@example.invalid',undef,undef,20); $self->check_reputations($pms,'DOMAIN','example.invalid',undef,'sig-a sig-b',20); $self->{checker}->finish; return 0; }
sub learn_message { my($self,$p)=@_; die 'label-dependent discovery' unless $p->{isspam} && $self->{conf}->{txrep_learn_penalty} == 20; return $self->check_senders_reputation({}); }
1;''',
            }
            for name, body in modules.items():
                path = root/'lib'/name; path.parent.mkdir(parents=True,exist_ok=True); path.write_text(body)
            cli = root/'fake-learn'
            cli.write_text(r'''
use strict; use warnings;
my $main=Mail::SpamAssassin->new({});
my $conf={use_txrep=>1,use_auto_welcomelist=>0,txrep_user2global_ratio=>0,txrep_welcomelist_out=>0,txrep_autolearn=>0,txrep_track_messages=>1,txrep_dilution_factor=>1,auto_welcomelist_distinguish_signed=>1,txrep_factory=>'Mail::SpamAssassin::SQLBasedAddrList',user_awl_dsn=>'DBI:SQLite:dbname=txrep.sqlite',user_awl_sql_table=>'txrep',user_awl_sql_override_username=>'mailove',txrep_weight_email_ip=>10,txrep_weight_domain=>2};
my $plugin=bless {conf=>$conf,main=>$main},'Mail::SpamAssassin::Plugin::TxRep';
my $p={isspam=>($ENV{LABEL}==1?1:0),msg=>{}};
$plugin->forget_message($p);
eval { $plugin->learn_message($p) }; # native dispatcher can catch exceptions
if ($ENV{REPEAT_HOOK}) { eval { $plugin->learn_message($p) }; }
print "Learned tokens from 1 message(s) (1 message(s) examined)\n";
exit($ENV{FORCE_BAD_EXIT}?4:0);
''')
            import os
            env=dict(os.environ,MAILOVE_TXREP_FINGERPRINTS='a'*64)
            cmd=['perl','-T','-I',str(root/'lib'),'-MDBI','-MDBD::SQLite','-e','my ($sql,$learning,$batch,$compiled,$txrep) = (1,1,0,0,1);\n'+code,'--',str(cli)]
            for label,previous in ((1,0),(2,0),(1,1),(2,1)):
                proc=subprocess.run(cmd,cwd=root,env=dict(env,LABEL=str(label),PREVIOUS_LABEL=str(previous)),capture_output=True,timeout=10)
                self.assertEqual(proc.returncode,0,proc.stderr)
                self.assertIn(b'MAILOVE_TXREP_COMMIT=1',proc.stderr)
                writes=(root/'tx-trace').read_text().splitlines()
                if previous == 0:
                    self.assertEqual(writes,['commit','a'*64+'|'+str(label),'a'*64+'|example.invalid|none|sig-a','a'*64+'|example.invalid|none|sig-b','a'*64+'|probe@example.invalid|none|'])
                elif previous == label:
                    self.assertEqual(writes,['commit'])
                else:
                    self.assertEqual(writes,['commit',str(label)+'|'+'a'*64])
            for flag in ('FAIL_INSERT','REPEAT_HOOK','FORCE_BAD_EXIT'):
                proc=subprocess.run(cmd,cwd=root,env=dict(env,LABEL='1',PREVIOUS_LABEL='0',**{flag:'1'}),capture_output=True,timeout=10)
                self.assertNotEqual(proc.returncode,0,proc.stderr)
                self.assertIn(b'MAILOVE_TXREP_FAILED',proc.stderr)
                self.assertEqual((root/'tx-trace').read_text(),'rollback')


if __name__ == '__main__':
    unittest.main()
