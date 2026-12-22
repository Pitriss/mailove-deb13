#!/usr/bin/env python3
"""Run the exact embedded SQLite queue schema and statements without Qt.

MailStore/storetest covers the actual C++ transaction and reopen paths. This
suite independently checks the SQL, including process-crash recovery semantics.
No production database, network, or external mail filters are used.
"""
import sqlite3
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from test_spam_batch_support import STORE, sql_in


def statements(start, end):
    return sql_in(STORE, start, end)


def sql(start, end, prefix):
    return next(s for s in statements(start, end) if s.startswith(prefix))


SCHEMA = statements('bool ensureSpamScanQueue(', '/// Rows a migration')
CREATE = statements('QString MailStore::createLocalSpamQueue(', 'QList<MessageListModel::Header> MailStore::pendingLocalSpamQueue(')
DELETE_JOB = next(s for s in CREATE if s.startswith('DELETE FROM spam_scan_jobs'))
INSERT_JOB = next(s for s in CREATE if s.startswith('INSERT INTO spam_scan_jobs'))
INSERT_ITEM = next(s for s in CREATE if s.startswith('INSERT OR IGNORE INTO spam_scan_items'))
STATUS = sql('QVariantMap MailStore::localSpamQueue(', 'QString MailStore::createLocalSpamQueue(', 'SELECT job_id')
PENDING = sql('QList<MessageListModel::Header> MailStore::pendingLocalSpamQueue(', 'bool MailStore::localSpamQueueItemPending(', 'SELECT i.uid')
FINISH = sql('bool MailStore::finishLocalSpamQueueItem(', 'bool MailStore::retryLocalSpamQueue(', 'UPDATE spam_scan_items')
RETRY = sql('bool MailStore::retryLocalSpamQueue(', 'bool MailStore::discardLocalSpamQueue(', 'UPDATE spam_scan_items')
DISCARD = sql('bool MailStore::discardLocalSpamQueue(', 'bool MailStore::invalidateLocalSpamQueue(', 'DELETE FROM spam_scan_jobs')
INVALIDATE = sql('bool MailStore::invalidateLocalSpamQueue(', 'void MailStore::resetLocalSpamVerdicts(', 'UPDATE spam_scan_jobs')
MOVE = statements('qint64 MailStore::appendLocalSpamQueueMove(', 'QList<MailStore::JournalOp> MailStore::journalOps(')
MOVE_CLAIM = next(s for s in MOVE if s.startswith('UPDATE spam_scan_items'))
MOVE_HIDE = next(s for s in MOVE if s.startswith('UPDATE messages'))
JOURNAL = sql('qint64 MailStore::appendJournalOp(', 'qint64 MailStore::appendLocalSpamQueueMove(', 'INSERT INTO journal')


POPULATE = next(s for s in CREATE if s.startswith('INSERT INTO spam_scan_items'))
PRIORITY = sql('bool MailStore::prioritizeLocalSpamQueue(', 'QString MailStore::createLocalSpamQueue(', 'UPDATE spam_scan_jobs')
LIST = sql('QVariantList MailStore::localSpamQueues(', 'bool MailStore::prioritizeLocalSpamQueue(', 'SELECT job_id')


class ScanQueueTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / 'mailove.db'
        self.db = sqlite3.connect(self.path)
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.execute('CREATE TABLE messages(folder TEXT NOT NULL,uid INTEGER NOT NULL,remote_id TEXT,soft_deleted INTEGER DEFAULT 0,seen INTEGER DEFAULT 0,spam_state INTEGER DEFAULT 0,PRIMARY KEY(folder,uid))')
        self.db.execute('CREATE TABLE journal(id INTEGER PRIMARY KEY AUTOINCREMENT,account,op,folder,remote_ids,uids,target,flags_add,flags_del,queued_at)')
        for statement in SCHEMA:
            if statement.startswith('CREATE '):
                self.db.execute(statement)
        # Calling the schema on every open is idempotent.
        for statement in SCHEMA:
            if statement.startswith('CREATE '):
                self.db.execute(statement)
        self.add_messages('a')
        self.add_messages('b')

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    @staticmethod
    def folder(account):
        return account + '\x1fInbox'

    def add_messages(self, account):
        with self.db:
            self.db.executemany('INSERT INTO messages(folder,uid,remote_id,seen) VALUES(?,?,?,?)',
                                [(self.folder(account), i, str(i), i % 2) for i in range(1, 6)])

    def create(self, account='a', job='job-a', unread=False, rows=range(1, 6)):
        with self.db:
            self.db.execute(DELETE_JOB, (account,'Inbox'))
            self.db.execute(INSERT_JOB, (account, job, 'Inbox', '{"enabled":true}', 0, int(unread), 0, 100, 1, '123'))
            for ordinal, uid in enumerate(rows):
                self.db.execute(INSERT_ITEM, (job, ordinal, self.folder(account), uid, str(uid), int(unread)))

    def status(self, account='a'):
        cursor = self.db.execute(LIST, (account,))
        row = cursor.fetchone()
        if row is None:
            return {}
        return dict(zip((x[0] for x in cursor.description), row))

    def check_counts(self, account='a'):
        st = self.status(account)
        if st:
            self.assertEqual(st['total'], sum(st[x] for x in ('pending','spam','ham','unsure','failed','skipped')))
            self.assertTrue(all(st[x] >= 0 for x in ('total','pending','spam','ham','unsure','failed','skipped','moves')))
            actual = dict(self.db.execute('SELECT outcome,count(*) FROM spam_scan_items WHERE job_id=? GROUP BY outcome', (st['job_id'],)))
            for x in ('pending','spam','ham','unsure','failed','skipped'):
                self.assertEqual(st[x], actual.get(x, 0))
            self.assertEqual(st['moves'], self.db.execute('SELECT coalesce(sum(moved),0) FROM spam_scan_items WHERE job_id=?', (st['job_id'],)).fetchone()[0])

    def finish(self, uid, outcome, account='a', job='job-a', remote=None):
        with self.db:
            return self.db.execute(FINISH, (outcome, job, uid, str(uid) if remote is None else remote, account, job)).rowcount

    def move(self, uid=2, account='a', job='job-a', unread=False):
        with self.db:
            if self.db.execute(MOVE_CLAIM, (job, uid, str(uid), self.folder(account), account, 'Inbox', job)).rowcount != 1:
                raise RuntimeError('claim failed')
            if self.db.execute(MOVE_HIDE, (self.folder(account), uid, str(uid), 4, int(unread))).rowcount != 1:
                raise RuntimeError('identity or flags changed')
            self.db.execute(JOURNAL, (account, 'move', 'Inbox', str(uid), str(uid), 'Spam', '', '', 101))

    def reopen(self):
        self.db.close()
        self.db = sqlite3.connect(self.path)

    def test_snapshot_and_account_isolation(self):
        self.create(rows=[1, 2, 2, 3, 99])
        self.create('b', 'job-b', unread=True)
        self.assertEqual(self.status()['total'], 3)
        self.assertEqual(self.status('b')['total'], 2)
        self.assertEqual(self.status()['imap_validity'], '123')
        self.assertEqual(self.finish(1, 'spam', 'b', 'job-a'), 0)
        self.assertEqual(self.finish(1, 'spam', remote='wrong'), 0)
        self.check_counts(); self.check_counts('b')

    def test_checkpoint_reopen_and_explicit_retry(self):
        self.create()
        self.assertEqual(self.finish(1, 'ham'), 1)
        self.assertEqual(self.finish(1, 'spam'), 0)
        self.assertEqual(self.finish(2, 'failed'), 1)
        self.reopen()
        self.assertEqual(list(self.db.execute(PENDING, ('a','job-a'))), [(3,'3'),(4,'4'),(5,'5')])
        with self.db:
            self.assertEqual(self.db.execute(RETRY, ('job-a','a','job-a')).rowcount, 1)
        self.assertEqual(self.status()['ham'], 1)
        self.assertEqual(self.status()['pending'], 4)
        self.check_counts()

    def reserve(self, folder, job, unread=0):
        self.db.execute(INSERT_JOB, ('a', job, folder, '{}', 0, unread, 0, 100, 1, '123'))

    def test_priority_fifo_and_independent_discard(self):
        self.create()
        with self.db:
            self.reserve('Archive', 'archive')
            self.reserve('Another', 'another')
            self.assertEqual(self.db.execute(PRIORITY, (1, 'b', 'archive')).rowcount, 0)
            self.db.execute(PRIORITY, (1, 'a', 'archive'))
            self.db.execute(PRIORITY, (-1, 'a', 'job-a'))
        def order():
            return [r[0] for r in self.db.execute(LIST, ('a',))]
        self.assertEqual(order(), ['archive','another','job-a'])
        self.assertIsNone(self.db.execute(STATUS, ('b','archive')).fetchone())
        self.assertEqual(self.db.execute(STATUS, ('a','archive')).fetchone()[1], 'Archive')
        self.db.execute(PRIORITY, (1, 'a', 'job-a'))
        self.assertEqual(order(), ['job-a','archive','another'])
        self.db.execute(DISCARD, ('a','archive','archive'))
        self.assertEqual(order(), ['job-a','another'])
        self.check_counts()

    def test_worker_unread_snapshot_and_reopen(self):
        with self.db:
            self.reserve('Inbox', 'job-a', 1)
        args = (self.folder('a'), 'a', 'Inbox', 'job-a')
        worker = sqlite3.connect(self.path)
        try:
            with worker:
                self.assertEqual(worker.execute(POPULATE, args).rowcount, 2)
                self.assertEqual(worker.execute(POPULATE, args).rowcount, 0)
        finally:
            worker.close()
        self.assertEqual(list(self.db.execute(PENDING, ('a','job-a'))), [(2,'2'),(4,'4')])
        self.check_counts()

    def test_cancel_or_invalidate_before_snapshot(self):
        args = (self.folder('a'), 'a', 'Inbox', 'job-a')
        self.reserve('Inbox', 'job-a')
        self.db.execute(INVALIDATE, ('a','Inbox'))
        self.assertEqual(self.db.execute(POPULATE, args).rowcount, 0)
        self.db.execute(DISCARD, ('a','job-a','job-a'))
        self.reserve('Inbox', 'replacement')
        self.assertEqual(self.db.execute(POPULATE, args).rowcount, 0)
        self.db.execute(next(s for s in SCHEMA if s.startswith('DELETE FROM spam_scan_jobs WHERE total=0')))
        self.assertEqual(self.status(), {})

    def test_upgrade_7a_with_completed_and_failed_items(self):
        create = next(s for s in SCHEMA if s.startswith('CREATE TABLE IF NOT EXISTS spam_scan_jobs'))
        legacy = create.split(',priority INTEGER')[0].replace('account TEXT NOT NULL', 'account TEXT PRIMARY KEY NOT NULL') + ')'
        with self.db:
            self.db.execute('DROP TABLE spam_scan_jobs')
            self.db.execute(legacy)
            for statement in SCHEMA:
                if statement.startswith('CREATE TRIGGER'):
                    self.db.execute(statement)
        self.create()
        self.finish(1, 'ham')
        self.finish(2, 'failed')
        with self.db:
            self.db.execute('BEGIN')
            for statement in SCHEMA:
                self.db.execute(statement)
        self.assertEqual(self.status()['priority'], 0)
        self.assertEqual(self.status()['failed'], 1)
        self.assertEqual(self.status()['pending'], 3)
        self.assertEqual(self.status()['imap_validity'], '123')
        self.finish(3, 'spam')
        self.check_counts()
        self.reserve('Archive', 'archive')
        self.db.execute(DISCARD, ('a','job-a','job-a'))
        self.assertEqual(self.status()['job_id'], 'archive')
        self.assertEqual(self.db.execute('SELECT count(*) FROM spam_scan_items').fetchone()[0], 0)

    def test_replace_unfinished_is_forbidden(self):
        self.create()
        with self.assertRaises(sqlite3.IntegrityError):
            self.create(job='new')
        self.assertEqual(self.status()['job_id'], 'job-a')
        for uid in range(1, 6):
            self.finish(uid, 'ham')
        self.create(job='new', rows=[1])
        self.assertEqual(self.status()['job_id'], 'new')
        self.assertEqual(self.db.execute('SELECT count(*) FROM spam_scan_items').fetchone()[0], 1)
        self.check_counts()

    def test_delete_and_reuse_opaque_rekey(self):
        self.create(); self.create('b','job-b')
        self.finish(1,'failed')
        with self.db:
            self.db.execute('DELETE FROM messages WHERE folder=? AND uid=1', (self.folder('a'),))
            self.db.execute('INSERT INTO messages(folder,uid,remote_id) VALUES(?,?,?)', (self.folder('a'),1,'1'))
            self.db.execute('UPDATE messages SET remote_id=? WHERE folder=? AND uid=2', ('other',self.folder('a')))
            # Filling the legacy fallback with its equivalent UID is not a rekey.
            self.db.execute('UPDATE messages SET remote_id=NULL WHERE folder=? AND uid=3', (self.folder('a'),))
            self.db.execute('UPDATE messages SET remote_id=? WHERE folder=? AND uid=3', ('3',self.folder('a')))
        self.assertEqual(self.status()['skipped'], 2)
        self.assertEqual(self.status()['failed'], 0)
        self.assertEqual(self.status('b')['pending'], 5)
        self.assertEqual(list(self.db.execute(PENDING, ('a','job-a'))), [(3,'3'),(4,'4'),(5,'5')])
        self.check_counts(); self.check_counts('b')

    def test_atomic_move_and_no_duplicate_after_reopen(self):
        self.create()
        self.db.execute("CREATE TRIGGER reject_move BEFORE INSERT ON journal BEGIN SELECT RAISE(ABORT,'test failure'); END")
        with self.assertRaises(sqlite3.IntegrityError):
            self.move()
        self.assertEqual(self.status()['pending'], 5)
        self.assertEqual(self.status()['moves'], 0)
        self.assertEqual(self.db.execute('SELECT soft_deleted FROM messages WHERE folder=? AND uid=2',(self.folder('a'),)).fetchone()[0],0)
        self.db.execute('DROP TRIGGER reject_move')
        self.move()
        self.reopen()
        self.assertEqual(self.status()['moves'],1)
        self.assertEqual(self.status()['spam'],1)
        self.assertEqual(self.status()['pending'],4)
        with self.assertRaises(RuntimeError):
            self.move()
        self.assertEqual(self.db.execute('SELECT count(*) FROM journal').fetchone()[0],1)
        self.check_counts()

    def test_abrupt_exit_before_and_after_atomic_commit(self):
        self.create()
        operations = [
            (MOVE_CLAIM, ('job-a',2,'2',self.folder('a'),'a','Inbox','job-a')),
            (MOVE_HIDE, (self.folder('a'),2,'2',4,0)),
            (JOURNAL, ('a','move','Inbox','2','2','Spam','','',101)),
        ]
        child = """import json,os,sqlite3,sys
c=sqlite3.connect(sys.argv[1])
c.execute('BEGIN IMMEDIATE')
for sql,args in json.loads(sys.argv[2]):
    assert c.execute(sql,args).rowcount == 1
if sys.argv[3] == 'commit':
    c.commit()
os._exit(23)
"""
        for mode, expected in [('rollback',0),('commit',1)]:
            self.db.close()
            run = subprocess.run([sys.executable,'-c',child,str(self.path),json.dumps(operations),mode],
                                 capture_output=True, timeout=10)
            self.db = sqlite3.connect(self.path)
            self.assertEqual(run.returncode,23,run.stderr.decode())
            self.assertEqual(self.status()['moves'],expected)
            self.assertEqual(self.status()['pending'],5-expected)
            self.assertEqual(self.db.execute('SELECT count(*) FROM journal').fetchone()[0],expected)
            self.assertEqual(self.db.execute('SELECT soft_deleted FROM messages WHERE folder=? AND uid=2',(self.folder('a'),)).fetchone()[0],expected)
            self.check_counts()

    def test_manual_ham_unread_and_hidden_guards(self):
        self.create()
        with self.db:
            self.db.execute('UPDATE messages SET spam_state=4 WHERE folder=? AND uid=2',(self.folder('a'),))
            self.db.execute('UPDATE messages SET soft_deleted=1 WHERE folder=? AND uid=4',(self.folder('a'),))
        for uid, unread in [(2,False),(1,True),(4,False)]:
            with self.assertRaises(RuntimeError):
                self.move(uid, unread=unread)
        self.assertEqual(self.status()['pending'],5)
        self.assertEqual(self.db.execute('SELECT count(*) FROM journal').fetchone()[0],0)
        self.check_counts()

    def test_invalidated_queue_and_discard_preserve_journal(self):
        self.create(); self.create('b','job-b')
        self.move()
        with self.db:
            self.db.execute(INVALIDATE, ('a','Inbox'))
        self.assertEqual(self.status()['invalidated'],1)
        self.assertEqual(list(self.db.execute(PENDING, ('a','job-a'))),[])
        self.assertEqual(self.finish(3,'spam'),0)
        with self.assertRaises(RuntimeError):
            self.move(4)
        with self.db:
            self.db.execute(DISCARD, ('a','wrong','wrong'))
        self.assertEqual(self.status()['job_id'],'job-a')
        with self.db:
            self.db.execute(DISCARD, ('a','job-a','job-a'))
        self.assertEqual(self.status(),{})
        self.assertEqual(self.db.execute('SELECT count(*) FROM journal').fetchone()[0],1)
        self.assertEqual(self.status('b')['pending'],5)
        self.check_counts('b')


if __name__ == '__main__':
    unittest.main()
