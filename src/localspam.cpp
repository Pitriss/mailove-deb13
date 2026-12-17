// SPDX-License-Identifier: LGPL-3.0-or-later
#include "localspam.h"
#include "localspamledger.h"

#include <QCryptographicHash>
#include <QDateTime>
#ifdef MAILOVE_LOCALSPAM_TEST_DIAGNOSTICS
#include <QDebug>
#endif
#include <QElapsedTimer>
#include <QJsonDocument>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QLockFile>
#include <QProcess>
#include <QProcessEnvironment>
#include <QRegularExpression>
#include <QSaveFile>
#include <QSettings>
#include <QStandardPaths>
#include <QSqlDatabase>
#include <QSqlError>
#include <QSqlQuery>
#include <QTemporaryDir>
#include <QTimer>
#include <QtEndian>
#include <QUuid>
#include <cmath>
#include <memory>
#include <utility>

namespace {
QString hash(const QByteArray &data)
{
    return QString::fromLatin1(QCryptographicHash::hash(data, QCryptographicHash::Sha256).toHex());
}
QString root()
{
    // GenericDataLocation makes this stable regardless of application display name.
    return QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation)
        + QStringLiteral("/mailove/antispam");
}
bool privateDir(const QString &path)
{
    if (QFileInfo(path).isSymLink() || !QDir().mkpath(path)) return false;
    return QFile::setPermissions(path, QFileDevice::ReadOwner | QFileDevice::WriteOwner
                                        | QFileDevice::ExeOwner);
}
bool ensureDirs(const QString &account, const QString &engine = {})
{
    return privateDir(root()) && privateDir(LocalSpam::directory(account))
        && (engine.isEmpty() || privateDir(LocalSpam::directory(account, engine)));
}
QString configFile(const QString &account) { return LocalSpam::directory(account) + "/settings.ini"; }
QString debugSettingsFile(const QString &account) { return LocalSpam::directory(account) + "/debug.ini"; }
bool regularOrAbsent(const QString &path)
{
    const QFileInfo info(path);
    return !info.isSymLink() && (!info.exists() || info.isFile());
}
QString verdictName(LocalSpam::Verdict verdict)
{
    switch (verdict) {
    case LocalSpam::Verdict::Spam: return QStringLiteral("spam");
    case LocalSpam::Verdict::Ham: return QStringLiteral("ham");
    case LocalSpam::Verdict::Unsure: return QStringLiteral("unsure");
    case LocalSpam::Verdict::Learned: return QStringLiteral("learned");
    case LocalSpam::Verdict::Error: return QStringLiteral("error");
    }
    return QStringLiteral("error");
}
QString actionName(LocalSpam::Action action)
{
    switch (action) {
    case LocalSpam::Action::Spam: return QStringLiteral("learn_spam");
    case LocalSpam::Action::Ham: return QStringLiteral("learn_ham");
    case LocalSpam::Action::Scan: return QStringLiteral("scan");
    }
    return QStringLiteral("unknown");
}
QString executable(const QString &name) { return QStandardPaths::findExecutable(name); }
QString fixed(double d, int n) { return QString::number(d, 'f', n); }

// The offline migration publishes the entire native-sqlite directory only
// after verifying the exported and restored models. Its presence is a one-way
// switch: never fall back to the old, now potentially stale model.
bool nativeSqlite(const QString &dir)
{
    const QFileInfo info(dir + "/native-sqlite");
    const QFileInfo marker(dir + "/native-sqlite-v1");
    return info.exists() || info.isSymLink() || marker.exists() || marker.isSymLink();
}
QString modelDir(const QString &dir)
{
    return nativeSqlite(dir) ? dir + "/native-sqlite" : dir;
}
bool migrating(const QString &dir)
{
    const QFileInfo info(dir + "/native-sqlite-migration.lock");
    return info.exists() || info.isSymLink();
}
bool sqliteFile(const QString &path)
{
    const QFileInfo info(path);
    if (!info.isFile() || info.isSymLink()) return false;
    QFile f(path);
    return f.open(QIODevice::ReadOnly) && f.read(16) == QByteArray("SQLite format 3\0", 16);
}
// A fresh Bogofilter model is selected before its first native learning
// operation. Only that explicit empty state may temporarily lack a wordlist.
const QByteArray activeMarker = "backend=sqlite\n";
const QByteArray emptyBogoMarker = "backend=sqlite\nuntrained=1\n";
QByteArray nativeMarker(const QString &dir)
{
    const QFileInfo info(dir + "/native-sqlite-v1");
    if (!info.isFile() || info.isSymLink() || info.size() > 128) return {};
    QFile f(info.filePath());
    return f.open(QIODevice::ReadOnly) ? f.readAll() : QByteArray{};
}
bool writeNativeMarker(const QString &dir, const QByteArray &contents)
{
    const QString path = dir + "/native-sqlite-v1";
    if (!regularOrAbsent(path)) return false;
    QSaveFile f(path);
    return f.open(QIODevice::WriteOnly)
        && f.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner)
        && f.write(contents) == contents.size() && f.commit();
}
bool validNativeSqlite(const QString &dir, bool sa)
{
    if (!nativeSqlite(dir)) return true;
    const QString model = modelDir(dir);
    if (nativeMarker(dir) != activeMarker || !QFileInfo(model).isDir() || QFileInfo(model).isSymLink()) return false;
    return sqliteFile(model + (sa ? "/bayes.sqlite" : "/wordlist.db"));
}
bool emptyNativeBogo(const QString &dir)
{
    const QString model = modelDir(dir);
    return nativeMarker(dir) == emptyBogoMarker && QFileInfo(model).isDir()
        && !QFileInfo(model).isSymLink()
        && QDir(model).entryList(QDir::AllEntries | QDir::Hidden | QDir::System | QDir::NoDotAndDotDot).isEmpty();
}
bool hasLegacyModel(const QString &dir, bool sa)
{
    const QStringList names = sa ? QStringList{"bayes", "bayes_*", "bayes.sqlite*"}
        : QStringList{"wordlist.db*", "__db.*", "log.*"};
    return !QDir(dir).entryList(names, QDir::AllEntries | QDir::Hidden | QDir::System | QDir::NoDotAndDotDot).isEmpty();
}
#ifdef MAILOVE_LOCALSPAM_TEST_DIAGNOSTICS
bool legacyFixture = false;
#endif
// The driver probe runs asynchronously, once per application process.
// Installing a previously missing optional driver takes effect on restart.
enum class DriverStatus { Unknown, Missing, Available };
DriverStatus saSqliteDriver = DriverStatus::Unknown;
bool legacyFixtureRequested()
{
#ifdef MAILOVE_LOCALSPAM_TEST_DIAGNOSTICS
    return legacyFixture;
#else
    return false;
#endif
}
bool preferNewSqlite(bool sa)
{
    if (legacyFixtureRequested()) return false;
    return sa ? saSqliteDriver == DriverStatus::Available : !executable("bogofilter-sqlite").isEmpty();
}
bool createBayesSqlite(const QString &path)
{
    // Keep this native version-3 schema in sync with the offline converter.
    // Use a separate short-lived Qt connection, not the mailstore connection.
    static const char schema[] = R"SQL(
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
)SQL";
    const QString connection = "mailove-native-init-" + QUuid::createUuid().toString(QUuid::Id128);
    bool ok = false;
    {
        auto db = QSqlDatabase::addDatabase("QSQLITE", connection);
        db.setDatabaseName(path);
        if (db.open()) {
            QSqlQuery q(db);
            ok = q.exec("PRAGMA synchronous=FULL") && db.transaction();
            for (const auto &statement : QString::fromLatin1(schema).split(';', Qt::SkipEmptyParts)) {
                if (!ok) break;
                if (!statement.trimmed().isEmpty()) ok = q.exec(statement.trimmed());
            }
            q.finish();
            if (ok) ok = db.commit();
            if (!ok) db.rollback();
            if (ok) ok = q.exec("PRAGMA integrity_check") && q.next() && q.value(0).toString() == "ok";
        }
        db.close();
    }
    QSqlDatabase::removeDatabase(connection);
    return ok && QFile::setPermissions(path, QFileDevice::ReadOwner | QFileDevice::WriteOwner) && sqliteFile(path);
}
bool createNativeSqlite(const QString &dir, bool sa)
{
    if (nativeSqlite(dir) || migrating(dir) || hasLegacyModel(dir, sa)) return false;
    QTemporaryDir stage(dir + "/.native-init-XXXXXX");
    if (!stage.isValid()) return false;
    if (sa && !createBayesSqlite(stage.path() + "/bayes.sqlite")) return false;
    // Mark first, then rename the private staging directory. A crash between
    // the two refuses fallback; it can never reopen an older legacy model.
    return writeNativeMarker(dir, sa ? activeMarker : emptyBogoMarker)
        && QDir().rename(stage.path(), dir + "/native-sqlite");
}
// Manual evidence is separate from native scan observations. Each fingerprint
// has one confirmed class and immutable native identity keys; no learned mail
// body or accumulated manual reputation is stored. v6a has user_version=0.
bool txrepManualSchema(QSqlDatabase &db)
{
    QSqlQuery q(db);
    if (!q.exec("PRAGMA user_version") || !q.next()) return false;
    const int version = q.value(0).toInt();
    q.finish();
    if (!q.exec("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN "
                "('mailove_txrep_manual','mailove_txrep_manual_keys')") || !q.next()) return false;
    const int tables = q.value(0).toInt();
    q.finish();
    if (version == 1) return tables == 2;
    if (version != 0 || tables != 0 || !q.exec("PRAGMA synchronous=FULL") || !db.transaction()) return false;
    static const char schema[] = R"TXMANUAL(
CREATE TABLE mailove_txrep_manual(
 fingerprint TEXT PRIMARY KEY NOT NULL, label INTEGER NOT NULL CHECK(label IN (1,2)));
CREATE TABLE mailove_txrep_manual_keys(
 fingerprint TEXT NOT NULL REFERENCES mailove_txrep_manual(fingerprint) ON DELETE CASCADE,
 email TEXT NOT NULL, ip TEXT NOT NULL, signedby TEXT NOT NULL,
 PRIMARY KEY(fingerprint,email,ip,signedby));
CREATE INDEX idx_txrep_manual_identity ON mailove_txrep_manual_keys(email,signedby,ip,fingerprint);
PRAGMA user_version=1;
)TXMANUAL";
    bool ok = true;
    for (const auto &statement : QString::fromLatin1(schema).split(';', Qt::SkipEmptyParts)) {
        if (!statement.trimmed().isEmpty() && !q.exec(statement.trimmed())) { ok = false; break; }
    }
    q.finish();
    if (ok) ok = db.commit();
    if (!ok) db.rollback();
    return ok;
}

// The caller holds the private engine operation.lock. No Qt SQL connection
// survives an external process or a cache compaction.
bool txrepManualState(const QString &path, const QByteArray &key, int &label)
{
    const QString connection = "mailove-txrep-manual-" + QUuid::createUuid().toString(QUuid::Id128);
    bool ok = false;
    label = 0;
    {
        auto db = QSqlDatabase::addDatabase("QSQLITE", connection);
        db.setDatabaseName(path);
        if (db.open() && txrepManualSchema(db)) {
            QSqlQuery q(db);
            if (q.prepare("SELECT label FROM mailove_txrep_manual WHERE fingerprint=?")) {
                q.addBindValue(QString::fromLatin1(key));
                if (q.exec()) {
                    if (q.next()) label = q.value(0).toInt();
                    ok = !q.lastError().isValid() && label >= 0 && label <= 2;
                }
            }
        }
        db.close();
    }
    QSqlDatabase::removeDatabase(connection);
    return ok;
}

// A distinct per-account native reputation database. Never reopen an old
// reputation file as a fresh model after a missing/corrupt activation marker.
bool ensureTxRepSqlite(const QString &dir)
{
    const QString model = modelDir(dir);
    if (!nativeSqlite(dir) || !validNativeSqlite(dir, true)) return false;
    const QString path = model + "/txrep.sqlite";
    const QString marker = model + "/txrep.sqlite-v1";
    for (const auto &name : {path, marker, path + "-journal", path + "-wal", path + "-shm"})
        if (!regularOrAbsent(name)) return false;
    if (QFileInfo::exists(path) || QFileInfo::exists(marker)) {
        QFile f(marker);
        if (!sqliteFile(path) || !f.open(QIODevice::ReadOnly) || f.size() > 64
            || f.readAll() != "mailove-txrep-v1\n") return false;
        int unused = 0;
        return txrepManualState(path, QByteArray(), unused);
    }
    if (QFileInfo::exists(path + "-journal") || QFileInfo::exists(path + "-wal") || QFileInfo::exists(path + "-shm"))
        return false;
    QTemporaryDir stage(model + "/.txrep-init-XXXXXX");
    if (!stage.isValid()) return false;
    const QString staged = stage.filePath("txrep.sqlite");
    static const char schema[] = R"TXSQL(
CREATE TABLE txrep (
 username TEXT NOT NULL DEFAULT '', email TEXT NOT NULL DEFAULT '',
 ip TEXT NOT NULL DEFAULT '', msgcount INTEGER NOT NULL DEFAULT 0,
 totscore REAL NOT NULL DEFAULT 0, signedby TEXT NOT NULL DEFAULT '',
 last_hit TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 PRIMARY KEY(username,email,signedby,ip));
CREATE INDEX idx_txrep_last_hit ON txrep(last_hit);
CREATE TABLE mailove_txrep_seen(fingerprint TEXT PRIMARY KEY NOT NULL);
)TXSQL";
    const QString connection = "mailove-txrep-init-" + QUuid::createUuid().toString(QUuid::Id128);
    bool ok = false;
    {
        auto db = QSqlDatabase::addDatabase("QSQLITE", connection);
        db.setDatabaseName(staged);
        if (db.open()) {
            QSqlQuery q(db);
            ok = q.exec("PRAGMA synchronous=FULL") && db.transaction();
            for (const auto &statement : QString::fromLatin1(schema).split(';', Qt::SkipEmptyParts)) {
                if (!ok) break;
                if (!statement.trimmed().isEmpty()) ok = q.exec(statement.trimmed());
            }
            // Native SQLBasedAddrList uses last_hit to choose among signers.
            if (ok) ok = q.exec(QStringLiteral("CREATE TRIGGER mailove_txrep_last_hit AFTER UPDATE ON txrep "
                "FOR EACH ROW WHEN NEW.last_hit <= OLD.last_hit BEGIN UPDATE txrep SET last_hit=CURRENT_TIMESTAMP "
                "WHERE username=OLD.username AND email=OLD.email AND signedby=OLD.signedby AND ip=OLD.ip; END"));
            q.finish();
            if (ok) ok = db.commit();
            if (!ok) db.rollback();
            if (ok) ok = txrepManualSchema(db);
            if (ok) ok = q.exec("PRAGMA integrity_check") && q.next() && q.value(0).toString() == "ok";
        }
        db.close();
    }
    QSqlDatabase::removeDatabase(connection);
    if (!ok || !QFile::setPermissions(staged, QFileDevice::ReadOwner | QFileDevice::WriteOwner)
        || !sqliteFile(staged)) return false;
    QSaveFile f(marker);
    const QByteArray contents = "mailove-txrep-v1\n";
    // A crash between marker and rename fails closed on next startup.
    return f.open(QIODevice::WriteOnly) && f.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner)
        && f.write(contents) == contents.size() && f.commit() && QFile::rename(staged, path);
}

QString bogoProgram(const QString &dir)
{
    // Do not let Debian update-alternatives switch a migrated model back to
    // Berkeley DB. For unmigrated accounts keep the existing command, unless
    // we can identify the SQLite format directly.
    if (nativeSqlite(dir) || sqliteFile(dir + "/wordlist.db"))
        return executable("bogofilter-sqlite");
    QFile wordlist(dir + "/wordlist.db");
    if (QFileInfo(wordlist.fileName()).isSymLink()) return {};
    if (wordlist.open(QIODevice::ReadOnly)) {
        const auto header = wordlist.read(32);
        const auto magic = header.mid(12, 4).toHex();
        if (magic == "62310500" || magic == "00053162" || magic == "61150600" || magic == "00061561")
            return executable("bogofilter-bdb");
        if (header.startsWith("ToKyO CaBiNeT")) return executable("bogofilter-tokyocabinet");
    }
    const auto legacy = executable("bogofilter");
    return legacy.isEmpty() && !QFileInfo::exists(wordlist.fileName()) ? executable("bogofilter-sqlite") : legacy;
}


// Use the very same CLI configuration for single and batch scans. The nonce
// protects the result header from any existing X-Spam header in a message.
bool saArguments(const QString &dir, bool sqlite, bool learning, int wanted,
                 const LocalSpam::Config &c, const QString &nonce, QStringList &args, bool txrep)
{
    const QString prefs = dir + "/user_prefs";
    QSaveFile f(prefs);
    if (!regularOrAbsent(prefs) || !f.open(QIODevice::WriteOnly)
        || f.write("# Mailove isolated preferences\n") < 0 || !f.commit()
        || dir.contains('\n') || dir.contains('\r')) return false;
    args = {"--local", "--prefspath", prefs,
            "--cf", "use_bayes 1", "--cf", "bayes_auto_learn 0",
            "--cf", "use_auto_whitelist 0", "--cf", "use_auto_welcomelist 0",
            "--cf", QStringLiteral("use_txrep %1").arg(txrep ? 1 : 0)};
    if (sqlite) {
        args << "--cf" << "bayes_store_module Mail::SpamAssassin::BayesStore::SQL"
             << "--cf" << "bayes_sql_dsn DBI:SQLite:dbname=bayes.sqlite"
             << "--cf" << "bayes_sql_username mailove" << "--cf" << "bayes_sql_password none"
             << "--cf" << "bayes_sql_override_username mailove" << "--cf" << "bayes_auto_expire 0";
    } else {
        args << "--cf" << "bayes_store_module Mail::SpamAssassin::BayesStore::DBM"
             << "--cf" << ("bayes_path " + dir + "/bayes");
    }
    if (txrep) {
        // sa-learn has no --pre option; saRunner loads the plugin before
        // configuration parsing. Native TxRep learning hooks are replaced.
        if (!sqlite) return false;
        if (!learning) args << "--pre" << "loadplugin Mail::SpamAssassin::Plugin::TxRep";
        args << "--cf" << "txrep_factory Mail::SpamAssassin::SQLBasedAddrList"
             << "--cf" << "user_awl_dsn DBI:SQLite:dbname=txrep.sqlite"
             << "--cf" << "user_awl_sql_username mailove" << "--cf" << "user_awl_sql_password none"
             << "--cf" << "user_awl_sql_override_username mailove" << "--cf" << "user_awl_sql_table txrep"
             << "--cf" << "txrep_user2global_ratio 0" << "--cf" << "txrep_welcomelist_out 0"
             << "--cf" << "txrep_autolearn 0" << "--cf" << "txrep_track_messages 1"
             << "--cf" << "auto_welcomelist_distinguish_signed 1" << "--cf" << "txrep_dilution_factor 1"
             << "--cf" << ("txrep_factor " + fixed(c.txrepFactor / 100.0, 3))
             << "--cf" << "score TXREP 0.001";
        if (!learning) args << "--cf" << ("add_header all Mailove-TxRep " + nonce + " _MAILOVETXREPDELTA_");
    }
    if (learning) args << (wanted == 1 ? "--spam" : "--ham") << "--max-size" << "0";
    else {
        if (c.compiledRules) args << "--pre" << "tryplugin Mail::SpamAssassin::Plugin::Rule2XSBody";
        args << "--nocreate-prefs" << "--cf" << ("required_score " + fixed(LocalSpam::threshold(c,"spamassassin"), 2))
             << "--cf" << "report_safe 0" << "--cf" << ("add_header all Mailove-Result " + nonce + " _YESNO_ _SCORE_");
    }
    return true;
}

QString saRunner(bool sqlite, bool learning, bool batch, bool compiled, bool txrep)
{
    // Use fixed numeric flags, never interpolate paths or message contents.
    return QStringLiteral("my ($sql,$learning,$batch,$compiled,$txrep) = (%1,%2,%3,%4,%5);\n")
        .arg(int(sqlite)).arg(int(learning)).arg(int(batch)).arg(int(compiled)).arg(int(txrep))
        + QString::fromLatin1(R"PERL(
my $script = shift @ARGV;
($script) = $script =~ m{\A(/[^\0\r\n]+)\z} or die "Invalid tool path";
$0 = $script;
require Mail::SpamAssassin;
my $calls = 0;
my (@fingerprints, $current_fp, $current_index, %tx_completed, $tx_db, $tx_checker, $tx_failed, $tx_checked);
my ($manual_keys, $manual_overlay);
$tx_checked = 0;
if ($txrep) {
    die "Invalid TxRep execution mode" unless $sql && !($learning && $batch);
    @fingerprints = split /,/, ($ENV{MAILOVE_TXREP_FINGERPRINTS} || ''), -1;
    die "Invalid TxRep message identities" unless @fingerprints && @fingerprints <= 64;
    for (@fingerprints) {
        /\A([0-9a-f]{64})\z/ or die "Invalid TxRep fingerprint";
        $_ = $1; # fixed format, untainted; never a path
    }
    die "Invalid single TxRep request" if !$batch && @fingerprints != 1;
    require Mail::SpamAssassin::Plugin::TxRep;
    require Mail::SpamAssassin::SQLBasedAddrList;
}
{
    no warnings 'redefine';
    if ($sql) {
        require Mail::SpamAssassin::BayesStore::SQL;
        *Mail::SpamAssassin::BayesStore::SQL::_token_select_string = sub { 'CAST(token AS BLOB)' };
    }
    if (!$learning && eval { require Mail::SpamAssassin::Plugin::Rule2XSBody; 1 }) {
        my $setup = \&Mail::SpamAssassin::Plugin::Rule2XSBody::setup_test_set;
        my $fast = \&Mail::SpamAssassin::Plugin::Rule2XSBody::run_body_fast_scan;
        *Mail::SpamAssassin::Plugin::Rule2XSBody::setup_test_set = sub {
            return unless $compiled;
            return $setup->(@_);
        };
        *Mail::SpamAssassin::Plugin::Rule2XSBody::run_body_fast_scan = sub {
            my ($self, $p) = @_;
            if ($p->{ruletype} eq 'body') {
                my $pri = $p->{priority}; $pri =~ s/-/neg/g;
                my $conf = $p->{permsgstatus}->{conf};
                ++$calls if $conf->{zoom_ruletypes_available}->{"body_$pri"} && @{$p->{lines}};
            }
            return $fast->(@_);
        };
    }
    if ($txrep) {
        my $check = \&Mail::SpamAssassin::Plugin::TxRep::check_senders_reputation;
        my $reputations = \&Mail::SpamAssassin::Plugin::TxRep::check_reputations;
        my $new_checker = \&Mail::SpamAssassin::SQLBasedAddrList::new_checker;
        my $finish = \&Mail::SpamAssassin::SQLBasedAddrList::finish;
        my $get = \&Mail::SpamAssassin::SQLBasedAddrList::get_addr_entry;
        my $add = \&Mail::SpamAssassin::SQLBasedAddrList::add_score;
        my $config_ok = sub {
            my ($c) = @_;
            return $c->{use_txrep} && !$c->{use_auto_welcomelist} && !$c->{txrep_user2global_ratio}
                && !$c->{txrep_welcomelist_out} && !$c->{txrep_autolearn} && $c->{txrep_track_messages}
                && $c->{txrep_dilution_factor} == 1 && $c->{auto_welcomelist_distinguish_signed}
                && $c->{txrep_factory} eq 'Mail::SpamAssassin::SQLBasedAddrList';
        };
        if ($learning) {
            my $new = \&Mail::SpamAssassin::new;
            *Mail::SpamAssassin::new = sub {
                $_[1]->{pre_config_text} = "loadplugin Mail::SpamAssassin::Plugin::TxRep\n" . ($_[1]->{pre_config_text} || '');
                return $new->(@_);
            };
        }
        # Reuse the native checker/connection for one CLI invocation. All
        # observations in a batch commit together; kill/SQL failure rolls back.
        *Mail::SpamAssassin::SQLBasedAddrList::new_checker = sub {
            my ($factory, $main) = @_;
            my $c = $main->{conf};
            die "Unexpected TxRep SQL store" unless $c->{user_awl_dsn} eq 'DBI:SQLite:dbname=txrep.sqlite'
                && $c->{user_awl_sql_table} eq 'txrep' && $c->{user_awl_sql_override_username} eq 'mailove';
            return $tx_checker if $tx_checker;
            $tx_checker = $new_checker->(@_);
            die "Could not open private TxRep SQLite" unless $tx_checker && $tx_checker->{dbh};
            $tx_db = $tx_checker->{dbh};
            $tx_db->{RaiseError} = 1;
            $tx_db->{PrintError} = 0;
            $tx_db->sqlite_busy_timeout(3000);
            $tx_db->do('PRAGMA synchronous=FULL');
            $tx_db->do('PRAGMA foreign_keys=ON');
            $tx_db->begin_work;
            ($manual_overlay) = $tx_db->selectrow_array('SELECT EXISTS(SELECT 1 FROM mailove_txrep_manual_keys)');
            return $tx_checker;
        };
        *Mail::SpamAssassin::SQLBasedAddrList::finish = sub {
            return if $tx_checker && $_[0] == $tx_checker;
            return $finish->(@_);
        };
        # Overlay only the effective lookup, not the native observations.
        # Native SQL add_score writes its entry count, so restore the original
        # count/total/existence before the native write. The manual evidence is
        # computed from labels, never accumulated or subtracted arithmetically.
        *Mail::SpamAssassin::SQLBasedAddrList::get_addr_entry = sub {
            my ($self, $addr, $signer) = @_;
            my $entry = $get->(@_);
            return $entry unless $manual_overlay && !$learning && $self == $tx_checker
                && (!defined $signer || $signer ne 'mailove-sha256');
            my ($email,$ip) = $self->_unpack_addr($addr);
            return $entry unless defined $email && length $email && defined $ip;
            my @signers = defined $signer ? split(' ', lc $signer) : ();
            my $predicate = "k.signedby='' AND k.ip=?";
            my @values = ($email,$ip);
            if (@signers) {
                $predicate = 'k.signedby IN (' . join(',', ('?') x @signers) . ')';
                @values = ($email,@signers);
            }
            my ($n,$sum) = $tx_db->selectrow_array(
                'SELECT COUNT(*),COALESCE(SUM(CASE m.label WHEN 1 THEN 20 ELSE -20 END),0) '
                . 'FROM (SELECT DISTINCT k.fingerprint FROM mailove_txrep_manual_keys k '
                . 'WHERE k.email=? AND ' . $predicate . ') ids JOIN mailove_txrep_manual m '
                . 'ON m.fingerprint=ids.fingerprint',undef,@values);
            return $entry unless $n;
            $entry->{mailove_base} = [ @{$entry}{qw(msgcount totscore exists_p)} ];
            $entry->{msgcount} += $n;
            $entry->{totscore} += $sum;
            return $entry;
        };
        *Mail::SpamAssassin::SQLBasedAddrList::add_score = sub {
            my ($self,$entry,$score) = @_;
            return $add->(@_) unless $entry->{mailove_base};
            my $base = delete $entry->{mailove_base};
            my ($n,$sum) = ($entry->{msgcount}-$base->[0], $entry->{totscore}-$base->[1]);
            @{$entry}{qw(msgcount totscore exists_p)} = @$base;
            my $ret = $add->(@_);
            $entry->{mailove_base} = [ @{$entry}{qw(msgcount totscore exists_p)} ];
            $entry->{msgcount} += $n;
            $entry->{totscore} += $sum;
            return $ret;
        };
        *Mail::SpamAssassin::Plugin::TxRep::check_reputations = sub {
            if ($learning) {
                # Ask the native learner to enumerate its own sender identities,
                # but never let it modify reputation or MSG_ID history. Both
                # HAM and SPAM use the same metadata/identity extraction path.
                die "Unexpected reputation learning callback" unless $manual_keys;
                my ($self,$pms,$kind,$id,$ip,$signer) = @_;
                return undef if $kind eq 'MSG_ID';
                return 0 unless $self->{conf}->{'txrep_weight_'.lc($kind)};
                my $addr = $self->pack_addr($id,$ip);
                my ($email,$packed_ip) = $addr =~ /\A(.+)\|ip=(.+)\z/s;
                return 0 unless defined $email && length $email && defined $packed_ip;
                my @signers = defined $signer ? split(' ',lc $signer) : ();
                @signers = ('') unless @signers;
                for my $signedby (@signers) {
                    $manual_keys->{join("\0",$email,$packed_ip,$signedby)} = [$email,$packed_ip,$signedby];
                }
                return 0;
            }
            # Native MSG_ID uses sender-supplied Message-ID and date. Scope
            # deduplication to the exact complete-MIME fingerprint instead.
            my @args = @_;
            if ($args[2] eq 'MSG_ID') {
                $args[3] = 'mailove-sha256-' . $current_fp;
                $args[5] = 'mailove-sha256';
            }
            return $reputations->(@args);
        };
        *Mail::SpamAssassin::Plugin::TxRep::check_senders_reputation = sub {
            my ($self, $pms) = @_;
            if ($learning) {
                die "Unexpected TxRep identity collection" unless $manual_keys;
                return $check->(@_);
            }
            my $ret;
            my $ok = eval {
                my $c = $self->{conf};
                die "Unexpected TxRep configuration" unless defined $current_fp && defined $current_index
                    && !$tx_completed{$current_index} && $config_ok->($c);
                $self->open_storages();
                die "TxRep SQL storage unavailable" unless $tx_db;
                my ($seen) = $tx_db->selectrow_array('SELECT 1 FROM mailove_txrep_seen WHERE fingerprint=?', undef, $current_fp);
                my ($before_changes) = $tx_db->selectrow_array('SELECT total_changes()');
                my $before_score = $pms->{score} || 0;
                local $self->{msgid} = 'mailove-sha256-' . $current_fp;
                $ret = $check->(@_);
                my ($after_changes) = $tx_db->selectrow_array('SELECT total_changes()');
                die "Repeated TxRep scan attempted a reputation write" if $seen && $after_changes != $before_changes;
                $tx_db->do('INSERT INTO mailove_txrep_seen(fingerprint) VALUES(?)', undef, $current_fp) unless $seen;
                my $delta = ($pms->{score} || 0) - $before_score;
                $pms->set_tag('MAILOVETXREPDELTA', sprintf('%.6f', $delta));
                $tx_completed{$current_index} = 1;
                ++$tx_checked;
                1;
            };
            if (!$ok) { $tx_failed = 1; die "Mailove TxRep scan failed: $@"; }
            return $ret;
        };
        if ($learning) {
            my $learn = \&Mail::SpamAssassin::Plugin::TxRep::learn_message;
            # The Bayes learner keeps its existing behavior. Never call the
            # native TxRep forgetting/relearning implementation.
            *Mail::SpamAssassin::Plugin::TxRep::forget_message = sub { return 0; };
            *Mail::SpamAssassin::Plugin::TxRep::learn_message = sub {
                my ($self,$params) = @_;
                my $ok = eval {
                    die "Unexpected TxRep manual learning configuration" unless !$tx_checked
                        && $config_ok->($self->{conf}) && defined $params->{isspam} && $params->{msg};
                    $self->open_storages();
                    die "TxRep SQL storage unavailable" unless $tx_db;
                    my $fp = $fingerprints[0];
                    my $label = $params->{isspam} ? 1 : 2;
                    my ($previous) = $tx_db->selectrow_array(
                        'SELECT label FROM mailove_txrep_manual WHERE fingerprint=?',undef,$fp);
                    if (defined $previous) {
                        die "Invalid reputation label" unless $previous == 1 || $previous == 2;
                        if ($previous != $label) {
                            $tx_db->do('UPDATE mailove_txrep_manual SET label=? WHERE fingerprint=?',undef,$label,$fp);
                        }
                    } else {
                        $manual_keys = {};
                        # Native metadata extraction can depend on the sign
                        # of its training score. Always collect with +20,
                        # irrespective of the user's eventual class.
                        my %capture = (%$params, isspam => 1);
                        local $self->{conf}->{txrep_learn_penalty} = 20;
                        $learn->($self,\%capture);
                        $tx_db->do('INSERT INTO mailove_txrep_manual(fingerprint,label) VALUES(?,?)',undef,$fp,$label);
                        for my $key (sort keys %$manual_keys) {
                            $tx_db->do('INSERT INTO mailove_txrep_manual_keys(fingerprint,email,ip,signedby) VALUES(?,?,?,?)',
                                undef,$fp,@{$manual_keys->{$key}});
                        }
                        $manual_keys = undef;
                    }
                    ++$tx_checked;
                    1;
                };
                $manual_keys = undef;
                if (!$ok) { $tx_failed = 1; die "Mailove TxRep manual learning failed: $@"; }
                # Do not claim that Bayes learned new tokens just because a
                # reputation label was saved; sa-learn counts Bayes normally.
                return 0;
            };
        }
    }
    if ($batch || ($txrep && !$learning)) {
        require Mail::SpamAssassin::ArchiveIterator;
        my $set = \&Mail::SpamAssassin::ArchiveIterator::set_functions;
        *Mail::SpamAssassin::ArchiveIterator::set_functions = sub {
            my ($iter, $wanted, $result) = @_;
            return $set->($iter, sub {
                my ($id) = $_[1] =~ m{(?:^|/)msg-([0-9]{8})\.eml\z};
                die "Unknown batch input" if $batch && !defined $id;
                if ($txrep) {
                    my $index = $batch ? 0+$id-1 : 0;
                    die "Unknown TxRep input" if $index < 0 || $index >= @fingerprints;
                    $current_index = $index;
                    $current_fp = $fingerprints[$index];
                }
                return $wanted->(@_) unless $batch;
                my $before = $calls;
                my ($ret, $output);
                $output = '';
                {
                    open my $capture, '>:raw', \$output or die "Capture failed";
                    local *STDOUT = $capture;
                    $ret = $wanted->(@_);
                    close $capture or die "Capture close failed";
                }
                my $header = substr($output, 0, 256*1024);
                $header = '' unless $header =~ s/\r?\n\r?\n.*\z/\n\n/s;
                utf8::downgrade($header, 1) or die "Unexpected wide header";
                print STDOUT pack('NNN', 0+$id, $calls-$before, length($header)), $header
                    or die "Batch output failed";
                return $ret;
            }, $result);
        };
    }
}
END {
    my $exit_status = $?;
    if ($txrep) {
        my $ok = !$exit_status && !$tx_failed && $tx_db && $tx_checked == @fingerprints;
        if ($tx_db) {
            my $done = eval {
                if ($ok) { $tx_db->commit; } else { $tx_db->rollback; }
                $tx_db->disconnect;
                1;
            };
            $ok &&= $done;
        }
        if ($ok) { print STDERR "\nMAILOVE_TXREP_COMMIT=$tx_checked\n"; }
        else { print STDERR "\nMAILOVE_TXREP_FAILED\n"; $? = 1; }
    }
    print STDERR "\nMAILOVE_XS_CALLS=$calls\n" unless $learning || $batch;
}
if ($batch) { binmode STDOUT, ':raw' or die "Binary output failed"; $| = 1; }
$! = 0;
my $result = do $script;
die $@ if $@;
die "Could not run SpamAssassin tool: $!" unless defined $result;
exit 0;
)PERL");
}

void wrapSa(QString &program, QStringList &args, bool sqlite, bool learning, bool batch, bool compiled, bool txrep = false)
{
    args.prepend(program);
    args.prepend(QStringLiteral("--"));
    args.prepend(saRunner(sqlite, learning, batch, compiled, txrep));
    args.prepend(QStringLiteral("-e"));
    if (sqlite) {
        args.prepend(QStringLiteral("-MDBD::SQLite"));
        args.prepend(QStringLiteral("-MDBI"));
    }
    args.prepend(QStringLiteral("-T"));
    program = executable("perl");
}

bool saSqlError(const QByteArray &errors, bool overflow)
{
    const auto lower = errors.toLower();
    return overflow || lower.contains("dbd::sqlite") || lower.contains("dbi connect")
        || lower.contains("bayes: sql") || lower.contains("bayesstore::sql")
        || lower.contains("database is locked") || lower.contains("no such table")
        || (lower.contains("bayes:") && (lower.contains("failed") || lower.contains("unable to")
            || lower.contains("cannot") || lower.contains("not available")));
}

LocalSpam::Result parseSaHeader(QByteArray header, const QString &nonce, int txrepFactor = -1)
{
    using V = LocalSpam::Verdict;
    header.replace("\r\n", "\n");
    const qsizetype split = header.indexOf("\n\n");
    if (split >= 0) header.truncate(split);
    const QString unfolded = QString::fromLatin1(header).replace(QRegularExpression("\\n[ \\t]+"), " ");
    const QRegularExpression re("(?:^|\\n)X-Spam-Mailove-Result:[ \\t]*" + nonce
        + "[ \\t]+(Yes|No)[ \\t]+([-+]?(?:[0-9]+(?:\\.[0-9]*)?|\\.[0-9]+))[ \\t]*(?:\\n|$)",
        QRegularExpression::CaseInsensitiveOption);
    const auto m = re.match(unfolded);
    bool ok = false;
    const double score = m.captured(2).toDouble(&ok);
    if (!m.hasMatch() || !ok || !std::isfinite(score))
        return {V::Error, QObject::tr("SpamAssassin did not return a valid result header")};
    LocalSpam::Result r{m.captured(1).compare("Yes", Qt::CaseInsensitive) == 0 ? V::Spam : V::Ham,
                        QObject::tr("Score %1").arg(fixed(score, 2)), score};
    if (txrepFactor >= 0) {
        const QRegularExpression tx(QStringLiteral("(?:^|\\n)X-Spam-Mailove-TxRep:[ \\t]*") + nonce
            + QStringLiteral("[ \\t]+([-+]?[0-9]+(?:\\.[0-9]+)?)[ \\t]*(?:\\n|$)"),
            QRegularExpression::CaseInsensitiveOption);
        const auto match = tx.match(unfolded);
        bool valid = false;
        const double delta = match.captured(1).toDouble(&valid);
        if (!match.hasMatch() || !valid || !std::isfinite(delta))
            return {V::Error, QObject::tr("SpamAssassin did not return a valid TxRep adjustment")};
        r.txrepFactor = txrepFactor;
        r.txrepDelta = delta;
        r.detail += QObject::tr(" (TxRep %1; historical reputation score)").arg((delta >= 0 ? "+" : "") + fixed(delta, 3));
    }
    return r;
}

bool txrepCommitted(const QByteArray &errors, int count)
{
    if (errors.contains("MAILOVE_TXREP_FAILED") || errors.toLower().contains("plugin: eval failed")) return false;
    const QRegularExpression re(QStringLiteral("(?:^|\\n)MAILOVE_TXREP_COMMIT=([0-9]+)(?:\\n|$)"));
    auto matches = re.globalMatch(QString::fromLatin1(errors));
    if (!matches.hasNext() || matches.next().captured(1).toInt() != count) return false;
    return !matches.hasNext();
}

void scanIdentity(LocalSpam::Result &r, const LocalSpamLedger::Source &source, int prior)
{
    r.rawVerdict = verdictName(r.verdict);
    r.modelGeneration = source.generation;
    r.modelRevision = source.revision;
    if (r.verdict != LocalSpam::Verdict::Error && prior > 0) {
        r.verdict = prior == 1 ? LocalSpam::Verdict::Spam : LocalSpam::Verdict::Ham;
        r.manuallyLearned = true;
        r.detail += prior == 1 ? QObject::tr(" (manually learned as spam)") : QObject::tr(" (manually learned as ham)");
    }
}

}

LocalSpam::LocalSpam(QObject *parent) : QObject(parent) {}
LocalSpam::~LocalSpam() { stop(); }

#ifdef MAILOVE_LOCALSPAM_TEST_DIAGNOSTICS
void LocalSpam::useLegacyFixtureForTests(bool enabled) { legacyFixture = enabled; }
#endif

void LocalSpam::stop()
{
    m_stopping = true;
    m_jobs.clear();
    // Do not call any completion handler while MailClient is being destroyed.
    for (auto *process : findChildren<QProcess *>(QString(), Qt::FindDirectChildrenOnly)) {
        process->disconnect();
        if (process->state() != QProcess::NotRunning) {
            process->kill();
            process->waitForFinished(1000);
        }
        delete process;
    }
    m_bytes = 0;
    m_running = false;
}

QVariantMap LocalSpam::Config::toMap() const
{
    return {{"enabled", enabled}, {"engines", engines}, {"intensities", intensities},
            {"combination", combination}, {"quorum", quorum}, {"folder", folder},
            {"autoMove", autoMove}, {"learn", learn}, {"retention", retention},
            {"compiledRules", compiledRules}, {"batchSize", batchSize}, {"batchMiB", batchMiB},
            {"txrep", txrep}, {"txrepFactor", txrepFactor}};
}

LocalSpam::Config LocalSpam::Config::fromMap(const QVariantMap &m)
{
    Config c;
    c.enabled = m.value("enabled", false).toBool();
    const QString legacy = m.value("engine", "spamassassin").toString();
    const QStringList selected = m.contains("engines") ? m.value("engines").toStringList()
                                                       : QStringList{legacy};
    c.engines.clear();
    const auto intensities = m.value("intensities").toMap();
    for (const QString &engine : supportedEngines()) {
        if (selected.contains(engine)) c.engines.append(engine);
        c.intensities[engine] = qBound(0, intensities.value(engine,
            engine == legacy ? m.value("intensity", 50) : QVariant(50)).toInt(), 100);
    }
    // v2 stored a boolean; retain its meaning when upgrading that account.
    c.combination = m.value("combination", m.value("requireAll", false).toBool()
                            ? QStringLiteral("all") : QStringLiteral("any")).toString();
    if (c.combination != "any" && c.combination != "quorum" && c.combination != "all")
        c.combination = QStringLiteral("all"); // malformed policy: conservative, never Any
    bool quorumOk = false;
    const int votes = m.value("quorum", 1).toInt(&quorumOk);
    const int maximum = qMax(1, int(c.engines.size()));
    c.quorum = quorumOk ? qBound(1, votes, maximum) : maximum;
    c.folder = m.value("folder").toString();
    c.autoMove = m.value("autoMove", true).toBool();
    c.learn = m.value("learn", true).toBool();
    c.retention = qBound(0, m.value("retention", 0).toInt(), 3650);
    c.compiledRules = m.value("compiledRules", true).toBool();
    c.batchSize = qBound(1, m.value("batchSize", 50).toInt(), 64);
    c.batchMiB = qBound(10, m.value("batchMiB", 32).toInt(), 64);
    c.txrep = m.value("txrep", false).toBool();
    c.txrepFactor = qBound(0, m.value("txrepFactor", 25).toInt(), 100);
    return c;
}

int LocalSpam::Config::requiredVotes() const
{
    const int count = int(engines.size());
    if (count == 0) return 0;
    if (combination == "any") return 1;
    if (combination == "quorum") return qBound(1, quorum, count);
    // All, or an unknown policy from a caller constructing a Config directly.
    return count;
}

QString LocalSpam::directory(const QString &account, const QString &engine)
{
    const QString base = root() + '/' + hash(account.toUtf8());
    // Only supported IDs ever become path components.
    return supportedEngines().contains(engine) ? base + '/' + engine : base;
}

LocalSpam::Config LocalSpam::config(const QString &account)
{
    if (account.isEmpty() || !QFileInfo::exists(configFile(account))) return {};
    QSettings s(configFile(account), QSettings::IniFormat);
    QVariantMap map;
    for (const QString &key : s.allKeys()) map.insert(key, s.value(key));
    const auto c = Config::fromMap(map);
    const QStringList saved = map.contains("engines") ? map.value("engines").toStringList()
                                                      : QStringList{map.value("engine").toString()};
    bool invalid = false;
    for (const QString &engine : saved) if (!supportedEngines().contains(engine)) invalid = true;
    if (s.status() != QSettings::NoError || !map.contains("enabled") || invalid
        || (c.enabled && c.engines.isEmpty())) {
        // A corrupt saved policy must not restore native automatic deletion.
        Config safe;
        safe.enabled = true;
        safe.engines.clear();
        safe.autoMove = false;
        safe.learn = false;
        return safe;
    }
    return c;
}

bool LocalSpam::saveConfig(const QString &account, const Config &c)
{
    if (account.isEmpty() || !ensureDirs(account)) return false;
    QSettings s(configFile(account), QSettings::IniFormat);
    const auto map = c.toMap();
    // Remove legacy single-engine and v2 boolean fields when saving.
    s.remove("engine");
    s.remove("intensity");
    s.remove("requireAll");
    for (auto i = map.constBegin(); i != map.constEnd(); ++i) s.setValue(i.key(), i.value());
    s.sync();
    return s.status() == QSettings::NoError;
}

bool LocalSpam::available(const QString &engine)
{
    if (engine == "spamassassin") return !executable("spamassassin").isEmpty() && !executable("sa-learn").isEmpty();
    if (engine == "bogofilter") return !executable("bogofilter").isEmpty() || !executable("bogofilter-sqlite").isEmpty();
    return false;
}

QStringList LocalSpam::supportedEngines()
{
    return {QStringLiteral("spamassassin"), QStringLiteral("bogofilter")};
}

QString LocalSpam::engineName(const QString &engine)
{
    if (engine == "spamassassin") return QStringLiteral("SpamAssassin");
    if (engine == "bogofilter") return QStringLiteral("Bogofilter");
    return engine;
}

bool LocalSpam::anyAvailable(const Config &c)
{
    for (const QString &engine : c.engines) if (available(engine)) return true;
    return false;
}

bool LocalSpam::allAvailable(const Config &c)
{
    if (c.engines.isEmpty()) return false;
    for (const QString &engine : c.engines) if (!available(engine)) return false;
    return true;
}

QVariantMap LocalSpam::availability()
{
    QVariantMap out;
    for (const QString &engine : supportedEngines()) out.insert(engine, available(engine));
    return out;
}

QVariantMap LocalSpam::statistics(const QString &account, const QString &engine)
{
    if (!supportedEngines().contains(engine)) return {{"available", false}};
    return LocalSpamLedger::statistics(account, engine, directory(account, engine));
}

double LocalSpam::threshold(const Config &c, const QString &engine)
{
    const double t = qBound(0, c.intensities.value(engine, 50).toInt(), 100) / 100.0;
    // 0 / 50 / 100 -> 10 / 5 / 1 for SA; 0.999 / 0.99 / 0.55 for bogo.
    if (engine == "bogofilter") return t <= .5 ? .999 - .018 * t : .99 - .88 * (t - .5);
    return t <= .5 ? 10.0 - 10.0 * t : 5.0 - 8.0 * (t - .5);
}

QByteArray LocalSpam::fingerprint(const QByteArray &raw)
{
    return LocalSpamFingerprint::of(raw);
}

bool LocalSpam::recalculate(const QString &account, const Config &c, const QByteArray &fingerprint,
                            const QVariantMap &stored, Result &result)
{
    result = {};
    if (!c.enabled || c.engines.isEmpty() || account.isEmpty() || fingerprint.isEmpty()) return false;
    Result projected;
    QStringList details;
    int spam = 0, ham = 0, manualHam = 0, manualSpam = 0;
    for (const QString &engine : c.engines) {
        if (!supportedEngines().contains(engine) || !available(engine)) return false;
        auto item = stored.value(engine).toMap();
        // Reputation evolves on scans as well as manual learning. Never
        // project a TxRep-influenced score, nor substitute an older non-TxRep
        // measurement while reputation is enabled. A real scan is required.
        if (engine == "spamassassin" && (c.txrep || item.contains("txrep_factor"))) return false;
        bool scoreOk = false, cutoffOk = false, revisionOk = false;
        const double score = item.value("score").toDouble(&scoreOk);
        const double oldCutoff = item.value("threshold").toDouble(&cutoffOk);
        const qint64 revision = item.value("model_revision").toLongLong(&revisionOk);
        const QString raw = item.value("raw_verdict").toString();
        const QString generation = item.value("model_generation").toString();
        if (!scoreOk || !cutoffOk || !revisionOk || revision < 0 || generation.isEmpty()
            || !std::isfinite(score) || !std::isfinite(oldCutoff)
            || (raw != "spam" && raw != "ham" && raw != "unsure")
            || !item.contains("scanned_at") || item.value("scanned_at").toLongLong() <= 0) return false;
        const QString dir = directory(account, engine);
        if (!QFileInfo(dir).isDir() || QFileInfo(dir).isSymLink()) return false;
        QLockFile lock(dir + "/operation.lock");
        lock.setStaleLockTime(0);
        if (!lock.tryLock(0) || migrating(dir)) return false;
        if (!validNativeSqlite(dir, engine == "spamassassin")) return false;
        if (engine == "bogofilter" && bogoProgram(dir).isEmpty()) return false;
        LocalSpamLedger::Source source;
        int prior = 0;
        if (!LocalSpamLedger::currentSource(account, engine, dir, source)
            || source.generation != generation || source.revision != revision
            || !LocalSpamLedger::lookup(account, engine, fingerprint, prior) || prior == -1) return false;
        const bool bogo = engine == "bogofilter";
        if (bogo && (!QFileInfo(modelDir(dir) + "/wordlist.db").isFile() || score < 0 || score > 1)) return false;
        if (!bogo && raw == "unsure") return false;
        const double cutoff = threshold(c, engine);
        QString verdict = raw;
        if (std::abs(cutoff - oldCutoff) > 1e-8) {
            // _SCORE_ is a formatted score; do not infer a verdict close to
            // a new cutoff from a rounded value. Use the actual raw verdict
            // when the cutoff is unchanged. Bogofilter -T uses six significant
            // digits (%g), not six digits after the decimal point. The
            // tolerance below is conservative throughout its [0,1] range.
            const double tolerance = bogo ? 0.000001 : 0.05;
            if (std::abs(score - cutoff) <= tolerance
                || (bogo && std::abs(score - .45) <= tolerance)) return false;
            verdict = score > cutoff ? "spam" : bogo && score > .45 ? "unsure" : "ham";
        }
        item.remove("manual_override");
        QString detail = tr("Stored score %1 (recalculated; no new scan)").arg(fixed(score, bogo ? 6 : 2));
        if (prior > 0) {
            verdict = prior == 1 ? "spam" : "ham";
            item.insert("manual_override", true);
            if (prior == 1) { ++manualSpam; detail += tr(" (manually learned as spam)"); }
            else { ++manualHam; detail += tr(" (manually learned as ham)"); }
        }
        if (verdict == "spam") ++spam;
        else if (verdict == "ham") ++ham;
        item.insert("verdict", verdict);
        item.insert("threshold", cutoff);
        item.insert("detail", detail);
        item.insert("recalculated", true);
        projected.results.insert(engine, item);
        details.append(engineName(engine) + ": " + detail);
    }
    if (manualHam > 0) projected.verdict = manualSpam > 0 ? Verdict::Unsure : Verdict::Ham;
    else if (spam >= c.requiredVotes()) projected.verdict = Verdict::Spam;
    else if (ham == c.engines.size()) projected.verdict = Verdict::Ham;
    else projected.verdict = Verdict::Unsure;
    projected.detail = details.join(QLatin1Char('\n'));
    result = std::move(projected);
    return true;
}

QString LocalSpam::debugLogPath(const QString &account)
{
    return account.isEmpty() ? QString() : directory(account) + "/debug.log";
}

bool LocalSpam::debugLogging(const QString &account)
{
    if (account.isEmpty() || !QFileInfo::exists(debugSettingsFile(account))
        || !regularOrAbsent(debugSettingsFile(account))) return false;
    QSettings s(debugSettingsFile(account), QSettings::IniFormat);
    const bool enabled = s.value("enabled", false).toBool();
    return enabled && s.status() == QSettings::NoError;
}

bool LocalSpam::setDebugLogging(const QString &account, bool enabled)
{
    if (account.isEmpty() || !ensureDirs(account) || !regularOrAbsent(debugSettingsFile(account))) return false;
    QSettings s(debugSettingsFile(account), QSettings::IniFormat);
    s.setValue("enabled", enabled);
    s.sync();
    if (s.status() != QSettings::NoError) return false;
    if (enabled && !debugLog(account, QStringLiteral("logging_enabled"))) {
        // If we cannot create a private log, fail closed. Never alter the
        // actual filter configuration or cause message classification to fail.
        s.setValue("enabled", false);
        s.sync();
        return false;
    }
    return true;
}

QVariantMap LocalSpam::debugContext(const QString &folder, qint64 uid, const QString &source)
{
    QVariantMap fields{{"source", source}};
    // Folder names and remote message IDs can contain addresses or other
    // personal data. A stable folder hash + local UID is enough to correlate
    // events without logging those names, headers or message fingerprints.
    if (!folder.isEmpty()) fields.insert("folder_id", hash(folder.toUtf8()));
    if (uid > 0) fields.insert("uid", QString::number(uid));
    return fields;
}

bool LocalSpam::debugLog(const QString &account, const QString &event, QVariantMap fields)
{
    if (!debugLogging(account)) return true;
    if (!ensureDirs(account)) return false;
    const QString path = debugLogPath(account), previous = path + ".1";
    QLockFile lock(path + ".lock");
    if (!lock.tryLock(0)) return false;
    // Recheck the live preference, not the snapshot held by a running scan.
    if (!debugLogging(account)) return true;
    if (!regularOrAbsent(path) || !regularOrAbsent(previous)) return false;
    fields.insert("time", QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs));
    fields.insert("event", event);
    const QByteArray line = QJsonDocument::fromVariant(fields).toJson(QJsonDocument::Compact) + '\n';
    if (line.size() > debugLogLimit) return false;
    if (QFileInfo(path).exists() && QFileInfo(path).size() + line.size() > debugLogLimit) {
        if (QFileInfo(previous).exists() && !QFile::remove(previous)) return false;
        if (!QFile::rename(path, previous)) return false;
        if (!QFile::setPermissions(previous, QFileDevice::ReadOwner | QFileDevice::WriteOwner)) return false;
    }
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Append)) return false;
    if (!f.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner)) return false;
    return f.write(line) == line.size() && f.flush();
}

void LocalSpam::submit(const QString &account, const Config &c, Action action,
                       QByteArray raw, Done done, QVariantMap diagnostics,
                       const std::function<bool()> &valid)
{
    submitRequest(account, c, action, std::move(raw), std::move(done), std::move(diagnostics), 0, valid);
}

void LocalSpam::submitBatch(const QString &account, const Config &c, QList<ScanRequest> requests)
{
    const quint64 group = ++m_groupSerial;
    for (auto &request : requests)
        submitRequest(account, c, Action::Scan, std::move(request.raw), std::move(request.done),
                      std::move(request.diagnostics), group, request.valid);
}

void LocalSpam::submitRequest(const QString &account, const Config &c, Action action,
                              QByteArray raw, Done done, QVariantMap diagnostics,
                              quint64 group, const std::function<bool()> &valid)
{
    diagnostics.insert("action", actionName(action));
    diagnostics.insert("message_bytes", QString::number(raw.size()));
    diagnostics.insert("engines", c.engines);
    diagnostics.insert("policy", c.combination);
    diagnostics.insert("required_votes", c.requiredVotes());
    const QString request = QUuid::createUuid().toString(QUuid::Id128);
    diagnostics.insert("request", request);
    debugLog(account, QStringLiteral("classification_started"), diagnostics);
    if (!c.enabled || c.engines.isEmpty()) {
        diagnostics.insert("verdict", QStringLiteral("error"));
        diagnostics.insert("reason", QStringLiteral("no_enabled_filter"));
        debugLog(account, QStringLiteral("classification_finished"), diagnostics);
        done({Verdict::Error, tr("No enabled local spam filter")});
        return;
    }
    // Queue all selected engines for this message before another GUI event can
    // submit a new decision. Aggregate only after every engine has answered.
    // A missing/failing engine can never trigger a move on partial evidence.
    struct Batch {
        int remaining = 0;
        int spam = 0, ham = 0, errors = 0, learned = 0;
        int manualHam = 0, manualSpam = 0;
        QVariantMap results;
        QStringList details;
        QElapsedTimer elapsed;
    };
    auto batch = std::make_shared<Batch>();
    batch->elapsed.start();
    batch->remaining = c.engines.size();
    for (const QString &engine : c.engines) {
        submitOne(account, c, engine, action, raw,
            [batch, engine, c, action, done, account, diagnostics](const Result &r) {
                QString verdict;
                switch (r.verdict) {
                case Verdict::Spam: ++batch->spam; verdict = "spam"; break;
                case Verdict::Ham: ++batch->ham; verdict = "ham"; break;
                case Verdict::Unsure: verdict = "unsure"; break;
                case Verdict::Error: ++batch->errors; verdict = "error"; break;
                case Verdict::Learned: ++batch->learned; verdict = "learned"; break;
                }
                QVariantMap item{{"verdict", verdict}, {"detail", r.detail},
                                 {"threshold", threshold(c, engine)}};
                if (r.manuallyLearned) {
                    item.insert("manual_override", true);
                    if (r.verdict == Verdict::Ham) ++batch->manualHam;
                    if (r.verdict == Verdict::Spam) ++batch->manualSpam;
                }
                if (r.score.isValid()) item.insert("score", r.score);
                if (!r.rawVerdict.isEmpty()) item.insert("raw_verdict", r.rawVerdict);
                if (r.modelRevision >= 0) item.insert("model_revision", r.modelRevision);
                if (!r.modelGeneration.isEmpty()) item.insert("model_generation", r.modelGeneration);
                if (action == Action::Scan) {
                    if (!item.contains("raw_verdict") && !r.manuallyLearned) item.insert("raw_verdict", verdict);
                    item.insert("batch_size", r.batchSize);
                    if (r.xsCalls >= 0) item.insert("xs_calls", r.xsCalls);
                    if (r.txrepFactor >= 0 && r.txrepDelta.isValid()) {
                        item.insert("txrep_factor", r.txrepFactor);
                        item.insert("txrep_delta", r.txrepDelta);
                    }
                }
                batch->results.insert(engine, item);
                batch->details.append(engineName(engine) + ": " + r.detail);
                if (--batch->remaining != 0) return;
                Result out;
                out.results = batch->results;
                out.detail = batch->details.join(QLatin1Char('\n'));
                const int count = c.engines.size();
                if (batch->errors) out.verdict = Verdict::Error;
                else if (action != Action::Scan)
                    out.verdict = batch->learned == count ? Verdict::Learned : Verdict::Error;
                // Adding a new engine must not undo an earlier explicit
                // rescue learned by another engine. Conflicting manual
                // labels also cannot justify moving the message.
                else if (batch->manualHam > 0)
                    out.verdict = batch->manualSpam > 0 ? Verdict::Unsure : Verdict::Ham;
                else if (batch->spam >= c.requiredVotes())
                    out.verdict = Verdict::Spam;
                else if (batch->ham == count) out.verdict = Verdict::Ham;
                else out.verdict = Verdict::Unsure;
                if (debugLogging(account)) {
                    auto fields = diagnostics;
                    fields.insert("verdict", verdictName(out.verdict));
                    fields.insert("positive_votes", batch->spam);
                    fields.insert("negative_votes", batch->ham);
                    fields.insert("errors", batch->errors);
                    fields.insert("learned", batch->learned);
                    fields.insert("elapsed_ms", QVariant::fromValue<qlonglong>(batch->elapsed.elapsed()));
                    // Details are our own fixed descriptions and parsed numeric
                    // scores. No stdout/stderr, rule text, headers or raw mail.
                    fields.insert("results", batch->results);
                    debugLog(account, QStringLiteral("classification_finished"), fields);
                }
                done(out);
            }, group, valid);
    }
}

void LocalSpam::submitOne(const QString &account, const Config &c, const QString &engine,
                          Action action, QByteArray raw, Done done, quint64 group,
                          const std::function<bool()> &valid)
{
    if (m_stopping || !c.enabled || account.isEmpty() || !available(engine) || raw.isEmpty()
        || raw.size() > maxMessage || m_jobs.size() >= maxQueueJobs || m_bytes + raw.size() > maxQueueBytes) {
        done({Verdict::Error, tr("Local spam filter unavailable, message too large, or queue full")});
        return;
    }
    m_bytes += raw.size();
    m_jobs.enqueue({account, c, engine, action, std::move(raw), std::move(done), group, valid});
    // The entire group is enqueued before the first process can start.
    if (!m_running) QTimer::singleShot(0, this, [this] { if (!m_running) next(); });
}

void LocalSpam::finish(Job job, const Result &r)
{
    m_bytes -= job.raw.size();
    // Keep the worker marked running during callbacks (they may enqueue more).
    job.done(r);
    m_running = false;
    QTimer::singleShot(0, this, [this] { if (!m_running) next(); });
}

bool LocalSpam::startSaBatch()
{
    const auto &first = m_jobs.head();
    if (!first.group || first.action != Action::Scan || first.engine != "spamassassin"
        || first.config.batchSize < 2 || (first.valid && !first.valid())) return false;
    const QString account = first.account;
    const auto c = first.config;
    const QString dir = directory(account, "spamassassin");
    const QString model = modelDir(dir);
    // Initialisation, legacy DBM, and recovery retain the ordinary per-message
    // path. Never silently create or select a different native model for a batch.
    if (config(account) != c || !ensureDirs(account, "spamassassin") || !nativeSqlite(dir)) return false;
    auto lock = std::make_shared<QLockFile>(dir + "/operation.lock");
    lock->setStaleLockTime(0);
    if (!lock->tryLock() || migrating(dir) || !validNativeSqlite(dir, true)) return false;
    LocalSpamLedger::Source source;
    if (!LocalSpamLedger::currentSource(account, "spamassassin", dir, source)) return false;
    if (c.txrep && !ensureTxRepSqlite(dir)) return false;
    QList<qsizetype> positions;
    QList<int> priors;
    qsizetype bytes = 0;
    for (qsizetype i = 0; i < m_jobs.size() && positions.size() < c.batchSize; ++i) {
        const auto &j = m_jobs.at(i);
        if (j.group != first.group || j.account != account || j.config != c || j.action != Action::Scan) break;
        if (j.engine != "spamassassin" || (j.valid && !j.valid())) continue;
        if (bytes + j.raw.size() > qsizetype(c.batchMiB) * 1024 * 1024) break;
        int prior = 0;
        if (!LocalSpamLedger::lookup(account, j.engine, fingerprint(j.raw), prior) || prior == -1) return false;
        positions.append(i);
        priors.append(prior);
        bytes += j.raw.size();
    }
    if (positions.size() < 2) return false;
    const QString nonce = QUuid::createUuid().toString(QUuid::Id128);
    QString program = executable("spamassassin");
    QStringList args;
    if (program.isEmpty() || !saArguments(dir, true, false, 0, c, nonce, args, c.txrep)) return false;
    // ArchiveIterator handles each MIME file separately (not an mbox). Keep
    // names ASCII and relative to cwd, even when the user's home has spaces.
    auto stage = std::make_shared<QTemporaryDir>(dir + "/.scan-XXXXXX");
    if (!stage->isValid()) return false;
    QStringList txFingerprints;
    for (qsizetype i = 0; i < positions.size(); ++i) {
        const QString path = stage->filePath(QStringLiteral("msg-%1.eml").arg(i + 1, 8, 10, QLatin1Char('0')));
        QFile f(path);
        const auto &raw = m_jobs.at(positions.at(i)).raw;
        if (c.txrep) txFingerprints.append(QString::fromLatin1(fingerprint(raw)));
        if (!f.open(QIODevice::WriteOnly | QIODevice::NewOnly)
            || !f.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner)
            || f.write(raw) != raw.size() || !f.flush()) return false;
        f.close();
        if (f.error() != QFileDevice::NoError) return false;
        args << (":file:" + QDir(model).relativeFilePath(path));
    }
    wrapSa(program, args, true, false, true, c.compiledRules, c.txrep);
    if (program.isEmpty()) return false;
    struct Run {
        QList<Job> jobs;
        QList<Result> results;
        QList<bool> seen;
        QByteArray pending, errors;
        bool invalid = false, overflow = false, ended = false;
    };
    auto run = std::make_shared<Run>();
    for (qsizetype i = positions.size(); i > 0; --i)
        run->jobs.prepend(m_jobs.takeAt(positions.at(i - 1)));
    run->results.resize(run->jobs.size());
    run->seen.fill(false, run->jobs.size());
    const auto count = run->jobs.size();
    auto *p = new QProcess(this);
    p->setWorkingDirectory(model);
    auto env = QProcessEnvironment::systemEnvironment();
    env.insert("LC_ALL", "C");
    env.insert("HOME", dir);
    env.insert("MAILOVE_TXREP_FINGERPRINTS", txFingerprints.join(QLatin1Char(',')));
    p->setProcessEnvironment(env);
    p->setProgram(program);
    p->setArguments(args);
    auto *timer = new QTimer(p);
    timer->setSingleShot(true);
    auto *cancel = new QTimer(p);
    cancel->setInterval(250);
    auto read = [p, run, timer, nonce, source, priors, count, c] {
        const auto errors = p->readAllStandardError();
        if (run->errors.size() + errors.size() > 64 * 1024) run->overflow = true;
        else run->errors.append(errors);
        auto data = p->readAllStandardOutput();
        if (run->invalid) return;
        // Bounded binary records: message index, actual XS calls, header size.
        // A message is complete only after its whole record has been received.
        if (run->pending.size() + data.size() > count * (256 * 1024 + 12)) {
            run->invalid = true;
            return;
        }
        run->pending.append(data);
        while (run->pending.size() >= 12) {
            const auto *ptr = reinterpret_cast<const uchar *>(run->pending.constData());
            const quint32 id = qFromBigEndian<quint32>(ptr);
            const quint32 xs = qFromBigEndian<quint32>(ptr + 4);
            const quint32 length = qFromBigEndian<quint32>(ptr + 8);
            if (id < 1 || id > quint32(count) || length > 256 * 1024 || xs > 1000000
                || run->seen.at(id - 1)) {
                run->invalid = true;
                return;
            }
            if (run->pending.size() < 12 + qsizetype(length)) return;
            const qsizetype index = id - 1;
            run->seen[index] = true;
            auto r = parseSaHeader(run->pending.mid(12, length), nonce, c.txrep ? c.txrepFactor : -1);
            scanIdentity(r, source, priors.at(index));
            r.batchSize = int(count);
            r.xsCalls = int(xs);
            run->results[index] = std::move(r);
            run->pending.remove(0, 12 + length);
            timer->start(30000); // per-message progress deadline, not per folder
        }
    };
    auto end = [this, p, timer, cancel, run, read, lock, stage, account, c, count](int code, bool normal) {
        if (run->ended) return;
        run->ended = true;
        read();
        timer->stop();
        cancel->stop();
        // A malformed frame or SQL error is a batch-wide failure.
        // Reject inconsistent individual XS results as well.
        const bool bad = run->invalid || saSqlError(run->errors, run->overflow)
            || (c.txrep && (!normal || code != 0 || !txrepCommitted(run->errors, int(count))));
        int accepted = 0, retry = 0, cancelled = 0;
        lock->unlock();
        const bool settingsMatch = config(account) == c;
        QList<Job> unfinished;
        for (qsizetype i = 0; i < count; ++i) {
            auto &j = run->jobs[i];
            if (!settingsMatch || (j.valid && !j.valid())) {
                ++cancelled;
                m_bytes -= j.raw.size();
                j.done({Verdict::Error, tr("Spam scan cancelled or obsolete")});
                continue;
            }
            const auto &r = run->results.at(i);
            if (!bad && run->seen.at(i) && r.verdict != Verdict::Error && (c.compiledRules || r.xsCalls == 0)) {
                ++accepted;
                m_bytes -= j.raw.size();
                j.done(r);
            } else {
                ++retry;
                j.group = 0; // retry only once, using the existing single path
                unfinished.append(std::move(j));
            }
        }
        // Do not cross a queued learning operation while recovering results.
        for (qsizetype i = unfinished.size(); i > 0; --i)
            m_jobs.prepend(std::move(unfinished[i - 1]));
        debugLog(account, QStringLiteral("spamassassin_batch_finished"),
            {{"messages", int(count)}, {"accepted", accepted}, {"retry_single", retry},
             {"cancelled", cancelled}, {"exit_code", code}, {"normal_exit", normal}, {"protocol_or_sql_error", bad}});
        p->deleteLater();
        m_running = false;
        QTimer::singleShot(0, this, [this] { if (!m_running) next(); });
    };
    connect(p, &QProcess::readyReadStandardOutput, p, read);
    connect(p, &QProcess::readyReadStandardError, p, read);
    connect(p, &QProcess::started, p, [p] { p->closeWriteChannel(); });
    connect(p, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), p,
        [end](int code, QProcess::ExitStatus status) { end(code, status == QProcess::NormalExit); });
    connect(p, &QProcess::errorOccurred, p, [end](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart) end(-1, false);
    });
    connect(timer, &QTimer::timeout, p, [p] { p->kill(); });
    connect(cancel, &QTimer::timeout, p, [this, p, run, account, c] {
        if (config(account) != c) { p->kill(); return; }
        for (const auto &j : run->jobs) if (!j.valid || j.valid()) return;
        p->kill();
    });
    debugLog(account, QStringLiteral("spamassassin_batch_started"),
        {{"messages", int(count)}, {"mime_bytes", QString::number(bytes)}, {"compiled_requested", c.compiledRules}, {"txrep", c.txrep}});
    timer->start(30000);
    cancel->start();
    p->start();
    return true;
}

void LocalSpam::next()
{
    if (m_stopping || m_running || m_jobs.isEmpty()) return;
    m_running = true;
    if (startSaBatch()) return;
    Job j = m_jobs.dequeue();
    if (j.valid && !j.valid()) {
        finish(std::move(j), {Verdict::Error, tr("Spam scan cancelled or obsolete")});
        return;
    }
    const bool learning = j.action != Action::Scan;
    const bool sa = j.engine == "spamassassin";
    const QString dir = directory(j.account, j.engine);
    if (config(j.account) != j.config || !ensureDirs(j.account, j.engine)) {
        finish(std::move(j), {Verdict::Error, tr("Spam filter settings changed or storage unavailable")});
        return;
    }
    // Guard against two running Mailove processes using the same learning ledger.
    auto lock = std::make_shared<QLockFile>(dir + "/operation.lock");
    lock->setStaleLockTime(0);
    if (!lock->tryLock()) {
        finish(std::move(j), {Verdict::Error, tr("Local spam database is busy")});
        return;
    }
    bool pendingBogo = !sa && emptyNativeBogo(dir);
    if (migrating(dir) || (pendingBogo && hasLegacyModel(dir, sa))
        || (!pendingBogo && !validNativeSqlite(dir, sa))) {
        lock->unlock();
        finish(std::move(j), {Verdict::Error, tr("Native SQLite model is unavailable or migration is in progress")});
        return;
    }
    const auto key = fingerprint(j.raw);
    LocalSpamLedger::Source source;
    int prior = 0;
    if (!LocalSpamLedger::initialize(j.account, j.engine, dir, source)
        || !LocalSpamLedger::lookup(j.account, j.engine, key, prior) || prior == -1) {
        lock->unlock();
        finish(std::move(j), {Verdict::Error, tr("Training state is unavailable or interrupted; restore the matching ledger and model before retrying")});
        return;
    }
    // Choose SQLite only for a genuinely empty engine. Existing native files
    // (even unrecognized ones) require explicit offline migration. The ledger
    // must not indicate lost training or an interrupted first learning.
    const bool fresh = !nativeSqlite(dir) && !hasLegacyModel(dir, sa);
    if (fresh || pendingBogo || (!sa && !QFileInfo::exists(modelDir(dir) + "/wordlist.db"))) {
        bool any = false;
        if (!LocalSpamLedger::hasEntries(j.account, j.engine, any) || any || source.revision != 0) {
            lock->unlock();
            finish(std::move(j), {Verdict::Error, tr("Previously trained native spam model is unavailable")});
            return;
        }
        if (!sa && !learning) {
            lock->unlock();
            finish(std::move(j), {Verdict::Unsure, tr("Bogofilter needs initial spam and ham training; no wordlist yet")});
            return;
        }
        if (fresh && sa && !legacyFixtureRequested() && saSqliteDriver == DriverStatus::Unknown) {
            // Do not block the GUI or journal learning just to discover an
            // absent optional Perl driver. Revalidate this queued job after
            // the probe; it has not started processing message data yet.
            const QString perl = executable("perl");
            if (perl.isEmpty()) saSqliteDriver = DriverStatus::Missing;
            else {
                auto *probe = new QProcess(this);
                auto *timer = new QTimer(probe);
                timer->setSingleShot(true);
                probe->setStandardOutputFile(QProcess::nullDevice());
                probe->setStandardErrorFile(QProcess::nullDevice());
                probe->setProgram(perl);
                probe->setArguments({"-T", "-MDBI", "-MDBD::SQLite", "-MMail::SpamAssassin",
                    "-MMail::SpamAssassin::BayesStore::SQL", "-e", "1"});
                auto ended = std::make_shared<bool>(false);
                auto done = [this, probe, timer, ended, lock, j = std::move(j)](bool ok) mutable {
                    if (*ended) return;
                    *ended = true;
                    timer->stop();
                    saSqliteDriver = ok ? DriverStatus::Available : DriverStatus::Missing;
                    lock->unlock();
                    probe->deleteLater();
                    m_jobs.prepend(std::move(j));
                    m_running = false;
                    QTimer::singleShot(0, this, [this] { if (!m_running) next(); });
                };
                connect(probe, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), probe,
                    [done](int code, QProcess::ExitStatus status) mutable { done(status == QProcess::NormalExit && code == 0); });
                connect(probe, &QProcess::errorOccurred, probe, [done](QProcess::ProcessError error) mutable {
                    if (error == QProcess::FailedToStart) done(false);
                });
                connect(timer, &QTimer::timeout, probe, [probe] { probe->kill(); });
                timer->start(3000);
                probe->start();
                return;
            }
        }
        if (fresh && preferNewSqlite(sa)) {
            if (!createNativeSqlite(dir, sa)) {
                lock->unlock();
                finish(std::move(j), {Verdict::Error, tr("Cannot initialize a private SQLite spam model")});
                return;
            }
            pendingBogo = !sa;
        }
    }
    const QString model = modelDir(dir);
    const bool sqlite = nativeSqlite(dir);
    bool txrep = sa && j.config.txrep;
    int reputationLabel = 0;
    // Scoring OFF does not create new manual evidence. An existing confirmed
    // reputation label must nevertheless follow a subsequent Bayes correction,
    // otherwise enabling TxRep later would resurrect a contradicted label.
    const bool hasReputation = sa && sqlite && (QFileInfo::exists(model + "/txrep.sqlite")
        || QFileInfo::exists(model + "/txrep.sqlite-v1") || QFileInfo(model + "/txrep.sqlite").isSymLink()
        || QFileInfo(model + "/txrep.sqlite-v1").isSymLink());
    if ((txrep || (learning && hasReputation)) && (!sqlite || !ensureTxRepSqlite(dir)
        || (learning && !txrepManualState(model + "/txrep.sqlite", key, reputationLabel)))) {
        lock->unlock();
        finish(std::move(j), {Verdict::Error, tr("TxRep requires an intact private native SQLite model")});
        return;
    }
    if (learning && reputationLabel && reputationLabel != prior) {
        lock->unlock();
        finish(std::move(j), {Verdict::Error, tr("TxRep and Bayes training labels differ; restore matching models before retrying")});
        return;
    }
    if (learning && reputationLabel) txrep = true;
    const int wanted = j.action == Action::Spam ? 1 : 2;
    if (learning && prior == wanted && (!txrep || reputationLabel == wanted)) {
        lock->unlock();
        finish(std::move(j), {Verdict::Learned, tr("Message already learned")});
        return;
    }
    QString program;
    QStringList args;
    const QString nonce = QUuid::createUuid().toString(QUuid::Id128);
    if (sa) {
        if (!saArguments(dir, sqlite, learning, wanted, j.config, nonce, args, txrep)) {
            lock->unlock();
            finish(std::move(j), {Verdict::Error, tr("Cannot create private SpamAssassin preferences")});
            return;
        }
        program = executable(learning ? "sa-learn" : "spamassassin");
    } else {
        program = bogoProgram(dir);
        args = {"-C", "-d", model};
        if (learning) {
            args << (wanted == 1 ? (prior == 2 ? "-Ns" : "-s") : (prior == 1 ? "-Sn" : "-n"));
        } else {
            args << "-T" << "-o" << (fixed(threshold(j.config, j.engine), 6) + ",0.45");
        }
    }
    if (sa && !program.isEmpty() && (sqlite || (!learning && !j.config.compiledRules)))
        wrapSa(program, args, sqlite, learning, false, j.config.compiledRules, txrep);
    if (program.isEmpty()) {
        lock->unlock();
        finish(std::move(j), {Verdict::Error, tr("Required native spam filter executable is unavailable")});
        return;
    }
    // A native model update and our SQL commit cannot be one transaction.
    // Record a durable intent for either engine before it can modify its model.
    if (learning && !LocalSpamLedger::beginLearning(j.account, j.engine, source, key, prior, wanted,
                                                   txrep && prior == wanted)) {
        lock->unlock();
        finish(std::move(j), {Verdict::Error, tr("Cannot journal local filter learning")});
        return;
    }
    auto *p = new QProcess(this);
    p->setWorkingDirectory(model);
    QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
    env.insert("LC_ALL", "C");
    env.insert("HOME", dir);
    env.insert("MAILOVE_TXREP_FINGERPRINTS", txrep ? QString::fromLatin1(key) : QString());
    p->setProcessEnvironment(env);
    p->setProgram(program);
    p->setArguments(args);
    auto output = std::make_shared<QByteArray>();
    auto ended = std::make_shared<bool>(false);
    auto sqlErrors = std::make_shared<QByteArray>();
    auto sqlOverflow = std::make_shared<bool>(false);
    auto timedOut = std::make_shared<bool>(false);
    auto timer = new QTimer(p);
    timer->setSingleShot(true);
    auto read = [p, output, sqlite, sa, sqlErrors, sqlOverflow] {
        const QByteArray data = p->readAllStandardOutput();
        // Need only the result header, not a second copy of the entire mail.
        if (output->size() < 256 * 1024) output->append(data.left(256 * 1024 - output->size()));
        const QByteArray errors = p->readAllStandardError(); // never expose mail/rule output in logs
#ifdef MAILOVE_LOCALSPAM_TEST_DIAGNOSTICS
        // This is compiled only into localspamtest, whose mail and databases
        // are synthetic. Do not change the production logging policy.
        if (sqlite && !errors.isEmpty())
            qWarning().noquote() << "Synthetic native stderr (" << (sa ? "SpamAssassin" : "Bogofilter")
                                 << "):" << QString::fromLocal8Bit(errors.left(8192));
#endif
        if (sa && !errors.isEmpty()) {
            // Retain a bounded diagnostic buffer only until the process exits.
            if (sqlErrors->size() + errors.size() > 64 * 1024) *sqlOverflow = true;
            else sqlErrors->append(errors);
        }
    };
    connect(p, &QProcess::readyReadStandardOutput, p, read);
    connect(p, &QProcess::readyReadStandardError, p, read);
    const QByteArray input = j.raw;
    auto end = [this, p, timer, ended, timedOut, output, read, lock, source, key, wanted, sa, sqlite, learning, sqlErrors, sqlOverflow,
                      nonce, prior, pendingBogo, dir, model, txrep, j = std::move(j)](int code, bool normal) mutable {
        if (*ended) return;
        *ended = true;
        timer->stop();
        read();
        Result r{Verdict::Error, *timedOut ? tr("Filter timed out after 30 seconds")
            : !normal ? tr("Filter process could not start or terminated unexpectedly")
            : tr("Filter returned exit code %1 or an invalid result").arg(code)};
        // sa-learn may exit 0 even when it examined no message. A duplicate
        // legitimately learns zero tokens, but must have examined the input.
        const bool examined = !sa || QRegularExpression(R"(\([1-9][0-9]* message\(s\) examined\))")
            .match(QString::fromLatin1(*output)).hasMatch();
        if (sqlite && sa && saSqlError(*sqlErrors, *sqlOverflow)) {
            r.detail = tr("SpamAssassin SQLite database or driver reported an error");
        } else if (txrep && !txrepCommitted(*sqlErrors, 1)) {
            r.detail = tr("TxRep reputation transaction did not complete; no valid score");
        } else if (normal && learning && code == 0 && examined) {
            // The first native SQLite Bogofilter learning creates its own
            // wordlist and metadata. Do not confirm the intent until that
            // file exists and the activation marker is finalized.
            if (pendingBogo && (!sqliteFile(model + "/wordlist.db")
                || !QFile::setPermissions(model + "/wordlist.db", QFileDevice::ReadOwner | QFileDevice::WriteOwner)
                || !writeNativeMarker(dir, activeMarker)))
                r.detail = tr("Initial SQLite Bogofilter wordlist could not be activated");
            else if (LocalSpamLedger::finishLearning(j.account, j.engine, source, key, wanted))
                r = {Verdict::Learned, txrep ? tr("Message learned; local reputation label saved") : tr("Message learned")};
            else r.detail = tr("Learning succeeded but its ledger could not be saved");
        } else if (normal && !learning && sa && code == 0) {
            r = parseSaHeader(*output, nonce, txrep ? j.config.txrepFactor : -1);
            const auto m = QRegularExpression(QStringLiteral("(?:^|\\n)MAILOVE_XS_CALLS=([0-9]+)(?:\\n|$)"))
                .match(QString::fromLatin1(*sqlErrors));
            if (m.hasMatch()) r.xsCalls = m.captured(1).toInt();
        } else if (normal && !learning && !sa && code >= 0 && code <= 2) {
            r.detail = tr("Bogofilter returned an invalid score or verdict (exit %1)").arg(code);
            // bogofilter -T uses %1.1c %-8.6g. Very small legitimate HAM
            // probabilities can therefore be printed in scientific notation.
            // Accept exactly one record and validate the numeric conversion,
            // probability range and agreement with the native exit status.
            static const QRegularExpression re(QStringLiteral(
                R"(\A([SHU])[ \t]+((?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?)[ \t\r\n]*\z)"));
            const auto m = re.match(QString::fromLatin1(*output));
            bool ok = false;
            const double score = m.captured(2).toDouble(&ok);
            if (m.hasMatch() && ok && std::isfinite(score) && score >= 0.0 && score <= 1.0
                && ((code == 0 && m.captured(1) == "S") || (code == 1 && m.captured(1) == "H")
                    || (code == 2 && m.captured(1) == "U"))) {
                r = {code == 0 ? Verdict::Spam : code == 1 ? Verdict::Ham : Verdict::Unsure,
                     tr("Score %1").arg(m.captured(2)), score};
            }
#ifdef MAILOVE_LOCALSPAM_TEST_DIAGNOSTICS
            if (r.verdict == Verdict::Error)
                qWarning() << "Synthetic Bogofilter rejected stdout (exit" << code << "):" << output->left(256);
#endif
        }
        if (!learning) scanIdentity(r, source, prior);
        lock->unlock();
        p->deleteLater();
        finish(std::move(j), r);
    };
    connect(p, &QProcess::started, p, [p, input] {
        if (p->write(input) != input.size()) { p->kill(); return; }
        p->closeWriteChannel();
    });
    connect(p, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), p,
            [end](int code, QProcess::ExitStatus status) mutable { end(code, status == QProcess::NormalExit); });
    connect(p, &QProcess::errorOccurred, p, [end](QProcess::ProcessError e) mutable {
        if (e == QProcess::FailedToStart) end(-1, false);
    });
    connect(timer, &QTimer::timeout, p, [p, timedOut] { *timedOut = true; p->kill(); });
    timer->start(30000);
    p->start();
}
