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
#include <QSqlQuery>
#include <QTemporaryDir>
#include <QTimer>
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
            {"autoMove", autoMove}, {"learn", learn}, {"retention", retention}};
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
    QByteArray canonical = raw;
    canonical.replace("\r\n", "\n");
    return QCryptographicHash::hash(canonical, QCryptographicHash::Sha256).toHex();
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
                       QByteArray raw, Done done, QVariantMap diagnostics)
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
            });
    }
}

void LocalSpam::submitOne(const QString &account, const Config &c, const QString &engine,
                          Action action, QByteArray raw, Done done)
{
    if (m_stopping || !c.enabled || account.isEmpty() || !available(engine) || raw.isEmpty()
        || raw.size() > maxMessage || m_jobs.size() >= 128 || m_bytes + raw.size() > 64 * 1024 * 1024) {
        done({Verdict::Error, tr("Local spam filter unavailable, message too large, or queue full")});
        return;
    }
    m_bytes += raw.size();
    m_jobs.enqueue({account, c, engine, action, std::move(raw), std::move(done)});
    if (!m_running) next();
}

void LocalSpam::finish(Job job, const Result &r)
{
    m_bytes -= job.raw.size();
    // Keep the worker marked running during callbacks (they may enqueue more).
    job.done(r);
    m_running = false;
    QTimer::singleShot(0, this, [this] { if (!m_running) next(); });
}

void LocalSpam::next()
{
    if (m_stopping || m_running || m_jobs.isEmpty()) return;
    m_running = true;
    Job j = m_jobs.dequeue();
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
    const int wanted = j.action == Action::Spam ? 1 : 2;
    if (learning && prior == wanted) {
        lock->unlock();
        finish(std::move(j), {Verdict::Learned, tr("Message already learned")});
        return;
    }
    QString program;
    QStringList args;
    const QString nonce = QUuid::createUuid().toString(QUuid::Id128);
    if (sa) {
        const QString prefs = dir + "/user_prefs";
        // Supply private preferences, never ~/.spamassassin/user_prefs. A
        // random result marker prevents a forged X-Spam header from being used.
        QSaveFile f(prefs);
        if (!f.open(QIODevice::WriteOnly) || f.write("# Mailove isolated preferences\n") < 0 || !f.commit()
            || dir.contains('\n') || dir.contains('\r')) {
            lock->unlock();
            finish(std::move(j), {Verdict::Error, tr("Cannot create private SpamAssassin preferences")});
            return;
        }
        args = {"--local", "--prefspath", prefs,
                "--cf", "use_bayes 1", "--cf", "bayes_auto_learn 0",
                "--cf", "use_auto_whitelist 0", "--cf", "use_txrep 0"};
        if (sqlite) {
            // Fixed relative DSN; the child has the model directory as cwd.
            // No account name, password or user-provided SQL in the DSN.
            args << "--cf" << "bayes_store_module Mail::SpamAssassin::BayesStore::SQL"
                 << "--cf" << "bayes_sql_dsn DBI:SQLite:dbname=bayes.sqlite"
                 << "--cf" << "bayes_sql_username mailove" << "--cf" << "bayes_sql_password none"
                 << "--cf" << "bayes_sql_override_username mailove"
                 << "--cf" << "bayes_auto_expire 0";
        } else {
            args << "--cf" << "bayes_store_module Mail::SpamAssassin::BayesStore::DBM"
                 << "--cf" << ("bayes_path " + dir + "/bayes");
        }
        if (learning) {
            program = executable("sa-learn");
            args << (wanted == 1 ? "--spam" : "--ham") << "--max-size" << "0";
        } else {
            program = executable("spamassassin");
            args << "--nocreate-prefs" << "--cf" << ("required_score " + fixed(threshold(j.config, j.engine), 2))
                 << "--cf" << "report_safe 0" << "--cf"
                 << ("add_header all Mailove-Result " + nonce + " _YESNO_ _SCORE_");
        }
    } else {
        program = bogoProgram(dir);
        args = {"-C", "-d", model};
        if (learning) {
            args << (wanted == 1 ? (prior == 2 ? "-Ns" : "-s") : (prior == 1 ? "-Sn" : "-n"));
        } else {
            args << "-T" << "-o" << (fixed(threshold(j.config, j.engine), 6) + ",0.45");
        }
    }
    if (sqlite && sa && !program.isEmpty()) {
        // Both Debian tools are Perl programs. Require the local SQL driver
        // at process startup instead of silently scanning without Bayes.
        // The generic SQL store's text SUBSTR corrupts binary tokens on
        // SQLite (NUL or multibyte sequences). Use exact bytes in this process
        // only, both when reading learned tokens and when exporting them.
        // Keep this wrapper in sync with packaging/migrate-spam-sqlite.py.
        const QString runner = QString::fromLatin1(R"PERL(
my $script = shift @ARGV;
($script) = $script =~ m{\A(/[^\0\r\n]+)\z} or die "Invalid tool path";
$0 = $script;
require Mail::SpamAssassin;
require Mail::SpamAssassin::BayesStore::SQL;
{
    no warnings 'redefine';
    *Mail::SpamAssassin::BayesStore::SQL::_token_select_string = sub { 'CAST(token AS BLOB)' };
}
$! = 0;
my $result = do $script;
die $@ if $@;
die "Could not run SpamAssassin tool: $!" unless defined $result;
exit 0;
)PERL");
        args.prepend(program);
        args.prepend(QStringLiteral("--"));
        args.prepend(runner);
        args.prepend(QStringLiteral("-e"));
        args.prepend(QStringLiteral("-MDBD::SQLite"));
        args.prepend(QStringLiteral("-MDBI"));
        args.prepend(QStringLiteral("-T")); // sa-learn and spamassassin use taint mode
        program = executable("perl");
    }
    if (program.isEmpty()) {
        lock->unlock();
        finish(std::move(j), {Verdict::Error, tr("Required native spam filter executable is unavailable")});
        return;
    }
    // A native model update and our SQL commit cannot be one transaction.
    // Record a durable intent for either engine before it can modify its model.
    if (learning && !LocalSpamLedger::beginLearning(j.account, j.engine, source, key, prior, wanted)) {
        lock->unlock();
        finish(std::move(j), {Verdict::Error, tr("Cannot journal local filter learning")});
        return;
    }
    auto *p = new QProcess(this);
    p->setWorkingDirectory(model);
    QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
    env.insert("LC_ALL", "C");
    env.insert("HOME", dir);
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
        if (sqlite && sa && !errors.isEmpty()) {
            // Retain a bounded diagnostic buffer only until the process exits.
            if (sqlErrors->size() + errors.size() > 64 * 1024) *sqlOverflow = true;
            else sqlErrors->append(errors);
        }
    };
    connect(p, &QProcess::readyReadStandardOutput, p, read);
    connect(p, &QProcess::readyReadStandardError, p, read);
    const QByteArray input = j.raw;
    auto end = [this, p, timer, ended, timedOut, output, read, lock, source, key, wanted, sa, learning, sqlErrors, sqlOverflow,
                      nonce, prior, pendingBogo, dir, model, j = std::move(j)](int code, bool normal) mutable {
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
        const QByteArray lower = sqlErrors->toLower();
        if (*sqlOverflow || lower.contains("dbd::sqlite") || lower.contains("dbi connect")
            || lower.contains("bayes: sql") || lower.contains("bayesstore::sql")
            || lower.contains("database is locked") || lower.contains("no such table")
            || (lower.contains("bayes:") && (lower.contains("failed") || lower.contains("unable to")
                || lower.contains("cannot") || lower.contains("not available")))) {
            r.detail = tr("SpamAssassin SQLite database or driver reported an error");
        } else if (normal && learning && code == 0 && examined) {
            // The first native SQLite Bogofilter learning creates its own
            // wordlist and metadata. Do not confirm the intent until that
            // file exists and the activation marker is finalized.
            if (pendingBogo && (!sqliteFile(model + "/wordlist.db")
                || !QFile::setPermissions(model + "/wordlist.db", QFileDevice::ReadOwner | QFileDevice::WriteOwner)
                || !writeNativeMarker(dir, activeMarker)))
                r.detail = tr("Initial SQLite Bogofilter wordlist could not be activated");
            else if (LocalSpamLedger::finishLearning(j.account, j.engine, source, key, wanted))
                r = {Verdict::Learned, tr("Message learned")};
            else r.detail = tr("Learning succeeded but its ledger could not be saved");
        } else if (normal && !learning && sa && code == 0) {
            r.detail = tr("SpamAssassin did not return a valid result header (exit 0)");
            QByteArray header = *output;
            header.replace("\r\n", "\n");
            const qsizetype split = header.indexOf("\n\n");
            if (split >= 0) header.truncate(split);
            const QString unfolded = QString::fromLatin1(header).replace(QRegularExpression("\\n[ \\t]+"), " ");
            const QRegularExpression re("(?:^|\\n)X-Spam-Mailove-Result:[ \\t]*" + nonce
                + "[ \\t]+(Yes|No)[ \\t]+([-+0-9.]+)", QRegularExpression::CaseInsensitiveOption);
            const auto m = re.match(unfolded);
            bool ok = false;
            const double score = m.captured(2).toDouble(&ok);
            if (m.hasMatch() && ok) r = {m.captured(1).compare("Yes", Qt::CaseInsensitive) == 0
                ? Verdict::Spam : Verdict::Ham, tr("Score %1").arg(fixed(score, 2)), score};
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
        if (!learning) {
            r.rawVerdict = verdictName(r.verdict);
            r.modelGeneration = source.generation;
            r.modelRevision = source.revision;
        }
        // Preserve the actual classifier score even when a prior explicit
        // user decision overrides it. Never fabricate a numeric score.
        if (!learning && r.verdict != Verdict::Error && prior > 0) {
            r.verdict = prior == 1 ? Verdict::Spam : Verdict::Ham;
            r.manuallyLearned = true;
            r.detail += prior == 1 ? tr(" (manually learned as spam)") : tr(" (manually learned as ham)");
        }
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
