// SPDX-License-Identifier: LGPL-3.0-or-later
#include "localspam.h"

#include <QCryptographicHash>
#include <QDateTime>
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
#include <QTimer>
#include <QUuid>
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
QString ledgerFile(const QString &dir) { return dir + "/training.ini"; }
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
}

LocalSpam::LocalSpam(QObject *parent) : QObject(parent) {}
LocalSpam::~LocalSpam() { stop(); }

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
    if (engine == "bogofilter") return !executable("bogofilter").isEmpty();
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
    int spam = 0, ham = 0, uncertain = 0;
    QSettings s(ledgerFile(directory(account, engine)), QSettings::IniFormat);
    s.beginGroup("learned");
    for (const QString &key : s.childKeys()) {
        const int value = s.value(key).toInt();
        if (value == 1) ++spam;
        else if (value == 2) ++ham;
        else if (value == -1) ++uncertain;
    }
    return {{"spam", spam}, {"ham", ham}, {"uncertain", uncertain}};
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
    const QString key = QStringLiteral("learned/") + QString::fromLatin1(fingerprint(j.raw));
    auto ledger = std::make_shared<QSettings>(ledgerFile(dir), QSettings::IniFormat);
    const int prior = ledger->value(key, 0).toInt();
    if (ledger->status() != QSettings::NoError || (!learning && prior == -1)) {
        lock->unlock();
        finish(std::move(j), {Verdict::Error, tr("Training state is unavailable or interrupted")});
        return;
    }
    if (!learning && !sa && !QFileInfo::exists(dir + "/wordlist.db")
        && !QFileInfo::exists(ledgerFile(dir))) {
        lock->unlock();
        finish(std::move(j), {Verdict::Unsure, tr("Bogofilter needs initial spam and ham training; no wordlist yet")});
        return;
    }
    const int wanted = j.action == Action::Spam ? 1 : 2;
    if (learning && prior == wanted) {
        lock->unlock();
        finish(std::move(j), {Verdict::Learned, tr("Message already learned")});
        return;
    }
    if (learning && !sa && prior == -1) {
        lock->unlock();
        finish(std::move(j), {Verdict::Error, tr("Previous Bogofilter learning interrupted; refusing a duplicate update")});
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
                "--cf", "bayes_store_module Mail::SpamAssassin::BayesStore::DBM",
                "--cf", "bayes_path " + dir + "/bayes",
                "--cf", "use_bayes 1", "--cf", "bayes_auto_learn 0",
                "--cf", "use_auto_whitelist 0", "--cf", "use_txrep 0"};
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
        program = executable("bogofilter");
        args = {"-C", "-d", dir};
        if (learning) {
            args << (wanted == 1 ? (prior == 2 ? "-Ns" : "-s") : (prior == 1 ? "-Sn" : "-n"));
            // Bogofilter cannot deduplicate. An interrupted mutation has an
            // unknown outcome: refuse replay instead of decrementing counts
            // for a sample that may never have been registered.
            ledger->setValue(key, -1);
            ledger->sync();
            if (ledger->status() != QSettings::NoError) {
                lock->unlock();
                finish(std::move(j), {Verdict::Error, tr("Cannot journal Bogofilter learning")});
                return;
            }
        } else {
            args << "-T" << "-o" << (fixed(threshold(j.config, j.engine), 6) + ",0.45");
        }
    }
    auto *p = new QProcess(this);
    p->setWorkingDirectory(dir);
    QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
    env.insert("LC_ALL", "C");
    env.insert("HOME", dir);
    p->setProcessEnvironment(env);
    p->setProgram(program);
    p->setArguments(args);
    auto output = std::make_shared<QByteArray>();
    auto ended = std::make_shared<bool>(false);
    auto timedOut = std::make_shared<bool>(false);
    auto timer = new QTimer(p);
    timer->setSingleShot(true);
    auto read = [p, output] {
        const QByteArray data = p->readAllStandardOutput();
        // Need only the result header, not a second copy of the entire mail.
        if (output->size() < 256 * 1024) output->append(data.left(256 * 1024 - output->size()));
        p->readAllStandardError(); // never expose mail/rule output in logs
    };
    connect(p, &QProcess::readyReadStandardOutput, p, read);
    connect(p, &QProcess::readyReadStandardError, p, read);
    const QByteArray input = j.raw;
    auto end = [this, p, timer, ended, timedOut, output, read, lock, ledger, key, wanted, sa, learning,
                      nonce, prior, j = std::move(j)](int code, bool normal) mutable {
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
        if (normal && learning && code == 0 && examined) {
            ledger->setValue(key, wanted);
            ledger->sync();
            if (ledger->status() == QSettings::NoError) r = {Verdict::Learned, tr("Message learned")};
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
            const auto m = QRegularExpression("^([SHU])\\s+([0-9.]+)\\s*$").match(QString::fromLatin1(*output));
            if (m.hasMatch() && ((code == 0 && m.captured(1) == "S") || (code == 1 && m.captured(1) == "H")
                || (code == 2 && m.captured(1) == "U"))) {
                r = {code == 0 ? Verdict::Spam : code == 1 ? Verdict::Ham : Verdict::Unsure,
                     tr("Score %1").arg(m.captured(2)), m.captured(2).toDouble()};
            }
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
