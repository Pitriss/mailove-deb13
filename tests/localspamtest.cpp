// SPDX-License-Identifier: LGPL-3.0-or-later
#include "localspam.h"
#include "localspamdisplay.h"

#include <QCoreApplication>
#include <QDir>
#include <QDateTime>
#include <QEventLoop>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMap>
#include <QProcess>
#include <QSettings>
#include <QSqlDatabase>
#include <QSqlQuery>
#include "localspamledger.h"
#include <QTemporaryDir>
#include <QTimer>
#include <QtEndian>
#include <cstdio>
#include <cmath>
#include <cstdlib>
#include <utility>

namespace {
void require(bool ok, const char *why)
{
    if (!ok) qFatal("localspamtest: %s", why);
}
void script(const QString &path, const QByteArray &body)
{
    QFile f(path);
    require(f.open(QIODevice::WriteOnly), "create fake executable");
    require(f.write(body) == body.size(), "write fake executable");
    f.close();
    require(f.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner), "chmod fake executable");
}
LocalSpam::Result run(LocalSpam &spam, const QString &key, const LocalSpam::Config &c,
                      LocalSpam::Action a, const QByteArray &raw, QVariantMap diagnostics = {},
                      const std::function<bool()> &valid = {})
{
    QEventLoop loop;
    bool finished = false;
    LocalSpam::Result result;
    spam.submit(key, c, a, raw, [&](const LocalSpam::Result &r) {
        result = r;
        finished = true;
        loop.quit();
    }, diagnostics, valid);
    if (!finished) {
        QTimer::singleShot(70000, &loop, &QEventLoop::quit);
        loop.exec();
    }
    require(finished, "async callback deadline");
    return result;
}

QList<LocalSpam::Result> runBatch(LocalSpam &spam, const QString &key, const LocalSpam::Config &c,
                                 const QList<QByteArray> &messages, bool valid = true)
{
    QEventLoop loop;
    QList<LocalSpam::Result> results(messages.size());
    QList<bool> seen(messages.size(), false);
    qsizetype remaining = messages.size();
    QList<LocalSpam::ScanRequest> requests;
    for (qsizetype i = 0; i < messages.size(); ++i) {
        requests.append({messages.at(i), [&, i](const LocalSpam::Result &r) {
            require(!seen.at(i), "batch callback exactly once");
            seen[i] = true;
            results[i] = r;
            if (--remaining == 0) loop.quit();
        }, {}, [valid] { return valid; }});
    }
    spam.submitBatch(key, c, std::move(requests));
    if (remaining) {
        QTimer::singleShot(150000, &loop, &QEventLoop::quit);
        loop.exec();
    }
    require(remaining == 0, "all batch callbacks delivered");
    return results;
}

// Synthetic binary protocol fixture. The real Perl/native path is exercised
// independently by the opt-in fresh/migrated integration tests.
int fakeSaBatch(const QStringList &args)
{
    QString nonce;
    QStringList paths;
    for (const auto &arg : args) {
        if (arg.startsWith("add_header all Mailove-Result ")) nonce = arg.section(' ', 3, 3);
        if (arg.startsWith(":file:")) paths.append(arg.mid(6));
    }
    if (nonce.size() != 32 || paths.size() < 2) return 3;
    QFile output;
    if (!output.open(stdout, QIODevice::WriteOnly)) return 3;
    const auto mode = qgetenv("MAILOVE_TEST_BATCH_MODE");
    for (qsizetype i = paths.size(); i > 0; --i) {
        QFile f(paths.at(i - 1));
        if (!f.open(QIODevice::ReadOnly)) return 3;
        const bool clean = f.readAll().contains("clean");
        const QByteArray header = "X-Spam-Mailove-Result: " + nonce.toLatin1()
            + (clean ? " No -1.0\n\n" : " Yes 9.0\n\n");
        QByteArray frame(12, '\0');
        qToBigEndian<quint32>(quint32(i), frame.data());
        qToBigEndian<quint32>(1, frame.data() + 4);
        qToBigEndian<quint32>(quint32(header.size()), frame.data() + 8);
        frame += header;
        if (output.write(frame) != frame.size() || !output.flush()) return 3;
        if (mode == "partial") return 3;
        if (mode == "duplicate") {
            if (output.write(frame) != frame.size() || !output.flush()) return 3;
            return 0;
        }
    }
    return 0;
}

// Exercise the installed programs with an isolated, temporary account. This
// is opt-in because normal CI must not depend on either external package.
int realEngines(bool migrate = false, bool freshSqlite = false)
{
    using A = LocalSpam::Action;
    using V = LocalSpam::Verdict;
    require(LocalSpam::available("spamassassin") && LocalSpam::available("bogofilter"),
            "install spamassassin (including sa-learn) and bogofilter first");
    // Keep an explicit legacy cold-start fixture for migration coverage. The
    // separate fresh-SQLite run exercises the actual production default.
    LocalSpam::useLegacyFixtureForTests(!freshSqlite);
    const QString key = "synthetic-real-engine-test@example.invalid";
    LocalSpam spam;
    LocalSpam::Config c;
    c.enabled = true;
    c.engines = {QStringLiteral("spamassassin"), QStringLiteral("bogofilter")};
    c.folder = "Spam";
    c.combination = "any";
    require(LocalSpam::saveConfig(key, c), "temporary real-engine config");
    const QByteArray gtube = "From: test@example.invalid\nTo: test@example.invalid\n"
        "Subject: Synthetic GTUBE integration check\nMessage-ID: <gtube@example.invalid>\n"
        "MIME-Version: 1.0\nContent-Type: text/plain; charset=us-ascii\n\n"
        "XJS*C4JDBQADN1.NSBN3*2IDNEN*GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X\n";
    auto r = run(spam, key, c, A::Scan, gtube);
    qInfo("Real-engine Any/GTUBE: %s", qPrintable(r.detail));
    require(r.verdict == V::Spam && r.results.value("spamassassin").toMap().value("score").toDouble() >= 5.0
        && r.results.value("bogofilter").toMap().value("verdict").toString() == "unsure",
        "real SpamAssassin catches GTUBE even with a fresh Bogofilter");
    if (freshSqlite) {
        const auto dir = LocalSpam::directory(key, "spamassassin");
        require(QFileInfo::exists(dir + "/native-sqlite/bayes.sqlite")
                && !QFileInfo::exists(dir + "/bayes_toks"), "fresh SpamAssassin selects SQLite");
        require(!QFileInfo::exists(LocalSpam::directory(key, "bogofilter") + "/wordlist.db"),
                "cold Bogofilter scan does not train a model");
    }
    c.combination = "all";
    require(LocalSpam::saveConfig(key, c), "temporary unanimous policy");
    require(run(spam,key,c,A::Scan,gtube).verdict == V::Unsure, "untrained bogo cannot supply a positive vote");
    const QByteArray ham = "From: test@example.invalid\nTo: test@example.invalid\n"
        "Subject: Synthetic appointment\nMessage-ID: <ham@example.invalid>\n\n"
        "Meeting schedule project review appointment calendar team agenda.\n";
    const QByteArray junk = "From: test@example.invalid\nTo: test@example.invalid\n"
        "Subject: Synthetic unwanted advertisement\nMessage-ID: <spam@example.invalid>\n\n"
        "Prize winner lottery marketing promotion jackpot offer.\n";
    r = run(spam,key,c,A::Ham,ham);
    qInfo("Real-engine ham training: %s", qPrintable(r.detail));
    require(r.verdict == V::Learned, "both real engines learn synthetic ham");
    if (freshSqlite) {
        const auto dir = LocalSpam::directory(key, "bogofilter");
        QFile marker(dir + "/native-sqlite-v1");
        require(QFileInfo::exists(dir + "/native-sqlite/wordlist.db")
                && !QFileInfo::exists(dir + "/wordlist.db")
                && marker.open(QIODevice::ReadOnly) && marker.readAll() == "backend=sqlite\n",
                "first Bogofilter training creates and activates native SQLite");
    }
    r = run(spam,key,c,A::Spam,junk);
    qInfo("Real-engine spam training: %s", qPrintable(r.detail));
    require(r.verdict == V::Learned, "both real engines learn synthetic spam");
    r = run(spam,key,c,A::Scan,gtube);
    qInfo("Real-engine classification after training: %s", qPrintable(r.detail));
    require(r.verdict != V::Error && r.results.value("bogofilter").toMap().contains("score"),
        "trained real Bogofilter produces a parseable score");
    auto stored = r.results;
    for (auto i = stored.begin(); i != stored.end(); ++i) {
        auto item = i.value().toMap();
        item.insert("scanned_at", qint64(123));
        i.value() = item;
    }
    LocalSpam::Result projected;
    require(LocalSpam::recalculate(key,c,LocalSpam::fingerprint(gtube),stored,projected)
        && projected.verdict == r.verdict, "real-engine stored scores reproduce the original policy");
    qInfo("Real-engine stored-score projection: %s", qPrintable(projected.detail));
    if (freshSqlite) {
        const auto hamResult = run(spam,key,c,A::Scan,ham);
        const auto spamResult = run(spam,key,c,A::Scan,junk);
        require(hamResult.verdict == V::Ham && spamResult.verdict == V::Spam,
                "new SQLite models retain explicit ham and spam training");
        for (const QString &engine : c.engines) {
            require(hamResult.results.value(engine).toMap().contains("score")
                    && spamResult.results.value(engine).toMap().contains("score"),
                    "new SQLite models classify real mail samples");
        }
        qInfo("localspamtest: fresh native SQLite integration passed");
    }
    if (migrate) {
        QMap<QString, LocalSpamLedger::Source> beforeMigration;
        for (const QString &engine : c.engines) {
            LocalSpamLedger::Source source;
            require(LocalSpamLedger::currentSource(key, engine, LocalSpam::directory(key, engine), source),
                    "ledger source exists before migration");
            beforeMigration.insert(engine, source);
        }
        // The helper sees only the isolated test root and ledger. Do not
        // start it against the default XDG paths from a test.
        QProcess conversion;
        conversion.setProcessChannelMode(QProcess::MergedChannels);
        conversion.start(QStringLiteral("python3"), {QStringLiteral("packaging/migrate-spam-sqlite.py"),
            QStringLiteral("--apply"), QStringLiteral("--root"), QFileInfo(LocalSpam::directory(key)).absolutePath(),
            QStringLiteral("--mail-db"), QSqlDatabase::database(QStringLiteral("mailstore"), false).databaseName()});
        const bool finished = conversion.waitForFinished(180000);
        qInfo("Native migration: %s", conversion.readAll().constData());
        require(finished && conversion.exitStatus() == QProcess::NormalExit && conversion.exitCode() == 0,
                "offline migration of isolated native models (run from project root, Mailove closed)");
        const auto saDir = LocalSpam::directory(key, "spamassassin");
        const auto bogoDir = LocalSpam::directory(key, "bogofilter");
        require(QFileInfo::exists(saDir + "/bayes_toks") && QFileInfo::exists(bogoDir + "/wordlist.db")
            && QFileInfo::exists(saDir + "/native-sqlite/bayes.sqlite")
            && QFileInfo::exists(bogoDir + "/native-sqlite/wordlist.db"), "both original and migrated models retained");
        require(!LocalSpam::recalculate(key,c,LocalSpam::fingerprint(gtube),stored,projected),
            "migration invalidates pre-conversion cached scores");
        // Distinguish the SQL ledger from a failure to run the migrated
        // classifier. Both must work; a successful export is not enough.
        for (const QString &engine : c.engines) {
            const auto before = beforeMigration.value(engine);
            LocalSpamLedger::Source after;
            int hamState = 0, spamState = 0;
            const bool sourceOk = LocalSpamLedger::currentSource(key, engine, LocalSpam::directory(key, engine), after);
            const bool hamOk = LocalSpamLedger::lookup(key, engine, LocalSpam::fingerprint(ham), hamState);
            const bool spamOk = LocalSpamLedger::lookup(key, engine, LocalSpam::fingerprint(junk), spamState);
            qInfo("Post-migration ledger %s: source=%s revision=%lld->%lld ham=%d spam=%d",
                  qPrintable(engine), sourceOk ? "ok" : "error", static_cast<long long>(before.revision),
                  static_cast<long long>(after.revision), hamState, spamState);
            require(sourceOk && after.generation == before.generation && after.revision == before.revision + 1
                    && hamOk && spamOk && hamState == 2 && spamState == 1,
                    "SQL training ledger preserved across native migration");
        }
        const auto hamResult = run(spam,key,c,A::Scan,ham);
        qInfo("Post-migration synthetic HAM: %s", qPrintable(hamResult.detail));
        const auto spamResult = run(spam,key,c,A::Scan,junk);
        qInfo("Post-migration synthetic SPAM: %s", qPrintable(spamResult.detail));
        const auto validManual = [&c](const LocalSpam::Result &result, const QString &verdict) {
            for (const QString &engine : c.engines) {
                const auto item = result.results.value(engine).toMap();
                if (item.value("verdict").toString() != verdict || !item.value("manual_override").toBool()
                    || !item.contains("score")) return false;
            }
            return true;
        };
        const bool preserved = hamResult.verdict == V::Ham && spamResult.verdict == V::Spam
            && validManual(hamResult, QStringLiteral("ham")) && validManual(spamResult, QStringLiteral("spam"));
        if (!preserved) {
            qWarning("Synthetic HAM results: %s", QJsonDocument::fromVariant(hamResult.results).toJson(QJsonDocument::Compact).constData());
            qWarning("Synthetic SPAM results: %s", QJsonDocument::fromVariant(spamResult.results).toJson(QJsonDocument::Compact).constData());
        }
        require(preserved, "manual learning preserved across native migration");
        const QByteArray more = "From: test@example.invalid\nSubject: New training after migration\n"
            "Message-ID: <new@example.invalid>\n\nA new synthetic advertisement sample.\n";
        const auto learned = run(spam,key,c,A::Spam,more);
        qInfo("Post-migration synthetic learning: %s", qPrintable(learned.detail));
        require(learned.verdict == V::Learned, "both migrated SQLite engines continue learning");
        r = run(spam,key,c,A::Scan,gtube);
        qInfo("Real-engine SQLite classification: %s", qPrintable(r.detail));
        require(r.verdict != V::Error && r.results.value("spamassassin").toMap().contains("score")
            && r.results.value("bogofilter").toMap().contains("score"), "both migrated engines produce real scores");
        qInfo("localspamtest: native SQLite migration integration passed");
    }
    if (migrate || freshSqlite) {
        const QList<QByteArray> samples{ham, gtube, junk};
        for (const bool xs : {false, true}) {
            c.compiledRules = xs;
            c.batchSize = 50;
            require(LocalSpam::saveConfig(key, c), "save native batch config");
            QList<LocalSpam::Result> singles;
            for (const auto &sample : samples) singles.append(run(spam,key,c,A::Scan,sample));
            const auto batched = runBatch(spam,key,c,samples);
            for (qsizetype i = 0; i < samples.size(); ++i) {
                require(batched.at(i).verdict == singles.at(i).verdict && batched.at(i).verdict != V::Error,
                        "native batch matches single aggregate verdict");
                for (const auto &engine : c.engines) {
                    const auto a = singles.at(i).results.value(engine).toMap();
                    const auto b = batched.at(i).results.value(engine).toMap();
                    require(a.value("score") == b.value("score") && a.value("raw_verdict") == b.value("raw_verdict")
                            && a.value("verdict") == b.value("verdict") && a.value("manual_override") == b.value("manual_override")
                            && a.value("model_revision") == b.value("model_revision"), "native batch preserves scores and manual decisions");
                    if (engine == "spamassassin") {
                        require(b.value("batch_size").toInt() == samples.size(), "native batch path actually used");
                        require(b.contains("xs_calls") && (xs || b.value("xs_calls").toInt() == 0), "native compiled toggle is respected");
                    }
                }
            }
        }
        qInfo("localspamtest: real native SQLite batch equivalence passed (XS off/on)");
    }
    if (freshSqlite) {
        c.engines = {QStringLiteral("spamassassin")};
        c.compiledRules = true;
        c.txrep = true;
        c.txrepFactor = 25;
        require(LocalSpam::saveConfig(key, c), "save isolated native TxRep configuration");
        const QByteArray date = QDateTime::currentDateTimeUtc().toString(Qt::RFC2822Date).toLatin1();
        QList<QByteArray> probes;
        for (int i = 1; i <= 3; ++i) {
            // Deliberately reuse an untrusted Message-ID; the complete MIME
            // fingerprints must still identify three distinct messages.
            probes.append("From: <txrep-probe@example.invalid>\r\nTo: <recipient@example.invalid>\r\nDate: " + date
                + "\r\nMessage-ID: <shared@example.invalid>\r\nSubject: Mailove reputation test " + QByteArray::number(i)
                + "\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nSynthetic reputation test "
                + QByteArray::number(i) + ".\r\n");
        }
        auto first = run(spam,key,c,A::Scan,probes.first());
        require(first.verdict != V::Error && first.results.value("spamassassin").toMap().contains("txrep_delta"),
                "native TxRep single scan returns actual adjustment");
        auto batched = runBatch(spam,key,c,probes);
        for (const auto &result : batched) {
            const auto item = result.results.value("spamassassin").toMap();
            require(result.verdict != V::Error && item.value("batch_size").toInt() == 3
                    && item.value("txrep_factor").toInt() == 25 && item.contains("txrep_delta"),
                    "native TxRep batch commits and returns per-message adjustments");
        }
        const QString path = LocalSpam::directory(key, "spamassassin") + "/native-sqlite/txrep.sqlite";
        auto snapshot = [&] {
            const QString connection = QStringLiteral("txrep-test-snapshot");
            QList<QStringList> rows;
            {
                auto db = QSqlDatabase::addDatabase("QSQLITE", connection);
                db.setDatabaseName(path);
                db.setConnectOptions("QSQLITE_OPEN_READONLY");
                require(db.open(), "read isolated TxRep database");
                QSqlQuery q(db);
                require(q.exec("SELECT COUNT(*) FROM mailove_txrep_seen") && q.next() && q.value(0).toInt() == 3,
                        "three distinct fingerprints recorded, not four observations");
                require(q.exec("SELECT SUM(msgcount) FROM txrep WHERE email='txrep-probe@example.invalid'")
                        && q.next() && q.value(0).toInt() == 3, "native sender count matches distinct messages");
                require(q.exec("SELECT username,email,ip,signedby,msgcount,totscore FROM txrep ORDER BY username,email,ip,signedby"),
                        "read native reputation records");
                while (q.next()) {
                    QStringList row;
                    for (int i = 0; i < 6; ++i) row.append(q.value(i).toString());
                    rows.append(row);
                }
                q.finish();
                db.close();
            }
            QSqlDatabase::removeDatabase(connection);
            return rows;
        };
        const auto initial = snapshot();
        const auto repeated = runBatch(spam,key,c,probes);
        for (const auto &result : repeated) require(result.verdict != V::Error, "repeat TxRep batch succeeds");
        require(snapshot() == initial, "repeated scans cannot grow or alter reputation records");
        auto measurement = repeated.first().results;
        auto item = measurement.value("spamassassin").toMap();
        item.insert("scanned_at", qint64(123));
        measurement.insert("spamassassin", item);
        require(!LocalSpam::recalculate(key,c,LocalSpam::fingerprint(probes.first()),measurement,projected),
                "TxRep historic scores require a real scan");
        auto manualSnapshot = [&](int expectedLabels, int expectedSpam, int expectedHam) {
            const QString connection = QStringLiteral("txrep-test-manual-snapshot");
            QList<QStringList> rows;
            {
                auto db = QSqlDatabase::addDatabase("QSQLITE", connection);
                db.setDatabaseName(path);
                db.setConnectOptions("QSQLITE_OPEN_READONLY");
                require(db.open(), "read isolated TxRep manual labels");
                QSqlQuery q(db);
                require(q.exec("PRAGMA user_version") && q.next() && q.value(0).toInt() == 1,
                        "manual reputation schema is active");
                require(q.exec("SELECT COUNT(*),COALESCE(SUM(label=1),0),COALESCE(SUM(label=2),0) FROM mailove_txrep_manual")
                        && q.next() && q.value(0).toInt() == expectedLabels && q.value(1).toInt() == expectedSpam
                        && q.value(2).toInt() == expectedHam, "exact number and class of reputation labels");
                require(q.exec("SELECT COUNT(DISTINCT m.fingerprint),COALESCE(SUM(CASE m.label WHEN 1 THEN 20 ELSE -20 END),0) "
                               "FROM mailove_txrep_manual m WHERE EXISTS(SELECT 1 FROM mailove_txrep_manual_keys k "
                               "WHERE k.fingerprint=m.fingerprint AND k.email='txrep-probe@example.invalid')")
                        && q.next() && q.value(0).toInt() == expectedLabels
                        && q.value(1).toInt() == (expectedSpam - expectedHam) * 20,
                        "each confirmed sender contributes exactly one signed manual observation");
                require(q.exec("SELECT fingerprint,email,ip,signedby FROM mailove_txrep_manual_keys ORDER BY 1,2,3,4"),
                        "read immutable manual reputation identity keys");
                while (q.next()) {
                    QStringList row;
                    for (int i = 0; i < 4; ++i) row.append(q.value(i).toString());
                    rows.append(row);
                }
                q.finish();
                db.close();
            }
            QSqlDatabase::removeDatabase(connection);
            return rows;
        };
        require(manualSnapshot(0,0,0).isEmpty(), "scanning does not fabricate manual evidence");
        require(run(spam,key,c,A::Spam,probes.first()).verdict == V::Learned && snapshot() == initial,
                "manual SPAM updates evidence but leaves native observations intact");
        const auto firstKeys = manualSnapshot(1,1,0);
        require(!firstKeys.isEmpty(), "native learner supplies actual sender identity keys");
        require(run(spam,key,c,A::Spam,probes.first()).verdict == V::Learned
                && manualSnapshot(1,1,0) == firstKeys && snapshot() == initial,
                "repeated SPAM is exactly idempotent");
        require(run(spam,key,c,A::Ham,probes.first()).verdict == V::Learned
                && manualSnapshot(1,0,1) == firstKeys && snapshot() == initial,
                "SPAM to HAM changes only one label, not its keys or native observations");
        // Compare the actual adjustment for a new message against the same
        // isolated native model with the manual overlay absent. The native
        // table must receive only the new scan observation, not the overlay.
        const QString saved = path + ".test-snapshot";
        require(!QFileInfo::exists(path + "-wal") && QFile::copy(path, saved), "save disposable reputation model");
        const QByteArray extra = probes.last() + "New independent reputation sample.\r\n";
        const auto withManual = run(spam,key,c,A::Scan,extra);
        require(withManual.verdict != V::Error, "scan new mail with manual reputation overlay");
        const double withDelta = withManual.results.value("spamassassin").toMap().value("txrep_delta").toDouble();
        auto restore = [&] {
            require(!QFileInfo::exists(path + "-wal") && QFile::remove(path) && QFile::copy(saved,path),
                    "restore only the isolated test reputation model");
        };
        restore();
        {
            const QString connection = QStringLiteral("txrep-test-no-overlay");
            {
                auto db = QSqlDatabase::addDatabase("QSQLITE", connection);
                db.setDatabaseName(path);
                require(db.open(), "open disposable comparison model");
                QSqlQuery q(db);
                require(db.transaction() && q.exec("DELETE FROM mailove_txrep_manual_keys")
                        && q.exec("DELETE FROM mailove_txrep_manual") && db.commit(), "remove only comparison overlay");
                q.finish();
                db.close();
            }
            QSqlDatabase::removeDatabase(connection);
        }
        const auto withoutManual = run(spam,key,c,A::Scan,extra);
        require(withoutManual.verdict != V::Error, "scan same new mail without manual reputation overlay");
        const double withoutDelta = withoutManual.results.value("spamassassin").toMap().value("txrep_delta").toDouble();
        require(withDelta < withoutDelta, "confirmed HAM decreases a new sender's actual TxRep adjustment");
        restore();
        require(QFile::remove(saved), "remove isolated comparison snapshot");
        c.txrep = false;
        require(LocalSpam::saveConfig(key, c), "disable isolated TxRep");
        require(!LocalSpam::recalculate(key,c,LocalSpam::fingerprint(probes.first()),measurement,projected),
                "disabling TxRep cannot reuse a reputation-influenced score");
        require(run(spam,key,c,A::Scan,probes.first()).verdict != V::Error && snapshot() == initial
                && manualSnapshot(1,0,1) == firstKeys, "disabled TxRep scoring leaves reputation untouched");
        require(run(spam,key,c,A::Spam,probes.first()).verdict == V::Learned
                && manualSnapshot(1,1,0) == firstKeys && snapshot() == initial,
                "correction synchronizes existing evidence even with scoring off");
        require(run(spam,key,c,A::Ham,probes.at(1)).verdict == V::Learned
                && manualSnapshot(1,1,0) == firstKeys, "scoring off creates no new reputation evidence");
        c.txrep = true;
        require(LocalSpam::saveConfig(key, c), "reenable isolated TxRep");
        require(run(spam,key,c,A::Ham,probes.at(1)).verdict == V::Learned
                && !manualSnapshot(2,1,1).isEmpty() && snapshot() == initial,
                "explicit training can add missing reputation evidence for an already Bayes-learned message");
        qInfo("localspamtest: native TxRep scan/batch, reversible manual labels, effective overlay and Bayes relearning passed");
    }
    qInfo("localspamtest: real-engine integration checks passed; no production mail or database used");
    return 0;
}

// Production uses the already-open MailStore connection. Standalone tests
// supply exactly the same connection name, but only to an isolated file.
struct TestLedgerDb {
    QSqlDatabase db;
    explicit TestLedgerDb(const QString &path)
    {
        db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), QStringLiteral("mailstore"));
        db.setDatabaseName(path);
        require(db.open(), "open isolated SQLite ledger");
        QSqlQuery q(db);
        require(q.exec("PRAGMA journal_mode=WAL") && q.exec("PRAGMA synchronous=NORMAL"), "test WAL policy");
    }
    ~TestLedgerDb()
    {
        db.close();
        db = QSqlDatabase();
        QSqlDatabase::removeDatabase(QStringLiteral("mailstore"));
    }
};

void mockWordlist(const QString &account)
{
    const QString dir = LocalSpam::directory(account, "bogofilter");
    require(QDir().mkpath(dir), "mock wordlist directory");
    QFile wordlist(dir + "/wordlist.db");
    require(wordlist.open(QIODevice::WriteOnly), "mock wordlist file");
}
}

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    if (app.arguments().contains(QStringLiteral("--fake-sa-batch"))) return fakeSaBatch(app.arguments());
    QTemporaryDir tmp;
    require(tmp.isValid(), "temporary dir");
    qputenv("XDG_DATA_HOME", tmp.path().toUtf8());
    TestLedgerDb testDb(tmp.path() + "/mailove.db");
    if (app.arguments().contains(QStringLiteral("--real-engines-fresh-sqlite"))) return realEngines(false, true);
    if (app.arguments().contains(QStringLiteral("--real-engines-sqlite"))) return realEngines(true);
    if (app.arguments().contains(QStringLiteral("--real-engines"))) return realEngines();
    // Viewer-only TxRep component: a zero adjustment must not be hidden, and
    // a scan without reputation must never be shown as an invented zero.
    {
        using LocalSpamDisplay::txrepRow;
        QVariantMap sa{{"score", 12.5}, {"verdict", QStringLiteral("spam")}};
        require(txrepRow(sa, false, 25).isEmpty(), "no TxRep row if disabled and never measured");
        auto row = txrepRow(sa, true, 25);
        require(row.value("verdict").toString() == "unscanned" && !row.contains("score"),
                "enabled TxRep without a measurement is not a numeric zero");
        sa.insert("txrep_factor", 25);
        for (double delta : {0.0, 1.25, -0.75}) {
            sa.insert("txrep_delta", delta);
            row = txrepRow(sa, true, 25);
            require(row.value("component").toString() == "txrep" && row.contains("score")
                && row.value("score").toDouble() == delta && !row.value("historical").toBool()
                && !row.contains("threshold") && !row.contains("verdict"),
                "actual positive, negative and zero adjustments are display-only");
        }
        require(txrepRow(sa, true, 50).value("historical").toBool()
            && txrepRow(sa, false, 25).value("historical").toBool(),
            "last measured adjustment stays visible when settings change");
        sa.remove("txrep_delta");
        require(!txrepRow(sa, true, 25).contains("score"), "missing adjustment remains unscanned");
        sa.insert("verdict", QStringLiteral("error"));
        require(txrepRow(sa, true, 25).value("verdict").toString() == "error",
                "failed SA scan does not invent a TxRep result");
    }
    // Preserve the original mock DBM/BDB fixtures. Explicitly exercise fresh
    // automatic model selection separately below, without system filters.
    LocalSpam::useLegacyFixtureForTests(true);
    qputenv("PATH", tmp.path().toUtf8() + ':' + qgetenv("PATH"));
    script(tmp.path()+"/bogofilter", R"SH(#!/bin/sh
case "$*" in
  *-Ns|*-Sn|*-s|*-n) cat >/dev/null; : > wordlist.db; printf '%s\n' "$*" >> calls; exit 0;;
  *-T*)
    text=$(cat); [ -f wordlist.db ] || exit 3
    case "$text" in
      *failure*|*bogoerror*) exit 3;;
      *bogo-exp-lower*) printf 'H 2.4e-08  \n'; exit 1;;
      *bogo-exp-upper*) printf 'H 4.2E-05\n'; exit 1;;
      *bogo-zero*) echo 'H 0'; exit 1;;
      *bogo-one*) echo 'S 1'; exit 0;;
      *bogo-bad-decimal*) echo 'H 0.1.2'; exit 1;;
      *bogo-bad-exponent*) echo 'H 2e-'; exit 1;;
      *bogo-overflow*) echo 'S 9e+999'; exit 0;;
      *bogo-out-of-range*) echo 'S 1.01'; exit 0;;
      *bogo-negative*) echo 'H -0.1'; exit 1;;
      *bogo-nan*) echo 'H nan'; exit 1;;
      *bogo-wrong-exit*) echo 'H 0.1'; exit 0;;
      *bogo-extra-output*) printf 'H 0.1\nS 1\n'; exit 1;;
      *disagree*) echo 'H 0.100000'; exit 1;;
      *uncertain*) echo 'U 0.500000'; exit 2;;
      *clean*) echo 'H 0.100000'; exit 1;;
      *) echo 'S 0.999900'; exit 0;;
    esac;;
esac
exit 3
)SH");
    script(tmp.path()+"/spamassassin", R"SH(#!/bin/sh
nonce=''
for arg in "$@"; do
  case "$arg" in 'add_header all Mailove-Result '*) set -- $arg; nonce="$4";; esac
done
text=$(cat)
case "$text" in *failure*) exit 3;; *spoof*) printf 'X-Spam-Mailove-Result: fake Yes 99\n\n'; exit 0;; esac
case "$text" in *clean*) printf 'X-Spam-Mailove-Result: %s No -1.0\n\n' "$nonce";; *) printf 'X-Spam-Mailove-Result: %s Yes 9.0\n\n' "$nonce";; esac
exit 0
)SH");
    script(tmp.path()+"/sa-learn", R"SH(#!/bin/sh
cat >/dev/null
case "$*" in *BayesStore::SQL*) [ -f bayes.sqlite ] || exit 3;; *) : > bayes_toks; : > bayes_seen;; esac
printf '%s\n' "$*" >> calls
printf 'Learned tokens from 1 message(s) (1 message(s) examined)\n'
exit 0
)SH");
    LocalSpam spam;
    using A = LocalSpam::Action;
    using V = LocalSpam::Verdict;
    const QString a = "first@example.org", b = "second@example.org";
    LocalSpam::Config c;
    require(!LocalSpam::config(a).enabled && c.retention == 0, "default is opt-in and no retention");
    c.enabled = true; c.engines = {QStringLiteral("bogofilter")}; c.folder = "Spam A";
    require(LocalSpam::saveConfig(a, c), "save first config");
    auto second = c; second.folder = "Junk B"; second.intensities["bogofilter"] = 75;
    require(LocalSpam::saveConfig(b, second), "save second config");
    require(LocalSpam::config(a) == c && LocalSpam::config(b) == second, "per-account config");
    // Exercise the same map round trip used by MailClient/QML, and inspect
    // the actual INI rather than only testing the in-memory Config struct.
    const QString reputationAccount = "txrep-settings@example.org";
    auto reputationConfig = c;
    reputationConfig.engines = {QStringLiteral("spamassassin"), QStringLiteral("bogofilter")};
    require(LocalSpam::saveConfig(reputationAccount, reputationConfig), "initial reputation settings");
    auto form = LocalSpam::config(reputationAccount).toMap();
    form.insert("txrep", true);
    form.insert("txrepFactor", 37);
    auto requested = LocalSpam::Config::fromMap(form);
    require(LocalSpam::saveConfig(reputationAccount, requested)
        && LocalSpam::config(reputationAccount) == requested, "persist TxRep enable and factor");
    {
        QSettings ini(LocalSpam::directory(reputationAccount) + "/settings.ini", QSettings::IniFormat);
        require(ini.contains("txrep") && ini.value("txrep").toBool()
            && ini.contains("txrepFactor") && ini.value("txrepFactor").toInt() == 37,
            "TxRep settings are present in the account INI");
    }
    form = LocalSpam::config(reputationAccount).toMap();
    form.insert("txrepFactor", 0);
    requested = LocalSpam::Config::fromMap(form);
    require(LocalSpam::saveConfig(reputationAccount, requested)
        && LocalSpam::config(reputationAccount) == requested && requested.txrep && requested.txrepFactor == 0,
        "zero reputation factor persists while enabled");
    form.insert("txrep", false);
    requested = LocalSpam::Config::fromMap(form);
    require(LocalSpam::saveConfig(reputationAccount, requested)
        && LocalSpam::config(reputationAccount) == requested && !requested.txrep,
        "disabling TxRep persists");
    require(LocalSpam::config(a) == c && LocalSpam::config(b) == second,
        "TxRep setting changes do not affect other accounts");
    require(LocalSpam::Config::fromMap(QJsonDocument::fromJson(
        QJsonDocument::fromVariant(requested.toMap()).toJson(QJsonDocument::Compact)).toVariant().toMap()) == requested,
        "persisted scan queue JSON round trip preserves complete filter configuration");
    require(LocalSpam::directory(a, c.engines.first()) != LocalSpam::directory(b, c.engines.first()), "per-account directories");
    require(LocalSpam::available("bogofilter") && LocalSpam::available("spamassassin"), "detect optional programs");
    // These mock classifiers stand in for existing trained databases. The
    // real cold-start path gets separate tests below with an empty directory.
    mockWordlist(a);
    mockWordlist(b);
    const QByteArray raw = "Subject: sample\r\n\r\nHello\r\n";
    require(LocalSpam::fingerprint(raw) == LocalSpam::fingerprint("Subject: sample\n\nHello\n"), "line endings normalize");
    require(run(spam,a,c,A::Scan,raw,{},[] { return false; }).verdict == V::Error,
        "obsolete queued single scan cannot start a classifier");
    auto withScanTime = [](QVariantMap results) {
        for (auto i = results.begin(); i != results.end(); ++i) {
            auto item = i.value().toMap();
            item.insert("scanned_at", qint64(123));
            i.value() = item;
        }
        return results;
    };
    const auto original = run(spam,a,c,A::Scan,raw);
    require(original.verdict == V::Spam, "bogo spam");
    const auto savedBogo = withScanTime(original.results);
    LocalSpam::Result projected;
    const auto key = LocalSpam::fingerprint(raw);
    require(LocalSpam::recalculate(a,c,key,savedBogo,projected) && projected.verdict == V::Spam,
        "same policy reconstructs a stored raw verdict");
    require(!LocalSpam::recalculate(b,second,key,savedBogo,projected), "another account cannot reuse the source");
    auto middle = savedBogo;
    auto scoreItem = middle.value("bogofilter").toMap();
    scoreItem["score"] = .96; scoreItem["raw_verdict"] = "unsure"; scoreItem["verdict"] = "unsure";
    middle["bogofilter"] = scoreItem;
    auto stronger = c; stronger.intensities["bogofilter"] = 75;
    require(LocalSpam::recalculate(a,stronger,key,middle,projected) && projected.verdict == V::Spam
        && projected.results.value("bogofilter").toMap().value("scanned_at").toLongLong() == 123,
        "new bogo cutoff changes verdict but retains original scan time");
    require(LocalSpam::recalculate(a,c,key,middle,projected) && projected.verdict == V::Unsure,
        "bogo unsure remains distinct from ham");
    scoreItem["score"] = LocalSpam::threshold(stronger,"bogofilter"); middle["bogofilter"] = scoreItem;
    require(!LocalSpam::recalculate(a,stronger,key,middle,projected), "rounded boundary cannot supply a cached verdict");
    scoreItem.remove("model_generation"); middle["bogofilter"] = scoreItem;
    require(!LocalSpam::recalculate(a,c,key,middle,projected), "legacy result without source identity cannot be reused");
    require(run(spam,a,c,A::Scan,"Subject: clean\n\nclean").verdict == V::Ham, "bogo ham");
    // Native -T prints six significant digits, including scientific notation
    // for very small HAM probabilities. Do not lose scores or accept bogus
    // records just because the external program used a normal exit code.
    const auto checkBogo = [&](const QByteArray &sample, V expected, double expectedScore) {
        const auto result = run(spam,a,c,A::Scan,"Subject: synthetic\n\n" + sample);
        const auto item = result.results.value("bogofilter").toMap();
        require(result.verdict == expected && item.contains("score"), "valid Bogofilter score format");
        require(std::abs(item.value("score").toDouble() - expectedScore) < 1e-15,
                "Bogofilter score retained exactly within floating-point tolerance");
    };
    checkBogo("bogo-exp-lower", V::Ham, 2.4e-8);
    checkBogo("bogo-exp-upper", V::Ham, 4.2e-5);
    checkBogo("bogo-zero", V::Ham, 0.0);
    checkBogo("bogo-one", V::Spam, 1.0);
    for (const QByteArray &sample : QList<QByteArray>{"bogo-bad-decimal", "bogo-bad-exponent",
            "bogo-overflow", "bogo-out-of-range", "bogo-negative", "bogo-nan",
            "bogo-wrong-exit", "bogo-extra-output"}) {
        const auto result = run(spam,a,c,A::Scan,"Subject: synthetic\n\n" + sample);
        require(result.verdict == V::Error && !result.results.value("bogofilter").toMap().contains("score"),
                "invalid Bogofilter score or exit status must not produce a verdict");
    }
    require(run(spam,a,c,A::Scan,"Subject: uncertain\n\nuncertain").verdict == V::Unsure, "bogo unsure");
    require(run(spam,a,c,A::Scan,"Subject: failure\n\nfailure").verdict == V::Error, "bogo error is not spam");
    require(run(spam,a,c,A::Spam,raw).verdict == V::Learned, "learn spam");
    require(run(spam,a,c,A::Spam,raw).verdict == V::Learned, "duplicate is idempotent");
    require(run(spam,a,c,A::Ham,raw).verdict == V::Learned, "reverse to ham");
    const auto overridden = run(spam,a,c,A::Scan,raw);
    require(overridden.verdict == V::Ham, "manual ham beats automatic spam");
    require(!LocalSpam::recalculate(a,c,key,savedBogo,projected), "learning invalidates previous model revision");
    require(LocalSpam::recalculate(a,stronger,key,withScanTime(overridden.results),projected)
        && projected.verdict == V::Ham, "stored projection respects explicit ham decision at new cutoff");
    const auto rawResult = overridden.results.value("bogofilter").toMap();
    require(rawResult.value("raw_verdict").toString() == "spam"
        && rawResult.value("verdict").toString() == "ham" && rawResult.value("manual_override").toBool()
        && rawResult.value("model_revision").toLongLong() == 2
        && !rawResult.value("model_generation").toString().isEmpty(),
        "raw verdict and model identity survive manual override; duplicate does not increment revision");
    require(run(spam,b,second,A::Scan,raw).verdict == V::Spam, "first account learning cannot affect second");
    QFile log(LocalSpam::directory(a,c.engines.first())+"/calls");
    require(log.open(QIODevice::ReadOnly), "learning commands recorded");
    const auto calls=log.readAll();
    require(calls.count('\n') == 2 && calls.contains("-s\n") && calls.contains("-Sn\n"), "duplicate skip and reversal flags");
    const auto counts = LocalSpam::statistics(a,c.engines.first());
    require(counts.value("spam").toInt() == 0 && counts.value("ham").toInt() == 1, "training counts corrected");
    require(LocalSpam::statistics(b,second.engines.first()).value("ham").toInt() == 0, "separate counts");
    const QByteArray interrupted = "Subject: interrupted\n\nbody";
    {
        const QString dir = LocalSpam::directory(a, "bogofilter");
        LocalSpamLedger::Source source;
        require(LocalSpamLedger::initialize(a, "bogofilter", dir, source), "existing SQL source");
        require(LocalSpamLedger::beginLearning(a, "bogofilter", source,
            LocalSpam::fingerprint(interrupted), 0, 1), "durable interrupted learning intent");
        QSqlQuery q(testDb.db);
        require(q.exec("PRAGMA synchronous") && q.next() && q.value(0).toInt() == 1,
                "training commit restores WAL/NORMAL policy");
    }
    require(run(spam,a,c,A::Ham,interrupted).verdict == V::Error, "ambiguous prior learning not replayed");
    // Migrate a real v3.10.0 ledger without changing its external wordlist.
    const QString oldAccount = "legacy-training@example.org";
    const QString oldDir = LocalSpam::directory(oldAccount, "bogofilter");
    require(LocalSpam::saveConfig(oldAccount, c), "legacy training account config");
    mockWordlist(oldAccount);
    const QByteArray oldSpam = "Subject: old spam\n\nold spam";
    const QByteArray oldHam = "Subject: old ham\n\nold ham";
    const QByteArray oldPending = "Subject: old interrupted\n\npending";
    const QString oldPath = oldDir + "/training.ini";
    {
        QSettings old(oldPath, QSettings::IniFormat);
        old.setValue("learned/" + QString::fromLatin1(LocalSpam::fingerprint(oldSpam)), 1);
        old.setValue("learned/" + QString::fromLatin1(LocalSpam::fingerprint(oldHam)), 2);
        old.setValue("learned/" + QString::fromLatin1(LocalSpam::fingerprint(oldPending)), -1);
        old.sync();
        require(old.status() == QSettings::NoError, "write legacy ledger fixture");
    }
    QFile oldFile(oldPath);
    require(oldFile.open(QIODevice::ReadOnly), "read legacy ledger before migration");
    const auto oldBytes = oldFile.readAll(); oldFile.close();
    const auto oldStats = LocalSpam::statistics(oldAccount, "bogofilter");
    require(oldStats.value("available").toBool() && oldStats.value("spam").toInt() == 1
        && oldStats.value("ham").toInt() == 1 && oldStats.value("uncertain").toInt() == 1,
        "migrate every legacy decision including interrupted state");
    require(run(spam,oldAccount,c,A::Spam,oldSpam).verdict == V::Learned
        && !QFileInfo::exists(oldDir + "/calls"), "imported learned message not learned twice");
    require(run(spam,oldAccount,c,A::Scan,oldHam).verdict == V::Ham, "imported manual ham beats raw score");
    require(run(spam,oldAccount,c,A::Ham,oldPending).verdict == V::Error, "imported interrupted learning not replayed");
    require(run(spam,oldAccount,c,A::Ham,oldSpam).verdict == V::Learned, "reverse migrated decision in SQLite");
    require(oldFile.open(QIODevice::ReadOnly) && oldFile.readAll() == oldBytes,
        "legacy INI retained byte-for-byte, not rewritten"); oldFile.close();
    require(LocalSpam::statistics(oldAccount,"bogofilter").value("ham").toInt() == 2,
        "subsequent statistics use new SQL state, not stale INI");
    {
        QSqlQuery q(testDb.db);
        require(q.prepare("DELETE FROM spam_training WHERE account=?"), "prepare lost-ledger fixture");
        q.addBindValue(oldAccount); require(q.exec(), "simulate missing SQL rows");
        require(q.prepare("DELETE FROM spam_training_sources WHERE account=?"), "prepare lost source");
        q.addBindValue(oldAccount); require(q.exec(), "simulate lost SQL source");
    }
    require(!LocalSpam::statistics(oldAccount,"bogofilter").value("available").toBool()
        && run(spam,oldAccount,c,A::Spam,oldSpam).verdict == V::Error,
        "generation marker prevents stale INI import after SQL ledger loss");
    // Malformed legacy state must not be silently discarded or partly imported.
    const QString invalidAccount = "invalid-training@example.org";
    require(LocalSpam::saveConfig(invalidAccount,c), "invalid training account config");
    mockWordlist(invalidAccount);
    {
        QSettings bad(LocalSpam::directory(invalidAccount,"bogofilter")+"/training.ini", QSettings::IniFormat);
        bad.setValue("learned/"+QString::fromLatin1(LocalSpam::fingerprint(oldSpam)),1);
        bad.setValue("learned/bad-hash",7); bad.sync();
    }
    require(run(spam,invalidAccount,c,A::Scan,oldSpam).verdict == V::Error
        && !LocalSpam::statistics(invalidAccount,"bogofilter").value("available").toBool(),
        "invalid legacy ledger fails closed");
    c.engines={QStringLiteral("spamassassin")};
    require(LocalSpam::saveConfig(a,c), "switch backend");
    require(std::abs(LocalSpam::threshold(c,"spamassassin")-5.0) < .001, "SA default threshold");
    auto low=c; low.intensities["spamassassin"]=0; auto high=c; high.intensities["spamassassin"]=100;
    require(LocalSpam::threshold(low,"spamassassin")==10.0 && LocalSpam::threshold(high,"spamassassin")==1.0, "SA slider endpoints");
    const auto saScan = run(spam,a,c,A::Scan,raw);
    require(saScan.verdict == V::Spam, "SA authentic result header");
    require(LocalSpam::recalculate(a,low,key,withScanTime(saScan.results),projected)
        && projected.verdict == V::Ham, "SA cutoff changes verdict without invoking the classifier");
    auto mixed = c; mixed.engines.append(QStringLiteral("bogofilter")); mixed.combination = "any";
    auto mixedStored = withScanTime(saScan.results);
    mixedStored.insert("bogofilter",withScanTime(overridden.results).value("bogofilter"));
    // The intervening interrupted training changed the bogo model revision.
    require(!LocalSpam::recalculate(a,mixed,key,mixedStored,projected), "one stale filter blocks aggregate projection even in Any mode");
    require(run(spam,a,c,A::Scan,"Subject: clean\n\nclean").verdict == V::Ham, "SA ham result");
    require(run(spam,a,c,A::Scan,"Subject: spoof\n\nspoof").verdict == V::Error, "SA forged result rejected");
    require(run(spam,a,c,A::Scan,"Subject: failure\n\nfailure").verdict == V::Error, "SA failed process rejected");
    require(run(spam,a,c,A::Spam,raw).verdict == V::Learned, "SA learn");
    require(run(spam,a,c,A::Ham,raw).verdict == V::Learned, "SA relearn");
    require(run(spam,a,c,A::Scan,raw).verdict == V::Ham, "SA manual decision");
    require(LocalSpam::statistics(a,"bogofilter").value("ham").toInt()==1, "separate backend ledger");
    // A v1 account keeps its selected engine, threshold and trained database.
    const QString legacy = "legacy@example.org";
    QDir().mkpath(LocalSpam::directory(legacy));
    {
        QSettings old(LocalSpam::directory(legacy)+"/settings.ini", QSettings::IniFormat);
        old.setValue("enabled", true);
        old.setValue("engine", "bogofilter");
        old.setValue("intensity", 72);
        old.setValue("folder", "Spam");
        old.sync();
    }
    const auto migrated = LocalSpam::config(legacy);
    require(migrated.enabled && migrated.engines == QStringList{QStringLiteral("bogofilter")}
        && migrated.intensities.value("bogofilter").toInt() == 72,
        "legacy single-engine settings migrate without changing threshold");
    c.engines = {QStringLiteral("spamassassin"), QStringLiteral("bogofilter")};
    c.intensities["spamassassin"] = 45;
    c.intensities["bogofilter"] = 65;
    c.combination = "any";
    require(LocalSpam::saveConfig(a,c) && LocalSpam::config(a)==c, "persist multiple engines and thresholds");
    const QString fresh = "fresh@example.org";
    require(LocalSpam::saveConfig(fresh, c), "new account with both engines");
    const QByteArray coldSample = "Subject: cold start\n\nsynthetic spam";
    auto coldResult = run(spam,fresh,c,A::Scan,coldSample);
    require(coldResult.verdict == V::Spam
        && coldResult.results.value("bogofilter").toMap().value("verdict").toString() == "unsure"
        && !coldResult.results.value("bogofilter").toMap().contains("score"),
        "fresh untrained bogo cannot veto a positive SA result or fabricate a score");
    auto coldConsensus = c; coldConsensus.combination = "all";
    require(LocalSpam::saveConfig(fresh,coldConsensus), "fresh unanimous config");
    require(run(spam,fresh,coldConsensus,A::Scan,coldSample).verdict == V::Unsure,
        "untrained bogo does not vote for spam in All mode");
    auto coldQuorum = c; coldQuorum.combination = "quorum"; coldQuorum.quorum = 1;
    require(LocalSpam::saveConfig(fresh,coldQuorum), "fresh quorum config");
    require(run(spam,fresh,coldQuorum,A::Scan,coldSample).verdict == V::Spam,
        "one-vote quorum accepts actual SA spam result with untrained bogo");
    require(run(spam,fresh,coldQuorum,A::Ham,"Subject: training example\n\nlegitimate mail").verdict == V::Learned,
        "explicit training creates the previously missing wordlist");
    require(QFile::remove(LocalSpam::directory(fresh,"bogofilter")+"/wordlist.db"), "simulate missing trained database");
    require(run(spam,fresh,coldQuorum,A::Scan,coldSample).verdict == V::Error,
        "a missing previously trained database is a real error and blocks filing");
    auto oldPolicy = c.toMap();
    oldPolicy.remove("combination"); oldPolicy.remove("quorum");
    oldPolicy.insert("requireAll", true);
    require(LocalSpam::Config::fromMap(oldPolicy).combination == "all", "v2 consensus migration");
    oldPolicy.insert("requireAll", false);
    require(LocalSpam::Config::fromMap(oldPolicy).combination == "any", "v2 any migration");
    auto intermediate = c;
    intermediate.engines.append(QStringLiteral("future-engine"));
    intermediate.combination = "quorum"; intermediate.quorum = 2;
    require(intermediate.requiredVotes() == 2, "intermediate two-of-three quorum");
    intermediate.combination = "all";
    require(intermediate.requiredVotes() == 3, "all three");
    intermediate.combination = "any";
    require(intermediate.requiredVotes() == 1, "any of three");
    auto reduced = c.toMap();
    reduced.insert("combination", "quorum"); reduced.insert("quorum", 9);
    require(LocalSpam::Config::fromMap(reduced).quorum == 2, "quorum bounded to enabled engine count");
    reduced.insert("engines", QStringList{QStringLiteral("bogofilter")});
    require(LocalSpam::Config::fromMap(reduced).quorum == 1, "quorum follows engine removal");
    // A previous rescue in one engine must win over the other engine's
    // raw spam verdict even after a new engine is enabled.
    const QString rescuedAccount = "rescued@example.org";
    auto rescueConfig = c;
    rescueConfig.engines = {QStringLiteral("bogofilter")};
    require(LocalSpam::saveConfig(rescuedAccount,rescueConfig), "save single-engine rescue config");
    require(run(spam,rescuedAccount,rescueConfig,A::Ham,raw).verdict == V::Learned, "previous manual rescue");
    require(LocalSpam::saveConfig(rescuedAccount,c), "enable second engine after rescue");
    require(run(spam,rescuedAccount,c,A::Scan,raw).verdict == V::Ham, "new engine cannot undo earlier rescue");
    const QByteArray disagreement = "Subject: disagreement\n\ndisagree";
    auto result = run(spam,a,c,A::Scan,disagreement);
    require(result.verdict == V::Spam && result.results.size() == 2, "any-positive rule uses both engines");
    const auto storedDisagreement = withScanTime(result.results);
    const auto disagreementKey = LocalSpam::fingerprint(disagreement);
    auto unanimous = c; unanimous.combination = "all";
    auto quorum = c; quorum.combination = "quorum"; quorum.quorum = 2;
    require(LocalSpam::recalculate(a,c,disagreementKey,storedDisagreement,projected)
        && projected.verdict == V::Spam, "cached Any accepts one positive");
    require(LocalSpam::recalculate(a,unanimous,disagreementKey,storedDisagreement,projected)
        && projected.verdict == V::Unsure, "cached All refuses conflicting verdicts");
    require(LocalSpam::recalculate(a,quorum,disagreementKey,storedDisagreement,projected)
        && projected.verdict == V::Unsure, "cached quorum needs two votes");
    quorum.quorum = 1;
    require(LocalSpam::recalculate(a,quorum,disagreementKey,storedDisagreement,projected)
        && projected.verdict == V::Spam, "cached quorum changes without rescanning");
    auto incomplete = storedDisagreement; incomplete.remove("bogofilter");
    require(!LocalSpam::recalculate(a,c,disagreementKey,incomplete,projected), "incomplete cache must not vote even in Any mode");
    require(result.results.value("spamassassin").toMap().value("score").toDouble() == 9.0,
        "SpamAssassin actual score retained");
    require(std::abs(result.results.value("bogofilter").toMap().value("score").toDouble() - .1) < .000001,
        "Bogofilter actual score retained independently");
    c.combination = "all";
    require(LocalSpam::saveConfig(a,c) && LocalSpam::config(a)==c, "persist consensus mode");
    require(run(spam,a,c,A::Scan,disagreement).verdict == V::Unsure, "consensus does not file conflicting results");
    require(run(spam,a,c,A::Scan,"Subject: positive\n\nspam").verdict == V::Spam, "consensus when both agree");
    c.combination = "quorum"; c.quorum = 2;
    require(LocalSpam::saveConfig(a,c) && LocalSpam::config(a)==c, "persist two-vote quorum");
    require(run(spam,a,c,A::Scan,disagreement).verdict == V::Unsure, "quorum rejects one positive of two");
    require(run(spam,a,c,A::Scan,"Subject: positive\n\nspam").verdict == V::Spam, "quorum accepts two positives");
    c.quorum = 1;
    require(LocalSpam::saveConfig(a,c), "save one-vote quorum");
    require(run(spam,a,c,A::Scan,disagreement).verdict == V::Spam, "quorum accepts one positive of two");
    require(run(spam,a,c,A::Scan,"Subject: partial\n\nbogoerror").verdict == V::Error, "quorum never overrides a failed filter");
    c.combination = "any";
    require(LocalSpam::saveConfig(a,c), "restore any-positive mode");
    result=run(spam,a,c,A::Scan,"Subject: partial\n\nbogoerror");
    require(result.verdict == V::Error && result.results.size() == 2
        && result.results.value("spamassassin").toMap().contains("score")
        && !result.results.value("bogofilter").toMap().contains("score"), "partial failure blocks moves but retains successful scores");
    const QByteArray both = "Subject: train all\n\nunique training sample";
    require(run(spam,a,c,A::Ham,both).verdict == V::Learned, "teach every enabled engine");
    require(run(spam,a,c,A::Scan,both).verdict == V::Ham, "manual decision survives both raw classifier scores");
    // Debugging is independent from the filtering policy and from other accounts.
    const QString logA = LocalSpam::debugLogPath(a), logB = LocalSpam::debugLogPath(b);
    require(!LocalSpam::debugLogging(a) && !LocalSpam::debugLogging(b)
        && !QFileInfo::exists(logA) && !QFileInfo::exists(logB), "debug log is strictly opt-in");
    require(LocalSpam::setDebugLogging(a, true) && LocalSpam::debugLogging(a)
        && !LocalSpam::debugLogging(b) && LocalSpam::config(a) == c,
        "debug toggle is per-account and independent of classification config");
    const QString unused = "unconfigured@example.org";
    require(LocalSpam::setDebugLogging(unused, true) && !LocalSpam::config(unused).enabled
        && !QFileInfo::exists(LocalSpam::directory(unused) + "/settings.ini"),
        "debugging does not create or enable external filter configuration");
    const QByteArray secret = "From: private-sender@example.invalid\nSubject: PRIVATE_SUBJECT\n\nPRIVATE_BODY";
    const auto context = LocalSpam::debugContext("PRIVATE_FOLDER", 42, "manual_scan");
    require(run(spam,a,c,A::Scan,secret,context).verdict == V::Spam, "debugging preserves verdict");
    require(run(spam,b,second,A::Scan,secret,context).verdict == V::Spam && !QFileInfo::exists(logB),
        "debugging first account never logs second");
    QFile debug(logA);
    require(debug.open(QIODevice::ReadOnly), "open private debug log");
    const QByteArray debugBytes = debug.readAll(); debug.close();
    require(!debugBytes.contains("PRIVATE_SUBJECT") && !debugBytes.contains("PRIVATE_BODY")
        && !debugBytes.contains("private-sender") && !debugBytes.contains("PRIVATE_FOLDER")
        && !debugBytes.contains(a.toUtf8()), "no private message data, addresses or folder names in log");
    bool started = false, finished = false;
    for (const auto &line : debugBytes.split('\n')) {
        if (line.isEmpty()) continue;
        QJsonParseError error;
        const auto json = QJsonDocument::fromJson(line, &error).object();
        require(error.error == QJsonParseError::NoError && !json.value("time").toString().isEmpty(),
            "each debug record is valid timestamped JSON");
        if (json.value("event").toString() == "classification_started") started = true;
        if (json.value("event").toString() == "classification_finished") {
            const auto results = json.value("results").toObject();
            finished = json.value("verdict").toString() == "spam" && json.value("uid").toString() == "42"
                && json.value("positive_votes").toInt() == 2 && json.value("required_votes").toInt() == 1
                && results.value("spamassassin").toObject().value("score").toDouble() == 9.0
                && results.value("bogofilter").toObject().value("score").toDouble() > .99;
        }
    }
    require(started && finished, "debug records include individual scores and aggregate votes");
    require(!(QFileInfo(logA).permissions() & (QFileDevice::ReadGroup | QFileDevice::WriteGroup
        | QFileDevice::ExeGroup | QFileDevice::ReadOther | QFileDevice::WriteOther | QFileDevice::ExeOther)),
        "debug file has owner-only permissions");
    require(LocalSpam::setDebugLogging(a, false) && !LocalSpam::debugLogging(a), "disable debug immediately");
    require(run(spam,a,c,A::Scan,secret,context).verdict == V::Spam, "disabling debugging preserves verdict");
    require(debug.open(QIODevice::ReadOnly), "read retained log after disabling");
    require(debug.readAll() == debugBytes, "disabled log receives no further entries and is retained"); debug.close();
    require(LocalSpam::setDebugLogging(a, true), "reenable debug");
    require(debug.open(QIODevice::ReadWrite) && debug.resize(LocalSpam::debugLogLimit), "fill log to rotation limit");
    debug.close();
    require(LocalSpam::debugLog(a, "rotation_test") && QFileInfo(logA + ".1").size() == LocalSpam::debugLogLimit
        && QFileInfo(logA).size() < LocalSpam::debugLogLimit, "rotate bounded log");
    require(debug.open(QIODevice::ReadWrite) && debug.resize(LocalSpam::debugLogLimit), "fill second log"); debug.close();
    require(LocalSpam::debugLog(a, "second_rotation_test") && QFileInfo(logA + ".1").size() == LocalSpam::debugLogLimit
        && QFileInfo(logA).size() < LocalSpam::debugLogLimit, "replace old backup instead of growing indefinitely");
    // Refuse to follow a symlink while logging. Classifier results must still work.
    QFile sentinel(tmp.path() + "/sentinel");
    require(sentinel.open(QIODevice::WriteOnly) && sentinel.write("unchanged") == 9, "debug symlink sentinel"); sentinel.close();
    require(QFile::remove(logA + ".1") && QFile::link(sentinel.fileName(), logA + ".1"), "simulate unsafe backup path");
    require(!LocalSpam::debugLog(a, "unsafe_path") && run(spam,a,c,A::Scan,secret,context).verdict == V::Spam,
        "logging failure never changes classification");
    require(sentinel.open(QIODevice::ReadOnly) && sentinel.readAll() == "unchanged", "do not touch symlink target"); sentinel.close();
    require(QFile::remove(logA + ".1") && LocalSpam::setDebugLogging(a, false), "clean isolated logging test");
    // Losing the migrated model must never cause the stale original to be
    // used, even if the original wordlist still exists and is readable.
    const QString lost = "lost-native-model@example.org";
    auto lostConfig = c;
    lostConfig.engines = {QStringLiteral("bogofilter")};
    require(LocalSpam::saveConfig(lost,lostConfig), "save native model safety test account");
    mockWordlist(lost);
    const QString lostDir = LocalSpam::directory(lost,"bogofilter");
    QFile nativeMarker(lostDir + "/native-sqlite-v1");
    require(nativeMarker.open(QIODevice::WriteOnly) && nativeMarker.write("backend=sqlite\n") > 0,
        "simulate missing activated native model");
    nativeMarker.close();
    require(run(spam,lost,lostConfig,A::Scan,raw).verdict == V::Error,
        "never fall back after native SQLite activation");
    // Simulate the optional native SQL programs without depending on the
    // system's Perl modules or installed Bogofilter backends. Both real
    // integrations above remain opt-in and use the actual native programs.
    qputenv("MAILOVE_TEST_BINARY", QCoreApplication::applicationFilePath().toUtf8());
    script(tmp.path()+"/perl", R"SH(#!/bin/sh
[ "$*" = '-T -MDBI -MDBD::SQLite -MMail::SpamAssassin -MMail::SpamAssassin::BayesStore::SQL -e 1' ] && exit 0
for arg in "$@"; do case "$arg" in :file:*) exec "$MAILOVE_TEST_BINARY" --fake-sa-batch "$@";; esac; done
while [ "$#" -gt 0 ] && [ "$1" != -- ]; do shift; done
[ "$#" -gt 1 ] || exit 3
shift
exec "$@"
)SH");
    const QString fixture = tmp.path() + "/fake-native-wordlist.db";
    {
        auto db = QSqlDatabase::addDatabase("QSQLITE", "synthetic-wordlist-fixture");
        db.setDatabaseName(fixture);
        require(db.open(), "create synthetic SQLite wordlist fixture");
        QSqlQuery q(db);
        require(q.exec("CREATE TABLE fixture(value INTEGER)"), "write synthetic SQLite fixture");
    }
    QSqlDatabase::removeDatabase("synthetic-wordlist-fixture");
    qputenv("MAILOVE_TEST_WORDLIST_FIXTURE", fixture.toUtf8());
    script(tmp.path()+"/bogofilter-sqlite", R"SH(#!/bin/sh
case "$*" in
  *-Ns|*-Sn|*-s|*-n) cat >/dev/null; [ -f wordlist.db ] || cp "$MAILOVE_TEST_WORDLIST_FIXTURE" wordlist.db || exit 3; exit 0;;
  *-T*) cat >/dev/null; [ -f wordlist.db ] || exit 3; echo 'H 0.00001'; exit 1;;
esac
exit 3
)SH");
    LocalSpam::useLegacyFixtureForTests(false);
    const QString newAccount = "new-native-sqlite@example.org";
    auto newConfig = c;
    newConfig.engines = {QStringLiteral("spamassassin"), QStringLiteral("bogofilter")};
    newConfig.combination = "any";
    require(LocalSpam::saveConfig(newAccount,newConfig), "save fresh SQLite config");
    const auto newSa = LocalSpam::directory(newAccount,"spamassassin");
    const auto newBogo = LocalSpam::directory(newAccount,"bogofilter");
    require(run(spam,newAccount,newConfig,A::Scan,raw).verdict == V::Spam
        && QFileInfo::exists(newSa + "/native-sqlite/bayes.sqlite")
        && !QFileInfo::exists(newSa + "/bayes_toks")
        && !QFileInfo::exists(newBogo + "/wordlist.db"), "fresh scan selects SQLite without bogus bogo score");
    require(run(spam,newAccount,newConfig,A::Ham,raw).verdict == V::Learned,
        "fresh SQLite models learn without migration");
    QFile selected(newBogo + "/native-sqlite-v1");
    require(selected.open(QIODevice::ReadOnly) && selected.readAll() == "backend=sqlite\n"
        && QFileInfo::exists(newBogo + "/native-sqlite/wordlist.db")
        && !QFileInfo::exists(newBogo + "/wordlist.db"), "first native SQLite wordlist is active");
    selected.close();
    require(run(spam,newAccount,newConfig,A::Scan,raw).verdict == V::Ham, "fresh models retain manual ham");
    const QList<QByteArray> batchSamples{raw, raw + "clean", raw + "distinct"};
    const auto nativeBatch = runBatch(spam,newAccount,newConfig,batchSamples);
    require(nativeBatch.at(0).verdict == V::Ham && nativeBatch.at(1).verdict == V::Ham
            && nativeBatch.at(2).verdict == V::Spam, "reverse-order native frames are matched to original messages");
    for (const auto &result : nativeBatch)
        require(result.results.value("spamassassin").toMap().value("batch_size").toInt() == 3,
                "synthetic native batch path actually used");
    qputenv("MAILOVE_TEST_BATCH_MODE", "partial");
    const auto partial = runBatch(spam,newAccount,newConfig,batchSamples);
    qunsetenv("MAILOVE_TEST_BATCH_MODE");
    require(partial.at(2).results.value("spamassassin").toMap().value("batch_size").toInt() == 3
        && partial.at(0).results.value("spamassassin").toMap().value("batch_size").toInt() == 1
        && partial.at(1).results.value("spamassassin").toMap().value("batch_size").toInt() == 1,
        "partial batch retries only unfinished messages");
    qputenv("MAILOVE_TEST_BATCH_MODE", "duplicate");
    const auto corrupt = runBatch(spam,newAccount,newConfig,batchSamples);
    qunsetenv("MAILOVE_TEST_BATCH_MODE");
    for (const auto &result : corrupt)
        require(result.verdict != V::Error && result.results.value("spamassassin").toMap().value("batch_size").toInt() == 1,
                "duplicate frame fails closed and retries single");
    const auto cancelled = runBatch(spam,newAccount,newConfig,batchSamples,false);
    for (const auto &result : cancelled) require(result.verdict == V::Error, "cancelled group cannot classify");
    require(QFile::remove(newBogo + "/native-sqlite/wordlist.db"), "simulate lost fresh SQLite wordlist");
    require(run(spam,newAccount,newConfig,A::Scan,raw).verdict == V::Error
        && !QFileInfo::exists(newBogo + "/wordlist.db"), "never recreate a lost active fresh model");
    require(QFile::remove(newSa + "/native-sqlite/bayes.sqlite"), "simulate lost fresh SQLite Bayes model");
    auto saOnly = newConfig; saOnly.engines = {QStringLiteral("spamassassin")};
    require(LocalSpam::saveConfig(newAccount,saOnly), "check lost Bayes model independently");
    require(run(spam,newAccount,saOnly,A::Scan,raw).verdict == V::Error
        && !QFileInfo::exists(newSa + "/bayes_toks"), "never recreate a lost active Bayes model");
    // Simulate interruption just before first learning was journaled: only
    // a truly empty, revision-zero, explicitly selected wordlist can resume.
    const QString pendingAccount = "pending-native-bogo@example.org";
    auto bogoOnly = newConfig; bogoOnly.engines = {QStringLiteral("bogofilter")};
    require(LocalSpam::saveConfig(pendingAccount,bogoOnly), "save pending bogo config");
    require(run(spam,pendingAccount,bogoOnly,A::Scan,raw).verdict == V::Unsure,
        "cold scan establishes ledger without native learning");
    const auto pendingDir = LocalSpam::directory(pendingAccount,"bogofilter");
    require(QDir().mkpath(pendingDir + "/native-sqlite"), "simulate selected untrained directory");
    QFile pendingMarker(pendingDir + "/native-sqlite-v1");
    require(pendingMarker.open(QIODevice::WriteOnly) && pendingMarker.write("backend=sqlite\nuntrained=1\n") > 0,
        "simulate selected untrained marker");
    pendingMarker.close();
    require(run(spam,pendingAccount,bogoOnly,A::Scan,raw).verdict == V::Unsure,
        "pending first learning has no fabricated score");
    require(run(spam,pendingAccount,bogoOnly,A::Ham,raw).verdict == V::Learned,
        "empty revision-zero first learning can resume");
    // Existing legacy models must not be switched just because optional SQL
    // dependencies appeared later.
    require(run(spam,b,second,A::Scan,raw).verdict == V::Spam
        && !QFileInfo::exists(LocalSpam::directory(b,"bogofilter") + "/native-sqlite-v1"),
        "existing legacy wordlist is not automatically converted");
    c.enabled=false;
    require(LocalSpam::saveConfig(a,c), "disable external filtering");
    require(run(spam,a,c,A::Scan,raw).verdict == V::Error, "disabled cannot run process");
    qInfo("localspamtest: all checks passed");
    return 0;
}
