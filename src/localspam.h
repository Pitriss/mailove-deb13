// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <QObject>
#include <QByteArray>
#include <QQueue>
#include <QStringList>
#include <QVariantMap>
#include <functional>

// A protocol-independent local classifier. Never sends mail, never invokes a
// shell, and never modifies a message. The account key is the same storage
// identity the mail cache uses; directory names are hashes, not user input.
class LocalSpam : public QObject
{
public:
    enum class Action { Scan, Spam, Ham };
    enum class Verdict { Spam, Ham, Unsure, Error, Learned };
    struct Config {
        bool enabled = false;
        QStringList engines;
        QVariantMap intensities{{QStringLiteral("spamassassin"), 50},
                               {QStringLiteral("bogofilter"), 50}};
        // Persist the three policies separately, even when only one engine is enabled.
        QString combination = QStringLiteral("any");
        int quorum = 1;
        int requiredVotes() const;
        QString folder;
        bool autoMove = true;
        bool learn = true;
        int retention = 0;
        bool operator==(const Config &) const = default;
        QVariantMap toMap() const;
        static Config fromMap(const QVariantMap &map);
    };
    struct Result {
        Verdict verdict = Verdict::Error;
        QString detail;
        QVariant score; // invalid if the backend did not produce a numeric score
        bool manuallyLearned = false;
        QVariantMap results; // engine ID -> individual result, never a shared score
        QString rawVerdict; // before an explicit user decision overrides it
        QString modelGeneration;
        qint64 modelRevision = -1; // revision of the local learning ledger; not a full ruleset identity
    };
    using Done = std::function<void(const Result &)>;
    explicit LocalSpam(QObject *parent = nullptr);
    ~LocalSpam() override;
    void stop();
    bool busy() const { return m_running || !m_jobs.isEmpty(); }
    static QString directory(const QString &account, const QString &engine = {});
    static Config config(const QString &account);
    static bool saveConfig(const QString &account, const Config &config);
    static bool available(const QString &engine);
#ifdef MAILOVE_LOCALSPAM_TEST_DIAGNOSTICS
    // The isolated migration integration test must first create DBM/BDB.
    // Not available in the application or its configuration.
    static void useLegacyFixtureForTests(bool enabled);
#endif
    static QVariantMap availability();
    static QVariantMap statistics(const QString &account, const QString &engine);
    static QStringList supportedEngines();
    static QString engineName(const QString &engine);
    static bool anyAvailable(const Config &config);
    static bool allAvailable(const Config &config);
    static double threshold(const Config &config, const QString &engine);
    static QByteArray fingerprint(const QByteArray &raw);
    // Explicit, local-only projection of historic scores onto current policy.
    // No filter execution, migration, learning or message fetching. The model
    // revision covers Mailove learning, not externally changed rules/models.
    // A false return is a cache miss, not a HAM verdict.
    static bool recalculate(const QString &account, const Config &config,
                            const QByteArray &fingerprint, const QVariantMap &stored,
                            Result &result);
    // Diagnostics are independent of classifier settings and never affect a
    // verdict. Only trusted, content-free fields may be passed to debugLog.
    static bool debugLogging(const QString &account);
    static bool setDebugLogging(const QString &account, bool enabled);
    static QString debugLogPath(const QString &account);
    static constexpr qint64 debugLogLimit = 1024 * 1024;
    static bool debugLog(const QString &account, const QString &event, QVariantMap fields = {});
    static QVariantMap debugContext(const QString &folder, qint64 uid, const QString &source);
    // Limits are intentionally independent of the message-cache body limit.
    static constexpr qsizetype maxMessage = 10 * 1024 * 1024;
    void submit(const QString &account, const Config &config, Action action,
                QByteArray raw, Done done, QVariantMap diagnostics = {});
private:
    struct Job {
        QString account;
        Config config;
        QString engine;
        Action action;
        QByteArray raw;
        Done done;
    };
    QQueue<Job> m_jobs;
    qsizetype m_bytes = 0;
    bool m_running = false;
    bool m_stopping = false;
    void submitOne(const QString &account, const Config &config, const QString &engine,
                   Action action, QByteArray raw, Done done);
    void next();
    void finish(Job job, const Result &result);
};
