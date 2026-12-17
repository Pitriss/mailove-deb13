// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <QObject>
#include <QByteArray>
#include <QQueue>
#include <QList>
#include <QStringList>
#include <QVariantMap>
#include <functional>

#include "localspamfingerprint.h"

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
        bool compiledRules = true; // optional local Rule2XSBody, never a daemon
        int batchSize = 50;        // 1 disables folder batching
        int batchMiB = 32;         // complete MIME bytes, before queue accounting
        bool txrep = false;       // opt-in native local reputation, SQLite only
        int txrepFactor = 25;     // percentage, 0 records observations without weighting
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
        int batchSize = 1; // diagnostic, not part of the score
        int xsCalls = -1; // -1 when the native execution path was not instrumented
        int txrepFactor = -1; // absent for scores without reputation
        QVariant txrepDelta; // actual score adjustment (not an independent verdict)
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
    static constexpr qsizetype maxMessage = LocalSpamFingerprint::maxMessage;
    void submit(const QString &account, const Config &config, Action action,
                QByteArray raw, Done done, QVariantMap diagnostics = {},
                const std::function<bool()> &valid = {});
    struct ScanRequest {
        QByteArray raw;
        Done done;
        QVariantMap diagnostics;
        std::function<bool()> valid; // cancellation/session guard; checked before execution
    };
    static constexpr qsizetype maxQueueBytes = 64 * 1024 * 1024;
    static constexpr int maxQueueJobs = 128;
    bool canQueueScans(qsizetype count, qsizetype bytes, qsizetype engines) const {
        return !m_stopping && engines > 0 && count <= (maxQueueJobs - m_jobs.size()) / engines
            && bytes <= (maxQueueBytes - m_bytes) / engines;
    }
    // Queue one bounded, same-account group without crossing a learning job.
    void submitBatch(const QString &account, const Config &config, QList<ScanRequest> requests);
private:
    struct Job {
        QString account;
        Config config;
        QString engine;
        Action action;
        QByteArray raw;
        Done done;
        quint64 group = 0;
        std::function<bool()> valid;
    };
    QQueue<Job> m_jobs;
    qsizetype m_bytes = 0;
    bool m_running = false;
    bool m_stopping = false;
    quint64 m_groupSerial = 0;
    void submitRequest(const QString &account, const Config &config, Action action,
                       QByteArray raw, Done done, QVariantMap diagnostics,
                       quint64 group, const std::function<bool()> &valid);
    void submitOne(const QString &account, const Config &config, const QString &engine,
                   Action action, QByteArray raw, Done done, quint64 group,
                   const std::function<bool()> &valid);
    bool startSaBatch();
    void next();
    void finish(Job job, const Result &result);
};
