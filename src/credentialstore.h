// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <QObject>
#include <QPointer>
#include <QQueue>
#include <QMap>
#include <QStringList>
#include <QTimer>
#include <qt6keychain/keychain.h>
#include <functional>
#include <utility>

class KeepassxcBrowser;
class CredentialStore;

// A narrow adapter for the existing asynchronous QtKeychain call sites. The
// underlying wallet remains unchanged when the system backend is selected.
namespace SecretStore {
enum class Operation { Read, Write, Remove };
class Job : public QObject
{
    Q_OBJECT
public:
    Job(Operation operation, const QString &service, QObject *parent);
    void setKey(const QString &key) { m_key = key; }
    void setTextData(const QString &value) { m_value = value; }
    QString textData() const { return m_value; }
    QKeychain::Error error() const { return m_error; }
    QString errorString() const { return m_errorString; }
    void start();
Q_SIGNALS:
    void finished(Job *job);
private:
    friend class ::CredentialStore;
    void complete(QKeychain::Error error, const QString &value, const QString &message);
    Operation m_operation;
    QString m_service, m_key, m_value, m_errorString;
    QKeychain::Error m_error = QKeychain::NoError;
    bool m_started = false;
};
class ReadPasswordJob final : public Job {
public: ReadPasswordJob(const QString &s, QObject *p) : Job(Operation::Read, s, p) {}
};
class WritePasswordJob final : public Job {
public: WritePasswordJob(const QString &s, QObject *p) : Job(Operation::Write, s, p) {}
};
class DeletePasswordJob final : public Job {
public: DeletePasswordJob(const QString &s, QObject *p) : Job(Operation::Remove, s, p) {}
};
inline constexpr auto EntryNotFound = QKeychain::EntryNotFound;
}

class CredentialStore final : public QObject
{
    Q_OBJECT
    Q_PROPERTY(QString backend READ backend NOTIFY changed)
    Q_PROPERTY(QString detected READ detected NOTIFY changed)
    Q_PROPERTY(QString status READ status NOTIFY changed)
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    Q_PROPERTY(bool migrating READ migrating NOTIFY changed)
    Q_PROPERTY(bool waitingForSave READ waitingForSave NOTIFY changed)
public:
    explicit CredentialStore(KeepassxcBrowser *browser, QObject *parent = nullptr);
    ~CredentialStore() override;
    static CredentialStore *instance();
    static bool usesKeepassxc();
    static QString clientSecretKey(const QString &user, const QString &host);
    static QString clientSecretMarker();
    QString backend() const { return m_backend; }
    QString detected() const { return m_detected; }
    QString status() const { return m_status; }
    bool busy() const;
    bool migrating() const { return m_migrating; }
    bool waitingForSave() const { return m_waitingForSave; }
    Q_INVOKABLE void refreshDetection();
    Q_INVOKABLE void selectBackend(const QString &backend);
    Q_INVOKABLE void migrateAll(const QString &target);
    Q_INVOKABLE void finishAfterSave();
    Q_INVOKABLE void cancelAfterCopy();
    Q_INVOKABLE void storeCurrentOAuth();
    void enqueue(SecretStore::Job *job);
    // Existing advanced.conf writer has a synchronous save contract. Check
    // its rare secret writes before replacing the user's typed value with a
    // placeholder. Exclude GUI input during the bounded nested wait.
    bool storeChecked(const QString &key, const QString &value);
    void setSessionSource(std::function<QMap<QString, QString>()> source)
    { m_sessionSource = std::move(source); }
Q_SIGNALS:
    void changed();
private:
    using Op = SecretStore::Operation;
    using Done = std::function<void(QKeychain::Error, const QString &, const QString &)>;
    friend class SecretStore::Job;
    static void systemRequest(Op op, const QString &service, const QString &key,
                              const QString &value, QObject *context, Done done);
    void request(const QString &backend, Op op, const QString &key, const QString &value,
                 bool copyOnly, Done done);
    void scheduleDrain();
    void drain();
    void setStatus(const QString &status);
    bool persistBackend(const QString &backend);
    // Non-destructive migration: collect all app-owned keys, copy only absent
    // or equal target entries, read back every copy, then change the backend.
    bool collectMigration();
    QStringList accountSnapshot() const;
    void readNext();
    void copyNext();
    void verifyNext();
    void finishMigration();
    void endMigration(const QString &status);
    KeepassxcBrowser *m_browser;
    QString m_backend, m_detected, m_status;
    QQueue<QPointer<SecretStore::Job>> m_queue;
    bool m_active = false, m_migrating = false, m_checkedWait = false, m_drainScheduled = false;
    bool m_waitingForSave = false;
    QTimer m_saveDeadline;
    QString m_target;
    QStringList m_keys, m_accountSnapshot, m_passwordKeys;
    QMap<QString, QString> m_inline, m_collected, m_session;
    QString m_advancedBefore, m_advancedAfter;
    bool m_advancedExists = false;
    QString m_legacyPlain;
    int m_cursor = 0;
    std::function<QMap<QString, QString>()> m_sessionSource;
};
