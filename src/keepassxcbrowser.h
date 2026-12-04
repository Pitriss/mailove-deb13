// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <QByteArray>
#include <QJsonObject>
#include <QObject>
#include <QString>
#include <QTimer>
#include <memory>
#include <functional>

class QProcess;

// First-stage browser integration: associate, create our group, and verify
// the saved association. This is intentionally not a mail credential backend.
class KeepassxcBrowser final : public QObject
{
    Q_OBJECT
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    Q_PROPERTY(bool paired READ paired NOTIFY changed)
    Q_PROPERTY(bool verified READ verified NOTIFY changed)
    Q_PROPERTY(QString associationName READ associationName NOTIFY changed)
    Q_PROPERTY(QString groupName READ groupName NOTIFY changed)
    Q_PROPERTY(QString status READ status NOTIFY changed)

public:
    explicit KeepassxcBrowser(QObject *parent = nullptr);
    ~KeepassxcBrowser() override;
    bool busy() const { return m_busy; }
    bool paired() const { return !m_associationName.isEmpty() && !m_groupName.isEmpty(); }
    bool verified() const { return m_verified; }
    QString associationName() const { return m_associationName; }
    QString groupName() const { return m_groupName; }
    QString status() const { return m_status; }

    Q_INVOKABLE void connectOrTest();
    Q_INVOKABLE void forgetLocal();

    enum class CredentialOp { Read, Write, Remove };
    enum class CredentialResult { Ok, Missing, Error };
    using CredentialDone = std::function<void(CredentialResult, const QString &, const QString &)>;
    // Internal C++ API only. No secret is exposed to QML.
    void requestCredential(CredentialOp op, const QString &key, const QString &value,
                           bool copyOnly, CredentialDone done);

Q_SIGNALS:
    void changed();

private:
    struct Crypto;
    void startProxy();
    void readProxy(QProcess *process);
    void receive(const QJsonObject &response);
    void send(const QString &action, QJsonObject payload, bool encrypted = true);
    void testAssociation();
    void saveVerified();
    void success();
    void fail(const QString &reason);
    void stopProxy();
    void setStatus(const QString &status);
    bool validRecord() const;
    enum class CredentialPhase { Initial, BeforeMutation, VerifyWrite, VerifyRemoval };
    QString credentialUrl() const;
    QString credentialIndexKey() const;
    void lookupCredential();
    void recheckCredential(CredentialPhase phase);
    void credentialAfterCheck();
    void credentialMissing();
    void receiveCredential(const QString &action, const QJsonObject &data);
    void finishCredential(CredentialResult result, const QString &value, const QString &message);
    CredentialDone m_credentialDone;
    CredentialOp m_credentialOp = CredentialOp::Read;
    CredentialPhase m_credentialPhase = CredentialPhase::Initial;
    QString m_credentialKey, m_credentialValue, m_credentialUuid;
    bool m_copyOnly = false;

    std::unique_ptr<Crypto> m_crypto;
    QProcess *m_proxy = nullptr;
    QTimer m_timeout;
    QByteArray m_buffer;
    QByteArray m_publicKey, m_secretKey, m_hostKey, m_nonce;
    QString m_clientId, m_pendingAction, m_proxyPath;
    QJsonObject m_record;
    QString m_associationName, m_groupName, m_status;
    bool m_busy = false;
    bool m_verified = false;
    bool m_newPair = false;
    bool m_groupsVerified = false;
};
