// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include "carddavprotocol.h"

#include <QDateTime>
#include <QObject>
#include <QTimer>
#include <QVariantList>
#include <QVariantMap>

// Independent, read-only address books, not tied to MailClient's active account.
class CardDavAccounts final : public QObject
{
    Q_OBJECT
    Q_PROPERTY(QVariantList accounts READ accounts NOTIFY changed)
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    Q_PROPERTY(QString status READ status NOTIFY changed)
public:
    explicit CardDavAccounts(QObject *parent = nullptr);
    QVariantList accounts() const;
    bool busy() const { return m_busy; }
    QString status() const { return m_status; }
    Q_INVOKABLE void saveAccount(const QString &id, const QVariantMap &details, const QString &password);
    Q_INVOKABLE void removeAccount(const QString &id);
    Q_INVOKABLE void syncAccount(const QString &id);
    Q_INVOKABLE void syncAll();
    Q_INVOKABLE QVariantList suggestions(const QString &prefix) const;
Q_SIGNALS:
    void changed();
    void accountSaved(const QString &id);
private:
    struct Account {
        QString id, secretId, name, user;
        QUrl url;
        bool enabled = true, allowHttp = false;
        QList<CardDavProtocol::Contact> contacts;
        int books = 0;
        QDateTime lastSync;
        QString error;
    };
    int indexOf(const QString &id) const;
    bool canModify() const;
    bool persist(const QList<Account> &accounts);
    QString cachePath(const QString &id) const;
    void loadCache(Account &account);
    bool storeCache(const Account &account) const;
    void setState(bool busy, const QString &status);
    void forgetSecret(const QString &id);
    void startQueue(const QStringList &ids);
    void nextAccount();
    void finishAccount(const QString &id, const QString &error,
                       const QList<CardDavProtocol::Contact> &contacts = {}, int books = 0);
    QList<Account> m_accounts;
    QStringList m_pending;
    QTimer m_timer;
    bool m_busy = false;
    bool m_syncFailed = false;
    QString m_status;
};
