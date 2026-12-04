// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <QHash>
#include <QMap>
#include <QObject>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QTimer>
#include <QList>
#include <functional>

class QDBusMessage;

// Session-local observation, independent of unread counts and the desktop.
// The first successful inbox position is a silent baseline. IMAP UIDs are
// ordered only within a UIDVALIDITY generation; JMAP IDs are opaque and its
// server-supplied receivedAt timestamp is the best-effort time boundary.
class InboxArrivalTracker
{
public:
    void imapPosition(const QString &account, qint64 validity, qint64 nextUid);
    void jmapPosition(const QString &account, qint64 observedAtMs, bool reset = false);
    bool observeImap(const QString &account, qint64 validity, qint64 uid);
    bool observeJmap(const QString &account, const QString &id, qint64 receivedAtMs);

private:
    enum class Kind { Imap, Jmap };
    struct State {
        Kind kind = Kind::Imap;
        qint64 epoch = 0;
        qint64 minimum = 0;
        QSet<QString> seen;
        QMultiMap<qint64, QString> ordered;
    };
    bool observe(const QString &account, Kind kind, qint64 epoch,
                 const QString &id, qint64 order);
    QHash<QString, State> m_accounts;
};

// Standard freedesktop notification transport. Neither a tray icon nor a
// particular desktop environment is required. No blocking D-Bus calls.
class NewMailNotifier : public QObject
{
    Q_OBJECT
    Q_PROPERTY(QString testResult READ testResult NOTIFY testResultChanged)

public:
    struct Options {
        bool enabled = false;
        bool showAccount = false;
        bool showSender = false;
        bool showSubject = false;
        bool grouped = true;
        bool redact = false;
        QSet<QString> mutedAccounts;
    };
    using OptionsProvider = std::function<Options()>;

    explicit NewMailNotifier(OptionsProvider options, QObject *parent = nullptr,
                             int groupDelayMs = 1500);
    void enqueue(const QString &account, const QString &accountLabel,
                 const QString &sender, const QString &subject);
    QString testResult() const { return m_testResult; }
    Q_INVOKABLE void sendTest();

    // Public pure builder, also used by the wire-format regression test.
    static QDBusMessage notifyMessage(const QString &summary, const QString &body);

Q_SIGNALS:
    void testResultChanged();

private:
    struct Detail {
        QString sender;
        QString subject;
    };
    struct Batch {
        QString accountLabel;
        int count = 0;
        QList<Detail> details;
    };
    void flush();
    void deliver(const Batch &batch, const Options &options);
    void send(const QString &summary, const QString &body, bool test);
    void setTestResult(const QString &result);
    OptionsProvider m_options;
    QTimer m_timer;
    QHash<QString, Batch> m_pending;
    QString m_testResult;
};
