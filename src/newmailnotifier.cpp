// SPDX-License-Identifier: LGPL-3.0-or-later
#include "newmailnotifier.h"

#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>
#include <QLoggingCategory>
#include <QVariantMap>

#include <limits>
#include <utility>

namespace
{
Q_LOGGING_CATEGORY(logNotifications, "mailove.notifications")
constexpr int kRemembered = 4096;
constexpr int kDetails = 3;

// The body of a freedesktop notification can be interpreted as markup.
// Never let an untrusted mail header insert tags, links or control characters.
QString safeLine(const QString &text)
{
    QString clean;
    clean.reserve(qMin(text.size(), qsizetype(241)));
    for (QChar ch : text) {
        if (ch.category() == QChar::Other_Control || ch.category() == QChar::Other_Format)
            clean += QLatin1Char(' ');
        else
            clean += ch;
        if (clean.size() >= 240)
            break;
    }
    if (!clean.isEmpty() && clean.at(clean.size() - 1).isHighSurrogate())
        clean.chop(1);
    clean = clean.simplified();
    if (text.size() > 240)
        clean += QStringLiteral("\u2026");
    return clean.toHtmlEscaped();
}
} // namespace

void InboxArrivalTracker::imapPosition(const QString &account, qint64 validity, qint64 nextUid)
{
    if (account.isEmpty() || validity <= 0 || nextUid <= 0)
        return;
    const auto it = m_accounts.constFind(account);
    if (it != m_accounts.cend() && it->kind == Kind::Imap && it->epoch == validity)
        return; // A reconnect or a second SELECT is not a new baseline.
    State state;
    state.kind = Kind::Imap;
    state.epoch = validity;
    state.minimum = nextUid;
    m_accounts.insert(account, state);
}

void InboxArrivalTracker::jmapPosition(const QString &account, qint64 observedAtMs, bool reset)
{
    if (account.isEmpty() || observedAtMs <= 0)
        return;
    const auto it = m_accounts.constFind(account);
    if (!reset && it != m_accounts.cend() && it->kind == Kind::Jmap)
        return;
    State state;
    state.kind = Kind::Jmap;
    state.minimum = observedAtMs;
    m_accounts.insert(account, state);
}

bool InboxArrivalTracker::observeImap(const QString &account, qint64 validity, qint64 uid)
{
    return observe(account, Kind::Imap, validity, QString::number(uid), uid);
}

bool InboxArrivalTracker::observeJmap(const QString &account, const QString &id,
                                      qint64 receivedAtMs)
{
    return observe(account, Kind::Jmap, 0, id, receivedAtMs);
}

bool InboxArrivalTracker::observe(const QString &account, Kind kind, qint64 epoch,
                                  const QString &id, qint64 order)
{
    auto it = m_accounts.find(account);
    if (it == m_accounts.end() || it->kind != kind || it->epoch != epoch
        || order <= 0 || order < it->minimum || id.isEmpty() || it->seen.contains(id))
        return false;
    it->seen.insert(id);
    it->ordered.insert(order, id);
    // Bounded per-account memory, even in a long-running client. Retire the
    // lowest positions in bulk; never re-notify an evicted older position.
    if (it->seen.size() > kRemembered) {
        while (it->ordered.size() > kRemembered / 2) {
            auto oldest = it->ordered.begin();
            const qint64 retired = oldest.key();
            it->seen.remove(oldest.value());
            it->ordered.erase(oldest);
            it->minimum = qMax(it->minimum, retired < std::numeric_limits<qint64>::max()
                ? retired + 1 : retired);
        }
    }
    return true;
}

NewMailNotifier::NewMailNotifier(OptionsProvider options, QObject *parent, int groupDelayMs)
    : QObject(parent), m_options(std::move(options))
{
    m_timer.setSingleShot(true);
    m_timer.setInterval(qMax(0, groupDelayMs));
    connect(&m_timer, &QTimer::timeout, this, &NewMailNotifier::flush);
}

void NewMailNotifier::enqueue(const QString &account, const QString &accountLabel,
                             const QString &sender, const QString &subject)
{
    const Options options = m_options();
    if (!options.enabled || account.isEmpty() || options.mutedAccounts.contains(account))
        return;
    // Retain only fields that the user explicitly allowed at enqueue time.
    // Re-check the policy again at delivery (including demo mode).
    const auto append = [&](Batch &batch) {
        if (!options.redact && options.showAccount && batch.accountLabel.isEmpty())
            batch.accountLabel = safeLine(accountLabel);
        if (batch.count < std::numeric_limits<int>::max())
            ++batch.count;
        if (!options.redact && (options.showSender || options.showSubject)
            && batch.details.size() < kDetails) {
            Detail detail;
            if (options.showSender)
                detail.sender = safeLine(sender);
            if (options.showSubject)
                detail.subject = safeLine(subject);
            batch.details.append(detail);
        }
    };
    if (!options.grouped) {
        Batch batch;
        append(batch);
        deliver(batch, options);
        return;
    }
    append(m_pending[account]);
    if (!m_timer.isActive())
        m_timer.start(); // fixed window: a busy account cannot postpone forever
}

void NewMailNotifier::flush()
{
    const auto pending = std::exchange(m_pending, QHash<QString, Batch>{});
    const Options options = m_options();
    if (!options.enabled)
        return;
    for (auto it = pending.cbegin(); it != pending.cend(); ++it) {
        if (!options.mutedAccounts.contains(it.key()))
            deliver(it.value(), options);
    }
}

void NewMailNotifier::deliver(const Batch &batch, const Options &options)
{
    if (batch.count <= 0)
        return;
    const QString summary = batch.count == 1 ? tr("New mail")
        : tr("%1 new messages").arg(batch.count);
    QStringList lines;
    if (!options.redact) {
        if (options.showAccount && !batch.accountLabel.isEmpty())
            lines.append(tr("Account: %1").arg(batch.accountLabel));
        if (options.showSender || options.showSubject) {
            int shown = 0;
            for (const Detail &detail : batch.details) {
                QStringList fields;
                if (options.showSender && !detail.sender.isEmpty())
                    fields.append(tr("From: %1").arg(detail.sender));
                if (options.showSubject && !detail.subject.isEmpty())
                    fields.append(tr("Subject: %1").arg(detail.subject));
                if (!fields.isEmpty()) {
                    lines.append(fields.join(QStringLiteral(" \u2014 ")));
                    ++shown;
                }
            }
            if (shown > 0 && batch.count > shown)
                lines.append(tr("And %1 more").arg(batch.count - shown));
        }
    }
    if (lines.isEmpty())
        lines.append(batch.count == 1 ? tr("You have a new unread message in Inbox.")
                                      : tr("You have new unread messages in Inbox."));
    send(summary, lines.join(QLatin1Char('\n')), false);
}

QDBusMessage NewMailNotifier::notifyMessage(const QString &summary, const QString &body)
{
    auto message = QDBusMessage::createMethodCall(
        QStringLiteral("org.freedesktop.Notifications"),
        QStringLiteral("/org/freedesktop/Notifications"),
        QStringLiteral("org.freedesktop.Notifications"), QStringLiteral("Notify"));
    QVariantMap hints;
    hints.insert(QStringLiteral("desktop-entry"), QStringLiteral("org.mailove.Mailove"));
    hints.insert(QStringLiteral("category"), QStringLiteral("email.arrived"));
    hints.insert(QStringLiteral("urgency"), QVariant::fromValue(uchar(1)));
    message.setArguments({QStringLiteral("Mailove"), QVariant::fromValue(uint(0)),
        QStringLiteral("org.mailove.Mailove"), summary, body,
        QVariant::fromValue(QStringList{}), hints, -1});
    return message;
}

void NewMailNotifier::send(const QString &summary, const QString &body, bool test)
{
    const QDBusConnection bus = QDBusConnection::sessionBus();
    if (!bus.isConnected()) {
        if (test)
            setTestResult(tr("No D-Bus session bus is available."));
        return;
    }
    auto *watcher = new QDBusPendingCallWatcher(bus.asyncCall(notifyMessage(summary, body), 5000), this);
    connect(watcher, &QDBusPendingCallWatcher::finished, this,
            [this, test](QDBusPendingCallWatcher *finished) {
        const QDBusPendingReply<uint> reply = *finished;
        if (reply.isError()) {
            // No account names, sender, subject or message body in the log.
            qCDebug(logNotifications) << "Notify failed:" << reply.error().name();
            if (test)
                setTestResult(tr("Notification service did not accept the test (%1).")
                              .arg(reply.error().name()));
        } else if (test) {
            setTestResult(tr("Test submitted to the notification service."));
        }
        finished->deleteLater();
    });
}

void NewMailNotifier::setTestResult(const QString &result)
{
    if (m_testResult == result)
        return;
    m_testResult = result;
    Q_EMIT testResultChanged();
}

void NewMailNotifier::sendTest()
{
    setTestResult(tr("Sending test notification..."));
    send(tr("Mailove test notification"), tr("This is a test of the desktop notification service."), true);
}
