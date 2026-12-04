// SPDX-License-Identifier: LGPL-3.0-or-later
#include "newmailnotifier.h"

#include <QCoreApplication>
#include <QDBusConnection>
#include <QDBusMessage>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QThread>
#include <QVariantMap>
#include <cstdio>
#include <functional>

namespace
{
int failures = 0;
void check(bool ok, const char *description)
{
    std::printf("%s %s\n", ok ? "ok  :" : "FAIL:", description);
    if (!ok)
        ++failures;
}

bool waitUntil(const std::function<bool()> &condition, int timeoutMs = 3000)
{
    QElapsedTimer timer;
    timer.start();
    do {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
        if (condition())
            return true;
        QThread::msleep(1);
    } while (timer.elapsed() < timeoutMs);
    return condition();
}

void settle()
{
    waitUntil([] { return false; }, 120);
}
} // namespace

// Register this only when explicitly asked to run on a private D-Bus session.
class MockNotifications : public QObject
{
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "org.freedesktop.Notifications")
public:
    struct Record {
        QString app;
        uint replaces;
        QString icon;
        QString summary;
        QString body;
        QStringList actions;
        QVariantMap hints;
        int timeout;
    };
    QList<Record> records;

public Q_SLOTS:
    uint Notify(const QString &app, uint replaces, const QString &icon,
                const QString &summary, const QString &body,
                const QStringList &actions, const QVariantMap &hints, int timeout)
    {
        records.append(Record{app, replaces, icon, summary, body, actions, hints, timeout});
        return uint(records.size());
    }
};

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    const QString a = QStringLiteral("account-a");
    const QString b = QStringLiteral("account-b");
    InboxArrivalTracker tracker;
    check(!tracker.observeImap(a, 10, 5), "no notification without a server baseline");
    tracker.imapPosition(a, 10, 100);
    check(!tracker.observeImap(a, 10, 99), "existing inbox history is silent");
    check(tracker.observeImap(a, 10, 100), "first new UID is detected");
    check(!tracker.observeImap(a, 10, 100), "repeated FETCH or flag change is not new mail");
    check(tracker.observeImap(a, 10, 102) && tracker.observeImap(a, 10, 101),
          "concurrent FETCH batches can arrive out of UID order");
    tracker.imapPosition(a, 10, 200);
    check(tracker.observeImap(a, 10, 103), "a reconnect does not discard unobserved new mail");
    tracker.imapPosition(b, 10, 1);
    check(tracker.observeImap(b, 10, 1), "previously empty Inbox and independent account");
    tracker.imapPosition(a, 11, 50);
    check(!tracker.observeImap(a, 10, 104) && !tracker.observeImap(a, 11, 49)
          && tracker.observeImap(a, 11, 50), "UIDVALIDITY reset is a silent new baseline");
    tracker.imapPosition(a, 0, 0);
    check(!tracker.observeImap(a, 0, 51), "unknown UIDVALIDITY is not trusted");
    for (qint64 uid = 51; uid < 5000; ++uid)
        if (!tracker.observeImap(a, 11, uid)) {
            check(false, "all successive new UIDs are accepted");
            break;
        }
    check(!tracker.observeImap(a, 11, 51) && tracker.observeImap(a, 11, 5000),
          "retiring old deduplication entries cannot re-notify them");
    tracker.jmapPosition(a, 10000);
    check(!tracker.observeJmap(a, QStringLiteral("old"), 9999)
          && !tracker.observeJmap(a, QStringLiteral("missing-time"), 0),
          "JMAP history and absent receivedAt are silent");
    check(tracker.observeJmap(a, QStringLiteral("z"), 10001)
          && tracker.observeJmap(a, QStringLiteral("a"), 10001),
          "JMAP uses opaque identity, not synthetic UID or lexical order");
    check(!tracker.observeJmap(a, QStringLiteral("z"), 10001), "JMAP flag updates are deduplicated");
    tracker.jmapPosition(a, 20000);
    check(tracker.observeJmap(a, QStringLiteral("x"), 10002), "JMAP background polls retain the baseline");
    tracker.jmapPosition(a, 20000, true);
    check(!tracker.observeJmap(a, QStringLiteral("old-created"), 10003)
          && tracker.observeJmap(a, QStringLiteral("new-created"), 20001),
          "JMAP invalidation does not notify history on rescan");

    const auto request = NewMailNotifier::notifyMessage(QStringLiteral("Title"), QStringLiteral("Body"));
    const auto args = request.arguments();
    check(request.service() == QStringLiteral("org.freedesktop.Notifications")
          && request.path() == QStringLiteral("/org/freedesktop/Notifications")
          && request.interface() == QStringLiteral("org.freedesktop.Notifications")
          && request.member() == QStringLiteral("Notify") && args.size() == 8,
          "freedesktop Notify destination and eight arguments");
    if (args.size() == 8) {
        check(args.at(1).metaType().id() == QMetaType::UInt
              && args.at(5).metaType().id() == QMetaType::QStringList
              && args.at(6).toMap().value(QStringLiteral("urgency")).metaType().id() == QMetaType::UChar
              && args.at(7).toInt() == -1, "Notify arguments use the required D-Bus types");
        check(args.at(6).toMap().value(QStringLiteral("category")).toString() == QStringLiteral("email.arrived"),
              "standard email.arrived category");
    }

    if (!app.arguments().contains(QStringLiteral("--mock-dbus"))) {
        std::puts("Wire test skipped; use dbus-run-session -- newmailnotificationtest --mock-dbus");
        return failures ? 1 : 0;
    }
    const QString connectionName = QStringLiteral("mailove-notification-mock");
    auto bus = QDBusConnection::connectToBus(QDBusConnection::SessionBus, connectionName);
    MockNotifications mock;
    const QString service = QStringLiteral("org.freedesktop.Notifications");
    const QString path = QStringLiteral("/org/freedesktop/Notifications");
    if (!bus.isConnected() || !bus.registerService(service)) {
        check(false, "private session bus and mock service registration");
        return 1;
    }
    if (!bus.registerObject(path, &mock, QDBusConnection::ExportAllSlots)) {
        check(false, "mock Notify object registration");
        bus.unregisterService(service);
        return 1;
    }

    NewMailNotifier::Options options;
    NewMailNotifier notifier([&] { return options; }, nullptr, 35);
    const QString label = QStringLiteral("private@example.test");
    const QString sender = QStringLiteral("<sender@example.test>");
    const QString subject = QStringLiteral("<b>Subject & details</b>\nnew line");
    const auto enqueue = [&](const QString &account) {
        notifier.enqueue(account, label, sender, subject);
    };
    enqueue(a);
    settle();
    check(mock.records.isEmpty(), "notifications are opt-in");
    options.enabled = true;
    options.mutedAccounts.insert(b);
    enqueue(a);
    enqueue(a);
    enqueue(b);
    check(waitUntil([&] { return mock.records.size() >= 1; }), "grouped arrival reaches the private bus");
    settle();
    check(mock.records.size() == 1, "one notification per enabled account per burst");
    if (!mock.records.isEmpty()) {
        const auto &r = mock.records.constLast();
        check(r.app == QStringLiteral("Mailove") && r.replaces == 0
              && r.icon == QStringLiteral("org.mailove.Mailove") && r.actions.isEmpty()
              && r.timeout == -1 && r.hints.value(QStringLiteral("category")).toString() == QStringLiteral("email.arrived"),
              "actual D-Bus service receives the standard Notify wire format");
        check(r.summary == QStringLiteral("2 new messages") && !r.body.contains(label)
              && !r.body.contains(QStringLiteral("sender")) && !r.body.contains(QStringLiteral("Subject")),
              "group count with privacy defaults; no account or header details");
    }
    options.showAccount = options.showSender = options.showSubject = true;
    mock.records.clear();
    enqueue(a);
    check(waitUntil([&] { return mock.records.size() == 1; }), "opt-in details arrive");
    if (!mock.records.isEmpty()) {
        const QString body = mock.records.constLast().body;
        check(body.contains(label) && body.contains(QStringLiteral("&lt;sender@example.test&gt;"))
              && body.contains(QStringLiteral("&lt;b&gt;Subject &amp; details&lt;/b&gt; new line"))
              && !body.contains(QStringLiteral("<b>")), "mail header markup and newlines are escaped");
    }
    mock.records.clear();
    enqueue(a);
    options.redact = true;
    check(waitUntil([&] { return mock.records.size() == 1; }), "queued notice survives entering demo mode");
    if (!mock.records.isEmpty())
        check(!mock.records.constLast().body.contains(label)
              && !mock.records.constLast().body.contains(QStringLiteral("sender")),
              "demo mode redacts queued private details at delivery");
    options.redact = false;
    mock.records.clear();
    enqueue(a);
    options.enabled = false;
    settle();
    check(mock.records.isEmpty(), "disabling before grouped delivery cancels the queued notice");
    options.enabled = true;
    options.grouped = false;
    options.mutedAccounts.clear();
    enqueue(a);
    enqueue(b);
    check(waitUntil([&] { return mock.records.size() == 2; }), "ungrouped delivery is immediate and per message");
    options.enabled = false;
    mock.records.clear();
    notifier.sendTest();
    check(waitUntil([&] { return mock.records.size() == 1
                         && notifier.testResult().contains(QStringLiteral("submitted")); }),
          "test notification uses the real D-Bus method even while automatic alerts are off");
    bus.unregisterObject(path);
    bus.unregisterService(service);
    QDBusConnection::disconnectFromBus(connectionName);
    return failures ? 1 : 0;
}

#include "newmailnotificationtest.moc"
