// SPDX-License-Identifier: LGPL-3.0-or-later
#include "credentialstore.h"
#include "keepassxcbrowser.h"
#include "accountstore.h"
#include "advancedconfig.h"
#include "carddavprotocol.h"

#include <QDBusConnection>
#include <QDBusConnectionInterface>
#include <QDBusReply>
#include <QDebug>
#include <QEventLoop>
#include <QFile>
#include <QSaveFile>
#include <QSettings>
#include <QStandardPaths>
#include <QTimer>
#include <memory>
#include <utility>

namespace {
CredentialStore *g_store = nullptr;
const QString System = QStringLiteral("system");
const QString Keepass = QStringLiteral("keepassxc");
const QString Service = QStringLiteral("mailove");
const QString BackendKey = QStringLiteral("credentials/backend");
const QString LegacyKey = QStringLiteral("imap-password");
QSettings settings() { return QSettings(Service, Service); }
QString readBackend()
{
    return settings().value(BackendKey).toString() == Keepass ? Keepass : System;
}
}

SecretStore::Job::Job(Operation op, const QString &service, QObject *parent)
    : QObject(parent), m_operation(op), m_service(service) {}

void SecretStore::Job::start()
{
    if (m_started)
        return;
    m_started = true;
    if (auto *store = CredentialStore::instance()) {
        store->enqueue(this);
    } else {
        // Isolated AccountStore tests do not instantiate the application store.
        QTimer::singleShot(0, this, [this] {
            CredentialStore::systemRequest(m_operation, m_service, m_key, m_value, this,
                [this](QKeychain::Error error, const QString &value, const QString &message) {
                    complete(error, value, message);
                });
        });
    }
}

void SecretStore::Job::complete(QKeychain::Error error, const QString &value, const QString &message)
{
    m_error = error;
    m_errorString = message;
    m_value = value;
    const QPointer<Job> guard(this);
    Q_EMIT finished(this);
    if (guard)
        deleteLater();
}

CredentialStore::CredentialStore(KeepassxcBrowser *browser, QObject *parent)
    : QObject(parent), m_browser(browser), m_backend(readBackend())
{
    Q_ASSERT(!g_store);
    g_store = this;
    m_status = tr("Selected credential backend: %1").arg(m_backend == Keepass ? QStringLiteral("KeePassXC") : tr("system wallet"));
    connect(m_browser, &KeepassxcBrowser::changed, this, [this] {
        Q_EMIT changed();
        scheduleDrain();
    });
    // Detection is advisory and never changes the chosen backend.
    QTimer::singleShot(0, this, &CredentialStore::refreshDetection);
    m_saveDeadline.setSingleShot(true);
    connect(&m_saveDeadline, &QTimer::timeout, this, &CredentialStore::cancelAfterCopy);
}

CredentialStore::~CredentialStore() { if (g_store == this) g_store = nullptr; }
CredentialStore *CredentialStore::instance() { return g_store; }
bool CredentialStore::usesKeepassxc() { return g_store && g_store->backend() == Keepass; }
QString CredentialStore::clientSecretKey(const QString &user, const QString &host)
{ return QStringLiteral("oauth-client-secret:") + user + u'@' + host; }
QString CredentialStore::clientSecretMarker() { return QStringLiteral("@mailove-credential-store@"); }

bool CredentialStore::busy() const
{ return m_active || m_migrating || m_checkedWait || !m_queue.isEmpty() || m_browser->busy(); }

void CredentialStore::setStatus(const QString &status)
{
    m_status = status;
    Q_EMIT changed();
}

void CredentialStore::refreshDetection()
{
    // QtKeychain chooses the platform implementation. Service registration
    // alone does not prove that the wallet is unlocked/readable; list that
    // distinction instead of claiming the backend actually returned a secret.
    auto *bus = QDBusConnection::sessionBus().interface();
    QStringList active, available, labels;
    if (bus) {
        const QDBusReply<QStringList> running = bus->registeredServiceNames();
        const QDBusReply<QStringList> activatable = bus->activatableServiceNames();
        if (running.isValid()) active = running.value();
        if (activatable.isValid()) available = activatable.value();
    }
    for (const auto &name : {QStringLiteral("org.kde.kwalletd6"), QStringLiteral("org.kde.kwalletd5"),
                            QStringLiteral("org.kde.kwalletd"), QStringLiteral("org.freedesktop.secrets")}) {
        if (active.contains(name))
            labels << tr("%1 (running)").arg(name);
        else if (available.contains(name))
            labels << tr("%1 (activatable)").arg(name);
    }
    m_detected = labels.isEmpty() ? tr("No KWallet / Secret Service detected on the session bus.") : labels.join(u'\n');
    m_detected += QStringLiteral("\n") + (QStandardPaths::findExecutable(QStringLiteral("keepassxc-proxy")).isEmpty()
        ? tr("KeePassXC proxy not found.") : (m_browser->paired() ? tr("KeePassXC proxy found; association saved.") : tr("KeePassXC proxy found; not paired.")));
    Q_EMIT changed();
}

bool CredentialStore::persistBackend(const QString &backend)
{
    auto s = settings();
    s.setValue(BackendKey, backend);
    s.sync();
    if (s.status() != QSettings::NoError)
        return false;
    m_backend = backend;
    Q_EMIT changed();
    return true;
}

void CredentialStore::selectBackend(const QString &backend)
{
    if (busy() || (backend != System && backend != Keepass) || backend == m_backend)
        return;
    if (backend == Keepass && !m_browser->paired()) {
        setStatus(tr("Pair with KeePassXC before selecting it."));
        return;
    }
    if (!persistBackend(backend)) {
        setStatus(tr("Could not save the selected backend."));
        return;
    }
    setStatus(tr("Backend changed without migration. Existing credentials were not copied. Reconnect or sign in again if needed."));
}

void CredentialStore::storeCurrentOAuth()
{
    if (busy() || m_backend != Keepass || !m_browser->paired()) return;
    const QMap<QString, QString> values = m_sessionSource ? m_sessionSource() : QMap<QString, QString>{};
    if (values.size() != 1 || values.first().isEmpty()) {
        setStatus(tr("No active OAuth refresh token is available. Sign in to the account again."));
        return;
    }
    const QString key = values.firstKey();
    const QString value = values.first();
    m_active = true;
    setStatus(tr("Saving the active OAuth refresh token in KeePassXC..."));
    request(Keepass, Op::Write, key, value, true,
        [this](QKeychain::Error error, const QString &, const QString &message) {
            m_active = false;
            setStatus(error == QKeychain::NoError
                ? tr("Current OAuth credential saved and verified. Save the KeePassXC database.")
                : tr("Current OAuth credential could not be saved: %1").arg(message));
            scheduleDrain();
        });
}

void CredentialStore::enqueue(SecretStore::Job *job)
{
    m_queue.enqueue(job);
    Q_EMIT changed();
    scheduleDrain();
}

void CredentialStore::scheduleDrain()
{
    if (m_drainScheduled)
        return;
    m_drainScheduled = true;
    QTimer::singleShot(0, this, [this] { m_drainScheduled = false; drain(); });
}

void CredentialStore::drain()
{
    if (m_active || m_migrating || m_browser->busy())
        return;
    while (!m_queue.isEmpty() && m_queue.head().isNull())
        m_queue.dequeue();
    if (m_queue.isEmpty()) {
        Q_EMIT changed();
        return;
    }
    const QPointer<SecretStore::Job> job = m_queue.dequeue();
    m_active = true;
    Q_EMIT changed();
    if (!job) {
        m_active = false;
        scheduleDrain();
        return;
    }
    const auto done = [this, job](QKeychain::Error error, const QString &value, const QString &message) {
        m_active = false;
        if (error != QKeychain::NoError && error != QKeychain::EntryNotFound) {
            // Deliberately never log keys, usernames, values or raw messages.
            qWarning().noquote() << "Credential backend:" << message;
            setStatus(tr("Credential operation failed: %1").arg(message));
        }
        if (job)
            job->complete(error, value, message);
        Q_EMIT changed();
        scheduleDrain();
    };
    if (job->m_service != Service) {
        done(QKeychain::OtherError, {}, tr("Unknown credential service."));
        return;
    }
    request(m_backend, job->m_operation, job->m_key, job->m_value, false, done);
}

void CredentialStore::systemRequest(Op op, const QString &service, const QString &key,
                                    const QString &value, QObject *context, Done done)
{
    QKeychain::Job *job = nullptr;
    QKeychain::ReadPasswordJob *reader = nullptr;
    if (op == Op::Read) {
        reader = new QKeychain::ReadPasswordJob(service, context);
        job = reader;
    } else if (op == Op::Write) {
        auto *writer = new QKeychain::WritePasswordJob(service, context);
        writer->setTextData(value);
        job = writer;
    } else {
        job = new QKeychain::DeletePasswordJob(service, context);
    }
    job->setKey(key);
    job->setInsecureFallback(false);
    // Explicit ownership: the timeout and finished signal share a one-shot
    // completion guard. No secret is ever passed to the plaintext fallback.
    job->setAutoDelete(false);
    const auto completed = std::make_shared<bool>(false);
    auto finish = [job, completed, done = std::move(done)](QKeychain::Error e, const QString &v, const QString &m) {
        if (std::exchange(*completed, true))
            return;
        job->deleteLater();
        done(e, v, m);
    };
    QObject::connect(job, &QKeychain::Job::finished, context, [job, reader, finish] {
        // Do not leak provider error strings into logs; the numeric error is
        // useful without including a wallet's account names or attributes.
        const auto error = job->error();
        finish(error, error == QKeychain::NoError && reader ? reader->textData() : QString(),
               error == QKeychain::NoError ? QString() : tr("System wallet error %1.").arg(int(error)));
    });
    QTimer::singleShot(120000, job, [finish] {
        finish(QKeychain::OtherError, {}, tr("System wallet request timed out."));
    });
    job->start();
}

void CredentialStore::request(const QString &backend, Op op, const QString &key, const QString &value,
                               bool copyOnly, Done done)
{
    if (backend == System) {
        systemRequest(op, Service, key, value, this, std::move(done));
        return;
    }
    using B = KeepassxcBrowser;
    const auto operation = op == Op::Read ? B::CredentialOp::Read
                         : op == Op::Write ? B::CredentialOp::Write : B::CredentialOp::Remove;
    m_browser->requestCredential(operation, key, value, copyOnly,
        [done = std::move(done)](B::CredentialResult result, const QString &v, const QString &message) {
            const auto e = result == B::CredentialResult::Ok ? QKeychain::NoError
                         : result == B::CredentialResult::Missing ? QKeychain::EntryNotFound : QKeychain::OtherError;
            done(e, v, message);
        });
}

bool CredentialStore::storeChecked(const QString &key, const QString &value)
{
    if (m_migrating || m_checkedWait)
        return false;
    m_checkedWait = true;
    Q_EMIT changed();
    QEventLoop loop;
    bool ok = false;
    bool finished = false;
    auto *job = value.isEmpty()
        ? static_cast<SecretStore::Job *>(new SecretStore::DeletePasswordJob(Service, &loop))
        : static_cast<SecretStore::Job *>(new SecretStore::WritePasswordJob(Service, &loop));
    job->setKey(key);
    job->setTextData(value);
    connect(job, &SecretStore::Job::finished, &loop, [&] {
        ok = job->error() == QKeychain::NoError || (value.isEmpty() && job->error() == QKeychain::EntryNotFound);
        finished = true;
        loop.quit();
    });
    job->start();
    if (!finished)
        loop.exec(QEventLoop::ExcludeUserInputEvents);
    m_checkedWait = false;
    Q_EMIT changed();
    return ok;
}

QStringList CredentialStore::accountSnapshot() const
{
    auto s = settings();
    QStringList result;
    const int count = s.beginReadArray(QStringLiteral("accounts"));
    result << QString::number(count);
    for (int i = 0; i < count; ++i) {
        s.setArrayIndex(i);
        for (const auto &key : {QStringLiteral("host"), QStringLiteral("user"), QStringLiteral("authType"),
                                QStringLiteral("local"), QStringLiteral("clientId"), QStringLiteral("clientSecret")})
            result << s.value(key).toString();
    }
    s.endArray();
    const int davCount = s.beginReadArray(QStringLiteral("carddavAccounts"));
    result << QString::number(davCount);
    for (int i = 0; i < davCount; ++i) {
        s.setArrayIndex(i);
        for (const auto &key : {QStringLiteral("id"), QStringLiteral("secretId"),
                                QStringLiteral("url"), QStringLiteral("user"),
                                QStringLiteral("allowHttp"), QStringLiteral("enabled")})
            result << s.value(key).toString();
    }
    s.endArray();
    result << s.value(QStringLiteral("account/secret")).toString();
    return result;
}

bool CredentialStore::collectMigration()
{
    m_keys.clear(); m_passwordKeys.clear(); m_inline.clear(); m_collected.clear();
    m_accountSnapshot = accountSnapshot();
    m_session = m_sessionSource ? m_sessionSource() : QMap<QString, QString>{};
    auto s = settings();
    const int count = s.beginReadArray(QStringLiteral("accounts"));
    for (int i = 0; i < count; ++i) {
        s.setArrayIndex(i);
        if (s.value(QStringLiteral("local"), false).toBool())
            continue;
        const QString user = s.value(QStringLiteral("user")).toString();
        const QString host = s.value(QStringLiteral("host")).toString();
        if (user.isEmpty() || host.isEmpty())
            continue;
        const QString password = AccountStore::walletKeyFor(user, host);
        const QString refresh = AccountStore::oauthWalletKeyFor(user, host);
        const QString custom = clientSecretKey(user, host);
        m_keys << password << refresh << custom;
        if (s.value(QStringLiteral("authType"), 0).toInt() == 0)
            m_passwordKeys << password;
        const QString value = s.value(QStringLiteral("clientSecret")).toString();
        if (!value.isEmpty() && value != clientSecretMarker()) {
            if (m_inline.contains(custom) && m_inline.value(custom) != value) {
                s.endArray();
                endMigration(tr("Conflicting account client secrets. Source unchanged."));
                return false;
            }
            m_inline.insert(custom, value);
        }
    }
    s.endArray();
    const int davCount = s.beginReadArray(QStringLiteral("carddavAccounts"));
    for (int i = 0; i < davCount; ++i) {
        s.setArrayIndex(i);
        const QString id = s.value(QStringLiteral("secretId")).toString();
        if (!id.isEmpty()) m_keys << CardDavProtocol::credentialKey(id);
    }
    s.endArray();
    m_legacyPlain = QString::fromUtf8(QByteArray::fromBase64(s.value(QStringLiteral("account/secret")).toByteArray()));
    m_keys << QStringLiteral("advanced/oauth/googleClientSecret") << QStringLiteral("advanced/oauth/microsoftClientSecret") << LegacyKey;
    m_keys.removeDuplicates();
    m_passwordKeys.removeDuplicates();
    m_advancedBefore.clear(); m_advancedAfter.clear();
    QFile advanced(AdvancedConfig::filePath());
    m_advancedExists = advanced.exists();
    if (m_advancedExists) {
        if (!advanced.open(QIODevice::ReadOnly)) {
            endMigration(tr("Could not inspect advanced.conf. Source unchanged."));
            return false;
        }
        m_advancedBefore = QString::fromUtf8(advanced.readAll());
        QHash<QString, QString> raw;
        m_advancedAfter = AdvancedConfig::scrubForMigration(m_advancedBefore, &raw);
        for (auto it = raw.cbegin(); it != raw.cend(); ++it) {
            if (!it.value().isEmpty()) {
                m_inline.insert(it.key(), it.value());
                if (!m_keys.contains(it.key())) m_keys << it.key();
            }
        }
    }
    return true;
}

void CredentialStore::migrateAll(const QString &target)
{
    if (busy() || target == m_backend || (target != System && target != Keepass))
        return;
    if (!m_browser->paired()) {
        setStatus(tr("Pair with KeePassXC before migrating credentials."));
        return;
    }
    m_target = target;
    m_migrating = true;
    m_cursor = 0;
    setStatus(tr("Inspecting Mailove credential keys in the selected backend..."));
    if (collectMigration())
        readNext();
}

void CredentialStore::readNext()
{
    if (m_cursor >= m_keys.size()) {
        const QString legacy = m_collected.take(LegacyKey);
        if (!legacy.isEmpty() || !m_legacyPlain.isEmpty()) {
            if (m_passwordKeys.size() != 1 || (!legacy.isEmpty() && !m_legacyPlain.isEmpty() && legacy != m_legacyPlain)) {
                endMigration(tr("A legacy unscoped password cannot be assigned safely. Source unchanged."));
                return;
            }
            const QString key = m_passwordKeys.first();
            const QString value = m_legacyPlain.isEmpty() ? legacy : m_legacyPlain;
            if (m_collected.contains(key) && m_collected.value(key) != value) {
                endMigration(tr("Legacy password differs from the account password. Source unchanged."));
                return;
            }
            m_collected.insert(key, value);
        }
        m_keys = m_collected.keys();
        m_cursor = 0;
        copyNext();
        return;
    }
    const QString key = m_keys.at(m_cursor++);
    setStatus(tr("Reading source credentials (%1/%2)...").arg(m_cursor).arg(m_keys.size()));
    if (m_inline.contains(key)) {
        m_collected.insert(key, m_inline.value(key));
        QTimer::singleShot(0, this, &CredentialStore::readNext);
        return;
    }
    request(m_backend, Op::Read, key, {}, false,
        [this, key](QKeychain::Error error, const QString &value, const QString &) {
            if (error != QKeychain::NoError && error != QKeychain::EntryNotFound) {
                endMigration(tr("A source credential could not be read. Unlock the selected backend and retry. Nothing was deleted or switched."));
                return;
            }
            // OAuth refresh tokens are intended to persist. If the wallet had
            // no entry, include the live OAuth token. Never copy a session-only
            // password that the user chose not to remember.
            const QString actual = value.isEmpty() ? m_session.value(key) : value;
            if (!actual.isEmpty()) m_collected.insert(key, actual);
            QTimer::singleShot(0, this, &CredentialStore::readNext);
        });
}

void CredentialStore::copyNext()
{
    if (m_cursor >= m_keys.size()) {
        if (m_target == Keepass && !m_collected.isEmpty()) {
            m_waitingForSave = true;
            setStatus(tr("All %1 copies verified. Save the KeePassXC database now, then confirm below to switch backends. Source retained until confirmation.").arg(m_collected.size()));
            // Do not block subsequent mail credential jobs forever if Settings
            // is closed without finishing the migration.
            m_saveDeadline.start(300000);
        } else {
            finishMigration();
        }
        return;
    }
    const QString key = m_keys.at(m_cursor++);
    const QString value = m_collected.value(key);
    setStatus(tr("Copying and verifying credentials (%1/%2)...").arg(m_cursor).arg(m_keys.size()));
    // Migration never replaces a different destination value. The KeePassXC
    // operation also enforces copyOnly during its own lookup/write sequence.
    request(m_target, Op::Read, key, {}, false,
        [this, key, value](QKeychain::Error error, const QString &existing, const QString &) {
            if (error == QKeychain::NoError) {
                if (existing != value) {
                    endMigration(tr("A destination credential differs. Resolve the conflict before retrying. Source unchanged."));
                    return;
                }
                QTimer::singleShot(0, this, &CredentialStore::copyNext);
                return;
            }
            if (error != QKeychain::EntryNotFound) {
                endMigration(tr("The destination could not be read. Source unchanged; any completed copies were kept."));
                return;
            }
            request(m_target, Op::Write, key, value, true,
                [this, key, value](QKeychain::Error e, const QString &, const QString &) {
                    if (e != QKeychain::NoError) {
                        endMigration(tr("A destination write failed. Source unchanged; any completed copies were kept."));
                        return;
                    }
                    request(m_target, Op::Read, key, {}, false,
                        [this, value](QKeychain::Error r, const QString &readBack, const QString &) {
                            if (r != QKeychain::NoError || readBack != value) {
                                endMigration(tr("A destination read-back failed. Source unchanged; no backend switch."));
                                return;
                            }
                            QTimer::singleShot(0, this, &CredentialStore::copyNext);
                        });
                });
        });
}

void CredentialStore::finishAfterSave()
{
    if (!m_migrating || !m_waitingForSave) return;
    m_waitingForSave = false;
    m_saveDeadline.stop();
    m_cursor = 0;
    verifyNext();
}

void CredentialStore::cancelAfterCopy()
{
    if (!m_migrating || !m_waitingForSave) return;
    endMigration(tr("Migration cancelled before backend switch. Source and completed destination copies retained."));
}

void CredentialStore::verifyNext()
{
    if (m_cursor >= m_keys.size()) { finishMigration(); return; }
    const QString key = m_keys.at(m_cursor++);
    setStatus(tr("Rechecking saved credentials (%1/%2)...").arg(m_cursor).arg(m_keys.size()));
    request(m_target, Op::Read, key, {}, false,
        [this, key](QKeychain::Error e, const QString &value, const QString &) {
            if (e != QKeychain::NoError || value != m_collected.value(key)) {
                endMigration(tr("A destination credential changed before confirmation. No backend switch; source retained."));
                return;
            }
            QTimer::singleShot(0, this, &CredentialStore::verifyNext);
        });
}

void CredentialStore::finishMigration()
{
    QFile advanced(AdvancedConfig::filePath());
    if (m_accountSnapshot != accountSnapshot() || advanced.exists() != m_advancedExists
            || (m_advancedExists && (!advanced.open(QIODevice::ReadOnly)
                 || QString::fromUtf8(advanced.readAll()) != m_advancedBefore))) {
        endMigration(tr("Accounts or advanced.conf changed during migration. Source unchanged; retry."));
        return;
    }
    advanced.close();
    if (!persistBackend(m_target)) {
        endMigration(tr("All destination copies verified, but the backend choice could not be saved. Source retained."));
        return;
    }
    // Never delete source wallet/KeepassXC entries automatically. Remove
    // inline plaintext settings only after successful target read-back and
    // a persisted backend selection. Do not edit unrelated account fields.
    auto s = settings();
    const int count = s.beginReadArray(QStringLiteral("accounts"));
    s.endArray();
    s.beginWriteArray(QStringLiteral("accounts"), count);
    for (int i = 0; i < count; ++i) {
        s.setArrayIndex(i);
        const QString key = clientSecretKey(s.value(QStringLiteral("user")).toString(), s.value(QStringLiteral("host")).toString());
        if (!s.value(QStringLiteral("local"), false).toBool() && m_inline.contains(key)
                && s.value(QStringLiteral("clientSecret")).toString() == m_inline.value(key))
            s.setValue(QStringLiteral("clientSecret"), clientSecretMarker());
    }
    s.endArray();
    if (!m_legacyPlain.isEmpty()) s.remove(QStringLiteral("account/secret"));
    s.sync();
    bool cleaned = s.status() == QSettings::NoError;
    if (m_advancedBefore != m_advancedAfter)
        cleaned = AdvancedConfig::instance().commitMigratedSecrets(m_advancedBefore, m_advancedAfter) && cleaned;
    const int copied = m_collected.size();
    endMigration(cleaned
        ? tr("Migration complete: %1 credential(s) verified; new backend selected. Old wallet/database copies retained. Save the KeePassXC database and restart Mailove.").arg(copied)
        : tr("%1 credential(s) verified and backend selected, but plaintext settings cleanup was incomplete. Check the configuration and save the database.").arg(copied));
}

void CredentialStore::endMigration(const QString &status)
{
    m_inline.clear(); m_collected.clear(); m_session.clear(); m_accountSnapshot.clear();
    m_advancedBefore.clear(); m_advancedAfter.clear(); m_legacyPlain.clear();
    m_keys.clear(); m_passwordKeys.clear(); m_target.clear();
    m_waitingForSave = false;
    m_saveDeadline.stop();
    m_migrating = false;
    setStatus(status);
    scheduleDrain();
}
