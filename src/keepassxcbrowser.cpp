// SPDX-License-Identifier: LGPL-3.0-or-later
#include "keepassxcbrowser.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QLibrary>
#include <QProcess>
#include <QRegularExpression>
#include <QSettings>
#include <QStandardPaths>
#include <qt6keychain/keychain.h>
#include <cstddef>
#include <cstring>

namespace {
constexpr qsizetype KeyBytes = 32;
constexpr qsizetype NonceBytes = 24;
constexpr qsizetype MacBytes = 16;
constexpr quint32 MaxFrame = 1024 * 1024;
constexpr int RequestTimeout = 15000;
constexpr int ApprovalTimeout = 120000;
const QString WalletService = QStringLiteral("mailove");
const QString WalletKey = QStringLiteral("keepassxc-browser-association-v1");
const QString GroupSetting = QStringLiteral("keepassxc/groupName");
const QString AssociationSetting = QStringLiteral("keepassxc/associationName");

QString b64(const QByteArray &v) { return QString::fromLatin1(v.toBase64()); }
QByteArray unb64(const QJsonValue &v)
{
    return QByteArray::fromBase64(v.toString().toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
}
bool accepted(const QJsonObject &v)
{
    const auto value = v.value(QStringLiteral("success"));
    return value == QJsonValue(true) || value.toString() == QStringLiteral("true");
}
bool hexId(const QString &s, int length)
{
    return s.size() == length && QRegularExpression(QStringLiteral("^[0-9a-fA-F]+$")).match(s).hasMatch();
}
bool containsGroup(const QJsonValue &value, const QString &name, const QString &uuid, int depth = 0)
{
    if (depth > 100)
        return false;
    if (value.isArray()) {
        for (const auto &child : value.toArray()) {
            if (containsGroup(child, name, uuid, depth + 1))
                return true;
        }
    } else if (value.isObject()) {
        const auto obj = value.toObject();
        if (obj.value("uuid").toString() == uuid && obj.value("name").toString() == name)
            return true;
        return containsGroup(obj.value("groups"), name, uuid, depth + 1)
            || containsGroup(obj.value("children"), name, uuid, depth + 1);
    }
    return false;
}
} // namespace

// Use libsodium's real NaCl crypto_box, not a local cryptographic implementation.
// This optional integration loads the runtime library only when requested, so
// ordinary builds and users without KeePassXC do not need new build dependencies.
struct KeepassxcBrowser::Crypto {
    QLibrary library;
    int (*init)() = nullptr;
    int (*keypair)(unsigned char *, unsigned char *) = nullptr;
    int (*box)(unsigned char *, const unsigned char *, unsigned long long,
               const unsigned char *, const unsigned char *, const unsigned char *) = nullptr;
    int (*openBox)(unsigned char *, const unsigned char *, unsigned long long,
                   const unsigned char *, const unsigned char *, const unsigned char *) = nullptr;
    void (*random)(void *, size_t) = nullptr;
    void (*increment)(unsigned char *, size_t) = nullptr;
    void (*memzero)(void *, size_t) = nullptr;
    bool ready = false;

    template<typename T> bool symbol(T &out, const char *name)
    {
        out = reinterpret_cast<T>(library.resolve(name));
        return out != nullptr;
    }
    bool load()
    {
        if (ready)
            return true;
        library.setFileNameAndVersion(QStringLiteral("sodium"), 23);
        if (!library.load()) {
            library.setFileName(QStringLiteral("sodium"));
            if (!library.load())
                return false;
        }
        ready = symbol(init, "sodium_init") && symbol(keypair, "crypto_box_keypair")
            && symbol(box, "crypto_box_easy") && symbol(openBox, "crypto_box_open_easy")
            && symbol(random, "randombytes_buf") && symbol(increment, "sodium_increment")
            && symbol(memzero, "sodium_memzero") && init() >= 0;
        return ready;
    }
    static unsigned char *ptr(QByteArray &v) { return reinterpret_cast<unsigned char *>(v.data()); }
    static const unsigned char *ptr(const QByteArray &v)
    { return reinterpret_cast<const unsigned char *>(v.constData()); }
    QByteArray bytes(qsizetype size) const
    {
        QByteArray v(size, '\0');
        random(v.data(), static_cast<size_t>(size));
        return v;
    }
    void wipe(QByteArray &v) const
    {
        if (ready && !v.isEmpty())
            memzero(v.data(), static_cast<size_t>(v.size()));
        v.clear();
    }
    bool keys(QByteArray &pub, QByteArray &secret) const
    {
        pub.resize(KeyBytes);
        secret.resize(KeyBytes);
        return keypair(ptr(pub), ptr(secret)) == 0;
    }
    QByteArray next(QByteArray nonce) const
    {
        increment(ptr(nonce), static_cast<size_t>(nonce.size()));
        return nonce;
    }
    QByteArray encrypt(const QByteArray &plain, const QByteArray &nonce,
                       const QByteArray &pub, const QByteArray &secret) const
    {
        QByteArray cipher(plain.size() + MacBytes, '\0');
        if (box(ptr(cipher), ptr(plain), static_cast<unsigned long long>(plain.size()),
                ptr(nonce), ptr(pub), ptr(secret)) != 0)
            return {};
        return cipher;
    }
    QByteArray decrypt(const QByteArray &cipher, const QByteArray &nonce,
                       const QByteArray &pub, const QByteArray &secret) const
    {
        if (cipher.size() < MacBytes)
            return {};
        QByteArray plain(cipher.size() - MacBytes, '\0');
        if (openBox(ptr(plain), ptr(cipher), static_cast<unsigned long long>(cipher.size()),
                    ptr(nonce), ptr(pub), ptr(secret)) != 0) {
            wipe(plain);
            return {};
        }
        return plain;
    }
};

KeepassxcBrowser::KeepassxcBrowser(QObject *parent)
    : QObject(parent), m_crypto(std::make_unique<Crypto>())
{
    const QSettings settings(QStringLiteral("mailove"), QStringLiteral("mailove"));
    m_associationName = settings.value(AssociationSetting).toString();
    m_groupName = settings.value(GroupSetting).toString();
    m_status = paired() ? tr("Saved association. Test the connection to verify it.")
                        : tr("Not connected. Enable Browser Integration in KeePassXC and unlock a database.");
    m_timeout.setSingleShot(true);
    connect(&m_timeout, &QTimer::timeout, this, [this] {
        fail(tr("KeePassXC did not answer. Check the unlocked database and any approval dialog."));
    });
}

KeepassxcBrowser::~KeepassxcBrowser()
{
    stopProxy();
}

void KeepassxcBrowser::setStatus(const QString &status)
{
    m_status = status;
    Q_EMIT changed();
}

bool KeepassxcBrowser::validRecord() const
{
    const QString id = m_record.value("id").toString();
    return m_record.value("version").toInt() == 1 && !id.isEmpty() && id.size() <= 256
        && hexId(m_record.value("hash").toString(), 64)
        && hexId(m_record.value("groupUuid").toString(), 32)
        && QRegularExpression(QStringLiteral("^maillove-[0-9a-f]{16}$"))
               .match(m_record.value("group").toString()).hasMatch()
        && unb64(m_record.value("key")).size() == KeyBytes;
}

void KeepassxcBrowser::connectOrTest()
{
    if (m_busy)
        return;
    m_verified = false;
    m_newPair = false;
    m_groupsVerified = false;
    m_record = {};
    m_busy = true;
    m_proxyPath = QStandardPaths::findExecutable(QStringLiteral("keepassxc-proxy"));
    if (m_proxyPath.isEmpty()) {
        fail(tr("keepassxc-proxy was not found. Install KeePassXC with Browser Integration support."));
        return;
    }
    if (!m_crypto->load()) {
        fail(tr("The libsodium runtime library is unavailable."));
        return;
    }
    setStatus(tr("Reading the local browser association..."));
    // The association key grants access even though the protocol calls it a
    // public key. Never put it in QSettings or the normal configuration backup.
    auto *read = new QKeychain::ReadPasswordJob(WalletService, this);
    read->setKey(WalletKey);
    read->setInsecureFallback(false);
    connect(read, &QKeychain::Job::finished, this, [this, read] {
        if (read->error() == QKeychain::EntryNotFound) {
            if (paired()) {
                fail(tr("The saved association key is missing. Forget the old connection explicitly before pairing again."));
                return;
            }
            m_newPair = true;
        } else if (read->error() == QKeychain::NoError) {
            m_record = QJsonDocument::fromJson(read->textData().toUtf8()).object();
            if (!validRecord()) {
                fail(tr("The local association record is invalid. No new connection was created."));
                return;
            }
        } else {
            fail(tr("The system wallet could not read the browser association."));
            return;
        }
        startProxy();
    });
    read->start();
}

void KeepassxcBrowser::startProxy()
{
    if (!m_crypto->keys(m_publicKey, m_secretKey)) {
        fail(tr("Could not generate the session key pair."));
        return;
    }
    m_clientId = b64(m_crypto->bytes(NonceBytes));
    m_buffer.clear();
    auto *process = new QProcess(this);
    m_proxy = process;
    process->setProcessChannelMode(QProcess::SeparateChannels);
    connect(process, &QProcess::started, this, [this, process] {
        if (m_proxy != process)
            return;
        send(QStringLiteral("change-public-keys"), {{"publicKey", b64(m_publicKey)}}, false);
    });
    connect(process, &QProcess::readyReadStandardOutput, this, [this, process] { readProxy(process); });
    // Do not include raw protocol messages, proxy stderr or keys in Mailove logs.
    connect(process, &QProcess::readyReadStandardError, this, [process] { process->readAllStandardError(); });
    connect(process, &QProcess::errorOccurred, this, [this, process](QProcess::ProcessError) {
        if (m_proxy == process)
            fail(tr("Could not communicate with keepassxc-proxy."));
    });
    connect(process, &QProcess::finished, this, [this, process](int, QProcess::ExitStatus) {
        if (m_proxy == process)
            fail(tr("keepassxc-proxy disconnected. Check Browser Integration and the database."));
    });
    setStatus(tr("Connecting to KeePassXC Browser Integration..."));
    m_timeout.start(RequestTimeout);
    process->start(m_proxyPath, QStringList{});
}

void KeepassxcBrowser::send(const QString &action, QJsonObject payload, bool encrypted)
{
    if (!m_proxy || m_proxy->state() != QProcess::Running) {
        fail(tr("The KeePassXC connection is unavailable."));
        return;
    }
    m_pendingAction = action;
    m_nonce = m_crypto->bytes(NonceBytes);
    QJsonObject outer{{"action", action}, {"nonce", b64(m_nonce)}, {"clientID", m_clientId}};
    if (encrypted) {
        payload.insert("action", action);
        payload.insert("nonce", b64(m_nonce));
        QByteArray plain = QJsonDocument(payload).toJson(QJsonDocument::Compact);
        const auto cipher = m_crypto->encrypt(plain, m_nonce, m_hostKey, m_secretKey);
        m_crypto->wipe(plain);
        if (cipher.isEmpty()) {
            fail(tr("Could not encrypt the KeePassXC request."));
            return;
        }
        outer.insert("message", b64(cipher));
    } else {
        outer.insert("publicKey", payload.value("publicKey"));
    }
    const QByteArray json = QJsonDocument(outer).toJson(QJsonDocument::Compact);
    if (json.size() > MaxFrame) {
        fail(tr("KeePassXC request is too large."));
        return;
    }
    const quint32 size = static_cast<quint32>(json.size());
    // Native Messaging uses an unsigned 32-bit native-endian length prefix.
    QByteArray frame(reinterpret_cast<const char *>(&size), sizeof(size));
    frame.append(json);
    if (m_proxy->write(frame) != frame.size()) {
        fail(tr("Could not send the KeePassXC request."));
        return;
    }
    const bool approval = action == QStringLiteral("associate") || action == QStringLiteral("create-new-group");
    m_timeout.start(approval ? ApprovalTimeout : RequestTimeout);
}

void KeepassxcBrowser::readProxy(QProcess *process)
{
    if (m_proxy != process)
        return;
    m_buffer.append(process->readAllStandardOutput());
    if (m_buffer.size() > 2 * static_cast<qsizetype>(MaxFrame)) {
        fail(tr("KeePassXC response exceeded the size limit."));
        return;
    }
    while (m_proxy == process && m_buffer.size() >= static_cast<qsizetype>(sizeof(quint32))) {
        quint32 size = 0;
        std::memcpy(&size, m_buffer.constData(), sizeof(size));
        if (size == 0 || size > MaxFrame) {
            fail(tr("Invalid KeePassXC Native Messaging frame."));
            return;
        }
        const qsizetype end = sizeof(size) + static_cast<qsizetype>(size);
        if (m_buffer.size() < end)
            return;
        const auto json = QJsonDocument::fromJson(m_buffer.mid(sizeof(size), size));
        m_buffer.remove(0, end);
        if (!json.isObject()) {
            fail(tr("Invalid KeePassXC JSON response."));
            return;
        }
        receive(json.object());
    }
}

void KeepassxcBrowser::receive(const QJsonObject &response)
{
    const QString action = response.value("action").toString();
    if (action == QStringLiteral("database-unlocked"))
        return;
    if (action == QStringLiteral("database-locked")) {
        fail(tr("KeePassXC locked the database. Unlock it and retry."));
        return;
    }
    if (action != m_pendingAction || m_pendingAction.isEmpty()) {
        fail(tr("Unexpected KeePassXC response."));
        return;
    }
    m_timeout.stop();
    m_pendingAction.clear();
    if (response.contains("errorCode")) {
        const int error = response.value("errorCode").toVariant().toInt();
        fail(tr("KeePassXC rejected %1 (error %2). Check the database and approval dialogs.").arg(action).arg(error));
        return;
    }
    const QByteArray expected = m_crypto->next(m_nonce);
    if (unb64(response.value("nonce")) != expected) {
        fail(tr("KeePassXC response nonce did not match the request."));
        return;
    }
    if (action == QStringLiteral("change-public-keys")) {
        m_hostKey = unb64(response.value("publicKey"));
        if (!accepted(response) || m_hostKey.size() != KeyBytes) {
            fail(tr("KeePassXC returned an invalid session public key."));
            return;
        }
        if (!m_newPair) {
            testAssociation();
            return;
        }
        QByteArray idPub, idSecret;
        const bool ok = m_crypto->keys(idPub, idSecret);
        m_crypto->wipe(idSecret); // Browser API identifies the association by its public key.
        if (!ok) {
            fail(tr("Could not generate the association identification key."));
            return;
        }
        const QString group = QStringLiteral("maillove-") + QString::fromLatin1(m_crypto->bytes(8).toHex());
        m_record = QJsonObject{{"version", 1}, {"key", b64(idPub)}, {"group", group}};
        setStatus(tr("Authorize the new connection in KeePassXC. Give it a unique name, such as Mailove."));
        send(QStringLiteral("associate"), {{"key", b64(m_publicKey)}, {"idKey", b64(idPub)}});
        return;
    }
    QByteArray plain = m_crypto->decrypt(unb64(response.value("message")), expected, m_hostKey, m_secretKey);
    const auto data = QJsonDocument::fromJson(plain).object();
    m_crypto->wipe(plain);
    if (!accepted(data) || unb64(data.value("nonce")) != expected) {
        fail(tr("KeePassXC returned an invalid or unauthenticated response."));
        return;
    }
    if (action == QStringLiteral("associate")) {
        const QString id = data.value("id").toString();
        const QString hash = data.value("hash").toString();
        if (id.isEmpty() || id.size() > 256 || !hexId(hash, 64)) {
            fail(tr("KeePassXC returned an invalid association identifier."));
            return;
        }
        m_record.insert("id", id);
        m_record.insert("hash", hash);
        // Verify that the intended database is still active before creating anything.
        testAssociation();
    } else if (action == QStringLiteral("test-associate")) {
        if (data.value("id") != m_record.value("id") || data.value("hash") != m_record.value("hash")) {
            fail(tr("The active database is not the associated database. Select the correct one and retry."));
            return;
        }
        if (m_groupsVerified) {
            saveVerified();
        } else if (m_newPair && !m_record.contains("groupUuid")) {
            const QString group = m_record.value("group").toString();
            setStatus(tr("Confirm creation of the group %1 in KeePassXC.").arg(group));
            send(QStringLiteral("create-new-group"), {{"groupName", group}});
        } else {
            send(QStringLiteral("get-database-groups"), {});
        }
    } else if (action == QStringLiteral("create-new-group")) {
        const QString uuid = data.value("uuid").toString();
        if (data.value("name") != m_record.value("group") || !hexId(uuid, 32)) {
            fail(tr("KeePassXC returned an unexpected group name or identifier."));
            return;
        }
        m_record.insert("groupUuid", uuid);
        // Creation operates on the active database. Check it again before trusting the UUID.
        testAssociation();
    } else if (action == QStringLiteral("get-database-groups")) {
        if (!containsGroup(data.value("groups"), m_record.value("group").toString(),
                           m_record.value("groupUuid").toString())) {
            fail(tr("The dedicated Mailove group was not found in the selected database. No credentials were changed."));
            return;
        }
        m_groupsVerified = true;
        testAssociation();
    } else {
        fail(tr("Unsupported KeePassXC response."));
    }
}

void KeepassxcBrowser::testAssociation()
{
    send(QStringLiteral("test-associate"), {{"id", m_record.value("id")}, {"key", m_record.value("key")}});
}

void KeepassxcBrowser::saveVerified()
{
    if (!validRecord()) {
        fail(tr("The browser association record is incomplete."));
        return;
    }
    stopProxy();
    if (!m_newPair) {
        success();
        return;
    }
    setStatus(tr("Saving the local browser association in the system wallet..."));
    auto *write = new QKeychain::WritePasswordJob(WalletService, this);
    write->setKey(WalletKey);
    write->setInsecureFallback(false);
    write->setTextData(QString::fromUtf8(QJsonDocument(m_record).toJson(QJsonDocument::Compact)));
    connect(write, &QKeychain::Job::finished, this, [this, write] {
        if (write->error() != QKeychain::NoError) {
            fail(tr("The association could not be saved in the system wallet."));
            return;
        }
        success();
    });
    write->start();
}

void KeepassxcBrowser::success()
{
    m_associationName = m_record.value("id").toString();
    m_groupName = m_record.value("group").toString();
    QSettings settings(QStringLiteral("mailove"), QStringLiteral("mailove"));
    settings.setValue(AssociationSetting, m_associationName);
    settings.setValue(GroupSetting, m_groupName);
    settings.sync();
    m_record = {};
    m_busy = false;
    m_verified = true;
    m_newPair = false;
    setStatus(settings.status() == QSettings::NoError
        ? tr("Association and group verified. No mail credentials have been changed.")
        : tr("Association verified and saved in the wallet, but the settings marker could not be written."));
}

void KeepassxcBrowser::forgetLocal()
{
    if (m_busy)
        return;
    m_busy = true;
    m_verified = false;
    setStatus(tr("Forgetting the local association..."));
    auto *del = new QKeychain::DeletePasswordJob(WalletService, this);
    del->setKey(WalletKey);
    del->setInsecureFallback(false);
    connect(del, &QKeychain::Job::finished, this, [this, del] {
        if (del->error() != QKeychain::NoError && del->error() != QKeychain::EntryNotFound) {
            fail(tr("The local association could not be removed from the wallet."));
            return;
        }
        QSettings settings(QStringLiteral("mailove"), QStringLiteral("mailove"));
        settings.remove(AssociationSetting);
        settings.remove(GroupSetting);
        settings.sync();
        m_associationName.clear();
        m_groupName.clear();
        m_busy = false;
        setStatus(tr("Local association forgotten. Revoke the old connection in KeePassXC's database settings. Its entries and group have not been deleted."));
    });
    del->start();
}

void KeepassxcBrowser::fail(const QString &reason)
{
    const bool newPair = m_newPair;
    stopProxy();
    m_record = {};
    m_newPair = false;
    m_groupsVerified = false;
    m_busy = false;
    m_verified = false;
    setStatus(newPair ? reason + tr(" If a new association was accepted, revoke that unused connection in KeePassXC before retrying.") : reason);
}

void KeepassxcBrowser::stopProxy()
{
    m_timeout.stop();
    if (auto *process = m_proxy) {
        m_proxy = nullptr;
        process->disconnect(this);
        if (process->state() == QProcess::NotRunning) {
            process->deleteLater();
        } else {
            connect(process, &QProcess::finished, process, [process](int, QProcess::ExitStatus) { process->deleteLater(); });
            process->kill(); // only the proxy, not the KeePassXC application
        }
    }
    m_crypto->wipe(m_secretKey);
    m_publicKey.clear();
    m_hostKey.clear();
    m_nonce.clear();
    m_clientId.clear();
    m_pendingAction.clear();
    m_buffer.clear();
}
