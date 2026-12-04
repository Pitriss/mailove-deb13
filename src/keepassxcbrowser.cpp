// SPDX-License-Identifier: LGPL-3.0-or-later
#include "keepassxcbrowser.h"

#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLibrary>
#include <QProcess>
#include <QRegularExpression>
#include <QSettings>
#include <QStandardPaths>
#include <QTemporaryFile>
#include <QDebug>
#include <cerrno>
#include <cstddef>
#include <cstring>
#include <utility>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {
constexpr qsizetype KeyBytes = 32;
constexpr qsizetype NonceBytes = 24;
constexpr qsizetype MacBytes = 16;
constexpr quint32 MaxFrame = 1024 * 1024;
constexpr int RequestTimeout = 15000;
constexpr int ApprovalTimeout = 120000;
constexpr qint64 MaxAssociationBytes = 16384;
const QString GroupSetting = QStringLiteral("keepassxc/groupName");
const QString AssociationSetting = QStringLiteral("keepassxc/associationName");

// Browser association is independent of every mail credential backend. The
// identifier key is an access credential even though the Browser API calls
// it a public key. Keep it separate from QSettings and its ordinary backup.
QString associationPath()
{
    const QSettings settings(QStringLiteral("mailove"), QStringLiteral("mailove"));
    return QFileInfo(settings.fileName()).dir().filePath(
        QStringLiteral("keepassxc-association.json"));
}

enum class AssociationRead { Missing, Valid, Invalid };

AssociationRead readAssociation(QJsonObject &record)
{
    record = {};
    const QByteArray path = QFile::encodeName(associationPath());
    // Check the opened file, not just its pathname. O_NONBLOCK also prevents
    // a replaced FIFO from stalling the UI before the regular-file check.
    const int fd = ::open(path.constData(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return errno == ENOENT ? AssociationRead::Missing : AssociationRead::Invalid;
    struct stat info {};
    if (::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode)
            || info.st_uid != ::geteuid() || (info.st_mode & 0777) != 0600
            || info.st_size <= 0 || info.st_size > MaxAssociationBytes) {
        ::close(fd);
        return AssociationRead::Invalid;
    }
    QFile file;
    if (!file.open(fd, QIODevice::ReadOnly, QFileDevice::AutoCloseHandle)) {
        ::close(fd);
        return AssociationRead::Invalid;
    }
    const QByteArray bytes = file.read(MaxAssociationBytes + 1);
    if (bytes.isEmpty() || bytes.size() > MaxAssociationBytes || !file.atEnd())
        return AssociationRead::Invalid;
    const QJsonDocument document = QJsonDocument::fromJson(bytes);
    if (!document.isObject())
        return AssociationRead::Invalid;
    record = document.object();
    return AssociationRead::Valid;
}

bool writeNewAssociation(const QJsonObject &record)
{
    const QString path = associationPath();
    const QDir dir = QFileInfo(path).dir();
    if (!dir.exists() && !QDir().mkpath(dir.absolutePath()))
        return false;
    // A private temporary file in the same directory is published atomically
    // without replacing a previously saved association (including symlinks).
    QTemporaryFile temp(dir.filePath(QStringLiteral(".keepassxc-association.XXXXXX")));
    if (!temp.open() || !temp.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner))
        return false;
    struct stat info {};
    if (::fstat(temp.handle(), &info) != 0 || !S_ISREG(info.st_mode)
            || info.st_uid != ::geteuid() || (info.st_mode & 0777) != 0600)
        return false;
    const QByteArray bytes = QJsonDocument(record).toJson(QJsonDocument::Compact);
    if (bytes.size() > MaxAssociationBytes || temp.write(bytes) != bytes.size()
            || !temp.flush() || ::fsync(temp.handle()) != 0)
        return false;
    const QByteArray source = QFile::encodeName(temp.fileName());
    const QByteArray destination = QFile::encodeName(path);
    // link() fails if the destination already exists. The temporary name is
    // automatically removed by QTemporaryFile, including on failure.
    return ::link(source.constData(), destination.constData()) == 0;
}

bool removeAssociation()
{
    const QByteArray path = QFile::encodeName(associationPath());
    // Do not follow a symlink or remove directories. Explicit Forget may
    // remove a corrupt local association, but never touches a wallet entry.
    return ::unlink(path.constData()) == 0 || errno == ENOENT;
}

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
    const AssociationRead result = readAssociation(m_record);
    if (result == AssociationRead::Valid && validRecord()) {
        m_associationName = m_record.value("id").toString();
        m_groupName = m_record.value("group").toString();
        m_status = tr("Saved association. Test the connection to verify it.");
    } else if (result != AssociationRead::Missing) {
        m_status = tr("Local association file is invalid or unreadable. Forget it explicitly before pairing again.");
    } else if (!m_associationName.isEmpty() || !m_groupName.isEmpty()) {
        m_status = tr("No independent association file found. Forget the old connection and authorize Mailove again.");
    } else {
        m_status = tr("Not connected. Enable Browser Integration in KeePassXC and unlock a database.");
    }
    m_record = {};
    m_timeout.setSingleShot(true);
    connect(&m_timeout, &QTimer::timeout, this, [this] {
        const QString phase = m_pendingAction.isEmpty() ? QStringLiteral("proxy startup") : m_pendingAction;
        fail(tr("KeePassXC timed out during %1. Check the unlocked database and any approval dialog.").arg(phase));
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
    const AssociationRead result = readAssociation(m_record);
    if (result == AssociationRead::Missing) {
        if (m_credentialDone || !m_associationName.isEmpty() || !m_groupName.isEmpty()) {
            fail(tr("No independent association file found. Forget the old connection and authorize Mailove again."));
            return;
        }
        m_newPair = true;
    } else if (result != AssociationRead::Valid || !validRecord()) {
        fail(tr("The local association file is invalid or unreadable (expected an owned regular file with mode 0600). No new connection was created."));
        return;
    }
    startProxy();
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
    const bool approval = action == QStringLiteral("associate") || action == QStringLiteral("create-new-group")
        || action == QStringLiteral("get-logins") || action == QStringLiteral("set-login")
        || action == QStringLiteral("delete-entry");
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
        // Browser API code 15 may mean absent OR filtered/denied. A known or
        // pending entry is never recreated on that ambiguous response.
        if (m_credentialDone && action == QStringLiteral("get-logins") && error == 15) {
            credentialMissing();
            return;
        }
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
            setStatus(tr("Checking the dedicated KeePassXC group..."));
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
    } else if (m_credentialDone) {
        receiveCredential(action, data);
    } else {
        fail(tr("Unsupported KeePassXC response."));
    }
}

void KeepassxcBrowser::testAssociation()
{
    setStatus(tr("Verifying the KeePassXC database association..."));
    send(QStringLiteral("test-associate"), {{"id", m_record.value("id")}, {"key", m_record.value("key")}});
}

void KeepassxcBrowser::saveVerified()
{
    if (!validRecord()) {
        fail(tr("The browser association record is incomplete."));
        return;
    }
    if (m_credentialDone) {
        credentialAfterCheck();
        return;
    }
    stopProxy();
    if (!m_newPair) {
        success();
        return;
    }
    setStatus(tr("Saving the independent local browser association..."));
    if (!writeNewAssociation(m_record)) {
        fail(tr("The local association file could not be created securely. No existing file was overwritten."));
        return;
    }
    success();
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
        : tr("Association verified and saved in its local file, but the settings marker could not be written."));
}

void KeepassxcBrowser::forgetLocal()
{
    if (m_busy)
        return;
    m_busy = true;
    m_verified = false;
    setStatus(tr("Forgetting the local association..."));
    if (!removeAssociation()) {
        fail(tr("The local association file could not be removed."));
        return;
    }
    QSettings settings(QStringLiteral("mailove"), QStringLiteral("mailove"));
    settings.remove(AssociationSetting);
    settings.remove(GroupSetting);
    settings.sync();
    if (settings.status() != QSettings::NoError) {
        fail(tr("Association file removed, but the settings markers could not be cleared."));
        return;
    }
    m_associationName.clear();
    m_groupName.clear();
    m_busy = false;
    setStatus(tr("Local association forgotten. Revoke the old connection in KeePassXC's database settings. Its entries and group have not been deleted."));
}

void KeepassxcBrowser::fail(const QString &reason)
{
    if (m_credentialDone) {
        qWarning().noquote() << "KeePassXC:" << reason;
        finishCredential(CredentialResult::Error, {}, reason);
        return;
    }
    const bool newPair = m_newPair;
    stopProxy();
    m_record = {};
    m_newPair = false;
    m_groupsVerified = false;
    m_busy = false;
    m_verified = false;
    // A concise failure diagnostic only: never log association records,
    // protocol payloads or credentials.
    qWarning().noquote() << "KeePassXC:" << reason;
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

// A different URL for every logical credential and every association. No web
// requests are made to these reserved .invalid names. This limits the browser
// lookup to entries created for this installation, not ordinary web logins.
QString KeepassxcBrowser::credentialUrl() const
{
    const QByteArray identity = m_record.value("group").toString().toUtf8()
        + '\0' + m_credentialKey.toUtf8();
    const auto digest = QCryptographicHash::hash(identity, QCryptographicHash::Sha256).toHex();
    // Distinct registrable domains, not subdomains of one domain (KeePassXC
    // may also search the base domain when there is no exact URL match).
    return QStringLiteral("https://mailove-%1.invalid/")
        .arg(QString::fromLatin1(digest.left(48)));
}

QString KeepassxcBrowser::credentialIndexKey() const
{
    const auto digest = QCryptographicHash::hash(m_credentialKey.toUtf8(),
                                                 QCryptographicHash::Sha256).toHex();
    return QStringLiteral("keepassxc/entryIndex/%1/%2")
        .arg(m_record.value("group").toString(), QString::fromLatin1(digest));
}

void KeepassxcBrowser::requestCredential(CredentialOp op, const QString &key,
                                       const QString &value, bool copyOnly,
                                       CredentialDone done)
{
    if (m_busy || !paired() || key.isEmpty()) {
        done(CredentialResult::Error, {}, tr("KeePassXC is busy or is not paired."));
        return;
    }
    m_credentialOp = op;
    m_credentialPhase = CredentialPhase::Initial;
    m_credentialKey = key;
    m_credentialValue = value;
    m_credentialUuid.clear();
    m_copyOnly = copyOnly;
    m_credentialDone = std::move(done);
    connectOrTest();
}

void KeepassxcBrowser::lookupCredential()
{
    const QJsonArray keys{QJsonObject{{"id", m_record.value("id")},
                                      {"key", m_record.value("key")}}};
    const QString url = credentialUrl();
    send(QStringLiteral("get-logins"), {{"id", m_record.value("id")}, {"keys", keys},
                                       {"url", url}, {"submitUrl", url}});
}

void KeepassxcBrowser::recheckCredential(CredentialPhase phase)
{
    m_credentialPhase = phase;
    m_groupsVerified = false;
    testAssociation();
}

void KeepassxcBrowser::credentialAfterCheck()
{
    if (m_credentialPhase != CredentialPhase::BeforeMutation) {
        lookupCredential();
        return;
    }
    if (m_credentialOp == CredentialOp::Remove) {
        send(QStringLiteral("delete-entry"), {{"uuid", m_credentialUuid}});
        return;
    }
    if (m_credentialUuid.isEmpty()) {
        // A crash or uncertain reply after creation must not result in a new
        // duplicate every time the application retries. This is metadata only.
        QSettings settings(QStringLiteral("mailove"), QStringLiteral("mailove"));
        settings.setValue(credentialIndexKey(), QStringLiteral("pending"));
        settings.sync();
        if (settings.status() != QSettings::NoError) {
            fail(tr("Could not record the pending KeePassXC entry creation."));
            return;
        }
    }
    // Encode values with braces (KeePassXC expands placeholders) and values
    // starting with our encoding marker. Ordinary passwords/tokens stay human
    // readable in the encrypted database. Encoding is not encryption.
    QString stored = m_credentialValue;
    const QString marker = QStringLiteral("mailove-b64:");
    if (stored.contains(u'{') || stored.contains(u'}') || stored.startsWith(marker))
        stored = marker + QString::fromLatin1(stored.toUtf8().toBase64());
    const QString url = credentialUrl();
    QJsonObject payload{{"id", m_record.value("id")}, {"url", url}, {"submitUrl", url},
                        {"login", m_credentialKey}, {"password", stored},
                        {"group", m_record.value("group")}, {"groupUuid", m_record.value("groupUuid")},
                        {"downloadFavicon", QStringLiteral("false")}};
    if (!m_credentialUuid.isEmpty())
        payload.insert("uuid", m_credentialUuid);
    send(QStringLiteral("set-login"), payload);
}

void KeepassxcBrowser::credentialMissing()
{
    const QSettings settings(QStringLiteral("mailove"), QStringLiteral("mailove"));
    const QString known = settings.value(credentialIndexKey()).toString();
    if (m_credentialPhase == CredentialPhase::VerifyRemoval) {
        QSettings writable(QStringLiteral("mailove"), QStringLiteral("mailove"));
        writable.remove(credentialIndexKey());
        writable.sync();
        if (writable.status() != QSettings::NoError) {
            fail(tr("Entry removal was acknowledged but its local index could not be cleared."));
            return;
        }
        finishCredential(CredentialResult::Ok, {}, tr("KeePassXC entry removed."));
        return;
    }
    if (m_credentialPhase == CredentialPhase::VerifyWrite || !known.isEmpty()) {
        fail(tr("The expected KeePassXC entry is missing or access was denied. Check the dedicated group; no duplicate will be created."));
        return;
    }
    if (m_credentialOp == CredentialOp::Write) {
        recheckCredential(CredentialPhase::BeforeMutation);
        return;
    }
    finishCredential(CredentialResult::Missing, {}, tr("No matching Mailove credential was returned by KeePassXC."));
}

void KeepassxcBrowser::receiveCredential(const QString &action, const QJsonObject &data)
{
    if (action == QStringLiteral("set-login")) {
        if (data.value("hash") != m_record.value("hash") || data.value("error").toString() != QStringLiteral("success")) {
            fail(tr("KeePassXC did not confirm the credential write in the associated database."));
            return;
        }
        recheckCredential(CredentialPhase::VerifyWrite);
        return;
    }
    if (action == QStringLiteral("delete-entry")) {
        recheckCredential(CredentialPhase::VerifyRemoval);
        return;
    }
    if (action != QStringLiteral("get-logins") || data.value("hash") != m_record.value("hash")
            || data.value("id") != m_record.value("id") || !data.value("entries").isArray()) {
        fail(tr("Invalid KeePassXC credential response or database mismatch."));
        return;
    }
    const QJsonArray entries = data.value("entries").toArray();
    QJsonObject match;
    for (const auto &entry : entries) {
        const auto object = entry.toObject();
        if (object.value("login").toString() != m_credentialKey
                || object.value("group") != m_record.value("group")) {
            // Never mutate an ordinary web login or an entry outside our group.
            fail(tr("KeePassXC returned an entry outside the expected Mailove credential scope."));
            return;
        }
        if (!match.isEmpty()) {
            fail(tr("Duplicate Mailove credential entries found. Resolve the duplicate in KeePassXC first."));
            return;
        }
        match = object;
    }
    if (match.isEmpty()) {
        credentialMissing();
        return;
    }
    if (m_credentialPhase == CredentialPhase::VerifyRemoval) {
        fail(tr("The removed KeePassXC credential is still visible."));
        return;
    }
    const QString uuid = match.value("uuid").toString();
    QSettings settings(QStringLiteral("mailove"), QStringLiteral("mailove"));
    const QString known = settings.value(credentialIndexKey()).toString();
    if (!hexId(uuid, 32) || !match.value("password").isString()
            || (!known.isEmpty() && known != QStringLiteral("pending") && known != uuid)
            || (!m_credentialUuid.isEmpty() && m_credentialUuid != uuid)) {
        fail(tr("The KeePassXC entry identifier changed or its credential is invalid."));
        return;
    }
    QString value = match.value("password").toString();
    const QString marker = QStringLiteral("mailove-b64:");
    if (value.startsWith(marker)) {
        const QByteArray encoded = value.mid(marker.size()).toLatin1();
        const auto decoded = QByteArray::fromBase64Encoding(encoded, QByteArray::AbortOnBase64DecodingErrors);
        if (!decoded || QString::fromUtf8(decoded.decoded).toUtf8() != decoded.decoded) {
            fail(tr("Invalid encoded KeePassXC credential."));
            return;
        }
        value = QString::fromUtf8(decoded.decoded);
    }
    if (value.isEmpty()) {
        fail(tr("KeePassXC returned an empty credential."));
        return;
    }
    m_credentialUuid = uuid;
    settings.setValue(credentialIndexKey(), uuid);
    settings.sync();
    if (settings.status() != QSettings::NoError) {
        fail(tr("Could not save the local KeePassXC entry identifier."));
        return;
    }
    if (m_credentialOp == CredentialOp::Read) {
        finishCredential(CredentialResult::Ok, value, tr("KeePassXC credential read."));
    } else if (m_credentialOp == CredentialOp::Write) {
        if (value == m_credentialValue) {
            finishCredential(CredentialResult::Ok, {}, tr("KeePassXC credential write verified by read-back."));
        } else if (m_copyOnly || m_credentialPhase == CredentialPhase::VerifyWrite) {
            fail(tr("The destination already has a different credential, or read-back did not match. No source was deleted."));
        } else {
            recheckCredential(CredentialPhase::BeforeMutation);
        }
    } else {
        recheckCredential(CredentialPhase::BeforeMutation);
    }
}

void KeepassxcBrowser::finishCredential(CredentialResult result, const QString &value, const QString &message)
{
    auto done = std::move(m_credentialDone);
    m_credentialDone = {};
    stopProxy();
    m_record = {};
    m_credentialValue.clear();
    m_credentialKey.clear();
    m_credentialUuid.clear();
    m_busy = false;
    m_verified = result != CredentialResult::Error;
    m_newPair = false;
    m_groupsVerified = false;
    setStatus(message);
    // A caller may enqueue another request from its callback; finish the
    // current transaction completely before giving control back to it.
    if (done)
        done(result, value, message);
}
