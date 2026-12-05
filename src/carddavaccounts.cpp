// SPDX-License-Identifier: LGPL-3.0-or-later
#include "carddavaccounts.h"
#include "carddavsync.h"
#include "credentialstore.h"
#include "demomode.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLoggingCategory>
#include <QSaveFile>
#include <QSet>
#include <QSettings>
#include <QStandardPaths>
#include <QUuid>
#include <utility>

using namespace CardDavProtocol;
Q_LOGGING_CATEGORY(logCardDav, "mailove.carddav")
namespace {
constexpr qsizetype MaxResponse = 32 * 1024 * 1024;
constexpr qsizetype MaxContacts = 100000;
const QString Service = QStringLiteral("mailove");
const QString ArrayKey = QStringLiteral("carddavAccounts");
QString newId() { return QUuid::createUuid().toString(QUuid::WithoutBraces); }
bool validId(const QString &id)
{
    const QUuid uuid(id);
    return !uuid.isNull() && uuid.toString(QUuid::WithoutBraces) == id;
}
QString message(const char *text) { return QCoreApplication::translate("CardDavAccounts", text); }
}

CardDavAccounts::CardDavAccounts(QObject *parent) : QObject(parent)
{
    QSettings s(Service, Service);
    const int count = s.beginReadArray(ArrayKey);
    QSet<QString> seen;
    for (int i = 0; i < count; ++i) {
        s.setArrayIndex(i);
        Account a;
        a.id = s.value("id").toString();
        a.secretId = s.value("secretId").toString();
        a.name = s.value("name").toString();
        a.user = s.value("user").toString();
        a.url = QUrl(s.value("url").toString(), QUrl::StrictMode);
        a.enabled = s.value("enabled", true).toBool();
        a.allowHttp = s.value("allowHttp", false).toBool();
        if (!validId(a.id) || !validId(a.secretId) || seen.contains(a.id)
            || a.user.isEmpty() || !validEndpoint(a.url, a.allowHttp)) continue;
        seen.insert(a.id);
        loadCache(a);
        m_accounts.append(std::move(a));
    }
    s.endArray();
    m_timer.setInterval(30 * 60 * 1000);
    connect(&m_timer, &QTimer::timeout, this, &CardDavAccounts::syncAll);
    m_timer.start();
    QTimer::singleShot(1500, this, &CardDavAccounts::syncAll);
}
QVariantList CardDavAccounts::accounts() const
{
    QVariantList out;
    for (const auto &a : m_accounts) {
        out.append(QVariantMap{{"id", a.id}, {"name", a.name}, {"user", a.user},
            {"url", a.url.toString(QUrl::FullyEncoded)}, {"enabled", a.enabled}, {"allowHttp", a.allowHttp},
            {"count", a.contacts.size()}, {"books", a.books},
            {"lastSync", a.lastSync.isValid() ? a.lastSync.toLocalTime().toString(Qt::ISODate) : QString()},
            {"error", a.error}});
    }
    return out;
}
int CardDavAccounts::indexOf(const QString &id) const
{
    for (int i = 0; i < m_accounts.size(); ++i) if (m_accounts.at(i).id == id) return i;
    return -1;
}
bool CardDavAccounts::canModify() const
{
    auto *credentials = CredentialStore::instance();
    return !m_busy && !DemoMode::enabled() && (!credentials || !credentials->migrating());
}
bool CardDavAccounts::persist(const QList<Account> &accounts)
{
    QSettings s(Service, Service);
    s.remove(ArrayKey);
    s.beginWriteArray(ArrayKey, accounts.size());
    for (int i = 0; i < accounts.size(); ++i) {
        const auto &a = accounts.at(i);
        s.setArrayIndex(i);
        s.setValue("id", a.id); s.setValue("secretId", a.secretId);
        s.setValue("name", a.name); s.setValue("user", a.user);
        s.setValue("url", a.url.toString(QUrl::FullyEncoded));
        s.setValue("enabled", a.enabled); s.setValue("allowHttp", a.allowHttp);
    }
    s.endArray();
    s.sync();
    return s.status() == QSettings::NoError;
}
QString CardDavAccounts::cachePath(const QString &id) const
{
    if (!validId(id)) return {};
    return QDir(QStandardPaths::writableLocation(QStandardPaths::AppDataLocation))
        .filePath(QStringLiteral("carddav/") + id + QStringLiteral(".json"));
}
void CardDavAccounts::loadCache(Account &a)
{
    QFile f(cachePath(a.id));
    if (!f.open(QIODevice::ReadOnly) || f.size() > MaxResponse) return;
    QJsonParseError err;
    const auto doc = QJsonDocument::fromJson(f.read(MaxResponse + 1), &err);
    const auto obj = doc.object();
    if (err.error != QJsonParseError::NoError || obj.value("version").toInt() != 1
        || obj.value("url").toString() != a.url.toString(QUrl::FullyEncoded)
        || obj.value("user").toString() != a.user || !obj.value("contacts").isArray()) return;
    const auto contacts = obj.value("contacts").toArray();
    if (contacts.size() > MaxContacts) return;
    for (const auto &item : contacts) {
        const auto c = item.toObject();
        const auto email = c.value("email").toString();
        if (validEmail(email)) a.contacts.append({c.value("name").toString().left(1024), email});
    }
    a.books = obj.value("books").toInt();
    a.lastSync = QDateTime::fromString(obj.value("lastSync").toString(), Qt::ISODate);
}
bool CardDavAccounts::storeCache(const Account &a) const
{
    const QString path = cachePath(a.id);
    if (path.isEmpty() || !QDir().mkpath(QFileInfo(path).absolutePath())) return false;
    QJsonArray rows;
    for (const auto &c : a.contacts) rows.append(QJsonObject{{"name", c.name}, {"email", c.email}});
    const QByteArray bytes = QJsonDocument(QJsonObject{{"version", 1},
        {"url", a.url.toString(QUrl::FullyEncoded)}, {"user", a.user}, {"books", a.books},
        {"lastSync", a.lastSync.toString(Qt::ISODate)}, {"contacts", rows}}).toJson(QJsonDocument::Compact);
    if (bytes.size() > MaxResponse) return false;
    QSaveFile f(path);
    if (!f.open(QIODevice::WriteOnly) || !f.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner)
        || f.write(bytes) != bytes.size()) return false;
    return f.commit();
}
void CardDavAccounts::setState(bool busy, const QString &status)
{
    m_busy = busy;
    m_status = status;
    Q_EMIT changed();
}
void CardDavAccounts::forgetSecret(const QString &id)
{
    if (!validId(id)) return;
    auto *job = new SecretStore::DeletePasswordJob(Service, this);
    job->setKey(credentialKey(id));
    connect(job, &SecretStore::Job::finished, this, [this](SecretStore::Job *finished) {
        if (finished->error() != QKeychain::NoError && finished->error() != QKeychain::EntryNotFound) {
            m_status = message("Account changed, but the old credential could not be removed from the selected backend.");
            qCWarning(logCardDav).noquote() << m_status;
            Q_EMIT changed();
        }
    });
    job->start();
}
void CardDavAccounts::saveAccount(const QString &id, const QVariantMap &details, const QString &password)
{
    if (!canModify()) return;
    const int index = indexOf(id);
    if (!id.isEmpty() && index < 0) return;
    const bool existing = index >= 0;
    const Account old = existing ? m_accounts.at(index) : Account{};
    Account a = old;
    a.name = details.value("name").toString().trimmed();
    a.user = details.value("user").toString().trimmed();
    a.url = QUrl(details.value("url").toString().trimmed(), QUrl::StrictMode);
    a.allowHttp = details.value("allowHttp").toBool();
    a.enabled = details.value("enabled", true).toBool();
    if (a.name.isEmpty()) a.name = a.user;
    if (a.user.isEmpty() || !validEndpoint(a.url, a.allowHttp)) {
        setState(false, message("Enter a valid server URL and username. HTTPS is required unless HTTP is explicitly enabled."));
        return;
    }
    const bool changedIdentity = !existing || old.url != a.url || old.user != a.user;
    if (changedIdentity && password.isEmpty()) {
        setState(false, message("A password is required for a new or changed CardDAV login."));
        return;
    }
    if (changedIdentity) {
        a.id = existing ? old.id : newId();
        a.contacts.clear(); a.lastSync = {}; a.books = 0; a.error.clear();
    }
    if (!password.isEmpty()) a.secretId = newId();
    const auto commit = [this, index, old, a, changedIdentity] {
        auto updated = m_accounts;
        if (index >= 0) updated[index] = a; else updated.append(a);
        if (!persist(updated)) {
            if (a.secretId != old.secretId) forgetSecret(a.secretId);
            setState(false, message("Could not save CardDAV account settings.")); return;
        }
        m_accounts = std::move(updated);
        if (changedIdentity && !old.id.isEmpty()) QFile::remove(cachePath(old.id));
        if (!old.secretId.isEmpty() && old.secretId != a.secretId) forgetSecret(old.secretId);
        setState(false, message("CardDAV account saved."));
        Q_EMIT accountSaved(a.id);
        if (a.enabled) syncAccount(a.id);
    };
    if (password.isEmpty()) { commit(); return; }
    setState(true, message("Saving CardDAV credentials..."));
    auto *job = new SecretStore::WritePasswordJob(Service, this);
    job->setKey(credentialKey(a.secretId));
    job->setTextData(password);
    connect(job, &SecretStore::Job::finished, this, [this, commit](SecretStore::Job *finished) {
        if (finished->error() != QKeychain::NoError) {
            setState(false, message("Could not save CardDAV credentials. Existing account unchanged.")); return;
        }
        commit();
    });
    job->start();
}
void CardDavAccounts::removeAccount(const QString &id)
{
    if (!canModify()) return;
    const int index = indexOf(id);
    if (index < 0) return;
    auto updated = m_accounts;
    const auto old = updated.takeAt(index);
    if (!persist(updated)) { setState(false, message("Could not remove CardDAV account settings.")); return; }
    m_accounts = std::move(updated);
    const auto path = cachePath(old.id);
    const bool removed = !QFile::exists(path) || QFile::remove(path);
    forgetSecret(old.secretId);
    setState(false, removed ? message("CardDAV account removed locally.") : message("Account removed; its local cache file could not be deleted."));
}
void CardDavAccounts::syncAccount(const QString &id)
{
    const int index = indexOf(id);
    if (canModify() && index >= 0 && m_accounts.at(index).enabled) startQueue({id});
}
void CardDavAccounts::syncAll()
{
    if (!canModify()) return;
    QStringList ids;
    for (const auto &a : m_accounts) if (a.enabled) ids << a.id;
    if (!ids.isEmpty()) startQueue(ids);
}
void CardDavAccounts::startQueue(const QStringList &ids)
{
    m_pending = ids;
    m_syncFailed = false;
    setState(true, message("Synchronizing CardDAV contacts..."));
    nextAccount();
}
void CardDavAccounts::nextAccount()
{
    if (m_pending.isEmpty()) {
        setState(false, m_syncFailed ? message("CardDAV sync finished with errors; see account status.") : message("CardDAV sync complete."));
        return;
    }
    const QString id = m_pending.takeFirst();
    const int index = indexOf(id);
    if (index < 0) { nextAccount(); return; }
    const auto a = m_accounts.at(index);
    auto *job = new SecretStore::ReadPasswordJob(Service, this);
    job->setKey(credentialKey(a.secretId));
    connect(job, &SecretStore::Job::finished, this, [this, id, a](SecretStore::Job *finished) {
        if (finished->error() != QKeychain::NoError || finished->textData().isEmpty()) {
            finishAccount(id, message("CardDAV credential unavailable. Check the selected credential backend.")); return;
        }
        CardDavProtocol::startSync(a.url, a.user, finished->textData(),
            [this, id](const QString &error, const QList<Contact> &contacts, int books) {
                finishAccount(id, error, contacts, books);
            }, this);
    });
    job->start();
}
void CardDavAccounts::finishAccount(const QString &id, const QString &error, const QList<Contact> &contacts, int books)
{
    const int index = indexOf(id);
    if (index >= 0) {
        auto &a = m_accounts[index];
        a.error = error;
        if (error.isEmpty()) {
            Account updated = a;
            updated.contacts = contacts;
            updated.books = books;
            updated.lastSync = QDateTime::currentDateTimeUtc();
            if (storeCache(updated)) a = std::move(updated);
            else a.error = message("Could not save CardDAV cache; previous contacts retained.");
        }
        m_syncFailed |= !a.error.isEmpty();
        if (!a.error.isEmpty()) qCWarning(logCardDav).noquote() << a.error;
    }
    Q_EMIT changed();
    QTimer::singleShot(0, this, &CardDavAccounts::nextAccount);
}
QVariantList CardDavAccounts::suggestions(const QString &prefix) const
{
    QVariantList result;
    const QString needle = prefix.trimmed();
    if (needle.isEmpty() || DemoMode::enabled()) return result;
    QSet<QString> seen;
    // Prefer a name/address prefix over a substring, then preserve account
    // order. Do not query the server on each keystroke.
    for (int pass = 0; pass < 2; ++pass) {
        for (const auto &a : m_accounts) {
            if (!a.enabled) continue;
            for (const auto &c : a.contacts) {
                const auto key = c.email.toCaseFolded();
                if (seen.contains(key)) continue;
                const bool match = pass == 0
                    ? c.name.startsWith(needle, Qt::CaseInsensitive) || c.email.startsWith(needle, Qt::CaseInsensitive)
                    : c.name.contains(needle, Qt::CaseInsensitive) || c.email.contains(needle, Qt::CaseInsensitive);
                if (!match) continue;
                seen.insert(key);
                result.append(QVariantMap{{"address", c.email}, {"label", c.name.isEmpty() ? c.email : c.name + QStringLiteral(" <") + c.email + u'>'}});
                if (result.size() >= 12) return result;
            }
        }
    }
    return result;
}
