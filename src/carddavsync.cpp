// SPDX-License-Identifier: LGPL-3.0-or-later
#include "carddavsync.h"

#include <QAuthenticator>
#include <QCoreApplication>
#include <QElapsedTimer>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QObject>
#include <QTimer>
#include <QVariant>
#include <memory>
#include <utility>

namespace CardDavProtocol {
namespace {
constexpr qsizetype MaxResponse = 32 * 1024 * 1024;
constexpr qsizetype MaxContacts = 100000;
constexpr int MaxRequests = 128;
QString message(const char *text) { return QCoreApplication::translate("CardDavAccounts", text); }

// One manager per synchronization: Qt's HTTP authentication cache must never
// be shared by two CardDAV accounts, even when they use the same DAV server.
// This object sends only PROPFIND and REPORT. No contact writes or deletes.
class Sync final : public QObject
{
public:
    using Done = std::function<void(const QString &, const QList<Contact> &, int)>;
    Sync(const QUrl &url, const QString &user, const QString &password, Done done, QObject *parent)
        : QObject(parent), m_origin(url), m_user(user), m_password(password), m_done(std::move(done))
    {
        connect(&m_net, &QNetworkAccessManager::authenticationRequired, this,
                [this](QNetworkReply *reply, QAuthenticator *auth) {
            if (sameOriginUrl(m_origin, m_origin, reply->url().toString(QUrl::FullyEncoded)).isEmpty()) return;
            const int count = reply->property("carddavAuthAttempts").toInt();
            if (count >= 2) return;
            reply->setProperty("carddavAuthAttempts", count + 1);
            auth->setUser(m_user);
            auth->setPassword(m_password);
        });
    }
    void start()
    {
        m_elapsed.start();
        if (m_origin.path().isEmpty() || m_origin.path() == QStringLiteral("/")) {
            QUrl wellKnown = m_origin;
            wellKnown.setPath(QStringLiteral("/.well-known/carddav"));
            probe(wellKnown, true, true);
        } else {
            probe(m_origin, true, false);
        }
    }
private:
    using Reply = std::function<void(const QUrl &, int, const QString &, const QByteArray &)>;
    struct ResponseBuffer { QByteArray bytes; bool tooLarge = false; bool timedOut = false; };

    void request(const QUrl &url, const QByteArray &method, const QByteArray &body,
                 const QByteArray &depth, Reply done, int redirects = 0)
    {
        if (++m_requests > MaxRequests || url.isEmpty()) {
            done(url, 0, message("Unsafe URL or too many CardDAV requests."), {});
            return;
        }
        const qint64 remaining = 180000 - m_elapsed.elapsed();
        if (remaining <= 0) {
            done(url, 0, message("CardDAV synchronization timed out."), {});
            return;
        }
        QNetworkRequest req(url);
        req.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
        req.setAttribute(QNetworkRequest::CacheLoadControlAttribute, QNetworkRequest::AlwaysNetwork);
        req.setAttribute(QNetworkRequest::CacheSaveControlAttribute, false);
        req.setRawHeader("Content-Type", "application/xml; charset=utf-8");
        req.setRawHeader("Depth", depth);
        req.setTransferTimeout(30000);
        auto *reply = m_net.sendCustomRequest(req, method, body);
        const auto data = std::make_shared<ResponseBuffer>();
        const auto drain = [reply, data] {
            if (data->tooLarge) return;
            // Bound memory even when a server sends a very large reply.
            const auto part = reply->read(MaxResponse - data->bytes.size() + 1);
            if (part.size() > MaxResponse - data->bytes.size()) {
                data->tooLarge = true;
                if (reply->isRunning()) reply->abort();
                return;
            }
            data->bytes += part;
        };
        connect(reply, &QIODevice::readyRead, this, drain);
        QTimer::singleShot(int(qMin<qint64>(60000, remaining)), reply, [reply, data] {
            if (reply->isRunning()) { data->timedOut = true; reply->abort(); }
        });
        connect(reply, &QNetworkReply::finished, this, [=, this] {
            drain();
            const int code = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
            const auto redirect = reply->attribute(QNetworkRequest::RedirectionTargetAttribute).toUrl();
            const auto networkError = reply->error();
            reply->deleteLater();
            if (data->tooLarge || data->timedOut) {
                done(url, 0, data->tooLarge ? message("CardDAV response exceeds 32 MiB.") : message("CardDAV request timed out."), {});
            } else if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308) {
                const auto target = sameOriginUrl(m_origin, url, redirect.toString(QUrl::FullyEncoded));
                if (redirects >= 5 || target.isEmpty()) {
                    done(url, 0, message("Unsafe or excessive redirect. Enter the final CardDAV URL."), {});
                    return;
                }
                // A redirected DAV discovery is still a DAV request, not GET.
                request(target, method, body, depth, done, redirects + 1);
            } else if (code == 207 && networkError == QNetworkReply::NoError) {
                done(url, code, {}, data->bytes);
            } else if (code == 401 || code == 403) {
                done(url, code, message("CardDAV authentication or access failed (%1).").arg(code), {});
            } else if (code >= 300) {
                done(url, code, message("CardDAV returned HTTP %1.").arg(code), {});
            } else if (networkError == QNetworkReply::SslHandshakeFailedError) {
                done(url, 0, message("CardDAV TLS verification failed. Check the server certificate."), {});
            } else if (networkError != QNetworkReply::NoError) {
                done(url, 0, message("CardDAV network error (%1).").arg(int(networkError)), {});
            } else {
                done(url, code, message("Expected a CardDAV multistatus response (HTTP 207)."), {});
            }
        });
    }
    bool appendUrls(const QUrl &base, const QStringList &hrefs, QList<QUrl> &out)
    {
        for (const auto &href : hrefs) {
            const auto url = sameOriginUrl(m_origin, base, href);
            if (url.isEmpty()) { fail(message("CardDAV advertised a different or invalid origin.")); return false; }
            if (!out.contains(url)) out << url;
        }
        return true;
    }
    bool responseOk(const Resource &r)
    {
        if (r.status && (r.status < 200 || r.status >= 300)) {
            fail(message("CardDAV resource returned HTTP %1; previous cache retained.").arg(r.status));
            return false;
        }
        return true;
    }
    void probe(const QUrl &url, bool allowPrincipal, bool wellKnown)
    {
        request(url, "PROPFIND", discoveryBody(), "0",
                [=, this](const QUrl &base, int code, const QString &error, const QByteArray &xml) {
            QList<Resource> resources;
            if (!error.isEmpty() || !parseMultiStatus(xml, resources)) {
                if (wellKnown && (code == 404 || code == 405 || code == 501 || code == 200 || code == 207)) {
                    probe(m_origin, true, false);
                } else {
                    fail(error.isEmpty() ? message("Invalid CardDAV discovery XML.") : error);
                }
                return;
            }
            QStringList books, homes;
            QString principal;
            for (const auto &r : std::as_const(resources)) {
                if (!responseOk(r)) return;
                if (r.addressBook) books << r.href;
                homes += r.homes;
                if (principal.isEmpty()) principal = r.principal;
            }
            if (!books.isEmpty()) {
                if (appendUrls(base, books, m_books)) nextBook();
            } else if (!homes.isEmpty()) {
                if (appendUrls(base, homes, m_homes)) nextHome();
            } else if (allowPrincipal && !principal.isEmpty()) {
                const auto target = sameOriginUrl(m_origin, base, principal);
                if (target.isEmpty()) { fail(message("Unsafe CardDAV principal URL.")); return; }
                probe(target, false, false);
            } else if (wellKnown) {
                probe(m_origin, true, false);
            } else {
                // Direct address-book-home URLs need no principal discovery.
                m_homes << base;
                nextHome();
            }
        });
    }
    void nextHome()
    {
        if (m_homes.isEmpty()) {
            if (m_books.isEmpty()) fail(message("No CardDAV address books found. Check the URL and permissions."));
            else nextBook();
            return;
        }
        request(m_homes.takeFirst(), "PROPFIND", discoveryBody(), "1",
                [this](const QUrl &base, int, const QString &error, const QByteArray &xml) {
            QList<Resource> resources;
            if (!error.isEmpty() || !parseMultiStatus(xml, resources)) {
                fail(error.isEmpty() ? message("Invalid CardDAV address-book list.") : error); return;
            }
            QStringList books;
            for (const auto &r : std::as_const(resources)) {
                if (!responseOk(r)) return;
                if (r.addressBook) books << r.href;
            }
            if (appendUrls(base, books, m_books)) nextHome();
        });
    }
    void nextBook()
    {
        if (m_nextBook == m_books.size()) {
            finish({}, m_contacts, m_books.size());
            return;
        }
        request(m_books.at(m_nextBook++), "REPORT", queryBody(), "1",
                [this](const QUrl &base, int, const QString &error, const QByteArray &xml) {
            QList<Resource> resources;
            if (!error.isEmpty() || !parseMultiStatus(xml, resources)) {
                fail(error.isEmpty() ? message("Invalid or incomplete CardDAV contact report.") : error); return;
            }
            for (const auto &r : std::as_const(resources)) {
                if (!responseOk(r)) return;
                if (!r.hasCard || sameOriginUrl(m_origin, base, r.href).isEmpty()
                    || !parseVCard(r.card, m_contacts) || m_contacts.size() > MaxContacts) {
                    fail(message("Invalid or oversized CardDAV contact report; previous cache retained.")); return;
                }
            }
            nextBook();
        });
    }
    void fail(const QString &error) { finish(error, {}, 0); }
    void finish(const QString &error, const QList<Contact> &contacts, int books)
    {
        m_password.clear();
        m_done(error, contacts, books);
        deleteLater();
    }
    QNetworkAccessManager m_net;
    QUrl m_origin;
    QString m_user, m_password;
    Done m_done;
    QList<QUrl> m_homes, m_books;
    QList<Contact> m_contacts;
    qsizetype m_nextBook = 0;
    int m_requests = 0;
    QElapsedTimer m_elapsed;
};
}

void startSync(const QUrl &url, const QString &user, const QString &password,
               SyncDone done, QObject *parent)
{
    auto *sync = new Sync(url, user, password, std::move(done), parent);
    sync->start();
}
}
