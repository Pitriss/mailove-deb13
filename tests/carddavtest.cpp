// SPDX-License-Identifier: LGPL-3.0-or-later
#include "carddavprotocol.h"
#include "carddavsync.h"

#include <QCoreApplication>
#include <QEventLoop>
#include <QHostAddress>
#include <QNetworkProxy>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTextStream>
#include <QTimer>
#include <memory>

using namespace CardDavProtocol;
namespace {
QTextStream out(stdout);
int failures = 0;
void check(bool ok, const char *what)
{
    out << (ok ? "ok   " : "FAIL ") << what << '\n';
    out.flush();
    if (!ok) ++failures;
}
QByteArray multi(const QByteArray &body)
{
    return "<?xml version=\"1.0\"?><d:multistatus xmlns:d=\"DAV:\" xmlns:c=\"urn:ietf:params:xml:ns:carddav\">"
        + body + "</d:multistatus>";
}
QByteArray resource(const QByteArray &href, const QByteArray &props)
{
    return "<d:response><d:href>" + href + "</d:href><d:propstat><d:prop>" + props
        + "</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>";
}
const QByteArray Root = "/dav.php/";
const QByteArray Principal = "/dav.php/principals/test/";
const QByteArray Home = "/dav.php/addressbooks/test/";
const QByteArray Book = Home + "default/";
const QByteArray Other = Home + "work/";
const QByteArray BookProps = "<d:resourcetype><d:collection/><c:addressbook/></d:resourcetype>";
const QByteArray Card = "<c:address-data>BEGIN:VCARD\nVERSION:3.0\nFN:Test Person\nEMAIL:test@example.org\nEND:VCARD\n</c:address-data>";
const QByteArray Truncated = "<d:response><d:href>/bad/</d:href><d:status>HTTP/1.1 507 Insufficient Storage</d:status></d:response>";

// A real local HTTP exchange, not a mocked QNetworkReply: exercise Qt's
// challenge handling and the custom DAV request methods without a real server,
// a credential backend, a home directory or external network access.
class DavServer : public QObject
{
public:
    QTcpServer server;
    QList<QByteArray> requests;
    int authenticated = 0;
    bool invalidRequest = false;
    DavServer()
    {
        connect(&server, &QTcpServer::newConnection, this, [this] {
            while (auto *socket = server.nextPendingConnection()) {
                const auto bytes = std::make_shared<QByteArray>();
                const auto handled = std::make_shared<bool>(false);
                connect(socket, &QTcpSocket::disconnected, socket, &QObject::deleteLater);
                connect(socket, &QTcpSocket::readyRead, this, [this, socket, bytes, handled] {
                    if (*handled) { socket->readAll(); return; }
                    *bytes += socket->readAll();
                    const qsizetype end = bytes->indexOf("\r\n\r\n");
                    if (end < 0) return;
                    const auto headers = bytes->left(end).split('\n');
                    qint64 length = 0;
                    QByteArray auth, depth;
                    for (auto line : headers) {
                        line = line.trimmed();
                        const auto key = line.left(line.indexOf(':')).toLower();
                        if (key == "content-length") length = line.mid(line.indexOf(':') + 1).trimmed().toLongLong();
                        if (key == "authorization") auth = line.mid(line.indexOf(':') + 1).trimmed();
                        if (key == "depth") depth = line.mid(line.indexOf(':') + 1).trimmed();
                    }
                    if (bytes->size() < end + 4 + length) return;
                    const auto first = headers.value(0).trimmed().split(' ');
                    const auto method = first.value(0), path = first.value(1);
                    const auto body = bytes->mid(end + 4, length);
                    *handled = true;
                    requests.append(method + " " + path);
                    if ((method != "PROPFIND" && method != "REPORT") || body.isEmpty()) invalidRequest = true;
                    if (path == "/.well-known/carddav") {
                        send(socket, "302 Found", {}, "Location: /dav.php/\r\n"); return;
                    }
                    if (path == "/redirect/") {
                        send(socket, "302 Found", {}, "Location: http://127.0.0.1:1/\r\n"); return;
                    }
                    if (auth != "Basic " + QByteArray("test:secret").toBase64()) {
                        send(socket, "401 Unauthorized", {}, "WWW-Authenticate: Basic realm=\"carddav-test\"\r\n"); return;
                    }
                    ++authenticated;
                    if (method == "PROPFIND" && path == Root && depth == "0") {
                        send(socket, "207 Multi-Status", multi(resource(Root,
                            "<d:current-user-principal><d:href>" + Principal + "</d:href></d:current-user-principal>")));
                    } else if (method == "PROPFIND" && path == Principal && depth == "0") {
                        send(socket, "207 Multi-Status", multi(resource(Principal,
                            "<c:addressbook-home-set><d:href>" + Home + "</d:href></c:addressbook-home-set>")));
                    } else if (method == "PROPFIND" && path == Home && depth == "1") {
                        send(socket, "207 Multi-Status", multi(resource(Home, "<d:resourcetype><d:collection/></d:resourcetype>")
                            + resource(Book, BookProps) + resource(Other, BookProps)));
                    } else if (method == "PROPFIND" && (path == Book || path == "/bad/") && depth == "0") {
                        send(socket, "207 Multi-Status", multi(resource(path, BookProps)));
                    } else if (method == "REPORT" && path == Book && depth == "1" && body.contains("addressbook-query")) {
                        send(socket, "207 Multi-Status", multi(resource(Book + "1.vcf", Card)));
                    } else if (method == "REPORT" && path == Other && depth == "1") {
                        send(socket, "207 Multi-Status", multi({}));
                    } else if (method == "REPORT" && path == "/bad/" && depth == "1") {
                        send(socket, "207 Multi-Status", multi(resource("/bad/1.vcf", Card) + Truncated));
                    } else {
                        invalidRequest = true;
                        send(socket, "404 Not Found", {});
                    }
                });
            }
        });
    }
    QUrl url(const QByteArray &path) const
    {
        return QUrl(QStringLiteral("http://127.0.0.1:%1").arg(server.serverPort()) + QString::fromLatin1(path));
    }
private:
    static void send(QTcpSocket *socket, const QByteArray &status, const QByteArray &body, const QByteArray &extra = {})
    {
        socket->write("HTTP/1.1 " + status + "\r\nConnection: close\r\nContent-Type: application/xml; charset=utf-8\r\nContent-Length: "
                      + QByteArray::number(body.size()) + "\r\n" + extra + "\r\n" + body);
        socket->disconnectFromHost();
    }
};
struct Result {
    QString error = QStringLiteral("test timeout");
    QList<Contact> contacts;
    int books = 0;
    bool done = false;
};
Result run(const QUrl &url)
{
    QEventLoop loop;
    QObject owner;
    Result result;
    QTimer::singleShot(10000, &loop, &QEventLoop::quit);
    startSync(url, QStringLiteral("test"), QStringLiteral("secret"),
              [&result, &loop](const QString &error, const QList<Contact> &contacts, int books) {
        result = {error, contacts, books, true};
        loop.quit();
    }, &owner);
    if (!result.done) loop.exec();
    return result;
}
}

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    QNetworkProxy::setApplicationProxy(QNetworkProxy(QNetworkProxy::NoProxy));
    QList<Resource> resources;
    check(parseMultiStatus(multi(resource(Book, BookProps)
        + "<d:response><d:href>/not-a-book/</d:href><d:propstat><d:prop>" + BookProps
        + "</d:prop><d:status>HTTP/1.1 404 Not Found</d:status></d:propstat></d:response>"), resources)
        && resources.size() == 2 && resources[0].addressBook && !resources[1].addressBook,
        "namespace-aware successful propstat; ignore failed properties");
    check(parseMultiStatus(multi({}), resources) && resources.isEmpty(), "empty multistatus is a valid empty book");
    check(parseMultiStatus(multi(Truncated), resources) && resources.size() == 1 && resources.first().status == 507,
          "partial-report status is preserved");
    check(!parseMultiStatus("<d:multistatus xmlns:d=\"DAV:\"><d:response>", resources), "reject broken XML");
    check(!parseMultiStatus("<!DOCTYPE multistatus><multistatus xmlns=\"DAV:\"/>", resources), "reject DTD");
    check(!parseMultiStatus("<multistatus xmlns=\"not-dav\"/>", resources), "reject wrong namespace");
    QList<Contact> contacts;
    check(parseVCard(QString::fromUtf8("BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Ji\xC5\x99\xC3\xAD Nov\r\n \xC3\xA1k\\, PhD\r\n"
        "item1.EMAIL;TYPE=work:jiri@example.org\r\nEMAIL;TYPE=HOME:jiri.home@example.org\r\nEMAIL:jiri@example.org\r\nEND:VCARD\r\n"), contacts)
        && contacts.size() == 2 && contacts.first().name == QString::fromUtf8("Ji\xC5\x99\xC3\xAD Nov\xC3\xA1k, PhD")
        && contacts.first().email == QStringLiteral("jiri@example.org"), "UTF-8, folded FN, escapes, group, multiple and duplicate EMAIL");
    contacts.clear();
    check(parseVCard(QStringLiteral("BEGIN:VCARD\nVERSION:4.0\nN:Surname;Given;;;\nEMAIL;VALUE=uri:mailto:given%40example.org\nEND:VCARD\n"), contacts)
        && contacts.size() == 1 && contacts.first().email == QStringLiteral("given@example.org")
        && contacts.first().name == QStringLiteral("Surname Given"), "vCard 4 URI email and N fallback");
    contacts.clear();
    check(parseVCard(QStringLiteral("BEGIN:VCARD\nVERSION:3.0\nFN:No email\nEND:VCARD\n"), contacts) && contacts.isEmpty(),
          "a contact without email is not a sync failure");
    check(!parseVCard(QStringLiteral("BEGIN:VCARD\nVERSION:3.0\nFN:Truncated\n"), contacts), "reject truncated vCard");
    check(!validEmail(QStringLiteral("x@example.org\n")) && !validEmail(QStringLiteral("x@example.org,y@example.org"))
          && !validEmail(QStringLiteral("A <x@example.org>")) && validEmail(QStringLiteral("first+tag@example.org")),
          "reject control characters and address-list injection");
    const QUrl origin(QStringLiteral("https://example.org/dav.php/"));
    check(validEndpoint(origin, false) && !validEndpoint(QUrl(QStringLiteral("http://example.org/")), false)
          && validEndpoint(QUrl(QStringLiteral("http://example.org/")), true)
          && !validEndpoint(QUrl(QStringLiteral("https://user:pass@example.org/")), true), "validate configured endpoints");
    check(sameOriginUrl(origin, origin, QStringLiteral("../book/")).path() == QStringLiteral("/book/")
        && sameOriginUrl(origin, origin, QStringLiteral("https://example.org:443/book/")).isValid()
        && sameOriginUrl(origin, origin, QStringLiteral("https://evil.example/book/")).isEmpty()
        && sameOriginUrl(origin, origin, QStringLiteral("https://example.org:444/book/")).isEmpty()
        && sameOriginUrl(origin, origin, QStringLiteral("http://example.org/book/")).isEmpty(), "relative URLs, exact origin and TLS downgrade guard");

    DavServer server;
    if (!server.server.listen(QHostAddress::LocalHost, 0)) {
        check(false, "listen on loopback"); return 1;
    }
    auto result = run(server.url("/"));
    check(result.done && result.error.isEmpty() && result.books == 2 && result.contacts.size() == 1
          && result.contacts.first().email == QStringLiteral("test@example.org") && server.authenticated > 0
          && server.requests.contains("PROPFIND /.well-known/carddav")
          && server.requests.contains("PROPFIND " + Principal) && server.requests.contains("PROPFIND " + Home)
          && server.requests.contains("REPORT " + Book) && server.requests.contains("REPORT " + Other),
          "HTTP Basic, well-known redirect, principal, home, two books and empty book");
    server.requests.clear();
    result = run(server.url(Book));
    check(result.done && result.error.isEmpty() && result.books == 1 && result.contacts.size() == 1
        && !server.requests.contains("PROPFIND " + Principal), "direct address book skips discovery");
    result = run(server.url("/bad/"));
    check(result.done && !result.error.isEmpty() && result.contacts.isEmpty(), "truncated report never publishes a partial snapshot");
    result = run(server.url("/redirect/"));
    check(result.done && result.error.contains(QStringLiteral("redirect")) && result.contacts.isEmpty(), "cross-origin redirect refused");
    check(!server.invalidRequest, "only expected read-only DAV requests issued");
    return failures ? 1 : 0;
}
