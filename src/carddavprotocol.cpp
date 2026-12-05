// SPDX-License-Identifier: LGPL-3.0-or-later
#include "carddavprotocol.h"

#include <QRegularExpression>
#include <QXmlStreamReader>
#include <utility>

namespace CardDavProtocol {
namespace {
const QString Dav = QStringLiteral("DAV:");
const QString Cd = QStringLiteral("urn:ietf:params:xml:ns:carddav");

bool is(const QXmlStreamReader &r, const QString &ns, const char *name)
{
    return r.namespaceUri() == ns && r.name() == QLatin1String(name);
}
int statusCode(const QString &value)
{
    static const QRegularExpression re(QStringLiteral("^HTTP/\\d+(?:\\.\\d+)?\\s+(\\d{3})(?:\\s|$)"));
    return re.match(value.trimmed()).captured(1).toInt();
}
QStringList hrefs(QXmlStreamReader &r)
{
    QStringList out;
    while (r.readNextStartElement()) {
        if (is(r, Dav, "href"))
            out << r.readElementText().trimmed();
        else
            r.skipCurrentElement();
    }
    return out;
}
void properties(QXmlStreamReader &r, Resource &p)
{
    while (r.readNextStartElement()) {
        if (is(r, Dav, "resourcetype")) {
            while (r.readNextStartElement()) {
                if (is(r, Cd, "addressbook"))
                    p.addressBook = true;
                r.skipCurrentElement();
            }
        } else if (is(r, Dav, "current-user-principal")) {
            p.principal = hrefs(r).value(0);
        } else if (is(r, Cd, "addressbook-home-set")) {
            p.homes = hrefs(r);
        } else if (is(r, Cd, "address-data")) {
            p.hasCard = true;
            p.card = r.readElementText();
        } else {
            r.skipCurrentElement();
        }
    }
}
void propstat(QXmlStreamReader &r, Resource &resource)
{
    Resource p;
    int code = 0;
    while (r.readNextStartElement()) {
        if (is(r, Dav, "prop"))
            properties(r, p);
        else if (is(r, Dav, "status"))
            code = statusCode(r.readElementText());
        else
            r.skipCurrentElement();
    }
    if (!code) {
        r.raiseError(QStringLiteral("Invalid DAV property status"));
        return;
    }
    if (code >= 200 && code < 300) {
        resource.addressBook |= p.addressBook;
        if (!p.principal.isEmpty()) resource.principal = p.principal;
        resource.homes += p.homes;
        if (p.hasCard) {
            resource.hasCard = true;
            resource.card = p.card;
        }
    }
}
Resource response(QXmlStreamReader &r)
{
    Resource out;
    while (r.readNextStartElement()) {
        if (is(r, Dav, "href"))
            out.href = r.readElementText().trimmed();
        else if (is(r, Dav, "status")) {
            out.status = statusCode(r.readElementText());
            if (!out.status) r.raiseError(QStringLiteral("Invalid DAV response status"));
        } else if (is(r, Dav, "propstat"))
            propstat(r, out);
        else
            r.skipCurrentElement();
    }
    if (out.href.isEmpty()) r.raiseError(QStringLiteral("Missing DAV href"));
    return out;
}
QString unescape(const QString &s, bool structured = false)
{
    QString out;
    for (qsizetype i = 0; i < s.size(); ++i) {
        const QChar ch = s.at(i);
        if (ch == u'\\' && i + 1 < s.size()) {
            const QChar next = s.at(++i);
            out += (next == u'n' || next == u'N') ? QChar(u' ') : next;
        } else if (structured && ch == u';') {
            out += u' ';
        } else {
            out += ch;
        }
    }
    return out.simplified();
}
// Property parameters may contain a quoted colon. It is not the value separator.
qsizetype valueStart(const QString &line)
{
    bool quoted = false;
    for (qsizetype i = 0; i < line.size(); ++i) {
        if (line.at(i) == u'"') quoted = !quoted;
        else if (!quoted && line.at(i) == u':') return i;
    }
    return -1;
}
}

bool parseMultiStatus(const QByteArray &xml, QList<Resource> &resources)
{
    QXmlStreamReader r(xml);
    QList<Resource> result;
    // Reject DTDs: DAV responses have no reason to carry entity definitions.
    while (!r.atEnd() && !r.isStartElement()) {
        if (r.readNext() == QXmlStreamReader::DTD) return false;
    }
    if (!is(r, Dav, "multistatus")) return false;
    while (r.readNextStartElement()) {
        if (is(r, Dav, "response")) {
            result.append(response(r));
            if (result.size() > 100000) return false;
        } else if (is(r, Dav, "error")) {
            // In particular, do not accept a server's truncated report.
            return false;
        } else {
            r.skipCurrentElement();
        }
    }
    while (!r.atEnd()) r.readNext();
    if (r.hasError()) return false;
    resources = std::move(result);
    return true;
}

bool validEmail(const QString &email)
{
    // Reject delimiters/control characters: the composer accepts comma-separated
    // bare addresses. Allow UTF-8 mailboxes, but not a display name or a group.
    static const QRegularExpression re(QStringLiteral("\\A[^\\s\\p{C}<>\\\"\\\\,;:@]+@[^\\s\\p{C}<>\\\"\\\\,;:@]+\\z"),
                                       QRegularExpression::UseUnicodePropertiesOption);
    return email.size() <= 320 && re.match(email).hasMatch();
}

bool parseVCard(const QString &card, QList<Contact> &contacts)
{
    QStringList lines;
    for (QString line : card.split(u'\n')) {
        if (line.endsWith(u'\r')) line.chop(1);
        if (!lines.isEmpty() && (line.startsWith(u' ') || line.startsWith(u'\t')))
            lines.last() += line.mid(1);
        else
            lines << line;
    }
    while (!lines.isEmpty() && lines.last().isEmpty()) lines.removeLast();
    while (!lines.isEmpty() && lines.first().isEmpty()) lines.removeFirst();
    if (lines.size() < 3 || lines.first().compare(QStringLiteral("BEGIN:VCARD"), Qt::CaseInsensitive)
        || lines.last().compare(QStringLiteral("END:VCARD"), Qt::CaseInsensitive)) return false;
    QString name, structured, version;
    QStringList emails;
    for (qsizetype i = 1; i < lines.size() - 1; ++i) {
        const auto &line = lines.at(i);
        const qsizetype colon = valueStart(line);
        if (colon < 0) continue;
        const QString left = line.left(colon);
        const QString key = left.section(u';', 0, 0).section(u'.', -1).toUpper();
        const QString raw = line.mid(colon + 1);
        if (key == QStringLiteral("VERSION")) version = raw.trimmed();
        else if (key == QStringLiteral("FN")) name = unescape(raw);
        else if (key == QStringLiteral("N")) structured = unescape(raw, true);
        else if (key == QStringLiteral("EMAIL")) {
            QString address = raw.trimmed();
            if (address.startsWith(QStringLiteral("mailto:"), Qt::CaseInsensitive))
                address = QUrl::fromPercentEncoding(address.mid(7).toUtf8());
            if (validEmail(address) && !emails.contains(address, Qt::CaseInsensitive))
                emails << address;
        }
    }
    if (version != QStringLiteral("3.0") && version != QStringLiteral("4.0")) return false;
    if (name.isEmpty()) name = structured;
    // Only names and email addresses are retained; photos, notes and other
    // unrelated contact data never enter the offline cache.
    for (const auto &email : std::as_const(emails)) contacts.append({name.left(1024), email});
    return true;
}

bool validEndpoint(const QUrl &url, bool allowHttp)
{
    return url.isValid() && !url.isRelative() && !url.host().isEmpty()
        && url.userInfo().isEmpty() && !url.hasFragment() && !url.hasQuery()
        && (url.scheme() == QStringLiteral("https") || (allowHttp && url.scheme() == QStringLiteral("http")));
}
QUrl sameOriginUrl(const QUrl &origin, const QUrl &base, const QString &href)
{
    if (href.isEmpty()) return {};
    const QUrl url = base.resolved(QUrl(href, QUrl::StrictMode));
    const int port = origin.scheme() == QStringLiteral("https") ? 443 : 80;
    if (!validEndpoint(url, origin.scheme() == QStringLiteral("http"))
        || url.scheme() != origin.scheme() || url.host() != origin.host()
        || url.port(port) != origin.port(port)) return {};
    return url;
}
QByteArray discoveryBody()
{
    return R"(<?xml version="1.0" encoding="UTF-8"?><D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav"><D:prop><D:resourcetype/><D:current-user-principal/><C:addressbook-home-set/></D:prop></D:propfind>)";
}
QByteArray queryBody()
{
    return R"(<?xml version="1.0" encoding="UTF-8"?><C:addressbook-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav"><D:prop><C:address-data/></D:prop><C:filter/></C:addressbook-query>)";
}
}
