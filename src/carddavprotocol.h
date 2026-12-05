// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <QByteArray>
#include <QList>
#include <QString>
#include <QStringList>
#include <QUrl>

namespace CardDavProtocol {
struct Contact {
    QString name;
    QString email;
};
struct Resource {
    QString href;
    int status = 0;
    bool addressBook = false;
    QString principal;
    QStringList homes;
    bool hasCard = false;
    QString card;
};

// Only properties in successful DAV:propstat elements are used.
bool parseMultiStatus(const QByteArray &xml, QList<Resource> &resources);
bool parseVCard(const QString &card, QList<Contact> &contacts);
bool validEmail(const QString &email);
bool validEndpoint(const QUrl &url, bool allowHttp);
// Do not forward credentials to a different origin or downgrade TLS.
QUrl sameOriginUrl(const QUrl &origin, const QUrl &base, const QString &href);
QByteArray discoveryBody();
QByteArray queryBody();
inline QString credentialKey(const QString &id) { return QStringLiteral("carddav-password:") + id; }
}
