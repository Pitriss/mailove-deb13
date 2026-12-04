// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <QCryptographicHash>
#include <QDateTime>
#include <QJsonDocument>
#include <QJsonObject>
#include <QList>
#include <QRegularExpression>
#include <QSslCertificate>
#include <QSslError>
#include <QString>
#include <QVariantMap>

namespace KIMAP { class Session; }
namespace KSmtp { class Session; }

namespace TlsExceptions {
// An exception is not a CA and not a switch to disable certificate validation.
// A saved record is usable only for this exact account and transport endpoint.
struct Scope {
    QString kind, host, user;
    int port = 0, security = -1;

    bool valid() const
    {
        return (kind == QStringLiteral("imap") || kind == QStringLiteral("smtp"))
            && !host.isEmpty() && !user.isEmpty() && port > 0 && port <= 65535
            && (security == 0 || security == 1);
    }
    QJsonObject json() const
    {
        return {{"kind", kind}, {"host", host}, {"user", user},
                {"port", port}, {"security", security}};
    }
    static Scope fromMap(const QVariantMap &m)
    {
        return {m.value(QStringLiteral("kind")).toString(),
                m.value(QStringLiteral("host")).toString().trimmed(),
                m.value(QStringLiteral("user")).toString().trimmed(),
                m.value(QStringLiteral("port")).toInt(),
                m.value(QStringLiteral("security"), -1).toInt()};
    }
};
inline QString normalizeFingerprint(QString text)
{
    text = text.trimmed();
    static const QRegularExpression compact(QStringLiteral("\\A[0-9a-fA-F]{64}\\z"));
    static const QRegularExpression colon(QStringLiteral("\\A(?:[0-9a-fA-F]{2}:){31}[0-9a-fA-F]{2}\\z"));
    if (!compact.match(text).hasMatch() && !colon.match(text).hasMatch()) return {};
    return text.remove(u':').toLower();
}
inline QString fingerprintFor(const QString &record, const Scope &scope)
{
    if (!scope.valid() || record.size() > 4096) return {};
    const auto doc = QJsonDocument::fromJson(record.toUtf8());
    if (!doc.isObject()) return {};
    auto object = doc.object();
    const auto pin = normalizeFingerprint(object.take(QStringLiteral("sha256")).toString());
    return object == scope.json() ? pin : QString();
}
inline QString makeRecord(const Scope &scope, const QString &fingerprint)
{
    const auto pin = normalizeFingerprint(fingerprint);
    if (!scope.valid() || pin.isEmpty()) return {};
    auto object = scope.json();
    object.insert(QStringLiteral("sha256"), pin);
    return QString::fromUtf8(QJsonDocument(object).toJson(QJsonDocument::Compact));
}
inline QString validatedRecord(const QString &record, const Scope &scope)
{
    return makeRecord(scope, fingerprintFor(record, scope));
}
// Even a matching fingerprint must not bypass expiry, revocation, invalid
// signatures, disabled encryption, or other fatal TLS errors.
inline bool allowedErrors(const QList<QSslError> &errors)
{
    if (errors.isEmpty()) return false;
    for (const auto &error : errors) {
        switch (error.error()) {
        case QSslError::SelfSignedCertificate:
        case QSslError::SelfSignedCertificateInChain:
        case QSslError::UnableToGetIssuerCertificate:
        case QSslError::UnableToGetLocalIssuerCertificate:
        case QSslError::UnableToVerifyFirstCertificate:
        case QSslError::CertificateUntrusted:
        case QSslError::HostNameMismatch:
            break;
        default:
            return false;
        }
    }
    return true;
}
inline bool matchesCertificate(const QString &pin, const QSslCertificate &cert,
                               const QList<QSslError> &errors)
{
    if (pin.isEmpty() || cert.isNull() || cert.isBlacklisted() || !allowedErrors(errors)) return false;
    const auto now = QDateTime::currentDateTimeUtc();
    if (!cert.effectiveDate().isValid() || !cert.expiryDate().isValid()
            || now < cert.effectiveDate() || now >= cert.expiryDate()) return false;
    return pin == QString::fromLatin1(cert.digest(QCryptographicHash::Sha256).toHex());
}

bool available();
QString lastRejected(const Scope &scope);
void install(KIMAP::Session *session, const Scope &scope, const QString &record);
void install(KSmtp::Session *session, const Scope &scope, const QString &record);
}
