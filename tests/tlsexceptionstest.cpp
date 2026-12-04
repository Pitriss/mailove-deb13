// SPDX-License-Identifier: LGPL-3.0-or-later
#include "tlsexceptions.h"
#include <QCoreApplication>
#include <QTextStream>

namespace {
// Synthetic public certificates only; neither private key nor user data.
const QByteArray validPem = R"PEM(-----BEGIN CERTIFICATE-----
MIICyjCCAbKgAwIBAgIUTRambJexNPtnT5UBCsoHHJoo67QwDQYJKoZIhvcNAQEL
BQAwHzEdMBsGA1UEAwwUbWFpbG92ZS10ZXN0LmludmFsaWQwHhcNMjAwMTAxMDAw
MDAwWhcNNDAwMTAxMDAwMDAwWjAfMR0wGwYDVQQDDBRtYWlsb3ZlLXRlc3QuaW52
YWxpZDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAMdTIZEP8YVhcJBe
VWFClkUYsdQAig7M2bGjrOEQrAA+0FE/WUhysjocsUHIqbOlAM99IfmuKu6ysGc7
6UiVLQTDY0cjT4YKR3jm5uq7z7EumTpL/er9AerTIilbY1QpJzUFLwdmN+OqnZc9
VEJeSHIrGhLjdlPh6MKS2eAGMnDfCsIJ9xaNJ5pURBRD2QjaAAizD1wUch2gYJ8J
lZmciML6/nDit3V1KO2cC8dDtSVipGz7lIvGfiFk2g5Bc568DaMJG0Z0qYB2a3OD
5xWjurQ3t+XJ2Ku5ZClgfoZnDfKJYYsnr4VYVbMV3+ALSlPvQYWbwLlqUxeVGwUH
sizpGzkCAwEAATANBgkqhkiG9w0BAQsFAAOCAQEAOHt7v7TbjULk6ohpmbWiLtvy
q/lFdLYDQ5+IDb6mXoYxIocNDe1oDRJlfbFZG4JL52G6oxM1loLFQchk0RvoCQGu
gy+tGc1aS0e79R3Ye4GcNdyjXMiTr5QZaNEpRr+tB3TiHKN6KUWSIWx3T3OdQARl
q5cDFVuy3PgkHMMXErOmI1JYqfMP3/FLBd4C+wQgv/3tJOdYIJOk06aRcXQQXaJ7
7K4S4c/Kn9+Y2ckB7Y0Q7i8CKzJOS6UDepiTZibkKRmsFEC1UtHXu98N7Xb3ruh7
Z0LfXy6tVS37uFBAP2goADxUAfOVu1h+ZUeWtNH/NZCZGZZoHp+hIA2qZ5sZJQ==
-----END CERTIFICATE-----
)PEM";
const QByteArray expiredPem = R"PEM(-----BEGIN CERTIFICATE-----
MIICyjCCAbKgAwIBAgIULzqbxzUtL8vlYJF1s9K0YWFljH0wDQYJKoZIhvcNAQEL
BQAwHzEdMBsGA1UEAwwUbWFpbG92ZS10ZXN0LmludmFsaWQwHhcNMjAwMTAxMDAw
MDAwWhcNMjEwMTAxMDAwMDAwWjAfMR0wGwYDVQQDDBRtYWlsb3ZlLXRlc3QuaW52
YWxpZDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAMdTIZEP8YVhcJBe
VWFClkUYsdQAig7M2bGjrOEQrAA+0FE/WUhysjocsUHIqbOlAM99IfmuKu6ysGc7
6UiVLQTDY0cjT4YKR3jm5uq7z7EumTpL/er9AerTIilbY1QpJzUFLwdmN+OqnZc9
VEJeSHIrGhLjdlPh6MKS2eAGMnDfCsIJ9xaNJ5pURBRD2QjaAAizD1wUch2gYJ8J
lZmciML6/nDit3V1KO2cC8dDtSVipGz7lIvGfiFk2g5Bc568DaMJG0Z0qYB2a3OD
5xWjurQ3t+XJ2Ku5ZClgfoZnDfKJYYsnr4VYVbMV3+ALSlPvQYWbwLlqUxeVGwUH
sizpGzkCAwEAATANBgkqhkiG9w0BAQsFAAOCAQEAxwFaWD665iz/128U3sqv2ZJN
9vGvMNOGPfJeEsDJekA1VIanrtyeaTElSeD4cNPgVwEUmrHsXelxOeqb4dKV0A5S
mzLC8wofA2b0u+/UrNYe+o7M67tzU0BilhsSQzoNdiCqiS3EHxW3X1YBqWAWbJ00
nE0Mkq1JIduJHuvm3ZeRqdF/9esDopqDhBsfDsKJmBmnb+h3Femtnq5GiZitEC5v
wCC8tE2ojccqCDAH9oggYnynEivJc97sHlWvXaSDrzWxLJXA2NjGQGJLrAUHJukY
ywEhWggAqgLQGmfr99olyXHslHQcInaW8wdPCsYFAb0LvN9IYP3DvLDaxnoAOQ==
-----END CERTIFICATE-----
)PEM";
}
int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    QTextStream out(stdout);
    int failures = 0;
    auto check = [&](bool ok, const char *label) {
        out << (ok ? "ok   " : "FAIL ") << label << '\n';
        if (!ok) ++failures;
    };
    using namespace TlsExceptions;
#ifdef MAILOVE_KIO_TLS_6_13
    check(available(), "audited KIO adapter runtime version and layout sanity check");
#else
    check(!available(), "unsupported KIO build fails closed");
#endif
    const QSslCertificate cert(validPem), expired(expiredPem);
    check(!cert.isNull() && !expired.isNull(), "test certificates parse");
    const QString pin = QString::fromLatin1(cert.digest(QCryptographicHash::Sha256).toHex());
    const QString colon = QString::fromLatin1(cert.digest(QCryptographicHash::Sha256).toHex(':')).toUpper();
    check(normalizeFingerprint(colon) == pin, "colon-separated SHA-256 accepted");
    check(normalizeFingerprint(QStringLiteral("abc")).isEmpty(), "invalid fingerprint refused");
    const Scope scope{QStringLiteral("imap"), QStringLiteral("192.0.2.1"), QStringLiteral("test"), 1143, 1};
    const QString record = makeRecord(scope, colon);
    check(!record.isEmpty() && fingerprintFor(record, scope) == pin, "exact account endpoint round trip");
    auto other = scope;
    other.port = 993;
    check(fingerprintFor(record, other).isEmpty(), "different port refused");
    other = scope; other.host = QStringLiteral("192.0.2.2");
    check(fingerprintFor(record, other).isEmpty(), "different host refused");
    other = scope; other.user = QStringLiteral("other");
    check(fingerprintFor(record, other).isEmpty(), "different account refused");
    other = scope; other.kind = QStringLiteral("smtp");
    check(fingerprintFor(record, other).isEmpty(), "IMAP exception does not apply to SMTP");
    other = scope; other.security = 0;
    check(fingerprintFor(record, other).isEmpty(), "different TLS mode refused");
    other.security = 2;
    check(makeRecord(other, pin).isEmpty(), "no exception for plaintext");
    check(fingerprintFor(QStringLiteral("not a record"), scope).isEmpty(), "malformed record refused");
    const QList<QSslError> bridgeErrors{QSslError(QSslError::SelfSignedCertificate, cert),
                                        QSslError(QSslError::HostNameMismatch, cert)};
    check(matchesCertificate(pin, cert, bridgeErrors), "matching valid pinned Bridge certificate");
    check(!matchesCertificate(QString(), cert, bridgeErrors), "no override by default");
    check(!matchesCertificate(QString(64, u'0'), cert, bridgeErrors), "changed fingerprint rejected");
    const QString expiredPin = QString::fromLatin1(expired.digest(QCryptographicHash::Sha256).toHex());
    check(!matchesCertificate(expiredPin, expired, bridgeErrors), "expired certificate rejected even with matching pin");
    auto fatal = bridgeErrors;
    fatal.append(QSslError(QSslError::CertificateRevoked, cert));
    check(!matchesCertificate(pin, cert, fatal), "revoked certificate refused");
    fatal = bridgeErrors;
    fatal.append(QSslError(QSslError::CertificateSignatureFailed, cert));
    check(!matchesCertificate(pin, cert, fatal), "invalid signature refused");
    check(!matchesCertificate(pin, cert, {}), "empty errors never treated as override");
    out << (failures ? "FAILURES" : "ALL PASS") << " (" << failures << " failures)\n";
    return failures ? 1 : 0;
}
