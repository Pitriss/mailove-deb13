// SPDX-License-Identifier: LGPL-3.0-or-later
#include "tlsexceptions.h"

#include <kimap/session.h>
#include <ksmtp/session.h>
#include <QDebug>
#include <QHash>
#include <QMutex>
#include <QMutexLocker>
#include <QStringList>

#ifdef MAILOVE_KIO_TLS_6_13
#include "ksslerroruidata_6_13_p.h"
#include <QFileInfo>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QUrl>
#include <dlfcn.h>
#endif

namespace TlsExceptions {
namespace {
QString scopeKey(const Scope &scope)
{
    return QString::fromUtf8(QJsonDocument(scope.json()).toJson(QJsonDocument::Compact));
}
QMutex cacheMutex;
QHash<QString, QString> rejected;

#ifdef MAILOVE_KIO_TLS_6_13
// The public constructor provides a local, network-free layout sanity check.
class LayoutProbe final : public QNetworkReply {
public:
    LayoutProbe()
    {
        const QUrl url(QStringLiteral("https://mailove-layout-test.invalid/"));
        // KIO 6.13 reads request().url(), not QNetworkReply::url().
        setRequest(QNetworkRequest(url));
        setUrl(url);
    }
    void abort() override {}
protected:
    qint64 readData(char *, qint64) override { return -1; }
};

bool checkKioAbi()
{
    // Gate on the *loaded* library, not just the build headers. On any other
    // version, fail closed before accessing the non-public representation.
    Dl_info info{};
    void *symbol = dlsym(RTLD_DEFAULT, "_ZN15KSslErrorUiDataD1Ev");
    if (!symbol) {
        qWarning() << "TLS adapter: KIO destructor symbol not found";
        return false;
    }
    if (!dladdr(symbol, &info) || !info.dli_fname) {
        qWarning() << "TLS adapter: cannot identify loaded KIO library";
        return false;
    }
    const auto file = QFileInfo(QString::fromLocal8Bit(info.dli_fname)).canonicalFilePath();
    if (!file.endsWith(QStringLiteral("/libKF6KIOCore.so.6.13.0"))) {
        qWarning() << "TLS adapter: unsupported KIO library" << file;
        return false;
    }
    LayoutProbe probe;
    const QList<QSslError> expected{QSslError(QSslError::HostNameMismatch)};
    const KSslErrorUiData sample(&probe, expected);
    const auto *data = KSslErrorUiData::Private::get(&sample);
    if (!data) {
        qWarning() << "TLS adapter: missing KIO probe data";
        return false;
    }
    const bool hostOk = data->host == QStringLiteral("mailove-layout-test.invalid");
    const bool chainOk = data->certificateChain.isEmpty();
    const bool errorsOk = data->sslErrors == expected;
    if (!hostOk || !chainOk || !errorsOk) {
        qWarning() << "TLS adapter: layout probe failed:"
                   << "host match" << hostOk << "empty chain" << chainOk
                   << "errors match" << errorsOk;
        return false;
    }
    return true;
}
#endif

bool check(const Scope &scope, const QString &record, const KSslErrorUiData &errorData)
{
#ifdef MAILOVE_KIO_TLS_6_13
    if (!available() || !scope.valid()) return false;
    const auto *data = KSslErrorUiData::Private::get(&errorData);
    if (!data || data->certificateChain.isEmpty()) return false;
    const auto cert = data->certificateChain.first();
    const auto pin = fingerprintFor(record, scope);
    // KIO captures the socket's actual peer certificate after negotiation.
    // Reject if there is no encrypted TLS 1.2/1.3 session with a real cipher.
    const bool encrypted = (data->sslProtocol == QStringLiteral("TLSv1.2")
                         || data->sslProtocol == QStringLiteral("TLSv1.3"))
                        && !data->cipher.isEmpty() && data->usedBits >= 128;
    const bool endpoint = data->host.compare(scope.host, Qt::CaseInsensitive) == 0;
    if (encrypted && endpoint && matchesCertificate(pin, cert, data->sslErrors)) return true;

    QStringList errors;
    for (const auto &error : data->sslErrors) errors << error.errorString();
    const QString fingerprint = QString::fromLatin1(cert.digest(QCryptographicHash::Sha256).toHex(':'));
    const QString details = QStringLiteral("%1 %2:%3\nSubject: %4\nIssuer: %5\nValid from: %6\nExpires: %7\nSHA-256: %8\nTLS errors: %9\n%10")
        .arg(scope.kind.toUpper(), scope.host).arg(scope.port)
        .arg(cert.subjectInfo(QSslCertificate::CommonName).join(QStringLiteral(", ")),
             cert.issuerInfo(QSslCertificate::CommonName).join(QStringLiteral(", ")),
             cert.effectiveDate().toUTC().toString(Qt::ISODate),
             cert.expiryDate().toUTC().toString(Qt::ISODate), fingerprint,
             errors.join(QStringLiteral("; ")),
             !encrypted || !endpoint || !allowedErrors(data->sslErrors)
                 ? QStringLiteral("TLS errors are not eligible for an exception.")
                 : pin.isEmpty() ? QStringLiteral("No approved certificate for this endpoint.")
                                 : QStringLiteral("Saved exception did not match or certificate is invalid."));
    {
        const QMutexLocker lock(&cacheMutex);
        const auto key = scopeKey(scope);
        if (rejected.size() >= 128 && !rejected.contains(key)) rejected.clear();
        if (rejected.value(key) != details) {
            rejected.insert(key, details);
            qWarning().noquote() << "TLS certificate rejected:" << details;
        }
    }
#else
    Q_UNUSED(scope);
    Q_UNUSED(record);
    Q_UNUSED(errorData);
#endif
    return false;
}

template<class Base> class Proxy final : public Base {
public:
    Proxy(const Scope &scope, const QString &record) : m_scope(scope), m_record(record) {}
    bool ignoreSslError(const KSslErrorUiData &data) override { return check(m_scope, m_record, data); }
private:
    const Scope m_scope;
    const QString m_record;
};
}

bool available()
{
#ifdef MAILOVE_KIO_TLS_6_13
    static const bool result = checkKioAbi();
    return result;
#else
    return false;
#endif
}
QString lastRejected(const Scope &scope)
{
    if (!available()) return QStringLiteral("Certificate exceptions are unavailable with this KIO build. Standard verification remains active.");
    const QMutexLocker lock(&cacheMutex);
    return rejected.value(scopeKey(scope), QStringLiteral("No rejected certificate observed for this account and endpoint in this session. Verify the SHA-256 fingerprint on the server before entering it."));
}
void install(KIMAP::Session *session, const Scope &scope, const QString &record)
{
    if (available() && scope.valid())
        session->setUiProxy(KIMAP::SessionUiProxy::Ptr(new Proxy<KIMAP::SessionUiProxy>(scope, record)));
}
void install(KSmtp::Session *session, const Scope &scope, const QString &record)
{
    if (available() && scope.valid())
        session->setUiProxy(KSmtp::SessionUiProxy::Ptr(new Proxy<KSmtp::SessionUiProxy>(scope, record)));
}
}
