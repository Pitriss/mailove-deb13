// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <QByteArray>
#include <QCryptographicHash>

namespace LocalSpamFingerprint {
inline constexpr qsizetype maxMessage = 10 * 1024 * 1024;

// Keep exactly the existing training and score key, including LF normalization.
inline QByteArray of(const QByteArray &raw)
{
    QByteArray canonical = raw;
    canonical.replace("\r\n", "\n");
    return QCryptographicHash::hash(canonical, QCryptographicHash::Sha256).toHex();
}

// Only callers holding the complete MIME source may use this helper.
inline QByteArray complete(const QByteArray &raw)
{
    return !raw.isEmpty() && raw.size() <= maxMessage ? of(raw) : QByteArray();
}
}
