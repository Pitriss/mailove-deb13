/*
    This file is part of the KDE libraries
    SPDX-FileCopyrightText: 2009 Andreas Hartmetz <ahartmetz@gmail.com>

    SPDX-License-Identifier: LGPL-2.0-or-later
*/

// Compatibility copy of KDE KIO v6.13.0 src/core/ksslerroruidata_p.h.
// The public KSslErrorUiData API has no accessors. Use only with the audited
// KIO version, never as a general ABI. See tlsexceptions.cpp for runtime checks.
#ifndef KSSLERRORUIDATA_P_H
#define KSSLERRORUIDATA_P_H

#include <KSslErrorUiData>

#include <QSslCertificate>
#include <QSslError>
#include <QString>

class Q_DECL_HIDDEN KSslErrorUiData::Private
{
public:
    static const KSslErrorUiData::Private *get(const KSslErrorUiData *uiData)
    {
        return uiData->d.get();
    }

    QList<QSslCertificate> certificateChain;
    QList<QSslError> sslErrors; // parallel list to certificateChain
    QString ip;
    QString host;
    QString sslProtocol;
    QString cipher;
    int usedBits;
    int bits;
};

#endif // KSSLERRORUIDATA_P_H
