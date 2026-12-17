// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <QObject>
#include <QVariantMap>
#include <cmath>

namespace LocalSpamDisplay {
// This is a viewer-only row, never an engine result or an additional vote.
// A real zero is evidence of a completed TxRep scan; absent metadata is not.
inline QVariantMap txrepRow(const QVariantMap &sa, bool enabled, int currentFactor)
{
    bool factorOk = false, deltaOk = false, scoreOk = false;
    const int factor = sa.value("txrep_factor").toInt(&factorOk);
    const double delta = sa.value("txrep_delta").toDouble(&deltaOk);
    const double score = sa.value("score").toDouble(&scoreOk);
    const bool measured = factorOk && factor >= 0 && factor <= 100
        && deltaOk && std::isfinite(delta) && scoreOk && std::isfinite(score)
        && !sa.value("txrep_factor").isNull() && !sa.value("txrep_delta").isNull()
        && !sa.value("score").isNull() && sa.value("verdict").toString() != "error";
    if (!enabled && !measured) return {};
    QVariantMap row{{"name", QStringLiteral("TxRep")}, {"component", QStringLiteral("txrep")},
                    {"precision", 3}};
    if (!measured) {
        const bool error = sa.value("verdict").toString() == "error";
        row.insert("verdict", error ? QStringLiteral("error") : QStringLiteral("unscanned"));
        row.insert("detail", error
            ? QObject::tr("No TxRep adjustment is available. SpamAssassin reported an error.\n%1").arg(sa.value("detail").toString())
            : QObject::tr("No TxRep adjustment is stored for this message. Use Find spam with TxRep enabled."));
        return row;
    }
    row.insert("score", delta);
    row.insert("factor", factor);
    // The value is always a snapshot of the last real scan, even if the
    // reputation database changed subsequently. Mark a known setting mismatch.
    row.insert("historical", !enabled || factor != currentFactor);
    QString detail = QObject::tr("Last scan: TxRep adjustment at reputation factor %1%.\n"
        "Already included in the SpamAssassin score; not a separate filter or vote.\n"
        "Positive increases the spam score; negative reduces it.\n"
        "Reputation may have changed since this scan. Use Find spam to measure again.").arg(factor);
    if (!enabled) detail += QObject::tr("\nTxRep is currently disabled.");
    else if (factor != currentFactor) detail += QObject::tr("\nCurrent reputation factor: %1%.").arg(currentFactor);
    row.insert("detail", detail);
    return row;
}
}
