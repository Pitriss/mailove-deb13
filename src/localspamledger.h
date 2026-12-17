// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <QByteArray>
#include <QString>
#include <QVariantMap>

// Mailove's bookkeeping, not the classifier's native model. All operations
// run on the mailstore connection's owning thread. No connection or query is
// retained across a QProcess callback or a cache compaction.
namespace LocalSpamLedger {
struct Source {
    QString generation;
    qint64 revision = -1;
};
// Caller holds the account/engine operation.lock. The INI is only read once;
// the private generation marker prevents importing a stale INI after loss of
// the SQL database. Neither migration nor statistics trains a classifier.
bool initialize(const QString &account, const QString &engine, const QString &dir, Source &source);
// Read-only check: never creates or migrates a ledger during cached projection.
// The caller holds operation.lock while checking the source and user decision.
bool currentSource(const QString &account, const QString &engine, const QString &dir, Source &source);
bool lookup(const QString &account, const QString &engine, const QByteArray &fingerprint, int &state);
bool hasEntries(const QString &account, const QString &engine, bool &any);
bool beginLearning(const QString &account, const QString &engine, const Source &source,
                   const QByteArray &fingerprint, int previous, int requested, bool allowSame = false);
bool finishLearning(const QString &account, const QString &engine, const Source &source,
                    const QByteArray &fingerprint, int requested);
QVariantMap statistics(const QString &account, const QString &engine, const QString &dir);
}
