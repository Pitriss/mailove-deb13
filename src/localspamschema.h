// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <QSqlDatabase>
#include <QSqlQuery>

// MailStore creates the bookkeeping tables on open, even before a filter has
// run. Standalone classifier tests can also initialize them lazily. Neither
// action imports training data or modifies an external classifier model.
namespace LocalSpamSchema {
inline bool ensure(const QSqlDatabase &db)
{
    if (!db.isOpen()) return false;
    QSqlQuery q(db);
    return q.exec(QStringLiteral("CREATE TABLE IF NOT EXISTS spam_training_sources ("
                    "account TEXT NOT NULL, engine TEXT NOT NULL, generation TEXT NOT NULL,"
                    "revision INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(account,engine))"))
        && q.exec(QStringLiteral("CREATE TABLE IF NOT EXISTS spam_training ("
                    "account TEXT NOT NULL, engine TEXT NOT NULL, fingerprint TEXT NOT NULL,"
                    "state INTEGER NOT NULL CHECK(state IN (-1,1,2)),"
                    "previous_state INTEGER, requested_state INTEGER, changed_at INTEGER,"
                    "PRIMARY KEY(account,engine,fingerprint))"))
        && q.exec(QStringLiteral("CREATE INDEX IF NOT EXISTS idx_spam_training_state "
                    "ON spam_training(account,engine,state)"));
}
}
