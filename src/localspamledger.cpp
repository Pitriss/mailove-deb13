// SPDX-License-Identifier: LGPL-3.0-or-later
#include "localspamledger.h"
#include "localspamschema.h"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QLockFile>
#include <QRegularExpression>
#include <QSaveFile>
#include <QSettings>
#include <QSqlDatabase>
#include <QSqlError>
#include <QMap>
#include <QSqlQuery>
#include <QUuid>
#include <QDebug>

namespace {
using LocalSpamLedger::Source;
QSqlDatabase connection()
{
    const QString name = QStringLiteral("mailstore");
    return QSqlDatabase::contains(name) ? QSqlDatabase::database(name, false) : QSqlDatabase();
}

// Mail cache normally uses WAL/NORMAL. Unlike cached messages, the pending
// training intent cannot be recreated from the server. Commit it with FULL
// before starting the external program, and restore the connection's policy.
// This also rejects any unexpected enclosing transaction before mutation.
template <typename Fn>
bool durable(QSqlDatabase db, Fn fn)
{
    if (!db.isOpen()) return false;
    QSqlQuery pragma(db);
    if (!pragma.exec(QStringLiteral("PRAGMA synchronous")) || !pragma.next()) return false;
    const int old = pragma.value(0).toInt();
    pragma.finish();
    if (old < 0 || old > 3 || !pragma.exec(QStringLiteral("PRAGMA synchronous=%1").arg(qMax(2, old))))
        return false;
    pragma.finish();
    bool ok = false;
    if (db.transaction()) {
        ok = fn() && db.commit();
        if (!ok) db.rollback();
    }
    if (!pragma.exec(QStringLiteral("PRAGMA synchronous=%1").arg(old)))
        qWarning() << "localspam: could not restore mailstore synchronous policy";
    return ok;
}

// A successful lookup with an empty generation means not yet migrated.
bool readSource(QSqlDatabase db, const QString &account, const QString &engine, Source &source)
{
    source = {};
    if (!db.isOpen()) return false;
    QSqlQuery q(db);
    if (!q.prepare(QStringLiteral("SELECT generation,revision FROM spam_training_sources WHERE account=? AND engine=?")))
        return false;
    q.addBindValue(account);
    q.addBindValue(engine);
    if (!q.exec()) return false;
    if (q.next()) {
        source.generation = q.value(0).toString();
        source.revision = q.value(1).toLongLong();
        if (source.generation.isEmpty() || source.revision < 0) return false;
    }
    return !q.lastError().isValid();
}

QString markerPath(const QString &dir) { return dir + QStringLiteral("/training.sqlite-v1"); }
bool markerMatches(const QString &dir, const Source &source)
{
    const QFileInfo info(markerPath(dir));
    if (!info.isFile() || info.isSymLink() || info.size() > 128) return false;
    QFile f(info.filePath());
    return f.open(QIODevice::ReadOnly) && f.readAll().trimmed() == source.generation.toLatin1();
}

bool ensureMarker(const QString &dir, const Source &source)
{
    const QFileInfo info(markerPath(dir));
    if (info.exists() || info.isSymLink()) return markerMatches(dir, source);
    QSaveFile f(info.filePath());
    const QByteArray bytes = source.generation.toLatin1() + '\n';
    return f.open(QIODevice::WriteOnly)
        && f.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner)
        && f.write(bytes) == bytes.size() && f.commit();
}

QVariantMap unavailable() { return {{"available", false}}; }
QVariantMap emptyStats() { return {{"available", true}, {"spam", 0}, {"ham", 0}, {"uncertain", 0}}; }
}

bool LocalSpamLedger::initialize(const QString &account, const QString &engine, const QString &dir, Source &source)
{
    auto db = connection();
    if (!db.isOpen() || account.isEmpty() || engine.isEmpty() || QFileInfo(dir).isSymLink()) return false;
    if (!readSource(db, account, engine, source)) {
        if (!LocalSpamSchema::ensure(db) || !readSource(db, account, engine, source)) return false;
    }
    if (!source.generation.isEmpty()) return ensureMarker(dir, source);
    // Never import a stale backup or start a fresh ledger on top of a model
    // whose previous SQLite ledger is gone. Recovery needs a consistent backup.
    const QFileInfo marker(markerPath(dir));
    if (marker.exists() || marker.isSymLink()) return false;
    const QFileInfo legacy(dir + QStringLiteral("/training.ini"));
    if (legacy.isSymLink() || (legacy.exists() && !legacy.isFile())) return false;
    QMap<QString, int> entries;
    if (legacy.exists()) {
        QSettings old(legacy.filePath(), QSettings::IniFormat);
        old.beginGroup(QStringLiteral("learned"));
        const QRegularExpression hex(QStringLiteral("^[0-9a-f]{64}$"));
        if (!old.childGroups().isEmpty()) return false;
        for (const QString &key : old.childKeys()) {
            bool valid = false;
            const int state = old.value(key).toInt(&valid);
            if (!valid || !hex.match(key).hasMatch() || (state != -1 && state != 1 && state != 2)) return false;
            entries.insert(key, state);
        }
        if (old.status() != QSettings::NoError) return false;
    }
    Source created{QUuid::createUuid().toString(QUuid::Id128), 0};
    if (!durable(db, [&] {
        QSqlQuery q(db);
        if (!q.prepare(QStringLiteral("INSERT INTO spam_training_sources(account,engine,generation,revision) VALUES(?,?,?,0)"))) return false;
        q.addBindValue(account); q.addBindValue(engine); q.addBindValue(created.generation);
        if (!q.exec()) return false;
        if (!q.prepare(QStringLiteral("INSERT INTO spam_training(account,engine,fingerprint,state) VALUES(?,?,?,?)"))) return false;
        for (auto i = entries.cbegin(); i != entries.cend(); ++i) {
            q.bindValue(0, account); q.bindValue(1, engine); q.bindValue(2, i.key()); q.bindValue(3, i.value());
            if (!q.exec()) return false;
        }
        return true;
    })) return false;
    source = created;
    // If writing the marker fails, do not start a filter. The committed SQL
    // migration is idempotent and the next attempt can finish the marker.
    return ensureMarker(dir, source);
}

bool LocalSpamLedger::currentSource(const QString &account, const QString &engine, const QString &dir, Source &source)
{
    return !account.isEmpty() && !engine.isEmpty() && !QFileInfo(dir).isSymLink()
        && readSource(connection(), account, engine, source) && !source.generation.isEmpty()
        && markerMatches(dir, source);
}

bool LocalSpamLedger::lookup(const QString &account, const QString &engine, const QByteArray &fingerprint, int &state)
{
    state = 0;
    auto db = connection();
    if (!db.isOpen()) return false;
    QSqlQuery q(db);
    if (!q.prepare(QStringLiteral("SELECT state FROM spam_training WHERE account=? AND engine=? AND fingerprint=?"))) return false;
    q.addBindValue(account); q.addBindValue(engine); q.addBindValue(QString::fromLatin1(fingerprint));
    if (!q.exec()) return false;
    if (q.next()) state = q.value(0).toInt();
    return !q.lastError().isValid() && (state == 0 || state == -1 || state == 1 || state == 2);
}

bool LocalSpamLedger::hasEntries(const QString &account, const QString &engine, bool &any)
{
    auto db = connection();
    if (!db.isOpen()) return false;
    QSqlQuery q(db);
    if (!q.prepare(QStringLiteral("SELECT 1 FROM spam_training WHERE account=? AND engine=? LIMIT 1"))) return false;
    q.addBindValue(account); q.addBindValue(engine);
    if (!q.exec()) return false;
    any = q.next();
    return !q.lastError().isValid();
}

bool LocalSpamLedger::beginLearning(const QString &account, const QString &engine, const Source &source,
                                    const QByteArray &fingerprint, int previous, int requested, bool allowSame)
{
    if (previous < 0 || previous > 2 || (requested != 1 && requested != 2) || (requested == previous && !allowSame)) return false;
    auto db = connection();
    return durable(db, [&] {
        Source current;
        int prior = 0;
        if (!readSource(db, account, engine, current) || current.generation != source.generation
            || current.revision != source.revision || !lookup(account, engine, fingerprint, prior) || prior != previous) return false;
        QSqlQuery q(db);
        if (!q.prepare(QStringLiteral("INSERT INTO spam_training(account,engine,fingerprint,state,previous_state,requested_state,changed_at)"
                    " VALUES(?,?,?,-1,?,?,?) ON CONFLICT(account,engine,fingerprint) DO UPDATE SET"
                    " state=-1,previous_state=excluded.previous_state,requested_state=excluded.requested_state,changed_at=excluded.changed_at"))) return false;
        q.addBindValue(account); q.addBindValue(engine); q.addBindValue(QString::fromLatin1(fingerprint));
        q.addBindValue(previous); q.addBindValue(requested); q.addBindValue(QDateTime::currentSecsSinceEpoch());
        if (!q.exec()) return false;
        if (!q.prepare(QStringLiteral("UPDATE spam_training_sources SET revision=revision+1 WHERE account=? AND engine=? AND generation=? AND revision=?"))) return false;
        q.addBindValue(account); q.addBindValue(engine); q.addBindValue(source.generation); q.addBindValue(source.revision);
        return q.exec() && q.numRowsAffected() == 1;
    });
}

bool LocalSpamLedger::finishLearning(const QString &account, const QString &engine, const Source &source,
                                     const QByteArray &fingerprint, int requested)
{
    auto db = connection();
    return durable(db, [&] {
        Source current;
        if (!readSource(db, account, engine, current) || current.generation != source.generation
            || current.revision != source.revision + 1) return false;
        QSqlQuery q(db);
        if (!q.prepare(QStringLiteral("UPDATE spam_training SET state=?,changed_at=? WHERE account=? AND engine=? AND fingerprint=? AND state=-1 AND requested_state=?"))) return false;
        q.addBindValue(requested); q.addBindValue(QDateTime::currentSecsSinceEpoch());
        q.addBindValue(account); q.addBindValue(engine); q.addBindValue(QString::fromLatin1(fingerprint)); q.addBindValue(requested);
        return q.exec() && q.numRowsAffected() == 1;
    });
}

QVariantMap LocalSpamLedger::statistics(const QString &account, const QString &engine, const QString &dir)
{
    if (account.isEmpty() || engine.isEmpty() || QFileInfo(dir).isSymLink()) return unavailable();
    auto db = connection();
    if (!db.isOpen()) return unavailable();
    Source source;
    if (!readSource(db, account, engine, source) || source.generation.isEmpty() || !markerMatches(dir, source)) {
        if (!QFileInfo::exists(dir)) return source.generation.isEmpty() ? emptyStats() : unavailable();
        QLockFile lock(dir + QStringLiteral("/operation.lock"));
        lock.setStaleLockTime(0);
        if (!lock.tryLock(0) || !initialize(account, engine, dir, source)) return unavailable();
    }
    QVariantMap out = emptyStats();
    QSqlQuery q(db);
    if (!q.prepare(QStringLiteral("SELECT state,COUNT(*) FROM spam_training WHERE account=? AND engine=? GROUP BY state"))) return unavailable();
    q.addBindValue(account); q.addBindValue(engine);
    if (!q.exec()) return unavailable();
    while (q.next()) {
        const int state = q.value(0).toInt();
        out.insert(state == 1 ? "spam" : state == 2 ? "ham" : "uncertain", q.value(1));
    }
    return q.lastError().isValid() ? unavailable() : out;
}
