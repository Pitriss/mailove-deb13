// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include "carddavprotocol.h"
#include <functional>

class QObject;
namespace CardDavProtocol {
using SyncDone = std::function<void(const QString &error, const QList<Contact> &contacts, int books)>;
// One bounded asynchronous read-only synchronization. Returns contacts only if
// discovery and every address book report completed successfully. The parent
// owns the operation and may destroy it when shutting down.
void startSync(const QUrl &url, const QString &user, const QString &password,
               SyncDone done, QObject *parent);
}
