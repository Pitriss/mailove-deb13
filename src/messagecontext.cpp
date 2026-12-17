// SPDX-FileCopyrightText: (c) 2026 Daniel Duris, dusoft@staznosti.sk
// SPDX-License-Identifier: LGPL-3.0-or-later

#include "messagecontext.h"

#include "mailclient.h"
#include "localspamdisplay.h"
#include "pgpengine.h"
#include "securewipe.h"
#include "viewersecurity.h"

MessageContext::MessageContext(MailClient *client)
    : QObject(client)
    , m_client(client)
{
    connect(client, &MailClient::localSpamChanged, this, &MessageContext::localSpamScoresChanged);
    connect(this, &MessageContext::messageChanged, this, &MessageContext::localSpamScoresChanged);
    connect(client, &MailClient::localSpamCacheIdentityChanged, this,
        [this](const QString &scope, qint64 uid) {
            if (m_hasMessage && m_localSpamFingerprint.isEmpty() && !m_localSpamCacheIdentity.isEmpty()
                && !m_localSpamAccount.isEmpty() && m_uid == uid
                && scope == m_localSpamAccount + QChar(0x1f) + m_folder)
                Q_EMIT localSpamScoresChanged();
        });
}

QVariantList MessageContext::localSpamScores() const
{
    QVariantList rows;
    if (!m_client || !m_hasMessage || m_localSpamAccount.isEmpty()) return rows;
    const auto c = LocalSpam::config(m_localSpamAccount);
    if (!c.enabled) return rows;
    auto fingerprint = m_localSpamFingerprint;
    if (fingerprint.isEmpty() && !m_localSpamCacheIdentity.isEmpty()) {
        // A full refetch may have completed since this legacy stub was opened.
        // Only accept it if the stub AND the detached payloads still match.
        fingerprint = m_client->m_store.cachedSpamWireFingerprint(
            m_localSpamAccount, m_folder, m_uid, m_localSpamCacheIdentity);
    }
    const auto stored = m_client->m_store.localSpamResults(m_localSpamAccount, fingerprint);
    QVariantMap reputation;
    for (const QString &engine : c.engines) {
        auto item = stored.value(engine).toMap();
        // Independent displays: an untrained second engine must not hide a
        // useful score from the first. Only the aggregate requires all engines.
        auto single = c;
        single.engines = QStringList{engine};
        LocalSpam::Result projection;
        const bool projected = item.contains("score") && LocalSpam::recalculate(
            m_localSpamAccount, single, fingerprint, stored, projection);
        if (projected) {
            const auto current = projection.results.value(engine).toMap();
            if (item.value("threshold") != current.value("threshold")
                || item.value("verdict") != current.value("verdict")) item = current;
        }
        const bool installed = LocalSpam::available(engine);
        item.insert("name", LocalSpam::engineName(engine));
        if (!item.contains("verdict")) {
            item.insert("verdict", installed ? "unscanned" : "error");
            item.insert("detail", !installed ? tr("Filter is not installed")
                : fingerprint.isEmpty() ? tr("Original full-message fingerprint unavailable. Use Find spam to fetch and scan the original message.")
                : tr("Not scanned yet. Use Find spam on this message."));
            item.insert("threshold", LocalSpam::threshold(c, engine));
        } else {
            if (!installed) item["detail"] = item.value("detail").toString() + "\n" + tr("Filter is no longer installed");
            if (!projected && item.contains("score")) {
                item.insert("historical", true);
                item["detail"] = item.value("detail").toString() + "\n" + tr("Historical result; a current cached projection is unavailable. Use Find spam to scan again.");
            }
        }
        item.insert("precision", engine == "bogofilter" ? 4 : 2);
        rows.append(item);
        if (engine == "spamassassin")
            reputation = LocalSpamDisplay::txrepRow(item, c.txrep, c.txrepFactor);
    }
    if (!reputation.isEmpty()) rows.append(reputation);
    return rows;
}

MessageContext::~MessageContext()
{
    // A detached window closing is the common way a decrypted message goes
    // away, and it never passes through clear().
    wipeSecrets();
    if (m_handler && m_viewerContext)
        m_handler->releaseContext(m_viewerContext);
}

void MessageContext::wipeSecrets()
{
    // Only the decrypted side. m_raw is the ciphertext exactly as it arrived —
    // it is what the server holds and what the cache already stores, so there
    // is nothing to protect there.
    SecureWipe::wipe(m_decryptedRaw);
    // The rendered bodies are the decrypted text once a message has been
    // decrypted; for anything else they are plaintext that arrived plaintext,
    // and wiping them costs nothing either way.
    SecureWipe::wipe(m_htmlBody);
    SecureWipe::wipe(m_textBody);
    // The parsed tree owns the part bodies; dropping it is all we can do,
    // since KMime hands out no way to overwrite them in place.
    m_decrypted.reset();
    markPlaintextHeld(false);
    // Inline images from a decrypted message live in the scheme handler, not
    // here, and are the one decrypted payload that outlives this object's
    // members.
    if (m_handler && m_viewerContext)
        m_handler->clearInlineParts(m_viewerContext);
}

quint64 MessageContext::viewerContext()
{
    if (!m_viewerContext && m_handler)
        m_viewerContext = m_handler->allocateContext();
    return m_viewerContext;
}

void MessageContext::setRemoteContentAllowed(bool allow)
{
    // User toggle: remember the choice for this sender.
    if (m_client)
        m_client->rememberRemoteContent(m_senderAddress, allow);
    applyRemoteAllowed(allow);
}

void MessageContext::markPlaintextHeld(bool held)
{
    if (m_plaintextHeld == held)
        return;
    m_plaintextHeld = held;
    if (held)
        SecureWipe::holdPlaintext();
    else
        SecureWipe::releasePlaintext();
}

void MessageContext::applyRemoteAllowed(bool allow)
{
    // The interceptor flag is profile-global; pushing it on every apply means
    // it always matches the view that is about to (re)load.
    if (m_handler)
        m_handler->setRemoteContentAllowed(allow);
    if (m_remoteAllowed == allow)
        return;
    m_remoteAllowed = allow;
    Q_EMIT remoteContentAllowedChanged();
}

QString MessageContext::htmlViewUrl()
{
    return m_client ? m_client->htmlViewUrlFor(this) : QString();
}

QString MessageContext::textViewUrl()
{
    return m_client ? m_client->textViewUrlFor(this) : QString();
}

QString MessageContext::sourceViewUrl()
{
    return m_client ? m_client->sourceViewUrlFor(this) : QString();
}

void MessageContext::sendReaction(const QString &emoji)
{
    if (m_client)
        m_client->sendReactionFor(this, emoji);
}

QVariantMap MessageContext::replyData(bool replyAll)
{
    return m_client ? m_client->replyDataFor(this, replyAll) : QVariantMap();
}

QVariantMap MessageContext::forwardData()
{
    return m_client ? m_client->forwardDataFor(this) : QVariantMap();
}

QVariantMap MessageContext::forwardAsAttachmentData()
{
    return m_client ? m_client->forwardAsAttachmentDataFor(this) : QVariantMap();
}

bool MessageContext::attachmentRisky(int index) const
{
    return m_client && m_client->attachmentRiskyFor(this, index);
}

void MessageContext::openAttachment(int index)
{
    if (m_client)
        m_client->openAttachmentFor(this, index);
}

void MessageContext::saveAttachmentToDownloads(int index)
{
    if (m_client)
        m_client->saveAttachmentToDownloadsFor(this, index);
}

void MessageContext::saveAttachment(int index, const QUrl &fileUrl)
{
    if (m_client)
        m_client->saveAttachmentFor(this, index, fileUrl);
}

void MessageContext::importAttachedKey()
{
    if (m_attachedKeyData.isEmpty())
        return;
    if (PgpEngine *engine = PgpEngine::instance())
        engine->importKeyData(m_attachedKeyData);
}

void MessageContext::clear()
{
    m_hasMessage = false;
    m_message.reset();
    // The decrypted tree goes with the message it came from — leaving it
    // behind would keep plaintext in memory for a message nobody is reading.
    wipeSecrets();
    m_decryptJob = 0;
    m_cryptoState.clear();
    m_cryptoDetail.clear();
    m_decryptionKeyId.clear();
    m_signatureStatus.clear();
    m_signerName.clear();
    m_signerEmail.clear();
    m_signerFingerprint.clear();
    m_attachedKeyName.clear();
    m_attachedKeyData.clear();
    m_signerTrusted = false;
    m_cryptoChecking = false;
    m_verifyJob = 0;
    m_pgpOctetsExact = false;
    m_pgpFromCache = false;
    m_attachmentParts.clear();
    m_attachments.clear();
    m_reactions.clear();
    m_reactionEmoji.clear();
    m_reactionTarget.clear();
    m_reactBlocked.clear();
    Q_EMIT reactionsChanged();
    m_raw.clear();
    m_localSpamAccount.clear();
    m_localSpamFingerprint.clear();
    m_localSpamCacheIdentity.clear();
    m_uid = -1;
    m_folder.clear();
    m_senderAddress.clear();
    m_subject.clear();
    m_from.clear();
    m_to.clear();
    m_cc.clear();
    m_date.clear();
    m_authInfo.clear();
    m_bodyUrl.clear();
    if (m_handler && m_viewerContext)
        m_handler->clearInlineParts(m_viewerContext);
    Q_EMIT messageChanged();
    Q_EMIT cryptoChanged();
}

void MessageContext::release()
{
    if (m_handler && m_viewerContext) {
        m_handler->releaseContext(m_viewerContext);
        m_viewerContext = 0;
    }
    deleteLater();
}
