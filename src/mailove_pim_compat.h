// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <QByteArray>
#include <QSharedPointer>
#include <memory>
#include <type_traits>
#include <utility>

// Keep the same operations on KMime/KIMAP 24.12 and newer API versions.
namespace MailovePimCompat
{
template<class Pointer>
QByteArray decodedBody(const Pointer &part)
{
    if constexpr (requires { part->decodedBody(); })
        return part->decodedBody();
    else
        return part->decodedContent();
}

template<class Target, class T>
void setHeader(const Target &target, std::unique_ptr<T> header)
{
    if constexpr (requires { target->setHeader(std::move(header)); })
        target->setHeader(std::move(header));
    else
        target->setHeader(header.release());
}

template<class Target, class T>
void appendContent(const Target &target, std::unique_ptr<T> part)
{
    if constexpr (requires { target->appendContent(std::move(part)); })
        target->appendContent(std::move(part));
    else
        target->appendContent(part.release());
}

// Select the native CRLF argument from the actual member signature.
template<class C, class A>
constexpr A crlfArgument(QByteArray (C::*)(A) const)
{
    if constexpr (std::is_same_v<A, bool>)
        return true;
    else
        return A::CRLF;
}

template<class T>
QByteArray encodedCrlf(const std::shared_ptr<T> &message)
{
    return message->encodedContent(crlfArgument(&T::encodedContent));
}

// Alias the original Qt-owned object, retaining its original control block.
// Never create a separately deleting std::shared_ptr from p.data().
template<class T>
std::shared_ptr<T> toStdShared(const QSharedPointer<T> &p)
{
    if (!p)
        return {};
    return std::shared_ptr<T>(std::make_shared<QSharedPointer<T>>(p), p.data());
}

template<class T>
std::shared_ptr<T> toStdShared(const std::shared_ptr<T> &p)
{
    return p;
}
}
