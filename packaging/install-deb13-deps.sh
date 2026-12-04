#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-3.0-or-later
# Debian 13 (Trixie) and Devuan 6 (Excalibur). Run explicitly as root.
set -euo pipefail
export LC_ALL=C
[[ $(id -u) == 0 ]] || { echo 'Run with sudo or as root.' >&2; exit 1; }
. /etc/os-release
case "${ID:-}:${VERSION_CODENAME:-}" in
    debian:trixie|devuan:excalibur) ;;
    *) echo "Unsupported build distribution: ${ID:-unknown}:${VERSION_CODENAME:-unknown}" >&2; exit 1 ;;
esac
apt-get install -y --no-install-recommends \
    build-essential cmake ninja-build extra-cmake-modules pkg-config dpkg-dev file \
    qt6-base-dev qt6-declarative-dev qt6-webengine-dev \
    libkf6codecs-dev libkimap-dev libkmime-dev libksmtp-dev libkirigami-dev libkf6kio-dev \
    qtkeychain-qt6-dev libsqlite3-dev libzstd-dev libssl-dev \
    libgpgme-dev libgpgmepp-dev libqgpgmeqt6-dev \
    qml6-module-org-kde-kirigami qml6-module-org-kde-desktop breeze-icon-theme \
    qml6-module-qtcore qml6-module-qtqml qml6-module-qtqml-models \
    qml6-module-qtqml-workerscript qml6-module-qtquick qml6-module-qtquick-window \
    qml6-module-qtquick-controls qml6-module-qtquick-layouts \
    qml6-module-qtquick-dialogs qml6-module-qtwebengine \
    libqt6sql6-sqlite libsasl2-modules libsasl2-modules-kdexoauth2 \
    gnupg gpg-agent ca-certificates
