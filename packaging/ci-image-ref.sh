#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-3.0-or-later
# Run from the repository root in GitHub Actions. Image identity changes when
# its Dockerfile or dependency list changes; refresh unchanged inputs manually.
set -euo pipefail
arch=${1:?architecture required}
case "$arch" in amd64|arm64) ;; *) echo "Unsupported architecture: $arch" >&2; exit 1 ;; esac
repo=${GITHUB_REPOSITORY:?GitHub repository required}
[[ "$repo" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]] || exit 1
hash=$(sha256sum packaging/Dockerfile.deb13 packaging/install-deb13-deps.sh | sha256sum)
hash=${hash%% *}
printf 'ghcr.io/%s-build:trixie-%s-%s\n' "${repo,,}" "$arch" "$hash"
