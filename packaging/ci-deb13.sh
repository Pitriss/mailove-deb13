#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-3.0-or-later
# Native build and validation, in a disposable Debian 13 container.
set -euo pipefail
export LC_ALL=C
umask 022
fail() { echo "ERROR: $*" >&2; exit 1; }
arch=${1:?architecture required}
ref=${2:?Git ref required}
case "$arch" in amd64|arm64) ;; *) fail "Unsupported architecture: $arch" ;; esac
[[ $(dpkg --print-architecture) == "$arch" ]] || fail 'Wrong native architecture'
[[ -f CMakeLists.txt && -f src/mailove_pim_compat.h ]] || fail 'Run from the ported project root'
# CPack needs both commands to compute shared-library dependencies.
for tool in file dpkg-shlibdeps; do
    command -v "$tool" >/dev/null || fail "Missing packaging tool: $tool (run packaging/install-deb13-deps.sh)"
done
[[ "$ref" == refs/tags/* ]] || fail 'CI requires a release tag (refs/tags/vX.Y.Z)'
tag=${ref#refs/tags/}
[[ $tag =~ ^v(0|[1-9][0-9]{0,3})(\.(0|[1-9][0-9]{0,3})){2}$ ]] || fail "Invalid release tag: $tag (use vX.Y.Z)"
args=(-S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DMAILOVE_OPENPGP=ON -DMAILOVE_REQUIRE_OPENPGP=ON -DMAILOVE_REQUIRE_TLS_EXCEPTIONS=ON "-DMAILOVE_BUILD_VERSION=${tag#v}")
# CI supplies a persistent cache directory; local builds need not use ccache.
if [[ -n ${CCACHE_DIR:-} ]]; then
    command -v ccache >/dev/null || fail 'CCACHE_DIR set but ccache is missing'
    args+=(-DCMAKE_CXX_COMPILER_LAUNCHER=ccache)
    ccache --zero-stats
fi
cmake "${args[@]}"
version=$(cat build/mailove-version.txt)
[[ "$version" == "${tag#v}" ]] || fail 'CMake version does not match tag'
package_name=$(cat build/mailove-package-name.txt)
[[ "$package_name" == mailove-deb13 ]] || fail 'Incorrect downstream package identity'
cmake --build build --parallel "${JOBS:-2}"
if [[ -n ${CCACHE_DIR:-} ]]; then
    ccache --show-stats
fi

# Unit/regression tests are standalone upstream executables, not CTest tests.
# Do not run network/live diagnostic tools (fidelitytool, spamtool, etc.).
tests=(localspamtest carddavtest attachmenttest sanitizertest updatechecktest dkimtest rawfidelitytest
       pgpmimetest securewipetest storetest bodywritertest migrationtest journaltest
       outboxtest diagnosticslogtest settingsbackuptest uisettingstest desktopintegrationtest nativechrometest newmailnotificationtest
       jmapsessiontest jmaprequesttest jmapbackendtest accountstoretest tlsexceptionstest
       mimeutilstest demomodetest advancedconfigtest spamheuristicstest)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export QT_QPA_PLATFORM=offscreen
for test in "${tests[@]}"; do
    bin="build/tests/$test"
    [[ -x "$bin" ]] || bin="build/$test"
    [[ -x "$bin" ]] || fail "Missing test executable: $test"
    home="$work/$test"
    install -d -m 700 "$home" "$home/runtime"
    echo "==> $test"
    runner=("$bin")
    if [[ "$test" == newmailnotificationtest ]]; then
        # A fake notification daemon owns the well-known name only on its
        # private bus, never on a developer's real desktop session.
        runner=(dbus-run-session -- "$bin" --mock-dbus)
    fi
    env HOME="$home" XDG_CONFIG_HOME="$home/config" XDG_DATA_HOME="$home/data" \
        XDG_CACHE_HOME="$home/cache" XDG_RUNTIME_DIR="$home/runtime" \
        timeout --kill-after=10s 180s "${runner[@]}"
done
# QtWebEngine sandbox disabling is restricted to tests in this throwaway
# container; never shipped in the application, package or desktop launcher.
for test in viewertest cssegresstest; do
    bin="build/tests/$test"
    [[ -x "$bin" ]] || fail "Missing test executable: $test"
    home="$work/$test"
    install -d -m 700 "$home" "$home/runtime"
    echo "==> $test"
    env HOME="$home" XDG_CONFIG_HOME="$home/config" XDG_DATA_HOME="$home/data" \
        XDG_CACHE_HOME="$home/cache" XDG_RUNTIME_DIR="$home/runtime" \
        QT_QPA_PLATFORM=xcb QT_QUICK_BACKEND=software QTWEBENGINE_DISABLE_SANDBOX=1 \
        timeout --kill-after=10s 180s dbus-run-session -- xvfb-run -a "$bin"
done
cmake --build build --parallel "${JOBS:-2}" --target package-deb
name="${package_name}_${version}-1_${arch}.deb"
[[ -s "$name" ]] || fail "Missing package: $name"
[[ $(dpkg-deb -f "$name" Package) == "$package_name" ]] || fail 'Incorrect package name'
[[ $(dpkg-deb -f "$name" Conflicts) == mailove ]] || fail 'Missing old-package conflict'
[[ $(dpkg-deb -f "$name" Replaces) == mailove ]] || fail 'Missing old-package replacement'
[[ -z $(dpkg-deb -f "$name" Provides) ]] || fail 'Unexpected compatibility alias'
[[ $(dpkg-deb -f "$name" Version) == "$version-1" ]] || fail 'Incorrect package version'
[[ $(dpkg-deb -f "$name" Architecture) == "$arch" ]] || fail 'Incorrect package architecture'
deps=$(dpkg-deb -f "$name" Depends)
for dep in qml6-module-org-kde-desktop qml6-module-qtwebengine libqt6sql6-sqlite libsasl2-modules-kdexoauth2 libqt6core6 libc6; do
    [[ "$deps" == *"$dep"* ]] || fail "Missing dependency: $dep"
done
[[ "$deps" != *qml6-module-org-kde-qqc2desktopstyle* ]] || fail 'Wrong QML style package'
# Verify installed content, not just package metadata.
contents=$(dpkg-deb --fsys-tarfile "$name" | tar -tf -)
for path in usr/bin/mailove usr/share/applications/org.mailove.Mailove.desktop \
    usr/share/icons/hicolor/scalable/apps/org.mailove.Mailove.svg \
    usr/share/metainfo/org.mailove.Mailove.metainfo.xml \
    "usr/share/doc/$package_name/changelog.gz" "usr/share/doc/$package_name/copyright" \
    "usr/share/doc/$package_name/DOWNSTREAM.md" \
    usr/share/man/man1/mailove.1.gz; do
    grep -Fxq "./$path" <<< "$contents" || fail "Missing packaged file: $path"
done
install -d dist
install -m 0644 "$name" "dist/$name"
(cd dist && sha256sum "$name" > "SHA256SUMS-$arch")
dpkg-deb -f "dist/$name" Package Version Architecture Depends
