# Packaging Mailove

## Debian package (.deb)

CPack is configured in the top-level `CMakeLists.txt`:

```sh
cmake -B build -S . -G Ninja -DMAILOVE_REQUIRE_OPENPGP=ON
cmake --build build --target package-deb
```

That leaves `mailove-deb13_<version>-1_<arch>.deb` in the **project root**,
not inside the build tree, and removes
CPack's staging directory afterwards. Each generator stages in its own
directory (`build/cpack-deb`, `build/cpack-rpm`) so that `--target packages`,
which runs the .deb and .rpm steps in parallel, can't have one wipe the
other's staging tree mid-run — that once produced a .deb with no files in it.
`cd build && cpack -G DEB` still works and produces the same package, but
leaves both where CPack put them.

Shared-library `Depends` are computed by `dpkg-shlibdeps` from the machine
that builds the package, so the .deb targets distros with the same-or-newer
Qt6/KF6/KPim6 library versions as the build host. The QML modules, the
`org.kde.desktop` style, and the Breeze icon theme are runtime-only
dependencies invisible to the linker; they're listed manually via
`CPACK_DEBIAN_PACKAGE_DEPENDS`.

For unrelated distros (or no KDE packages at all), ship the AppImage instead.

### Author, licence and docs

Debian has no `License` control field — the author and licence live elsewhere:

| Where | What |
|-------|------|
| `Maintainer:` control field | `CPACK_PACKAGE_CONTACT` in `CMakeLists.txt` |
| `Homepage:` control field | `CPACK_DEBIAN_PACKAGE_HOMEPAGE` |
| `/usr/share/doc/mailove-deb13/copyright` | `packaging/copyright` (DEP-5, LGPL-3.0-or-later) |
| `/usr/share/doc/mailove-deb13/changelog.gz` | Generated downstream header plus `packaging/changelog` |
| `/usr/share/doc/mailove-deb13/DOWNSTREAM.md` | Downstream changes and maintenance policy |
| `/usr/share/man/man1/mailove.1.gz` | `packaging/mailove.1` |
| Software-centre "developer" | `<developer>` in the AppStream metainfo |

### GitHub Actions and prepared build images

The release workflow (`debian-release.yml`) builds Mailove **only** on a
`vX.Y.Z` tag push (three numeric version components). Branch pushes, pull requests and manual dispatch never build
or release Mailove. AMD64 is required; experimental ARM64 has its own native
runner and cannot delay or prevent AMD64 release publication.

Build dependencies (including CPack's `file` and `dpkg-shlibdeps` tools),
Qt/KDE libraries, test tools and ccache are installed once in native Debian
13 images in GitHub Container Registry (GHCR). Run **Prepare Debian 13 build
images** (`build-images.yml`) on `main` before the first release, whenever
`packaging/Dockerfile.deb13` or `packaging/install-deb13-deps.sh` changes, and
periodically for Debian security updates. It prepares images only; it never
compiles Mailove or publishes a release. To run it from a configured GitHub CLI:

```sh
gh workflow run build-images.yml --repo Pitriss/mailove-deb13 --ref main
```

Image references contain the architecture and a hash of both build-image
inputs. `packaging/ci-image-ref.sh` computes the same reference for image
publication and release builds. The release workflow pulls and uses the
local image ID; if the required image is unavailable, the build fails with
an explicit instruction to prepare it, rather than reinstalling dependencies.
The GHCR package is linked to this repository; a private package also works
with the repository's Actions token (`packages: read` for release builds).

The compiler cache is a separate, optional Actions artifact (maximum ccache
size 512 MB; retention 30 days), keyed by architecture and exact build image
ID. New release tags restore the most recent matching artifact from a prior
trusted tag run. This deliberately does not use the branch/tag-scoped Actions
cache, which cannot share entries across release tags. Missing or expired
compiler caches and cache transfer errors do not prevent a release; compilation
then proceeds normally. A refreshed build image gets a new cache namespace.

A successful AMD64 build publishes the GitHub Release. ARM64 is appended only
after its own successful build and clean installation smoke test. Both smoke
tests still install the actual package in a fresh Debian 13 container, without
preinstalled development dependencies, to verify its runtime dependencies.

Release tags have the form `vX.Y.Z` and supply the CMake version. The Debian
revision stays `1`, e.g. `v3.9.1` produces `mailove-deb13_3.9.1-1_amd64.deb`.
The downstream versions advance independently; do not add a fourth component
or rewrite historical tags. Existing four-component release tags remain valid
history, and their matching compiler caches may still be restored. Update the
CMake default and [DOWNSTREAM.md](../DOWNSTREAM.md) as part of release
preparation. CMake generates the Debian changelog header.

The downstream package conflicts with and replaces `mailove` because both
install the same executable and desktop entry. It does not declare `Provides:
mailove`. Installing the new package with apt removes the previous package
without deleting user data. The executable (`mailove`), application ID,
settings, cache and credential storage keep their existing identities.

Each package has its architecture-specific `SHA256SUMS-amd64` or
`SHA256SUMS-arm64` file. Install the same matching-architecture package on
Debian 13 or Devuan 6 with `sudo apt-get install ./mailove-deb13_<version>-1_<arch>.deb`.
The workflow tests installation and GUI startup in a clean Debian container;
Devuan compatibility uses the same native libraries, without systemd services.
The original project remains credited; this fork uses its own release endpoint.
QtWebEngine sandbox disabling is limited to disposable CI test containers.

Check the actual package against Debian packaging rules with:

```sh
lintian ./mailove-deb13_3.9.1-1_amd64.deb
```

# Packaging Mailove as an AppImage

## Files here

| File | Purpose |
|------|---------|
| `org.mailove.Mailove.desktop` | Desktop entry (required by AppImage). |
| `org.mailove.Mailove.svg` | Application icon (scalable). |
| `org.mailove.Mailove.metainfo.xml` | AppStream metadata. |
| `build-appimage.sh` | Builds the AppImage end to end. |

All three data files are installed by CMake into the standard XDG locations
(`share/applications`, `share/icons/hicolor/scalable/apps`, `share/metainfo`).

## Build

```sh
packaging/build-appimage.sh          # → <project root>/mailove-deb13-<version>-x86_64.AppImage
cmake --build build --target packages   # both the .deb and the AppImage
```

The version comes from `project()` in `CMakeLists.txt`, which the configure step
writes to `mailove-version.txt` in the AppImage build tree — the script reads it
from there rather than keeping a second copy of the number. The artifact lands
in the project root whichever directory the script is run from.

The downstream CI publishes only `.deb` packages; locally built AppImages
have no default update feed. Supply `UPDATE_INFORMATION` explicitly if you
publish an AppImage and its update metadata yourself.

Environment overrides: `OUTPUT`, `BUILD_DIR`, `JOBS`, `UPDATE_INFORMATION`, and the Qt path vars
(`QML_DIR`, `QT_LIBEXEC`, `QT_RESOURCES`, `QT_TRANSLATIONS`) if autodetection is
wrong for your distro.

## Prerequisites

- Full build toolchain and Mailove's build deps: Qt6 (Core, Gui, Network, Qml,
  Quick, QuickControls2, Sql, **WebEngineQuick**), KPim6 IMAP/Mime/SMTP, qtkeychain.
- **Internet on first run** — the script downloads `linuxdeploy`,
  `linuxdeploy-plugin-qt` and `appimagetool` into `./tools` (cached afterwards).
- **FUSE** to *run* the produced AppImage (not needed to build it).

## Why the script does extra work

`linuxdeploy-plugin-qt` handles most Qt deployment, but three things need manual
bundling for this app:

1. **QtWebEngine** — the `QtWebEngineProcess` helper, `icudtl.dat`, `*.pak`
   resources and per-language locales. The AppRun hook also sets
   `QTWEBENGINE_DISABLE_SANDBOX=1` (the Chromium sandbox needs a user namespace
   that many AppImage host environments don't provide) and points the
   `QTWEBENGINEPROCESS_PATH` / `..._RESOURCES_PATH` / `..._LOCALES_PATH` at the
   bundled copies.
2. **`org.kde.desktop` QtQuick Controls style** — `main.cpp` forces this style
   via `QQuickStyle::setStyle`, so it's loaded by name at runtime and the import
   scanner can't see it. The script copies the `org/kde/desktop`, `org/kde/kirigami`
   and `org/kde/kirigamiaddons` QML trees wholesale, and the hook exports
   `QT_QUICK_CONTROLS_STYLE=org.kde.desktop`.
3. **Breeze icon theme** — the UI uses named icons (`mail-attachment`, etc.);
   without a bundled theme they render blank. The hook prepends the bundled
   `share` to `XDG_DATA_DIRS`.

It also bundles the **C library**, which linuxdeploy never does. Everything in
the bundle is linked against the build system's glibc (2.38+ when built on
Ubuntu 24.04), and an older host refused to load it — on Ubuntu 22.04 or
Debian 12 the AppImage exited before showing a window. `usr/lib/compat` now
carries glibc, `libstdc++`, `libgcc_s` and the other excludelisted libraries
the bundle needs newer versions of (freetype, harfbuzz, fontconfig, …), and
the dynamic loader sits in `usr/bin`.

The AppRun hook picks at startup:

- **Host glibc at least as new as the bundle needs** — the host's own is used,
  exactly as before. Its GPU drivers are built against it and would not load
  under an older one.
- **Older host glibc (or none, e.g. musl)** — the app, and WebEngine's helper
  via `usr/libexec/QtWebEngineProcess.compat`, run through the bundled loader
  with `--library-path`. Not `LD_LIBRARY_PATH`, which would leak into host
  programs the app starts.

`MAILOVE_BUNDLED_GLIBC=1` or `=0` forces either path, for testing.

## Runtime notes

- **Secrets**: qtkeychain talks to the host's Secret Service / KWallet over
  D-Bus. That stays on the host — nothing to bundle — but the host must have a
  keyring/wallet running for "remember password" to work.

### Offline native spam model migration (SQLite)

This is independent of the Mailove SQL training ledger and mail cache. The
optional local Perl SQLite driver and Bogofilter SQLite executable are needed:

```sh
sudo apt-get install --no-install-recommends libdbi-perl libdbd-sqlite3-perl bogofilter-bdb bogofilter-sqlite
```

Keep the original Bogofilter backend installed until its models are converted.
Close Mailove, including its tray process. Run the isolated synthetic test
before touching a real model:

```sh
python3 packaging/migrate-spam-sqlite.py --self-test
QT_QPA_PLATFORM=offscreen ./build/tests/localspamtest --real-engines-sqlite
```

Run from the project root using the newly built application/tests. Back up the
complete Mailove data directory, including its `mailove.db`, any SQLite side
files, and all antispam model directories, while Mailove is stopped. Then run:

```sh
python3 packaging/migrate-spam-sqlite.py --check
python3 packaging/migrate-spam-sqlite.py --apply
```

Each external command has a 600-second timeout by default. For large models,
use `--apply --timeout 3600` to allow up to one hour per external command, not
per entire migration. The helper prints the account hash prefix, filter, phase,
aggregate record counts, and a heartbeat every 30 seconds while a native tool
is running. A heartbeat reports elapsed time, not proof of progress. Timeouts
identify the phase; the incomplete candidate is discarded and completed models
are skipped on retry. Inspect `--check` before retrying. Do not remove locks
or activation markers manually.

SpamAssassin restore uses memory journaling and disables synchronous disk
flushes only on the disposable SQLite candidate, not on the original or active
models. The ordinary native backup verifies the imported data in a separate
process. Integrity checks, standalone SQLite staging and fsync before activation
are unchanged. The synthetic self-test also restores 47,155 binary tokens.

The default XDG paths are used only when unambiguous. Supply `--root` and/or
`--mail-db` if needed. The helper is deliberately separate from package install
and does not call apt, access an external server, or transmit message data.
It leaves existing model files untouched; only after round-trip verification
it adds `native-sqlite/` and `native-sqlite-v1` in each converted engine folder.
Old scores become historic because the model revision changes. New/empty
accounts are not automatically switched by this utility; Mailove selects SQLite
for genuinely empty native models on first use when the optional driver/tool
is available. A new Bayes model is initialized from the native version-3 schema;
Bogofilter creates its own SQLite wordlist on first explicit training. An
untrained Bogofilter still returns no score. Existing legacy models are never
implicitly converted, and an unavailable optional driver retains legacy cold
start compatibility. Restart Mailove after installing the Perl SQLite driver.
Run `QT_QPA_PLATFORM=offscreen ./build/tests/localspamtest --real-engines-fresh-sqlite`
to test the new-account path separately from legacy migration. Do not downgrade to
older Mailove binaries after activation or delete the marker to force fallback:
subsequent training makes the original model and ledger inconsistent. Restore
an entire matching offline backup if recovery is needed. An interrupted
migration lock or incomplete activation must be investigated before retrying.
TxRep and compiled rules are not enabled in this step.
