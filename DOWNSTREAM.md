# Mailove downstream changes

This document records the changes introduced by the independently maintained
[Mailove downstream project](https://github.com/Pitriss/mailove-deb13).
Its purpose is to explain what differs from the original application, why
those changes exist, and which downstream release contains them. It is not a
copy of the upstream changelog.

## Upstream baseline and project direction

- Original project: [nekromoff/mailove](https://github.com/nekromoff/mailove).
- Original author: Daniel Duris (see [ABOUT.md](ABOUT.md)).
- Baseline: upstream Mailove 3.9.0, commit
  [`b00e3d9`](https://github.com/nekromoff/mailove/commit/b00e3d9e49f1eedc54ef8c4c376d21f52b95a573)
  (`b00e3d9e49f1eedc54ef8c4c376d21f52b95a573`).
- License: [LGPL-3.0-or-later](LICENSE), with original copyright notices and
  attribution retained.

This is a downstream project, not an upstream compatibility branch. Its
priorities are making Mailove available to users and improving everyday use,
desktop integration and native packaging. The original repository is retained
as a historical reference; this repository is the maintained development and
release source. There is no requirement to keep downstream changes compatible
with future upstream releases or to synchronize with upstream automatically.

The initial native packaging targets are Debian 13 (Trixie) and Devuan 6
(Excalibur). Application behavior and UI changes should be portable across
supported Qt 6 environments, not tailored to particular machines, desktop
sessions or icon themes. Respect user-selected styles, palettes, fonts and
icons. Avoid changes to system or desktop configuration simply to make the
application work.

## Unreleased

- Batch manual local spam scans of complete cached MIME messages with native
  SQLite SpamAssassin, using one short-lived process per bounded group (default
  50 messages and 32 MiB). Keep account/model isolation and existing queue
  bounds. Use available compiled Rule2XSBody rules by default, with a per-account
  switch and actual XS execution counters. Validate individually identified
  result records and retry missing or invalid results on the single-message
  path. Cancel obsolete batches; keep learning serialized. Uncached mail,
  legacy models and other engines retain the individual path. Temporary MIME
  files reside in private directories, normally removed when the batch ends.
- Record immutable pre-learning filter predictions and the original combined
  decision in account-scoped SQLite feedback tables. Include only explicitly
  confirmed messages in accuracy statistics, distinguish bulk folder labels,
  exclude known prior training and manual overrides, and preserve the original
  prediction when a label is corrected. Show all-time accuracy, spam recall,
  false-positive and missed-spam rates, uncertainty, errors and sample counts
  in local spam settings. This measures the confirmed sample, not the entire
  inbox. No retroactive inference from folder membership, raw message copies,
  or telemetry. Detailed time series and policy comparisons remain future work.

- Accelerate SpamAssassin's native SQL restore by using memory journaling and
  disabling synchronous flushes on the disposable SQLite candidate only.
  Apply the settings to each restore connection and verify they took effect.
  Keep standard native export verification, integrity checking, durable staging
  and activation unchanged. Extend the isolated native round trip to 47,155
  synthetic tokens; never change active model or mail database durability.

- Add an explicit per-command timeout to the offline native spam model
  migrator (default 600 seconds). Report account hash prefix, engine,
  conversion phase, elapsed time and aggregate export counts; emit a heartbeat
  every 30 seconds without exposing native dumps. Terminate the isolated child
  process group on timeout/interruption before discarding the candidate. Keep
  verified activation and existing model safeguards unchanged; completed models
  are skipped on retry.

- Parse Bogofilter's native six-significant-digit terse output, including
  scientific notation for very small HAM scores. Require a finite probability
  in [0,1] and agreement between the returned class and exit status; reject
  malformed or multiple records. Cover valid and invalid formats in the fake
  engine tests and expose rejected stdout only in synthetic test builds.

- Initialize the SQLite training schema on MailStore open, before any filter
  job. Keep native training and legacy INI import lazy. Distinguish an
  unprepared production database from the isolated test database in the
  offline migrator. Strengthen the real-engine integration test to report
  ledger generation/revision and each synthetic HAM/SPAM classification after
  migration. Raw native stderr diagnostics are compiled only into the isolated
  localspamtest target, never the desktop application's logs.

- Preserve Bogofilter's non-count metadata (.WORDLIST_VERSION and .ROBX)
  which bogoutil 1.2.5 omits during text import. Restore only these missing
  records using the verified native SQLite BLOB layout and byte order; keep
  absent timestamps absent with -y 0. Require exact native re-export equality
  for every key, count and date, and report only aggregate mismatch counts.

- Isolate native classifier conversion in a disposable candidate directory.
  Stage only a verified standalone SQLite snapshot via the backup API, so
  tool-generated HOME directories and caches do not block migration or become
  part of the active model. Preserve committed WAL data, reject unsafe model
  paths and keep activation and original-model safeguards unchanged.

- Preserve binary Bayes tokens in the generic SpamAssassin SQL store by using
  a byte-exact SQL projection in the Mailove child process. Do not modify the
  system Perl module. Test NUL and multibyte tokens with a native round trip
  and identify invalid dump records without exposing learned data.

- Prefer native SQLite for genuinely new SpamAssassin and Bogofilter models
  when their optional local SQL dependencies are present. Initialize an empty
  version-3 Bayes schema in a separate connection; let Bogofilter create its
  native metadata on first training. Probe the Perl driver asynchronously;
  preserve legacy cold-start compatibility if the optional SQL dependencies
  are absent. Do not auto-convert existing DBM/BDB models or recreate lost
  active models. A pending first-learning marker allows only a genuinely empty
  Bogofilter directory with an intact revision-zero ledger to be initialized.
  Test fresh SQLite use separately from the isolated legacy conversion fixture.

- Support explicitly migrated native SQLite models for SpamAssassin Bayes and
  Bogofilter. Keep the model files per account/engine and separate from the
  Mailove mail database to avoid external classifier writes contending with
  message sync. `packaging/migrate-spam-sqlite.py` is an offline migration
  utility: export from a private copy, import into an empty SQLite model,
  compare learned counts/tokens/seen records (Bogofilter includes dates), and
  check SQLite integrity before activation. Retain the old model and advance
  the Mailove model revision to invalidate pre-migration projections. Refuse
  incomplete migrations or missing active native models rather than silently
  falling back. Run the synthetic real-engine self-test before actual data
  migration. No automatic migration or service installation at startup.

- Preserve historic per-engine scores across policy changes and engine
  selection. Add explicit stored-score recalculation for selected messages,
  folders and unread messages. Project only complete numeric results with
  matching local learning generations/revisions, respecting current explicit
  labels and quorum. Skip ambiguous rounded scores and unavailable results.
  This is mark-only, with no external process, body download, training or
  filing. Keep original scan timestamps and cutoffs; ordinary Find spam still
  runs the classifiers. Label historic results in the viewer when a current
  projection cannot be made. External rule/model changes outside Mailove are
  not tracked yet: use a real scan after changing them.

- Move local spam training bookkeeping from per-engine INI ledgers into typed
  tables in the existing `mailove.db`. Migrate legacy labels (including
  interrupted operations) once per account/engine without changing the native
  classifier model; keep the original INI untouched. A private generation
  marker refuses a stale re-import if the SQL ledger goes missing. Commit the
  training intent durably before invoking either external classifier and retain
  uncertain intents instead of replaying them. Store individual filter results
  in typed SQL rows, preserving missing scores and separating raw and effective
  verdicts, scan time and learning-model revision. Import the old JSON cache
  transactionally without inventing metadata. Do not file on a failed result
  write and prevent cache compaction from racing active local spam work.
  Settings and rotating text diagnostics remain unchanged. This is the storage
  foundation: model-format migration, persistent scan queues and legacy
  heuristic isolation are subsequent work.

## Released changes

### v3.10.0 - Local spam filtering

Release: [v3.10.0](https://github.com/Pitriss/mailove-deb13/releases/tag/v3.10.0).

- Add opt-in per-account external spam filtering in Settings, with optional
  local SpamAssassin/sa-learn and Bogofilter backends. Choose an existing spam
  folder, set engine-specific aggressiveness with a slider, enable automatic
  Inbox filing, and inspect independent training counts. The built-in scorer
  and global spam retention do not decide for an externally filtered account;
  optional per-account retention only moves old spam to Trash. Missing engines,
  process failures, unavailable bodies and uncertain results do not auto-file.
  New arrival deltas are scanned asynchronously, including background polls;
  first-time folder history is not automatically moved. Manual spam/non-spam
  menu commands and manual moves into/out of the configured junk folder train
  all enabled engines, not their own predictions. Keep per-account/engine private
  settings and training state under XDG_DATA_HOME/mailove/antispam. No shell,
  mandatory package dependencies, daemon or system configuration changes.
  Initial training is explicitly requested and bounded to 500 complete cached
  messages; detached-attachment stubs are skipped, and scans cap messages at
  10 MiB. Add standalone fake-engine regression coverage to Debian CI.

- Allow multiple installed external engines to run for one account, each with
  an independent sensitivity slider. Keep unavailable supported engines visible
  but disabled. Preserve legacy single-engine configuration and all existing
  training databases. The default combination is any positive verdict, with
  optional unanimous agreement; any missing/failed engine or earlier manual
  rescue blocks auto-filing.
  Add Find spam to the message context menu for selected mail, including older
  messages; it uses the configured auto-move policy without training. Show each
  enabled engine's actual last scan score beside sender authentication, with a
  threshold/verdict tooltip and explicit unscanned/error states. Cache scores
  by account and full-message fingerprint, not by sender-controlled Message-ID;
  scores survive moves when the content is unchanged. Clear old scan results
  when the engine selection, thresholds or combination rule changes. Extend
  fake-engine and store regression tests for independent scores, partial errors,
  consensus and account isolation.

- Preserve three distinct per-account combination policies: Any, a configurable
  Quorum (minimum positive verdicts among the enabled engines), and All. Clamp
  quorum to the number of selected engines and migrate the old boolean policy
  without changing its meaning. Failures and earlier manual rescues still
  prevent automatic moves, regardless of quorum. Add Find spam in folder to
  the sidebar folder context menu, with progress, summary and cancellation.
  The scan snapshots all synchronized message identities in that account's
  folder, including rows outside the visible page, fetches missing complete
  bodies when connected, and uses the same no-training, journalled auto-move
  policy as Find spam for selected messages. Mail whose headers have never
  been synchronized is not included; wait for normal header synchronization
  to complete before scanning the whole server folder. Account/session changes,
  mailbox invalidation and cancellation prevent outstanding automatic decisions.
  Already journalled moves are retained. Extend regression coverage for quorum,
  old-policy migration and uncapped, account-scoped folder snapshots.

- Add Find spam in unread messages alongside the full-folder scan. Snapshot
  only synchronized unread message identities, regardless of the visible page;
  recheck the read flag before fetching/classifying and accepting asynchronous
  results. Messages read during the scan cannot receive a later automated move
  from that scan. Newly unread messages outside the initial snapshot require a
  new scan. Keep the same combination, training, progress and cancellation
  policy as the full-folder scan, with separate unread-scan status text.
  Extend store tests for mixed read flags, hidden rows, account isolation and
  read-flag changes during scanning.


- Show a themed search icon on the exact account/folder being manually scanned
  (including selected-message scans); restore its normal icon on completion or
  cancellation. Keep a copyable, account-scoped last manual scan report for the
  running application, with individual engine verdict totals, actual score
  ranges, cutoffs, missing bodies, skipped messages and positive results that
  could not be moved. Use the live selectable-folder list for the active
  account's destination check. Normalize empty remote IDs consistently in the
  scan snapshot and its revalidation. A completely new Bogofilter directory
  without a wordlist or training ledger returns Unsure rather than vetoing an
  otherwise successful Any scan; a missing trained database or process error
  still blocks moves. Expose training requirements without changing scores,
  automatic move policy or the existing local-only SpamAssassin operation.
  Add optional real-engine smoke checks using synthetic messages and temporary
  account databases, as well as deterministic cold-start regression coverage.

- Add independent, opt-in debug logging for each external-filtered mail
  account. Toggle it immediately from Spam filtering without resetting or
  cancelling classification or learning. Store UTC JSON lines in a private
  per-account debug.log, rotating to debug.log.1 at 1 MiB; retain existing
  logs when disabled. Record individual scores, cutoffs, votes, timings,
  learning results, skipped classifications, queued moves and server reply
  categories. Never include subjects, addresses, bodies, raw engine output,
  server error text or remote IDs; use hashed mailbox names and local UIDs
  for correlation. Logging failure does not alter a classifier verdict or a
  move. Add opt-in, account isolation, rotation and redaction regression tests.

### v3.9.10 - CardDAV Accounts layout fix (development pre-release)

Release: [v3.9.10](https://github.com/Pitriss/mailove-deb13/releases/tag/v3.9.10).

- Fix CardDAV Accounts layout: keep the account list at the same theme-scaled
  width as the mail account list, leaving the remaining width for the scrollable
  settings form. Show a selected draft row for a new account and focus the
  account name without discarding existing draft input when New account is
  clicked again.

### v3.9.9 - CardDAV accounts and signature font picker

Release: [v3.9.9](https://github.com/Pitriss/mailove-deb13/releases/tag/v3.9.9).

- Add independent read-only CardDAV Accounts immediately below Accounts in
  Settings, with multiple enabled/disabled logins, direct address book URLs,
  same-origin well-known/principal/home discovery, and automatic or manual
  synchronization. Use the existing system wallet/KeePassXC credential backend
  (including backend migration), never store passwords in the settings or
  contact cache, and keep normal TLS validation. Explicit opt-in is required
  for unencrypted HTTP. Only PROPFIND and REPORT are issued; no server-side
  contact mutations. Keep names and email addresses in a per-account atomic
  private local cache; retain the last complete snapshot when a sync fails.
  Merge CardDAV name/address suggestions into To, Cc and Bcc alongside the
  existing recipient history. This first implementation uses full vCard
  3.0/4.0 reports rather than incremental sync tokens; provider-specific OAuth,
  cross-origin discovery and contact editing are not implemented. Baikal is
  the first intended live interoperability test, not yet a verified server.

- Provide the same font-family picker in the account signature editor, using
  the shared document handler and face mapping. Keep rich-text autosave and
  clear pending font choices when loading an account or importing HTML.

### v3.9.8 - Settings layout, Compose font picker and unread badge

Release: [v3.9.8](https://github.com/Pitriss/mailove-deb13/releases/tag/v3.9.8).

- Let Settings forms use the available page width, with wrapping help and
  status text rather than fixed maximum widths. Preserve the existing
  section and account lists and the automatic narrow-form layout.
  Add theme-scaled horizontal padding inside the scrollable forms.

- Add a system font-family picker to the Compose toolbar. Preserve each
  selected fragment's size, weight and italic state; resolve faces by weight
  and slant instead of hard-coded style names. A family chosen at a caret
  applies to upcoming typing, not to the surrounding message or GUI font.
  The selected family is part of the rich-text message, not an embedded font.

- Add an optional larger unread-count digit size in Settings > Tray & notifications.
  It is off by default, applies immediately and persists with UI settings. The
  badge grows to fit the larger glyph; the existing color/contrast and `99+`
  count cap remain unchanged.

### v3.9.7 - Theme icons and scoped TLS certificate exceptions

Release: [v3.9.7](https://github.com/Pitriss/mailove-deb13/releases/tag/v3.9.7).

- Resolve account, folder, toolbar, menu and message-status icons from the
  active icon theme, with equivalent modern and legacy names before falling
  back. Keep readable colored artwork; correct low-contrast glyphs to the
  current palette while preserving transparency. Cover both light and dark
  palettes and selected rows. Cache generated icons only for this process;
  never modify installed themes or desktop settings. Remove toolbar icon-size
  binding loops and add isolated icon-resolution/contrast regression tests.

- Add independent IMAP and SMTP TLS certificate exceptions for password-based
  IMAP accounts. Explicitly approve a SHA-256 leaf certificate fingerprint in
  Settings, scoped to the saved account login, protocol, host, port and TLS mode.
  Never exempt a changed fingerprint, expired/revoked/invalid certificate or
  a non-allowlisted TLS error. Standard CA/hostname validation remains active.
  Apply the exception to interactive, sync, IDLE, body-pool and inactive-account
  connections. Report SMTP connection failures instead of leaving sends pending.

- Debian 13 / Devuan 6 uses a guarded KIO 6.13.0 private-data compatibility
  adapter because the public API lacks certificate accessors. Verify the loaded
  library version and perform a local ABI sanity check; other builds stay strict.
  No desktop certificate-store changes, no plaintext fallback, no global ignore.
  Add libkf6kio-dev to the build image and test exception scoping and policy.
  Live IMAP/SMTP verification is pending.

### v3.9.6 - KeePassXC credential backend and migration

Release: [v3.9.6](https://github.com/Pitriss/mailove-deb13/releases/tag/v3.9.6).

- Add a selectable credential backend (system wallet via QtKeychain or
  KeePassXC Browser Integration). Keep browser pairing independent of both
  stores. Detect running/activatable KWallet and Secret Service endpoints.
  Route account passwords, JMAP tokens, foreground/background OAuth refresh
  tokens and custom OAuth client secrets through the selected backend. Keep
  OAuth access tokens in memory and GnuPG keys in their existing keyring.
- Migrate known Mailove credential keys to KeePassXC or back to the system
  wallet: serialize other credential jobs, copy without replacing differing
  destination values, verify read-back, require confirmation that the KeePassXC database was
  saved, then persist the backend selection.
  Keep source wallet/database entries for recovery; replace legacy plaintext
  settings with references after verified copies. Refuse ambiguous legacy
  credentials and inaccessible stores; no fallback or automatic source purge.
  Browser entries use unique reserved .invalid URLs and dedicated group/entry
  checks. Save the KeePassXC database after migration. Live Qt/KeePassXC
  verification and interactive migration testing are pending.

### v3.9.5 - Independent KeePassXC pairing

Release: [v3.9.5](https://github.com/Pitriss/mailove-deb13/releases/tag/v3.9.5).

- Make KeePassXC browser pairing independent of QtKeychain and other mail
  credential stores. Keep the association in a separate, owner-only (0600)
  local file, created atomically without overwriting an existing record.
  Reject invalid or unsafe association files; explicit re-pairing is required
  for older wallet-backed associations. Leave all mail credential backends,
  existing credentials and KeePassXC database entries unchanged. Improve
  pairing failure diagnostics and report the timed-out protocol phase.
  Live verification is pending.

### v3.9.4 - KeePassXC integration and persistent tab bar

Release: [v3.9.4](https://github.com/Pitriss/mailove-deb13/releases/tag/v3.9.4).

- Keep the existing native tab strip visible when Mail is the only tab,
  both at startup and after closing the last Settings, Compose, Activity
  log or message tab. Preserve incremental TabButton registration and the
  non-closable Mail tab. Interactive desktop verification is pending.
- Experimental KeePassXC settings section: authorize a distinct Mailove
  Browser Integration client through keepassxc-proxy, create a dedicated
  maillove-<random> group after user approval, and verify the database and
  group UUID on reconnect. Use libsodium at runtime and keep the local
  association in QtKeychain without plaintext fallback. This is pairing
  only; existing mail credentials and their storage remain unchanged.
  Live KeePassXC/Qt verification and credential migration are pending.

### v3.9.3 - Compose and activity log tabs

Release: [v3.9.3](https://github.com/Pitriss/mailove-deb13/releases/tag/v3.9.3).

- Open Activity log in the existing main-window TabBar, using the same
  on-demand tab registration as Settings and Compose (Tab placement). Reuse
  the open log tab from the toolbar, keyboard shortcut and Settings.
  Keep the existing native tab controls, title/close buttons, mail view,
  toolbar, status bar and separate-window compose option. Maintain the native
  TabBar's existing buttons incrementally through the Qt Quick Controls
  Container API instead of resetting a Repeater on page-array changes.
  This prevents the observed loss of all tab buttons on opening another
  tab. Ignore empty native tab-frame geometry and keep page contents clipped
  to the existing tab area.
  The corrected tab layout was confirmed by the user.

### v3.9.2 - Desktop notifications and native theme rendering

Release: [v3.9.2](https://github.com/Pitriss/mailove-deb13/releases/tag/v3.9.2).

- **Native theme chrome:** remove the hand-painted flat tab backgrounds and
  restore the selected Qt Quick style's actual TabButton painting. In the
  desktop style, use public QStyle tab spacing, padding and tab-widget pane
  geometry, including the selected tab rectangle, rather than approximating
  gradients, corners and frame joins with palette-colored rectangles.
  Account and message-column headers use native header section painting.
  Preserve existing tab navigation, close controls, drag/reorder behavior,
  active-account marker, folder icons, color labels and custom panel color.
  Explicit non-widget Qt Quick styles keep their own tab painting. Native
  painting runs on the GUI thread; palette/style events refresh the result.
  Changing a platform style that is only applied at startup may still need
  a restart. Exact rendering varies by QStyle plugin; interactive testing
  with the target themes is still required. A regression test checks style
  metrics, frame geometry, header state, palette changes and rendered pixels.
- **Tray unread badge:** make the badge background color configurable in
  Settings > Tray & notifications. Changes apply immediately and are saved;
  Reset restores the original red (`#b91c1c`). The badge uses an opaque fill
  and automatically selects black or white text and outline for contrast.
  The existing icon, unread count semantics and layout are unchanged.
- **Desktop notifications:** send standard asynchronous freedesktop
  `org.freedesktop.Notifications.Notify` calls with the `email.arrived`
  category, independent of the system tray and desktop environment. Settings
  > Tray & notifications offers opt-in new Inbox mail alerts, optional account,
  sender and subject details, per-account muting by stable account identity,
  grouping within a 1.5-second window, and a test notification. Details are
  hidden by default and always redacted in demo mode. No mail body is sent.
- **Arrival detection:** track IMAP's server-provided UIDNEXT and UIDVALIDITY
  at successful SELECT/EXAMINE and use the generation of the actual FETCH
  connection. The first successful Inbox check is a silent baseline, including
  an empty Inbox; repeated FETCHes and changes to existing read flags are not
  new arrivals. JMAP uses the Inbox role, the opaque Email ID and server
  `receivedAt` after the initial observed Inbox position, never a hash-derived
  UID or sender-supplied Date header. JMAP detection is best effort and assumes
  reasonably synchronized server/client clocks; timestamps before the baseline
  or missing timestamps are intentionally silent. UIDVALIDITY changes and
  JMAP invalidation rebase the observation silently. This is session-local,
  not an offline delivery log; messages already present at the first check
  are not replayed. Notifications follow existing header fetch timing and
  coverage. Confident header-stage spam, read, deleted and draft messages,
  and local archives are excluded; a later body-stage spam verdict cannot
  retract an already delivered desktop notification.
- **Tests:** `newmailnotificationtest` covers observation, bounded duplicate
  tracking, message formatting and privacy, grouping, muting, and the real
  Notify method against a mock daemon on an isolated D-Bus session in CI.
  The existing Qt base development packages supply Qt D-Bus; no desktop
  notification daemon dependency or system configuration change is required.
  Actual desktop display and delivery on live IMAP/JMAP accounts still need
  runtime verification.

Verification at release preparation: local compilation and regression checks
are required before tagging; release CI and interactive testing on real mail
accounts and desktop styles remain to be confirmed.

### v3.9.1 - Independent package identity and desktop UI

Release: [v3.9.1](https://github.com/Pitriss/mailove-deb13/releases/tag/v3.9.1).

- **Icon theme resolution:** prefer standard icon names and semantic aliases
  in the selected theme and its declared inheritance before toolkit fallback.
  Discover icon locations through Qt, XDG and installation prefixes rather
  than a specific desktop or distribution. Initially used by the Settings and
  Activity log toolbar buttons.
- **Main window appearance:** give the existing TabBar and TabButton controls
  a connected tab-frame appearance; visually distinguish account headers from
  folder rows; use theme-colored folder and expand/collapse icons for both the
  live and cached folder trees, including selected rows and the Outbox.
- **Independent package identity and versioning:** rename the distribution
  package and release artifacts to `mailove-deb13`, matching the maintained
  repository. Starting with `v3.9.1`, releases use `vX.Y.Z` without a fourth
  component. Preserve historical tags, and keep
  their versions readable by the update checker.
- Declare a conflict with, and replacement of, the old `mailove` package
  without providing a compatibility alias. Retain the application name,
  executable, desktop ID, configuration, cache and credential storage.
  Update the native packaging, AppStream package name, release workflow and
  installation instructions. Include this document in the installed package.
- Align the existing local RPM and AppImage output names with the downstream
  package identity. Do not embed an upstream AppImage update feed. Release CI
  still publishes only native Debian packages; existing GHCR build images and
  compatible historical compiler caches remain reusable.

Verification at release preparation: the local application build and update
checker regression tests passed. The amd64 CPack build and package identity,
version, architecture, maintainer, conflict and replacement fields were
verified. Release CI and interactive verification of the new UI and icon
theme handling are not yet confirmed.

### v3.9.0.5 - Import dialog integration

Commit: [`9d99312`](https://github.com/Pitriss/mailove-deb13/commit/9d99312948bbcf5f4ce7e84e5a8944d2a9adcb11).

- Replace the mail import's Qt Quick folder chooser with a Qt Widgets
  directory picker using the application's palette, including its headers.
- Show hidden directories by default so profile directories such as
  `.thunderbird` can be selected. Ctrl+H toggles hidden entries; the existing
  context-menu option remains available.
- Keep the existing mbox import operation and other file dialogs unchanged.
- Extend desktop integration tests with dark-palette and hidden-directory
  checks.

### v3.9.0.4 - Desktop themes, system tray and unread badge

Commit: [`0ec8c6f`](https://github.com/Pitriss/mailove-deb13/commit/0ec8c6f5b1cf25b7ce9652a5aff8ce2b6509f3b2).

- Integrate qt6ct custom palettes and the selected widget style's default
  palette with the Qt application and Kirigami theme. Support older qt6ct
  palette files and refresh the palette when relevant settings change.
- Bridge palette colors through a temporary application-specific color scheme
  without editing desktop or system settings. Keep native platform behavior
  when the qt6ct bridge is not applicable.
- Add a System tray settings page with opt-in tray use, close-to-tray and
  unread-count badge options. A tray click hides or restores the main window;
  its menu also offers an explicit Quit action. Preserve normal window
  behavior when no usable tray host is available.
- Count unread Inbox messages across configured non-local accounts using
  the existing unread-count data. Do not add a separate server polling loop.
  A zero count leaves the normal icon intact; counts above 99 are displayed
  as `99+`, with the precise count in the tooltip.
- Respect the configured icon theme rather than replacing it merely because
  an individual icon is absent. Embed an application icon fallback.
- Add `--theme-diagnostics` and regression tests for desktop palettes, tray
  behavior, badges and persisted settings.

### v3.9.0.3 - Main window toolbar and About page

Commit: [`bd6fafa`](https://github.com/Pitriss/mailove-deb13/commit/bd6fafa6169500dbe47a48ed01cd3281ec6aa429).

- Replace the large title/status area with an icon-only toolbar: Compose and
  Refresh on the left, Settings and Activity log on the right.
- Move status text, update indicators, busy state and sending progress to the
  bottom of the page. Give the existing application activity log its own
  toolbar action.
- Keep About in Settings and display the application version and runtime Qt
  version as ordinary labeled fields.

### v3.9.0.2 - Prepared build images and reusable compiler cache

Commit: [`534534f`](https://github.com/Pitriss/mailove-deb13/commit/534534f0ea867ad81feb35909abe08a8ef9b1a01).

- Prepare native Debian 13 build images for amd64 and arm64 in GHCR using a
  separate manually triggered workflow. Include the missing `file` packaging
  utility in the build dependencies.
- Reuse build images across release tags; rebuild them when their inputs
  change or to refresh distribution packages.
- Reuse optional ccache artifacts across release tags, keyed by architecture
  and build image ID. Cache transfer failures do not block release builds.
- Retain clean-container package installation and QML startup checks before
  publication, and independent publication of the experimental arm64 asset.

### v3.9.0.1 - Initial Debian 13 / Devuan 6 port

Commit: [`d1e52a1`](https://github.com/Pitriss/mailove-deb13/commit/d1e52a190e2457b9713ff126f6b1e9d446368d80).

- Adapt KMime and KIMAP API usage to the libraries available on Debian 13 and
  Devuan 6, using a compatibility header for ownership, decoded bodies and
  CRLF encoding. Adapt the affected MIME handling and regression tests.
- Use the Kirigami search-field focus API available in the target release.
- Correct native build and runtime dependencies, including Qt Quick modules,
  KDE desktop controls, SQLite and SASL OAuth support.
- Derive release versions from Git tags, preserve the fourth version component
  in CPack, generate the Debian changelog header and use Debian revision `-1`.
  Require OpenPGP support for release builds.
- Add tag-only CI for native amd64 packages (required) and native arm64
  packages (experimental). Run regression tests, verify installation and
  QML startup in a clean Debian 13 container, and publish packages with
  architecture-specific SHA-256 checksums in GitHub Releases.
- Redirect default update checks and package metadata to this repository's
  own release and issue endpoints; preserve upstream authorship and license.

The first tag's CI run failed at the packaging stage. The build-image and
packaging corrections in v3.9.0.2 resolved that failure.

## Build and verification scope

The release workflow runs on version tags, not ordinary branch pushes.
AMD64 is the required release architecture; ARM64 is experimental and must
not block the AMD64 release. See [packaging documentation](packaging/README.md)
for build commands, image preparation, and package validation.

The last CI-verified release at preparation of v3.9.1, [v3.9.0.5](https://github.com/Pitriss/mailove-deb13/releases/tag/v3.9.0.5),
passed both native build/test/install jobs and published both architecture
packages and their checksums ([CI run](https://github.com/Pitriss/mailove-deb13/actions/runs/47241178382)).
A successful Debian container smoke test is not a substitute for interactive
verification of desktop integration on a user's system or a real Devuan
installation. Record such checks separately rather than implying they passed.

## Maintaining this document

Update this file in the same patch or commit as each meaningful downstream
change (including build, packaging, UI and behavior changes). Use concise
English and describe the actual behavior and reason for the change. Add new
work to the Unreleased section; identify pending work and known limitations
explicitly. At release time, move completed changes into the appropriate
version section with a commit or release link and remove any duplicate
pending entry. Record test results only when verified.

Keep the original upstream baseline fixed unless the project explicitly
adopts another upstream revision. Preserve upstream attribution and history.
Do not treat this file as an upstream merge or synchronization requirement.

### Local spam stage 6a: experimental native SQLite TxRep

Opt-in per account (default off, factor 25%). Individual and manual folder
batch scans use native SpamAssassin TxRep with a private `txrep.sqlite` in the
account's `spamassassin/native-sqlite` model directory. No global reputation,
auto-learning, outbound welcomelist or dilution. No daemon. A complete-MIME
SHA-256 key replaces the upstream Message-ID/date tracking key; a separate
seen table and a process-scoped SQLite transaction reject repeated writes
and roll back failed batches. Keep `txrep.sqlite` and its activation marker
with the native model backup. Missing/invalid activated data fails closed.
Reputation scores are historical, never eligible for cached-score projection.
The actual adjustment and factor are stored in the mail cache and immutable
pre-training feedback snapshots. The settings show separate confirmed
TxRep-on and TxRep-off cohorts, not causal A/B accuracy.

Manual spam/ham training continues to update Bayes and its existing durable
ledger only. Upstream TxRep's manual relearning needs separate validation and
exact evidence reversal; this stage intentionally leaves native reputation
learning disabled. `tests/probe_txrep_native_learning.py` exercises native
scan, training, duplicate training and spam-to-ham correction in independent
synthetic SQLite model copies. It is a diagnostic probe, not production code.

### Local spam stage 6b: reversible manual reputation evidence

The native 4.0.1 learning probe demonstrated that repeating a SPAM label
changes totals despite no new Bayes tokens, and correcting SPAM to HAM does
not match direct HAM learning. Keep the upstream scan algorithm and disable
its mutation-based learning/forgetting hooks in Mailove. The private
`txrep.sqlite` gains a versioned label table and immutable identity keys.
Native learner metadata extraction is reused for first-time identity discovery
with a fixed positive discovery score regardless of the confirmed class;
its reputation writes and Message-ID lookups are intercepted. The signed
manual evidence is computed from the current label (+20 SPAM, -20 HAM) per
fingerprint/identity lookup, not incrementally accumulated. Signed identity
matches are deduplicated by fingerprint. An identity with no usable sender
metadata can have a label but no contribution. Do not copy native observations
or existing Bayes labels into this ledger automatically.

The native SQL checker reads the overlay but writes only its original native
observation count and total. Already scanned messages retain the upstream
historical Message-ID adjustment semantics (Mailove SHA-256 key); correcting
a label affects future sender lookups, not past native observations or
immutable accuracy samples. With scoring switched off, existing manual labels
still follow explicit Bayes label corrections, but new labels are not created.
Explicitly training an already Bayes-trained message with TxRep on may add its
missing manual evidence. Bayes and reputation commits remain separate native
transactions protected by the existing durable uncertain-state learning
journal; failures cannot be reported as completed learning. A restored
reputation label inconsistent with the Bayes ledger blocks learning rather
than inventing a correction. The v6a reputation database upgrades in place
without rewriting its native observations or the old scan identities.


### Local spam stage 7a: resumable manual scan queue

The existing mailove.db gains `spam_scan_jobs` and `spam_scan_items`. Manual
selection, folder, unread-only and cached-score recalculation jobs persist a
snapshot of local UID / remote ID, account, source folder, original settings
and IMAP validity. One retained job per account; a finished job can be replaced,
while unfinished/failed/invalidated jobs must be resumed or explicitly discarded.
No raw mail, filter model, scores or learning evidence is duplicated. A pause
finishes the current bounded window, then stops submitting new work. Process
exit, account switch or session loss leaves unfinished items pending. Resumption
is explicit in Settings > Spam filtering or from the source-folder menu; a real
server scan must first verify the folder in the current connection (including
matching IMAP UIDVALIDITY). A missing or changed original token is not guessed.
Changed settings or protocol block resumption. Cached projections do not move
or download messages. Failed items require explicit retry; no automatic loop.
The saved progress counters are cumulative; detailed scan reports describe the
current run only. Existing MIME/engine limits remain unchanged. Models can be
trained between runs; a queue is not an immutable snapshot of classifier models.

Cache deletion/re-keying invalidates the corresponding pending/failed item via
SQLite triggers; folder reset/rename/removal invalidates the queue. A scan's
provisional hide, MOVE journal entry and item completion share one transaction.
Discard never reverses completed verdicts, learning or journalled moves. A crash
before a non-move checkpoint may cause a safe rescan of that unfinished item;
TxRep's existing SHA-256 deduplication remains in force. Durability uses the
mail store's existing WAL/NORMAL policy. No changes to journal replay semantics,
no new daemon. The initial snapshot still enumerates synchronized headers on
the GUI thread (not MIME contents). Arrival-triggered scans and training keep
their previous paths; multiple queued jobs per account, priorities and finer
resource scheduling are reserved for later stages.

### Local spam stage 7b: multiple folder scans

Each account can retain one manual job per folder. New scans wait behind the
running scan. Low, normal and high priorities apply to ready jobs, with FIFO
within each priority. A change of priority does not interrupt an active batch.
Settings > Spam filtering shows each job and allows pause, resume, retry and
discard. Pause the running job before discarding it. Already recorded results
and journalled moves survive discard. Failed items still require explicit retry.

The upgrade preserves 7a jobs and their item identities at normal priority.
A worker connection snapshots a folder in one atomic INSERT SELECT and loads
pending identities off the GUI thread. Explicit message selection still uses
the current view and saves those identities synchronously. A reservation with
no committed snapshot is removed on startup. Completed snapshots, priorities
and counters survive restart. Automatic dispatch is session-local. After a
restart, open the source folder for a live scan and explicitly resume each
wanted job. Account, settings and IMAP identity checks still apply.
