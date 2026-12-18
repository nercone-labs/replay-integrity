# The application

## Structure

| Package | What it holds |
| --- | --- |
| `Replay`, `ReplayApplication` | The operations the screens and the workers share (`refresh`, `repair`, `restart`, `install`, the boot hook, imports), and the one instance of them per process |
| `config` | The settings (`Settings`) and the protections (`Protection`) |
| `net` | The downloads (`Downloader`, `KeyboxSource`, `KeyboxFormat`) and the cached status list (`StatusListCache`) |
| `engine` | Running the engine (`Engine`), the directory of the files handed to it (`EngineDirectory`), the models of what it prints (`EngineModels`); `EngineProtocol` is shared |
| `privilege` | Running as root through `su` or Shizuku/Sui (shared, see [shared-code.md](shared-code.md)) |
| `boot` | `BootReceiver`, the workers (`RefreshWorker`, `RepairWorker`, `HookWorker`) and `Notifier` |
| `ui` | The screens, the view model (`AppViewModel`), `Notices`, `Labels`, `Checklist`; `Frame`, `Widgets` and `Privileges` are shared |

## The screens

The screens were laid out again once the settings had grown to some thirty choices on one page and
the target rules pushed the target list below the fold. TypeFace Droplet follows the same layout.

- **Four destinations**: Home, Attestation, Targets and Settings, in a bar at the bottom of a narrow
  window or a rail at its side from 600 dp (`Frame.RAIL_WIDTH`). The content is centred at a readable
  width (`Widgets.CONTENT_WIDTH`), and from 840 dp (`Widgets.TWO_COLUMNS`) the home screen puts the
  checklist beside the verdict. The window size is read from `LocalWindowInfo`; the adaptive library
  was not added, because every dependency must be verified and two widths do not need it.
- **Home** shows the verdict with its actions, a checklist of every piece STRONG needs (each opening
  the screen or the page it is about) and the device (see [engine.md](engine.md), "Information the
  application does not take from the engine"). **Attestation** shows the keybox with each key, the
  fingerprint, the spoof flags, the outdated keys (each removable, after a confirmation that what
  was enrolled with it is lost), the modules with their conflicts, and imports a keybox, a
  fingerprint or a module zip. **Targets** shows the rules and the target list.
- **Settings is a list of pages** (`SettingsScreen.Page`), one concern each, each listed with a
  summary of its values: Protection, Refresh, Sources, Applying and boot, Notifications, then
  Privilege and About, which every application of the kind has, last. One long page made the
  protections, the key removal, the sources and the boot hook hard to find and easy to change by a
  stray scroll. Navigation is plain state in `ReplayApp` (a destination and an optional page, saved
  across configuration changes) with `BackHandler`; `navigation-compose` was not added, because four
  destinations and one level of pages do not need it. Choosing Settings in the navigation always
  opens its list. About shows the version of the application and of its engine, where the engine
  keeps its files (`Engine.STORE`), the missing capabilities, the credits and a link to the source.
- **A choice of several values is a list item that opens a dialog** (`Widgets.ChoiceItem`), with the
  meaning of each option under it. Segmented buttons did not fit a phone with five options (the
  refresh interval) or longer translated labels, and left no room to say what each option does.
- **The notices are the same on every screen** (`Notices`): the outcome of the last operation, with
  its engine log, and **Changes not applied yet**. Before, the outcome was shown on the home screen
  only, and a change made in the settings did not say it was pending.
- **The status card** (`Widgets.Hero`) carries the rounded hexagon of the application icon, coloured
  by the state: primary when it is as wanted, the error colour when it needs the user, a neutral
  outline while it is unknown.

### The verdict

`HomeScreen.condition` decides it, in this order: preparing; no privilege; a restricted root; a
status that cannot be read; checking; not set up; ready with warnings; ready; needs attention.

- **A status that cannot be read is a state of its own** (`UNREADABLE`). A failed `status` used to
  leave the status empty, which the home screen took for "still checking": a spinner for ever, and
  the failure replaced the outcome of the operation that had just succeeded. The failure is kept
  apart (`UiState.statusError`), the verdict offers **Check again**, the engine log of the failed
  reading becomes the log, and the outcome stays. A reading refused for a restricted root also
  becomes the outcome, so that the frame's dialog explains how to grant full root.
- **A device never set up says so before it says ready** (`NOT_SET_UP`): nothing keeps its pieces
  valid yet.
- **"Ready" is said only when nothing warns against it.** The engine's `strongReady` looks at the
  pieces only, and was green with a keybox whose revocation was never checked, with
  `custom.pif.prop` not written, or with the keystore daemon not running, while the checklist warned
  of each. Those warnings, revoked keys, spoof flags another script rewrote and stale keys left make
  the verdict "Ready, with warnings" (`CAUTION`, neutral; `HomeScreen.cautions`). They are read in
  the application rather than added to `strongReady`, which stays a statement about the pieces.

### Operations on the screens

- **One operation at a time** (`AppViewModel.run`), shown in the top bar. A failure becomes the
  outcome, with the engine log of the attempt.
- **After a failed operation the device is read again**, because it can fail half-way (a refresh that
  installed a keybox and then failed to apply). Checking the device or a chosen file changes nothing
  and is not followed by a reading.
- **One privilege probe per check**: the privilege selected for a check is the one the status is read
  with.
- **No input or output on the main thread**: the name of a chosen file is asked of its provider (which
  may be a slow cloud provider) off it, and so is every file of the engine directory.
- **File pickers.** A ROM without a documents application has no activity for `OpenDocument`; the
  application says so instead of ending. A chosen file is copied with a cap (below) and checked by
  the engine, run as the application, before the user installs it; it can be installed only while a
  privilege is available.
- **The notification permission is asked for once** (`Settings.Values.notificationsAsked`), after the
  first operation that applied the configuration on a device that is set up, because notifications
  only report failures of the runs that happen from then on. The Notifications page reads the
  permission again whenever it returns, and leads to the system's notification settings (or the
  application's details, where that page is missing) once it is denied there.

## The settings

The application keeps its settings as one JSON document (`Settings.Values`) rather than one
preference per field, so that a change is written whole and fields can be added without migration
code.

- **Both newer and older versions read the document**: unknown fields are ignored and unknown enum
  values fall back to their defaults. A document written before `playTargetMode` keeps a
  `targetMode` that was not automatic for the Play stack, as the engine's `Settings::parse` does, and
  one with the single `keyboxUrl` of an earlier version becomes a list of sources. Sources left exactly
  as the previous default (`Downloader.LEGACY_DEFAULT_KEYBOX_SOURCES`, the mirror's single keybox)
  become the current default, which adds the mirror's list; sources the user changed stay as they
  are. This happens once: only a document without `keyboxDefaults` (the version of the defaults it
  was migrated to) is migrated, so a user who removes the list afterwards keeps it removed.
  Migrating on every read put it back at every start.
- **A document that cannot be decoded cannot fail the application**: throwing would keep it from
  starting. The defaults are used, the document is kept under a key of its own (`values.corrupt`) so
  that the next change does not overwrite it, and the user is notified at every start until a change
  stores one that reads.
- **Writes do not block the screen.** On the main thread `Settings.update` writes with `apply`; off it
  (the workers), it writes before it returns, so that a process the system ends right after the work
  keeps what it did. `update` is synchronized and there is one instance per process, so the workers
  and the screens never write over each other.
- **Only the part the engine reads is sent** (`Values.engine()`, `EngineSettings`: extra and excluded
  packages, target scope and modes, spoof overrides, key removal, ending background applications),
  with `--settings`. A package that is not a package name and an override of a flag this version does
  not know are left out: the engine refuses settings that hold either, so one such entry, from a
  document of another version, would fail every apply and every boot hook, and the screens cannot
  remove an override of a flag they do not show.
- **Changes not applied yet** is shown while the settings the engine would be given differ from those
  it saved (`ScreenData.pending`, `EngineSettings.sameAs` against `StatusReport.settings`), once the
  device is set up and its state was read. **Apply now** repairs with them.

### The protections

Every choice that trades the user's data, or the device's quiet, against how surely and how quickly
STRONG is reached is a setting (see [keys.md](keys.md) and [keyboxes.md](keyboxes.md)). The
application groups them into three protections (`Protection`); choosing one sets every setting it
names, and the user can then change each one:

| Setting | `SAFETY` | `BALANCED` (default) | `INTEGRITY` |
| --- | --- | --- | --- |
| Keybox replacement | When needed | When needed | No downgrade |
| Targets (`TargetScope`) | Play and wallets | All applications | All applications |
| Mode of other targets | Auto | Auto | Auto |
| Mode of the Play stack | Auto | Generate | Generate |
| Integrity key removed | When replaced | When replaced | When replaced |
| Other Play keys removed | Never | Never | When replaced |
| Other applications' keys removed | Never | Never | When replaced |
| Integrity key by security patch | Yes | Yes | Yes |
| Restart on a change | No | Yes | Yes |
| End background applications | No | No | Yes |

- **The protection is not stored**: it is read from the settings (`Protection.of`), so it can never
  disagree with them; once one setting is changed, the settings match none and the screen says
  "Custom". Each value of `BALANCED` equals the default of its setting.
- **The integrity key is removed when replaced in every protection.** It holds nothing of the user's,
  the Play Store makes it again, and a key on an old chain fails Play Integrity.
- **`SAFETY` keeps the Play stack's keys in the device's keystore** (`Auto`). Keys that
  TEESimulator-RS generates are kept in files under `/data/adb`, outside the secure hardware; `Auto`
  patches the certificates of the device's own keys while that keystore works. STRONG then depends
  on the device's keystore, which is why it is not the default. It also leaves third-party
  applications out of the targets and restarts nothing.
- **When needed** for the keybox: the keybox changes mostly because it had to (revoked, expiring), so
  the integrity key is renewed rarely and the other keys stay current. The scheduled refresh (six
  hours by default) and the status list, cached for an hour, bound the window between a revocation
  and the next refresh.

Set aside: one switch between "safe" and "integrity" (the choices are independent: a user may accept
losing a bank's enrolment but not cards, and the user asked to adjust everything), and protections
in the engine (the engine reads settings, not intentions, and the boot hook applies the settings
that were chosen).

## What the operations record

`Replay` serializes every operation that changes the system (`operations`, one mutex), so that a
manual refresh and a scheduled one never run the engine at once, and no operation's files are
discarded while it runs.

- **Only a refresh sets `applied`** (Set up). `applied` says that the user set the device up; until
  then nothing runs without the user: no scheduled refresh, no repair after boot, no notification
  prompt. A repair, or the import of a keybox or a fingerprint, before Set up applies the
  configuration but does not set the device up, so that it does not start the work that runs without
  the user. `refresh` sets it once its apply succeeded.
- **`restartPending`** says that an operation may have installed a file the keystore daemon has not
  read yet (`Settings.Values.pendsRestartAfterApply`):
  - it is set before a file is installed: by a refresh that downloads a keybox or a fingerprint, and
    by the installation of a file the user chose;
  - it is cleared by every restart (`Replay.restartDaemon`), by an apply that succeeded with a
    restart, and by an apply that succeeded while restarts are not allowed (no apply would ever do
    it). An apply without a restart keeps a restart that was pending before the operation started;
    the rule is decided by the settings read then, not by the mark the operation set for its own
    install, which the apply has already restarted for when restarts are allowed. Deciding it by
    the current settings kept that mark after every refresh of an unchanged device, so that every
    other refresh restarted the Play processes for nothing;
  - while it is set, the next apply that follows an installation restarts even when its own inputs
    did not change (`restartsAfterInstall`).

  A refresh stopped after it installed a file (a worker whose network went away), or whose apply
  failed, leaves the restart to the next run, which is offered the same files, sees no change, and
  would otherwise leave the daemon on the previous keybox until the next boot. A run stopped before
  it installed anything costs one restart more, which was preferred to a check of what was
  installed. Every successful apply used to clear it, also one without a restart, which lost the
  restart.
- **Restarts end the Play processes**, so an apply that follows an installation restarts only when
  the user allows restarts (`restartOnChange`) and then when a file changed, a restart is pending,
  or the device was never set up. A scheduled run on an unchanged device re-applies quietly.
- **`hookInstalled`** records whether a hook this application installed was left installed by the
  last change of it (`Replay.synchronizeHook`). After an update of the application, the hook is
  installed again when the device was set up or a hook was installed before (`reinstallsHook`). It
  used to depend on `applied` alone, so a hook installed from its page before Set up kept running
  the engine of the earlier version after an update.

### The operations

- **`refresh`** downloads the keybox (offering each source in order; see
  [keyboxes.md](keyboxes.md)) and the fingerprint, each unless the user keeps their own, installs
  them, applies, sets `applied`, and installs or removes the boot hook. A download or installation
  failure is a problem, not an error: the installed files stay and the apply still runs, so a bad
  network or a bad mirror never leaves the device worse off. A failed apply records the refresh as
  failed, so that the home screen does not show the previous success as the last one. Having no
  keybox source while the keybox is automatic is a problem.
- **`repair`** applies without downloading, with the cached status list. The repair of the screens
  restarts when restarts are allowed; the repair after boot does not, and restarts the keystore
  daemon only when it removed stale keys the running daemon may still hold (which ends the Play
  processes too; see [engine.md](engine.md)).
- **`install`** installs a checked file the user chose, turns its automatic refresh off (the next
  refresh would replace it), even if the apply that follows fails, and applies.
- **`removeKey`** removes an outdated key the settings keep, and restarts afterwards when restarts
  are allowed, as after a repair that removed keys.
- **An operation that started the engine runs to its end** (`NonCancellable`): the apply with what
  it records, the restart, the boot hook with `hookInstalled`, the rest of a refresh from its apply
  on, the rest of an install from the engine's install on. The view model runs the operations in
  its own scope, and a worker is stopped by cancelling its coroutine; the engine cannot be stopped
  anyway, and finished regardless, but what it did went unrecorded: `applied`, `restartPending`, the
  hook, `lastRefreshAt`, or the automatic refresh of a file the user installed by hand, which the
  next refresh then replaced. The caller still sees its cancellation when the operation returns.
  Downloads before the apply stay cancellable. An application-wide scope was set aside, as in
  TypeFace Droplet: the engine cannot be stopped anyway.

## Files handed to the engine

`EngineDirectory` is the directory of the files the application hands to its engine (`engine/` in
the cache, which is never backed up): downloads, files the user chose, the cached status list and the
settings of a command.

- **Each file is written whole or not at all**: under a temporary name first, renamed when complete,
  and the temporary file removed when writing fails. Chosen files are streamed to disk, so that a
  module zip is never held in memory twice.
- **Files with private keys do not stay.** A downloaded keybox, and one the user chose, is deleted once
  the engine has read it, installed it or the user dismissed it (`discard`, also when the caller was
  cancelled), so that the keys are kept only where the keystore reads them and in the store. A checked
  file shown for installation is discarded when another replaces it and when the view model is
  cleared, on the process's own scope, which no screen cancels.
- **`Replay.copy` discards the copied file when the copy fails or is cancelled**, also after the file
  was written: the caller then never receives it, and nothing else would delete it. Its size is
  capped as it is copied.
- **Leftovers are removed when a process starts** (`Replay.discardLeftovers`, under the lock of the
  operations, so that a running refresh keeps its files): the files of the operations, files the user
  chose in another process, temporary files, and files under the names an earlier version used. The
  files the user chose are named after the process (`import-<session>-<n>-...`), so that a process
  tells its own, which a screen may show, from those of one that ended. The cached status list is
  kept.

## Downloads

The sources are settings, so the user is not tied to one mirror (`KeyboxSource`: a URL, whether its
keybox is read leniently, its container). The default is the mirror's list of keyboxes
(`https://evoker.qzz.io/keys.json`, `KeyboxFormat.INDEX`) and its current keybox
(`https://evoker.qzz.io/key`), both lenient. A refresh downloads every keybox of every source
(`Downloader.keyboxes`; a list gives up to eight, see [keyboxes.md](keyboxes.md)) and offers them to
the engine at once (`Replay.offerKeyboxes`, `Engine.installKeyboxes`): the files are written to the
engine directory as `N-download-keybox.xml` with a list of them (`keyboxes.json`), and deleted once
the engine has read them.

- **A list is told from a keybox** by its first character (`[`), or by the format the source
  declares. A list is capped at 8 MiB, a keybox of it at 1 MiB as any other. A source on Auto may
  therefore download up to 8 MiB, and refuses what is not a list beyond 1 MiB.
- **An element of a list that is not an entry** (no `file`, a field of another type) is left out;
  the rest of the list is still used. A list that is not a JSON array is a failure of the source.
- **Every source is downloaded at every refresh**, also when the installed keybox will be kept: the
  engine decides that, and it needs the offered keyboxes to judge whether one is better. This costs
  about ten downloads per refresh with the defaults; the earlier early stop (`NotNeeded` ended the
  sources) let the first source decide.

- **Only HTTPS is accepted**, also for redirects; a redirect from HTTPS to HTTP is refused.
- **A download has a deadline** (`Downloader.TOTAL_TIMEOUT_MILLIS`, two minutes, redirects included).
  The timeout of each read never ends a server that sends a byte now and then, and a read blocked on
  a socket answers neither to the timeout nor to the cancellation of the coroutine; a refresh could
  hold the lock of the operations for hours. A watchdog closes the connection when the time is up or
  the caller is cancelled. The deadline is checked before each request too, because closing a
  connection not yet made does nothing. A cancelled caller gets the cancellation, never the error of
  the closed connection, so that it does not take its cancellation for a failed download and go on.
  Five redirects are followed.
- **Sizes are capped.** A keybox or a fingerprint, downloaded or chosen, is at most 1 MiB
  (`MAX_FILE_BYTES`), and so is every layer of a keybox's containers, so that a crafted download (a
  gzip that expands a thousandfold, nested several times) cannot hold hundreds of megabytes in
  memory. The status list is at most 16 MiB; a module zip 64 MiB.
- **Containers are told apart with certainty.** A keybox may be served as XML, or base64, gzip or a
  zip of one file, in any nesting (at most five), each layer recognised by its magic bytes or its
  exact alphabet, or in the outer format a source declares (`KeyboxFormat`). A truncated gzip is a
  damaged download. Anything that is not XML after unwrapping (an error page) is refused before it
  reaches the engine. Unwrapping a container is not tolerating a broken keybox: that is the
  source's `lenient` setting (see [keyboxes.md](keyboxes.md)).
- **A downloaded fingerprint is deleted** once the engine has read it.

### The status list

`StatusListCache` keeps a copy of Google's certificate status list in the engine directory:

- downloaded when the copy is older than an hour; when it cannot be downloaded, a copy up to a week
  old is used, and without one the engine judges with the copy it saved for the boot hook, or reports
  that revocation was not checked;
- a copy whose time lies in the future (the clock stepped back) counts as fresh: a negative age made
  a minutes-old copy count as none;
- a download replaces the copy only when it has the shape of a status list (a JSON object with an
  object of `entries`), so that an error page served with success never replaces a good copy;
- the list is fetched with a query no earlier request used (`Downloader.uncachedURL`): Google's edge
  caches keep a copy for up to a day and ignore `Cache-Control: no-cache` from the client, so a
  revoked keybox could look usable for a day;
- a repair and the removal of a key use the copy (`cached`) and download nothing.

## Background work

- **Scheduled refresh** (`RefreshWorker`): every 3, 6 (default), 12 or 24 hours, or never, optionally
  on an unmetered network only, once the device is set up. Problems are retried with a backoff three
  times, then notified when the user allows it; a run without problems cancels an earlier
  notification. The schedule is kept when it exists (`KEEP`) and replaced when the user changes the
  interval or the network (`UPDATE`).
- **Repair after boot** (`BootReceiver`, `RepairWorker`): after `BOOT_COMPLETED`, when the device is
  set up and the user allows it, the repair runs once the system has started: the boot hook keeps the
  target list as it is (the package manager does not run that early), may be missing (no root
  manager that runs boot scripts), or Shizuku, which starts after the boot, provides the only
  privilege. The worker reads the settings again, because the user may have turned the repair off
  since. A failure is notified. It is enqueued with `KEEP`: a broadcast sent again (by a device
  maker's ROM or by hand) made `REPLACE` stop a repair in the middle of an engine command. The
  receiver schedules the periodic refresh again too, in case the schedule was lost.
  `QUICKBOOT_POWERON` of some device makers was not added: it is a resume from a deep sleep, the boot
  hook did not run, and nothing needs repair.
- **Hook after an update** (`MY_PACKAGE_REPLACED`, `HookWorker`): the boot hook and the package watcher
  run the copy of the engine in the store, which only installing the hook replaces; before, the
  previous engine kept running until the next refresh, or for ever with the refresh turned off.
  Nothing else is done then: no download, no apply, no restart. A failure (Shizuku not started yet
  after the update) is retried three times with a backoff and not notified, because nothing is worse
  than before the update. An application a cleaner force-stopped may not receive the broadcast; the
  next refresh installs the hook then.
- **A stopped worker is not a failure.** WorkManager stops a running worker when its quota or runtime
  runs out, a constraint is lost, or a device maker's battery manager (MIUI/HyperOS, ColorOS, One UI)
  stops jobs, by cancelling the coroutine. The workers used to catch that cancellation as an error:
  the repair after boot notified a failure that was none, and the refresh counted it as a problem.
  They let it through, so WorkManager runs the work again.
- **Waiting for a privilege.** Work started in the background may start before Shizuku, or before it
  sent its binder; the workers wait up to two minutes for it when the privilege choice may use
  Shizuku and nothing is available at once (`Replay.awaitPrivilege`). Workers never ask for a
  permission.
- **The failure notification brings the existing task forward** (`Notifier.launch`: the launcher's
  `MAIN` intent with `NEW_TASK` and `RESET_TASK_IF_NEEDED`), as the launcher icon does, rather than
  starting a second screen, with a second view model, on top of it.
- **Nothing moves to a new device.** `allowBackup="false"` turns off the cloud backup, but on Android
  12 and later not a transfer from device to device, which brought the settings over with `applied`
  set: the new device refreshed, installed the boot hook and restarted the Play processes before the
  user chose to set it up. The data extraction rules exclude every domain from both.

## The licensing gate

Play Integrity gives BASIC and STRONG only to an application that is licensed to the account, as
reported by microG and Aurora Store users from 2025 on; one installed otherwise (an APK, Aurora
Store's anonymous session) gets DEVICE only, which looks as if the attestation were broken. Google's
documentation describes the license as the `appLicensingVerdict` of the response, not as a
condition of the device verdicts, so the gate was not confirmed from an official source; the
application warns and does not block.

Android tells which application installed a package (`PackageManager.getInstallSourceInfo`), not
with which account, so the installer stands in for the license (`Licensing`): a target that Google
Play installed is taken as licensed, any other may not be. System applications and the Play stack
are left out. The user confirms a target that is licensed anyway (Aurora Store signed in with the
user's account, or the application bought on Play and installed otherwise), from the target's
dialog on the Targets screen; the confirmation is the setting `licensedPackages`. The home screen's
checklist warns while a target is neither. The home screen reads the installers again each time it
is shown, so a target reinstalled from Play stops being warned of. A confirmation stays when the
application is uninstalled: removing it from the setting then needs a reliable list of every
installed package, and a failed reading would erase every confirmation.

- **Alternatives set aside**: asking Play for the license (`LicenseChecker`, Play Integrity's own
  `appLicensingVerdict`) needs the application's own Play licensing key or Google's servers, which
  only the application itself has; reading Aurora Store's session is reading another application's
  private data.

## Known limitations

- **Engine calls cannot be cancelled** (see [shared-code.md](shared-code.md)): a cancelled worker
  waits for the engine up to its timeout (five minutes for `apply`).
- **A refresh can outlast WorkManager's ten minutes** when many keybox sources are unreachable, each
  with a deadline of two minutes.
- **A check downloads the status list** when the copy is older than an hour, which can delay the
  reading of the device by up to the download's deadline.
- **`setBootHook` and `setWatchPackages` store the setting before the engine runs**, so that a failure
  leaves the setting the user chose, for the next refresh to apply.
