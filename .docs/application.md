# The application

## Structure

The application is the interface of the engine: it shows what the engine reports and runs the
engine for every operation and every change of the preferences. The engine keeps the preferences,
downloads, decides and records (see [architecture.md](architecture.md), "Why the engine does
everything"); the application keeps only its own choices and a small cache for its background work.

| Package | What it holds |
| --- | --- |
| `Replay`, `ReplayApplication` | The operations the screens and the workers share, each one engine command run through the privilege, the hand-over of an earlier version's settings, the remembered cache, and the one instance of them per process |
| `config` | The application's own settings and the cache (`Settings`), the hand-over of version 3.1's settings (`Migration`), durable writes (`DurableFile`) |
| `engine` | Running the engine (`Engine`, one method per command), the directory of the files handed to it (`EngineDirectory`), the models of what it prints (`EngineModels`, among them `Preferences` and `Protection`), JSON merge patches (`JSONMergePatch`); `EngineProtocol` is shared |
| `privilege` | Running as root through `su` or Shizuku/Sui (shared, see [shared-code.md](shared-code.md)) |
| `boot` | `BootReceiver`, the workers (`RefreshWorker`, `RepairWorker`, `HookWorker`) and `Notifier` |
| `ui` | The screens, the view model (`AppViewModel`), `Notices`, `Labels`, `Checklist`, `Licensing`; `Frame`, `Widgets` and `Privileges` are shared |

The application has no network permission (`INTERNET`); it keeps `ACCESS_NETWORK_STATE`, which
WorkManager needs for the network constraint of the scheduled refresh. Up to version 3.1 it had a
`net` package (`Downloader`, `KeyboxSource`, `KeyboxFormat`, `KeyboxIndex`, `StatusListCache`); the
engine's `download.rs`, `preferences.rs`, `keybox_index.rs`, `container.rs` and
`Engine::fresh_status_list` took their place (see [engine.md](engine.md), "Downloads").

The cost of the engine keeping everything is that reading anything needs root. Without a privilege,
the screens show what is missing and how to get root, and no preferences.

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
  keeps its files (`Engine.STORE`), the missing capabilities, the credits, a link to the source and
  **Uninstall** (see "Uninstalling from the application").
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
  the engine (`inspect`, through the privilege, so that the engine judges it with the status list it
  keeps) before the user installs it.
- **The notification permission is asked for once** (`Settings.Values.notificationsAsked`), after the
  first operation that applied the configuration on a device that is set up, because notifications
  only report failures of the runs that happen from then on. The Notifications page reads the
  permission again whenever it returns, and leads to the system's notification settings (or the
  application's details, where that page is missing) once it is denied there.

## The application's own settings

`Settings` (shared preferences `settings`, one key per value) holds what is the application's alone:

- **`privilege`**: how it reaches root (automatic, Shizuku or Sui only, `su` only);
- **`permissionDeclined`**: whether the user declined a permission the application asked for on its
  own; it is then asked for only when the user chooses to grant it, until the privilege choice
  changes (Shizuku keeps no refusal);
- **`notificationsAsked`**: whether the notification permission was asked for, which happens once.

`update` is synchronized and there is one instance per process, so the workers and the screens never
write over each other.

### The remembered cache

The background work must decide whether to run before it can reach the engine: reaching it needs
root, and asking a root manager for root shows a prompt or a toast. So the application keeps a copy
of what that decision needs (`Settings.Values`): `setUp`, `hookInstalled`, `repairAfterBoot`,
`refreshHours`, `refreshUnmetered` and `notifyFailures`. `Replay.remember` refreshes it from every
state the application reads (`Replay.state`, the repair after a boot, the hook after an update) and
from every answer to a change of the preferences, and schedules the periodic refresh again when its
interval or network changed. A device that was never set up is then never asked for root at a boot
or after an update, and a failure is notified (or not) even when the engine could not be reached.

The engine decides what is done; the cache only decides whether to ask it. A value the cache has
wrong costs one needless run, or one run late: `refresh --if-due` refreshes only when the engine
finds a refresh due, and the repair after a boot reads the state again before it repairs.

Set aside: asking the engine at every boot and every scheduled run whether there is anything to do,
which asks for root on a device the user never set up.

## Changing the preferences

The screens read the preferences from `state` (`StatusReport.preferences`) and change them through
the engine (`AppViewModel.configure`):

- **A change is sent as a JSON merge patch** (RFC 7396, `JSONMergePatch.diff` of the preferences
  before and after, both encoded with `EngineJson`, which encodes defaults) with `preferences merge`.
  The patch names only what changed: the engine applies it to the preferences it has, atomically,
  under its lock, so a change made meanwhile from a shell is not undone, and fields a newer engine
  added, which the application's model does not know and drops when it decodes them, are kept. A
  list is replaced whole, as RFC 7396 replaces arrays; a patch cannot set a member to `null`, which
  no preference needs.
- **The screens show the change at once**, before the engine answers. Changes reach the engine in
  the order they were made (`changes`, a mutex), on the process's scope, so that a change still
  reaches the engine when the screen closes right after it. The answer of the last change in flight
  replaces what the screens show (`answered`), with the protection the preferences match and whether
  changes are pending; an earlier answer only updates the boot hook.
- **A change the engine refuses** (a source that is not HTTPS, say) becomes the outcome, with its
  log, and the device is read again, so that the screens show the preferences as they are.
- **A protection** is set with `preferences protection NAME` (`setProtection`), so that the engine,
  not the application, says which choices a protection makes.
- **Turning the boot hook or the package watcher on or off** moves the hook at once, in the same
  command, on a device that is set up or has the hook (see [engine.md](engine.md), "The preferences").

Set aside:

- **Sending the whole document** (`preferences import`): the application's model drops the fields it
  does not know, and the whole document would overwrite a change made from a shell since the
  application read it.
- **One `preferences set` per field**: a process as root for every field, and a change of several
  fields (a protection, a source with its format) would not be one change.

## The protections

Every choice that trades the user's data, or the device's quiet, against how surely and how quickly
STRONG is reached is a preference (see [keys.md](keys.md) and [keyboxes.md](keyboxes.md)). They are
grouped into three protections (`Protection` of the engine's `preferences.rs`; the application's
`Protection` only names them); choosing one (`preferences protection NAME`, `Protection::apply_to`)
sets every preference it names, and the user can then change each one:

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

- **The protection is not stored**: the engine reports the one the preferences match
  (`Preferences::protection`, in `state` and in the answer to every change), so it can never
  disagree with them; once one preference is changed, they match none and the screen says "Custom".
  Each value of `BALANCED` equals the default of its preference. The protections moved into the
  engine with the preferences, so that a protection chosen from a shell is the same as one chosen on
  the screen.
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
losing a bank's enrolment but not cards, and the user asked to adjust everything). Version 3.1 kept
the protections in the application, because the engine then received settings, not intentions; the
boot hook still applies only the settings, which a protection only sets.

## Operations

`Replay` serializes every operation that runs the engine (`operations`, one mutex), so that a screen
and a worker never run it at once from this process; the engine serializes its operations itself
too, also against the package watcher and a shell (see [engine.md](engine.md), "Locking"). What the
operations decide and record (setting the device up, a pending restart, the hook) is the engine's;
see [engine.md](engine.md), "Operations and what they record".

- **`refresh`**, **`repair`** (with `--restart` when the user allows restarts), **`restart`**,
  **`install`**, **`removeKey`**, **`installModule`**, **`disableConflicts`** each run one command.
  The repair after a boot reads the state first and repairs only when the device is set up and the
  user wants it, without `--restart`.
- **An operation that started the engine runs to its end** (`NonCancellable`): the engine cannot be
  stopped half-way, and what it reports must still be shown. The view model runs the operations in
  its own scope, and a worker is stopped by cancelling its coroutine; the caller still sees its
  cancellation when the operation returns. The engine records everything itself, so nothing is lost
  when the caller is gone.
- **Every operation but `uninstall` hands an earlier version's settings over first** (see "Taking
  over version 3.1").

## Taking over version 3.1

Version 3.1 and earlier kept the settings as one JSON document under the key `values` of the shared
preferences (`Migration.LEGACY`). `Migration` hands it to the engine:

1. `prepare` writes the document to `files/legacy-settings.json` (`DurableFile`: synced before it
   replaces a file, so that a power loss leaves no empty file);
2. the engine takes it over (`replay-integrity migrate FILE`; see [engine.md](engine.md), "Taking
   over version 3.1");
3. the values the application read from the document are stored under its own keys
   (`settings.update { it }`), and `finish` deletes the file and the key (`commit`).

- **It runs before anything reads or changes the preferences** (`Replay.migrate`, under a mutex of
  its own and `NonCancellable`): `Replay.state` and every operation but `uninstall` call it first,
  because the engine takes nothing over once it has preferences, and any change would create them.
  `uninstall` does not: the settings would only be removed again.
- **A hand-over that did not happen is tried again.** Until `finish`, every start finds it pending:
  no privilege, or an engine that failed, leaves the key. One that happened is not repeated, because
  the engine then has preferences and takes nothing over, and the key is deleted after that answer
  too.
- **After an update, it runs without the user only where it was set up**: `MY_PACKAGE_REPLACED`
  enqueues `HookWorker` when the device was set up or a hook was installed (read from the settings of
  version 3.1 until they are handed over), and the worker hands them over before it installs the hook
  again. On a device that was never set up, nothing on the device depends on the hand-over, so root
  is not asked for in the background; it happens when the application is next opened.
- **The application's own choices hold from the first start.** Until the key is deleted,
  `Settings.read` takes the privilege, a declined permission, whether notifications were asked, and
  the cached values (`applied` as `setUp`, `hookInstalled`, `repairAfterBoot`, `refreshHours`,
  `refreshUnmetered`, `notifyFailures`) from the document where its own keys are missing, so that the
  first reach for root uses the privilege the user chose and the workers decide as before.
- **A document version 3.1 could not read itself** (`values.corrupt`) is left as it was: the engine
  could not read it either.

## Uninstalling from the application

**About → Uninstall** asks first (the dialog says that keys the device's secure hardware deleted do
not work again), runs `uninstall` (the engine restores the device and removes its store, the boot
hook and the package watcher; see [engine.md](engine.md), "Uninstalling"), clears `setUp` and
`hookInstalled` in the cache, then asks the system to remove the application (`ACTION_DELETE`, which
needs `REQUEST_DELETE_PACKAGES`). The engine runs first because nothing of the application runs once
it is removed, and it works with every privilege, also where no root manager runs the boot hook that
would restore the device afterwards. When the engine fails, the outcome lists what could not be
restored and the system's uninstaller is not opened. If the user declines the system's dialog, the
application stays without a store and starts over as at its first start. Uninstalling the package
silently (`PackageInstaller.uninstall`) was set aside: it needs a privileged permission, and the
system's own confirmation is what the user expects.

## Files handed to the engine

`EngineDirectory` is the directory of the files the application hands to its engine (`engine/` in
the cache, which is never backed up): the keyboxes and fingerprints the user chose, and a module zip.
Downloads no longer pass through it.

- **Each file is written whole or not at all**: under a temporary name first, renamed when complete,
  and the temporary file removed when writing fails. Chosen files are streamed to disk, so that a
  module zip is never held in memory twice.
- **Files with private keys do not stay.** A keybox the user chose is deleted once the engine has
  installed it or the user dismissed it (`discard`, also when the caller was cancelled), so that the
  keys are kept only where the keystore reads them and in the store. A checked file shown for
  installation is discarded when another replaces it and when the view model is cleared, on the
  process's own scope, which no screen cancels.
- **`Replay.copy` discards the copied file when the copy fails or is cancelled**, also after the file
  was written: the caller then never receives it, and nothing else would delete it. Its size is
  capped as it is copied: 1 MiB for a keybox or a fingerprint (`Replay.MAX_FILE_BYTES`, the engine's
  cap of a download), 64 MiB for a module zip.
- **Leftovers are removed when a process starts** (`Replay.discardLeftovers`, under the lock of the
  operations, so that a running operation keeps its files): the files of the operations, files the
  user chose in another process, temporary files, and the files of earlier versions, which downloaded
  into this directory (`N-download-keybox.xml`, `keyboxes.json`, `status.json`, `settings.json`). The
  files the user chose are named after the process (`import-<session>-<n>-...`), so that a process
  tells its own, which a screen may show, from those of one that ended.

## Background work

The engine decides what is done; the workers decide, from the cache, whether to ask it.

- **Scheduled refresh** (`RefreshWorker`): a periodic job every `refreshHours` (3, 6 by default, 12 or
  24; none when 0), on any network or an unmetered one only, that runs `refresh --if-due` once the
  device is set up. The engine refreshes only when one is due, so this job and the package watcher,
  which runs scheduled refreshes too, never refresh twice (see [engine.md](engine.md), "Scheduled
  refreshes"); `notDue` and `busy` are successes. A refresh with problems, or a failure, is retried
  with a backoff three times, then notified when the user allows it; a run without problems cancels
  an earlier notification. The schedule is kept when it exists (`KEEP`) and replaced when the
  interval or the network changes in the cache (`UPDATE`).
- **Repair after boot** (`BootReceiver`, `RepairWorker`): after `BOOT_COMPLETED`, when the cache says
  the device is set up and the user wants it, the repair runs once the system has started: the boot
  hook keeps the target list as it is (the package manager does not run that early), may be missing
  (no root manager that runs boot scripts), or Shizuku, which starts after the boot, provides the
  only privilege. The worker reads the state again and repairs only when the engine still says so. A
  failure is notified. It is enqueued with `KEEP`: a broadcast sent again (by a device maker's ROM or
  by hand) made `REPLACE` stop a repair in the middle of an engine command. The receiver schedules the
  periodic refresh again too, in case the schedule was lost. `QUICKBOOT_POWERON` of some device
  makers was not added: it is a resume from a deep sleep, the boot hook did not run, and nothing
  needs repair.
- **Hook after an update** (`MY_PACKAGE_REPLACED`, `HookWorker`): the boot hook and the package
  watcher run the copy of the engine in the store, which only installing the hook replaces. When the
  device is set up or a hook was installed (`reinstallsHook`), the worker hands over the settings of
  version 3.1 if they are still pending and runs `hook sync`. Nothing else is done then: no
  download, no apply, no restart. A failure (Shizuku not started yet after the update) is retried
  three times with a backoff and not notified, because nothing is worse than before the update. An
  application a cleaner force-stopped may not receive the broadcast; the next refresh installs the
  hook then.
- **A stopped worker is not a failure.** WorkManager stops a running worker when its quota or runtime
  runs out, a constraint is lost, or a device maker's battery manager (MIUI/HyperOS, ColorOS, One UI)
  stops jobs, by cancelling the coroutine. The workers let that cancellation through, so WorkManager
  runs the work again, rather than notifying a failure that was none.
- **Waiting for a privilege.** Work started in the background may start before Shizuku, or before it
  sent its binder; the workers wait up to two minutes for it when the privilege choice may use
  Shizuku and nothing is available at once (`Replay.awaitPrivilege`). Workers never ask for a
  permission.
- **The failure notification brings the existing task forward** (`Notifier.launch`: the launcher's
  `MAIN` intent with `NEW_TASK` and `RESET_TASK_IF_NEEDED`), as the launcher icon does, rather than
  starting a second screen, with a second view model, on top of it.
- **Nothing moves to a new device.** `allowBackup="false"` turns off the cloud backup, but on Android
  12 and later not a transfer from device to device, which brought the settings over with the device
  marked as set up: the new device refreshed, installed the boot hook and restarted the Play processes
  before the user chose to set it up. The data extraction rules exclude every domain from both. The
  engine's store lies outside the application and is never part of either.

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
dialog on the Targets screen; the confirmation is the preference `licensedPackages`, kept by the
engine with the others. The home screen's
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
  waits for the engine up to its timeout (thirty minutes for the operations that wait for the lock
  of the engine, `Engine.LONG_TIMEOUT_MILLIS`).
- **A refresh can outlast WorkManager's ten minutes** when many keybox sources are unreachable, each
  download with a deadline of two minutes.
- **The cache learns of a change made from a shell only when the application next reads the
  state.** Until then the periodic job may run with the earlier interval or network (the engine
  still refreshes only when one is due), or not run when the shell turned the refresh on; the
  package watcher still refreshes in that case, unless the refresh is limited to unmetered networks.
- **A change of the boot hook or the package watcher is stored before the hook moves**: when moving
  it fails, the preference stays as the user chose it, the change is reported as failed, and the next
  refresh moves the hook.
