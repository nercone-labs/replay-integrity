# The engine

The engine is the `replay-integrity` executable (`crates/replay-integrity`). Every command prints
one JSON line (`{"ok": true, "result": ..., "log": [...]}` or `{"ok": false, "error": {"kind": ...,
"message": ...}, "log": [...]}`); `main.rs` lists the commands and their options. The modules of
`Engine` are listed in [architecture.md](architecture.md); what it judges is in [keys.md](keys.md)
and [keyboxes.md](keyboxes.md).

## Root and its capabilities

Running as uid 0 does not imply the capabilities of root: Magisk's "Restrict" policy drops them.
The engine then could not read the files the application hands it (in the application's private
directory) or end processes of other users, and every operation failed with a misleading I/O
error. Every command that changes the system calls `Engine::require_root`, which needs uid 0 and
every capability of `Engine::CAPABILITIES`, and fails with the error kind `restricted` otherwise:

- `DAC_READ_SEARCH`: downloaded files are read from the application's private directory;
- `KILL`: the Play processes and the keystore daemon run as other users;
- `SYS_PTRACE`: `/proc` may be mounted with `hidepid`, and the processes of other users are found
  only with it.

The list is the capabilities actually used, not "all of them", so that a root manager that drops
unrelated ones still works. `CAP_SETUID` and `CAP_SETGID` are left out on purpose: only the
deletion of a key through the keystore needs them, and a refresh must not be refused for their lack
(see [keys.md](keys.md)). `status` reports the missing capabilities (`missingCapabilities`) instead
of failing, so that the home screen can explain the cause and the About page can list them.

## Leaving the application's cgroup

Android keeps a control group for every application process (`/apps/uid_<uid>/pid_<pid>` of the
unified hierarchy on Android 17), freezes it while the application is cached (seen on the
emulator: `cgroup.events` reads `frozen 1` some seconds after the application went to the
background) and ends every process in it with the application (`killProcessGroup` of
libprocessgroup). The `su` of KernelSU and APatch raises the calling process itself (KernelSU's
`execve` hook calls `ksu_escape_to_root` on it), so the engine and every process it started stayed
in that group; Magisk's `su` has its daemon start the root process, outside it.

So an engine that runs as uid 0 calls `ControlGroup::leave_application` before anything else
(`main.rs`): when it finds itself in the group of an application process, it moves itself into the
root group of each hierarchy, and the processes it starts are outside the group too. The keystore
supervisor that a restart may start inherits this. The package watcher moves itself as well
(`PackageWatcher::detach`). Run as the application, the engine has nothing to leave and could not.

- **Every run moves, not only the long-lived processes**: a command that holds the lock of the store
  must not be frozen with the application either.
- **Set aside**: running the operations of the screens as expedited work or in a foreground
  service. It keeps the application running, but neither stops the system from ending it.

## Locking

### The lock of `apply`

The engine has several writers of the same files: commands of the application, the boot hook, the
package watcher, a second copy of the application, a command run by hand. Every operation that
reads the settings and writes the modules' configuration or the state holds an exclusive `flock` on
`apply.lock` in the store (`Store::lock_apply`).

`flock` belongs to the open file description, not to the process. A process that took the lock and
calls `lock_apply` again opens a second description and waits for itself for ever. So a command
takes the lock once, and the parts it runs take the lock it holds as a parameter instead of taking
it again: `Store::lock_apply` returns an `ApplyLock`, the proof that the caller holds the lock, and
`update_state`, `write_targets`, `apply_fingerprint`, `repair_keybox`, `remove_stale_keys` and
`remove_stale_key` take `&ApplyLock`. A function that cannot be called without the lock cannot be
called by mistake without it, and the type checker, not a comment, says so. A re-entrant lock was
set aside as state for no gain.

- **`apply` and `apply_locked`.** `apply` takes the lock and calls `apply_locked`, which callers
  that hold the lock already call directly. `boot` takes the lock, applies with `apply_locked` and
  records `booted_at` under the same lock, so that a command that runs meanwhile never loses its
  change of the state.
- **The commands that take it**: `apply`, `boot`, `targets` (`Engine::build_targets`),
  `install-keybox`, `install-fingerprint`, `remove-key`, and each round of the package watcher.
  `install-keybox` and `install-fingerprint` take it because otherwise an `apply` of another
  process could write the old keys or the old fingerprint's files over those just installed (its
  repair of a malformed keybox, its writing of the spoof flags).
- **Not taken**: `restart`, `status`, `disable-conflicts`, `install-module` and the hook commands,
  which write none of the files `apply` writes. The state they read (`status`) may be one moment
  old.

### Two writers of one file

The watcher and an `apply` of the application can write `target.txt` at the same moment. Two
measures keep this safe:

- both hold `apply.lock` while they read the settings and write, so the watcher cannot write a list
  built from settings that an `apply` has just replaced;
- `Files::write_atomic` names its temporary file after the process ID (`<name>.<pid>.replay-tmp`).
  With one fixed name, one writer could delete another's temporary file and rename a partly written
  one into place.

### The lock of the watcher

One package watcher runs at a time: it holds a non-blocking exclusive `flock` on `watch.lock` and
writes its process ID there. See [The package watcher](#the-package-watcher).

## Durable writes

Every file the engine writes goes through `Files::write_atomic`: the content is written to a
temporary file in the same directory, the final mode is set, the file is synced, renamed over the
old one, and the directory is synced. Readers see the old or the new file, never a part of one.

- **The temporary file is mode 0600 until it is written whole** (`Files::WRITING_MODE`); the final
  mode (0755 for a boot script) is set only after the content is written, with `set_permissions`,
  because a mode given to `open` would be reduced by the umask. Root managers run every executable
  file of their script directories, so a part of a boot script left by a crash must never be
  executable.
- **The suffix `.replay-tmp`** does not end in `.xml`, `.txt` or `.prop`, so that programs that
  watch a directory for such files (TEESimulator-RS) do not read a file being written.
- **Leftovers of dead writers are removed.** A writer killed between writing and renaming leaves its
  temporary file behind. Every write removes the temporary files of the same file whose process no
  longer runs (`Files::remove_orphans`, best effort), and `BootHook::remove` does so beside every
  script it removes, so that removing the hook leaves nothing in the root manager's directories.
- **Only what changed is written** (`Files::write_if_changed`): TEESimulator-RS reloads
  `target.txt` and `security_patch.txt`, and drops its patched chains on a keybox write, whenever it
  sees one (see [architecture.md](architecture.md)).

## Applying

`apply` (and `boot`, which applies in `ApplyMode::EarlyBoot`) runs under the lock:

1. saves the settings it was given for the boot hook (`settings.json`), except at boot, which
   applies the saved ones;
2. saves a valid status list it was given (`status.json`), or judges with the saved copy;
3. rebuilds `target.txt` (not at boot; see below);
4. writes `custom.pif.prop` with the spoof flags and `security_patch.txt` from the installed
   fingerprint;
5. writes the installed keybox again when it is not well-formed (see [keyboxes.md](keyboxes.md));
6. removes the stale persisted keys the settings allow (see [keys.md](keys.md));
7. with `ApplyMode::Restart`, restarts the keystore daemon and the Play processes (below);
8. records `applied_at`.

`--no-restart` is `ApplyMode::NoRestart`: the change takes effect when the daemon and the Play
processes next start.

### The settings the engine applies

- **A command never applies defaults behind the user's back.** `apply`, `install-fingerprint`,
  `targets`, `restart` and `outdated-keys` without `--settings` use the settings `apply` saved, or
  the defaults when none were saved. Saved settings that cannot be read are an error, not the
  defaults (`Store::settings`): applying defaults would silently undo the user's choices.
- **Settings that could break every boot are refused.** `Settings::parse` rejects package names
  that are not package names (they are written line by line into `target.txt`) and overrides of
  unknown spoof flags. The application leaves such entries out before it sends the settings (see
  [application.md](application.md)), so that one stray entry from another version cannot fail
  every apply and every boot hook.
- **The fingerprint is kept as downloaded** (`fingerprint.prop` in the store), and the spoof flags
  are applied only to the `custom.pif.prop` the module reads. An earlier version stored it with the
  flags, which made the stored copy depend on the settings of the moment. `status` reads the live
  `custom.pif.prop` too (`integrity`), beside the flags the saved settings give (`spoof`), so that
  the application can show which flags another script, such as the module's `autopif`, rewrote.
- **`custom.pif.prop` is written into a pending update of PlayIntegrityFork too**
  (`Module::next_directory`). An update the root manager installed into `modules_update` replaces
  the installed directory at the next boot, and Magisk runs `post-fs-data.d` before it does so: flags
  refreshed after the update was installed were lost with the old directory.
- **An install of the bytes already there keeps the record of the install that put them there.**
  `install-keybox` and `install-fingerprint` write a new `InstalledFile` only when the file changed
  or the record is missing or of another file; before, the record named the last run over the
  file, not the install that produced it.

## Restarts

TEESimulator-RS reads the keybox and its persisted keys when its daemon starts, and Play services
caches its verdict, so a change takes effect at once only after a restart (`Engine::restart`):

- **The keystore daemon** (`KeystoreDaemon`): the module's `service.sh` runs `./supervisor ./daemon
  <module>`, whose `daemon` starts `app_process` named `TEESimulator`; the supervisor starts it again
  when it dies. A restart ends the daemon and waits up to `restart_timeout` (15 seconds by default)
  for a new process of that name. Without a supervisor, one is started the way `service.sh` does. A
  daemon that does not run is left alone, with a warning, and the Play processes are still ended. A process
  table that cannot be listed is an error, not an empty table, which would say the daemon is not
  running when it may be. A daemon that ends between the check and the signal (`ESRCH`) counts as
  ended.
- **The Play processes** (`Engine::refresh_play`): every process named
  `com.google.android.gms.unstable` (DroidGuard) or `com.android.vending`, of every user, is ended
  (`Engine::REFRESH_PROCESSES`), and with `end_background_applications`, every background
  application (`cmd activity kill-all`), so that the other targets ask for their keys again. This is best
  effort: a process table that cannot be listed, or a process that cannot be ended, is warned about
  and the restart goes on. Ending every background application on every restart was the earlier
  behaviour; Play Integrity needs only the two processes ended, so it became a setting, off by
  default.
- **No watchdog of the daemon** is kept: TEESimulator-RS's supervisor already restarts it, and a
  second one would race it.

When the restart runs is the application's decision (see [application.md](application.md)); the
boot hook never restarts, because nothing runs yet.

## The boot hook

`hook install --package <package>` copies the running engine to `replay-integrity` in the store
(`Store::install_executable`) and writes, for every installed root manager, the early script
`replay-integrity.sh` (in `/data/adb/post-fs-data.d` for Magisk, `/data/adb/post-mount.d` for
KernelSU and APatch) and, unless `--no-watch`, the service script in `/data/adb/service.d`. The early
script runs `replay-integrity boot --package <package>`, which applies the saved settings in
`ApplyMode::EarlyBoot`: stale keys are removed and the flags and the patch written before the
keystore daemon and the framework start, and before any application attests. Both stages come
before the `service` stage, at which TEESimulator-RS starts its daemon. Without a root manager that
runs boot scripts, nothing is installed and the hook has no scripts. The scripts quote every word
for the shell, and `package` must be a package name, so that a script cannot carry anything else.

Three defects of an earlier hook shaped it:

- **It ran the engine from the application's native library directory**, whose path changes with
  every update of the application (`/data/app/~~random/...`), so the hook silently stopped working
  after an update. It runs a copy in the store, at a fixed path, which installing the hook replaces
  (the application installs it again after an update; see [application.md](application.md)).
- **It ran without the user's settings**, so the spoof overrides were replaced by the recommended
  flags at every boot. `apply` saves the settings it applied, and `boot` applies those.
- **It rebuilt `target.txt` before the framework starts**, when `cmd package` does not work, and an
  empty package list truncated the list to the Play stack. `boot` keeps `target.txt`;
  `PackageManager::installed` refuses a list without the `android` package; and an `apply` whose
  package listing fails keeps the existing file with a warning. The application's repair after boot
  and the package watcher rebuild the list once the system runs.

**The hook removes itself when the application is uninstalled.** `boot --package` looks the package
up in `/data/system/packages.list`, which the package manager rewrites as soon as a package is
installed or removed and which is readable before the framework starts. A list that cannot be read
counts as holding the package, so that the hook never removes itself only because it could not
look. `boot` and `watch` refuse a value that is not a package name (`Engine::require_package_name`):
taking it for an application that is gone would remove the hook for a mistyped argument. Set aside:
asking the package manager, which does not run yet, and scanning `/data/app` for `<package>-*`
(TypeFace Droplet's method), which misses applications on adopted storage, not mounted at that
stage, so the hook would remove itself at every boot for them.

`hook remove` removes every script of this engine (with the temporary files beside them), ends the
package watcher and removes the copy of the engine. Installing the hook writes the scripts that
name the new copy first and only then removes copies under earlier names (see
[architecture.md](architecture.md), "Names of the engine").

## The package watcher

`replay-integrity watch --package <application>` keeps `target.txt` current while the system runs,
so that an application installed between two refreshes (typically a bank's) is attested within
seconds rather than hours later. It waits until `sys.boot_completed`, rebuilds `target.txt` with the
saved settings, then waits for `/data/system/packages.list` to change and rebuilds again, three
seconds after a change (`PackageWatcher::settle`), so that the several writes of one installation
cause one rebuild. The package manager writes a temporary file and renames it over the list, so the
watch is on the directory (`FileWatch`, an inotify watch on `/data/system` filtered by name): a watch
on the file would follow the replaced inode and see nothing more. A blocking inotify read costs no
CPU until the kernel reports an event.

- **It is started** by the service script, in the background so that the root manager never waits
  for it, and by `hook install` when it does not run, so that it works without a reboot. Watching
  needs the boot hook, because the watcher runs the hook's copy of the engine. `--no-watch` (the
  setting **Add new apps at once**) removes the service script and ends the watcher.
- **One runs at a time.** It holds a non-blocking exclusive `flock` on `watch.lock` and writes its
  process ID there; the kernel releases the lock when the process ends, however it ends. Whether a
  watcher runs is decided without touching the lock (`PackageWatcher::running`): the process ID in
  the file must name a process whose `/proc/<pid>/cmdline` is the store's copy of the engine (under
  its name or an earlier one) running `watch`, which tells a reused process ID apart. Probing the
  lock instead was set aside: a probe at the moment a watcher starts would make that watcher believe
  another one runs, and it would exit.
- **It ends** when the application is uninstalled (it removes the hook) and when its service script
  was removed. Uninstallation is read from `packages.list` and confirmed with the package manager,
  because while the system runs the list also leaves out applications whose storage is unmounted
  (an ejected adopted card); when the package manager cannot answer, nothing is removed.
- **An outdated watcher is replaced.** `hook install` ends a watcher that runs another file than the
  store's copy (`PackageWatcher::is_outdated` compares the device and inode of `/proc/<pid>/exe`
  with the copy's), not only when the copy was just replaced: when ending it once timed out, the
  next install found the copy unchanged and left the old engine watching. `stop` waits up to three
  seconds for the ended watcher to release its lock; without the wait, the old process was still
  listed for a moment and no new one was started.
- **It gets a session of its own** (`setsid`) and leaves the application's cgroup. It was once
  started as the leader of a process group, which `setsid` refuses, so it stayed in the session of
  the `su` that started it; the session now gives it a group.
- **It survives its rounds.** A round that fails (a rebuild, the removal of the hook) is logged and
  the watcher goes on. When the watch itself ends, because the directory was removed or moved, the
  watcher starts it again after a pause, so that the list does not stay as it is until the next
  boot.
- **Its memory and its log stay bounded.** It drops its log lines after each round (they were
  written to the file), and the log rotates under a lock before every line (see
  [shared-code.md](shared-code.md)).

Set aside: a manifest receiver for `ACTION_PACKAGE_ADDED`, which receives nothing since Android 8
(the broadcast is not exempt from the limits on implicit broadcasts); a receiver registered at run
time, which works only while the application's process lives; a periodic job
(`PackageManager.getChangedPackages`), which still leaves a delay of fifteen minutes or more,
longer in Doze; and a shell loop in the boot script, like AlwaysStrong's, which would poll or need
tools the device may lack.

## Other users and profiles

`target.txt` names packages, not users. An earlier version built it from `cmd package list
packages`, which without `--user` lists the packages of the system user only, so an application
installed only in a work profile, Samsung's Secure Folder, Xiaomi's Second Space or a secondary
user was never a target. `Engine::installed_packages` lists the packages (and the third-party ones)
of every user that `cmd package list users` names and adds them to those of the system user:

- the list of the system user must succeed and hold the `android` package, as before;
- a user whose packages cannot be listed is skipped with a warning, and a failure to list the users
  leaves the system user's packages, so another user can only add targets, never shorten the list;
- an application installed in several users appears once.

`--user all` was not used: what it does differs between releases of the package manager, while
asking for each user is defined on every release.

Elsewhere the engine is per user where Android is: the Play processes of every user are ended,
which is why it needs `CAP_KILL`; a persisted key is deleted through the keystore as its owner, an
application of any user (see the next section); and the cgroup of an application process is
recognised for every user (`ControlGroup::is_application`).

## Removing keys through the keystore

A stale key is deleted through keystore2 as the application that owns it, so that a key of the
device's own TEE under the same alias is not uncovered. The engine does so only for keys whose user
is an application's (IDs 10000 to 19999 of any user, `PersistedKey::is_of_application`) and whose
alias `DeviceKeystore::can_name` accepts (non-empty ASCII) and holds no NUL; for any other key it
removes the file alone. Why, and what happens when the deletion fails, is in [keys.md](keys.md).

## How failures are handled

The boot hook runs at every boot without anyone to read its errors, so one broken file must not stop
the rest of the repair at every boot. The rule: a part that cannot be read is warned about and left
as it is, and the next `apply` tries again.

- **An unreadable `target.txt`** counts as no target for the keystore deletion (the device's key is
  kept), and as zero in the report.
- **An unreadable installed keybox** (not UTF-8, no key recoverable even leniently) gives no
  signers, as a missing one does. It used to stop every `apply` and boot hook half-way: the target
  list and the spoof flags written, nothing restarted, `applied_at` not recorded.
- **Persisted keys that cannot be listed** are not judged; a key file that cannot be read is left out
  with a warning (one that is gone, without); a key whose file cannot be removed is kept and counted
  (checked on the emulator with `chattr +i`).
- **A missing fingerprint** leaves the spoof flags unwritten, with a warning.
- **`status` reads every part on its own**: a part that cannot be read is logged and left empty, so
  that one broken file does not hide everything else. A damaged `state.json` is the empty state: it
  only describes earlier installations.
- **A wrong clock.** A clock before the Unix epoch, the one wrong reading that is certain, sets the
  validity of certificates aside (`Engine::clock`, with a warning); see
  [keyboxes.md](keyboxes.md) and [keys.md](keys.md).
- **A program run by the engine** gets file names as the file system names them (`OsStr`), runs
  with a timeout and writes its output where other users cannot read it (see
  [shared-code.md](shared-code.md)).
- **A process ID that is not one is never signalled** (`ProcessInfo::kill`; see
  [shared-code.md](shared-code.md)). Closing the window between reading an ID from `/proc` and
  signalling it (a pidfd) was set aside: the window is microseconds long, the ID would have to be
  reused within it, and checking the name through a pidfd would refuse a watcher started under an
  earlier name of the engine.
- **A closed output** (the reader has gone) is not an error of a command whose work is done; the
  engine does not abort on it.

Tests that need Linux (inotify, `flock`) run only there; the engine is developed on macOS but never
runs there, and CI runs them on Linux.

## Information the application does not take from the engine

The device's model, Android version, security patch and build fingerprint come from
`android.os.Build` in the application, which PlayIntegrityFork does not spoof there. The first API
level comes from the engine (`StatusReport::first_api_level`), which reads
`ro.product.first_api_level`: the device maker sets that property and never updates it. An earlier
version fell back to `ro.board.first_api_level` and `ro.board.api_level` when it was missing. Those
describe the vendor image of the chipset, not the device: `ro.board.first_api_level`
(`BOARD_SHIPPING_API_LEVEL`) is the level the chipset's software first shipped with, older than the
device when its vendor image is frozen on an older chipset release, and `ro.board.api_level`
(`BOARD_API_LEVEL`) is the current vendor API level, a `YYYYMM` number such as `202404` on recent
releases. The screen showed a wrong level on such devices, common outside the Pixel line. The level
is now unknown when the property is missing; guessing it from `ro.build.version.sdk` was set aside
for the same reason (an upgraded device would show its current release).
`Build.VERSION.DEVICE_INITIAL_SDK_INT` reads the same property; the engine stays the source because
the status report already carries the value, and moving it would change the format between the two
halves for no gain.

## Known limitations

- **A service script removed by hand** does not stop a running watcher until the package list next
  changes (`hook remove` and `--no-watch` do stop it); until then it only keeps `target.txt` current,
  and it ends at uninstall, hook removal or reboot.
- **A keystore daemon that does not come back within the restart timeout fails the whole `apply`**,
  although the configuration was already written, and `applied_at` is then not recorded.
- **`restart` ends the Play processes whenever it restarts the daemon**, also when the application's
  repair after boot restarts it because it removed stale keys (see
  [application.md](application.md)). The boot hook never restarts.
