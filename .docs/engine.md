# The engine

The engine is the `replay-integrity` executable (`crates/replay-integrity`). Every command prints
one JSON line (`{"ok": true, "result": ..., "log": [...]}` or `{"ok": false, "error": {"kind": ...,
"message": ...}, "log": [...]}`) and exits with 0 or 1; a command line that cannot be parsed prints
the usage to standard error and an error of kind `usage`, and exits with 2. `main.rs` defines the
commands with clap; [docs/cli.md](../docs/cli.md) documents every one of them for users. The
modules of `Engine` are listed in [architecture.md](architecture.md); what it judges is in
[keys.md](keys.md) and [keyboxes.md](keyboxes.md).

The command line was parsed by hand with `lexopt`, as a flat list of commands with options
(`install-keybox`, `remove-key`, `--settings FILE`). Once every operation of the application had to
be a command (see [architecture.md](architecture.md), "Why the engine does everything"), the commands
became groups (`install keybox`, `keys remove`, `preferences set`), which clap's derive API states
once, with the help text of every command and option taken from the same declarations, as TypeFace
Droplet does. clap is built without its default features `color` and `suggestions`.

## Root and its capabilities

Running as uid 0 does not imply the capabilities of root: Magisk's "Restrict" policy drops them.
The engine then could not read the files the application hands it (in the application's private
directory) or end processes of other users, and every operation failed with a misleading I/O
error. Every command but `state`, `inspect`, `version`, `preferences show` and `keys list` calls
`Engine::require_root` first (`CommandLine::execute`), which needs uid 0 and every capability of
`Engine::CAPABILITIES`, and fails with the error kind `refused` (not uid 0) or `restricted` (a
capability missing):

- `DAC_READ_SEARCH`: the files the user chose and the settings document of an earlier version are
  read from the application's private directories (`cache/engine/`, `files/`);
- `KILL`: the Play processes and the keystore daemon run as other users;
- `SYS_PTRACE`: `/proc` may be mounted with `hidepid`, and the processes of other users are found
  only with it.

The list is the capabilities actually used, not "all of them", so that a root manager that drops
unrelated ones still works. `CAP_SETUID` and `CAP_SETGID` are left out on purpose: only the
deletion of a key through the keystore needs them, and a refresh must not be refused for their lack
(see [keys.md](keys.md)). `state` reports the missing capabilities (`missingCapabilities`) instead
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

### The lock of the operations

Every operation of the user holds an exclusive `flock` on `operation.lock` in the store
(`Engine::lock_operations`) from start to end, downloads included: `refresh`, `repair`, `apply`,
`restart`, `install`, `keys remove`, `module install`, `module disable-conflicts`, every change of
the preferences, the `hook` commands, `migrate` and `uninstall`. It exists because the application
is no longer the only one that starts a refresh: the package watcher runs scheduled refreshes, and
a shell may run any command. Without it, a refresh of the user and a scheduled one could download
at once and install over each other, or a change of the preferences could be read half-way by a
refresh.

- **`refresh --if-due` does not wait for it** (`Files::try_lock`): it reports `busy` and does
  nothing, so that a scheduled run never queues behind a running operation and then refreshes again
  right after it. The application's scheduled work counts `busy` as success; the package watcher
  tries again after `Engine::SCHEDULE_RETRY` (ten minutes).
- **Every other operation waits for it.** The application gives them a timeout of thirty minutes
  (`Engine.LONG_TIMEOUT_MILLIS`), because a scheduled refresh of the watcher may hold the lock for
  minutes.
- **Not taken**: `state`, `inspect`, `version`, `preferences show`, `keys list` and `targets`, which
  only read (`targets` writes `target.txt`, under the lock of `apply`), and `boot`, `watch` and
  `cleanup`, which take it where they run an operation (`cleanup` through `uninstall`, the watcher
  through `refresh_if_due` and `uninstall`). `boot` runs before the framework starts, when no
  operation of the user runs yet.
- **It is taken before the lock of `apply`**, never after, so the two cannot deadlock.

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
- **What takes it**: every apply (`refresh`, `repair`, `apply`, `install`, `boot`), `targets`
  (`Engine::build_targets`), the installation of a keybox or a fingerprint, `keys remove`, every
  change of `state.json` (`Engine::change_state`), `uninstall`, and each round of the package
  watcher. The installation of a file takes it because otherwise an `apply` of another process
  could write the old keys or the old fingerprint's files over those just installed (its repair of
  a malformed keybox, its writing of the spoof flags).
- **Not taken**: `state`, `module disable-conflicts`, `module install` and the hook commands, which
  write none of the files `apply` writes. The state `state` reads may be one moment old.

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

1. saves the settings it applies (those of the preferences) for the boot hook (`settings.json`),
   except at boot, which applies the saved ones;
2. saves a valid status list it was given (`status.json`; a refresh gives the one it downloaded), or
   judges with the saved copy;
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

- **A command never applies defaults behind the user's back.** The operations of the user apply
  the settings of the preferences (`preferences.json`); the boot hook and the package watcher apply
  those applied last (`settings.json`), so that a change of the preferences takes effect at the next
  apply, not at the next boot. Preferences or saved settings that cannot be read are an error, not
  the defaults (`Preferences::load`, `Store::settings`): applying defaults would silently undo the
  user's choices, and the defaults may restart processes or remove keys the user chose to keep.
  Before anything was saved, the defaults are used.
- **Settings that could break every boot are refused.** `Settings::problems` rejects package names
  that are not package names (they are written line by line into `target.txt`) and overrides of
  unknown spoof flags, and `Store::save_preferences` never writes preferences that have a problem
  (`Preferences::problems`), so that one stray entry cannot fail every apply and every boot hook. The
  settings of version 3.1 are taken over without such entries (see "Taking over version 3.1").
- **The fingerprint is kept as downloaded** (`fingerprint.prop` in the store), and the spoof flags
  are applied only to the `custom.pif.prop` the module reads. An earlier version stored it with the
  flags, which made the stored copy depend on the settings of the moment. `state` reads the live
  `custom.pif.prop` too (`integrity`), beside the flags the saved settings give (`spoof`), so that
  the application can show which flags another script, such as the module's `autopif`, rewrote.
- **`custom.pif.prop` is written into a pending update of PlayIntegrityFork too**
  (`Module::next_directory`). An update the root manager installed into `modules_update` replaces
  the installed directory at the next boot, and Magisk runs `post-fs-data.d` before it does so: flags
  refreshed after the update was installed were lost with the old directory.
- **An install of the bytes already there keeps the record of the install that put them there.**
  Installing a keybox or a fingerprint writes a new `InstalledFile` only when the file changed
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

When an operation restarts is decided by the preferences (`restartOnChange`) and the state (see
"Operations and what they record"); the boot hook never restarts, because nothing runs yet.

## The preferences

The engine keeps every choice of the user in `preferences.json` of the store (`Preferences`, mode
0600): the settings `apply` applies (`settings`), what a refresh downloads (`keybox`, `fingerprint`),
when it runs (`refresh`), the restarts, the boot hook and the watcher, the repair after a boot, the
notifications and the licensed packages. `settings.json` stays the copy of the settings applied last,
which the boot hook and the watcher apply, so that a change takes effect at the next apply and the
application can show **Changes not applied yet** (`StatusReport::pending`: the settings of the
preferences differ from those applied last, once the device is set up).

- **Changes go through one function** (`Engine::change_preferences`), under the lock of the
  operations: it reads the preferences, changes them, refuses the result when it has a problem
  (`Preferences::problems`: a source that is not HTTPS, a refresh interval that is not one of
  `RefreshPreferences::CHOICES`, an expiry margin under `Preferences::MIN_EXPIRY_MARGIN_HOURS`, a
  package name that is not one, the problems of the settings), and stores it with `write_atomic`.
  When `bootHook` or `watchPackages` changed, the hook follows at once on a device that is set up or
  has the hook (`hook_installed`); elsewhere the first refresh installs it.
- **The commands** are `preferences set PATH VALUE` (a path of field names joined by dots, as the
  JSON names them, with a JSON value or a bare word taken as a string), `add` and `remove` for lists,
  `merge PATCH`, `protection NAME`, `import FILE` and `reset`. `set`, `add` and `remove` change the
  JSON form of the preferences and read it back, so that a value of the wrong type is an error and
  every field needs no code of its own.
- **`merge` takes a JSON merge patch** (RFC 7396, `Preferences::merge_patch`): an object names only
  the members to change, recursively; `null` removes a member, which then reads as its default;
  anything else, arrays included, replaces the member whole. The application changes the
  preferences only this way (see [application.md](application.md), "Changing the preferences").
- **Fields this version does not know are kept** (`Preferences::other`, flattened) and written back,
  so that an older engine (an update rolled back, a shell running the store's copy) never drops a
  newer choice.
- **Preferences that cannot be read are an error**, not the defaults (`Preferences::load`): the
  defaults may restart processes or remove keys the user chose to keep. `state` reports the defaults
  with a warning, so that the screens still show the device. `preferences reset` and `preferences
  import` replace such a file (`Engine::replace_preferences`), as they need nothing of it, and keep it
  as `preferences.json.unreadable`; every other change reads it first and fails, as before.
- **The protection is not stored** (`Preferences::protection`): it is the protection whose choices
  the preferences match, or none, so it can never disagree with them; `preferences protection`
  sets every choice of one (`Protection::apply_to`). The table is in
  [application.md](application.md), "The protections".

Set aside: the application keeping the preferences and passing the settings with `--settings`, as
up to version 3.1 (see [architecture.md](architecture.md), "Why the engine does everything").

## Operations and what they record

`engine/operations.rs` holds the operations of the user. What they record in `state.json` decides
what runs later without the user:

- **Only a refresh sets the device up** (`State::set_up`), once its apply succeeded. Until then
  nothing runs without the user: no scheduled refresh (`refresh_due_at` is `None`), no repair after
  a boot, no boot hook installed by a change of the preferences. A repair, `apply` or the installation
  of a file before that applies the configuration but does not set the device up. `migrate` takes
  over the earlier version's `applied`.
- **`restart_pending`** says that an operation may have installed a file the keystore daemon has not
  read yet:
  - it is set before a file is installed: by a refresh that downloads a keybox or a fingerprint, and
    by `install`;
  - it is cleared by every restart (`Engine::restart_now`), by an apply that restarted, and by an
    apply while restarts are not allowed (no apply would ever do it). An apply without a restart
    keeps a restart that was pending before the operation started; the rule reads the state from
    before the operation, not the mark the operation set for its own install, which the apply has
    already restarted for when restarts are allowed. Deciding it by the current state kept that mark
    after every refresh of an unchanged device, so that every other refresh restarted the Play
    processes for nothing;
  - while it is set, the next apply that follows an installation restarts even when its own inputs
    did not change (`Engine::restarts_after_install`).

  A refresh stopped after it installed a file, or whose apply failed, leaves the restart to the next
  run, which is offered the same files, sees no change, and would otherwise leave the daemon on the
  previous keybox until the next boot. A run stopped before it installed anything costs one restart
  more, which was preferred to a check of what was installed.
- **Restarts end the Play processes**, so an apply that follows an installation restarts only when
  the user allows restarts (`restartOnChange`) and then when a file changed, a restart is pending, or
  the device was never set up. A scheduled run on an unchanged device re-applies quietly.
- **`repair [--restart]`** applies without downloading, with the copy of the status list. Without
  `--restart` it restarts only when it removed stale keys, which the running daemon may still hold,
  and restarts are allowed; the application's repair after a boot runs it so, and the repair of the
  screens with `--restart` when restarts are allowed.
- **`install keybox|fingerprint`** installs a file the user chose (a keybox is read strictly and
  installed under `KeyboxPolicy::Replace`), turns its automatic refresh off (the next refresh would
  replace it) even when the apply that follows fails, and applies.
- **`keys remove`** removes an outdated key the settings keep, and restarts afterwards when restarts
  are allowed.
- **`refresh` records itself** (`State::last_refresh`, with its problems), also when its apply
  failed, so that the screens do not show the previous success as the last refresh and a scheduled
  refresh comes again within an hour.
- **`hook_installed`** records whether `hook sync` left the hook installed. After an update of the
  application, the hook is installed again when the device is set up or a hook was installed before.
  `hook install` and `hook remove` run by hand do not record it.

## Downloads

`refresh` downloads, through `Downloader` (`download.rs`), with the client of `crates/https` (see
[architecture.md](architecture.md), "The engine downloads, with BoringSSL"):

- **Every keybox of every source**, in the order of the preferences, without a URL repeated
  (`KeyboxPreferences::ordered_sources`), and offers them to `Engine::install_keyboxes` at once (see
  [keyboxes.md](keyboxes.md)). A source that serves a list of keyboxes (`KeyboxFormat::Index`, or a
  body starting with `[` on `Auto`, `Container::looks_like_list`) gives up to
  `KeyboxIndex::MAX_CANDIDATES` (eight) of its keyboxes. Every source is downloaded at every refresh,
  also when the installed keybox will be kept: the engine decides that, and it needs the offered
  keyboxes to judge whether one is better.
- **The fingerprint** of `fingerprint.url`, unless the user keeps their own.
- **Google's certificate status list**, when the copy is older than `Downloader::STATUS_LIST_MAX_AGE`
  (an hour; `Engine::fresh_status_list`).

The rules of a download:

- **Sizes are capped.** A keybox or a fingerprint, and every layer of a keybox's containers, is at
  most `Downloader::MAX_FILE_BYTES` (1 MiB), so that a crafted download (a gzip that expands a
  thousandfold, nested several times) cannot hold hundreds of megabytes in memory. A list of keyboxes
  is at most `MAX_INDEX_BYTES` (8 MiB); a source on `Auto` may therefore download up to 8 MiB, and
  refuses what is not a list beyond 1 MiB. The status list is at most `MAX_STATUS_LIST_BYTES` (16 MiB).
  A body over its limit is an error, never a truncation.
- **Only status 200 with a body is accepted.** An empty body is what a broken mirror or a captive
  portal serves, never a file.
- **Containers are told apart with certainty** (`Container`): plain XML, base64 (the whole body, but
  for white space and line breaks, in the standard or the URL-safe alphabet), gzip (by its magic
  bytes; a damaged or truncated member is an error) and a ZIP archive holding exactly one file (by its
  local header; an empty archive, or one of several files, is refused rather than guessed from), in
  any nesting up to `Container::MAX_DEPTH` (five). A declared format names the outer container, and
  the rest is told on its own. Anything that is not XML once every container is removed (an HTML
  error page) is refused. Unwrapping is not tolerating a broken keybox: that is the source's
  `lenient` (see [keyboxes.md](keyboxes.md)).
- **A list** must be a JSON array; an element that is not an entry (no `file`, a field of another
  type) is left out and the rest still used. An entry that does not resolve to an `https` URL against
  the list is left out.
- **Failures are problems, not errors.** A source, or a keybox of a list, that cannot be downloaded
  is a problem of the refresh only when nothing was offered or the installation failed, because then
  nothing was learned at all; a fingerprint that cannot be downloaded or installed is a problem. The
  installed files stay and the apply still runs, so a bad network or a bad mirror never leaves the
  device worse off.

### The status list

- **It is fetched past the caches** (`Downloader::uncached`, a query `nocache=<time>` no earlier
  request used): Google's edge caches keep a copy for up to a day and ignore `Cache-Control:
  no-cache` from a client, so a revoked keybox could look usable for a day.
- **A download replaces the copy only when it is a status list** (UTF-8 that `StatusList::parse`
  reads), so that an error page served with success never replaces a good copy. It is saved as
  `status.json` with the time in `State::status_list_fetched_at`.
- **A copy whose time lies in the future** (the clock stepped back) counts as fresh: a negative age
  made a minutes-old copy count as none.
- **When it cannot be downloaded, the copy is used, however old**, with a warning; it may miss later
  revocations, which only keeps keyboxes and keys. Without a copy, revocation is not checked, and the
  verdicts say so. The application of version 3.1 used a copy up to a week old and nothing older;
  the engine keeps one copy, and a stale copy is still a better judge than none.
- **Only `refresh` downloads it.** `state`, `repair`, `apply`, `install`, `inspect`, `keys` and the
  boot hook judge with the copy, so that reading the device never waits for the network.

## Scheduled refreshes

`refresh --if-due` refreshes when a refresh is due (`Engine::refresh_due_at`), and the engine alone
decides that, from the preferences and the last refresh in its state:

- nothing is due unless the device is set up and `refresh.hours` is not 0;
- a refresh is due at the last refresh plus the interval minus an eighth of it, so that WorkManager,
  which may run a periodic job anywhere in its last interval, never misses one by a few minutes and
  waits a whole interval more;
- after a refresh with problems, within `Engine::RETRY_AFTER_PROBLEMS` (an hour), when that is
  sooner;
- with no refresh recorded, at once.

Two callers ask, and whichever comes first refreshes; the other finds it not due:

- **the application's `RefreshWorker`**, a periodic job of WorkManager every interval, with the
  network constraint the user chose (see [application.md](application.md), "Background work");
- **the package watcher**, which needs no application. It waits at most until the next refresh is
  due and at most `SCHEDULE_CHECK` (an hour), then runs `refresh_if_due` in its own process; a
  refresh still due after it tried (another operation held the lock, or it failed before it was
  recorded) is tried again after `SCHEDULE_RETRY` (ten minutes). It refreshes only when
  `refresh.unmetered` is off: it cannot tell a metered network from another, and only the application
  (through WorkManager's constraint) can. Its problems are logged, not notified.

`--if-due` takes the lock of the operations without waiting and reports `busy` when another operation
holds it. Its result is `refreshed` with the report, `notDue` with `dueAt`, or `busy`. Without a
store it reports `notDue` and makes none: a scheduled run that comes right after uninstalling would
otherwise leave the lock file behind.

Set aside: the application deciding when a refresh is due, as up to version 3.1 (it kept
`lastRefreshAt`): the watcher could not refresh without it, and two deciders would refresh twice.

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

**The hook restores the device when the application is uninstalled.** `boot --package` looks the
package up in `/data/system/packages.list`, which the package manager rewrites as soon as a package
is installed or removed and which is readable before the framework starts. A list that cannot be
read counts as holding the package, so that the hook never gives up only because it could not look.
When the package is missing, `boot` applies nothing and starts `replay-integrity cleanup` as a
detached process (`Daemon::spawn`: a session of its own, no standard streams) and returns at once,
so that the root manager's boot stage is not held. `cleanup` waits until `sys.boot_completed`
(polling every two seconds, for at most an hour, `Engine::CLEANUP_TIMEOUT`), confirms with the
package manager that the application is gone (`Engine::is_uninstalled`; `packages.list` also leaves
out applications whose storage is not mounted yet), and runs `uninstall` (see "Uninstalling").
When the package manager cannot answer, or the application is there after all, nothing is removed.
`boot`, `watch` and `cleanup` refuse a value that is not a package name
(`Engine::require_package_name`): taking it for an application that is gone would uninstall for a
mistyped argument. Set aside: asking the package manager in `boot`, which does not run yet, and
scanning `/data/app` for `<package>-*`, which misses applications on adopted storage, not mounted at
that stage.

Version 3.1 only removed the hook and the copy of the engine when the application was gone, and left
the modules' configuration, the removed keys and the store as they were. The journal (below) made a
full restore possible; doing it without the application is the only way it happens at all when the
user uninstalls the application from the launcher or the system settings, because an application
receives nothing about its own removal.

`hook remove` removes every script of this engine (with the temporary files beside them), ends the
package watcher and removes the copy of the engine. `hook sync` installs or removes it as the
preferences say (`bootHook`, `watchPackages`), and records in the state whether it is left installed
(`hook_installed`); `refresh` and a change of either preference call it, so the application never
runs `hook install` or `hook remove` itself. Installing the hook writes the scripts that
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
  preference `watchPackages`, **Add new apps at once**) removes the service script and ends the
  watcher.
- **One runs at a time.** It holds a non-blocking exclusive `flock` on `watch.lock` and writes its
  process ID there; the kernel releases the lock when the process ends, however it ends. Whether a
  watcher runs is decided without touching the lock (`PackageWatcher::running`): the process ID in
  the file must name a process whose `/proc/<pid>/cmdline` is the store's copy of the engine (under
  its name or an earlier one) running `watch`, which tells a reused process ID apart. Probing the
  lock instead was set aside: a probe at the moment a watcher starts would make that watcher believe
  another one runs, and it would exit.
- **It ends** when the application is uninstalled, after it ran `uninstall` (see "Uninstalling"; a
  failure is logged, and the next boot tries again), and when its service script was removed.
  Uninstallation is read from `packages.list` and confirmed with the package manager, because while
  the system runs the list also leaves out applications whose storage is unmounted (an ejected
  adopted card); when the package manager cannot answer, nothing is removed.
- **It runs the scheduled refreshes** (see "Scheduled refreshes"): it waits for a change of the
  package list at most until a refresh is due, and at most `Engine::SCHEDULE_CHECK` (an hour), so
  that a change of the preferences is seen within that time.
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

## The journal

Every write the engine makes outside its store goes through `Journal` (`journal.rs`), which records
it in `journal.json` of the store, with a copy of the original in `backup/`, so that `uninstall` can
leave the device as it was before Replay Integrity was used:

- **What is recorded**: `keybox.xml`, `target.txt` and `security_patch.txt` (and
  `/data/adb/tricky_store/` when the engine created it), `custom.pif.prop` (also in a pending update
  of the module), the `disable` markers of conflicting modules, the scripts of the boot hook and the
  directories created for them, the files of persisted keys removed (`Journal::remove`), and the
  files of persisted keys the keystore deletes on the engine's request (`Journal::before_removal`,
  taken before the keystore is asked, because the keystore removes the file itself). A module
  installed with `module install` is recorded with a copy of its directory as it was, or as absent
  (`Journal::before_module`).
- **The first change of a path records its original**: a copy of the file with its permission bits
  (`Original::Kept`), or that it did not exist (`Original::Absent`). Later changes record only the
  SHA-256 of what the engine left there (`JournaledFile::left`; none after a removal).
- **It is recorded before the change is made**, and saved, so that a crash in between never leaves a
  change the journal does not know. As `left` then names a change that may not happen (a full
  disk, a write cut off), the record also keeps what the engine left before it
  (`JournaledFile::changing_from`) until the change is made; restoring takes the file as the
  engine's when it is either, so a change that did not happen never makes the engine's own earlier
  file look like someone else's (which would leave it in place after uninstalling). A key whose file
  cannot be copied first is kept, for a later repair.
- **A file written into a module waiting in `modules_update/<id>`** (the `disable` marker,
  `custom.pif.prop`) moves with it to `modules/<id>` at the next boot; once `modules_update/<id>` is
  gone, restoring looks for it there (`Journal::current_path`).
- **Directories** the engine created are recorded before they are created (`Journal::directories`),
  and only when they did not exist.
- **Only regular files are recorded**: a path that holds something else is refused, rather than
  backed up as something it is not.

Restoring (`Journal::restore_files`, `restore_modules`, `remove_directories`) goes newest first:

- **A file is restored only while it is still the engine's**: its SHA-256 is what the engine left
  (or it is still absent after the engine removed it). A file someone else changed since (another
  module, the user, the module's own scripts) is left as it is, with a warning in the log: putting
  the original back over their change would undo work that is not the engine's.
- **What a restored file gets**: its original bytes and permission bits, written with
  `Files::write_atomic`, or its removal when it did not exist. Owner, group and SELinux label are
  not recorded: the restored file is created by the engine, so it belongs to root and gets the label
  a new file gets in that directory, whatever the original had. The files the engine writes are its
  own configuration files under `/data/adb`, which the modules read as root; a file whose original
  owner or label mattered would come back without it.
- **A module the engine installed** is marked with `remove` for the root manager, which deletes it at
  the next boot; a pending update of it in `modules_update` is removed. A module that was installed
  before gets its earlier directory back the way a root manager installs an update: the copy is made
  beside the backups (`Journal::copy_tree`: owners, modes and SELinux labels kept, as the root
  manager's installer set them, both in the backup and in the copy; symbolic links copied as
  links), moved whole into `modules_update/<id>`, and the module is marked with `update`; the
  root manager puts it in place at the next boot. The running module is never changed, so an
  interrupted restore never leaves a half-copied module. Writing the copy over the running module
  directory was rejected for that reason: a failure in the middle broke the module until it was
  installed again.
- **Directories the engine created** are removed only while they are empty: another module may have
  put files there since.

Every change of the journal is read, changed and written under a lock of its own
(`journal.lock`, `Journal::lock`), together with the file write it records. The callers hold
different locks of the store (the hook and module commands only the lock of the operations, the
package watcher's rebuild of `target.txt` only the lock of `apply`), so without it two records made
at the same moment could lose one, and that file would not be restored by `uninstall`.

`uninstall` restores the modules only once every file is restored: their restoring takes effect
at the next boot whatever happens after, so on a failed uninstall it would pull TEESimulator-RS or
PlayIntegrityFork from under an installation that stays.

A failed `uninstall` starts the package watcher again (it is ended before anything is restored),
when the service script is still installed and the system runs, so that the next removal of the
application is still noticed.

### What the journal cannot restore

- **Keys of the device's keystore.** Deleting a stale key through keystore2 deletes the key of the
  device's TEE or StrongBox (KeyMint) under the same alias too (see [keys.md](keys.md)). The journal
  puts TEESimulator-RS's file back, but the hardware key is gone, and nothing can make it work
  again. The application's confirmations of **Remove** and **Uninstall** say so.
- **Changes of version 3.1 and earlier**, which kept no journal. The first change this version makes
  to a file records the file as it is then, that is, as version 3.1 left it, so uninstalling returns
  such a file to that state, not to the state before Replay Integrity was first installed; a file
  that only version 3.1 changed is not restored at all. Persisted keys that version 3.1 removed are
  gone. Guessing the earlier originals (the defaults of each module) was set aside: a guess could
  overwrite a configuration the user wrote before Replay Integrity.

Set aside: restoring from the modules' defaults instead of copies (the user's own configuration
before Replay Integrity would be lost), and restoring every recorded file whatever happened to it
since (another module's change would be undone).

## Uninstalling

`uninstall` (`engine/uninstall.rs`) leaves the device as it was before Replay Integrity was used, and
removes everything the engine keeps, in this order, under the lock of the operations and of `apply`:

1. The package watcher is ended (a failure is logged: without its script it ends by itself).
2. Every recorded file is restored, except the scripts of the boot hook, then every recorded module
   (see "The journal").
3. When something could not be restored, the command fails with every reason (`rejected`), and
   nothing else is removed: the store, with the journal and its copies, and the boot hook stay, so
   that the user can run it again, and the next boot, finding the application gone, does.
4. The boot hook is removed (its scripts and the copy of the engine), then the directories the
   engine created, while empty.
5. Once the system has started, the keystore daemon is restarted, so that it reads the restored
   files, which also ends the Play processes; a failure is logged, and the next boot reads them.
6. The store is removed. The log stops writing to its file first and keeps its lines for the report:
   a line written after the removal would create the store again.

A store that is already gone leaves only the boot hook to remove. Three paths lead here:

- **About → Uninstall** in the application, which then opens the system's uninstaller (see
  [application.md](application.md), "Uninstalling from the application");
- **the package watcher**, within seconds of the application's removal (see "The package watcher");
- **`cleanup`**, started by the boot hook at the next boot when the application is gone (see "The
  boot hook"), or by the cleanup script.

### The cleanup script

While the engine keeps a store, the device must be restored after the application is uninstalled,
also when the boot hook is not installed (before setup, or with "Repair at every boot" off).
Android runs nothing of an application when it is removed, so something of the engine's must
outlive it: `service.d/replay-integrity-cleanup.sh` (`BootHook::CLEANUP_FILE_NAME`), which runs the
store's copy of the engine with `cleanup` in the background at the `service` stage. `cleanup` waits
until the system has started, confirms with the package manager that the application is gone, and
uninstalls; while the application is installed it does nothing.

- **Installed after every command** (`Engine::ensure_cleanup`, called by the command line once the
  command ran, as root): when the store exists and neither the early script of the boot hook nor
  the cleanup script is installed. Many commands can make the store (`state` does not; a change of
  the preferences, a refresh, a hook command do), so one check after every command covers them all,
  including those added later. It does nothing while another operation holds the lock: that
  operation's own command checks when it ends.
- **The early script makes it unnecessary**, as `boot` restores the device at the next boot as
  well; installing the hook removes the cleanup script, and removing the hook brings it back at the
  end of the command.
- **It is recorded in the journal** like the hook, and `uninstall` removes it last, with the hook.
- **It is not the boot hook**: `BootHook::scripts` does not list it, and `BootHook::cleanup` tells
  whether it is installed, so "the hook is installed" keeps its meaning for the application.
- **A user who deletes it** gets it back after the next command: it exists so that nothing is left
  behind, and **Uninstall** is the way to remove everything.
- **It names the version of the engine** (`# Engine version …`). A script of another version is
  replaced, with the store's copy of the engine, after the next command of the new version: the
  copy that runs `cleanup` must read what the running version wrote. Until the new version runs a
  command, it has written nothing either.
- **The lock is checked after it is taken**: an `uninstall` that held it may have removed the store
  with the locked file in it (the file then has no links), and installing then would make the store
  again after the uninstall.
- **Not under a restricted root**: nothing could be installed, and every command would warn.
- **`uninstall` without a store** makes the store and takes the lock of the operations before it
  removes the scripts, so that `ensure_cleanup` cannot install one in between.

Rejected: removing what the engine keeps when the hook is turned off (the journal and its copies
are what restores the device; without them nothing could be restored), and installing the cleanup
only when the user turns the hook off (the store is made before setup too, by a change of the
preferences).

## Taking over version 3.1

Version 3.1 and earlier kept the settings as one JSON document under the key `values` of the
application's shared preferences. `migrate FILE` (`engine/migrate.rs`) takes over a copy of it
(`LegacySettings`, every field with the default that version gave it):

- **Nothing is taken over once `preferences.json` exists**: the preferences are newer than the
  document. The result says so (`migrated: false`), and the application deletes the document
  anyway.
- **The state first, then the preferences**, because the preferences mark the migration as done: a
  failure in between is repeated whole. The state takes `applied` as `set_up`, a pending restart,
  whether the hook was installed and the last refresh (its time in milliseconds becomes seconds),
  each only added to what the state already says.
- **Entries this version would refuse are left out** and reported (`leftOut`, and a warning in the
  log each): a package that is not a package name, an override of an unknown spoof flag, a keybox
  source that is not HTTPS; a fingerprint URL that is not HTTPS, a refresh interval that is not one
  of the choices and an expiry margin under the minimum are replaced by their defaults. One such
  entry would otherwise fail every apply and every boot.
- **A value that cannot be read is left out, not the document** (`LegacySettings::read`): version
  3.1 read its document leniently (`coerceInputValues`, putting its default in place of a value it
  could not read), so a document it accepted may hold a value of an enum this version does not
  know, or a `null`. Each field is read on its own; one that cannot be read keeps its default and
  is reported in `leftOut`, and a document that is no JSON object gives the defaults. Refusing the
  document instead was rejected: the application hands it over before every command, so one
  unreadable field would have stopped every operation for good after the update.
- **The forms of older documents are read as that version read them**: without `keyboxSources`, the
  single `keyboxUrl` and `extraKeyboxUrls` become sources (lenient only for the default mirror), and
  a document with no source at all gets the defaults; sources left exactly as the default of the
  versions before the mirror's list, in a document without `keyboxDefaults`, become the current
  defaults; a document without `playTargetMode` gives the Play stack its `targetMode` when that was
  not automatic, and `Generate` otherwise.

The application's side (writing the document to a file, running `migrate`, deleting the key) is in
[application.md](application.md), "Taking over version 3.1".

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
- **`state` reads every part on its own**: a part that cannot be read is logged and left empty, so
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
  changes (`hook remove` and `--no-watch` do stop it); until then it keeps `target.txt` current and
  still runs scheduled refreshes, and it ends at uninstall, hook removal or reboot.
- **The engine downloads as root** (user ID 0), so a firewall rule made for the application's user
  ID does not match its downloads.
- **A keystore daemon that does not come back within the restart timeout fails the whole `apply`**,
  although the configuration was already written, and `applied_at` is then not recorded.
- **`restart` ends the Play processes whenever it restarts the daemon**, also when the application's
  repair after boot restarts it because it removed stale keys (see
  [application.md](application.md)). The boot hook never restarts.
