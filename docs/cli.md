# The command line

Everything the app does is done by its engine, and every operation of the app can be run from a
root shell as well: a refresh, a repair, a change of the preferences, uninstalling. The engine is
the native library of the app, and a copy of it lives in the store once the boot hook was installed:

```sh
su
E=/data/adb/replay-integrity/replay-integrity
# Or the app's own copy (the path changes with every update of the app; arm64 on most devices):
E=$(dirname "$(pm path dev.nercone.replayintegrity | head -n 1 | cut -d: -f2)")/lib/arm64/libreplay-integrity.so
$E --help
```

From a shell that is not root, run each command through `su -c`:

```sh
su -c '/data/adb/replay-integrity/replay-integrity state'
```

Every command and subcommand has `--help`.

## Output

Every command prints one line of JSON and exits with 0 when it succeeded, 1 when it failed:

```json
{"ok": true, "result": {...}, "log": [{"time": ..., "level": "info", "message": "..."}]}
{"ok": false, "error": {"kind": "refused", "message": "..."}, "log": [...]}
```

`log` is what the engine logged while it ran (`info`, `warning` or `error`); the same lines go to
`/data/adb/replay-integrity/replay.log`. The `kind` of an error is one of:

| Kind | Meaning |
| --- | --- |
| `usage` | The command line could not be parsed |
| `refused` | The engine refuses to act now: not root, a path that is not absolute, no root manager, a download that served nothing usable, ... |
| `restricted` | The engine runs as root, but the root manager took the capabilities of root away (Magisk's "Restrict" policy) |
| `rejected` | An input was read but is not acceptable (a keybox, a fingerprint, preferences, a patch); the reasons are listed |
| `network` | A download failed: what was downloaded, and why |
| `keybox`, `attestation` | A keybox or a certificate could not be read |
| `io` | A file operation failed |
| `command` | A program the engine ran failed (the package manager, the root manager's module installer, ...) |

A command line that cannot be parsed prints the usage to standard error, the error (of kind
`usage`) as JSON to standard output, and exits with 2. `--help` exits with 0.

## Options of every command

| Option | Default | Meaning |
| --- | --- | --- |
| `--root DIR` | `/` | The base directory under which every path of the device is taken (an absolute path); only tests change it |
| `--package NAME` | `dev.nercone.replayintegrity` | The app the engine belongs to: the boot hook and the package watcher restore the device once it is uninstalled |

They may stand before or after the command.

## Root

Commands that change the system check first that the engine runs as root (user ID 0) with the
capabilities it uses (`DAC_READ_SEARCH`, `KILL`, `SYS_PTRACE`), and fail with `refused` or
`restricted` otherwise. `state`, `inspect`, `version`, `preferences show` and `keys list` do not
check; they still need root to read the store and the modules' files, except `version` and
`inspect` of a file you can read.

## Commands

### The device

| Command | What it does | Result |
| --- | --- | --- |
| `state` (also `status`) `[--status FILE]` | Everything the app shows: the modules, the root managers, Zygisk, conflicts, the keybox with every key, the fingerprint, the spoof flags, the security patch, the targets, the persisted keys and the outdated ones, the keystore daemon, the boot hook, the preferences, the settings applied last, whether changes are pending, the last refresh and when the next one is due, the missing capabilities, and whether every piece for STRONG is there (`strongReady`). It changes nothing and downloads nothing. With `--status`, keys are judged with that copy of Google's certificate status list instead of the one the engine keeps | The state |
| `refresh` | Downloads the keyboxes of every source and the fingerprint (each unless you keep your own), with Google's certificate status list when the copy kept is older than an hour; installs the best keybox as the preferences allow; applies the preferences; sets the device up; installs or removes the boot hook as the preferences say. A download that fails is a problem of the report, not a failure: the installed files stay and the rest still runs | `keybox`, `fingerprint`, `apply`, `hook`, `problems` |
| `refresh --if-due` | The same, only when a scheduled refresh is due (see "Scheduled refreshes" in [usage.md](usage.md)), and not while another command runs: it does not wait | `{"outcome": "refreshed", "report": ...}`, `{"outcome": "notDue", "dueAt": ...}` or `{"outcome": "busy"}` |
| `repair [--restart]` | Applies the preferences again without downloading anything. With `--restart`, the keystore daemon and the Play processes are restarted afterwards; without it, only when stale keys were removed and the preferences allow restarts | `install` (none), `apply`, `restarted` |
| `apply [--no-restart]` | Applies the settings of the preferences and restarts the keystore daemon and the Play processes; with `--no-restart`, the change takes effect when they next start | What was applied: targets, spoof flags, security patch, keys removed and kept |
| `restart` | Restarts the keystore daemon and ends Play services' DroidGuard process and the Play Store (and every background app, when the settings say so) | `restarted`: whether the daemon ran and was restarted |
| `targets` | The list `target.txt` would hold with the installed apps and the target settings of the preferences. It changes nothing: `apply` (or `refresh`, `repair`) writes `target.txt` | The target list |

### Keyboxes and fingerprints

| Command | What it does | Result |
| --- | --- | --- |
| `inspect keybox FILE [--lenient] [--status FILE]` | Checks a keybox without installing it. `--lenient` recovers the keys from broken markup; `--status` judges with that copy of the status list instead of the one the engine keeps | The verdict, with every key |
| `inspect fingerprint FILE` | Checks a `custom.pif.prop` or `custom.pif.json` without installing it | The fingerprint and its problems |
| `install keybox FILE` | Installs a keybox (read strictly), turns its automatic refresh off so that the next refresh does not replace it, and applies | `install`, `apply`, `restarted` |
| `install fingerprint FILE` | The same for a fingerprint | `install`, `apply`, `restarted` |

The app refuses a chosen file larger than 1 MiB before it reaches the engine; these commands read
the file whole, whatever its size.

### Persisted keys

| Command | What it does | Result |
| --- | --- | --- |
| `keys list` | The outdated persisted keys of TEESimulator-RS, judged with the key removal settings of the preferences, each with whether the next repair removes it | The keys |
| `keys remove --uid UID --alias ALIAS` | Removes an outdated key that the settings keep, as a repair would, then restarts when the preferences allow restarts. What was enrolled with it is lost; uninstalling puts the key's file back, but a key the device's secure hardware deleted does not work again | `removed`, `kept` |

### Modules

| Command | What it does | Result |
| --- | --- | --- |
| `module install keystore ZIP` | Installs TEESimulator-RS from a module zip with the root manager; it starts after a reboot | `output`: what the root manager printed |
| `module install integrity ZIP` | The same for PlayIntegrityFork | `output` |
| `module disable-conflicts` | Disables the modules that conflict with them, from the next boot; they can be enabled again in the root manager | The modules, as they are afterwards |

### Preferences

The preferences are what you chose in the app's settings; the engine keeps them in
`/data/adb/replay-integrity/preferences.json`. A preference is named by the names of its fields in
`preferences show`, joined by dots: `refresh.hours`, `keybox.automatic`, `settings.targetScope`. A
value is JSON, or a word, which is taken as a JSON string.

| Command | What it does |
| --- | --- |
| `preferences show` | Prints the preferences and the protection they match (none when adjusted) |
| `preferences set PATH VALUE` | Sets one preference |
| `preferences add PATH VALUE` | Adds a value to a list, unless it holds it already |
| `preferences remove PATH VALUE` | Removes a value from a list; it is an error when the list does not hold it |
| `preferences merge PATCH` | Changes several preferences at once by a JSON merge patch (RFC 7396): the members it names are set, `null` returns a member to its default, and every other preference stays as it is |
| `preferences protection safety\|balanced\|integrity` | Sets every preference of a protection (see "Protection" in [usage.md](usage.md)) |
| `preferences import FILE` | Replaces the preferences with those of a file, in the form `preferences show` prints them |
| `preferences reset` | Returns to the default preferences |

Every command but `show` returns `preferences`, `protection`, `pending` (whether the settings now
differ from those applied last) and `hook`. Preferences the engine would not accept (a source that
is not HTTPS, a refresh interval that is not 0, 3, 6, 12 or 24 hours, an expiry margin under 24
hours, a package name that is not one, an unknown spoof flag) are refused, and nothing changes.

A change of the settings takes effect at the next apply (`repair`, `apply`, `refresh`). A change of
`bootHook` or `watchPackages` installs or removes the boot hook at once on a device that is set up
or has the hook; elsewhere the first refresh does.

### The boot hook

| Command | What it does | Result |
| --- | --- | --- |
| `hook install [--no-watch]` | Copies the engine into the store and installs the boot scripts for every installed root manager, with the package watcher unless `--no-watch` | The hook: root managers, scripts, whether it watches, the watcher's process ID |
| `hook remove` | Removes the boot scripts, ends the package watcher and removes the copy of the engine | The hook |
| `hook sync` | Installs or removes the hook as the preferences (`bootHook`, `watchPackages`) say | The hook |

`refresh`, and a change of `bootHook` or `watchPackages`, keep the hook as the preferences say, so
the next of them undoes a `hook install` or `hook remove` that the preferences do not ask for.

### Other

| Command | What it does | Result |
| --- | --- | --- |
| `migrate FILE` | Takes over the settings of the app of version 3.1 or earlier, from a copy of its settings document; nothing is taken over once the engine has preferences. The app runs it by itself after an update | `migrated`, `leftOut`: entries this version does not accept |
| `uninstall` | Leaves the device as it was before Replay Integrity was used and removes the store, the boot hook and the package watcher (see "Uninstalling" in [usage.md](usage.md)). The app is not removed | `restarted`: whether the keystore daemon was restarted to read the restored files |
| `version` | The version of the engine | `version` |

The commands that the boot scripts and the engine run by themselves (`boot`, `watch`, `cleanup`) are
not listed in `--help`.

## Examples

```sh
$E state
$E refresh
$E preferences set refresh.hours 12
$E preferences merge '{"refresh": {"hours": 24, "unmetered": true}}'
$E preferences add settings.excludedPackages com.example.bank
$E preferences protection integrity
$E repair --restart
$E inspect keybox /sdcard/Download/keybox.xml
$E install keybox /sdcard/Download/keybox.xml
$E preferences set keybox.automatic true   # downloaded keyboxes again
```
