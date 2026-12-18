# Architecture

## The problem: a STRONG verdict that decays

A rooted device reaches the Play Integrity STRONG verdict with two modules working together:

- a keystore simulator (TEESimulator-RS, module `tricky_store`) that builds hardware key
  attestation certificate chains from an attestation **keybox**, so that an application that
  verifies key attestation sees a legitimate TEE; and
- a build spoof (PlayIntegrityFork, module `playintegrityfix`) that makes Google Play services
  report a Pixel build.

Both are known and maintained. What was not solved, and what Replay Integrity exists for, is that
the verdict reached this way decays over days. The AlwaysStrong module, which bundles the same two
halves, shows exactly this: STRONG for about two days, then DEVICE, then BASIC, and the only
reliable cure its users have is to remove and reinstall the module. That last fact is the clue to
the real cause. There are four causes:

1. **The keybox is revoked or expires.** Google publishes a certificate status list
   (`https://android.googleapis.com/attestation/status`) and adds leaked keyboxes to it, usually
   within days. A keybox also has a validity period. Either ends a keybox while nothing on the
   device changes. See [keyboxes.md](keyboxes.md).
2. **The spoofed Pixel build stops being accepted.** Canary fingerprints are short-lived, and Google
   cross-checks the claimed first API level against the device's real launch release.
3. **The modules' own refresh scripts reset the spoof flags.** PlayIntegrityFork's `autopif`
   rewrites `custom.pif.prop` with a default set of flags (`spoofProvider=1`,
   `spoofVendingFinger=0`) that does not reach STRONG; the right flags must be applied again after
   every such run.
4. **Stale per-application keys — the reinstall clue.** TEESimulator-RS keeps the keys it
   generates per application, each with the chain it attested the key with, under
   `/data/adb/tricky_store/persistent_keys/`. When the keybox changes, those chains are not
   regenerated, so once the old keybox is revoked or expires the application's attestation fails
   although a valid keybox is installed. Uninstalling the module wipes `persistent_keys/`, which is
   why a reinstall "fixes" it. See [keys.md](keys.md).

Causes 1 to 3 are refresh problems, solved by fetching fresh inputs and applying settings again.
Cause 4 is a repair problem that no refresh fixes. Replay Integrity refreshes on a schedule and
repairs at every boot (through the root manager's boot scripts) and after every refresh.

## An application and an engine

Like TypeFace Droplet, Replay Integrity is a small Kotlin application (Jetpack Compose, Material 3
Expressive) and a Rust engine run as root:

- **The engine** makes every trust decision: it parses DER, checks certificate chains against the
  Google trust anchors and the status list, judges keyboxes and persisted keys, writes the modules'
  configuration and repairs keys. It is covered by tests and cannot be fooled by malformed input.
- **The application** does the network and the screen. It downloads the keybox, the fingerprint
  and the status list over the platform's TLS and hands the bytes to the engine as files.

The engine is packaged as `libreplay-integrity.so` so that the package installer extracts it into
the native library directory, the one place an application may execute its own files from. The
application runs it through `su` or a Shizuku or Sui user service (see
[shared-code.md](shared-code.md)). The engine prints one JSON line; that line, the command line, the
files of the store and `settings.json` are the contract between the two halves and stay compatible
between versions, because an update replaces the application while the store and the boot hook stay.

### The engine performs no network access

Reimplementing TLS in the engine (as AlwaysStrong's `asfetch` does, with rustls) was rejected: it
is a large dependency to audit, the application already has working TLS, and keeping the network
out of the engine makes its whole input "bytes from a file", which is simple to reason about and to
test. The engine never makes a trust decision from unchecked input.

### The modules are driven, not replaced

Replay Integrity installs TEESimulator-RS and PlayIntegrityFork through the root manager's own
installer (`magisk --install-module`, `ksud module install`, `apd module install`) and writes their
configuration files, but does not fork or bundle them, so that their upstreams stay authoritative
and a module update is an ordinary module update.

## The crates

Every crate is a library of its own, usable outside this application, and states its contract in
its `lib.rs`:

| Crate | What it is |
| --- | --- |
| `der` | An ASN.1 DER reader (X.690): definite lengths and the shortest encodings only |
| `x509` | X.509 certificates (RFC 5280), keys (PKCS#1, SEC1, PKCS#8, SPKI) and PEM (RFC 7468), parsed but not verified |
| `cbor` | A CBOR decoder (RFC 8949) |
| `attestation` | The Android key attestation extension, the provisioning information extension, the Google trust anchors, the status list, chain checks |
| `keybox` | The keybox XML format: strict parsing, recovery from broken markup, rendering |
| `prop` | `key=value` property files that keep their comments and order |
| `android` | Android system interfaces (shared with TypeFace Droplet) |
| `replay-integrity` | The engine: settings, store, verdicts, persisted keys, the modules, the hook, the watcher, the command line |

The engine's `Engine` is split by concern under `src/engine/`:

| Module | Role |
| --- | --- |
| `mod.rs` | `Engine`, its constants and settings, the clock, the status list, root and capabilities |
| `keybox.rs` | `KeyboxPolicy`, `Declined`; reading, judging, installing and repairing the keybox |
| `fingerprint.rs` | Installing the fingerprint, writing `custom.pif.prop` and `security_patch.txt` |
| `targets.rs` | Building and writing `target.txt` for every user |
| `keys.rs` | Outdated and stale persisted keys and their removal |
| `apply.rs` | `apply`, `boot`, restarts |
| `hook.rs` | The boot hook and the package watcher |
| `modules.rs`, `status.rs` | Modules and conflicts; the status report |

Outside it: `store.rs` (the store and its `ApplyLock`), `verify.rs` (`Verifier`, `Clock`),
`persistent_keys.rs` and `data_input.rs` (TEESimulator-RS's key files, read as Java's
`DataInputStream` writes them), `fingerprint.rs`, `targets.rs`, `module.rs`, `root_manager.rs`,
`keystore_daemon.rs`, `watcher.rs`, `hook.rs`, `files.rs`, `layout.rs`, `config.rs` (the settings).

## The files on the device

Replay Integrity writes the configuration the modules read: `keybox.xml`, `target.txt` and
`security_patch.txt` under `/data/adb/tricky_store/`, and `custom.pif.prop` of PlayIntegrityFork
(also into a pending update of it in `modules_update`, which replaces the installed directory at the
next boot). Its own store is `/data/adb/replay-integrity/`:

| File | Content |
| --- | --- |
| `state.json` | Where the installed files came from and when; when it was applied and booted |
| `settings.json` | The settings applied last, which the boot hook and the watcher apply |
| `status.json` | The certificate status list applied last, with which the boot hook judges keys |
| `fingerprint.prop` | The fingerprint as downloaded, without the spoof flags |
| `previous-keybox.xml` | The keybox replaced last |
| `replay.log`, `replay.log.old` | The engine log |
| `apply.lock` | Held (`flock`) by every command that writes the modules' files |
| `watch.lock` | Held by the package watcher, with its process ID |
| `replay-integrity` | The copy of the engine the boot hook and the watcher run |

The boot hook is `replay-integrity.sh` in `/data/adb/post-fs-data.d` (Magisk) or
`/data/adb/post-mount.d` (KernelSU, APatch), and, for the package watcher, in `/data/adb/service.d`.

## Names of the engine

The core crate had a short name (`replay`), also the name of the executable, of the library the
application packages (`libreplay.so`) and of the copy the boot hook runs. Every one now bears the
full name: `replay-integrity` (the library `replay_integrity`), `libreplay-integrity.so` (a hyphen is
allowed: `isFilenameSafe` of `frameworks/base/libs/androidfw/ApkParsing.cpp` accepts it) and the copy
in the store. The names of the data in the store were kept, so an update loses nothing. Installing
the hook writes the scripts that name the new copy first and only then removes the earlier copy
(`LEGACY_EXECUTABLES`), so no script names a missing file; a watcher that an earlier version started
is recognised by either name and ended (`PackageWatcher::is_watcher`).

## What was taken from AlwaysStrong, and what was not

AlwaysStrong was reviewed for behaviour that keeps the verdict and that Replay Integrity lacked.
Taken over, each reshaped to fit the engine:

- **The package watcher** (its `aswatcher`): a newly installed application becomes a target within
  seconds, not at the next refresh. See [engine.md](engine.md).
- **Disabling conflicting modules.** AlwaysStrong marks them for removal at every boot; here
  `disable-conflicts` writes the `disable` marker on request only, because an application should not
  change other modules without the user, and disables rather than removes, so the user can undo it
  in the root manager. The marker goes into a pending update in `modules_update` too. A module that
  holds a component's ID but is not the supported module (`Flavor::Other`) is not disabled: that
  would leave no module in that place.
- **`custom.pif.json` import.** The engine converts PlayIntegrityFork's JSON format to the prop
  format in the order of the entries (a small visitor rather than serde_json's `preserve_order`
  feature). A key with the `//` prefix becomes a `#` line. A key or value that could not be written
  back as one `key=value` line rejects the whole file.
- **Writing only what changed.** TEESimulator-RS reloads `target.txt` and `security_patch.txt`, and
  drops its patched chains on a keybox write, whenever it sees one (`FileObserver`). Every file is
  written only when its contents differ (`Files::write_if_changed`).
- Generate mode for the Play stack, EC-only keyboxes counting as STRONG-capable, and reading the
  mirror's broken markup (see [keyboxes.md](keyboxes.md)). On the last point the engine goes further
  than AlwaysStrong, which copies the mirror's bytes as they are: it writes a well-formed keybox of
  checked keys and never replaces a working keybox with a worse one.

Left out on purpose:

- **Global property spoofing** (`resetprop` of verified-boot, build-type and warranty properties,
  `prop_unify.sh`). PlayIntegrityFork does these itself; repeating them would fight the module, and a
  global spoof leaks the Pixel identity to every process.
- **DenyList entries, hiding recovery folders, log cleaning, the VBMeta digest.** These hide root from
  applications, a separate concern whose safe settings depend on the hider in use; doing them silently
  would surprise users.
- **A watchdog for the keystore daemon.** TEESimulator-RS's `supervisor` already restarts it; a second
  one would race it.
- **Its own TLS fetcher** (see above).
