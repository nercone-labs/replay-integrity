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
Expressive) and a Rust engine run as root. The engine does the work; the application is its
interface:

- **The engine** does everything that touches the device or the network: it keeps the user's
  preferences (`preferences.json`) and the state of the refreshes, downloads the keyboxes, the
  fingerprint and Google's certificate status list, parses DER, checks certificate chains against the
  Google trust anchors and the status list, judges keyboxes and persisted keys, writes the modules'
  configuration, repairs keys, decides when a scheduled refresh is due, records every change it makes
  outside its store (the journal) and undoes them when it is uninstalled. It is covered by tests and
  cannot be fooled by malformed input. Every operation is a command of its command line (clap),
  documented for users in [docs/cli.md](../docs/cli.md).
- **The application** shows what the engine reports, runs it for every operation and every change
  of the preferences, schedules the work that needs Android (WorkManager, the boot broadcast, the
  notifications) and copies the files the user chooses where the engine can read them. It keeps only
  its own choices (how it reaches root, whether it asked for permissions) and a cache of what its
  background work must know before it can reach the engine (see [application.md](application.md)).
  It has no network permission.

The engine is packaged as `libreplay-integrity.so` so that the package installer extracts it into
the native library directory, the one place an application may execute its own files from. The
application runs it through `su` or a Shizuku or Sui user service (see
[shared-code.md](shared-code.md)). The engine prints one JSON line; that line, the command line and
the files of the store are the contract between the two halves and stay compatible between
versions, because an update replaces the application while the store and the boot hook stay.

### Why the engine does everything

Up to version 3.1 the application kept the settings (one JSON document in its shared preferences),
did every download, cached the status list, read the lists of keyboxes and handed the engine files and
a settings file for each command. Three things made that split wrong:

- **Every operation of the application must be possible from a shell.** With the preferences and the
  downloads in the application, a refresh from a shell needed files that only the application could
  produce, and a shell could not change a setting the boot hook applies. The engine now keeps the
  preferences and downloads itself, so `refresh` needs nothing but the engine.
- **Work without the application.** The package watcher runs as root at every boot. Once the
  engine can download, it can run the scheduled refreshes too, while the application is stopped, frozen
  or kept from running by a battery manager (see [engine.md](engine.md), "Scheduled refreshes").
- **One implementation.** Kotlin and Rust held the same rules twice: the containers of a keybox, the
  lists of keyboxes, the sizes, the age of the status list, which settings to leave out before
  sending them, when a refresh restarts. Each pair had to agree, and drifted.

Set aside:

- **Keeping the downloads in the application and handing the engine files**, as before: a shell
  still could not refresh, and every rule of a download stayed in two languages.
- **Having the command line ask the application to download** (an intent or a binder call to a
  running application): it needs the application running, which a boot script or a frozen
  application cannot promise, and an interface between processes that is harder to secure than
  running the engine alone.
- **Keeping the settings in the application and passing them with `--settings`**, as before: the
  boot hook, the package watcher and a shell would each read a different copy, and two copies can
  disagree after a failure in between.

The cost is that reading or changing a preference needs root. Without a privilege, the screens show
what is missing and no settings (see [application.md](application.md)).

### The engine downloads, with BoringSSL

Until version 3.1 the engine performed no network access, and this note said why: reimplementing TLS
in the engine (as AlwaysStrong's `asfetch` does, with rustls) was a large dependency to audit, the
application already had working TLS, and keeping the network out made the engine's whole input
"bytes from a file", simple to reason about and to test. Moving every operation into the engine (see
above) made the first two reasons weaker than what they cost, and the third still holds where it
matters:

- **The engine's input is still bytes that it judges.** The download layer (`download.rs`) returns
  bytes and never decides anything from what a server says: the containers are removed with certainty
  (`container.rs`), a list of keyboxes only chooses which keyboxes to download (`keybox_index.rs`), a
  status list replaces the copy only when it parses, and every keybox and fingerprint goes through the
  same checks as a file the user chose. The parsers stay testable without a network.
- **The client is small and bounded** (`crates/https`): HTTP/1.1 GET only, one request per
  connection, `https` only (also for every redirect, at most five), status 200 only, one deadline over
  the whole fetch (two minutes, lookups and redirects included; a lookup runs on a thread that is
  abandoned at the deadline, because `getaddrinfo` takes no timeout), 20 seconds per connect and 30
  per read or write, a limit on every body chosen per request, bounded headers, refused ambiguous
  framing (`Content-Length` with `chunked`, a repeated `Content-Length`), and a body read until the
  connection ends accepted only after a TLS close_notify. No cookies, caching, proxies or content
  codings.
- **TLS comes from BoringSSL** (the `boring` crate): TLS 1.2 or later, ALPN `http/1.1`, SNI, the
  certificate verified against the trust store and the host name; verification cannot be turned off.
  BoringSSL was chosen over rustls and OpenSSL by the project's policy: it adopts new TLS features
  (ECH among them) early and has a good security record, and the platform's own TLS (Conscrypt) is
  built on it.
- **The trust store is Android's system store** (`TrustStore::android_system`): the certificates of
  `/apex/com.android.conscrypt/cacerts` where it exists (Android 14 and later, updated with the
  Conscrypt module), else `/system/etc/security/cacerts`, minus those the owner turned off
  (`/data/misc/user/0/cacerts-removed`), as the platform gives them to an application that targets
  Android 7 or later. Certificates the user added are not trusted: a CA installed to inspect traffic
  could otherwise intercept a keybox download. A store that cannot be read, or holds no certificate,
  is an error, never "trust everything".

Set aside: **rustls** and **OpenSSL** (the project's policy prefers BoringSSL, for the reasons
above); **the platform's TLS through the application** (the application would have to run, see
above); **trusting user-added CAs** as an application that opts in may (see above).

The engine now links BoringSSL, which makes the build need CMake and the NDK's clang (see
[build.md](build.md)). The application's `INTERNET` permission was removed; it keeps
`ACCESS_NETWORK_STATE` for the network constraints of its scheduled work.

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
| `archive` | ZIP archives (PKWARE APPNOTE), gzip members (RFC 1952) and raw DEFLATE (RFC 1951), read with a limit on what they produce (shared with TypeFace Droplet) |
| `https` | A small HTTPS client: HTTP/1.1 GET (RFC 9110, RFC 9112) over TLS from BoringSSL, verified against a system's trusted certificates, with limits on time and size |
| `replay-integrity` | The engine: preferences, store, journal, downloads, verdicts, persisted keys, the modules, the hook, the watcher, the command line |

The engine's `Engine` is split by concern under `src/engine/`:

| Module | Role |
| --- | --- |
| `mod.rs` | `Engine`, its constants, the clock, the status list, root and capabilities |
| `operations.rs` | The operations of the user: `refresh` (and `refresh --if-due`), `repair`, installing a chosen file, removing a key, changing the preferences, the operation lock |
| `keybox.rs` | `KeyboxPolicy`, `Declined`; reading, judging, installing and repairing the keybox |
| `fingerprint.rs` | Installing the fingerprint, writing `custom.pif.prop` and `security_patch.txt` |
| `targets.rs` | Building and writing `target.txt` for every user |
| `keys.rs` | Outdated and stale persisted keys and their removal |
| `apply.rs` | `apply`, `boot`, restarts |
| `hook.rs` | The boot hook, the package watcher and its scheduled refreshes |
| `migrate.rs` | Taking over the settings of version 3.1 (`LegacySettings`) |
| `uninstall.rs` | `uninstall` and `cleanup` |
| `modules.rs`, `status.rs` | Modules and conflicts; the status report |

Outside it: `store.rs` (the store and its `ApplyLock`), `preferences.rs` (`Preferences`, the
protections, merge patches), `config.rs` (the settings `apply` applies), `journal.rs` (what the engine
changed outside its store, and restoring it), `download.rs` (`Downloader`), `container.rs` (the
containers of a keybox), `keybox_index.rs` (lists of keyboxes), `verify.rs` (`Verifier`, `Clock`),
`persistent_keys.rs` and `data_input.rs` (TEESimulator-RS's key files, read as Java's
`DataInputStream` writes them), `fingerprint.rs`, `targets.rs`, `module.rs`, `root_manager.rs`,
`keystore_daemon.rs`, `watcher.rs`, `hook.rs`, `daemon.rs` (a detached process of the engine),
`files.rs`, `layout.rs`.

## The files on the device

Replay Integrity writes the configuration the modules read: `keybox.xml`, `target.txt` and
`security_patch.txt` under `/data/adb/tricky_store/`, and `custom.pif.prop` of PlayIntegrityFork
(also into a pending update of it in `modules_update`, which replaces the installed directory at the
next boot). Its own store is `/data/adb/replay-integrity/`:

| File | Content |
| --- | --- |
| `preferences.json` | Every choice of the user (`Preferences`), mode 0600 |
| `settings.json` | The settings applied last, which the boot hook and the watcher apply |
| `state.json` | Where the installed files came from and when; when it was applied and booted; whether the device is set up, a restart is pending, the hook installed; the last refresh; when the status list was downloaded |
| `status.json` | The certificate status list downloaded or applied last, with which every command that downloads nothing judges |
| `fingerprint.prop` | The fingerprint as downloaded, without the spoof flags |
| `previous-keybox.xml` | The keybox replaced last |
| `journal.json`, `backup/` | Every file outside the store the engine wrote or removed, and every module it installed, with copies of what they were before (see [engine.md](engine.md), "The journal") |
| `replay.log`, `replay.log.old` | The engine log |
| `operation.lock` | Held (`flock`) by every operation of the user, downloads included |
| `apply.lock` | Held by every command while it writes the modules' files or the state |
| `watch.lock` | Held by the package watcher, with its process ID |
| `replay-integrity` | The copy of the engine the boot hook and the watcher run |

The store is readable by root only (mode 0700); its files are 0600, the copy of the engine 0700, and
the copies of module directories in `backup/` keep the modes of the module's files.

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
  `module disable-conflicts` writes the `disable` marker on request only, because an application should not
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
- **Its TLS fetcher, `asfetch` with rustls.** The engine downloads too, but with BoringSSL and the
  system's trust store (see "The engine downloads, with BoringSSL").
