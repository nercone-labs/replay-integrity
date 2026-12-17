<img width="1920" src="https://raw.githubusercontent.com/nercone-dev/website/refs/heads/main/public/static/assets/images/projects/labs/replay-integrity/header.png" />

# Replay Integrity

An app that brings Play Integrity to `STRONG` on a rooted device, and keeps it there.

Replay Integrity drives two well-known modules rather than replacing them:

- **[TEESimulator-RS](https://github.com/Enginex0/TEESimulator-RS)** (`tricky_store`) simulates hardware key attestation from a keybox.
- **[PlayIntegrityFork](https://github.com/osm0sis/PlayIntegrityFork)** (`playintegrityfix`) spoofs the build of Google Play services.

A fresh `STRONG` setup tends to decay within days. Replay Integrity handles each cause:

- **The keybox is revoked or expires.** The keybox is checked against the Google trust anchors and
  the [certificate status list](https://developer.android.com/privacy-and-security/security-key-attestation#certificate_status),
  and replaced before it stops working, never by a worse one. Keyboxes with broken markup, as some
  mirrors serve them, are recovered and written again as well-formed files.
- **The Pixel build stops being accepted.** The fingerprint is refreshed, and the spoofed security
  patch kept in step with it.
- **Other scripts reset the spoof flags.** The flags are written again after every change and at
  every boot.
- **Per-app keys go stale.** TEESimulator-RS keeps each app's keys with the chain of the keybox in
  use when they were made. Replay Integrity finds the keys of an old keybox or security patch and
  removes them through the keystore, so the app makes them again. Removing a key loses what was set
  up with it (a card in Google Wallet, a passkey, a bank's enrolment), so by default only the Play
  Integrity key, which holds nothing of yours, is removed; the others are listed, each with
  **Remove**.

Every such trade between the safety of your data and how surely STRONG is reached is a setting,
and three protections set them all at once: **Maximum safety**, **Balanced** (the default) and
**Integrity first**. A boot hook repairs at every boot, a scheduled refresh keeps the inputs fresh,
and a package watcher adds newly installed apps to the attestation targets at once.

## Requirements

Android 13 or later, rooted with Magisk, KernelSU or APatch, with Zygisk for the build spoof, and a
way for the app to use root: `su`, Sui, or Shizuku started with root.

## Download

Get the APK from the [releases](https://github.com/nercone-labs/replay-integrity/releases).

## Documentation

- [Using Replay Integrity](docs/usage.md): requirements, first run, every screen, the settings and
  what each one trades away, background work, where the files are, uninstalling and
  troubleshooting.
- [Developer notes](.docs/README.md): how it works and why it is built the way it is.

## How it is built

Like [TypeFace Droplet](https://github.com/nercone-labs/typeface-droplet), the app is a small Kotlin
interface (Jetpack Compose, Material 3 Expressive) and a Rust engine that does the trust-critical
work as root:

- `crates/der` — an ASN.1 DER reader (X.690).
- `crates/x509` — X.509 certificates, keys and PEM (RFC 5280, RFC 7468).
- `crates/attestation` — the Android key-attestation extension, the Google trust anchors, the certificate status list, and chain checks.
- `crates/keybox` — the attestation keybox XML format.
- `crates/prop` — `key=value` property files that keep their comments and order.
- `crates/android` — Android system interfaces (shared with TypeFace Droplet).
- `crates/replay-integrity` — the engine.

The app downloads the keybox, the fingerprint and the status list over ordinary TLS and hands the
bytes to the engine, which parses, checks and installs them. The engine performs no network access.

```sh
cargo test --workspace
./gradlew :app:assembleDebug -Pengine.abis=arm64-v8a
```

## Credits

Replay Integrity stands on the work of [TEESimulator-RS](https://github.com/Enginex0/TEESimulator-RS) (Enginex0, JingMatrix), [PlayIntegrityFork](https://github.com/osm0sis/PlayIntegrityFork) (osm0sis, chiteroman) and the keybox and fingerprint sources that the [AlwaysStrong](https://gitlab.com/Evokerr/AlwaysStrong) module uses (Evokerr), and works with [Shizuku](https://github.com/RikkaApps/Shizuku) and Sui (RikkaApps).

## License

MIT; see [LICENSE](LICENSE).
