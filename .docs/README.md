# Replay Integrity — developer notes

These notes record what Replay Integrity does, why each part is shaped the way it is, and the
options that were considered and set aside. They are written for anyone who changes the code,
human or not. The user's guide is [`docs/usage.md`](../docs/usage.md); every crate's `lib.rs`
states the contract of that crate.

| Note | What it covers |
| --- | --- |
| [architecture.md](architecture.md) | The problem it solves, the split into an application and an engine, the crates, the files on the device, what was taken from AlwaysStrong |
| [keys.md](keys.md) | Persisted keys: why they go stale, how they are removed, the device's own keys, the security patch, the settings that trade safety against integrity |
| [keyboxes.md](keyboxes.md) | Keyboxes as mirrors serve them, how one is judged, recovered, chosen among several, installed and repaired, and the parsing crates |
| [engine.md](engine.md) | The boot hook, the package watcher, locking, restarts, other users, how failures are handled |
| [application.md](application.md) | The screens, the settings, downloads, the licensing gate, background work |
| [shared-code.md](shared-code.md) | The code shared with TypeFace Droplet and how the copies are kept equal |
| [build.md](build.md) | The build, dependencies, continuous integration and releases |

Two rules hold throughout:

- **The user's data comes first.** A key is removed, a keybox replaced, a process ended only when a
  setting allows it, and every such trade is a setting with a safe default.
- **A behaviour these notes describe as a fix was made after a failure** on a device or in a
  review. Change it only with a reason that covers the failure it fixed.
