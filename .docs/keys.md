# Persisted keys

TEESimulator-RS keeps the keys it generates for each application, each with the certificate chain
it attested the key with, in `/data/adb/tricky_store/persistent_keys/` (one file per key, written as
Java's `DataOutputStream` writes; read by `PersistedKey` with `DataInput`). This note is about when
such a key is outdated, when it is removed and how.

## When a key is outdated

`Engine::outdated_keys` reports every persisted key that is outdated (`OutdatedKey`), with its
category, its packages, why it is outdated (`OutdatedReason`) and whether a repair removes it:

- **`OldSigner`**: its chain was signed by a key that is not in the installed keybox. When the keybox
  changes, TEESimulator-RS does not re-sign the chains it keeps, so the application keeps receiving a
  chain of the old keybox, which fails once that keybox is revoked or expires (cause 4 of
  [architecture.md](architecture.md)).
- **`OldPatch`**: the key of the Play Integrity API attests another security patch than the one
  configured (below).

### The security patch

TEESimulator-RS writes the patch levels in use at generation into the attestation extension of
every key it generates (`osPatchLevel` as `YYYYMM`, `vendorPatchLevel` and `bootPatchLevel` as
`YYYYMMDD`) and keeps that certificate with the key. When `security_patch.txt` changes, it only
reloads the configuration. A key made before the change keeps attesting the previous patch, while
the fingerprint written with the new patch makes Google Play services claim the new one. AlwaysStrong
stopped reaching STRONG on the day of a monthly patch on a Pixel 9a spoofing a Pixel 6a, and a
reinstall (whose `uninstall.sh` deletes `persistent_keys/`) brought it back; this explanation comes
from the source of both and was not reproduced on that device.

So the key of the Play Integrity API (`KeyCategory::Integrity`) is also outdated when its attested
OS, vendor or boot patch level differs from the configured patch. That key is one whose alias is in
`KeyCategory::INTEGRITY_ALIASES` (today `integrity.api.key.alias`, the Play Store's key) and whose
packages, from its `attestationApplicationId` or from the package list by its user, include a
package of the Play stack. The configured patch is read back from `security_patch.txt` with
`KeystoreConfig::security_patch_of`, the inverse of what the engine writes. `apply` writes the patch
of the installed fingerprint before it looks for outdated keys, so a refresh that brings a new patch
removes the key in the same run, and the Play Store makes it again.

- **The integrity key only.** Google Play services holds other device-bound keys (tap-and-pay tokens,
  passkeys, Find Hub); if they carry an attestation extension, comparing their patch would delete them
  every month. A genuine device keeps the generation-time patch in a key's certificate after an update
  too, so an older patch alone is no fault. Another alias is added once it is seen to serve Play
  Integrity.
- **Alias and package together**, because another application may use the same alias. An alias not
  read exactly (`PersistedKey::alias_exact`: the file holds modified UTF-8 that is not UTF-8) is not
  compared.
- **Only the form this engine writes is judged.** TEESimulator-RS also reads a single date, `all=`,
  `prop`, `device_default`, `no`, keywords and per-package sections, and resolves some from the
  device; any other contents leave the patch out of the judgement.
- **A level the certificate does not report, or a certificate that cannot be read, is not compared.**

Set aside: deleting `persistent_keys/` when the patch changes (every application's keys, enrolments
included), comparing the patch for every key, and changing TEESimulator-RS to re-sign its chains (a
change to the module, not to its configuration).

## Which outdated keys a repair removes

A user asked whether a keybox update, or the refresh after a monthly patch, resets NFC payments.
After a monthly patch it did not (only the integrity key was compared by patch); after a keybox
change it very likely did: every persisted key with a chain of another keybox was deleted, whatever
the application, and Google Wallet's tokens, passkeys and Find Hub keys live in Play services, whose
keys TEESimulator-RS generates. The mirror replaced its keybox every few days, and the keybox
policy of the time installed one whenever it ranked at least as high, so every few days every key was
outdated. And the removal did not ask whether the old chain had stopped working: a key on a keybox
that is merely replaced keeps passing attestation until that keybox is revoked or expires. (That it
reset payments was not reproduced on a device; it follows from the code and from where Wallet keeps
its tokens.)

So every choice that trades the user's data against how surely and quickly STRONG is reached is a
setting (`KeyRemovalSettings`), by `KeyCategory`: the integrity key, the other keys of the Play
stack, and every other application's keys. Each is:

- `Never`;
- `WhenUnusable`: the old chain is known to fail (`PersistedKey::signer_problems` reports a problem
  of the certificates after the key's own, which are those of the keybox key that signed it);
- `WhenReplaced`: as soon as the keybox changes.

Defaults: `WhenReplaced` for the integrity key (it holds nothing of the user's, the Play Store makes
it again, and a key on an old chain fails Play Integrity), `Never` for the others. A key whose
packages cannot be told counts as another application's, the most careful category.
`integrity_patch` keeps the security-patch rule switchable. Other keys of the Play stack are kept by
default because Play Integrity attests a key made for the request with a fresh challenge; that no
other key of Play services is reused with an old chain the way the integrity key is was not
established on a device, and the `INTEGRITY` protection removes them if it is.

- **A wrong clock does not make a key unusable.** Early in a boot the clock of many devices is
  behind, and the chain of an old keybox read as "not valid yet", which `WhenUnusable` removed. A
  certificate of such a chain that is not valid yet means the clock is behind, because the chain was
  valid when the key was made: the validity periods then tell nothing, and only the other problems
  count (`PersistedKey::is_unusable`).
- **The status list for the boot hook.** `WhenUnusable` needs revocation, and the boot hook runs
  without the network. `apply` saves the list a refresh downloaded (`Store::status_list`) when it
  parses; every other run judges with that copy. A copy misses later revocations, which only keeps
  keys.
- **Kept keys stay visible and removable.** `ApplyReport::outdated_keys_kept` counts them, and
  `keys remove --uid --alias` (`Engine::remove_key_now`, then `Engine::remove_key`) removes one the
  settings keep, through the keystore as a repair would, under the lock of the operations and of
  `apply`; it refuses a key that is not outdated. The file is copied to the journal first, but the
  key of the device's secure hardware under the same alias is not restored with it (see
  [engine.md](engine.md), "The journal").

These settings are grouped, with the keybox policy, the targets and the restarts, into three
protections; see [application.md](application.md), "The protections".

## Removing a key: the device's own key under its alias

### What was seen

On a Pixel whose bootloader is locked with a custom AVB key (verified boot state `SelfSigned`), Play
Integrity reached STRONG on 2026-11-06, yet RCS in Google Messages started working only a week later,
right after a reboot. keystore2's database showed a key of the Play Store,
`integrity.api.key.alias`, made by the device's TEE 26 seconds before Replay Integrity was installed
and attested with `verifiedBootState = SelfSigned`; Replay Integrity's log showed that it removed a
stale persisted key of the Play Store under that alias twice that day; and nine keys of Play services
were made by the TEE before TEESimulator-RS was installed. That this kept RCS from working was not
established; the mechanism below was established from the source of TEESimulator-RS v6.0.1 and is a
defect whatever caused the delay.

### Why removing the file is not enough

TEESimulator-RS answers `getKeyEntry` for an alias with its own key when it has one. When it has
none, the call goes on to keystore2, and the reply is patched only in the `Auto` and `Patch` modes.
For a `Generate` target, the default of the Play stack, a key the device's TEE made is returned
unpatched, with the device's own root of trust. Such a device key exists whenever the application
made the key while TEESimulator-RS did not generate its keys. As long as TEESimulator-RS has a key
under the alias, it hides the device key; removing the persisted file takes the hiding key away, and
the application finds the device key and uses it. The repair turned "attested by an old keybox" into
"attested as an unlocked device".

### What the engine does

Each stale key is deleted through keystore2 itself, with `keystore_cli_v2 delete --name=<alias>` run
as the application that owns it (`DeviceKeystore` of `crates/android`): keystore2 names an
application's key by the calling user and the alias, so the client must run as that user. The engine
is root, sets the user and the group (an application's group has the number of its user, as zygote
sets it), and the supplementary groups are cleared. The deletion is repeated until the client exits
with `KEY_NOT_FOUND` (7), at most `Engine::stale_key_deletions` times (4 by default): TEESimulator-RS
answers the first for its own key (and deletes the file), keystore2 the next one for a device key.
When the daemon does not run, as at the boot hook, keystore2 answers them all (it starts at
`late-fs`, before the hook). The engine then removes the file if it is still there. Both answers were
checked on a device (TEESimulator-RS v6.0.1, Android 17).

The keystore is asked only when all of these hold; otherwise **the file alone is removed**, with a
warning:

- **TEESimulator-RS is active**: the supported module (`Flavor::Supported`), installed and active
  (`Engine::unhidden_reason`). When it is not installed, is disabled or being removed, waits in
  `modules_update`, or another module holds its ID, a device key under the alias is the application's
  own key, in use, and the file is inert. A module disabled since the last boot still runs until the
  next one; it is taken as not active, which only gives up the deletion.
- **The package is a target** (`target.txt` names one of the key's packages). For a non-target,
  TEESimulator-RS passes the deletion to keystore2, which would delete the application's own key. A
  `target.txt` that cannot be read counts as no target.
- **The keystore can be asked** (`Engine::keystore_obstacle`): the client exists; the key's user is
  an application's (`PersistedKey::is_of_application`, application IDs 10000 to 19999 of any user),
  never root or a service of the system, whose identity a file under `/data/adb` must not be able to
  borrow; and the alias was read exactly and is ASCII without NUL, because the client reads it with
  `GetSwitchValueASCII`, which gives an empty string for other text, and an argument ends at a NUL
  (`DeviceKeystore` refuses such an alias itself as well). When the client is missing or the alias
  cannot be passed, the file alone is the only repair possible, and keeping a stale key for ever
  would be worse.

When the client runs but fails (keystore2 unreachable and exit -1, `SYSTEM_ERROR`, a policy denial)
or the engine cannot run it as the application (not root, or no `CAP_SETUID`/`CAP_SETGID`), the key
is **kept** and counted in `ApplyReport::stale_keys_kept`; the status keeps reporting it and every
later `apply` tries again. Removing it would bring the device key back, which is worse than a chain
from an older keybox that may still be valid. `CAP_SETUID` and `CAP_SETGID` are not in
`Engine::CAPABILITIES`: only this deletion needs them, and a refresh must not be refused for their
lack. A key whose file cannot be removed, or keys that cannot be listed, are kept with a warning too,
so that one key never stops `apply` (checked on the emulator with `chattr +i`).

Only the alias of a key being removed is deleted. Device keys of `Generate` targets that no persisted
key hides are left alone: nothing tells which of them matter for attestation, and deleting a key such
as a Google Pay key would lose the application's data. An application that makes its key again while
the deletions run loses that new key and makes another; the bound on the deletions keeps this from
repeating.

For a package that is no longer a target, TEESimulator-RS keeps serving its own key from memory until
the daemon restarts; `ApplyMode::Restart` restarts it, and so does the application after a repair that
removed a key.

### Alternatives set aside

- **Editing keystore2's database.** keystore2 owns it, and its rows refer to blobs its own garbage
  collection deletes from KeyMint.
- **A helper running `AndroidKeyStore` through `app_process`.** Outside an application the provider is
  not installed, and installing it uses hidden APIs.
- **Patching device keys for `Generate` targets, or switching the Play stack to `Auto`.** The first is
  a change to TEESimulator-RS; the second undoes why the Play stack generates its keys.
- **Deleting through the keystore only after a daemon restart.** It would not work without a restart,
  and an application could make its key in between all the same.
- **Removing the file when the deletion keeps failing.** It would turn a failure to repair into the
  harm this prevents; the status already shows the stale keys.
