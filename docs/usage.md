# Using Replay Integrity

Replay Integrity brings Play Integrity to `STRONG` on a rooted device and keeps it there. It does
not replace the modules that do the work; it drives them: TEESimulator-RS (`tricky_store`), which
simulates hardware key attestation from a keybox, and PlayIntegrityFork, which spoofs the build that
Google Play services see. It downloads and checks a keybox and a Pixel fingerprint, writes the
configuration of both modules, removes the per-app keys that a new keybox leaves outdated, and
repeats this at every boot and on a schedule.

The work is done by its engine, a program the app runs as root; the app is its interface. Every
operation of the app can also be run from a root shell: see [The command line](cli.md).

## Requirements

- Android 13 (API 33) or later.
- A rooted device with **Magisk**, **KernelSU** or **APatch**.
- A **Zygisk** implementation for the build spoof: Magisk's built-in Zygisk, or a standalone
  Zygisk Next, ReZygisk or NeoZygisk (needed on KernelSU and APatch). The checklist says when none
  is present.
- A network connection for the refreshes. The engine downloads as root; the app needs no network
  permission.
- A way to run the engine as root: the root manager's `su`, **Sui**, or **Shizuku started with
  root**. A Shizuku started through wireless debugging or ADB runs as the shell user, which cannot
  write `/data/adb`; the app says so.
- The root must be **unrestricted**. Magisk's "Restrict" policy and similar profiles of other root
  managers run the app as root without the capabilities of root; the app detects this and explains
  how to grant full access.

## Installing

Download the APK from the [releases](https://github.com/nercone-labs/replay-integrity/releases) of
the repository and install it. The two modules are installed from inside the app (below), or with
your root manager as usual.

## First run

1. Open the app. It waits briefly for Shizuku, then asks for the permission it needs: the Shizuku
   dialog, or the root manager's `su` prompt. On KernelSU and APatch, allow the app in the manager
   first, then tap **Check again**. If nothing can run as root, the Home screen lists each way
   under **Ways to get root** and what each lacks, with **Grant** for Shizuku.
2. If the modules are missing, open **Attestation**, tap **Releases** under each module, download
   its zip, and install it with **Install zip**. Reboot afterwards.
3. Tap **Set up** on the Home screen. The engine downloads a keybox and a fingerprint, checks and
   installs them, writes the target list, the security patch and the spoof flags, restarts the
   keystore (when **Restart the keystore on changes** is on, the default), and installs the boot
   hook. No reboot is needed.

Until you tap **Set up**, the app does nothing on its own. **Repair**, **Apply now** and importing a
keybox or a fingerprint work before that and apply the configuration, but they do not set the device
up: no scheduled refresh, no repair after a boot, and no boot hook start until **Set up**, and the
Home screen keeps saying **Not set up yet**. This way, trying a file or a repair never leaves work
running in the background that you did not ask for.

## Updating from version 3.1

Version 3.1 and earlier kept the settings in the app. The engine keeps them now, and takes them over
by itself: the first time the app reaches root after the update (at once after the update, when the
device was set up or a boot hook was installed, or else when you open the app), it hands the
settings of the earlier version to the engine and deletes its own copy. Whether the device was set
up, the boot hook, the last refresh and a restart that was still pending are taken over too. An entry
this version does not accept (a package name that is not one, an override of a spoof flag it does not
know, a source that is not HTTPS, a refresh interval or expiry margin that is not one of the choices)
is left out and named in the engine log; the others are kept. The way the app runs as root (Settings →
Privilege) is kept from the first start, before anything is handed over.

## Finding your way

The app has four places: **Home**, **Attestation**, **Targets** and **Settings**, in a bar at the
bottom of the screen, or in a rail at its side when the window is wide (a tablet, an opened
foldable, landscape). **Back** leaves a page of the settings first, then returns to Home.

Every screen starts with the same notices when they apply:

- the outcome of the last operation, with **Log** (the engine log) and **Dismiss**;
- **Changes not applied yet**, with **Apply now**, once the device is set up and the targets, the
  spoof flags, the removal of keys or the restart settings changed since they were last applied.
  **Apply now** runs a repair (below).

A choice among several values (a target mode, a refresh interval, when a key is removed) is a list
item that shows the current value; tapping it opens the options, each with what it does.

## Home

- **The verdict** at the top, with the actions:
  - **Ready for STRONG**: every piece is in place and kept valid.
  - **Ready, with warnings**: every piece is in place, but the checklist warns of something that
    may keep STRONG away: revocation could not be checked, a key of the keybox is revoked, the spoof
    flags are not written or were changed by another script, stale keys are left, or the keystore
    daemon does not run.
  - **Needs attention**: something in the checklist keeps STRONG away.
  - **Not set up yet**: shown until the first **Set up**, whatever is already in place.
  - **Root is needed**, **Root is restricted** or **Cannot read the device** (with **Check
    again**) when the app cannot act.
- **Set up**, later **Refresh**, downloads a fresh keybox and fingerprint and applies them (see
  "How a keybox is installed"). It also installs or removes the boot hook as the settings say.
- **Repair** applies the configuration again without downloading anything: it rebuilds the target
  list, writes the spoof flags and the security patch again, rewrites a `keybox.xml` with broken
  markup, and removes the outdated keys that the settings allow (see "Outdated keys"). When
  **Restart the keystore on changes** is on, it then restarts the keystore and ends Play services
  and the Play Store. It does not install the boot hook.
- **Checklist**: both modules, Zygisk, the keybox, the fingerprint, the spoof flags, the per-app
  keys, the keystore daemon, conflicts (other modules, or several root managers), and what runs at
  boot. Errors come first. Tapping an item opens the screen where it is handled. In a wide window
  the checklist stands beside the verdict.
- **Details**: the privilege in use and the root manager, the last refresh with its problems and
  the schedule, when the configuration was last applied, and the **Engine log** of the last
  operation. Tapping the privilege or the last refresh opens its page of the settings.
- **This device**: the real model, Android version, security patch, first API level and build
  fingerprint, as the app sees them. Play services see the spoofed build instead.

## Attestation

- **Keybox**: how many keys are usable, whether it **Can reach STRONG** (a usable EC key in a
  well-formed file), whether revocation was checked, when it expires, where it came from, when it
  was installed and its SHA-256; then every key with its algorithm, serial number, root, validity
  and problems. **Import keybox** checks a file of your own and shows the result before you
  install it.
- **Outdated keys** (shown when there are any): each key made with an old keybox or security patch,
  what it is for, why it is outdated, and whether the next repair removes it. A key the settings
  keep has **Remove**, which asks first (see "Outdated keys").
- **Fingerprint**: the spoofed build, device, security patch and the estimated date until which
  the build is accepted, with its source, install time and hash. **Import fingerprint** takes a
  `custom.pif.prop`, or a `custom.pif.json` (the earlier format of PlayIntegrityFork, which other
  tools still write), which is converted to the prop format; an entry commented out with `//`
  stays commented out.
- **Spoof flags**: each flag can stay **Recommended**, or be forced **On** or **Off**. The value
  applied and the value the module reads now are shown, and a warning sign marks a flag that another
  script changed; **Repair** writes it back. The `security_patch.txt` in use is shown below them.
- **Modules**: name, version, author and state of both modules, with **Install zip** and
  **Releases**. The root manager installs the zip, and the module starts after a reboot.
- **Conflicts**: modules that change the same things (other keystore simulators, other Play
  Integrity fixes, tools that rewrite `target.txt`), with **Disable**. It disables them in the root
  manager from the next boot; their files stay, and they can be enabled again there. Reboot
  afterwards.

Installing a file you imported turns off the automatic refresh of that file (**Refresh the keybox**
or **Refresh the fingerprint**), so that the next refresh does not replace it. Turn it on again in
**Settings → Refresh** to go back to downloaded files. A file you import, like every download, may
be at most 1 MiB.

## Targets

The applications whose keys TEESimulator-RS attests (`target.txt`). Google Play services, its
framework and the Play Store are always targets; Xposed managers are always left out. The rules come
first; the list of targets, with a search, follows, and each target but Google Play has a button
that excludes it.

- **Targets**: which installed applications are added automatically: **Google Play**, **+ wallets**
  (Google Play and the wallet applications of device makers), or **All applications** (every
  third-party application and the wallet applications; the default). Applications installed only in
  another user or profile (a work profile, Secure Folder) count too. An application that checks key
  attestation itself passes only as a target; one that is not a target keeps the device's own
  keystore.
- **Key handling**: **Automatic**, **Generate** or **Patch**, for every target but Google Play.
  Automatic patches the certificates of the device's own keystore when it works and generates keys
  otherwise; Generate always generates keys from the keybox; Patch always patches.
- **Key handling of Google Play**: the same choice for Play services, its framework and the Play
  Store. **Generate** is the default and is recommended, as TEESimulator-RS documents: Play
  Integrity then always gets a key attested with the keybox, whatever the device's own keystore
  does.
- **Added packages**: system applications, or any package, to attest too. A package that is also
  excluded stays out.
- **Excluded packages**: applications that keep the device's own attestation.

Changes to the rules take effect when they are applied: **Changes not applied yet** offers **Apply
now** until then.

### Licensing

Play Integrity has been reported (from 2025 on, by microG and Aurora Store users) to give BASIC and
STRONG only to an app that is licensed to your Google account: one installed from Google Play, or
from Aurora Store signed in with your account. An app installed otherwise, such as from Aurora
Store's anonymous session or as an APK, then gets DEVICE only, which looks as if Replay Integrity
were not working. Google does not document this gate, so the app only warns.

Android tells which app installed another, not with which account, so a target installed by
anything but Google Play is shown with **Not installed from Google Play**, and the home screen's
**App licensing** check warns of it. Reinstall such an app from Google Play, or, if you installed it
with your own account (Aurora Store signed in, say), tap it and choose **Mark as licensed**: it is
no longer warned of. **Warn again** takes the mark back. System apps and the Play stack are not
checked.

With **Add new apps at once** (Settings → Applying and boot), an application installed while the
system runs is added to `target.txt` within seconds, with the settings applied last, and one removed
is taken out. Without it, the list follows the installed applications at the next refresh or repair.

## Protection

Some settings trade the safety of your data against how surely and how quickly STRONG is reached.
**Settings → Protection** sets all of them at once; each can then be adjusted on its own, and the
protection then reads **Custom**.

| Setting | Maximum safety | Balanced (default) | Integrity first |
| --- | --- | --- | --- |
| Replace the keybox | When needed | When needed | Whenever not worse |
| Targets | + wallets | All applications | All applications |
| Key handling of Google Play | Automatic | Generate | Generate |
| Key handling | Automatic | Automatic | Automatic |
| Play Integrity key | When replaced | When replaced | When replaced |
| Other Google Play keys | Never | Never | When replaced |
| Keys of other applications | Never | Never | When replaced |
| Renew the Play Integrity key on a new security patch | On | On | On |
| Restart the keystore on changes | Off | On | On |
| Also end background applications | Off | Off | On |

- **Balanced** reaches STRONG almost surely while keeping what you set up: the keybox is replaced
  only when it must be, and the only key removed when it is outdated is the Play Integrity key,
  which holds nothing of yours. Cards in Google Wallet, passkeys and applications' enrolments
  survive a new keybox and a new security patch. It is the default because losing those costs you
  work to set them up again, while keeping them almost never costs STRONG.
- **Maximum safety** changes as little as possible: fewer applications are targets, Google Play
  keeps the device's own keys while its keystore works, nothing is restarted, and changes wait for
  the next reboot. STRONG may be lost on a device whose own keystore fails attestation, and after a
  change until the reboot.
- **Integrity first** takes a mirror's newer keybox at once, removes every outdated key as soon as
  its keybox is replaced, and ends background applications after a restart. Cards, passkeys and
  enrolments are lost at every change of the keybox and must be set up again.

### Outdated keys

TEESimulator-RS keeps the keys it made for each application, with the certificate chain of the
keybox in use at the time. When the keybox changes, those keys keep the old chain: they are
**outdated**, and once the old keybox is revoked or expires, their attestation fails although a
valid keybox is installed. Each kind of key has its own setting under **Settings → Protection →
Outdated keys**:

- **Never**: the key is kept. It keeps working as long as its old keybox is valid.
- **When unusable**: the key is removed once its old chain is revoked (seen with Google's
  certificate status list), expired or untrusted.
- **When replaced**: the key is removed as soon as the keybox changes.

The kinds are the **Play Integrity key** (the Play Store's key for the Play Integrity API), **Other
Google Play keys** (Google Wallet's tap-and-pay cards and passkeys live in Play services) and **Keys
of other applications** (a bank's or a wallet's enrolment). A key whose application cannot be told
is treated as another application's, the most careful kind. The Play Integrity key is also outdated
when it was made with another security patch than the current fingerprint's, unless **Renew the Play
Integrity key on a new security patch** is off; other keys keep the patch they were made with, as on
a genuine device.

The Play Integrity key is removed when outdated in every protection: the Play Store makes it again,
and it holds nothing of yours, so keeping it would cost STRONG for nothing.

An application that checks its key attestation itself may fail once the old keybox of its key is
revoked. **Remove** on **Attestation → Outdated keys** fixes it for that one key, at the cost of
setting the application up again.

How a key is removed:

- When TEESimulator-RS is active and the key's application is a target, the key is deleted through
  the keystore, as the application that owns it, together with any key of the device's own keystore
  under the same alias. Otherwise that older device key would become the application's key, and it
  reports the device's real (unlocked or self-signed) boot state. This is done only for keys of
  applications (user IDs 10000 to 19999 of any user) whose alias is non-empty ASCII without NUL,
  because the keystore client cannot name any other key exactly.
- When the keystore cannot delete such a key, it is kept, still shown as stale, and the next repair
  tries again.
- Any other outdated key (TEESimulator-RS not active, an application that is not a target, a key of
  the system, an alias the keystore cannot name) has only its file removed. Without TEESimulator-RS
  hiding it, a device key under that alias is the application's own key in use, so it is left
  alone.

When a repair or **Remove** removes a key and **Restart the keystore on changes** is on, the
keystore is restarted, because the running daemon may still hold the key.

Before a key is removed, a copy of its file is kept in `/data/adb/replay-integrity/`, and uninstalling
puts it back. A key of the device's own keystore deleted with it cannot be put back: the secure
hardware deleted it (see "Uninstalling").

## Settings

Settings is a list of pages, each with a summary of what it is set to.

The engine keeps the settings (`/data/adb/replay-integrity/preferences.json`), so reading and
changing them needs root: without it, the pages cannot be changed. A change goes to the engine at
once and names only what you changed, so a change made meanwhile from a shell is not undone. The
engine refuses a value it does not accept (a source that is not HTTPS, for example); the app then
says so and shows the settings as they are. Only the way the app runs as root (**Privilege**) and
whether it asked for permissions are kept by the app itself.

### Protection

The protection and the **Outdated keys** settings; see "Protection" above.

### Refresh

- **Refresh the keybox** and **Refresh the fingerprint**: whether each is downloaded on every
  refresh (both on by default). Importing a file turns its switch off.
- **Replace the keybox**: when a downloaded keybox replaces the installed one; see "How a keybox is
  installed".
- **Replace before it expires** (with **When needed** only): 48 hours by default, or 72 or 168.
  Every choice is longer than the longest scheduled refresh, so that a refresh comes in time.
- **Scheduled refresh**: off, or every 3, 6 (default), 12 or 24 hours. It runs only once the device
  is set up. See "Scheduled refreshes" below.
- **Only on unmetered networks**: scheduled refreshes wait for Wi-Fi or another unmetered network
  (off by default).

#### Scheduled refreshes

A refresh is due when the interval has nearly passed since the last refresh, scheduled or not (an
eighth of the interval early: after 5¼ hours with the default of 6), and within an hour after a
refresh that had problems. The engine decides this, and two things ask it:

- **The app's scheduled work**, which Android runs about once per interval, on a network the setting
  above allows. A refresh with problems is retried up to three times, then reported with a
  notification when **Notify failures** is on.
- **The package watcher** (with **Add new apps at once**), which looks at least once an hour whether a
  refresh is due, and tries again ten minutes after a refresh that is still due. It runs without the
  app, so refreshes keep coming while the app is stopped. It cannot tell a metered network from
  another, so with **Only on unmetered networks** on, it leaves the scheduled refreshes to the app.
  Its problems go to the engine log, not to a notification.

Whichever comes first refreshes; the other then finds nothing due. A scheduled refresh never runs at
the same time as another operation: one that finds another running skips its turn.

### Sources

- **Keybox sources**: every keybox of every source is downloaded at each refresh, and the best of
  them is installed (see [How a keybox is installed](#how-a-keybox-is-installed)). The defaults are
  the mirror's list of keyboxes (`https://evoker.qzz.io/keys.json`) and its current keybox
  (`https://evoker.qzz.io/key`). Tap a source to change its URL, its **Format** and **Recover a
  broken keybox (lenient)**, or to remove it; **Add a keybox source** adds one at the end. If you
  kept the previous default (the mirror's keybox alone), the list is added to it when you update;
  sources you changed are left as they are.
- **Fingerprint URL**: where the `custom.pif.prop` is downloaded from.
- **Use the default sources**: the keybox and fingerprint sources of AlwaysStrong.

Only HTTPS is accepted, also for redirects. A keybox or fingerprint larger than 1 MiB is refused, as
is a container inside a keybox download that unpacks to more; a list of keyboxes may be up to 8 MiB.
Every download is checked by the engine before it is installed.

The engine downloads, not the app: the app has no permission to use the network at all. The engine
uses TLS 1.2 or later from BoringSSL and trusts the certificate authorities of the system, minus
those you turned off in the system's settings. Certificate authorities you added yourself are not
trusted, so that a certificate installed to inspect traffic cannot intercept a keybox download. A
download that takes longer than two minutes, redirects included, is given up. Because the downloads
come from a root process, a firewall that allows or blocks apps by their user ID sees them as root's,
not as the app's.

### Applying and boot

- **Restart the keystore on changes** (on by default): a new keybox or fingerprint, a repair and
  **Apply now** take effect at once: the keystore daemon restarts, and Play services and the Play
  Store are ended so that they check again. Off, changes take effect at the next reboot, and nothing
  of yours is interrupted. It is on by default because STRONG then returns at once, and ending Play
  services costs nothing you would lose.
- **Also end background applications** (off by default): after a restart, every background
  application is ended too, so that other targets ask for their keys again at once. Play Integrity
  needs only Play services and the Play Store ended; ending every application also loses whatever
  they kept in memory, which is why it is off.
- **Restart the keystore now**: reloads the keybox and the per-app keys, and ends Play services and
  the Play Store (and the background applications, with the setting above).
- **Repair at every boot** (on by default): the boot hook. The root manager runs the engine before
  the keystore daemon starts, which removes stale keys and writes the spoof flags and the security
  patch again with the settings applied last. Turning it off or on removes or installs the hook at
  once on a device that is set up; otherwise it is installed by **Set up** and every **Refresh**. Without
  the boot hook, a cleanup script restores the device when the app is uninstalled without
  **Uninstall** (see "Uninstalling").
- **Add new apps at once** (on by default, needs the boot hook): the boot hook also starts the
  package watcher, which updates the target list when an application is installed or removed, runs
  the scheduled refreshes when the app does not (see "Scheduled refreshes"), and restores the device
  at once when the app is uninstalled.
- **Repair after every boot** (on by default, once the device is set up): once the system has
  started, the app rebuilds the target list and repairs again. The boot hook cannot rebuild the list,
  because the package manager does not run that early, and on a device whose root manager runs no
  boot scripts, or with Shizuku, this is the only repair at boot. It leaves Play services, which the
  system has just started, alone; it restarts the keystore, and with it Play services and the Play
  Store, only when it removed a key and restarts are allowed.

A restart that an operation needed and did not do (for example, a refresh installed a new keybox
and then failed) stays pending: the next refresh or repair restarts the keystore even if nothing
else changed. With **Restart the keystore on changes** off, nothing stays pending, and the next
reboot applies the change.

### Notifications

**Notify failures** (on by default) tells you when a repair after a boot or a scheduled refresh
fails. The app asks for the notification permission once, after the first operation that applies
the configuration on a set-up device, and when you turn the switch on. When notifications are not
allowed, **Allow notifications** opens the app's notification settings in the system. Tapping a
notification brings the app forward where it was, rather than opening a second copy of it.

### Privilege

**Automatic** (Sui or Shizuku when it runs as root, `su` otherwise), **Shizuku or Sui only**, or
**su only**. Each choice shows what it finds now.

### About

The version of the app and of the engine, the **Engine store**, the **Root capabilities** the engine
found, **Credits**, **Licenses** (of BoringSSL, which the engine includes for its connections),
**Source code** and **Uninstall** (see "Uninstalling").

## How a keybox is installed

At each refresh the engine downloads the keybox of every source and, from a source that serves a list
(**Format** **List (keys.json)**, or detected on **Auto**), up to eight keyboxes of the list that
the mirror does not already mark as revoked, expired or broken. The engine checks every one of them
against Google's status list and picks the best:

1. one with a usable EC key (not revoked, not expired, from a Google root, whose private key
   matches);
2. then by the provisioning information Google writes into a remotely provisioned certificate (the
   extension `1.3.6.1.4.1.11129.2.1.30`): a keybox that has it ranks above one that does not, an
   approved one (`APPROVED`) above one without an approval, and a newer system patch level above an
   older one;
3. then by the number of usable keys;
4. and among keyboxes that are alike in all of that, the one certified most recently.

Only the best is then compared with the installed keybox. The mirror's own grades in the list only
choose which keyboxes are downloaded; what is installed is decided by the engine's own check.

The Attestation screen shows a key's provisioning information (manufacturer, approval, patch level)
and when it was certified. The home screen warns when the installed keybox has a usable key without
provisioning information, which is out of the ordinary for a remotely provisioned keybox (a factory
keybox never has it and is not warned of).

**Replace the keybox** (Settings → Refresh) decides when a downloaded keybox replaces the installed
one:

- **When needed** (the default): only when the installed keybox has no usable EC key, or will not
  have one at the end of the expiry margin: it is missing, revoked, untrusted or about to expire. A
  working keybox is kept, so the keys made with it stay current. Revocation is seen only with
  Google's certificate status list. A refresh downloads it when the copy the engine keeps is more
  than an hour old, past Google's edge caches (which otherwise hand out a copy up to a day old), and
  keeps the new copy only when it is a valid status list. While it cannot be downloaded, the copy
  kept is used, however old, with a warning in the log; it may miss later revocations, which only
  keeps keyboxes and keys. Without any copy, revocation is not checked, the Attestation screen says
  so, and a revoked keybox is replaced only once it is about to expire. Repairs, the boot hook,
  importing a file and reading the device use the copy kept and download nothing.
- **Whenever not worse**: whenever the downloaded keybox is not worse than the installed one, before
  the installed one can leak and be revoked. Every change outdates the keys made with the old one.

In both, a downloaded keybox is installed only when it is at least as good as the installed one, in
the order above: of two alike, an older one does not replace a newer one. With **When needed**, a keybox about to expire is
also replaced by a usable one that ranks lower only by its provisioning, such as an older patch
level, rather than being kept until it stops working. A keybox that a mirror serves revoked,
expired or untrusted is therefore kept out; the installed keybox stays, and this is not reported as
a failure.

A keybox you import replaces the installed one even when it is weak, as long as its private keys
match their certificates. It is always read strictly.

A source may serve the keybox as plain XML, base64 of it, gzip of it, or a zip holding one file, in
any nesting (base64 of a gzip, say). On **Auto**, the container is told apart with certainty, by its
leading bytes or, for base64, by its alphabet, so a container is never mistaken for a keybox or the
reverse. A specific **Format** (XML, base64, gzip, zip) declares the outer container, for a source
that Auto cannot make sense of; a further container inside is still detected. A download that is
not the declared format, or that is no keybox once unpacked (an HTML error page, say), is left out,
and the keyboxes of the other sources are still considered. A refresh fails only when no source
offered a keybox at all, or the engine could install none of them.

What is written to `keybox.xml` is not the downloaded file but its keys, checked and written again
as a well-formed keybox. When a keybox has usable keys, the others (revoked, untrusted, expired) are
left out, so that the keystore never uses them. The keybox it replaces is kept in
`/data/adb/replay-integrity/`.

Some mirrors serve keyboxes with broken markup (a missing quote, a watermark element), from which a
keystore reads no key at all. **Recover a broken keybox (lenient)** recovers the keys from such a
document; without it, a damaged keybox is left out. It is on only for
the default mirror's sources, which is known to need it, so the leniency is never extended to a source that
did not ask for it. A `keybox.xml` with broken XML that another tool put there is written again with
its recovered keys at the next repair or boot; the original is kept as the previous keybox.

Keyboxes whose RSA keys are encoded loosely by the tool that wrote them are accepted, because the
engine does not use the RSA private components; a key with an empty component is still refused. An
RSA key is not needed for STRONG: Play Integrity attests with EC, and TEESimulator-RS signs RSA
requests with the EC key when there is no RSA key.

## Background work

Once the device is set up, Replay Integrity works without you:

- **At boot**, the boot hook repairs before the keystore daemon starts, and the app repairs again
  once the system has started (**Repair after every boot**).
- **On a schedule**, the keybox and the fingerprint are refreshed (**Scheduled refresh**), by the
  app's scheduled work or by the package watcher, whichever comes first (see "Scheduled refreshes").
- **While the system runs**, the package watcher keeps the target list current (**Add new apps at
  once**).
- **After an update of the app**, the boot hook is installed again, so that it and the package
  watcher run the engine of the new version. This happens when the device is set up or when the app
  installed a hook before; a device that was never set up is left alone. The settings of version 3.1
  are handed to the engine then too (see "Updating from version 3.1").

None of this runs before **Set up**. Nothing of the app is backed up or moved to a new device: on a
new device, Replay Integrity starts as not set up, and does nothing until you choose **Set up**.

## Where the files are

Replay Integrity writes the configuration the modules read: `keybox.xml`, `target.txt` and
`security_patch.txt` under `/data/adb/tricky_store/`, and PlayIntegrityFork's `custom.pif.prop`.
Its own data lives in `/data/adb/replay-integrity/`, readable by root only: your settings
(`preferences.json`), the settings applied last (which the boot hook applies), its state, the
certificate status list it downloaded last, the installed fingerprint, the keybox replaced last, a
record of every file it changed outside this directory with a copy of each as it was before
(`journal.json`, `backup/`), its log (`replay.log`), the copy of the engine that the boot hook runs,
and its locks. The boot hook is `replay-integrity.sh` in `/data/adb/post-fs-data.d` (Magisk) or
`/data/adb/post-mount.d` (KernelSU, APatch), and, for the package watcher, in `/data/adb/service.d`.
The app itself keeps only how it runs as root and whether it asked for permissions.

## Uninstalling

Use **Settings → About → Uninstall**. It asks first; then the engine leaves the device as it was
before Replay Integrity was used:

- every file it changed outside its own directory gets back its earlier contents and permissions, and
  one that did not exist before is removed: `keybox.xml`, `target.txt` and `security_patch.txt`,
  PlayIntegrityFork's `custom.pif.prop`, and the markers that disabled conflicting modules;
- the files of the per-app keys it removed are put back;
- a module it installed is removed by the root manager at the next boot, and a module it replaced
  gets its earlier files back, in effect at the next boot;
- the directories it created are removed while they are empty, then the boot hook, the package
  watcher and `/data/adb/replay-integrity/`;
- the keystore daemon is restarted, so that it reads the restored files, and Play services and the
  Play Store are ended.

Then the system asks whether to uninstall the app. If you keep it, it starts over as at its first
start. From a shell, `replay-integrity uninstall` does the same without removing the app (see
[The command line](cli.md)).

A file that someone else changed since Replay Integrity last wrote it (another module, you) is left
as it is. When something cannot be put back, nothing more is removed: the app says what failed, and
`/data/adb/replay-integrity/` and the boot hook stay, so that **Uninstall** can be tried again, and
the next boot tries again once the app is gone.

**Keys deleted by the device's secure hardware do not come back.** A stale key is removed through
the device's keystore (see "Outdated keys"), which also deletes the device's own key under the same
name from its secure hardware (KeyMint). Uninstalling puts the key's file back, but the deleted key
does not work again, and what was set up with it (a card, a passkey, an app's enrolment) must be set
up again. The confirmation of **Uninstall** and of **Remove** says so.

**Uninstalling the app another way.** While the boot hook is installed, the device is still
restored:

- with **Add new apps at once**, the package watcher notices within seconds that the app is gone,
  confirms it with the package manager, and restores the device at once;
- otherwise, at the next boot the boot hook finds the app gone, applies nothing, waits until the
  system has started (up to an hour) and the package manager confirms it, and restores the device.

Without the boot hook (**Repair at every boot** off, or before **Set up**), the device is restored at
the next boot all the same: while the engine keeps anything on the device, a cleanup script
(`/data/adb/service.d/replay-integrity-cleanup.sh`) stays, which does nothing but wait until the
system has started, ask the package manager whether the app is still installed, and, when it is
gone, restore the device as above and remove itself. It applies nothing and repairs nothing. It is
put back after the next command of the engine if you delete it; **Uninstall** removes it with
everything else.

**Changes made by version 3.1 and earlier.** Those versions kept no record of what they changed.
The first time this version changes a file, it records the file as it is then, so uninstalling
returns such a file to the state version 3.1 left it in, not to the state before Replay Integrity
was first installed; a file that only version 3.1 changed stays as it left it. Remove what remains
with your root manager (the modules) or a root shell, if you want the state from before.

## Troubleshooting

- **Root is needed**: no way to run as root was found. A Shizuku started through ADB runs as the
  shell user; start it with root, or use Sui or `su`. On KernelSU and APatch, allow the app in the
  manager first, then tap **Check again**.
- **Root is restricted**: in Magisk, open Superuser and change the access of Replay Integrity from
  "Restrict" to "Grant"; in KernelSU, check its app profile.
- **Cannot read the device**: tap **Check again**; the engine log (**Log**) says what failed.
- **Zygisk is not available**: the build spoof cannot load. Enable Zygisk in Magisk, or install a
  standalone Zygisk on KernelSU or APatch.
- **The keystore daemon is not running**: reboot after installing TEESimulator-RS.
- **The keybox is revoked**: tap **Refresh**. If every source serves a revoked keybox, import a
  keybox of your own.
- **Revocation not checked**: the engine has no copy of Google's certificate status list: no refresh
  could download it yet. Check the network and tap **Refresh**.
- **Spoof flags changed by another script**: tap **Repair**. If it keeps happening, look under
  **Conflicts** for a module that rewrites them.
- **The boot hook is not installed**: tap **Refresh**, or turn **Repair at every boot** off and on.
  On a device whose root manager runs no boot scripts, the app repairs after the boot instead.
- **A stale key is kept**: the keystore could not delete it; the next repair tries again. The log
  of the repair says why.
- **A download fails**: a source that is not HTTPS, that serves a keybox larger than 1 MiB (8 MiB
  for a list of keyboxes), or that serves something other than a keybox is left out, and the keyboxes of the other sources are still
  considered. The refresh fails only when no source offered a keybox, or none could be installed;
  its problems are then listed under **Details** and in the outcome.
- **No application can open files**: install or enable a file manager (Files) to import a keybox, a
  fingerprint or a module.
- **The settings cannot be read** (the engine log names `preferences.json`): the engine refuses to
  refresh, repair or change the settings rather than apply the defaults, which could restart
  processes or remove keys you chose to keep. The boot hook still applies the settings applied last.
  Fix the file from a root shell, or replace it with `replay-integrity preferences reset` (the
  default settings) or `preferences import FILE`; the unreadable file is kept beside it as
  `preferences.json.unreadable`.
- **Uninstall failed**: the outcome lists what could not be put back (a file that cannot be written,
  say). Nothing else was removed; fix the cause and tap **Uninstall** again.

## For developers

How Replay Integrity works and why it is built the way it is: [.docs/README.md](../.docs/README.md).
