# Keyboxes

## How a keybox is judged

`KeyboxVerdict` judges every key of a keybox with its chain (`attestation::Chain`): whether the
private key matches its certificate, the validity periods, revocation in the status list, and that
the chain ends in a Google root by public key. A keybox is **usable for STRONG** when it has a usable
EC key. An RSA key is optional and still reported: Play Integrity attests with EC, and TEESimulator-RS
signs a request for an RSA key with the EC key when the keybox has none
(`KeyBoxManager.getAnyAttestationKey`). (It was once required, which judged the mirror's EC-only
keyboxes weak and made the repair try to replace working ones.)

- **Keys whose private key does not match** are never written, and do not make the whole keybox
  uninstallable: a keybox is installable when one key matches. A key whose private key cannot be
  compared with its certificate (an EC private key without its public point) counts as not
  matching, so a keybox that cannot show its keys belong to its chains never replaces a working one.
- **A key that can sign nothing is refused.** The parsers read the whole encoding: the nine fields of
  an RSA private key (RFC 8017 A.1.2; version 1 needs `otherPrimeInfos`), a usable private value for an
  EC one (RFC 5915: 1 to n-1, not empty or zero), positive non-zero RSA integers. An RSA key that stopped
  after the modulus and exponent, or an EC key with an empty value, parsed before and was judged usable.
- **A serial must be positive**: the status list has no entry for zero or a negative number, so a
  revocation of such a certificate could never be seen.
- **A factory chain has no expiry.** Google trusts factory attestation keys after their certificates
  expire, as long as they are not listed, for chains to the RSA root with subject
  `SERIALNUMBER=f92009e853b6b045` that carry no remote-provisioning extension. The chain check skips
  the validity periods for exactly those chains and enforces them for every other one, including
  remotely provisioned chains, whose short validity is part of their threat model.
- **The clock.** A keybox judged at a clock before the Unix epoch — the one wrong reading that is
  certain — keeps only the problems a wrong clock cannot explain (`KeyboxVerdict::without_validity`,
  applied by `Verifier::judge` with `Clock`). Otherwise every keybox read as "not valid yet", ranked
  equal, and a revoked offered keybox could replace a working one. A clock that is merely behind is
  not told apart from certificates that are genuinely not valid yet, and gets no leniency: an offered
  keybox must not be able to claim a wrong clock.
- **The status list** comes from the application, which downloads it; the engine parses it once per
  command and judges with the copy saved in the store when it is given none (the application cannot
  download it, or checks a file as itself, without root, and then tells that revocation was not
  checked).

### Signatures are not verified on the device

The chain checks confirm a chain's shape — links, validity periods, revocation, a Google root by
public key — but not the signatures. Verifying on the device that holds the keys is of limited value
(a compromised device could be made to accept anything), and Google's guidance is to verify on a
separate trusted server. What the device can usefully know is whether the keybox it relies on is
revoked, expired, untrusted or broken. For the same reason the factory root is recognised by its
public key and the chain's own fields, which a forger could set, and an untrusted root is still
reported.

The embedded trust anchors (`crates/attestation/roots/google.pem`) are the two roots
`developer.android.com` lists, verified byte for byte against
`https://android.googleapis.com/attestation/root` when the crate was written; the application can pass
the live list, so a new root needs no update.

## Keyboxes as mirrors serve them

Replay Integrity and AlwaysStrong download the keybox from the same mirror, yet AlwaysStrong kept
STRONG while Replay Integrity fell below BASIC with a keybox Google had revoked.

The mirror serves an ECDSA-only keybox with a short-lived chain, replaced every few days, with markup
broken on purpose or by accident: `<Keybox DeviceID="t.me/... @evokerr>` without its closing quote
(which puts the following `<Key>` tag inside the attribute), and earlier a watermark
`<Key algorithm="@evokerr">`. No conforming XML parser reads a key from that: the engine's
`quick-xml` stops, and TEESimulator-RS's `KXmlParser` (non-relaxed) throws at the `<` inside the
attribute, catches it and has no keybox at all. How AlwaysStrong's own setup reads it was not
established; the engine does not depend on the answer.

What went wrong: a download that did not parse kept the old keybox, so the device kept attesting with
a revoked one; STRONG was judged to need an RSA key; and the Play stack used the mode of every other
target (`Auto`), while AlwaysStrong and TEESimulator-RS's README force generate mode (`!`) for it. The
Play stack now has a mode of its own (`Settings::play_target_mode`, `Generate` by default; settings
saved before the field existed keep a `target_mode` that was not `Auto`, chosen on purpose for every
target).

## Recovering, installing and repairing

- **Recover, then write a well-formed keybox.** `KeyboxDocument::read` parses strictly and, when that
  fails, recovers the keys (`KeyboxDocument::recover`) from the PEM blocks alone: comments are
  removed, every valid PEM block is read in order, each private key begins a key and the certificates
  up to the next one are its chain, as a keystore daemon takes them. The markup between the blocks is
  never read, so broken attributes, missing end tags and watermark elements do not matter. Keybox
  boundaries and device IDs are markup too: the result is one keybox without a device ID. `defect` is
  set only when the text is not well-formed XML, which is what makes a daemon read no key.
- **Recovery is per source.** A source must be marked lenient to be read this way (only the default
  mirror is, by default); a file the user imports is always read strictly.
- **Install the checked keys, not the downloaded text.** `install-keybox` writes `KeyboxDocument::render`
  of the keys, and only the usable ones when there are any (`KeyboxVerdict::keys_to_write`, selected
  with `KeyboxDocument::select_keys`), so the daemon cannot prefer a revoked RSA key to a usable EC key
  and reads exactly what was checked. `keybox.xml` is mode 0600.
- **Repair an installed keybox the daemon cannot read.** `apply` (every boot, repair and refresh)
  writes the installed keybox again when it has a `defect` (one another tool copied there): the daemon
  reads no key from it, so writing the recovered keys cannot leave it worse off. Every recovered key is
  written, and the original is kept as the previous keybox.
- **An unreadable installed keybox does not stop `apply`**: it gives no signers, as a missing one does,
  so no key is judged outdated against it, and `status` and `apply` warn of it.

## When a downloaded keybox replaces the installed one

`KeyboxPolicy` (the decision is `KeyboxPolicy::declines`, testable without a Google-signed keybox):

- **`NoDowngrade`** installs a keybox only when it ranks at least as high as the installed one
  (`KeyboxVerdict::rank`: a usable EC key, then the number of usable keys). `defect` is not part of the
  rank, because the offered keybox is written again before it is installed and an installed one with a
  `defect` is repaired by the next `apply`. A keybox that ranks the same replaces the installed one,
  because a mirror rotates its keybox before a leak is listed; expiry is not part of the rank for the
  same reason (ranking by expiry would keep a leaked keybox until the moment of revocation).
- **`WhenNeeded`** (the application's default) adds that the installed keybox is replaced only when it
  will not have a usable EC key at the end of a margin (48 hours by default, longer than the longest
  scheduled refresh). A keybox whose revocation is not known is kept while it is usable: replacing a
  working keybox may cost the enrolments of the keys attested with it (see [keys.md](keys.md)).
  `Declined::NotNeeded` tells the application to stop asking further sources.
- A keybox the user imports is installed without this check: it is the user's decision, as long as
  one key matches.

The application tries the sources in order until the engine installs one, finds it installed, or
declines it as not needed. A declined keybox is never a refresh problem: the installed one is better,
and a problem would make the scheduled refresh retry and notify every time a mirror serves a worse
keybox. A source that cannot be downloaded or checked is a problem only when no source was installed
or declined.

### Alternatives set aside

- **Asking the mirror differently** (another User-Agent, plain HTTP): the bytes were the same for
  every request tried, and passing for another client is not a fix to depend on.
- **Patching each defect** of the markup would repeat for every new trick; recovering from PEM blocks
  covers all of them at once.
- **Installing the downloaded bytes when they parse**, and rendering only otherwise, would let the
  daemon read something other than what was checked whenever two XML parsers disagree.
- **Relaxing the strict parser** would make `parse` accept documents that are not keyboxes.
- **Cutting a recovered chain where a certificate does not link** made recovery disagree with strict
  parsing; a chain that does not link is reported as unusable anyway.

### The private key in memory

Rendering needs the private key, so `KeyboxKey` keeps its PEM block. Its `Debug` form leaves the
block out, so a log line or a panic message never carries it. The engine is a short-lived process,
and the block is written only to `keybox.xml` and the store's previous keybox (both 0600). The
application deletes a downloaded or chosen keybox from its cache once it is installed or dismissed
(see [application.md](application.md)).

## The parsing crates

- **`der`** reads only the definite-length form and the shortest encodings DER requires. Universal tag
  0 (end-of-contents in BER) is refused. Times follow RFC 5280: UTCTime and GeneralizedTime both
  accepted, seconds required, the zone exactly `Z`, no fractions, field ranges checked (a leap day
  only in a leap year), without allocating. `Integer` never panics on an empty value.
- **`x509`** parses certificates once (the public key is a field), refuses an empty RDN, an empty
  extensions list (RFC 5280: `SIZE (1..MAX)`) and unique IDs that are not BIT STRINGs, validates EC
  points by SEC1 2.3.3 (`04` with two coordinates, or `02`/`03` with one; an empty point never
  "matches" another), requires a SEC1 `publicKey` to have no unused bits, and checks PEM labels by
  RFC 7468 (`Pem::is_label`).
- **`keybox`** checks well-formedness beyond what the XML reader does (a raw `<` in an attribute, a
  reference before the root, a misplaced XML declaration, characters XML does not allow, names that
  are not XML names: XML 1.0 2.2, 2.3, 2.8, 3.1, 4.1), because a daemon that parses strictly reads no
  key from such a document; refusing more than a strict parser only makes the engine write the keybox
  again with the same keys. Nesting is bounded (`Node::MAX_DEPTH`): the tree is dropped recursively,
  and a deeply nested download overflowed the stack.
- **`prop`** refuses an entry that would not read back as written (`PropFile::is_entry`): a value with a
  line break became two entries, a key with `=` another key.

Deliberately not stricter, because they only accept more than the specification on input that is
fabricated or broken, and change no verdict: application-package and key-description parsers without
a final `finish()` (a newer attestation version must still be read for its fixed prefix, or the
integrity key would never be renewed), PrintableString and TeletexString accepted for display, the
unverified attestation `uniqueID`, explicit EC curves, DER `SET OF` order, and the trailing fields of a
PKCS#8 block (RFC 5958 version 2's `attributes [0]` and `publicKey [1]`, encoded `0xA0` and `0x81` in
RFC 8410's example, which no keybox in this domain carries; a wrong guess would refuse real keys).
