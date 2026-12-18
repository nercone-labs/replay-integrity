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
- **The status list** is downloaded by the engine at a refresh, when its copy in the store is older
  than an hour; every other command judges with the copy (see [engine.md](engine.md), "The status
  list"). It is parsed once per command. Without any copy, revocation is not checked, and the verdict
  says so. `inspect keybox --status FILE` judges with a list the caller gives.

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
`https://android.googleapis.com/attestation/root` when the crate was written. The engine judges with
these embedded roots only (`TrustAnchors::google`): a new root needs an update. `TrustAnchors::from_json`
reads the published list, but nothing downloads it; downloading it was not added because a root that
Google adds is rare and announced, and a list taken from the network would let whoever serves it
add a root.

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
  mirror's two sources are, by default); a file the user imports is always read strictly.
- **Install the checked keys, not the downloaded text.** Installing a keybox (`Engine::install_keyboxes`) writes `KeyboxDocument::render`
  of the keys, and only the usable ones when there are any (`KeyboxVerdict::keys_to_write`, selected
  with `KeyboxDocument::select_keys`), so the daemon cannot prefer a revoked RSA key to a usable EC key
  and reads exactly what was checked. `keybox.xml` is mode 0600.
- **Repair an installed keybox the daemon cannot read.** `apply` (every boot, repair and refresh)
  writes the installed keybox again when it has a `defect` (one another tool copied there): the daemon
  reads no key from it, so writing the recovered keys cannot leave it worse off. Every recovered key is
  written, and the original is kept as the previous keybox.
- **An unreadable installed keybox does not stop `apply`**: it gives no signers, as a missing one does,
  so no key is judged outdated against it, and `state` and `apply` warn of it.

## When a downloaded keybox replaces the installed one

`KeyboxPolicy` (the decision is `KeyboxPolicy::declines`, testable without a Google-signed keybox):

- **`NoDowngrade`** installs a keybox only when it ranks at least as high as the installed one
  (`KeyboxVerdict::rank`, see [Choosing among offered keyboxes](#choosing-among-offered-keyboxes)).
  `defect` is not part of the rank, because the offered keybox is written again before it is installed and an installed one with a
  `defect` is repaired by the next `apply`. A keybox that ranks the same replaces the installed one,
  because a mirror rotates its keybox before a leak is listed; expiry is not part of the rank for the
  same reason (ranking by expiry would keep a leaked keybox until the moment of revocation).
- **`WhenNeeded`** (the default of the preferences) adds that the installed keybox is replaced only when it
  will not have a usable EC key at the end of a margin (48 hours by default, longer than the longest
  scheduled refresh). A keybox whose revocation is not known is kept while it is usable: replacing a
  working keybox may cost the enrolments of the keys attested with it (see [keys.md](keys.md)).
  When a replacement is needed, the offered keybox must rank at least as high as the installed one
  now, or higher than the installed one will at the end of the margin. The second condition exists
  because the rank includes the patch level of provisioning: without it, a keybox about to expire
  would be kept against a usable offer provisioned at an older patch level until it stopped
  working, and the device would be without STRONG until the next refresh after that.
- A keybox the user imports (`install keybox FILE`) is installed under `KeyboxPolicy::Replace`, without
  this check: it is the user's decision, as long as one key matches.

A refresh downloads the keyboxes of every source and offers them at once (`Engine::offer_keyboxes`,
then `Engine::install_keyboxes`); the engine chooses the best and then applies the policy to it. A
declined keybox is never a refresh problem: the installed one is better, and a problem would make
the scheduled refresh retry and notify every time a mirror serves a worse keybox. A source, or a
keybox of a list, that cannot be downloaded is a problem only when the engine was offered nothing or
failed.

## Choosing among offered keyboxes

`Engine::install_keyboxes` reads and judges every offered keybox (`KeyboxCandidate`: its bytes, its
source, whether it is read leniently). One that cannot be read, or has no key whose private key
matches, is logged and left out; the others are compared, and the best is installed under the
policy. When none is installable, a single offered keybox gives its own error, several give
`Rejected` with every reason. The source of the chosen keybox is in the report and the state.

`KeyboxVerdict::rank` (`KeyboxRank`) compares field by field:

1. **A usable EC key** (`strong`): the only thing STRONG needs.
2. **The provisioning information of the usable EC keys** (`ProvisioningRank`, the best of them):
   1. that it is there at all;
   2. the approval: `APPROVED` above none stated, above anything else;
   3. the system patch level at provisioning: newer is better.
3. **The number of usable keys.**

Two offered keyboxes of the same rank are told apart by when their newest usable EC key was
certified (`KeyboxVerdict::issued`, the `notBefore` of its first certificate): the newer is chosen,
and when that is the same too, the one offered first (`KeyboxVerdict::is_better_than`). The
installed keybox is compared the same way (`may_replace`): a keybox of the same rank replaces it
when it was certified no earlier, so a mirror's rotated keybox still replaces the one it rotated
out, and an older one does not, so that two sources that disagree cannot make the keybox change
back and forth (every change outdates the keys attested with the old one).

Revocation, expiry, a broken chain and a mismatched key are not compared: they make a key unusable,
and unusable keys count for nothing in the rank.

### The provisioning information

A remotely provisioned attestation key carries, on its leaf certificate (cert 0 of a keybox chain),
the extension `1.3.6.1.4.1.11129.2.1.30`: an OCTET STRING holding a CBOR map (RFC 8949), decoded by
the `cbor` crate and read by `attestation::ProvisioningInformation`
(`Chain::provisioning_information`). Android's documentation lists the keys 1 (certificates issued),
4 (validated attested entity), 6 (whether the device is reported lost), 7 (system patch level,
`YYYYMMDD`) and 8 (verified boot state). Keys observed in real chains and not documented: 3, the
manufacturer, and 5, a map whose key 1 is the approval (`APPROVED`). Every field is optional: real
chains lack key 4, which the documentation calls required. A field of another type is ignored, and
so is a patch level that is not a date of the calendar: the schema has drifted from the
certificates before, and a key that works must not become unusable because a field changed shape.
Key 1 is a CBOR `int` and may be negative.

- **A key reported lost** (key 6 true) is unusable (`KeyProblem::LostDevice`).
- **An extension that is not a CBOR map** makes the key unusable (`KeyProblem::MalformedProvisioning`):
  Google wrote it, so one that does not decode is not Google's.
- **A chain without the extension** is not a problem: factory chains have none (`Chain::is_factory`,
  reported as `KeyVerdict::factory`). It ranks below one that has it. The application warns of a
  keybox whose usable EC keys are neither provisioned nor factory keys
  (`KeyboxVerdict::lacksProvisioning`), because a remotely provisioned chain without the extension
  is out of the ordinary; a factory keybox is not warned of.

### Lists of keyboxes

A source may serve a list of keyboxes instead of one (`KeyboxFormat::INDEX`), in the form of
`https://evoker.qzz.io/keys.json`: a JSON array of objects with `file` (a URL relative to the list)
and the mirror's judgement of each keybox. The engine reads the list (`KeyboxIndex`, in
`keybox_index.rs`), skips the entries the mirror knows to be bad (revoked, expired, banned or untrusted,
CRL-revoked, a broken chain, a mismatched key, only red dots, past its expiry), and downloads at most
eight (`KeyboxIndex::MAX_CANDIDATES`): the most green dots first, then the fewest red, then the newest.
An entry whose `file` does not resolve to an HTTPS URL against the list is left out. A list is at most
8 MiB; a source on `Auto` is read as a list when its body starts with `[` (see
[engine.md](engine.md), "Downloads"). A list that offers no keybox that may work is a failure of the
source. The engine still judges each of
them itself: the mirror's judgement only chooses what is downloaded, so a mirror that judges wrongly
can make the engine see fewer keyboxes, never install a bad one.

### Alternatives set aside

- **Trusting the list's own grade** (`status: strong`) and installing that keybox: the grade is the
  mirror's, made at its time; the engine checks against Google's status list at the time of the
  refresh, as for any other source.
- **Downloading every entry of a list**: the list grows with every keybox a mirror publishes (73 at
  the time of writing, most revoked); eight of the best graded are enough, and the rest cost time and
  traffic on every refresh.
- **Ranking by expiry**: see above; a mirror rotates its keybox before a leak is listed, and a later
  expiry says nothing about that.
- **Making the patch level decide `may_replace` under `WhenNeeded`** without the margin condition:
  kept an expiring keybox until it stopped working, as described above.
- **Trying the sources in order and stopping at the first installed**: the first source decided,
  even when a later one offered a better keybox.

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
and the block is written only to `keybox.xml`, the store's previous keybox and the journal's copy of an
earlier `keybox.xml` in `backup/` (all 0600). A downloaded keybox stays in the engine's memory only.
The application deletes a keybox the user chose from its cache once it is installed or dismissed
(see [application.md](application.md)).

## The parsing crates

- **`cbor`** decodes CBOR (RFC 8949) into a `Value`: every major type, indefinite lengths, half
  precision floats. It refuses what is not well-formed (RFC 8949 Appendix F): reserved additional
  information, an indefinite length where it is not allowed, a text string that is not UTF-8, a
  simple value below 32 in the two-byte form, trailing data, duplicate map keys (the specification
  leaves them to the application; a map with two meanings for a key cannot be read safely), and
  nesting beyond 64 levels. Keys are compared as section 5.6.1 compares them in the generic data
  model (`Value::is_equivalent`: `-0.0` is `0.0`, NaNs by significand, maps whatever the order of
  their pairs), and grouped by a hash first (`Value::equivalence_hash`, with a random key per
  decode): comparing each key with every earlier one took 13 seconds for a 900 KB map of 150,000
  keys, which a downloaded keybox could carry in a certificate. Floats keep the significand of a
  NaN of any precision, which `f32`-to-`f64` conversion does not promise.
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
