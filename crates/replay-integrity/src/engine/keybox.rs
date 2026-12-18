use attestation::StatusList;
use keybox::{KeyAlgorithm, KeyboxDocument};
use serde::Serialize;

use crate::{ApplyLock, Clock, Engine, Files, InstallReport, InstalledFile, Journal, KeyboxVerdict, KeystoreConfig, Log, ReplayError, Store, Verifier};

/// When `install_keybox` replaces the installed keybox.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyboxPolicy {
    /// Always, when the keybox is installable: the user chose this file.
    Replace,
    /// Only when the keybox ranks at least as high as the installed one
    /// (`KeyboxVerdict::may_replace`), so that an automatic refresh from a mirror that serves a
    /// revoked or broken keybox never replaces a working one. A mirror's newer keybox replaces
    /// a working one of the same rank, before that one can leak and be revoked; every change of
    /// the keybox outdates the keys attested with the old one.
    NoDowngrade,
    /// Only when the installed keybox will not have a usable EC key `margin_seconds` from now:
    /// it is missing, revoked, untrusted, or expires within the margin. A working keybox is kept,
    /// so the keys attested with it stay current. A revocation is seen only with the certificate
    /// status list. The offered keybox must then rank at least as high as the installed one
    /// (as with `NoDowngrade`), or higher than the installed one will at the end of the margin:
    /// a keybox about to expire is replaced by a usable one even when it was provisioned with an
    /// older patch level, instead of being kept until it expires.
    WhenNeeded { margin_seconds: i64 },
}

impl KeyboxPolicy {
    /// Why this policy keeps the installed keybox instead of the offered one, whose verdict is
    /// `offered`; `None` when the offered one is installed. `installed` is the verdict of the
    /// installed keybox now, and `installed_later` its verdict at the end of the margin of
    /// `WhenNeeded` (`None` without an installed keybox that can be read).
    pub fn declines(&self, offered: &KeyboxVerdict, installed: Option<&KeyboxVerdict>, installed_later: Option<&KeyboxVerdict>) -> Option<Declined> {
        match self {
            KeyboxPolicy::Replace => None,
            KeyboxPolicy::WhenNeeded { .. } if installed_later.is_some_and(|later| later.has_usable(KeyAlgorithm::ECDSA)) => Some(Declined::NotNeeded),
            KeyboxPolicy::NoDowngrade if !offered.may_replace(installed) => Some(Declined::Worse),
            KeyboxPolicy::WhenNeeded { .. } if !offered.may_replace(installed) && !installed_later.is_some_and(|later| offered.rank() > later.rank()) => {
                Some(Declined::Worse)
            }
            KeyboxPolicy::NoDowngrade | KeyboxPolicy::WhenNeeded { .. } => None,
        }
    }

    /// How far ahead the installed keybox must stay usable to be kept: the margin of
    /// `WhenNeeded`, and `None` for the policies that do not look ahead.
    pub fn margin_seconds(&self) -> Option<i64> {
        match self {
            KeyboxPolicy::WhenNeeded { margin_seconds } => Some(*margin_seconds),
            KeyboxPolicy::Replace | KeyboxPolicy::NoDowngrade => None,
        }
    }
}

/// A keybox offered to `Engine::install_keyboxes`: its text, where it came from, and whether it
/// is read leniently (`Engine::read_keybox`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyboxCandidate {
    pub bytes: Vec<u8>,
    pub source: Option<String>,
    pub lenient: bool,
}

/// Why `install_keybox` kept the installed keybox instead of the offered one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Declined {
    /// The installed keybox ranks higher than the offered one (`KeyboxPolicy::NoDowngrade`).
    Worse,
    /// The installed keybox stays usable beyond the margin (`KeyboxPolicy::WhenNeeded`).
    NotNeeded,
}

impl Engine {
    /// Reads a keybox. With `lenient`, the keys of one that is not well-formed XML are recovered
    /// from its PEM blocks (`KeyboxDocument::read`); otherwise it must be a well-formed keybox
    /// (`KeyboxDocument::parse`), and a damaged document is an error.
    ///
    /// Recovery is a concession to one known mirror that serves broken markup, not a general
    /// one. A keybox offered by any other source is read strictly, so a source that serves a
    /// damaged document is declined and the next source tried, rather than silently salvaged.
    /// The keybox the engine itself installed is read leniently (it writes a well-formed
    /// document, but another tool may have overwritten it with a broken one that `repair_keybox`
    /// then rewrites).
    pub fn read_keybox(bytes: &[u8], lenient: bool) -> Result<KeyboxDocument, ReplayError> {
        let text = Engine::text(bytes, "keybox")?;
        Ok(if lenient { KeyboxDocument::read(&text)? } else { KeyboxDocument::parse(&text)? })
    }

    /// The installed keybox (`keybox.xml`), read leniently; `None` when there is none.
    pub fn installed_keybox(&self) -> Result<Option<KeyboxDocument>, ReplayError> {
        match Files::read_optional(&self.config.keybox())? {
            Some(bytes) => Engine::read_keybox(&bytes, true).map(Some),
            None => Ok(None),
        }
    }

    /// Checks a keybox without installing it, with the certificate status list of `status_json`
    /// or the saved copy (`Engine::status_list`). `lenient` is passed to `read_keybox`: it is set
    /// only for the installed keybox and the one mirror known to serve broken markup.
    pub fn inspect_keybox(&mut self, bytes: &[u8], status_json: Option<&str>, lenient: bool) -> Result<KeyboxVerdict, ReplayError> {
        let document = Engine::read_keybox(bytes, lenient)?;
        let status = self.status_list(status_json);
        let clock = self.clock();
        Ok(Verifier::new(status.as_ref()).judge(&document, clock))
    }

    /// The verdict of the installed keybox at `clock`, judged with `status`; `None` when there
    /// is none.
    pub fn keybox_verdict(&self, status: Option<&StatusList>, clock: Clock) -> Result<Option<KeyboxVerdict>, ReplayError> {
        Ok(self.installed_keybox()?.map(|document| Verifier::new(status).judge(&document, clock)))
    }

    /// Installs a keybox after checking it: it must be read (`read_keybox`) and have at least one
    /// key whose private key matches its certificate (`KeyboxVerdict::is_installable`). With
    /// `KeyboxPolicy::NoDowngrade`, a keybox that ranks below the installed one is declined and
    /// the installed one kept; with `KeyboxPolicy::WhenNeeded`, also while the installed one
    /// stays usable beyond the margin. Both are judged with the certificate status list of
    /// `status_json` or the saved copy.
    ///
    /// What is written is never the offered text itself but its keys written again as a
    /// well-formed keybox (`KeyboxDocument::render`), with only the usable keys when there are
    /// any (`KeyboxVerdict::keys_to_write`). The keystore daemon then reads exactly the keys
    /// that were checked: none hidden by broken markup, and no revoked or untrusted key that it
    /// might prefer to a usable one. The keybox on disk is replaced atomically, and the one
    /// replaced is kept in the store.
    pub fn install_keybox(
        &mut self,
        bytes: &[u8],
        source: Option<String>,
        status_json: Option<&str>,
        policy: KeyboxPolicy,
        lenient: bool,
    ) -> Result<InstallReport, ReplayError> {
        self.install_keyboxes(vec![KeyboxCandidate { bytes: bytes.to_vec(), source, lenient }], status_json, policy)
    }

    /// Installs the best of several keyboxes offered together, as `install_keybox` installs one.
    /// Every candidate is read and judged; one that cannot be read or is not installable is left
    /// out with a warning, and the best of the rest is chosen (`KeyboxVerdict::is_better_than`:
    /// the highest rank, then the latest certified, then the first offered). The chosen keybox
    /// alone then meets the installed one under `policy`, so the installed keybox is replaced only
    /// when the best that every source offers may replace it.
    ///
    /// When no candidate is installable, a single candidate fails with its own error, and
    /// several with every reason.
    pub fn install_keyboxes(
        &mut self,
        candidates: Vec<KeyboxCandidate>,
        status_json: Option<&str>,
        policy: KeyboxPolicy,
    ) -> Result<InstallReport, ReplayError> {
        // Held against a concurrent `apply`, whose repair of a malformed keybox would otherwise
        // write the old keys over the one installed here.
        let lock = self.store.lock_apply()?;
        let status = self.status_list(status_json);
        let verifier = Verifier::new(status.as_ref());
        let clock = self.clock();
        let count = candidates.len();
        let mut failures: Vec<ReplayError> = Vec::new();
        let mut best: Option<(KeyboxDocument, KeyboxVerdict, Option<String>)> = None;
        for candidate in candidates {
            let name = candidate.source.clone().unwrap_or_else(|| "a keybox".to_string());
            let document = match Engine::read_keybox(&candidate.bytes, candidate.lenient) {
                Ok(document) => document,
                Err(error) => {
                    self.log.warning(format!("{name} cannot be read: {error}"));
                    failures.push(error);
                    continue;
                }
            };
            let verdict = verifier.judge(&document, clock);
            if !verdict.is_installable() {
                self.log.warning(format!("{name} has no key whose private key matches its certificate"));
                failures.push(ReplayError::Rejected(vec!["the keybox has no key whose private key matches its certificate".to_string()]));
                continue;
            }
            if best.as_ref().is_none_or(|(_, chosen, _)| verdict.is_better_than(chosen)) {
                best = Some((document, verdict, candidate.source));
            }
        }
        let Some((document, verdict, source)) = best else {
            if count == 1
                && let Some(error) = failures.pop()
            {
                return Err(error);
            }
            let mut reasons: Vec<String> = failures.iter().map(ToString::to_string).collect();
            if reasons.is_empty() {
                reasons.push("no keybox was offered".to_string());
            }
            return Err(ReplayError::Rejected(reasons));
        };
        if count > 1 {
            self.log.info(format!(
                "chose {} of {count} offered keyboxes: {} of {} key(s) usable",
                source.as_deref().unwrap_or("a keybox"),
                verdict.usable_keys(),
                verdict.keys.len()
            ));
        }
        if let Some(defect) = &verdict.defect {
            self.log.warning(format!("the keybox is not well-formed ({defect}); its keys were recovered and are written as a well-formed keybox"));
        }
        let path = self.config.keybox();
        let current = Files::read_optional(&path)?;
        if policy != KeyboxPolicy::Replace {
            // An installed keybox that cannot be read counts as none: the daemon cannot use it.
            let installed_document = current.as_deref().and_then(|bytes| Engine::read_keybox(bytes, true).ok());
            let installed = installed_document.as_ref().map(|document| verifier.judge(document, clock));
            let installed_later =
                policy.margin_seconds().and_then(|margin| installed_document.as_ref().map(|document| verifier.judge(document, clock.after(margin))));
            let declined = policy.declines(&verdict, installed.as_ref(), installed_later.as_ref());
            match declined {
                Some(Declined::NotNeeded) => self.log.info("the installed keybox stays usable beyond the expiry margin, so it is kept"),
                Some(Declined::Worse) => self.log.warning(format!(
                    "the installed keybox is better than the offered one, which is kept out: {} of {} offered key(s) are usable",
                    verdict.usable_keys(),
                    verdict.keys.len()
                )),
                None => {}
            }
            if declined.is_some() {
                let sha256 = current.as_deref().map(Files::sha256).unwrap_or_default();
                return Ok(InstallReport { sha256, changed: false, verdict: Some(verdict), source, dropped_keys: 0, declined, fingerprint: None });
            }
        }
        let indices = verdict.keys_to_write();
        let dropped_keys = verdict.keys.len() - indices.len();
        let rendered = document.select_keys(&indices).render();
        Journal::create_directory(&self.store, &self.layout.tricky_store(), KeystoreConfig::DIRECTORY_MODE)?;
        let sha256 = Files::sha256(rendered.as_bytes());
        let changed = current.as_deref() != Some(rendered.as_bytes());
        if changed {
            self.store.create()?;
            if let Some(previous) = &current {
                Files::write_atomic(&self.store.previous_keybox(), previous, Store::FILE_MODE)?;
            }
            Journal::write(&self.store, &path, rendered.as_bytes(), KeystoreConfig::KEYBOX_MODE)?;
            self.log.info(format!("installed a keybox: {} of {} key(s) usable now, {dropped_keys} left out", verdict.usable_keys(), verdict.keys.len()));
        }
        self.update_state(&lock, |state| {
            // The record describes the file as installed: the same bytes again leave the record
            // of the install that put them there, as `repair_keybox` changes only the hash of a
            // keybox it writes again. A missing record, or one of another file, is written.
            let kept = !changed && state.keybox.as_ref().is_some_and(|installed| installed.sha256 == sha256);
            if !kept {
                state.keybox = Some(InstalledFile { sha256: sha256.clone(), source: source.clone(), installed_at: Log::now() });
            }
        })?;
        Ok(InstallReport { sha256, changed, verdict: Some(verdict), source, dropped_keys, declined: None, fingerprint: None })
    }

    /// Writes the installed keybox again as a well-formed keybox when it is not well-formed XML
    /// (another tool put it there), so that the keystore daemon can read its keys. The daemon
    /// reads no key from such a file, so writing the recovered keys cannot leave it worse off;
    /// every recovered key is written, because without the status list no key is judged here.
    /// The original is kept in the store as the previous keybox. Returns whether the file was
    /// written.
    pub fn repair_keybox(&mut self, lock: &ApplyLock) -> Result<bool, ReplayError> {
        let path = self.config.keybox();
        let Some(bytes) = Files::read_optional(&path)? else { return Ok(false) };
        let document = Engine::read_keybox(&bytes, true)?;
        let Some(defect) = &document.defect else { return Ok(false) };
        self.log.warning(format!("the installed keybox is not well-formed ({defect}); it is written again with the keys recovered from it"));
        let rendered = document.render();
        self.store.create()?;
        Files::write_atomic(&self.store.previous_keybox(), &bytes, Store::FILE_MODE)?;
        Journal::write(&self.store, &path, rendered.as_bytes(), KeystoreConfig::KEYBOX_MODE)?;
        let sha256 = Files::sha256(rendered.as_bytes());
        self.update_state(lock, |state| {
            if let Some(installed) = &mut state.keybox {
                installed.sha256 = sha256;
            }
        })?;
        Ok(true)
    }

    /// The first certificate of each key of the installed keybox: the certificates of the keys
    /// that sign the chain of a persisted key generated with the current keybox.
    ///
    /// A keybox that cannot be read even leniently (not UTF-8, no key recoverable) gives no
    /// signers, as a missing one does: no key can be judged against it. It must not fail the
    /// caller, because `apply` and the boot hook would then stop half-way on every run, with
    /// the target list and the spoof flags written but nothing restarted and nothing recorded,
    /// for as long as such a file stays. `apply` and `status` warn of the unreadable keybox.
    pub fn keybox_signers(&self) -> Result<Vec<Vec<u8>>, ReplayError> {
        let Some(bytes) = Files::read_optional(&self.config.keybox())? else { return Ok(Vec::new()) };
        let Ok(document) = Engine::read_keybox(&bytes, true) else { return Ok(Vec::new()) };
        Ok(document.keys().filter_map(|key| key.certificates.first().map(|certificate| certificate.der.clone())).collect())
    }
}
