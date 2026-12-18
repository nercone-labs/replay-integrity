use crate::{
    ApplyLock, Clock, Component, Engine, Files, Fingerprint, FingerprintReport, InstallReport, InstalledFile, Journal, KeystoreConfig, Log, Module, PatchDate,
    ReplayError, Settings, SpoofFlags, Store,
};

impl Engine {
    /// Reads a fingerprint and reports what it says and its problems, without installing it.
    pub fn inspect_fingerprint(&mut self, bytes: &[u8]) -> Result<FingerprintReport, ReplayError> {
        let fingerprint = Fingerprint::read(&Engine::text(bytes, "fingerprint")?)?;
        // A fingerprint is judged by its expiry alone, which a clock before the epoch never passes.
        Ok(fingerprint.report(Clock::system().now.seconds))
    }

    /// Installs a fingerprint (`custom.pif.prop`, or `custom.pif.json` converted to it) after
    /// checking it has no problems. It is kept in the store in the prop format, and written with
    /// the spoof flags of `settings` and its security patch where PlayIntegrityFork and
    /// TEESimulator-RS read them (`apply_fingerprint`).
    pub fn install_fingerprint(&mut self, bytes: &[u8], source: Option<String>, settings: &Settings) -> Result<InstallReport, ReplayError> {
        // Held against a concurrent `apply`, which would otherwise write the files of the
        // previous fingerprint over those written here.
        let lock = self.store.lock_apply()?;
        let fingerprint = Fingerprint::read(&Engine::text(bytes, "fingerprint")?)?;
        let report = fingerprint.report(Clock::system().now.seconds);
        if !report.problems.is_empty() {
            return Err(ReplayError::Rejected(vec!["the fingerprint has problems (see the report)".to_string()]));
        }
        let rendered = fingerprint.file.render();
        let path = self.store.fingerprint();
        let changed = Files::read_optional(&path)?.as_deref() != Some(rendered.as_bytes());
        self.store.create()?;
        if changed {
            Files::write_atomic(&path, rendered.as_bytes(), Store::FILE_MODE)?;
        }
        self.apply_fingerprint(&lock, &fingerprint, &settings.spoof_flags(Engine::sdk()))?;
        let sha256 = Files::sha256(rendered.as_bytes());
        self.update_state(&lock, |state| {
            // As in `install_keybox`: the record describes the file as installed, and the same
            // bytes again leave the record of the install that put them there.
            let kept = !changed && state.fingerprint.as_ref().is_some_and(|installed| installed.sha256 == sha256);
            if !kept {
                state.fingerprint = Some(InstalledFile { sha256: sha256.clone(), source, installed_at: Log::now() });
            }
        })?;
        if changed {
            self.log.info(format!("installed a fingerprint of {}", report.fingerprint.as_deref().unwrap_or("an unknown build")));
        }
        Ok(InstallReport { sha256, changed, verdict: None, source: None, dropped_keys: 0, declined: None, fingerprint: Some(report) })
    }

    /// The installed fingerprint (`Store::fingerprint`), if any.
    pub fn installed_fingerprint(&self) -> Result<Option<Fingerprint>, ReplayError> {
        Ok(Files::read_optional(&self.store.fingerprint())?.map(|bytes| Fingerprint::parse(&String::from_utf8_lossy(&bytes))))
    }

    /// Writes `fingerprint` with the spoof flags `spoof` where PlayIntegrityFork reads it
    /// (`write_integrity_fingerprint`), and its security patch where TEESimulator-RS reads it
    /// (`write_security_patch`). Returns the patch that was written.
    pub fn apply_fingerprint(&mut self, _lock: &ApplyLock, fingerprint: &Fingerprint, spoof: &SpoofFlags) -> Result<Option<PatchDate>, ReplayError> {
        self.write_integrity_fingerprint(&fingerprint.with_settings(spoof)?)?;
        let patch = fingerprint.security_patch();
        if let Some(patch) = patch {
            self.write_security_patch(patch)?;
        }
        Ok(patch)
    }

    /// Writes `custom.pif.prop` into the installed PlayIntegrityFork module and into its update
    /// that waits for the next boot, if any, where it differs. The update replaces the installed
    /// directory at that boot, and Magisk runs the early boot hook before it does so: a file
    /// written only into the installed directory would be lost with it, and the module would
    /// start with the fingerprint of its installation until the next repair. Returns whether the
    /// module is installed.
    pub fn write_integrity_fingerprint(&mut self, fingerprint: &Fingerprint) -> Result<bool, ReplayError> {
        let Some(module) = Module::read(&self.layout, Component::Integrity.module_id()) else {
            self.log.warning("PlayIntegrityFork is not installed; its custom.pif.prop is not written");
            return Ok(false);
        };
        let contents = fingerprint.file.render();
        let mut paths = Vec::new();
        if module.installed {
            paths.push(self.config.custom_pif());
        }
        if module.update_pending {
            paths.push(module.next_directory(&self.layout).join(KeystoreConfig::CUSTOM_PIF));
        }
        for path in paths {
            Journal::write(&self.store, &path, contents.as_bytes(), KeystoreConfig::CONFIG_MODE)?;
        }
        Ok(true)
    }

    /// Writes `security_patch.txt` for `patch`, where it differs.
    pub fn write_security_patch(&mut self, patch: PatchDate) -> Result<(), ReplayError> {
        Journal::create_directory(&self.store, &self.layout.tricky_store(), KeystoreConfig::DIRECTORY_MODE)?;
        let contents = KeystoreConfig::security_patch_contents(patch);
        Journal::write(&self.store, &self.config.security_patch(), contents.as_bytes(), KeystoreConfig::CONFIG_MODE).map(|_| ())
    }

    /// The patch that `security_patch.txt` sets for every application, when the file is in the
    /// form this engine writes (`KeystoreConfig::security_patch_of`). `None` when the file is
    /// missing or cannot be read: the patch is then not compared, and the keys are still
    /// compared by their signers.
    pub fn configured_patch(&self) -> Option<PatchDate> {
        let bytes = Files::read_optional(&self.config.security_patch()).ok()??;
        std::str::from_utf8(&bytes).ok().and_then(KeystoreConfig::security_patch_of)
    }
}
