use std::path::Path;

use android::{DeviceKeystore, KeyDeletion, PackageList};
use attestation::{StatusList, TrustAnchors};

use crate::{
    ApplyLock, Clock, Component, Engine, Flavor, Journal, KeyCategory, KeyRemovalSettings, OutdatedKey, OutdatedReason, PersistedKey, ReplayError, TargetList,
};

impl Engine {
    /// The keys TEESimulator-RS persisted for applications (`PersistedKey::list`).
    pub fn persisted_keys(&mut self) -> Result<Vec<PersistedKey>, ReplayError> {
        PersistedKey::list(&self.layout.tricky_store().join(PersistedKey::DIRECTORY), &mut self.log)
    }

    /// The persisted keys that were attested with what is no longer configured, each with the
    /// reasons (`OutdatedReason`), its category (`KeyCategory`), and whether `removal` removes
    /// it in a repair:
    ///
    /// - every key whose chain was signed by a key that is not in the current keybox: its
    ///   attestation fails once the old keybox is revoked or expires. Whether that chain is
    ///   already unusable is judged now, with `status` for revocation;
    /// - the key of the Play Integrity API (`KeyCategory::Integrity`) when it attests a security
    ///   patch other than the configured one (`configured_patch`): it contradicts the patch of the
    ///   spoofed build.
    ///
    /// The patch is compared for the integrity key only. Another key may hold what the user
    /// enrolled with it (a card for tap-and-pay, a passkey, a banking application's enrolment),
    /// which deleting it on every monthly patch would lose; and a genuine device keeps the patch
    /// of a key's generation in its certificate too, so an older patch alone is no fault.
    ///
    /// Without a keybox, no key is outdated: there is nothing to compare with, and a key made
    /// again would not be attested either.
    pub fn outdated_keys(&mut self, removal: &KeyRemovalSettings, status: Option<&StatusList>) -> Result<Vec<OutdatedKey>, ReplayError> {
        let signers = self.keybox_signers()?;
        if signers.is_empty() {
            return Ok(Vec::new());
        }
        let signers: Vec<&[u8]> = signers.iter().map(Vec::as_slice).collect();
        let patch = self.configured_patch();
        // Without the package list, the packages of a key come from its attestation alone.
        let packages = PackageList::read_from(&self.layout.packages_list()).unwrap_or_default();
        let anchors = TrustAnchors::google();
        let now = Clock::system().now;
        let mut outdated = Vec::new();
        for key in self.persisted_keys()? {
            let description = key.key_description();
            let key_packages = key.packages(description.as_ref(), &packages);
            let category = KeyCategory::of(&key, &key_packages);
            let mut reasons = Vec::new();
            if key.is_signed_by_other(&signers) {
                let unusable = key.signer_problems(now, status, &anchors).is_some_and(|problems| PersistedKey::is_unusable(&problems));
                reasons.push(OutdatedReason::OldKeybox { unusable });
            }
            if category == KeyCategory::Integrity
                && let (Some(patch), Some(description)) = (patch, &description)
                && patch.differs_from_attested(description)
            {
                reasons.push(OutdatedReason::OldPatch);
            }
            if reasons.is_empty() {
                continue;
            }
            let removed_by_repair = OutdatedKey::is_removed_by(category, &reasons, removal);
            outdated.push(OutdatedKey { key, category, packages: key_packages, reasons, removed_by_repair });
        }
        Ok(outdated)
    }

    /// The outdated persisted keys judged by `settings`, with `status_json` or the copy of the
    /// certificate status list that `apply` saved.
    pub fn outdated_keys_of(&mut self, settings: &crate::Settings, status_json: Option<&str>) -> Result<Vec<OutdatedKey>, ReplayError> {
        let status = self.status_list(status_json);
        self.outdated_keys(&settings.key_removal, status.as_ref())
    }

    /// The outdated persisted keys that a repair with `removal` removes: the stale keys.
    pub fn stale_keys(&mut self, removal: &KeyRemovalSettings, status: Option<&StatusList>) -> Result<Vec<OutdatedKey>, ReplayError> {
        Ok(self.outdated_keys(removal, status)?.into_iter().filter(|key| key.removed_by_repair).collect())
    }

    /// The target list that the removal of a stale key judges with, or `None` when `target.txt`
    /// cannot be read. A list that cannot be read is not a list without targets: the removal goes
    /// on — a key whose application cannot be told a target has its file removed alone, as the
    /// only repair possible — but the warning says so, because the key of the device under the
    /// alias is then kept, and the next `apply` tries again.
    fn stale_key_targets(&mut self) -> Option<TargetList> {
        match self.targets() {
            Ok(targets) => targets,
            Err(error) => {
                self.log.warning(format!(
                    "target.txt cannot be read, so no package counts as a target and the keys of the device under the aliases are kept: {error}"
                ));
                None
            }
        }
    }

    /// Removes the stale persisted keys (`stale_keys`), so that each application makes its key
    /// again, attested with the current keybox and patch. Returns how many were removed, how
    /// many were kept because they could not be removed, and how many outdated keys `removal`
    /// keeps. How one key is removed is `remove_stale_key`.
    pub fn remove_stale_keys(
        &mut self,
        lock: &ApplyLock,
        removal: &KeyRemovalSettings,
        status: Option<&StatusList>,
    ) -> Result<(usize, usize, usize), ReplayError> {
        let keystore = DeviceKeystore::new(self.layout.keystore_client());
        let targets = self.stale_key_targets();
        let (mut removed, mut kept, mut left) = (0, 0, 0);
        for outdated in self.outdated_keys(removal, status)? {
            if !outdated.removed_by_repair {
                left += 1;
            } else if self.remove_stale_key(lock, &keystore, &outdated, targets.as_ref()) {
                removed += 1;
            } else {
                kept += 1;
            }
        }
        if left > 0 {
            self.log.info(format!("kept {left} outdated persisted key(s), as the settings say; they can be removed one by one"));
        }
        Ok((removed, kept, left))
    }

    /// Removes the outdated persisted keys of the user `uid` under `alias`, whatever the settings
    /// keep, as `remove_stale_keys` removes a key: the user chose to lose what was enrolled with
    /// them. A key that is not outdated is never removed: it is current, and removing it would
    /// lose its enrolment for nothing. `alias` is compared with the alias as it is reported, so
    /// a key whose alias is not read exactly can be removed too; its file alone is removed, as a
    /// repair does. Returns how many were removed and how many were kept because they could not
    /// be removed; no such key is an error. It holds the lock of `apply`, so that the two never
    /// delete under one alias at once.
    pub fn remove_key(&mut self, uid: u32, alias: &str, status_json: Option<&str>) -> Result<(usize, usize), ReplayError> {
        let lock = self.store.lock_apply()?;
        let status = self.status_list(status_json);
        let matching: Vec<OutdatedKey> = self
            .outdated_keys(&KeyRemovalSettings::default(), status.as_ref())?
            .into_iter()
            .filter(|outdated| outdated.key.uid == uid && outdated.key.alias == alias)
            .collect();
        if matching.is_empty() {
            return Err(ReplayError::Rejected(vec![format!("uid {uid} has no outdated persisted key under the alias \"{alias}\"")]));
        }
        let keystore = DeviceKeystore::new(self.layout.keystore_client());
        let targets = self.stale_key_targets();
        let (mut removed, mut kept) = (0, 0);
        for outdated in matching {
            if self.remove_stale_key(&lock, &keystore, &outdated, targets.as_ref()) {
                removed += 1;
            } else {
                kept += 1;
            }
        }
        Ok((removed, kept))
    }

    /// Removes one stale persisted key. Returns whether it was removed; a key that was kept is
    /// warned about, and the next `apply` tries again.
    ///
    /// A key is deleted through the keystore, as the application that owns it, until the
    /// keystore has no key under its alias (`delete_through_keystore`): TEESimulator-RS answers
    /// for its own key, and the device's keystore for a key of its own under the same alias.
    /// Such a device key is left over from a time when TEESimulator-RS did not generate the
    /// application's keys (it was not a target, or not in `Generate` mode). Removing only the
    /// persisted file would make it the application's key again, and TEESimulator-RS serves it
    /// unpatched to a `Generate` target, with the device's own root of trust: an unlocked or
    /// self-signed boot fails attestation until the application happens to make a new key.
    ///
    /// The file alone is removed instead:
    ///
    /// - when TEESimulator-RS does not hide the device's key (`unhidden_reason`): a device key
    ///   under the alias is then the application's own key, in use, and the persisted file is
    ///   inert;
    /// - when the keystore cannot be asked for the key (`keystore_obstacle`), as the only repair
    ///   possible, with a warning.
    pub fn remove_stale_key(&mut self, _lock: &ApplyLock, keystore: &DeviceKeystore, outdated: &OutdatedKey, targets: Option<&TargetList>) -> bool {
        let key = &outdated.key;
        let name = format!("uid {} ({})", key.uid, key.alias);
        if let Some(reason) = self.unhidden_reason(outdated, targets) {
            if !self.remove_key_file(&key.path, &name) {
                return false;
            }
            self.log.info(format!(
                "removed a stale persisted key of {name}; {reason}, so a key of the device's keystore under that alias is the application's own and is left alone"
            ));
            return true;
        }
        if let Some(reason) = self.keystore_obstacle(keystore, key) {
            if !self.remove_key_file(&key.path, &name) {
                return false;
            }
            self.log.warning(format!(
                "removed a stale persisted key of {name}; {reason}, so a key of the device's keystore under that alias, if there is one, is not deleted and becomes the application's key"
            ));
            return true;
        }
        self.delete_through_keystore(keystore, key, &name)
    }

    /// Why TEESimulator-RS does not hide a key of the device's keystore under the alias of
    /// `outdated`; `None` when it does. It hides one only while it runs and the key's application
    /// is a target of `targets` (`target.txt`; without a list, no package is a target):
    ///
    /// - The supported module (`Flavor::Supported`) must be installed and active. A module that
    ///   waits for the next boot in `modules_update` does not run yet; one disabled or being
    ///   removed since the last boot still runs until the next one, and is taken as not active,
    ///   which only gives up the deletion, never deletes a key in use. Another module under the
    ///   same ID handles keys in its own way, which was not verified, and does not write the
    ///   format of these files: they are leftovers.
    /// - For a package that is not a target, TEESimulator-RS passes the deletion to keystore2,
    ///   which would delete the application's own key.
    pub fn unhidden_reason(&self, outdated: &OutdatedKey, targets: Option<&TargetList>) -> Option<String> {
        let state = Component::Keystore.state(&self.layout);
        let active = state.flavor == Some(Flavor::Supported) && state.module.as_ref().is_some_and(|module| module.installed && module.is_active());
        if !active {
            return Some(format!("{} is not active", Component::Keystore.module_name()));
        }
        let target = targets.is_some_and(|list| list.packages().any(|package| outdated.packages.iter().any(|name| name == package)));
        if !target {
            return Some("its application is not a target".to_string());
        }
        None
    }

    /// Why the keystore cannot be asked to delete `key`; `None` when it can. The client must
    /// exist; it runs as the user of the key, which must be an application's
    /// (`PersistedKey::is_of_application`), never root or a service of the system; and the
    /// alias must reach it exactly: read exactly from the file (`PersistedKey::alias_exact`), and
    /// not empty, in ASCII and without NUL (`DeviceKeystore::can_name`), because the client reads
    /// it with `GetSwitchValueASCII`, which gives an empty string for any other text, an empty
    /// alias names no key of the file, and an argument ends at a NUL.
    pub fn keystore_obstacle(&self, keystore: &DeviceKeystore, key: &PersistedKey) -> Option<String> {
        if !keystore.is_available() {
            Some(format!("{} does not exist", self.layout.device_path(&keystore.client).display()))
        } else if !key.is_of_application() {
            Some(format!("its user {} is not an application's, and the keystore is asked as an application only", key.uid))
        } else if !key.alias_exact {
            Some("its alias cannot be read exactly".to_string())
        } else if !DeviceKeystore::can_name(&key.alias) || key.alias.contains('\0') {
            Some("the keystore client takes only aliases that are ASCII, not empty and without NUL".to_string())
        } else {
            None
        }
    }

    /// Deletes the keys under the alias of `key` through the keystore, as the application that
    /// owns it, until the keystore has none (at most `stale_key_deletions` times), then removes
    /// the file if it is still there. Returns whether the key was removed.
    ///
    /// When the keystore cannot delete the alias at all (the client fails, keystore2 cannot be
    /// reached, the engine cannot run the client as the application), the key is kept and
    /// reported as stale, and the next `apply` tries again: removing it would bring the
    /// device's key back, which is worse than a chain from an older keybox that may still be
    /// valid.
    fn delete_through_keystore(&mut self, keystore: &DeviceKeystore, key: &PersistedKey, name: &str) -> bool {
        // The keystore deletes the file with the key; a copy is kept first, so that removing the
        // engine can put it back. The keys of the device's keystore cannot be restored.
        if let Err(error) = Journal::before_removal(&self.store, &key.path) {
            self.log.warning(format!("kept a stale persisted key of {name} for a later repair: it cannot be backed up: {error}"));
            return false;
        }
        let mut deleted = 0;
        let mut cleared = false;
        while deleted < self.stale_key_deletions {
            // An application's group is its user: Android gives each one a group of the same
            // number.
            match keystore.delete(key.uid, key.uid, &key.alias) {
                Ok(KeyDeletion::Deleted) => deleted += 1,
                Ok(KeyDeletion::NotFound) => {
                    cleared = true;
                    break;
                }
                Err(error) if deleted == 0 => {
                    self.log.warning(format!("kept a stale persisted key of {name} for a later repair: the keystore cannot delete it: {error}"));
                    return false;
                }
                // TEESimulator-RS has already deleted its key and the file with it: there is no
                // stale key left to keep, only a device key that may now be the application's.
                Err(error) => {
                    if !self.remove_key_file(&key.path, name) {
                        return false;
                    }
                    self.log.warning(format!(
                        "removed a stale persisted key of {name}, but the keystore failed after deleting {deleted} key(s) under that alias, so a key of the device's keystore under it may remain and become the application's key: {error}"
                    ));
                    return true;
                }
            }
        }
        if !self.remove_key_file(&key.path, name) {
            return false;
        }
        if cleared {
            self.log.info(format!("removed a stale persisted key of {name}: the keystore deleted {deleted} key(s) under that alias"));
        } else {
            self.log.warning(format!(
                "removed a stale persisted key of {name}: the keystore deleted {deleted} key(s) under that alias without running out of them; the application seems to make its key again"
            ));
        }
        true
    }

    /// Removes the file of a stale persisted key (`name` for the log). A file that cannot be
    /// removed is warned about and the key counts as kept, so that one file (immutable, on a file
    /// system that turned read-only) does not stop the repair of the others, nor the rest of
    /// `apply`; the next `apply` tries again.
    fn remove_key_file(&mut self, path: &Path, name: &str) -> bool {
        match Journal::remove(&self.store, path) {
            Ok(_) => true,
            Err(error) => {
                self.log.warning(format!("kept a stale persisted key of {name} for a later repair: its file cannot be removed: {error}"));
                false
            }
        }
    }
}
