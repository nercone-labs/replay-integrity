use android::PackageManager;

use crate::{ApplyLock, Engine, Files, Journal, KeystoreConfig, ReplayError, Settings, TargetList};

impl Engine {
    /// Builds `target.txt` from the installed packages and `settings` (`write_targets`), under the
    /// lock of `apply`, so that it is never written from settings that an `apply` or the package
    /// watcher has just replaced.
    pub fn build_targets(&mut self, settings: &Settings) -> Result<TargetList, ReplayError> {
        let lock = self.store.lock_apply()?;
        self.write_targets(&lock, settings)
    }

    /// Builds `target.txt` from the installed packages and `settings`, and writes it when it
    /// differs from the file on disk. It needs a working package manager: a failure leaves
    /// `target.txt` as it is, rather than replacing it with a list that lacks the installed
    /// applications.
    pub fn write_targets(&mut self, _lock: &ApplyLock, settings: &Settings) -> Result<TargetList, ReplayError> {
        let (installed, third_party) = self.installed_packages()?;
        let list = TargetList::build(&installed, &third_party, settings);
        Journal::create_directory(&self.store, &self.layout.tricky_store(), KeystoreConfig::DIRECTORY_MODE)?;
        if Journal::write(&self.store, &self.config.target(), list.render().as_bytes(), KeystoreConfig::CONFIG_MODE)? {
            self.log.info(format!("target.txt now lists {} package(s)", list.targets.len()));
        }
        Ok(list)
    }

    /// The installed packages and the third-party ones among them, of every user. Those of the
    /// system user must be listed (`PackageManager::installed`); each other user's are added when
    /// they can be listed, and a user that cannot be listed is skipped with a warning, so that
    /// another user or profile never makes the list shorter than that of the system user.
    pub fn installed_packages(&mut self) -> Result<(Vec<String>, Vec<String>), ReplayError> {
        let mut installed = PackageManager::installed()?;
        let mut third_party = PackageManager::third_party()?;
        let users = match PackageManager::users() {
            Ok(users) => users,
            Err(error) => {
                self.log.warning(format!("the users cannot be listed; only the packages of the system user are targets: {error}"));
                Vec::new()
            }
        };
        for user in users.into_iter().filter(|user| *user != 0) {
            match (PackageManager::installed_for(user), PackageManager::third_party_for(user)) {
                (Ok(packages), Ok(third)) => {
                    for (list, added) in [(&mut installed, packages), (&mut third_party, third)] {
                        for package in added {
                            if !list.contains(&package) {
                                list.push(package);
                            }
                        }
                    }
                }
                (Err(error), _) | (_, Err(error)) => self.log.warning(format!("the packages of user {user} cannot be listed and are left out: {error}")),
            }
        }
        Ok((installed, third_party))
    }

    /// The packages of `target.txt`, if it exists.
    pub fn targets(&self) -> Result<Option<TargetList>, ReplayError> {
        Ok(Files::read_optional(&self.config.target())?.map(|bytes| TargetList::parse(&String::from_utf8_lossy(&bytes))))
    }
}
