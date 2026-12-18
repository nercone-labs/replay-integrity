use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{Files, Layout, Log, Module, ReplayError, Store};

/// What a file outside the store was before the engine first changed it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Original {
    /// The file did not exist.
    Absent,
    /// The file existed; its bytes are kept in the store as `backup` (a name in `Journal::BACKUP`)
    /// with its mode.
    Kept { backup: String, mode: u32 },
}

/// A file outside the store that the engine wrote or removed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JournaledFile {
    pub path: PathBuf,
    pub original: Original,
    /// The SHA-256 of what the engine left at `path`, or `None` when it removed the file. A file
    /// that no longer is what the engine left was changed by someone else since, and is not
    /// restored over that change.
    pub left: Option<String>,
    /// While a change of the file is under way, what the engine had left before it (`left` of
    /// that time): `left` names the change before it is made, so a change that fails or is cut
    /// off leaves the file as it was, which is the engine's all the same. Cleared once the change
    /// is made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changing_from: Option<Left>,
}

/// What the engine left at a path before a change: the SHA-256 of the file, or nothing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Left {
    pub sha256: Option<String>,
}

impl JournaledFile {
    /// Whether `current` (the file's bytes, or `None` when it does not exist) is what the engine
    /// left there: after its last change, or before a change that may not have been made.
    pub fn is_ours(&self, current: Option<&[u8]>) -> bool {
        let current = current.map(Files::sha256);
        current == self.left || self.changing_from.as_ref().is_some_and(|before| before.sha256 == current)
    }
}

/// A module the engine installed with the root manager.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JournaledModule {
    pub id: String,
    /// The name, in `Journal::BACKUP`, of the copy of the module's directory as it was before the
    /// first installation, or `None` when the module was not installed then.
    pub backup: Option<String>,
}

/// What the engine changed outside its store, with what to restore, so that removing it
/// (`Engine::uninstall`) leaves the device as it was before it was used (`journal.json` of the
/// store, with the copies in `backup/`).
///
/// Every change is recorded before it is made, so that a crash in between never leaves a change
/// the journal does not know; recording a change that then did not happen costs nothing, because
/// restoring compares with what is there. The first change of a path records its original; later
/// changes only record what the engine left. What someone else changed since the engine's last
/// change (another module, the user) is left as it is: the journal restores only what is still
/// the engine's.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Journal {
    pub files: Vec<JournaledFile>,
    /// Directories outside the store that did not exist until the engine created them, in the
    /// order they were created.
    pub directories: Vec<PathBuf>,
    pub modules: Vec<JournaledModule>,
}

impl Journal {
    pub const FILE: &'static str = "journal.json";
    /// The directory of the store that holds the copies of originals.
    pub const BACKUP: &'static str = "backup";
    /// The lock of the journal: every change of it is read, changed and saved under the lock,
    /// whatever lock of the store its caller holds (the operations and the package watcher hold
    /// different ones), so that no record is lost to a change made at the same time.
    pub const LOCK: &'static str = "journal.lock";

    pub fn path(store: &Store) -> PathBuf {
        store.directory.join(Journal::FILE)
    }

    pub fn backup_directory(store: &Store) -> PathBuf {
        store.directory.join(Journal::BACKUP)
    }

    /// Takes the lock of the journal (`Journal::LOCK`), waiting for it; held until the returned
    /// file is dropped.
    pub fn lock(store: &Store) -> Result<File, ReplayError> {
        store.create()?;
        Files::lock(&store.directory.join(Journal::LOCK), Store::FILE_MODE)
    }

    /// The journal of `store`; an empty one when there is none. A journal that cannot be decoded
    /// is an error: an empty one in its place would forget what must be restored.
    pub fn load(store: &Store) -> Result<Journal, ReplayError> {
        let path = Journal::path(store);
        match Files::read_optional(&path)? {
            None => Ok(Journal::default()),
            Some(bytes) => {
                serde_json::from_slice(&bytes).map_err(|error| ReplayError::Rejected(vec![format!("the journal {} cannot be read: {error}", path.display())]))
            }
        }
    }

    pub fn save(&self, store: &Store) -> Result<(), ReplayError> {
        store.create()?;
        let json = serde_json::to_vec_pretty(self).map_err(|error| ReplayError::io("serialize the journal", std::io::Error::other(error)))?;
        Files::write_atomic(&Journal::path(store), &json, Store::FILE_MODE)
    }

    /// Records the original of `path` when this is the first change of it: a copy of the file in
    /// the store, or that it did not exist. Saved before the caller changes the file.
    fn remember(&mut self, store: &Store, path: &Path) -> Result<usize, ReplayError> {
        if let Some(index) = self.files.iter().position(|file| file.path == path) {
            return Ok(index);
        }
        let original = match fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Original::Absent,
            Err(error) => return Err(ReplayError::io_at("read", path, error)),
            Ok(metadata) if !metadata.is_file() => return Err(ReplayError::refused(format!("{} is not a regular file", path.display()))),
            Ok(metadata) => {
                let backup = format!("file-{}", self.files.len());
                let directory = Journal::backup_directory(store);
                Files::create_directory(&directory, Store::DIRECTORY_MODE)?;
                Files::write_atomic(&directory.join(&backup), &Files::read(path)?, Store::FILE_MODE)?;
                Original::Kept { backup, mode: metadata.permissions().mode() & 0o7777 }
            }
        };
        let left = match &original {
            Original::Absent => None,
            Original::Kept { backup, .. } => Some(Files::sha256(&Files::read(&Journal::backup_directory(store).join(backup))?)),
        };
        self.files.push(JournaledFile { path: path.to_path_buf(), original, left, changing_from: None });
        self.save(store)?;
        Ok(self.files.len() - 1)
    }

    /// Records the original of `path` before something other than the engine removes it on the
    /// engine's request (the keystore, which deletes the file of a key it deletes), as `remove`
    /// records it. A file that is then not removed stays as it was, which restoring leaves alone.
    pub fn before_removal(store: &Store, path: &Path) -> Result<(), ReplayError> {
        let _lock = Journal::lock(store)?;
        let mut journal = Journal::load(store)?;
        // Whether the file is then removed is not known here: the record of the change stays.
        journal.begin_change(store, path, None)?;
        Ok(())
    }

    /// Writes `bytes` to `path` with `mode` (`Files::write_if_changed`), recording it first.
    /// Returns whether the file changed.
    pub fn write(store: &Store, path: &Path, bytes: &[u8], mode: u32) -> Result<bool, ReplayError> {
        let _lock = Journal::lock(store)?;
        let mut journal = Journal::load(store)?;
        let index = journal.begin_change(store, path, Some(Files::sha256(bytes)))?;
        let changed = Files::write_if_changed(path, bytes, mode)?;
        journal.end_change(store, index)?;
        Ok(changed)
    }

    /// Removes the file `path`, keeping a copy of it first. Returns whether there was one.
    pub fn remove(store: &Store, path: &Path) -> Result<bool, ReplayError> {
        // The original is what is restored, so a removal only records that nothing is left.
        let _lock = Journal::lock(store)?;
        let mut journal = Journal::load(store)?;
        let index = journal.begin_change(store, path, None)?;
        let removed = Files::remove(path)?;
        journal.end_change(store, index)?;
        Ok(removed)
    }

    /// Records, before it is made, that the engine changes `path` to leave `left` there (the
    /// SHA-256 of the new bytes, or `None` for a removal), with what it left before
    /// (`JournaledFile::changing_from`). Returns the index of the file's record.
    fn begin_change(&mut self, store: &Store, path: &Path, left: Option<String>) -> Result<usize, ReplayError> {
        let index = self.remember(store, path)?;
        let file = &mut self.files[index];
        if file.left != left {
            file.changing_from = Some(Left { sha256: file.left.take() });
            file.left = left;
            self.save(store)?;
        }
        Ok(index)
    }

    /// Records that the change `begin_change` recorded is made.
    fn end_change(&mut self, store: &Store, index: usize) -> Result<(), ReplayError> {
        if self.files[index].changing_from.take().is_some() {
            self.save(store)?;
        }
        Ok(())
    }

    /// Creates `directory` with `mode` when it does not exist, recording it first. A directory
    /// that exists is left as it is and not recorded.
    pub fn create_directory(store: &Store, directory: &Path, mode: u32) -> Result<(), ReplayError> {
        if directory.is_dir() {
            return Ok(());
        }
        let _lock = Journal::lock(store)?;
        let mut journal = Journal::load(store)?;
        if !journal.directories.iter().any(|known| known == directory) {
            journal.directories.push(directory.to_path_buf());
            journal.save(store)?;
        }
        Files::create_directory(directory, mode)
    }

    /// Records the module `id` before the engine installs it: a copy of its directory when it is
    /// installed now and was not recorded before.
    pub fn before_module(store: &Store, layout: &Layout, id: &str) -> Result<(), ReplayError> {
        let _lock = Journal::lock(store)?;
        let mut journal = Journal::load(store)?;
        if journal.modules.iter().any(|module| module.id == id) {
            return Ok(());
        }
        let directory = layout.modules().join(id);
        let backup = if directory.is_dir() {
            let name = format!("module-{id}");
            let target = Journal::backup_directory(store).join(&name);
            Files::create_directory(&Journal::backup_directory(store), Store::DIRECTORY_MODE)?;
            Journal::copy_tree(&directory, &target)?;
            Some(name)
        } else {
            None
        };
        journal.modules.push(JournaledModule { id: id.to_string(), backup });
        journal.save(store)
    }

    /// Copies the directory `from` to `to`, with the owners, the modes and the SELinux labels of
    /// the files (`copy_attributes`); a `to` that exists is removed first. Symbolic links are
    /// copied as links.
    pub fn copy_tree(from: &Path, to: &Path) -> Result<(), ReplayError> {
        if to.exists() {
            fs::remove_dir_all(to).map_err(|error| ReplayError::io_at("remove", to, error))?;
        }
        fs::create_dir(to).map_err(|error| ReplayError::io_at("create", to, error))?;
        for entry in fs::read_dir(from).map_err(|error| ReplayError::io_at("list", from, error))? {
            let entry = entry.map_err(|error| ReplayError::io_at("list", from, error))?;
            let source = entry.path();
            let target = to.join(entry.file_name());
            let kind = entry.file_type().map_err(|error| ReplayError::io_at("read", &source, error))?;
            if kind.is_dir() {
                Journal::copy_tree(&source, &target)?;
            } else if kind.is_symlink() {
                let link = fs::read_link(&source).map_err(|error| ReplayError::io_at("read", &source, error))?;
                std::os::unix::fs::symlink(&link, &target).map_err(|error| ReplayError::io_at("create", &target, error))?;
                Journal::copy_attributes(&source, &target)?;
            } else {
                fs::copy(&source, &target).map_err(|error| ReplayError::io_at("copy", &source, error))?;
                Journal::copy_attributes(&source, &target)?;
            }
        }
        Journal::copy_attributes(from, to)
    }

    /// Gives `to` the owner, the mode (not of a symbolic link) and the SELinux label
    /// (`security.selinux`) of `from`: a root manager's installer labels the files of a module,
    /// and a module whose files lost their label may no longer be mounted over the system.
    pub fn copy_attributes(from: &Path, to: &Path) -> Result<(), ReplayError> {
        let metadata = fs::symlink_metadata(from).map_err(|error| ReplayError::io_at("read", from, error))?;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::os::unix::fs::MetadataExt;
            std::os::unix::fs::lchown(to, Some(metadata.uid()), Some(metadata.gid())).map_err(|error| ReplayError::io_at("set the owner of", to, error))?;
            let mut label = Vec::with_capacity(256);
            match rustix::fs::lgetxattr(from, Journal::SELINUX, rustix::buffer::spare_capacity(&mut label)) {
                Ok(_) => rustix::fs::lsetxattr(to, Journal::SELINUX, &label, rustix::fs::XattrFlags::empty())
                    .map_err(|error| ReplayError::io_at("set the SELinux label of", to, error.into()))?,
                // No label to copy: a file system or a system without SELinux.
                Err(rustix::io::Errno::NODATA | rustix::io::Errno::NOTSUP) => {}
                Err(error) => return Err(ReplayError::io_at("read the SELinux label of", from, error.into())),
            }
        }
        if !metadata.file_type().is_symlink() {
            // After the owner, which clears the set-user-ID and set-group-ID bits.
            fs::set_permissions(to, metadata.permissions()).map_err(|error| ReplayError::io_at("set the mode of", to, error))?;
        }
        Ok(())
    }

    /// The extended attribute of a file's SELinux label.
    pub const SELINUX: &'static str = "security.selinux";

    /// Restores everything the journal records, in the reverse order of the changes, and returns
    /// what could not be restored. A file someone else changed since the engine's last change is
    /// left, with a warning; a directory the engine created is removed only while it is empty; a
    /// module the engine installed is removed by the root manager at the next boot, and one that
    /// was installed before gets its earlier directory back (in effect at the next boot).
    pub fn restore(&self, store: &Store, layout: &Layout, log: &mut Log) -> Vec<String> {
        let mut problems = self.restore_files(store, layout, &[], log);
        problems.extend(self.restore_modules(store, layout, log));
        self.remove_directories(log);
        problems
    }

    /// Restores the files, newest first, except those at `kept`, which are left for later (as
    /// `Engine::uninstall` leaves the scripts of the boot hook until everything else is
    /// restored). Returns the problems, one for each file that could not be restored.
    pub fn restore_files(&self, store: &Store, layout: &Layout, kept: &[PathBuf], log: &mut Log) -> Vec<String> {
        let mut problems = Vec::new();
        let backups = Journal::backup_directory(store);
        for file in self.files.iter().rev().filter(|file| !kept.contains(&file.path)) {
            if let Err(error) = Journal::restore_file(file, &Journal::current_path(&file.path, layout), &backups, log) {
                problems.push(format!("{}: {error}", file.path.display()));
            }
        }
        problems
    }

    /// Restores the modules, newest first. Returns the problems, one for each module.
    pub fn restore_modules(&self, store: &Store, layout: &Layout, log: &mut Log) -> Vec<String> {
        let mut problems = Vec::new();
        let backups = Journal::backup_directory(store);
        for module in self.modules.iter().rev() {
            if let Err(error) = Journal::restore_module(module, &backups, layout, log) {
                problems.push(format!("module {}: {error}", module.id));
            }
        }
        problems
    }

    /// Removes the directories the engine created, newest first, while they are empty.
    pub fn remove_directories(&self, log: &mut Log) {
        for directory in self.directories.iter().rev() {
            match fs::remove_dir(directory) {
                Ok(()) => log.info(format!("removed {}", directory.display())),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                // Someone else's files are there now; they stay with their directory.
                Err(_) => log.info(format!("kept {}, which holds other files now", directory.display())),
            }
        }
    }

    /// Where the file the engine recorded at `path` is now. The root manager moves a module
    /// waiting in `modules_update/<id>` to `modules/<id>` at the next boot, with the files the
    /// engine wrote into it (the `disable` marker, `custom.pif.prop`): once that directory is gone,
    /// such a file is at the same place under `modules/<id>`.
    pub fn current_path(path: &Path, layout: &Layout) -> PathBuf {
        let Ok(relative) = path.strip_prefix(layout.modules_update()) else { return path.to_path_buf() };
        let Some(id) = relative.components().next() else { return path.to_path_buf() };
        if layout.modules_update().join(id).exists() { path.to_path_buf() } else { layout.modules().join(relative) }
    }

    fn restore_file(file: &JournaledFile, path: &Path, backups: &Path, log: &mut Log) -> Result<(), ReplayError> {
        let current = Files::read_optional(path)?;
        if !file.is_ours(current.as_deref()) {
            log.warning(format!("{} was changed by someone else since; it is left as it is", path.display()));
            return Ok(());
        }
        match &file.original {
            Original::Absent => {
                if Files::remove(path)? {
                    log.info(format!("removed {}", path.display()));
                }
            }
            Original::Kept { backup, mode } => {
                let bytes = Files::read(&backups.join(backup))?;
                if current.as_deref() != Some(bytes.as_slice()) {
                    Files::write_atomic(path, &bytes, *mode)?;
                    log.info(format!("restored {}", path.display()));
                }
            }
        }
        Ok(())
    }

    fn restore_module(module: &JournaledModule, backups: &Path, layout: &Layout, log: &mut Log) -> Result<(), ReplayError> {
        let directory = layout.modules().join(&module.id);
        let update = layout.modules_update().join(&module.id);
        if update.is_dir() {
            fs::remove_dir_all(&update).map_err(|error| ReplayError::io_at("remove", &update, error))?;
        }
        match &module.backup {
            None => {
                if directory.is_dir() {
                    Files::write_atomic(&directory.join(Module::REMOVE), b"", Module::MARKER_MODE)?;
                    log.info(format!("the root manager removes the module {} at the next boot", module.id));
                }
            }
            Some(backup) => {
                // As a root manager installs a module: into `modules_update`, which replaces the
                // module at the next boot, so that the running module is never half replaced. The
                // copy is made beside the backups and moved there whole, so that an interrupted
                // copy is never taken for the module.
                let staged = backups.join(format!("restoring-{}", module.id));
                Journal::copy_tree(&backups.join(backup), &staged)?;
                Files::create_directory(&layout.modules_update(), Module::UPDATE_DIRECTORY_MODE)?;
                fs::rename(&staged, &update).map_err(|error| ReplayError::io_at("move", &update, error))?;
                if directory.is_dir() {
                    Files::write_atomic(&directory.join(Module::UPDATE), b"", Module::MARKER_MODE)?;
                }
                log.info(format!("restored the module {} as it was; in effect at the next boot", module.id));
            }
        }
        Ok(())
    }
}
