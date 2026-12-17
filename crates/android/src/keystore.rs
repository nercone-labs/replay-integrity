use std::io;
use std::path::PathBuf;

use crate::{CommandError, CommandOutput, SystemCommand};

/// The keys of the device's keystore (keystore2), through its command-line client
/// `keystore_cli_v2`.
///
/// keystore2 names a key of an application by the calling user and an alias (`Domain::APP`), so
/// the client runs as the user that owns the key: no other caller, root included, can name it.
/// The client asks keystore2 without waiting for it (`AServiceManager_checkService`), so it
/// fails at once while keystore2 does not run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceKeystore {
    pub client: PathBuf,
}

/// What deleting a key did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyDeletion {
    /// A key with the alias was deleted.
    Deleted,
    /// The user has no key with the alias.
    NotFound,
}

impl DeviceKeystore {
    pub const CLIENT: &'static str = "/system/bin/keystore_cli_v2";
    /// `ResponseCode::KEY_NOT_FOUND` of `android.system.keystore2`. The client exits with the
    /// response code of a failed call.
    pub const KEY_NOT_FOUND: i32 = 7;

    pub fn new(client: impl Into<PathBuf>) -> DeviceKeystore {
        DeviceKeystore { client: client.into() }
    }

    pub fn device() -> DeviceKeystore {
        DeviceKeystore::new(DeviceKeystore::CLIENT)
    }

    /// Whether the client exists. AOSP installs it with keystore2 (`keystore2_defaults`
    /// requires it), but a device maker can leave it out.
    pub fn is_available(&self) -> bool {
        self.client.is_file()
    }

    /// Whether the client can name the key `alias`: it reads the alias as ASCII, and takes any
    /// other alias, as well as a missing one, as the empty alias.
    pub fn can_name(alias: &str) -> bool {
        !alias.is_empty() && alias.is_ascii()
    }

    /// Deletes the key `alias` of the user `uid`, running the client as `uid` and `gid`. The
    /// caller must be root unless `uid` and `gid` are its own. The client reads the alias as
    /// ASCII (`GetSwitchValueASCII`) and takes any other alias as an empty one, which would name
    /// another key: such an alias, and an empty one, is refused (`DeviceKeystore::can_name`)
    /// before the client runs.
    pub fn delete(&self, uid: u32, gid: u32, alias: &str) -> Result<KeyDeletion, CommandError> {
        if !DeviceKeystore::can_name(alias) {
            return Err(CommandError::Spawn {
                program: self.client.to_string_lossy().into_owned(),
                source: io::Error::new(io::ErrorKind::InvalidInput, "the client can name only a key whose alias is ASCII and not empty"),
            });
        }
        let name = format!("--name={alias}");
        let arguments = ["delete", name.as_str()];
        let output = SystemCommand::output_as(uid, gid, &self.client, &arguments)?;
        KeyDeletion::from_output(&output).ok_or_else(|| CommandError::Failed {
            command: format!("{} {}", self.client.display(), arguments.join(" ")),
            status: output.status,
            output: format!("{}{}", output.stdout, output.stderr),
        })
    }
}

impl KeyDeletion {
    /// The outcome of `keystore_cli_v2 delete` from its exit status: 0 when a key was
    /// deleted, `DeviceKeystore::KEY_NOT_FOUND` when there was none, and `None` for any other
    /// failure.
    pub fn from_output(output: &CommandOutput) -> Option<KeyDeletion> {
        match output.status {
            Some(0) => Some(KeyDeletion::Deleted),
            Some(DeviceKeystore::KEY_NOT_FOUND) => Some(KeyDeletion::NotFound),
            _ => None,
        }
    }
}
