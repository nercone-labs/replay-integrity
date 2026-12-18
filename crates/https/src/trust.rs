use std::collections::HashSet;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read};
use std::path::Path;

use boring::x509::X509;
use boring::x509::store::{X509Store, X509StoreBuilder};

use crate::error::{HTTPError, HTTPErrorKind};

/// The certificates a client trusts as roots: never empty, so that a store that failed to load
/// cannot turn into "trust everything" or into a silent failure of every connection.
///
/// Certificates are trusted as given; validity periods, name constraints and the rest are
/// checked by BoringSSL at each handshake.
#[derive(Clone)]
pub struct TrustStore {
    certificates: Vec<X509>,
}

impl TrustStore {
    /// The system CAs of Android 14 and later, updatable with the Conscrypt module.
    pub const ANDROID_CONSCRYPT_DIRECTORY: &'static str = "/apex/com.android.conscrypt/cacerts";
    /// The system CAs of Android 13 and earlier.
    pub const ANDROID_SYSTEM_DIRECTORY: &'static str = "/system/etc/security/cacerts";
    /// The system CAs the owner of the device (user 0) disabled in the settings: files of the
    /// same names as those of the system directory.
    pub const ANDROID_REMOVED_DIRECTORY: &'static str = "/data/misc/user/0/cacerts-removed";
    /// The largest certificate file read from a directory; a larger one is skipped.
    pub const MAX_FILE_BYTES: u64 = 1024 * 1024;
    /// The most files read from a directory, so that a huge directory cannot stall a load.
    pub const MAX_FILES: usize = 4096;

    /// The certificates of PEM text (one or more `CERTIFICATE` blocks; text around them is
    /// ignored). No certificate is `HTTPErrorKind::TrustStore`.
    pub fn from_pem(pem: &[u8]) -> Result<TrustStore, HTTPError> {
        let certificates = X509::stack_from_pem(pem).map_err(|error| HTTPErrorKind::TrustStore(format!("the PEM text cannot be read: {error}")))?;
        TrustStore::from_certificates(certificates)
    }

    /// The trust store of `certificates`. None is `HTTPErrorKind::TrustStore`.
    pub fn from_certificates(certificates: Vec<X509>) -> Result<TrustStore, HTTPError> {
        if certificates.is_empty() {
            return Err(HTTPErrorKind::TrustStore("it holds no certificate".to_string()).into());
        }
        Ok(TrustStore { certificates })
    }

    /// The certificates of the PEM files of `directory` (the layout of OpenSSL's `c_rehash`
    /// and of Android's `cacerts`). A file that is not a regular file, is larger than
    /// `TrustStore::MAX_FILE_BYTES` or holds no PEM certificate is skipped, as Android skips
    /// unreadable entries: a skipped file only trusts less. No certificate at all is
    /// `HTTPErrorKind::TrustStore`.
    pub fn from_directory(directory: &Path) -> Result<TrustStore, HTTPError> {
        TrustStore::from_directory_excluding(directory, &HashSet::new())
    }

    /// Like `TrustStore::from_directory`, without the files whose names are in `removed`, a
    /// directory of the same layout (Android's `cacerts-removed`). A missing `removed` directory
    /// removes nothing; one that exists but cannot be read is an error, because trusting a CA
    /// that the user disabled is worse than failing.
    pub fn from_directory_without(directory: &Path, removed: &Path) -> Result<TrustStore, HTTPError> {
        let excluded = match fs::read_dir(removed) {
            Ok(entries) => {
                let mut names = HashSet::new();
                for entry in entries.take(TrustStore::MAX_FILES + 1) {
                    let entry = entry.map_err(|error| TrustStore::read_error(removed, error))?;
                    names.insert(entry.file_name());
                }
                if names.len() > TrustStore::MAX_FILES {
                    return Err(HTTPErrorKind::TrustStore(format!("{} holds more than {} files", removed.display(), TrustStore::MAX_FILES)).into());
                }
                names
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => HashSet::new(),
            Err(error) => return Err(TrustStore::read_error(removed, error)),
        };
        TrustStore::from_directory_excluding(directory, &excluded)
    }

    /// The system trust store of Android as the platform's TLS gives it to an app that targets
    /// Android 7 or later: the CAs of `ANDROID_CONSCRYPT_DIRECTORY` when it exists (Android 14
    /// and later), else of `ANDROID_SYSTEM_DIRECTORY`, minus those the owner disabled
    /// (`ANDROID_REMOVED_DIRECTORY`). CAs the user added (`cacerts-added`) are not trusted, so
    /// that a CA installed to inspect traffic cannot intercept these connections.
    pub fn android_system() -> Result<TrustStore, HTTPError> {
        let conscrypt = Path::new(TrustStore::ANDROID_CONSCRYPT_DIRECTORY);
        let directory = if conscrypt.is_dir() { conscrypt } else { Path::new(TrustStore::ANDROID_SYSTEM_DIRECTORY) };
        TrustStore::from_directory_without(directory, Path::new(TrustStore::ANDROID_REMOVED_DIRECTORY))
    }

    /// The trusted certificates.
    pub fn certificates(&self) -> &[X509] {
        &self.certificates
    }

    /// A BoringSSL certificate store of these certificates, for an `SslContextBuilder`.
    pub fn to_x509_store(&self) -> Result<X509Store, HTTPError> {
        let mut builder = X509StoreBuilder::new().map_err(|error| HTTPErrorKind::TrustStore(error.to_string()))?;
        for certificate in &self.certificates {
            builder.add_cert(certificate).map_err(|error| HTTPErrorKind::TrustStore(error.to_string()))?;
        }
        Ok(builder.build())
    }

    /// The certificates of `directory` without the files named in `excluded`.
    fn from_directory_excluding(directory: &Path, excluded: &HashSet<OsString>) -> Result<TrustStore, HTTPError> {
        let mut entries = Vec::new();
        for entry in fs::read_dir(directory).map_err(|error| TrustStore::read_error(directory, error))?.take(TrustStore::MAX_FILES + 1) {
            entries.push(entry.map_err(|error| TrustStore::read_error(directory, error))?.path());
        }
        if entries.len() > TrustStore::MAX_FILES {
            return Err(HTTPErrorKind::TrustStore(format!("{} holds more than {} files", directory.display(), TrustStore::MAX_FILES)).into());
        }
        entries.sort();
        let mut certificates = Vec::new();
        for path in entries {
            if path.file_name().is_some_and(|name| excluded.contains(name)) {
                continue;
            }
            if let Some(pem) = TrustStore::read_small_file(&path)
                && let Ok(found) = X509::stack_from_pem(&pem)
            {
                certificates.extend(found);
            }
        }
        if certificates.is_empty() {
            return Err(HTTPErrorKind::TrustStore(format!("{} holds no certificate", directory.display())).into());
        }
        Ok(TrustStore { certificates })
    }

    /// The bytes of the regular file at `path` when it is at most `MAX_FILE_BYTES`.
    fn read_small_file(path: &Path) -> Option<Vec<u8>> {
        if !fs::metadata(path).ok()?.is_file() {
            return None;
        }
        let mut bytes = Vec::new();
        fs::File::open(path).ok()?.take(TrustStore::MAX_FILE_BYTES + 1).read_to_end(&mut bytes).ok()?;
        (bytes.len() as u64 <= TrustStore::MAX_FILE_BYTES).then_some(bytes)
    }

    /// The error of a directory that cannot be read.
    fn read_error(path: &Path, error: io::Error) -> HTTPError {
        HTTPErrorKind::TrustStore(format!("cannot read {}: {error}", path.display())).into()
    }
}
