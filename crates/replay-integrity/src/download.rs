use crate::{Container, KeyboxFormat, KeyboxIndex, KeyboxSource, ReplayError};

/// A file fetched from the network, with where it came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Download {
    pub bytes: Vec<u8>,
    pub source: String,
}

/// The keyboxes one source offered: each downloaded keybox, and why the others of a list could
/// not be downloaded.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SourceKeyboxes {
    pub keyboxes: Vec<Download>,
    pub problems: Vec<String>,
}

/// What a refresh downloads, and from where: the keyboxes of the sources the user chose, the
/// fingerprint, and Google's certificate status list.
///
/// Only HTTPS is accepted, also for redirects, verified against the certificates the system
/// trusts (`https::TrustStore::android_system`). Every download ends within the deadline of the client,
/// redirects included, and is read up to a limit that fits what it is: a keybox or a fingerprint
/// is a few kilobytes (`MAX_FILE_BYTES`), a list of keyboxes and the status list are larger.
/// Every byte is judged by the engine afterwards; nothing downloaded is trusted for what it says.
pub struct Downloader {
    pub client: https::Client,
}

impl Downloader {
    /// Google's certificate revocation status list.
    pub const STATUS_LIST_URL: &'static str = "https://android.googleapis.com/attestation/status";
    /// A cap on a keybox or a fingerprint, downloaded or chosen by the user, and on each layer of
    /// the containers of a keybox.
    pub const MAX_FILE_BYTES: usize = 1024 * 1024;
    /// A cap on a list of keyboxes, which grows by an entry with every keybox a mirror publishes.
    pub const MAX_INDEX_BYTES: usize = 8 * 1024 * 1024;
    /// A cap on the certificate status list, which grows with every revocation Google lists.
    pub const MAX_STATUS_LIST_BYTES: usize = 16 * 1024 * 1024;
    pub const USER_AGENT: &'static str = "ReplayIntegrity";
    /// How long ago the status list may have been downloaded before a refresh downloads it again,
    /// in seconds.
    pub const STATUS_LIST_MAX_AGE: u64 = 60 * 60;

    /// A downloader that trusts the certificates of the system, as the platform does for an
    /// application (`https::TrustStore::android_system`), with `options` (`Downloader::options`).
    pub fn android(options: https::Options) -> Result<Downloader, ReplayError> {
        let trust = https::TrustStore::android_system()
            .map_err(|error| ReplayError::refused(format!("the trusted certificates of the system cannot be read: {error}")))?;
        let client = https::Client::new(&trust, options).map_err(|error| ReplayError::refused(format!("the HTTPS client cannot start: {error}")))?;
        Ok(Downloader { client })
    }

    /// The options of the client: the timeouts and the redirects of `https::Options`, as the
    /// application of earlier versions downloaded with, and the user agent of Replay Integrity.
    pub fn options() -> https::Options {
        https::Options { user_agent: Downloader::USER_AGENT.to_string(), ..https::Options::default() }
    }

    /// The body of `url`, at most `limit` bytes. Only a response of status 200 with a body is
    /// accepted.
    pub fn fetch(&self, url: &str, limit: usize) -> Result<Vec<u8>, ReplayError> {
        let network = |source| ReplayError::Network { what: url.to_string(), source };
        let parsed = https::URL::parse(url).map_err(network)?;
        let body = self.client.get(&parsed, limit as u64).map_err(network)?.body;
        // An empty body is what a broken mirror or a captive portal serves, never a file.
        if body.is_empty() {
            return Err(ReplayError::refused(format!("{url} returned nothing")));
        }
        Ok(body)
    }

    /// Every keybox `source` offers: its keybox, or, for a list (`KeyboxFormat::Index`, or
    /// `Auto` and a JSON array), the keyboxes worth trying of it (`KeyboxIndex::candidates`), each
    /// downloaded and unwrapped. A keybox of a list that cannot be downloaded is a problem of the
    /// result, not a failure, so that the others are still offered; the list itself, or the one
    /// keybox of a source that is not a list, failing is a failure.
    pub fn keyboxes(&self, source: &KeyboxSource, now: i64) -> Result<SourceKeyboxes, ReplayError> {
        // A source on `Auto` may serve a list, so it may be as large as one; what is not a list
        // must still fit the cap of a keybox.
        let may_be_list = matches!(source.format, KeyboxFormat::Index | KeyboxFormat::Auto);
        let bytes = self.fetch(&source.url, if may_be_list { Downloader::MAX_INDEX_BYTES } else { Downloader::MAX_FILE_BYTES })?;
        let list = source.format == KeyboxFormat::Index || (source.format == KeyboxFormat::Auto && Container::looks_like_list(&bytes));
        if !list {
            let keybox = Container::keybox(bytes, source.format, Downloader::MAX_FILE_BYTES)?;
            return Ok(SourceKeyboxes { keyboxes: vec![Download { bytes: keybox, source: source.url.clone() }], problems: Vec::new() });
        }
        let base = https::URL::parse(&source.url).map_err(|error| ReplayError::refused(format!("{}: {error}", source.url)))?;
        let urls = KeyboxIndex::parse(&bytes)?.candidates(&base, now, KeyboxIndex::MAX_CANDIDATES);
        if urls.is_empty() {
            return Err(ReplayError::refused("the keybox list offers no keybox that may work"));
        }
        let mut result = SourceKeyboxes::default();
        for url in urls {
            match self.fetch(&url, Downloader::MAX_FILE_BYTES).and_then(|bytes| Container::keybox(bytes, KeyboxFormat::Auto, Downloader::MAX_FILE_BYTES)) {
                Ok(keybox) => result.keyboxes.push(Download { bytes: keybox, source: url }),
                Err(error) => result.problems.push(format!("{url}: {error}")),
            }
        }
        Ok(result)
    }

    /// The fingerprint of `url`.
    pub fn fingerprint(&self, url: &str) -> Result<Download, ReplayError> {
        Ok(Download { bytes: self.fetch(url, Downloader::MAX_FILE_BYTES)?, source: url.to_string() })
    }

    /// The certificate status list, fetched past the caches in front of it (`uncached`): Google's
    /// edge caches keep a copy for up to a day and ignore `Cache-Control: no-cache` from a client,
    /// so a plain request may return a list from before the latest revocations, and a revoked
    /// keybox would look usable for up to a day. A body that is not a status list (an error page
    /// served with success) is an error, so that it never replaces a good copy.
    pub fn status_list(&self, now: u64) -> Result<String, ReplayError> {
        let bytes = self.fetch(&Downloader::uncached(Downloader::STATUS_LIST_URL, now), Downloader::MAX_STATUS_LIST_BYTES)?;
        let text = String::from_utf8(bytes).map_err(|_| ReplayError::refused("the downloaded certificate status list is not UTF-8 text"))?;
        attestation::StatusList::parse(&text).map_err(|error| ReplayError::refused(format!("the downloaded certificate status list is not one: {error}")))?;
        Ok(text)
    }

    /// `url` with a query no earlier request used, so that no cache holds a response for it (a
    /// cache stores a response under its full URL, query included: RFC 9111, section 2) and the
    /// origin is asked. The time of the request makes it unique: the list is downloaded at most
    /// once in a while.
    pub fn uncached(url: &str, nonce: u64) -> String {
        format!("{url}{}nocache={nonce}", if url.contains('?') { '&' } else { '?' })
    }
}
