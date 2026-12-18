use std::fmt;
use std::io;

/// What went wrong in a fetch, so that a caller can tell the failures apart (retry on a
/// timeout, report a status, give up on a refused URL).
///
/// No kind carries a whole URL, a header value or a body: those may hold secrets (a token in a
/// query), so messages name the host (`HTTPError::host`) and what failed, nothing more.
#[derive(Debug)]
#[non_exhaustive]
pub enum HTTPErrorKind {
    /// The URL is not one this crate accepts; the text says why.
    InvalidURL(String),
    /// The URL, or a redirect, has a scheme other than `https`, which is refused so that a
    /// network attacker cannot strip the transport security.
    NotHTTPS(String),
    /// The host name could not be resolved to an address.
    DNS(io::Error),
    /// No address of the host accepted a TCP connection.
    Connect(io::Error),
    /// The TLS handshake failed, or the server's certificate was not trusted; the text is
    /// BoringSSL's description.
    TLS(String),
    /// The fetch did not finish in time: the total deadline passed, or one connect, read or
    /// write took longer than its own timeout.
    Timeout,
    /// The server answered with a status other than 200 (and not a redirect that was followed).
    Status(u16),
    /// The body is larger than the limit the caller chose for the request.
    TooLarge(u64),
    /// More redirects than the limit the caller chose.
    TooManyRedirects(usize),
    /// The response breaks HTTP/1.1 (RFC 9112), or uses what this crate refuses on purpose
    /// (both Content-Length and Transfer-Encoding, say); the text says what.
    Malformed(String),
    /// Reading from or writing to the connection failed.
    IO(io::Error),
    /// A trust store could not be loaded, or holds no certificate.
    TrustStore(String),
    /// The options of a client are not usable (a zero timeout, a user agent with a line break).
    Configuration(String),
}

/// An error of this crate: its kind and, when the failure concerns a server, the host.
#[derive(Debug)]
pub struct HTTPError {
    /// What failed.
    pub kind: HTTPErrorKind,
    /// The host the failure concerns, when there is one; set by the client, not by the parts
    /// (URL parser, response reader) that know no host.
    pub host: Option<String>,
}

impl HTTPError {
    /// An error of `kind` with no host.
    pub fn new(kind: HTTPErrorKind) -> HTTPError {
        HTTPError { kind, host: None }
    }

    /// A `Malformed` error with `reason`.
    pub fn malformed(reason: impl Into<String>) -> HTTPError {
        HTTPError::new(HTTPErrorKind::Malformed(reason.into()))
    }

    /// An `InvalidURL` error with `reason`.
    pub fn invalid_url(reason: impl Into<String>) -> HTTPError {
        HTTPError::new(HTTPErrorKind::InvalidURL(reason.into()))
    }

    /// This error, about `host` unless it already names one (the innermost host is the one
    /// that failed).
    pub fn at(mut self, host: &str) -> HTTPError {
        if self.host.is_none() {
            self.host = Some(host.to_string());
        }
        self
    }

    /// Whether an I/O error means that a socket timeout ran out: `WouldBlock` on Unix,
    /// `TimedOut` on Windows and from `connect_timeout`.
    pub fn is_timeout(error: &io::Error) -> bool {
        matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
    }
}

impl From<HTTPErrorKind> for HTTPError {
    fn from(kind: HTTPErrorKind) -> HTTPError {
        HTTPError::new(kind)
    }
}

impl From<io::Error> for HTTPError {
    fn from(error: io::Error) -> HTTPError {
        HTTPError::new(HTTPErrorKind::IO(error))
    }
}

impl fmt::Display for HTTPErrorKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HTTPErrorKind::InvalidURL(reason) => write!(formatter, "invalid URL: {reason}"),
            HTTPErrorKind::NotHTTPS(scheme) => write!(formatter, "the URL scheme is {scheme:?}, but only https is accepted"),
            HTTPErrorKind::DNS(error) => write!(formatter, "cannot resolve the host name: {error}"),
            HTTPErrorKind::Connect(error) => write!(formatter, "cannot connect: {error}"),
            HTTPErrorKind::TLS(message) => write!(formatter, "TLS failed: {message}"),
            HTTPErrorKind::Timeout => write!(formatter, "the request did not finish in time"),
            HTTPErrorKind::Status(code) => write!(formatter, "the server answered with HTTP status {code}"),
            HTTPErrorKind::TooLarge(limit) => write!(formatter, "the response body is larger than {limit} bytes"),
            HTTPErrorKind::TooManyRedirects(limit) => write!(formatter, "more than {limit} redirects"),
            HTTPErrorKind::Malformed(reason) => write!(formatter, "malformed HTTP response: {reason}"),
            HTTPErrorKind::IO(error) => write!(formatter, "connection failed: {error}"),
            HTTPErrorKind::TrustStore(reason) => write!(formatter, "trust store: {reason}"),
            HTTPErrorKind::Configuration(reason) => write!(formatter, "invalid client options: {reason}"),
        }
    }
}

impl fmt::Display for HTTPError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            Some(host) => write!(formatter, "{host}: {}", self.kind),
            None => write!(formatter, "{}", self.kind),
        }
    }
}

impl std::error::Error for HTTPError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.kind {
            HTTPErrorKind::DNS(error) | HTTPErrorKind::Connect(error) | HTTPErrorKind::IO(error) => Some(error),
            _ => None,
        }
    }
}
