//! A small HTTPS client: HTTP/1.1 GET (RFC 9110 semantics, RFC 9112 message syntax) over TLS
//! from BoringSSL, with limits on time and size.
//!
//! - `Client::get` fetches an `https` URL and returns a response of status 200, following up
//!   to `Options::max_redirects` redirects (301, 302, 303, 307, 308). Every other status is
//!   an error carrying the code. Only `https` is accepted, for the first URL and for every
//!   redirect.
//! - TLS: version 1.2 or later, SNI with the host name, ALPN `http/1.1`, and the server's
//!   certificate verified against a `TrustStore` chosen by the caller and against the host.
//!   Verification cannot be turned off, and an empty trust store is refused.
//!   `TrustStore::android_system` loads the system CAs as Android gives them to apps,
//!   without user-added CAs and without the CAs the user disabled.
//! - Time: one deadline over the whole fetch (`Options::total_timeout`, lookups, connects,
//!   handshakes, reads and redirects together), and a timeout of each connect and of each
//!   read or write within it. A server that sends a byte now and then still ends at the
//!   deadline.
//! - Size: the body has a limit chosen per request, and a body over it is an error, never a
//!   truncation; the response head has `Limits`. Bodies framed by `Content-Length`, by
//!   `Transfer-Encoding: chunked` or by the end of the connection (which must then end with a
//!   TLS close_notify) are read. A response whose framing is ambiguous (both headers,
//!   repeated `Content-Length`, a transfer coding other than `chunked`) is refused.
//! - No content coding is asked for and none is decoded (`HTTPHead::content_encoding`).
//! - One request per connection (`Connection: close`); no cookies, no caching, no proxies,
//!   no request bodies.
//!
//! The parts are usable alone: `URL` parses and resolves URLs (RFC 3986), and
//! `HTTPResponseReader` reads a response from any `std::io::Read`.

mod client;
mod deadline;
mod error;
mod limits;
mod resolver;
mod response;
mod stream;
mod trust;
mod url;

pub use client::{Client, Exchange, Options};
pub use deadline::Deadline;
pub use error::{HTTPError, HTTPErrorKind};
pub use limits::Limits;
pub use resolver::Resolver;
pub use response::{BodyFraming, HTTPHead, HTTPHeader, HTTPResponse, HTTPResponseReader, HTTPVersion};
pub use stream::DeadlineStream;
pub use trust::TrustStore;
pub use url::URL;
