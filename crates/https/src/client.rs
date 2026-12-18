use std::io::Write;
use std::time::Duration;

use boring::ssl::{HandshakeError, ShutdownState, SslConnector, SslMethod, SslStream, SslVerifyMode, SslVersion};
use boring::x509::X509VerifyError;

use crate::deadline::Deadline;
use crate::error::{HTTPError, HTTPErrorKind};
use crate::limits::Limits;
use crate::resolver::Resolver;
use crate::response::{BodyFraming, HTTPResponse, HTTPResponseReader};
use crate::stream::DeadlineStream;
use crate::trust::TrustStore;
use crate::url::URL;

/// The settings of a `Client`. `Options::default()` gives the defaults of the associated
/// constants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    /// The `User-Agent` header: visible characters and spaces only.
    pub user_agent: String,
    /// The longest a TCP connect to one address may take.
    pub connect_timeout: Duration,
    /// The longest one read or write may wait, the TLS handshake's included.
    pub io_timeout: Duration,
    /// The longest a whole fetch may take: every redirect, lookup, connect, handshake, write
    /// and read together.
    pub total_timeout: Duration,
    /// The most redirects a fetch follows.
    pub max_redirects: usize,
    /// The bounds of a response's head.
    pub limits: Limits,
}

impl Options {
    /// The default user agent: the name of this crate.
    pub const DEFAULT_USER_AGENT: &'static str = "https";
    /// 20 seconds.
    pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
    /// 30 seconds.
    pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(30);
    /// 120 seconds.
    pub const DEFAULT_TOTAL_TIMEOUT: Duration = Duration::from_secs(120);
    /// 5 redirects.
    pub const DEFAULT_MAX_REDIRECTS: usize = 5;

    /// Refuses options a client cannot use: a zero timeout (a socket timeout of zero is
    /// refused by the standard library) and a user agent that is empty or could break the
    /// request apart (a control character).
    pub fn check(&self) -> Result<(), HTTPError> {
        if self.connect_timeout.is_zero() || self.io_timeout.is_zero() || self.total_timeout.is_zero() {
            return Err(HTTPErrorKind::Configuration("a timeout is zero".to_string()).into());
        }
        if self.user_agent.is_empty() || !self.user_agent.bytes().all(|byte| (b' '..0x7F).contains(&byte)) {
            return Err(HTTPErrorKind::Configuration("the user agent is empty or has a character other than visible ASCII and space".to_string()).into());
        }
        Ok(())
    }
}

impl Default for Options {
    fn default() -> Options {
        Options {
            user_agent: Options::DEFAULT_USER_AGENT.to_string(),
            connect_timeout: Options::DEFAULT_CONNECT_TIMEOUT,
            io_timeout: Options::DEFAULT_IO_TIMEOUT,
            total_timeout: Options::DEFAULT_TOTAL_TIMEOUT,
            max_redirects: Options::DEFAULT_MAX_REDIRECTS,
            limits: Limits::default(),
        }
    }
}

/// An HTTPS client for GET requests: HTTP/1.1 over TLS 1.2 or later from BoringSSL, with the
/// server's certificate verified against a `TrustStore` and its name against the host.
///
/// Each request opens its own connection and closes it (`Connection: close`): no connection
/// is reused, so no state leaks from one request to the next. Requests ask for no content
/// coding. A client may be shared between threads.
pub struct Client {
    connector: SslConnector,
    options: Options,
}

/// What one request answered.
pub enum Exchange {
    /// A response that is not a redirect. Its body is read only for status 200; for any other
    /// status the body is empty and the framing `BodyFraming::Empty`.
    Response(HTTPResponse),
    /// A redirect (301, 302, 303, 307, 308) to this URL, already resolved and checked to be
    /// `https`.
    Redirect(URL),
}

impl Client {
    /// The ALPN protocol list (RFC 7301): `http/1.1` only.
    pub const ALPN: &'static [u8] = b"\x08http/1.1";

    /// The status codes that are followed as redirects (RFC 9110 §15.4). A GET stays a GET for
    /// each, 303 included.
    pub const REDIRECT_STATUSES: [u16; 5] = [301, 302, 303, 307, 308];

    /// A client that trusts `trust`, with `options`.
    pub fn new(trust: &TrustStore, options: Options) -> Result<Client, HTTPError> {
        options.check()?;
        let tls = |error: boring::error::ErrorStack| HTTPError::new(HTTPErrorKind::TLS(error.to_string()));
        let mut builder = SslConnector::builder(SslMethod::tls()).map_err(tls)?;
        // Replaces the default verify paths the builder set: only `trust` is trusted.
        builder.set_cert_store(trust.to_x509_store()?);
        builder.set_verify(SslVerifyMode::PEER);
        builder.set_min_proto_version(Some(SslVersion::TLS1_2)).map_err(tls)?;
        builder.set_alpn_protos(Client::ALPN).map_err(tls)?;
        Ok(Client { connector: builder.build(), options })
    }

    /// The options of this client.
    pub fn options(&self) -> &Options {
        &self.options
    }

    /// Fetches `url`, following redirects, and returns the response to the last request, whose
    /// status is 200 and whose body has at most `body_limit` bytes. Everything ends within
    /// `Options::total_timeout`. A redirect to a URL that is not `https`, a status other than
    /// 200, and a body over the limit are errors; the error names the host that failed.
    pub fn get(&self, url: &URL, body_limit: u64) -> Result<HTTPResponse, HTTPError> {
        let deadline = Deadline::after(self.options.total_timeout).map_err(|error| error.at(url.host()))?;
        let mut current = url.clone();
        for _ in 0..=self.options.max_redirects {
            match self.exchange(&current, body_limit, deadline).map_err(|error| error.at(current.host()))? {
                Exchange::Response(response) if response.head.status == 200 => return Ok(response),
                Exchange::Response(response) => return Err(HTTPError::new(HTTPErrorKind::Status(response.head.status)).at(current.host())),
                Exchange::Redirect(next) => current = next,
            }
        }
        Err(HTTPError::new(HTTPErrorKind::TooManyRedirects(self.options.max_redirects)).at(url.host()))
    }

    /// Sends one GET for `url`, without following a redirect, and reads its answer by
    /// `deadline`. The body is read, up to `body_limit`, only for status 200.
    pub fn exchange(&self, url: &URL, body_limit: u64, deadline: Deadline) -> Result<Exchange, HTTPError> {
        let result = self.exchange_unclassified(url, body_limit, deadline);
        result.map_err(|error| Client::classify(error, deadline))
    }

    /// `exchange`, before socket timeouts are told apart from other failures.
    fn exchange_unclassified(&self, url: &URL, body_limit: u64, deadline: Deadline) -> Result<Exchange, HTTPError> {
        let addresses = Resolver::resolve(url.host(), url.port(), &deadline)?;
        let stream = DeadlineStream::connect(&addresses, self.options.connect_timeout, self.options.io_timeout, deadline)?;
        let mut tls = self.handshake(url, stream)?;
        let request = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
            url.target(),
            url.authority(),
            self.options.user_agent
        );
        tls.write_all(request.as_bytes())?;
        tls.flush()?;
        let mut reader = HTTPResponseReader::new(&mut tls, self.options.limits);
        let head = reader.read_head()?;
        if Client::REDIRECT_STATUSES.contains(&head.status) {
            let Some(location) = head.value("Location")? else {
                return Err(HTTPError::malformed(format!("a redirect (status {}) has no Location", head.status)));
            };
            let location = std::str::from_utf8(location).map_err(|_| HTTPError::invalid_url("the redirect location is not ASCII"))?;
            return Ok(Exchange::Redirect(url.join(location)?));
        }
        // The body of another status is never used, so its framing is not checked either:
        // the status is the more useful error.
        if head.status != 200 {
            return Ok(Exchange::Response(HTTPResponse { head, framing: BodyFraming::Empty, body: Vec::new() }));
        }
        let framing = BodyFraming::of(&head)?;
        let body = reader.read_body(framing, body_limit)?;
        drop(reader);
        // A body that ends with the connection is whole only if the server ended the TLS
        // session (close_notify); a connection cut by the network or an attacker is not.
        if framing == BodyFraming::UntilClose && !tls.get_shutdown().contains(ShutdownState::RECEIVED) {
            return Err(HTTPError::malformed("the connection closed without a TLS close_notify, so the body may be cut short"));
        }
        Ok(Exchange::Response(HTTPResponse { head, framing, body }))
    }

    /// The TLS session over `stream`: SNI with the host name (not for an IP literal), the
    /// certificate verified against the trust store and against the host.
    fn handshake(&self, url: &URL, stream: DeadlineStream) -> Result<SslStream<DeadlineStream>, HTTPError> {
        let configuration = self.connector.configure().map_err(|error| HTTPError::new(HTTPErrorKind::TLS(error.to_string())))?;
        let tls = match configuration.verify_hostname(true).use_server_name_indication(true).connect(url.host(), stream) {
            Ok(tls) => tls,
            Err(HandshakeError::SetupFailure(error)) => return Err(HTTPErrorKind::TLS(error.to_string()).into()),
            Err(HandshakeError::Failure(failed) | HandshakeError::WouldBlock(failed)) => {
                if let Some(io) = failed.error().io_error()
                    && HTTPError::is_timeout(io)
                {
                    return Err(HTTPErrorKind::Timeout.into());
                }
                // INVALID_CALL means no certificate was verified (the handshake failed before).
                let message = match failed.ssl().verify_result() {
                    Err(verify) if verify != X509VerifyError::INVALID_CALL => format!("{} (certificate: {})", failed.error(), verify.error_string()),
                    _ => failed.error().to_string(),
                };
                return Err(HTTPErrorKind::TLS(message).into());
            }
        };
        if let Some(protocol) = tls.ssl().selected_alpn_protocol()
            && protocol != b"http/1.1"
        {
            return Err(HTTPErrorKind::TLS("the server chose a protocol other than http/1.1".to_string()).into());
        }
        Ok(tls)
    }

    /// `error`, as `HTTPErrorKind::Timeout` when it is a socket timeout or happened after the
    /// deadline (a failure then is most likely the deadline's doing).
    fn classify(error: HTTPError, deadline: Deadline) -> HTTPError {
        let timed_out = match &error.kind {
            HTTPErrorKind::IO(io) | HTTPErrorKind::Connect(io) => HTTPError::is_timeout(io) || deadline.has_passed(),
            HTTPErrorKind::TLS(_) | HTTPErrorKind::Malformed(_) => deadline.has_passed(),
            _ => false,
        };
        if timed_out { HTTPError { kind: HTTPErrorKind::Timeout, host: error.host } } else { error }
    }
}
