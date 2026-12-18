//! Checks of the whole client against a TLS server on the loopback interface, with a CA and
//! certificates made for each test: redirects (RFC 9110 §15.4), statuses, the request sent
//! (RFC 9112 §3), certificate and host name verification, the TLS close of a body read until
//! the end of the connection, and the deadline. No test reaches the internet.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use boring::asn1::Asn1Time;
use boring::bn::BigNum;
use boring::ec::{EcGroup, EcKey};
use boring::hash::MessageDigest;
use boring::nid::Nid;
use boring::pkey::{PKey, Private};
use boring::ssl::{SslAcceptor, SslMethod, SslStream};
use boring::x509::extension::{BasicConstraints, SubjectAlternativeName};
use boring::x509::{X509, X509NameBuilder};
use https::{Client, HTTPError, HTTPErrorKind, Options, TrustStore, URL};

/// A CA and a server certificate it issued.
struct Certificates {
    ca: X509,
    server: X509,
    server_key: PKey<Private>,
}

impl Certificates {
    fn key() -> PKey<Private> {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
    }

    fn certificate(subject: &str, key: &PKey<Private>, issuer: Option<(&X509, &PKey<Private>)>, ca: bool, names: &[&str]) -> X509 {
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, subject).unwrap();
        let name = name.build();
        let mut builder = X509::builder().unwrap();
        builder.set_version(2).unwrap();
        let serial = BigNum::from_u32(rand_serial()).unwrap().to_asn1_integer().unwrap();
        builder.set_serial_number(&serial).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(issuer.map_or(&name, |(certificate, _)| certificate.subject_name())).unwrap();
        builder.set_pubkey(key).unwrap();
        builder.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
        builder.set_not_after(&Asn1Time::days_from_now(2).unwrap()).unwrap();
        if ca {
            builder.append_extension(&BasicConstraints::new().critical().ca().build().unwrap()).unwrap();
        } else {
            let mut alternative = SubjectAlternativeName::new();
            for name in names {
                if name.parse::<std::net::IpAddr>().is_ok() {
                    alternative.ip(name);
                } else {
                    alternative.dns(name);
                }
            }
            let extension = alternative.build(&builder.x509v3_context(issuer.map(|(certificate, _)| certificate.as_ref()), None)).unwrap();
            builder.append_extension(&extension).unwrap();
        }
        builder.sign(issuer.map_or(key, |(_, key)| key), MessageDigest::sha256()).unwrap();
        builder.build()
    }

    fn new(names: &[&str]) -> Certificates {
        let ca_key = Certificates::key();
        let ca = Certificates::certificate("Test CA", &ca_key, None, true, &[]);
        let server_key = Certificates::key();
        let server = Certificates::certificate("server", &server_key, Some((&ca, &ca_key)), false, names);
        Certificates { ca, server, server_key }
    }

    fn trust(&self) -> TrustStore {
        TrustStore::from_certificates(vec![self.ca.clone()]).unwrap()
    }
}

fn rand_serial() -> u32 {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
    nanos | 1
}

/// What the server does with one connection, given the request head it read.
type Handler = dyn Fn(&str, &mut SslStream<std::net::TcpStream>) + Send + Sync;

/// A TLS server on 127.0.0.1 that answers each connection with `handler`, and records the
/// request heads it received.
struct Server {
    port: u16,
    requests: Arc<Mutex<Vec<String>>>,
}

impl Server {
    fn start(certificates: &Certificates, handler: Box<Handler>) -> Server {
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acceptor.set_private_key(&certificates.server_key).unwrap();
        acceptor.set_certificate(&certificates.server).unwrap();
        let acceptor = acceptor.build();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = requests.clone();
        let handler: Arc<Handler> = Arc::from(handler);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                let acceptor = acceptor.clone();
                let recorded = recorded.clone();
                let handler = handler.clone();
                thread::spawn(move || {
                    let Ok(mut tls) = acceptor.accept(stream) else { return };
                    let mut head = Vec::new();
                    let mut byte = [0u8; 1];
                    while !head.ends_with(b"\r\n\r\n") {
                        match tls.read(&mut byte) {
                            Ok(1) => head.push(byte[0]),
                            _ => return,
                        }
                    }
                    let head = String::from_utf8(head).unwrap();
                    recorded.lock().unwrap().push(head.clone());
                    handler(&head, &mut tls);
                });
            }
        });
        Server { port, requests }
    }

    fn url(&self, path: &str) -> URL {
        URL::parse(&format!("https://127.0.0.1:{}{path}", self.port)).unwrap()
    }
}

/// Writes `response` and ends the TLS session properly.
fn answer(tls: &mut SslStream<std::net::TcpStream>, response: &[u8]) {
    let _ = tls.write_all(response);
    let _ = tls.shutdown();
}

fn path_of(head: &str) -> &str {
    head.split(' ').nth(1).unwrap()
}

fn client(certificates: &Certificates) -> Client {
    Client::new(&certificates.trust(), Options::default()).unwrap()
}

fn kind(result: Result<https::HTTPResponse, HTTPError>) -> HTTPErrorKind {
    result.unwrap_err().kind
}

#[test]
fn fetches_a_body_and_sends_a_proper_request() {
    let certificates = Certificates::new(&["127.0.0.1"]);
    let server = Server::start(&certificates, Box::new(|_, tls| answer(tls, b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")));
    let options = Options { user_agent: "Test/1.0".to_string(), ..Options::default() };
    let client = Client::new(&certificates.trust(), options).unwrap();
    let response = client.get(&server.url("/a/b?c=d#fragment"), 1024).unwrap();
    assert_eq!(response.head.status, 200);
    assert_eq!(response.body, b"hello");
    let requests = server.requests.lock().unwrap();
    let request = &requests[0];
    // RFC 9112 §3: the request line in origin form, without the fragment.
    assert!(request.starts_with("GET /a/b?c=d HTTP/1.1\r\n"), "{request}");
    // RFC 9110 §7.2: Host with the port, which is not the default.
    assert!(request.contains(&format!("\r\nHost: 127.0.0.1:{}\r\n", server.port)), "{request}");
    assert!(request.contains("\r\nUser-Agent: Test/1.0\r\n"));
    assert!(request.contains("\r\nConnection: close\r\n"));
    // No compression is asked for: no Accept-Encoding, or only identity.
    let encoding = request.lines().find(|line| line.to_ascii_lowercase().starts_with("accept-encoding:"));
    assert!(encoding.is_none_or(|line| line.eq_ignore_ascii_case("accept-encoding: identity")), "{request}");
}

#[test]
fn follows_redirects() {
    let certificates = Certificates::new(&["127.0.0.1"]);
    let server = Server::start(
        &certificates,
        Box::new(|head, tls| match path_of(head) {
            "/301" => answer(tls, b"HTTP/1.1 301 Moved Permanently\r\nLocation: /302\r\nContent-Length: 0\r\n\r\n"),
            "/302" => answer(tls, b"HTTP/1.1 302 Found\r\nLocation: 303\r\nContent-Length: 0\r\n\r\n"),
            "/303" => answer(tls, b"HTTP/1.1 303 See Other\r\nLocation: ./307?x\r\nContent-Length: 0\r\n\r\n"),
            "/307?x" => answer(tls, b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /dir/../308#frag\r\nContent-Length: 0\r\n\r\n"),
            "/308" => answer(tls, b"HTTP/1.1 308 Permanent Redirect\r\nLocation: /end\r\nContent-Length: 0\r\n\r\n"),
            "/end" => answer(tls, b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone"),
            _ => answer(tls, b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"),
        }),
    );
    let response = client(&certificates).get(&server.url("/301"), 1024).unwrap();
    assert_eq!(response.body, b"done");
    let paths: Vec<String> = server.requests.lock().unwrap().iter().map(|head| path_of(head).to_string()).collect();
    assert_eq!(paths, ["/301", "/302", "/303", "/307?x", "/308", "/end"]);
}

#[test]
fn redirect_limits_and_refusals() {
    let certificates = Certificates::new(&["127.0.0.1"]);
    let server = Server::start(
        &certificates,
        Box::new(|head, tls| match path_of(head) {
            "/loop" => answer(tls, b"HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\n\r\n"),
            "/http" => answer(tls, b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/\r\nContent-Length: 0\r\n\r\n"),
            "/none" => answer(tls, b"HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\r\n"),
            "/two" => answer(tls, b"HTTP/1.1 302 Found\r\nLocation: /a\r\nLocation: /b\r\nContent-Length: 0\r\n\r\n"),
            "/300" => answer(tls, b"HTTP/1.1 300 Multiple Choices\r\nLocation: /end\r\nContent-Length: 0\r\n\r\n"),
            "/304" => answer(tls, b"HTTP/1.1 304 Not Modified\r\n\r\n"),
            _ => answer(tls, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
        }),
    );
    let options = Options { max_redirects: 2, ..Options::default() };
    let client = Client::new(&certificates.trust(), options).unwrap();
    assert!(matches!(kind(client.get(&server.url("/loop"), 1024)), HTTPErrorKind::TooManyRedirects(2)));
    assert_eq!(server.requests.lock().unwrap().len(), 3);
    assert!(matches!(kind(client.get(&server.url("/http"), 1024)), HTTPErrorKind::NotHTTPS(_)));
    assert!(matches!(kind(client.get(&server.url("/none"), 1024)), HTTPErrorKind::Malformed(_)));
    assert!(matches!(kind(client.get(&server.url("/two"), 1024)), HTTPErrorKind::Malformed(_)));
    // 300 and 304 are not redirects to follow (RFC 9110 §15.4.1 and §15.4.5).
    assert!(matches!(kind(client.get(&server.url("/300"), 1024)), HTTPErrorKind::Status(300)));
    assert!(matches!(kind(client.get(&server.url("/304"), 1024)), HTTPErrorKind::Status(304)));
    // Zero redirects allowed: the first redirect is one too many.
    let options = Options { max_redirects: 0, ..Options::default() };
    let client = Client::new(&certificates.trust(), options).unwrap();
    assert!(matches!(kind(client.get(&server.url("/loop"), 1024)), HTTPErrorKind::TooManyRedirects(0)));
}

#[test]
fn statuses_other_than_200_are_errors() {
    let certificates = Certificates::new(&["127.0.0.1"]);
    let server = Server::start(
        &certificates,
        Box::new(|head, tls| match path_of(head) {
            "/404" => answer(tls, b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nnot found"),
            "/204" => answer(tls, b"HTTP/1.1 204 No Content\r\n\r\n"),
            _ => answer(tls, b"HTTP/1.1 503 Service Unavailable\r\n\r\n"),
        }),
    );
    let client = client(&certificates);
    let error = client.get(&server.url("/404"), 1024).unwrap_err();
    assert!(matches!(error.kind, HTTPErrorKind::Status(404)));
    assert_eq!(error.host.as_deref(), Some("127.0.0.1"));
    assert!(error.to_string().contains("404"));
    assert!(matches!(kind(client.get(&server.url("/204"), 1024)), HTTPErrorKind::Status(204)));
    assert!(matches!(kind(client.get(&server.url("/503"), 1024)), HTTPErrorKind::Status(503)));
}

#[test]
fn body_limits_and_framing_over_tls() {
    let certificates = Certificates::new(&["127.0.0.1"]);
    let server = Server::start(
        &certificates,
        Box::new(|head, tls| match path_of(head) {
            "/chunked" => answer(tls, b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;x=y\r\nhello\r\n0\r\nT: v\r\n\r\n"),
            "/close" => answer(tls, b"HTTP/1.1 200 OK\r\n\r\nuntil close"),
            "/cut" => {
                // The body ends with the TCP connection but without a TLS close_notify.
                let _ = tls.write_all(b"HTTP/1.1 200 OK\r\n\r\npart of a bo");
                let _ = tls.get_ref().shutdown(Shutdown::Both);
            }
            "/big" => answer(tls, b"HTTP/1.1 200 OK\r\nContent-Length: 2000\r\n\r\n"),
            "/both" => answer(tls, b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
            _ => answer(tls, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
        }),
    );
    let client = client(&certificates);
    assert_eq!(client.get(&server.url("/chunked"), 1024).unwrap().body, b"hello");
    assert_eq!(client.get(&server.url("/close"), 1024).unwrap().body, b"until close");
    assert!(matches!(kind(client.get(&server.url("/cut"), 1024)), HTTPErrorKind::Malformed(_)));
    assert!(matches!(kind(client.get(&server.url("/big"), 1000)), HTTPErrorKind::TooLarge(1000)));
    assert!(matches!(kind(client.get(&server.url("/both"), 1024)), HTTPErrorKind::Malformed(_)));
}

#[test]
fn certificates_are_verified() {
    let certificates = Certificates::new(&["127.0.0.1"]);
    let server = Server::start(&certificates, Box::new(|_, tls| answer(tls, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")));
    // A CA that did not issue the server's certificate.
    let other = Certificates::new(&["127.0.0.1"]);
    let untrusting = Client::new(&other.trust(), Options::default()).unwrap();
    assert!(matches!(kind(untrusting.get(&server.url("/"), 1024)), HTTPErrorKind::TLS(_)));
    // The server's certificate names 127.0.0.1 only, not localhost (RFC 9110 §4.3.4).
    let client = client(&certificates);
    let url = URL::parse(&format!("https://localhost:{}/", server.port)).unwrap();
    let error = client.get(&url, 1024).unwrap_err();
    assert!(matches!(error.kind, HTTPErrorKind::TLS(_) | HTTPErrorKind::Connect(_)), "{error}");
    // The right CA and name succeed.
    assert!(client.get(&server.url("/"), 1024).is_ok());
}

#[test]
fn the_host_name_is_verified() {
    let certificates = Certificates::new(&["localhost"]);
    let server = Server::start(&certificates, Box::new(|_, tls| answer(tls, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")));
    let client = client(&certificates);
    // The certificate names localhost, not 127.0.0.1.
    assert!(matches!(kind(client.get(&server.url("/"), 1024)), HTTPErrorKind::TLS(_)));
    // localhost may resolve to ::1 first, where nothing listens: the next address is tried.
    let url = URL::parse(&format!("https://localhost:{}/", server.port)).unwrap();
    assert_eq!(client.get(&url, 1024).unwrap().body, b"ok");
}

#[test]
fn a_trickling_server_ends_at_the_deadline() {
    let certificates = Certificates::new(&["127.0.0.1"]);
    let server = Server::start(
        &certificates,
        Box::new(|_, tls| {
            let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n");
            for _ in 0..100 {
                thread::sleep(Duration::from_millis(100));
                if tls.write_all(b"x").is_err() {
                    return;
                }
            }
        }),
    );
    // Each read gets a byte well within its own timeout; only the deadline can end this.
    let options = Options { io_timeout: Duration::from_secs(5), total_timeout: Duration::from_millis(1500), ..Options::default() };
    let client = Client::new(&certificates.trust(), options).unwrap();
    let start = Instant::now();
    let error = client.get(&server.url("/"), 10_000).unwrap_err();
    assert!(matches!(error.kind, HTTPErrorKind::Timeout), "{error}");
    assert!(start.elapsed() < Duration::from_secs(4), "{:?}", start.elapsed());
}

#[test]
fn a_silent_server_ends_at_the_read_timeout() {
    let certificates = Certificates::new(&["127.0.0.1"]);
    let server = Server::start(&certificates, Box::new(|_, _| thread::sleep(Duration::from_secs(5))));
    let options = Options { io_timeout: Duration::from_millis(500), ..Options::default() };
    let client = Client::new(&certificates.trust(), options).unwrap();
    let start = Instant::now();
    assert!(matches!(kind(client.get(&server.url("/"), 1024)), HTTPErrorKind::Timeout));
    assert!(start.elapsed() < Duration::from_secs(3));
}

#[test]
fn a_server_silent_in_the_handshake_ends_at_the_deadline() {
    // A TCP server that accepts and never speaks TLS.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        let held: Vec<_> = listener.incoming().take(1).collect();
        thread::sleep(Duration::from_secs(5));
        drop(held);
    });
    let certificates = Certificates::new(&["127.0.0.1"]);
    let options = Options { total_timeout: Duration::from_millis(700), ..Options::default() };
    let client = Client::new(&certificates.trust(), options).unwrap();
    let url = URL::parse(&format!("https://127.0.0.1:{port}/")).unwrap();
    let start = Instant::now();
    assert!(matches!(kind(client.get(&url, 1024)), HTTPErrorKind::Timeout));
    assert!(start.elapsed() < Duration::from_secs(3));
}

#[test]
fn nothing_listening_is_a_connect_error() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let certificates = Certificates::new(&["127.0.0.1"]);
    let url = URL::parse(&format!("https://127.0.0.1:{port}/")).unwrap();
    assert!(matches!(kind(client(&certificates).get(&url, 1024)), HTTPErrorKind::Connect(_)));
}

#[test]
fn options_are_checked() {
    let certificates = Certificates::new(&["127.0.0.1"]);
    let trust = certificates.trust();
    let is_configuration = |options: Options| matches!(Client::new(&trust, options), Err(HTTPError { kind: HTTPErrorKind::Configuration(_), .. }));
    assert!(is_configuration(Options { user_agent: "a\r\nX-Injected: 1".to_string(), ..Options::default() }));
    assert!(is_configuration(Options { user_agent: String::new(), ..Options::default() }));
    assert!(is_configuration(Options { io_timeout: Duration::ZERO, ..Options::default() }));
    assert!(is_configuration(Options { total_timeout: Duration::ZERO, ..Options::default() }));
    assert!(is_configuration(Options { connect_timeout: Duration::ZERO, ..Options::default() }));
}

#[test]
fn trust_stores_from_directories() {
    let certificates = Certificates::new(&["127.0.0.1"]);
    let root = std::env::temp_dir().join(format!("https-trust-{}-{}", std::process::id(), rand_serial()));
    let system = root.join("cacerts");
    let removed = root.join("cacerts-removed");
    std::fs::create_dir_all(&system).unwrap();
    std::fs::write(system.join("0123abcd.0"), certificates.ca.to_pem().unwrap()).unwrap();
    std::fs::write(system.join("README"), b"not a certificate").unwrap();
    assert_eq!(TrustStore::from_directory(&system).unwrap().certificates().len(), 1);
    // A missing removal directory removes nothing.
    assert_eq!(TrustStore::from_directory_without(&system, &removed).unwrap().certificates().len(), 1);
    // A CA listed as removed is not trusted; with none left, the store is refused.
    std::fs::create_dir_all(&removed).unwrap();
    std::fs::write(removed.join("0123abcd.0"), certificates.ca.to_pem().unwrap()).unwrap();
    let result = TrustStore::from_directory_without(&system, &removed);
    assert!(matches!(result, Err(HTTPError { kind: HTTPErrorKind::TrustStore(_), .. })));
    std::fs::remove_dir_all(&root).unwrap();
}
