//! Checks against the specifications, without a network: URL parsing and reference resolution
//! (RFC 3986, with the examples of §5.4 applied to an `https` base, and RFC 9110 §4.2.2), and
//! the reading of HTTP/1.1 responses (RFC 9112: status line, field lines, message body length,
//! chunked transfer coding), with the limits of this crate.

use std::io::Cursor;

use https::{BodyFraming, HTTPError, HTTPErrorKind, HTTPResponse, HTTPResponseReader, HTTPVersion, Limits, TrustStore, URL};

// ---------------------------------------------------------------- URL

/// The base URI of RFC 3986 §5.4, `http://a/b/c/d;p?q`, with the scheme `https`.
fn base() -> URL {
    URL::parse("https://a/b/c/d;p?q").unwrap()
}

fn resolve(reference: &str) -> String {
    base().join(reference).unwrap_or_else(|error| panic!("{reference:?}: {error}")).to_string()
}

fn is_not_https(result: Result<URL, HTTPError>) -> bool {
    matches!(result, Err(HTTPError { kind: HTTPErrorKind::NotHTTPS(_), .. }))
}

fn is_invalid(result: Result<URL, HTTPError>) -> bool {
    matches!(result, Err(HTTPError { kind: HTTPErrorKind::InvalidURL(_), .. }))
}

#[test]
fn rfc3986_normal_examples() {
    // RFC 3986 §5.4.1. A fragment is dropped, because it is never sent (RFC 9110 §4.2.5).
    let cases = [
        ("g", "https://a/b/c/g"),
        ("./g", "https://a/b/c/g"),
        ("g/", "https://a/b/c/g/"),
        ("/g", "https://a/g"),
        ("//g", "https://g"),
        ("?y", "https://a/b/c/d;p?y"),
        ("g?y", "https://a/b/c/g?y"),
        ("#s", "https://a/b/c/d;p?q"),
        ("g#s", "https://a/b/c/g"),
        ("g?y#s", "https://a/b/c/g?y"),
        (";x", "https://a/b/c/;x"),
        ("g;x", "https://a/b/c/g;x"),
        ("g;x?y#s", "https://a/b/c/g;x?y"),
        ("", "https://a/b/c/d;p?q"),
        (".", "https://a/b/c/"),
        ("./", "https://a/b/c/"),
        ("..", "https://a/b/"),
        ("../", "https://a/b/"),
        ("../g", "https://a/b/g"),
        ("../..", "https://a/"),
        ("../../", "https://a/"),
        ("../../g", "https://a/g"),
    ];
    for (reference, expected) in cases {
        assert_eq!(resolve(reference), expected, "reference {reference:?}");
    }
    // "g:h" resolves to "g:h", which is not https.
    assert!(is_not_https(base().join("g:h")));
}

#[test]
fn rfc3986_abnormal_examples() {
    // RFC 3986 §5.4.2.
    let cases = [
        ("../../../g", "https://a/g"),
        ("../../../../g", "https://a/g"),
        ("/./g", "https://a/g"),
        ("/../g", "https://a/g"),
        ("g.", "https://a/b/c/g."),
        (".g", "https://a/b/c/.g"),
        ("g..", "https://a/b/c/g.."),
        ("..g", "https://a/b/c/..g"),
        ("./../g", "https://a/b/g"),
        ("./g/.", "https://a/b/c/g/"),
        ("g/./h", "https://a/b/c/g/h"),
        ("g/../h", "https://a/b/c/h"),
        ("g;x=1/./y", "https://a/b/c/g;x=1/y"),
        ("g;x=1/../y", "https://a/b/c/y"),
        ("g?y/./x", "https://a/b/c/g?y/./x"),
        ("g?y/../x", "https://a/b/c/g?y/../x"),
        ("g#s/./x", "https://a/b/c/g"),
        ("g#s/../x", "https://a/b/c/g"),
    ];
    for (reference, expected) in cases {
        assert_eq!(resolve(reference), expected, "reference {reference:?}");
    }
    // A strict parser takes "http:g" as the absolute "http:g" (§5.4.2), which is not https.
    assert!(is_not_https(base().join("http:g")));
}

#[test]
fn remove_dot_segments_examples() {
    // RFC 3986 §5.2.4, the two worked examples.
    assert_eq!(URL::remove_dot_segments("/a/b/c/./../../g"), "/a/g");
    assert_eq!(URL::remove_dot_segments("mid/content=5/../6"), "mid/6");
}

#[test]
fn redirects_to_other_schemes_are_refused() {
    let base = base();
    assert!(is_not_https(base.join("http://a/b")));
    assert!(is_not_https(base.join("ftp://a/b")));
    assert!(is_not_https(base.join("file:///etc/passwd")));
    assert!(is_not_https(base.join("javascript:alert(1)")));
    // An absolute https reference replaces the base, host included.
    assert_eq!(base.join("https://other.example:8443/x?y").unwrap().to_string(), "https://other.example:8443/x?y");
}

#[test]
fn parses_the_components() {
    let url = URL::parse("https://Example.COM:8443/a/b?x=1&y=2#frag").unwrap();
    assert_eq!(url.host(), "example.com");
    assert_eq!(url.port(), 8443);
    assert_eq!(url.path(), "/a/b");
    assert_eq!(url.query(), Some("x=1&y=2"));
    assert_eq!(url.authority(), "example.com:8443");
    assert_eq!(url.target(), "/a/b?x=1&y=2");
    assert_eq!(url.to_string(), "https://example.com:8443/a/b?x=1&y=2");

    // The scheme is case-insensitive (RFC 3986 §3.1); the default port is 443 (RFC 9110
    // §4.2.2) and is equivalent to giving none (§4.2.3).
    let url = URL::parse("HTTPS://a:443/").unwrap();
    assert_eq!(url.port(), 443);
    assert_eq!(url.authority(), "a");
    assert_eq!(url, URL::parse("https://a/").unwrap());
    // An empty port is the default (RFC 3986 §3.2.3).
    assert_eq!(URL::parse("https://a:/").unwrap().port(), 443);
}

#[test]
fn an_empty_path_is_sent_as_slash() {
    // RFC 9112 §3.2.1: an empty path is sent as "/".
    assert_eq!(URL::parse("https://a").unwrap().target(), "/");
    assert_eq!(URL::parse("https://a?q").unwrap().target(), "/?q");
    // RFC 3986 §5.2.3: merging with a base that has an empty path.
    assert_eq!(URL::parse("https://a").unwrap().join("g").unwrap().to_string(), "https://a/g");
}

#[test]
fn ipv6_literals() {
    // RFC 3986 §3.2.2: an IPv6 address in brackets.
    let url = URL::parse("https://[2001:DB8::1]:8443/x").unwrap();
    assert_eq!(url.host(), "2001:db8::1");
    assert_eq!(url.authority(), "[2001:db8::1]:8443");
    assert_eq!(url.to_string(), "https://[2001:db8::1]:8443/x");
    assert_eq!(URL::parse("https://[::1]/").unwrap().authority(), "[::1]");
    assert!(is_invalid(URL::parse("https://[::1/")));
    assert!(is_invalid(URL::parse("https://[not-an-address]/")));
    // IPvFuture and zone identifiers (RFC 6874) are not supported.
    assert!(is_invalid(URL::parse("https://[v1.fe80::a]/")));
    assert!(is_invalid(URL::parse("https://[fe80::1%25en0]/")));
    assert!(is_invalid(URL::parse("https://[::1]x/")));
}

#[test]
fn refuses_what_it_should() {
    assert!(is_not_https(URL::parse("http://a/")));
    assert!(is_not_https(URL::parse("HTTP://a/")));
    assert!(is_invalid(URL::parse("a/b")));
    assert!(is_invalid(URL::parse("//a/b")));
    assert!(is_invalid(URL::parse("")));
    // No authority, or an empty host.
    assert!(is_invalid(URL::parse("https:a")));
    assert!(is_invalid(URL::parse("https:///a")));
    assert!(is_invalid(URL::parse("https://:443/")));
    // User information (RFC 9110 §4.2.4).
    assert!(is_invalid(URL::parse("https://user@a/")));
    assert!(is_invalid(URL::parse("https://user:password@a/")));
    // Ports.
    assert!(is_invalid(URL::parse("https://a:0/")));
    assert!(is_invalid(URL::parse("https://a:65536/")));
    assert!(is_invalid(URL::parse("https://a:+1/")));
    assert!(is_invalid(URL::parse("https://a:1:2/")));
    // Characters RFC 3986 does not allow.
    assert!(is_invalid(URL::parse("https://a b/")));
    assert!(is_invalid(URL::parse("https://a/b c")));
    assert!(is_invalid(URL::parse(" https://a/")));
    assert!(is_invalid(URL::parse("https://a/\r\nHost: b")));
    assert!(is_invalid(URL::parse("https://a/\0")));
    assert!(is_invalid(URL::parse("https://a/\u{e9}")));
    assert!(is_invalid(URL::parse("https://a/<script>")));
    assert!(is_invalid(URL::parse("https://a/%zz")));
    assert!(is_invalid(URL::parse("https://a/%4")));
    assert!(is_invalid(URL::parse("https://a%2eb/")));
    assert!(is_invalid(URL::parse("https://a!b/")));
    // The same checks apply to a reference.
    assert!(is_invalid(base().join("g h")));
    assert!(is_invalid(base().join("g\r\n")));
    assert!(is_invalid(base().join("//user@g/")));
}

#[test]
fn percent_encoding_is_kept() {
    let url = URL::parse("https://a/%E3%81%82?q=%20").unwrap();
    assert_eq!(url.target(), "/%E3%81%82?q=%20");
}

#[test]
fn a_fragment_is_dropped() {
    let url = URL::parse("https://a/b?c#d e").unwrap_err();
    // Even in a fragment, a space is not a URI character.
    assert!(matches!(url.kind, HTTPErrorKind::InvalidURL(_)));
    assert_eq!(URL::parse("https://a/b?c#d").unwrap().to_string(), "https://a/b?c");
}

// ---------------------------------------------------------------- Responses

fn read(response: &[u8], limit: u64) -> Result<HTTPResponse, HTTPError> {
    read_with(response, limit, Limits::default())
}

fn read_with(response: &[u8], limit: u64, limits: Limits) -> Result<HTTPResponse, HTTPError> {
    HTTPResponseReader::new(Cursor::new(response), limits).read_response(limit)
}

fn is_malformed<T>(result: Result<T, HTTPError>) -> bool {
    matches!(result, Err(HTTPError { kind: HTTPErrorKind::Malformed(_), .. }))
}

fn is_too_large<T>(result: Result<T, HTTPError>) -> bool {
    matches!(result, Err(HTTPError { kind: HTTPErrorKind::TooLarge(_), .. }))
}

#[test]
fn content_length_body() {
    let response = read(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/plain\r\n\r\nhello", 1024).unwrap();
    assert_eq!(response.head.version, HTTPVersion::HTTP11);
    assert_eq!(response.head.status, 200);
    assert_eq!(response.framing, BodyFraming::ContentLength(5));
    assert_eq!(response.body, b"hello");
    assert_eq!(response.head.value("content-type").unwrap(), Some(&b"text/plain"[..]));
    // Bytes after the body are not part of it (RFC 9112 §6.3, item 6).
    let response = read(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhello", 1024).unwrap();
    assert_eq!(response.body, b"he");
}

#[test]
fn content_length_body_cut_short() {
    // RFC 9112 §8: a message with fewer bytes than its Content-Length is incomplete.
    assert!(is_malformed(read(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello", 1024)));
}

#[test]
fn body_until_close() {
    // RFC 9112 §6.3, item 8: neither Transfer-Encoding nor Content-Length.
    let response = read(b"HTTP/1.1 200 OK\r\n\r\nhello world", 1024).unwrap();
    assert_eq!(response.framing, BodyFraming::UntilClose);
    assert_eq!(response.body, b"hello world");
    assert_eq!(read(b"HTTP/1.0 200 OK\r\n\r\nhi", 2).unwrap().body, b"hi");
    assert!(is_too_large(read(b"HTTP/1.1 200 OK\r\n\r\nhello world", 10)));
}

#[test]
fn body_size_limits() {
    // Exactly the limit is accepted; one byte more is an error, not a truncation.
    assert_eq!(read(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", 5).unwrap().body, b"hello");
    assert!(is_too_large(read(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nhello!", 5)));
    // A declared length over the limit fails before anything is read.
    assert!(is_too_large(read(b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999\r\n\r\n", 5)));
    assert!(is_too_large(read(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n", 5)));
    assert_eq!(read(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n", 5).unwrap().body, b"abcde");
}

#[test]
fn chunked_body_with_extensions_and_trailers() {
    // RFC 9112 §7.1: hexadecimal sizes in any case and with leading zeros, chunk extensions
    // (with BWS around ";" and "=", quoted values), a last chunk of several zeros with an
    // extension, and a trailer section.
    let response = read(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
          4;name=value\r\nWiki\r\n\
          5 ; ext ; other = \"quoted; value\"\r\npedia\r\n\
          000E\r\n in\r\n\r\nchunks.\r\n\
          000;last\r\n\
          Expires: never\r\nX-Trailer: 1\r\n\r\n",
        1024,
    )
    .unwrap();
    assert_eq!(response.framing, BodyFraming::Chunked);
    assert_eq!(response.body, b"Wikipedia in\r\n\r\nchunks.");
    // Trailers are discarded (RFC 9112 §7.1.2 allows it), not merged into the header.
    assert!(response.head.value("Expires").unwrap().is_none());
}

#[test]
fn chunked_body_without_trailers_and_empty() {
    let response = read(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 1024).unwrap();
    assert!(response.body.is_empty());
    // The coding name is case-insensitive (RFC 9110 §7.8 and §10.1.4).
    let response = read(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n1\r\nx\r\n0\r\n\r\n", 1024).unwrap();
    assert_eq!(response.body, b"x");
}

#[test]
fn chunked_body_errors() {
    let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    let bad: [&[u8]; 9] = [
        // No size, or not hexadecimal.
        b"\r\nabc\r\n0\r\n\r\n",
        b"x\r\nabc\r\n0\r\n\r\n",
        b"0x3\r\nabc\r\n0\r\n\r\n",
        b"-3\r\nabc\r\n0\r\n\r\n",
        // Something other than an extension after the size.
        b"3 abc\r\nabc\r\n0\r\n\r\n",
        // No CRLF after the data, or more data than the size.
        b"3\r\nabcd\r\n0\r\n\r\n",
        // Cut short: in the data, before the last chunk, before the end of the trailers.
        b"5\r\nabc",
        b"3\r\nabc\r\n",
        b"0\r\nTrailer: x\r\n",
    ];
    for body in bad {
        let response = [&head[..], body].concat();
        assert!(is_malformed(read(&response, 1024)), "{:?}", String::from_utf8_lossy(body));
    }
    // A size that does not fit 64 bits.
    let response = [&head[..], b"10000000000000000\r\n"].concat();
    assert!(read(&response, u64::MAX).is_err());
}

#[test]
fn chunk_line_limit() {
    let mut response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;".to_vec();
    response.extend(std::iter::repeat_n(b'x', Limits::DEFAULT_MAX_CHUNK_LINE_BYTES));
    response.extend_from_slice(b"\r\na\r\n0\r\n\r\n");
    assert!(is_malformed(read(&response, 1024)));
}

#[test]
fn trailer_section_limits() {
    let mut response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n".to_vec();
    for index in 0..=Limits::DEFAULT_MAX_HEADERS {
        response.extend_from_slice(format!("T{index}: v\r\n").as_bytes());
    }
    response.extend_from_slice(b"\r\n");
    assert!(is_malformed(read(&response, 1024)));
}

#[test]
fn transfer_encoding_and_content_length_together_are_refused() {
    // RFC 9112 §6.1 and §6.3, item 3: a sign of request smuggling or response splitting.
    assert!(is_malformed(read(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n", 1024)));
    assert!(is_malformed(read(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n3\r\nabc\r\n0\r\n\r\n", 1024)));
}

#[test]
fn transfer_encodings_other_than_chunked_are_refused() {
    for coding in ["gzip", "gzip, chunked", "chunked, gzip", "chunked, chunked", "identity", "chunkedx"] {
        let response = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: {coding}\r\n\r\n0\r\n\r\n");
        assert!(is_malformed(read(response.as_bytes(), 1024)), "{coding}");
    }
    // Two field lines of "chunked" are the list "chunked, chunked" (RFC 9110 §5.3).
    assert!(is_malformed(read(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 1024)));
    // RFC 9112 §6.1: Transfer-Encoding in an HTTP/1.0 message means faulty framing.
    assert!(is_malformed(read(b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 1024)));
}

#[test]
fn invalid_or_repeated_content_length_is_refused() {
    // RFC 9112 §6.3, item 5: an invalid Content-Length, or several differing values.
    for value in ["42, 43", "-1", "+5", "5 5", "0x10", "", "abc", "1.0", "99999999999999999999999"] {
        let response = format!("HTTP/1.1 200 OK\r\nContent-Length: {value}\r\n\r\n");
        assert!(is_malformed(read(response.as_bytes(), u64::MAX)), "{value:?}");
    }
    assert!(is_malformed(read(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabcd", 1024)));
    // Repeated equal values are refused too: this crate takes no field that should be single
    // in more than one copy.
    assert!(is_malformed(read(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nabc", 1024)));
}

#[test]
fn responses_without_a_body() {
    // RFC 9112 §6.3, item 1: 204 and 304 end with the header section, Content-Length or not.
    let response = read(b"HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\nhello", 1024).unwrap();
    assert_eq!(response.framing, BodyFraming::Empty);
    assert!(response.body.is_empty());
    let response = read(b"HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n", 1024).unwrap();
    assert_eq!(response.framing, BodyFraming::Empty);
}

#[test]
fn other_statuses_are_read_with_their_code() {
    let response = read(b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nnot found", 1024).unwrap();
    assert_eq!(response.head.status, 404);
    let response = read(b"HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\n\r\n", 1024).unwrap();
    assert_eq!(response.head.status, 302);
    assert_eq!(response.head.value("location").unwrap(), Some(&b"/next"[..]));
}

#[test]
fn interim_responses_are_skipped() {
    // RFC 9110 §15.2: a client must parse 1xx responses before the final one.
    let response =
        read(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", 1024).unwrap();
    assert_eq!(response.head.status, 200);
    assert_eq!(response.body, b"ok");
    assert!(response.head.value("Link").unwrap().is_none());
    // 101 answers an upgrade that was never asked for.
    assert!(is_malformed(read(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n", 1024)));
}

#[test]
fn status_lines() {
    // RFC 9112 §4 and §2.3; RFC 9110 §15 (codes 100 to 599).
    assert_eq!(read(b"HTTP/1.1 200\r\nContent-Length: 0\r\n\r\n", 0).unwrap().head.status, 200);
    assert_eq!(read(b"HTTP/1.1 200 \r\nContent-Length: 0\r\n\r\n", 0).unwrap().head.status, 200);
    assert_eq!(read(b"HTTP/1.1 599 Whatever it is\r\nContent-Length: 0\r\n\r\n", 0).unwrap().head.status, 599);
    let bad: [&[u8]; 11] = [
        b"HTTP/2 200 OK\r\n\r\n",
        b"HTTP/1.2 200 OK\r\n\r\n",
        b"http/1.1 200 OK\r\n\r\n",
        b"HTTP/1.1 99 OK\r\n\r\n",
        b"HTTP/1.1 600 OK\r\n\r\n",
        b"HTTP/1.1 2000 OK\r\n\r\n",
        b"HTTP/1.1 20 OK\r\n\r\n",
        b"HTTP/1.1  200 OK\r\n\r\n",
        b"HTTP/1.1 200 O\x00K\r\n\r\n",
        b"ICY 200 OK\r\n\r\n",
        b"",
    ];
    for response in bad {
        assert!(is_malformed(read(response, 1024)), "{:?}", String::from_utf8_lossy(response));
    }
}

#[test]
fn field_lines() {
    // RFC 9112 §5.1: no white space between the name and the colon.
    assert!(is_malformed(read(b"HTTP/1.1 200 OK\r\nContent-Length : 0\r\n\r\n", 1024)));
    // RFC 9110 §5.1 and §5.6.2: the name is a non-empty token.
    assert!(is_malformed(read(b"HTTP/1.1 200 OK\r\n: v\r\nContent-Length: 0\r\n\r\n", 1024)));
    assert!(is_malformed(read(b"HTTP/1.1 200 OK\r\nBad Name: v\r\nContent-Length: 0\r\n\r\n", 1024)));
    assert!(is_malformed(read(b"HTTP/1.1 200 OK\r\nNoColon\r\nContent-Length: 0\r\n\r\n", 1024)));
    // RFC 9110 §5.5: NUL and other controls in a value.
    assert!(is_malformed(read(b"HTTP/1.1 200 OK\r\nX: a\x00b\r\nContent-Length: 0\r\n\r\n", 1024)));
    assert!(is_malformed(read(b"HTTP/1.1 200 OK\r\nX: a\x07b\r\nContent-Length: 0\r\n\r\n", 1024)));
    // RFC 9112 §2.2: a bare CR is refused; a bare LF is accepted as a line end.
    assert!(is_malformed(read(b"HTTP/1.1 200 OK\r\nX: a\rb\r\nContent-Length: 0\r\n\r\n", 1024)));
    let response = read(b"HTTP/1.1 200 OK\nX:  spaced value \t\nContent-Length: 2\n\nok", 1024).unwrap();
    assert_eq!(response.body, b"ok");
    // OWS around the value is not part of it (RFC 9110 §5.5); a tab inside is kept.
    assert_eq!(response.head.value("x").unwrap(), Some(&b"spaced value"[..]));
    // obs-text is allowed in a value.
    let response = read(b"HTTP/1.1 200 OK\r\nX: caf\xe9\r\nContent-Length: 0\r\n\r\n", 1024).unwrap();
    assert_eq!(response.head.value("X").unwrap(), Some(&b"caf\xe9"[..]));
}

#[test]
fn obsolete_line_folding() {
    // RFC 9112 §5.2: a user agent replaces each obs-fold with SP.
    let response = read(b"HTTP/1.1 200 OK\r\nX: first\r\n  second\r\n\tthird\r\nContent-Length: 0\r\n\r\n", 1024).unwrap();
    assert_eq!(response.head.value("X").unwrap(), Some(&b"first second third"[..]));
    // RFC 9112 §2.2: white space before the first field line is refused here.
    assert!(is_malformed(read(b"HTTP/1.1 200 OK\r\n X: v\r\nContent-Length: 0\r\n\r\n", 1024)));
}

#[test]
fn header_section_limits() {
    let limits = Limits::default();
    // Exactly the most fields is accepted; one more is not.
    let mut response = b"HTTP/1.1 200 OK\r\n".to_vec();
    for index in 0..limits.max_headers - 1 {
        response.extend_from_slice(format!("X-{index}: v\r\n").as_bytes());
    }
    response.extend_from_slice(b"Content-Length: 0\r\n\r\n");
    assert!(read(&response, 0).is_ok());
    let mut response = b"HTTP/1.1 200 OK\r\n".to_vec();
    for index in 0..limits.max_headers {
        response.extend_from_slice(format!("X-{index}: v\r\n").as_bytes());
    }
    response.extend_from_slice(b"Content-Length: 0\r\n\r\n");
    assert!(is_malformed(read(&response, 0)));
    // A section larger than its byte limit, in one line or in several.
    let mut response = b"HTTP/1.1 200 OK\r\nX: ".to_vec();
    response.extend(std::iter::repeat_n(b'v', limits.max_head_bytes));
    response.extend_from_slice(b"\r\n\r\n");
    assert!(is_malformed(read(&response, 0)));
    let mut response = b"HTTP/1.1 200 OK\r\n".to_vec();
    for index in 0..50 {
        response.extend_from_slice(format!("X-{index}: ").as_bytes());
        response.extend(std::iter::repeat_n(b'v', 2000));
        response.extend_from_slice(b"\r\n");
    }
    response.extend_from_slice(b"\r\n");
    assert!(is_malformed(read(&response, 0)));
    // The limits are the caller's.
    let small = Limits { max_head_bytes: 64, max_headers: 2, max_chunk_line_bytes: 8 };
    assert!(is_malformed(read_with(b"HTTP/1.1 200 OK\r\nA: 1\r\nB: 2\r\nC: 3\r\n\r\n", 0, small)));
    // Interim responses count against the same byte limit.
    let mut response = Vec::new();
    for _ in 0..3000 {
        response.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
    }
    response.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    assert!(is_malformed(read(&response, 0)));
}

#[test]
fn content_encoding_is_reported_not_decoded() {
    let response = read(b"HTTP/1.1 200 OK\r\nContent-Encoding: GZIP\r\nContent-Length: 3\r\n\r\n\x1f\x8b\x08", 1024).unwrap();
    assert_eq!(response.head.content_encoding().as_deref(), Some("gzip"));
    assert_eq!(response.body, b"\x1f\x8b\x08");
    let response = read(b"HTTP/1.1 200 OK\r\nContent-Encoding: identity\r\nContent-Length: 0\r\n\r\n", 1024).unwrap();
    assert_eq!(response.head.content_encoding(), None);
    let response = read(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", 1024).unwrap();
    assert_eq!(response.head.content_encoding(), None);
}

#[test]
fn a_truncated_head_is_refused() {
    assert!(is_malformed(read(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n", 1024)));
    assert!(is_malformed(read(b"HTTP/1.1 200 OK", 1024)));
}

// ---------------------------------------------------------------- Trust stores

#[test]
fn an_empty_trust_store_is_refused() {
    let is_trust_error = |result: Result<TrustStore, HTTPError>| matches!(result, Err(HTTPError { kind: HTTPErrorKind::TrustStore(_), .. }));
    assert!(is_trust_error(TrustStore::from_pem(b"")));
    assert!(is_trust_error(TrustStore::from_pem(b"no certificate here")));
    assert!(is_trust_error(TrustStore::from_certificates(Vec::new())));
    let empty = std::env::temp_dir().join(format!("https-empty-trust-{}", std::process::id()));
    std::fs::create_dir_all(&empty).unwrap();
    std::fs::write(empty.join("not-a-certificate.pem"), b"hello").unwrap();
    assert!(is_trust_error(TrustStore::from_directory(&empty)));
    assert!(is_trust_error(TrustStore::from_directory(&empty.join("missing"))));
    std::fs::remove_dir_all(&empty).unwrap();
}
