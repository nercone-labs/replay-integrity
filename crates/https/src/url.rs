use std::fmt;
use std::net::Ipv6Addr;

use crate::error::{HTTPError, HTTPErrorKind};

/// An absolute `https` URL (RFC 3986, RFC 9110 §4.2.2), parsed strictly.
///
/// Accepted: the scheme `https` (in any case), an authority with a host and an optional port,
/// a path and a query. The host is a registered name of the unreserved characters (letters,
/// digits, `-`, `.`, `_`, `~`; lower-cased) or an IPv6 literal in brackets. A fragment is
/// dropped, because it is never sent to a server (RFC 9110 §4.2.5).
///
/// Refused: any other scheme (`HTTPErrorKind::NotHTTPS`), user information (`user@host`, which
/// RFC 9110 §4.2.4 deprecates and which is a classic way of disguising the real host), an empty
/// host, percent-encoded or sub-delimiter characters in the host, IPvFuture and zoned IPv6
/// literals, port 0, and any character that RFC 3986 does not allow in its component — space,
/// control characters and non-ASCII included, so that nothing can be smuggled into the request
/// line. Every refusal is `HTTPErrorKind::InvalidURL`.
///
/// Dot segments of the path are removed (RFC 3986 §5.2.4), as for any resolved reference.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct URL {
    host: String,
    port: u16,
    path: String,
    query: Option<String>,
}

impl URL {
    /// The default port of `https` (RFC 9110 §4.2.2).
    pub const DEFAULT_PORT: u16 = 443;

    /// The scheme of every `URL`.
    pub const SCHEME: &'static str = "https";

    /// Parses an absolute `https` URL. A fragment is dropped.
    pub fn parse(input: &str) -> Result<URL, HTTPError> {
        URL::check_characters(input)?;
        let input = URL::without_fragment(input);
        let Some((scheme, rest)) = URL::split_scheme(input) else {
            return Err(HTTPError::invalid_url("it is not an absolute URL (no scheme)"));
        };
        if !scheme.eq_ignore_ascii_case(URL::SCHEME) {
            return Err(HTTPError::new(HTTPErrorKind::NotHTTPS(scheme.to_ascii_lowercase())));
        }
        let Some(rest) = rest.strip_prefix("//") else {
            return Err(HTTPError::invalid_url("it has no host"));
        };
        let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
        let (host, port) = URL::parse_authority(&rest[..authority_end])?;
        let (path, query) = URL::split_query(&rest[authority_end..]);
        URL::check_path(path)?;
        if let Some(query) = query {
            URL::check_query(query)?;
        }
        Ok(URL { host, port, path: URL::remove_dot_segments(path), query: query.map(str::to_string) })
    }

    /// The host: a lower-cased registered name, or an IPv6 address without its brackets.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The port, `URL::DEFAULT_PORT` when the URL names none.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The path, possibly empty, without dot segments.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The query without its `?`, when there is one (an empty query is `Some("")`).
    pub fn query(&self) -> Option<&str> {
        self.query.as_deref()
    }

    /// The authority as sent in the `Host` header (RFC 9110 §7.2): the host, in brackets when
    /// it is an IPv6 literal, and the port when it is not the default.
    pub fn authority(&self) -> String {
        let mut authority = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        if self.port != URL::DEFAULT_PORT {
            authority.push(':');
            authority.push_str(&self.port.to_string());
        }
        authority
    }

    /// The request target in origin form (RFC 9112 §3.2.1): the path, `/` when it is empty,
    /// and the query.
    pub fn target(&self) -> String {
        let mut target = if self.path.is_empty() { "/".to_string() } else { self.path.clone() };
        if let Some(query) = &self.query {
            target.push('?');
            target.push_str(query);
        }
        target
    }

    /// Resolves `reference` (a `Location` header, say) against this URL as its base, by the
    /// strict algorithm of RFC 3986 §5.2.2. The result must again be an `https` URL: a
    /// reference to another scheme is `HTTPErrorKind::NotHTTPS`. A fragment is dropped.
    pub fn join(&self, reference: &str) -> Result<URL, HTTPError> {
        URL::check_characters(reference)?;
        let reference = URL::without_fragment(reference);
        if URL::split_scheme(reference).is_some() {
            return URL::parse(reference);
        }
        if reference.starts_with("//") {
            return URL::parse(&format!("{}:{reference}", URL::SCHEME));
        }
        let (path, query) = URL::split_query(reference);
        URL::check_path(path)?;
        if let Some(query) = query {
            URL::check_query(query)?;
        }
        let mut target = self.clone();
        if path.is_empty() {
            if let Some(query) = query {
                target.query = Some(query.to_string());
            }
            return Ok(target);
        }
        target.path = if path.starts_with('/') { URL::remove_dot_segments(path) } else { URL::remove_dot_segments(&self.merge(path)) };
        target.query = query.map(str::to_string);
        Ok(target)
    }

    /// The merge of RFC 3986 §5.2.3: `path` appended to this URL's path without its last
    /// segment, or to `/` when this URL's path is empty.
    pub fn merge(&self, path: &str) -> String {
        if self.path.is_empty() {
            return format!("/{path}");
        }
        let directory = match self.path.rfind('/') {
            Some(slash) => &self.path[..=slash],
            None => "",
        };
        format!("{directory}{path}")
    }

    /// `path` without its `.` and `..` segments, by the algorithm of RFC 3986 §5.2.4.
    pub fn remove_dot_segments(path: &str) -> String {
        let mut input = path;
        let mut output = String::with_capacity(path.len());
        while !input.is_empty() {
            if let Some(rest) = input.strip_prefix("../") {
                input = rest;
            } else if let Some(rest) = input.strip_prefix("./") {
                input = rest;
            } else if input.starts_with("/./") {
                input = &input[2..];
            } else if input == "/." {
                input = "/";
            } else if input.starts_with("/../") {
                input = &input[3..];
                URL::pop_segment(&mut output);
            } else if input == "/.." {
                input = "/";
                URL::pop_segment(&mut output);
            } else if input == "." || input == ".." {
                input = "";
            } else {
                let start = usize::from(input.starts_with('/'));
                let end = input[start..].find('/').map_or(input.len(), |slash| start + slash);
                output.push_str(&input[..end]);
                input = &input[end..];
            }
        }
        output
    }

    /// Removes the last segment of `output`, and the `/` before it (RFC 3986 §5.2.4, 2C).
    fn pop_segment(output: &mut String) {
        let end = output.rfind('/').unwrap_or(0);
        output.truncate(end);
    }

    /// Refuses a character that may appear in no URL: controls, space and non-ASCII.
    fn check_characters(input: &str) -> Result<(), HTTPError> {
        if input.bytes().any(|byte| byte <= b' ' || byte >= 0x7F) {
            return Err(HTTPError::invalid_url("it contains a space, a control character or a non-ASCII character"));
        }
        Ok(())
    }

    /// `input` without its fragment.
    fn without_fragment(input: &str) -> &str {
        input.split_once('#').map_or(input, |(before, _)| before)
    }

    /// The scheme and the rest, when `input` starts with a scheme (RFC 3986 §3.1:
    /// `ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )` before the first `:`, which comes before
    /// any `/`, `?` or `#`).
    fn split_scheme(input: &str) -> Option<(&str, &str)> {
        let colon = input.find(':')?;
        let scheme = &input[..colon];
        let mut bytes = scheme.bytes();
        let first = bytes.next()?;
        if !first.is_ascii_alphabetic() || !bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.')) {
            return None;
        }
        Some((scheme, &input[colon + 1..]))
    }

    /// The path and the query (without `?`) of a path-and-query.
    fn split_query(input: &str) -> (&str, Option<&str>) {
        match input.split_once('?') {
            Some((path, query)) => (path, Some(query)),
            None => (input, None),
        }
    }

    /// The host and port of an authority.
    fn parse_authority(authority: &str) -> Result<(String, u16), HTTPError> {
        if authority.contains('@') {
            return Err(HTTPError::invalid_url("user information (user@host) is not allowed"));
        }
        let (host, port) = if let Some(literal) = authority.strip_prefix('[') {
            let Some((address, after)) = literal.split_once(']') else {
                return Err(HTTPError::invalid_url("an IPv6 literal has no closing bracket"));
            };
            if address.parse::<Ipv6Addr>().is_err() {
                return Err(HTTPError::invalid_url("the host is not a valid IPv6 address (IPvFuture and zone identifiers are not supported)"));
            }
            let port = match after {
                "" => None,
                _ => Some(after.strip_prefix(':').ok_or_else(|| HTTPError::invalid_url("unexpected characters after the IPv6 literal"))?),
            };
            (address.to_ascii_lowercase(), port)
        } else {
            let (host, port) = match authority.split_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (authority, None),
            };
            if host.is_empty() {
                return Err(HTTPError::invalid_url("it has no host"));
            }
            if !host.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')) {
                return Err(HTTPError::invalid_url("the host has a character other than letters, digits, '-', '.', '_' and '~'"));
            }
            (host.to_ascii_lowercase(), port)
        };
        let port = match port {
            // RFC 3986 §3.2.3: an empty port is the default.
            None | Some("") => URL::DEFAULT_PORT,
            Some(digits) => match digits.bytes().all(|byte| byte.is_ascii_digit()).then(|| digits.parse::<u16>()) {
                Some(Ok(port)) if port != 0 => port,
                _ => return Err(HTTPError::invalid_url("the port is not a number from 1 to 65535")),
            },
        };
        Ok((host, port))
    }

    /// Refuses a path with a character outside `pchar` and `/` (RFC 3986 §3.3).
    fn check_path(path: &str) -> Result<(), HTTPError> {
        if !URL::is_valid_component(path, b"/") {
            return Err(HTTPError::invalid_url("the path has a character not allowed in it"));
        }
        Ok(())
    }

    /// Refuses a query with a character outside `pchar`, `/` and `?` (RFC 3986 §3.4).
    fn check_query(query: &str) -> Result<(), HTTPError> {
        if !URL::is_valid_component(query, b"/?") {
            return Err(HTTPError::invalid_url("the query has a character not allowed in it"));
        }
        Ok(())
    }

    /// Whether `component` is only `pchar` (unreserved, sub-delims, `:`, `@`, and `%` followed
    /// by two hexadecimal digits) and the bytes of `extra`.
    pub fn is_valid_component(component: &str, extra: &[u8]) -> bool {
        let bytes = component.as_bytes();
        let mut index = 0;
        while index < bytes.len() {
            let byte = bytes[index];
            if byte == b'%' {
                let valid = bytes.get(index + 1..index + 3).is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit));
                if !valid {
                    return false;
                }
                index += 3;
                continue;
            }
            let allowed = byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(&byte) || extra.contains(&byte);
            if !allowed {
                return false;
            }
            index += 1;
        }
        true
    }
}

impl fmt::Display for URL {
    /// The URL as text: `https://`, the authority, the path and the query.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}://{}{}", URL::SCHEME, self.authority(), self.path)?;
        if let Some(query) = &self.query {
            write!(formatter, "?{query}")?;
        }
        Ok(())
    }
}

impl std::str::FromStr for URL {
    type Err = HTTPError;

    fn from_str(input: &str) -> Result<URL, HTTPError> {
        URL::parse(input)
    }
}
