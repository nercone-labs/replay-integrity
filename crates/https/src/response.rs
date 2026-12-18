use std::io::{BufRead, BufReader, Read};

use crate::error::{HTTPError, HTTPErrorKind};
use crate::limits::Limits;

/// The HTTP version of a response's status line. Only HTTP/1.1 and HTTP/1.0 are accepted; any
/// other version, including a future HTTP/1.x, is refused rather than guessed at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HTTPVersion {
    /// `HTTP/1.0`.
    HTTP10,
    /// `HTTP/1.1`.
    HTTP11,
}

impl HTTPVersion {
    /// The version named by `text`, exactly (`HTTP-name` is case-sensitive, RFC 9112 §2.3).
    pub fn parse(text: &[u8]) -> Option<HTTPVersion> {
        match text {
            b"HTTP/1.1" => Some(HTTPVersion::HTTP11),
            b"HTTP/1.0" => Some(HTTPVersion::HTTP10),
            _ => None,
        }
    }
}

/// One header or trailer field line (RFC 9112 §5): its name and its value without the
/// surrounding white space. The value is bytes, because RFC 9110 §5.5 allows octets outside
/// ASCII (`obs-text`) in it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HTTPHeader {
    /// The field name as sent; compare it without regard to case.
    pub name: String,
    /// The field value.
    pub value: Vec<u8>,
}

impl HTTPHeader {
    /// Parses a field line (`field-name ":" OWS field-value OWS`). Refused: an empty name, a
    /// name with a character outside `tchar` (white space before the colon included, which
    /// RFC 9112 §5.1 forbids), and a value with a control character other than horizontal tab
    /// (RFC 9110 §5.5).
    pub fn parse(line: &[u8]) -> Result<HTTPHeader, HTTPError> {
        let Some(colon) = line.iter().position(|&byte| byte == b':') else {
            return Err(HTTPError::malformed("a header line has no colon"));
        };
        let name = &line[..colon];
        if name.is_empty() || !name.iter().all(|&byte| HTTPHeader::is_token_byte(byte)) {
            return Err(HTTPError::malformed("a header name is empty or has a character not allowed in it"));
        }
        let value = HTTPHeader::trim(&line[colon + 1..]);
        if !HTTPHeader::is_valid_value(value) {
            return Err(HTTPError::malformed("a header value has a control character"));
        }
        // The name is ASCII, so the conversion cannot fail.
        Ok(HTTPHeader { name: String::from_utf8_lossy(name).into_owned(), value: value.to_vec() })
    }

    /// Whether `byte` is a `tchar` (RFC 9110 §5.6.2).
    pub fn is_token_byte(byte: u8) -> bool {
        byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
    }

    /// Whether `value` holds no control character other than horizontal tab.
    pub fn is_valid_value(value: &[u8]) -> bool {
        value.iter().all(|&byte| byte == b'\t' || (byte >= b' ' && byte != 0x7F))
    }

    /// `bytes` without leading and trailing spaces and horizontal tabs (`OWS`).
    pub fn trim(bytes: &[u8]) -> &[u8] {
        let start = bytes.iter().position(|&byte| byte != b' ' && byte != b'\t').unwrap_or(bytes.len());
        let end = bytes.iter().rposition(|&byte| byte != b' ' && byte != b'\t').map_or(start, |last| last + 1);
        &bytes[start..end]
    }

    /// Whether this field is named `name`, compared without regard to case.
    pub fn is(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name)
    }
}

/// The status line and header fields of a final (non-1xx) response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HTTPHead {
    /// The version of the status line.
    pub version: HTTPVersion,
    /// The status code, 100 to 599.
    pub status: u16,
    /// The header fields in the order received.
    pub headers: Vec<HTTPHeader>,
}

impl HTTPHead {
    /// The values of every field named `name`, in order.
    pub fn values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a [u8]> + 'a {
        self.headers.iter().filter(move |header| header.is(name)).map(|header| header.value.as_slice())
    }

    /// The value of the field `name`, which must appear at most once: a repeated field that
    /// allows only one value (`Location`, `Content-Length`) is ambiguous, so it is
    /// `HTTPErrorKind::Malformed` rather than a guess at which one counts.
    pub fn value(&self, name: &str) -> Result<Option<&[u8]>, HTTPError> {
        let mut values = self.headers.iter().filter(|header| header.is(name)).map(|header| header.value.as_slice());
        let first = values.next();
        if values.next().is_some() {
            return Err(HTTPError::malformed(format!("the {name} header appears more than once")));
        }
        Ok(first)
    }

    /// The content coding of the body (RFC 9110 §8.4), lower-cased, when it is not `identity`;
    /// `None` when there is none. This crate asks for no coding and decodes none: a caller that
    /// gets `Some` has the encoded bytes.
    pub fn content_encoding(&self) -> Option<String> {
        let mut codings: Vec<String> = Vec::new();
        for value in self.values("Content-Encoding") {
            for coding in value.split(|&byte| byte == b',') {
                let coding = HTTPHeader::trim(coding);
                if !coding.is_empty() && !coding.eq_ignore_ascii_case(b"identity") {
                    codings.push(String::from_utf8_lossy(coding).to_ascii_lowercase());
                }
            }
        }
        (!codings.is_empty()).then(|| codings.join(", "))
    }
}

/// How the end of a response body is found (RFC 9112 §6.3), for a response to a GET.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyFraming {
    /// No body: a 1xx, 204 or 304 status.
    Empty,
    /// Exactly this many bytes (`Content-Length`).
    ContentLength(u64),
    /// The chunked transfer coding (RFC 9112 §7.1).
    Chunked,
    /// Everything until the server closes the connection. Over TLS the caller must check that
    /// the close was a TLS close_notify, or a cut connection is taken for the whole body.
    UntilClose,
}

impl BodyFraming {
    /// The framing of `head`. Refused as `HTTPErrorKind::Malformed`, because each lets a body
    /// be read differently by different parties (request smuggling, RFC 9112 §6.3 and §11.2):
    /// both `Transfer-Encoding` and `Content-Length`; a `Transfer-Encoding` other than exactly
    /// `chunked` (no other coding is supported, and `chunked` twice is invalid); a
    /// `Transfer-Encoding` in an HTTP/1.0 response (§6.1); and a `Content-Length` that is not
    /// one decimal number, including a repeated field or a list, even of equal values.
    pub fn of(head: &HTTPHead) -> Result<BodyFraming, HTTPError> {
        if (100..200).contains(&head.status) || head.status == 204 || head.status == 304 {
            return Ok(BodyFraming::Empty);
        }
        let has_transfer_encoding = head.values("Transfer-Encoding").next().is_some();
        let content_length = head.value("Content-Length")?;
        if has_transfer_encoding {
            if content_length.is_some() {
                return Err(HTTPError::malformed("the response has both Transfer-Encoding and Content-Length"));
            }
            if head.version == HTTPVersion::HTTP10 {
                return Err(HTTPError::malformed("an HTTP/1.0 response has Transfer-Encoding"));
            }
            let mut codings =
                head.values("Transfer-Encoding").flat_map(|value| value.split(|&byte| byte == b',')).map(HTTPHeader::trim).filter(|coding| !coding.is_empty());
            let first = codings.next();
            if !first.is_some_and(|coding| coding.eq_ignore_ascii_case(b"chunked")) || codings.next().is_some() {
                return Err(HTTPError::malformed("the Transfer-Encoding is not exactly chunked"));
            }
            return Ok(BodyFraming::Chunked);
        }
        match content_length {
            Some(digits) => Ok(BodyFraming::ContentLength(BodyFraming::parse_decimal(digits)?)),
            None => Ok(BodyFraming::UntilClose),
        }
    }

    /// The value of a `Content-Length` (`1*DIGIT`, RFC 9110 §8.6).
    pub fn parse_decimal(digits: &[u8]) -> Result<u64, HTTPError> {
        if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
            return Err(HTTPError::malformed("the Content-Length is not a decimal number"));
        }
        let mut value: u64 = 0;
        for &digit in digits {
            value = value
                .checked_mul(10)
                .and_then(|value| value.checked_add(u64::from(digit - b'0')))
                .ok_or_else(|| HTTPError::malformed("the Content-Length is too large"))?;
        }
        Ok(value)
    }
}

/// A response: its head, how its body was framed, and its body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HTTPResponse {
    /// The status line and header fields.
    pub head: HTTPHead,
    /// How the end of the body was found.
    pub framing: BodyFraming,
    /// The body, without any transfer coding; a content coding is left as is
    /// (`HTTPHead::content_encoding`).
    pub body: Vec<u8>,
}

/// Reads an HTTP/1.1 response (RFC 9112) from any `Read`, with every buffer bounded: the head
/// by `Limits`, the body by a limit given for each read. Exceeding the body limit is
/// `HTTPErrorKind::TooLarge`, never a truncated body.
///
/// Line ends are CRLF; a bare LF is also accepted (RFC 9112 §2.2 allows it), a bare CR is
/// refused. Interim 1xx responses are skipped (RFC 9110 §15.2), except 101, which answers an
/// upgrade this crate never asks for. An obsolete line folding is replaced by a space, as
/// RFC 9112 §5.2 requires of a user agent.
pub struct HTTPResponseReader<R: Read> {
    input: BufReader<R>,
    limits: Limits,
}

impl<R: Read> HTTPResponseReader<R> {
    /// A reader of one response from `input`.
    pub fn new(input: R, limits: Limits) -> HTTPResponseReader<R> {
        HTTPResponseReader { input: BufReader::new(input), limits }
    }

    /// Reads a whole response: head, then body of at most `body_limit` bytes.
    pub fn read_response(&mut self, body_limit: u64) -> Result<HTTPResponse, HTTPError> {
        let head = self.read_head()?;
        let framing = BodyFraming::of(&head)?;
        let body = self.read_body(framing, body_limit)?;
        Ok(HTTPResponse { head, framing, body })
    }

    /// Reads the head of the final response, skipping interim (1xx) responses.
    pub fn read_head(&mut self) -> Result<HTTPHead, HTTPError> {
        let mut budget = self.limits.max_head_bytes;
        let mut line = Vec::new();
        if self.input.fill_buf()?.is_empty() {
            return Err(HTTPError::malformed("the server closed the connection without a response"));
        }
        loop {
            self.read_line(budget, &mut line)?;
            budget = budget.saturating_sub(line.len() + 2);
            let (version, status) = HTTPResponseReader::<R>::parse_status_line(&line)?;
            let headers = self.read_fields(&mut budget)?;
            if status == 101 {
                return Err(HTTPError::malformed("the server switched protocols, which was not asked for"));
            }
            if (100..200).contains(&status) {
                continue;
            }
            return Ok(HTTPHead { version, status, headers });
        }
    }

    /// The version and status code of a status line (`HTTP-version SP status-code SP
    /// [reason-phrase]`, RFC 9112 §4). The space after the code is also accepted missing when
    /// there is no reason phrase.
    pub fn parse_status_line(line: &[u8]) -> Result<(HTTPVersion, u16), HTTPError> {
        let version =
            line.get(..8).and_then(HTTPVersion::parse).ok_or_else(|| HTTPError::malformed("the status line does not start with HTTP/1.1 or HTTP/1.0"))?;
        let code = match line.get(8..12) {
            Some([b' ', digits @ ..]) if digits.iter().all(u8::is_ascii_digit) => digits.iter().fold(0u16, |value, digit| value * 10 + u16::from(digit - b'0')),
            _ => return Err(HTTPError::malformed("the status line has no three-digit status code")),
        };
        if !(100..=599).contains(&code) {
            return Err(HTTPError::malformed("the status code is outside 100 to 599"));
        }
        match &line[12..] {
            [] => {}
            [b' ', reason @ ..] if HTTPHeader::is_valid_value(reason) => {}
            _ => return Err(HTTPError::malformed("the status line has an invalid reason phrase")),
        }
        Ok((version, code))
    }

    /// Reads a header or trailer section up to its empty line, taking the bytes read from
    /// `budget`, at most `Limits::max_headers` fields.
    pub fn read_fields(&mut self, budget: &mut usize) -> Result<Vec<HTTPHeader>, HTTPError> {
        let mut headers: Vec<HTTPHeader> = Vec::new();
        let mut line = Vec::new();
        loop {
            self.read_line(*budget, &mut line)?;
            *budget = budget.saturating_sub(line.len() + 2);
            if line.is_empty() {
                return Ok(headers);
            }
            if line[0] == b' ' || line[0] == b'\t' {
                let Some(last) = headers.last_mut() else {
                    return Err(HTTPError::malformed("the header section starts with white space"));
                };
                let continuation = HTTPHeader::trim(&line);
                if !HTTPHeader::is_valid_value(continuation) {
                    return Err(HTTPError::malformed("a header value has a control character"));
                }
                last.value.push(b' ');
                last.value.extend_from_slice(continuation);
                continue;
            }
            if headers.len() == self.limits.max_headers {
                return Err(HTTPError::malformed(format!("more than {} header fields", self.limits.max_headers)));
            }
            headers.push(HTTPHeader::parse(&line)?);
        }
    }

    /// Reads a body framed by `framing`, at most `limit` bytes.
    pub fn read_body(&mut self, framing: BodyFraming, limit: u64) -> Result<Vec<u8>, HTTPError> {
        let mut body = Vec::new();
        match framing {
            BodyFraming::Empty => {}
            BodyFraming::ContentLength(length) => {
                if length > limit {
                    return Err(HTTPErrorKind::TooLarge(limit).into());
                }
                self.read_exact_into(length, &mut body)?;
            }
            BodyFraming::Chunked => self.read_chunked(limit, &mut body)?,
            BodyFraming::UntilClose => {
                (&mut self.input).take(limit.saturating_add(1)).read_to_end(&mut body)?;
                if body.len() as u64 > limit {
                    return Err(HTTPErrorKind::TooLarge(limit).into());
                }
            }
        }
        Ok(body)
    }

    /// Reads a chunked body (RFC 9112 §7.1) into `body`: chunks until the last chunk, whose
    /// extensions are ignored like every other's, then the trailer section, read within the
    /// limits of a header section and discarded (RFC 9112 §7.1.2 lets a recipient do so).
    pub fn read_chunked(&mut self, limit: u64, body: &mut Vec<u8>) -> Result<(), HTTPError> {
        let mut line = Vec::new();
        loop {
            self.read_line(self.limits.max_chunk_line_bytes, &mut line)?;
            let size = HTTPResponseReader::<R>::parse_chunk_size(&line)?;
            if size == 0 {
                break;
            }
            if size > limit - body.len() as u64 {
                return Err(HTTPErrorKind::TooLarge(limit).into());
            }
            self.read_exact_into(size, body)?;
            self.read_line(0, &mut line).map_err(|_| HTTPError::malformed("a chunk is not followed by a line end"))?;
        }
        let mut budget = self.limits.max_head_bytes;
        self.read_fields(&mut budget)?;
        Ok(())
    }

    /// The size of a chunk-size line (`chunk-size [ chunk-ext ]`, RFC 9112 §7.1): one or more
    /// hexadecimal digits, then nothing or extensions, which start after optional white space
    /// with `;` and are otherwise ignored.
    pub fn parse_chunk_size(line: &[u8]) -> Result<u64, HTTPError> {
        let digits = line.iter().take_while(|byte| byte.is_ascii_hexdigit()).count();
        if digits == 0 {
            return Err(HTTPError::malformed("a chunk has no size"));
        }
        let mut size: u64 = 0;
        for &digit in &line[..digits] {
            let value = (digit as char).to_digit(16).unwrap_or(0);
            size = size.checked_mul(16).and_then(|size| size.checked_add(u64::from(value))).ok_or_else(|| HTTPError::malformed("a chunk size is too large"))?;
        }
        let extensions = HTTPHeader::trim(&line[digits..]);
        if !(extensions.is_empty() || extensions[0] == b';') || !HTTPHeader::is_valid_value(extensions) {
            return Err(HTTPError::malformed("a chunk size is followed by something other than an extension"));
        }
        Ok(size)
    }

    /// Reads exactly `length` bytes into `body`; an earlier end of the input is
    /// `HTTPErrorKind::Malformed`.
    fn read_exact_into(&mut self, length: u64, body: &mut Vec<u8>) -> Result<(), HTTPError> {
        let read = (&mut self.input).take(length).read_to_end(body)?;
        if (read as u64) < length {
            return Err(HTTPError::malformed("the connection closed before the end of the body"));
        }
        Ok(())
    }

    /// Reads one line into `line`, without its LF or CRLF, of at most `max` bytes. The end of
    /// the input before a line end is `HTTPErrorKind::Malformed`, as is a CR elsewhere than
    /// before the LF.
    pub fn read_line(&mut self, max: usize, line: &mut Vec<u8>) -> Result<(), HTTPError> {
        line.clear();
        loop {
            let available = self.input.fill_buf()?;
            if available.is_empty() {
                return Err(HTTPError::malformed("the connection closed in the middle of the response"));
            }
            // One byte more than `max` is allowed for the CR of a CRLF.
            let room = (max + 1).saturating_sub(line.len());
            match available.iter().position(|&byte| byte == b'\n') {
                Some(end) if end <= room => {
                    line.extend_from_slice(&available[..end]);
                    self.input.consume(end + 1);
                    break;
                }
                None if available.len() <= room => {
                    let length = available.len();
                    line.extend_from_slice(available);
                    self.input.consume(length);
                }
                _ => return Err(HTTPError::malformed(format!("a line of the response is longer than {max} bytes"))),
            }
        }
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        if line.len() > max {
            return Err(HTTPError::malformed(format!("a line of the response is longer than {max} bytes")));
        }
        if line.contains(&b'\r') {
            return Err(HTTPError::malformed("a line of the response has a bare CR"));
        }
        Ok(())
    }

    /// The input, for a caller that needs the stream after the response (to check how it was
    /// closed, say). Bytes buffered but not read are lost.
    pub fn into_inner(self) -> R {
        self.input.into_inner()
    }
}
