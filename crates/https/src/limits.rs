/// Bounds on the parts of a response other than the body, so that a server cannot make the
/// reader hold an unbounded amount of memory. The body has its own limit, chosen per request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The most bytes of a header section: the status line and header lines of the final
    /// response together with those of any interim (1xx) responses before it, line ends
    /// included. The trailer section of a chunked body has the same bound of its own.
    pub max_head_bytes: usize,
    /// The most field lines in one header or trailer section.
    pub max_headers: usize,
    /// The most bytes of one chunk-size line of a chunked body, extensions included.
    pub max_chunk_line_bytes: usize,
}

impl Limits {
    /// 64 KiB: more than any real server sends, little enough to hold.
    pub const DEFAULT_MAX_HEAD_BYTES: usize = 64 * 1024;
    /// 100 field lines.
    pub const DEFAULT_MAX_HEADERS: usize = 100;
    /// 4 KiB: a chunk size is at most 16 hexadecimal digits; the rest is extensions, ignored.
    pub const DEFAULT_MAX_CHUNK_LINE_BYTES: usize = 4096;
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            max_head_bytes: Limits::DEFAULT_MAX_HEAD_BYTES,
            max_headers: Limits::DEFAULT_MAX_HEADERS,
            max_chunk_line_bytes: Limits::DEFAULT_MAX_CHUNK_LINE_BYTES,
        }
    }
}
