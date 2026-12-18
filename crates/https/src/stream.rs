use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use crate::deadline::Deadline;
use crate::error::{HTTPError, HTTPErrorKind};

/// A TCP connection whose every read and write ends by a deadline.
///
/// Before each read (and write) the socket timeout is set to the per-operation timeout,
/// shortened to the time left before the deadline. A per-read timeout alone does not bound a
/// whole transfer: a server that sends a byte just before each timeout would keep it alive
/// forever. Re-capping each operation does, without a watchdog thread. Once the deadline has
/// passed, every operation fails with `io::ErrorKind::TimedOut`.
pub struct DeadlineStream {
    stream: TcpStream,
    deadline: Deadline,
    io_timeout: Duration,
}

impl DeadlineStream {
    /// Connects to the first of `addresses` that accepts, trying each in turn, each attempt
    /// bounded by `connect_timeout` and the deadline. Reads and writes are then bounded by
    /// `io_timeout` each, and all by the deadline. Every address failing is
    /// `HTTPErrorKind::Connect` with the last failure; the deadline passing is
    /// `HTTPErrorKind::Timeout`.
    pub fn connect(addresses: &[SocketAddr], connect_timeout: Duration, io_timeout: Duration, deadline: Deadline) -> Result<DeadlineStream, HTTPError> {
        let mut last = io::Error::new(io::ErrorKind::NotFound, "no address to connect to");
        for address in addresses {
            let timeout = deadline.cap(connect_timeout)?;
            match TcpStream::connect_timeout(address, timeout) {
                Ok(stream) => {
                    stream.set_nodelay(true).map_err(|error| HTTPError::new(HTTPErrorKind::Connect(error)))?;
                    return Ok(DeadlineStream { stream, deadline, io_timeout });
                }
                Err(error) => last = error,
            }
        }
        if deadline.has_passed() {
            return Err(HTTPErrorKind::Timeout.into());
        }
        Err(HTTPErrorKind::Connect(last).into())
    }

    /// The timeout for the next operation, or `TimedOut` once the deadline has passed.
    fn next_timeout(&self) -> io::Result<Duration> {
        self.deadline.cap(self.io_timeout).map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "the deadline has passed"))
    }

    /// The deadline this stream ends by.
    pub fn deadline(&self) -> Deadline {
        self.deadline
    }
}

impl Read for DeadlineStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.next_timeout()?))?;
        self.stream.read(buffer)
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.next_timeout()?))?;
        self.stream.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}
