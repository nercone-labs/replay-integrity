use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::mpsc;
use std::thread;

use crate::deadline::Deadline;
use crate::error::{HTTPError, HTTPErrorKind};

/// Resolves host names to socket addresses within a deadline.
///
/// The standard library resolves names with the system's `getaddrinfo`, which takes no
/// timeout: a resolver that does not answer would hold the caller for as long as the system's
/// own retries last (tens of seconds, more on a broken network), past any deadline the caller
/// set. So the lookup runs on a helper thread and the caller waits for it at most until the
/// deadline. On a timeout the thread is abandoned, not killed (no portable way exists): it
/// ends by itself when `getaddrinfo` returns, and its answer is dropped. This keeps the
/// deadline a guarantee, at the cost of one short-lived thread per lookup; documenting the
/// limitation instead would have left the deadline broken exactly when the network is.
///
/// An IP literal needs no lookup and is returned as is, without a thread.
pub struct Resolver;

impl Resolver {
    /// The addresses of `host` (a name, or an IP address without brackets) at `port`, in the
    /// order the system gives them. No address is `HTTPErrorKind::DNS`; the deadline passing
    /// first is `HTTPErrorKind::Timeout`.
    pub fn resolve(host: &str, port: u16, deadline: &Deadline) -> Result<Vec<SocketAddr>, HTTPError> {
        if let Ok(address) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(address, port)]);
        }
        let Some(wait) = deadline.remaining() else {
            return Err(HTTPErrorKind::Timeout.into());
        };
        // A channel of one slot: the abandoned thread's send never blocks.
        let (sender, receiver) = mpsc::sync_channel(1);
        let name = host.to_string();
        thread::Builder::new()
            .name("https-resolver".to_string())
            .spawn(move || {
                let result = (name.as_str(), port).to_socket_addrs().map(Iterator::collect::<Vec<SocketAddr>>);
                let _ = sender.send(result);
            })
            .map_err(|error| HTTPError::new(HTTPErrorKind::DNS(error)))?;
        let addresses = match receiver.recv_timeout(wait) {
            Ok(result) => result.map_err(|error| HTTPError::new(HTTPErrorKind::DNS(error)))?,
            Err(mpsc::RecvTimeoutError::Timeout) => return Err(HTTPErrorKind::Timeout.into()),
            Err(mpsc::RecvTimeoutError::Disconnected) => return Err(HTTPErrorKind::DNS(io::Error::other("the lookup stopped without an answer")).into()),
        };
        if addresses.is_empty() {
            return Err(HTTPErrorKind::DNS(io::Error::new(io::ErrorKind::NotFound, "the name has no address")).into());
        }
        Ok(addresses)
    }
}
