use std::time::{Duration, Instant};

use crate::error::{HTTPError, HTTPErrorKind};

/// A point in time by which a whole operation must be done. Each step bounds its own wait by
/// `Deadline::cap`, so the operation ends at the deadline whatever its steps do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Deadline {
    end: Instant,
}

impl Deadline {
    /// The deadline `duration` from now; `HTTPErrorKind::Configuration` when that is beyond
    /// what the clock can represent.
    pub fn after(duration: Duration) -> Result<Deadline, HTTPError> {
        match Instant::now().checked_add(duration) {
            Some(end) => Ok(Deadline { end }),
            None => Err(HTTPErrorKind::Configuration("the total timeout is too long".to_string()).into()),
        }
    }

    /// The deadline at `end`.
    pub fn at(end: Instant) -> Deadline {
        Deadline { end }
    }

    /// The time left, or `None` when the deadline has passed.
    pub fn remaining(&self) -> Option<Duration> {
        self.end.checked_duration_since(Instant::now()).filter(|left| !left.is_zero())
    }

    /// `timeout`, shortened to the time left; `HTTPErrorKind::Timeout` when the deadline has
    /// passed. The result is never zero, so it can be given to `set_read_timeout`.
    pub fn cap(&self, timeout: Duration) -> Result<Duration, HTTPError> {
        match self.remaining() {
            Some(left) => Ok(timeout.min(left)),
            None => Err(HTTPErrorKind::Timeout.into()),
        }
    }

    /// Whether the deadline has passed.
    pub fn has_passed(&self) -> bool {
        self.remaining().is_none()
    }
}
