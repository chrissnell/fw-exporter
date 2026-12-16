//! Hand-rolled netlink. Parsing is pure and portable; the socket is Linux only.

pub mod attr;
pub mod consts;
pub mod msg;
#[cfg(target_os = "linux")]
pub mod socket;

use std::{fmt, io};

#[derive(Debug)]
pub enum Error {
    /// The buffer doesn't hold well-formed netlink.
    Malformed(&'static str),
    /// The kernel answered a request with `NLMSG_ERROR`.
    Kernel(io::Error),
    /// A socket call failed.
    Io(io::Error),
    /// `ENOBUFS` (or `NLMSG_OVERRUN`): the receive queue overflowed and
    /// messages were dropped. The socket remains usable.
    Lost,
    /// A datagram of this many bytes didn't fit the receive buffer.
    Truncated(usize),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Malformed(what) => write!(f, "malformed netlink: {what}"),
            Error::Kernel(e) => write!(f, "netlink error reply: {e}"),
            Error::Io(e) => write!(f, "netlink socket: {e}"),
            Error::Lost => f.write_str("netlink receive queue overflowed, messages lost"),
            Error::Truncated(n) => write!(f, "netlink datagram truncated ({n} bytes)"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Kernel(e) | Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

/// Rounds up to netlink's 4-byte alignment (`NLMSG_ALIGN`, `NLA_ALIGN`).
#[inline]
pub const fn align(n: usize) -> usize {
    (n + 3) & !3
}
