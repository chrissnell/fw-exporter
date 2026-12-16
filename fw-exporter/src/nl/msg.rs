//! Netlink messages (`struct nlmsghdr` streams) as found in one receive buffer.

use super::attr::Attrs;
use super::consts::*;
use super::{Error, align};
use std::io;

/// One `nlmsghdr` and its payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Message<'a> {
    pub ty: u16,
    pub flags: u16,
    pub seq: u32,
    pub pid: u32,
    pub payload: &'a [u8],
}

/// `struct nfgenmsg`, the header of every nfnetlink payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Nfgen {
    pub family: u8,
    pub version: u8,
    pub res_id: u16,
}

impl<'a> Message<'a> {
    /// `NFNL_SUBSYS_ID`
    pub fn subsys(&self) -> u16 {
        self.ty >> 8
    }

    /// `NFNL_MSG_TYPE`
    pub fn subtype(&self) -> u16 {
        self.ty & 0xff
    }

    /// Splits an nfnetlink payload into its `nfgenmsg` and attributes.
    pub fn nfgen(&self) -> Result<(Nfgen, Attrs<'a>), Error> {
        let Some((h, rest)) = self.payload.split_first_chunk::<NFGENMSG_LEN>() else {
            return Err(Error::Malformed("nfgenmsg truncated"));
        };
        let g = Nfgen {
            family: h[0],
            version: h[1],
            res_id: u16::from_be_bytes([h[2], h[3]]),
        };
        Ok((g, Attrs::new(rest)))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Msg<'a> {
    Data(Message<'a>),
    /// `NLMSG_DONE`: the dump with this sequence number is complete.
    Done {
        seq: u32,
    },
    /// `NLMSG_ERROR` with error 0, the reply to `NLM_F_ACK`.
    Ack {
        seq: u32,
    },
}

/// Iterates the messages in a buffer of one or more datagrams. A kernel error
/// (`NLMSG_ERROR`, or `NLMSG_DONE` carrying an error) yields
/// `Err(Error::Kernel)` and iteration continues; malformed input yields one
/// `Err(Error::Malformed)` and stops. `NLMSG_NOOP` is skipped and
/// `NLMSG_OVERRUN` yields `Err(Error::Lost)`.
#[derive(Clone, Debug)]
pub struct Msgs<'a> {
    rest: &'a [u8],
}

impl<'a> Msgs<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Msgs { rest: buf }
    }
}

impl<'a> Iterator for Msgs<'a> {
    type Item = Result<Msg<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.rest.is_empty() {
                return None;
            }
            let m = match split(self.rest) {
                Ok((m, next)) => {
                    self.rest = next;
                    m
                }
                Err(e) => {
                    self.rest = &[];
                    return Some(Err(e));
                }
            };
            return Some(match m.ty {
                NLMSG_NOOP => continue,
                NLMSG_DONE => match errno(m.payload) {
                    Some(e) if e < 0 => Err(kernel(e)),
                    _ => Ok(Msg::Done { seq: m.seq }),
                },
                NLMSG_ERROR => match errno(m.payload) {
                    Some(0) => Ok(Msg::Ack { seq: m.seq }),
                    Some(e) => Err(kernel(e)),
                    None => {
                        self.rest = &[];
                        Err(Error::Malformed("NLMSG_ERROR payload truncated"))
                    }
                },
                NLMSG_OVERRUN => Err(Error::Lost),
                _ => Ok(Msg::Data(m)),
            });
        }
    }
}

impl std::iter::FusedIterator for Msgs<'_> {}

fn split(b: &[u8]) -> Result<(Message<'_>, &[u8]), Error> {
    let Some(h) = b.first_chunk::<NLMSG_HDRLEN>() else {
        return Err(Error::Malformed("message header truncated"));
    };
    let word = |i: usize| u32::from_ne_bytes([h[i], h[i + 1], h[i + 2], h[i + 3]]);
    let len = word(0) as usize;
    if len < NLMSG_HDRLEN {
        return Err(Error::Malformed("message length below header size"));
    }
    if len > b.len() {
        return Err(Error::Malformed("message overruns buffer"));
    }
    let m = Message {
        ty: u16::from_ne_bytes([h[4], h[5]]),
        flags: u16::from_ne_bytes([h[6], h[7]]),
        seq: word(8),
        pid: word(12),
        payload: &b[NLMSG_HDRLEN..len],
    };
    Ok((m, &b[align(len).min(b.len())..]))
}

fn errno(payload: &[u8]) -> Option<i32> {
    payload.first_chunk().map(|b| i32::from_ne_bytes(*b))
}

fn kernel(neg_errno: i32) -> Error {
    Error::Kernel(io::Error::from_raw_os_error(neg_errno.saturating_neg()))
}

const REQ_LEN: usize = NLMSG_HDRLEN + NFGENMSG_LEN;

/// An nfnetlink request: `nlmsghdr` + `nfgenmsg`, no attributes.
pub fn nfnl_request(subsys: u16, msg: u16, flags: u16, seq: u32, family: u8) -> [u8; REQ_LEN] {
    let mut b = [0u8; REQ_LEN];
    b[0..4].copy_from_slice(&(REQ_LEN as u32).to_ne_bytes());
    b[4..6].copy_from_slice(&((subsys << 8) | msg).to_ne_bytes());
    b[6..8].copy_from_slice(&(NLM_F_REQUEST | flags).to_ne_bytes());
    b[8..12].copy_from_slice(&seq.to_ne_bytes());
    // nlmsg_pid 0 addresses the kernel.
    b[16] = family;
    b[17] = NFNETLINK_V0;
    b
}
