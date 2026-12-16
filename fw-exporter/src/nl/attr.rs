//! Zero-copy netlink attributes (`struct nlattr` streams).

use super::consts::{NLA_HDRLEN, NLA_TYPE_MASK};
use super::{Error, align};
use std::net::Ipv4Addr;

/// Iterates the attributes in `buf`, yielding `(type, payload)` with the
/// nested and byte-order flags masked off. Yields one `Err` and then stops on
/// malformed input; padding after the last attribute is optional, as in the
/// kernel's `nla_ok`.
#[derive(Clone, Debug)]
pub struct Attrs<'a> {
    rest: &'a [u8],
}

impl<'a> Attrs<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Attrs { rest: buf }
    }
}

impl<'a> Iterator for Attrs<'a> {
    type Item = Result<(u16, &'a [u8]), Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let r = split(self.rest);
        self.rest = match r {
            Ok((_, _, next)) => next,
            Err(_) => &[],
        };
        Some(r.map(|(ty, payload, _)| (ty, payload)))
    }
}

impl std::iter::FusedIterator for Attrs<'_> {}

fn split(b: &[u8]) -> Result<(u16, &[u8], &[u8]), Error> {
    let Some(hdr) = b.first_chunk::<NLA_HDRLEN>() else {
        return Err(Error::Malformed("attribute header truncated"));
    };
    let len = u16::from_ne_bytes([hdr[0], hdr[1]]) as usize;
    let ty = u16::from_ne_bytes([hdr[2], hdr[3]]) & NLA_TYPE_MASK;
    if len < NLA_HDRLEN {
        return Err(Error::Malformed("attribute length below header size"));
    }
    if len > b.len() {
        return Err(Error::Malformed("attribute overruns buffer"));
    }
    let next = &b[align(len).min(b.len())..];
    Ok((ty, &b[NLA_HDRLEN..len], next))
}

fn exact<const N: usize>(b: &[u8]) -> Result<[u8; N], Error> {
    b.try_into()
        .map_err(|_| Error::Malformed("attribute payload has the wrong size"))
}

pub fn u8(b: &[u8]) -> Result<u8, Error> {
    exact::<1>(b).map(|[v]| v)
}

pub fn be16(b: &[u8]) -> Result<u16, Error> {
    exact(b).map(u16::from_be_bytes)
}

pub fn be32(b: &[u8]) -> Result<u32, Error> {
    exact(b).map(u32::from_be_bytes)
}

pub fn be64(b: &[u8]) -> Result<u64, Error> {
    exact(b).map(u64::from_be_bytes)
}

pub fn ipv4(b: &[u8]) -> Result<Ipv4Addr, Error> {
    exact::<4>(b).map(Ipv4Addr::from)
}
