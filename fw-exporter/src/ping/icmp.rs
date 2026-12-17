//! ICMP and ICMPv6 echo packets.
//!
//! Replies are matched on sequence number and an 8-byte payload token unique
//! to the probe, not on the identifier: ping sockets overwrite it with their
//! own, and a raw socket sees every echo reply on the host.

const ECHO_REQUEST_V4: u8 = 8;
const ECHO_REPLY_V4: u8 = 0;
const ECHO_REQUEST_V6: u8 = 128;
const ECHO_REPLY_V6: u8 = 129;

/// Header plus token.
pub const LEN: usize = 16;

pub fn echo_request(v6: bool, id: u16, seq: u16, token: u64) -> [u8; LEN] {
    let mut p = [0u8; LEN];
    p[0] = if v6 { ECHO_REQUEST_V6 } else { ECHO_REQUEST_V4 };
    p[4..6].copy_from_slice(&id.to_be_bytes());
    p[6..8].copy_from_slice(&seq.to_be_bytes());
    p[8..].copy_from_slice(&token.to_be_bytes());
    // The kernel fills in the ICMPv6 checksum, which covers a pseudo-header.
    if !v6 {
        let c = checksum(&p);
        p[2..4].copy_from_slice(&c.to_be_bytes());
    }
    p
}

/// The sequence number of an echo reply carrying `token`, else `None`.
pub fn echo_reply_seq(pkt: &[u8], v6: bool, token: u64) -> Option<u16> {
    let want = if v6 { ECHO_REPLY_V6 } else { ECHO_REPLY_V4 };
    let p: &[u8; LEN] = pkt.first_chunk()?;
    (p[0] == want && p[1] == 0 && p[8..] == token.to_be_bytes())
        .then(|| u16::from_be_bytes([p[6], p[7]]))
}

/// The payload of an IPv4 packet, as a raw IPv4 socket delivers it.
pub fn strip_ipv4(pkt: &[u8]) -> Option<&[u8]> {
    let b = *pkt.first()?;
    let ihl = usize::from(b & 0x0f) * 4;
    (b >> 4 == 4 && ihl >= 20).then(|| pkt.get(ihl..)).flatten()
}

/// RFC 1071 Internet checksum.
pub fn checksum(b: &[u8]) -> u16 {
    let mut sum: u32 = b
        .chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])))
        .sum();
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
