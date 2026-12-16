//! RFC 7011 message encoding into a fixed packet buffer.
//!
//! A message is built by pushing an optional template set and then records;
//! [`Encoder::finish`] writes the header and hands back the bytes to send.

use std::fmt;

use super::Record;

/// Largest message we send: fits a 1500-byte MTU path, tunnels included.
pub const PACKET_LEN: usize = 1400;
pub const TEMPLATE_ID: u16 = 256;

const VERSION: u16 = 10;
const TEMPLATE_SET_ID: u16 = 2;
const HEADER_LEN: usize = 16;
const SET_HEADER_LEN: usize = 4;

/// (information element, length) in record order. Every field uses its full
/// IANA abstract-data-type size; no reduced-size encoding.
const FIELDS: [(u16, u16); 19] = [
    (8, 4),   // sourceIPv4Address
    (12, 4),  // destinationIPv4Address
    (4, 1),   // protocolIdentifier
    (7, 2),   // sourceTransportPort
    (11, 2),  // destinationTransportPort
    (1, 8),   // octetDeltaCount
    (2, 8),   // packetDeltaCount
    (152, 8), // flowStartMilliseconds
    (153, 8), // flowEndMilliseconds
    (10, 4),  // ingressInterface
    (14, 4),  // egressInterface
    (58, 2),  // vlanId
    (225, 4), // postNATSourceIPv4Address
    (227, 2), // postNAPTSourceTransportPort
    (226, 4), // postNATDestinationIPv4Address
    (228, 2), // postNAPTDestinationTransportPort
    (136, 1), // flowEndReason
    (61, 1),  // flowDirection
    (34, 4),  // samplingInterval
];

/// Collectors such as Akvorado drop records without a sampling rate.
const SAMPLING_INTERVAL: u32 = 1;

pub const RECORD_LEN: usize = {
    let mut n = 0;
    let mut i = 0;
    while i < FIELDS.len() {
        n += FIELDS[i].1 as usize;
        i += 1;
    }
    n
};

const TEMPLATE_SET_LEN: usize = SET_HEADER_LEN + 4 + 4 * FIELDS.len();

const TEMPLATE_SET: [u8; TEMPLATE_SET_LEN] = {
    let mut b = [0; TEMPLATE_SET_LEN];
    let words = [
        TEMPLATE_SET_ID,
        TEMPLATE_SET_LEN as u16,
        TEMPLATE_ID,
        FIELDS.len() as u16,
    ];
    let mut i = 0;
    while i < words.len() {
        let w = words[i].to_be_bytes();
        b[2 * i] = w[0];
        b[2 * i + 1] = w[1];
        i += 1;
    }
    let mut f = 0;
    while f < FIELDS.len() {
        let (id, len) = (FIELDS[f].0.to_be_bytes(), FIELDS[f].1.to_be_bytes());
        let at = 8 + 4 * f;
        b[at] = id[0];
        b[at + 1] = id[1];
        b[at + 2] = len[0];
        b[at + 3] = len[1];
        f += 1;
    }
    b
};

// A fresh message always takes the template and at least one record, so a
// caller that flushes on `Full` never loops.
const _: () = assert!(HEADER_LEN + TEMPLATE_SET_LEN + SET_HEADER_LEN + RECORD_LEN <= PACKET_LEN);

/// The message has no room left for what was pushed; finish it and retry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Full;

impl fmt::Display for Full {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IPFIX message full")
    }
}

impl std::error::Error for Full {}

/// Builds one message at a time in a fixed buffer, keeping the sequence
/// number across messages.
pub struct Encoder {
    buf: [u8; PACKET_LEN],
    len: usize,
    /// Offset of the open data set's header, if records follow it.
    data_set: Option<usize>,
    records: u32,
    sequence: u32,
    domain: u32,
}

impl Encoder {
    pub fn new(domain: u32) -> Self {
        Self {
            buf: [0; PACKET_LEN],
            len: HEADER_LEN,
            data_set: None,
            records: 0,
            sequence: 0,
            domain,
        }
    }

    /// Nothing pushed since the last finish.
    pub fn is_empty(&self) -> bool {
        self.len == HEADER_LEN
    }

    /// Data records in the message being built.
    pub fn records(&self) -> u32 {
        self.records
    }

    /// Sequence number the message being built will carry: data records
    /// finished before it, modulo 2^32 (RFC 7011 §3.1).
    pub fn sequence(&self) -> u32 {
        self.sequence
    }

    /// Adds the template set. Always succeeds on an empty message.
    pub fn push_template(&mut self) -> Result<(), Full> {
        let end = self.len + TEMPLATE_SET_LEN;
        if end > PACKET_LEN {
            return Err(Full);
        }
        self.buf[self.len..end].copy_from_slice(&TEMPLATE_SET);
        self.len = end;
        self.data_set = None;
        Ok(())
    }

    /// Adds one data record. Always succeeds on an empty message or one
    /// holding only the template.
    pub fn push(&mut self, r: &Record) -> Result<(), Full> {
        let (set, start) = match self.data_set {
            Some(set) => (set, self.len),
            None => (self.len, self.len + SET_HEADER_LEN),
        };
        let end = start + RECORD_LEN;
        if end > PACKET_LEN {
            return Err(Full);
        }
        if self.data_set.is_none() {
            self.buf[set..set + 2].copy_from_slice(&TEMPLATE_ID.to_be_bytes());
            self.data_set = Some(set);
        }
        write_record(r, &mut self.buf[start..end]);
        self.buf[set + 2..set + 4].copy_from_slice(&((end - set) as u16).to_be_bytes());
        self.len = end;
        self.records += 1;
        Ok(())
    }

    /// Completes the message and returns it, or `None` if nothing was pushed.
    /// The records count as sent whether or not the caller's send succeeds,
    /// so a lost datagram shows as a sequence gap at the collector.
    pub fn finish(&mut self, export_secs: u32) -> Option<&[u8]> {
        if self.is_empty() {
            return None;
        }
        let len = self.len;
        let mut w = Writer(&mut self.buf[..HEADER_LEN]);
        w.put(VERSION.to_be_bytes());
        w.put((len as u16).to_be_bytes());
        w.put(export_secs.to_be_bytes());
        w.put(self.sequence.to_be_bytes());
        w.put(self.domain.to_be_bytes());
        self.sequence = self.sequence.wrapping_add(self.records);
        self.records = 0;
        self.data_set = None;
        self.len = HEADER_LEN;
        Some(&self.buf[..len])
    }
}

fn write_record(r: &Record, out: &mut [u8]) {
    let mut w = Writer(out);
    w.put(r.src.octets());
    w.put(r.dst.octets());
    w.put([r.proto]);
    w.put(r.sport.to_be_bytes());
    w.put(r.dport.to_be_bytes());
    w.put(r.octets.to_be_bytes());
    w.put(r.packets.to_be_bytes());
    w.put(r.start_ms.to_be_bytes());
    w.put(r.end_ms.to_be_bytes());
    w.put(r.ingress.to_be_bytes());
    w.put(r.egress.to_be_bytes());
    w.put(r.vlan.to_be_bytes());
    w.put(r.nat_src.octets());
    w.put(r.nat_sport.to_be_bytes());
    w.put(r.nat_dst.octets());
    w.put(r.nat_dport.to_be_bytes());
    w.put([r.reason as u8]);
    w.put([r.direction as u8]);
    w.put(SAMPLING_INTERVAL.to_be_bytes());
    debug_assert!(w.0.is_empty(), "record layout disagrees with FIELDS");
}

struct Writer<'a>(&'a mut [u8]);

impl Writer<'_> {
    fn put<const N: usize>(&mut self, bytes: [u8; N]) {
        let (head, tail) = std::mem::take(&mut self.0).split_at_mut(N);
        head.copy_from_slice(&bytes);
        self.0 = tail;
    }
}
