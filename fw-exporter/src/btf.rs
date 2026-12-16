//! Just enough of a BTF reader to list enum values and find struct member
//! offsets in `/sys/kernel/btf/vmlinux`. aya-obj parses BTF too, but keeps
//! type lookup, enum variants and struct members crate-private.
//!
//! Layout: include/uapi/linux/btf.h. Only native little-endian blobs are
//! accepted, which covers every kernel this runs on.

use std::fmt;

const MAGIC: u16 = 0xeb9f;

const KIND_INT: u32 = 1;
const KIND_ARRAY: u32 = 3;
const KIND_STRUCT: u32 = 4;
const KIND_UNION: u32 = 5;
const KIND_ENUM: u32 = 6;
const KIND_FUNC_PROTO: u32 = 13;
const KIND_VAR: u32 = 14;
const KIND_DATASEC: u32 = 15;
const KIND_DECL_TAG: u32 = 17;
const KIND_ENUM64: u32 = 19;
/// First kind newer than this reader; its trailer size is unknown.
const KIND_UNKNOWN: u32 = 20;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Malformed(&'static str),
    UnknownKind(u32),
    NotFound(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Malformed(what) => write!(f, "malformed BTF: {what}"),
            Error::UnknownKind(k) => write!(f, "BTF type kind {k} is not supported"),
            Error::NotFound(what) => write!(f, "BTF has no {what}"),
        }
    }
}

impl std::error::Error for Error {}

/// One type record: the common header plus its kind-specific trailer.
#[derive(Clone, Copy)]
struct Type<'a> {
    name_off: u32,
    info: u32,
    tail: &'a [u8],
}

impl Type<'_> {
    fn kind(&self) -> u32 {
        (self.info >> 24) & 0x1f
    }

    fn vlen(&self) -> usize {
        (self.info & 0xffff) as usize
    }

    fn kflag(&self) -> bool {
        self.info >> 31 != 0
    }
}

pub struct Btf<'a> {
    strings: &'a [u8],
    /// Index i is type id i + 1; id 0 is `void`.
    types: Vec<Type<'a>>,
}

impl<'a> Btf<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self, Error> {
        if data.len() < 24 || u16::from_le_bytes([data[0], data[1]]) != MAGIC {
            return Err(Error::Malformed("bad magic or not little-endian"));
        }
        let hdr_len = u32_at(data, 4)? as usize;
        let section = |off: usize, len: usize| {
            let start = hdr_len
                .checked_add(u32_at(data, off)? as usize)
                .ok_or(Error::Malformed("section offset"))?;
            let len = u32_at(data, len)? as usize;
            start
                .checked_add(len)
                .and_then(|end| data.get(start..end))
                .ok_or(Error::Malformed("section out of bounds"))
        };
        let mut rest = section(8, 12)?;
        let strings = section(16, 20)?;

        let mut types = Vec::new();
        while !rest.is_empty() {
            let name_off = u32_at(rest, 0)?;
            let info = u32_at(rest, 4)?;
            let mut t = Type {
                name_off,
                info,
                tail: &[],
            };
            let n = 12 + trailer_len(t.kind(), t.vlen())?;
            t.tail = rest.get(12..n).ok_or(Error::Malformed("truncated type"))?;
            types.push(t);
            rest = &rest[n..];
        }
        Ok(Btf { strings, types })
    }

    /// Every `(name, value)` of the enum called `name`, in declaration order.
    /// 32-bit enum values are zero-extended.
    pub fn enum_values(&self, name: &str) -> Result<Vec<(&'a str, u64)>, Error> {
        let t = self
            .types
            .iter()
            .find(|t| {
                matches!(t.kind(), KIND_ENUM | KIND_ENUM64) && self.name(t.name_off) == Ok(name)
            })
            .ok_or_else(|| Error::NotFound(format!("enum {name}")))?;
        let stride = if t.kind() == KIND_ENUM { 8 } else { 12 };
        t.tail
            .chunks_exact(stride)
            .map(|v| {
                let lo = u64::from(u32_at(v, 4)?);
                let hi = if stride == 12 {
                    u64::from(u32_at(v, 8)?)
                } else {
                    0
                };
                Ok((self.name(u32_at(v, 0)?)?, hi << 32 | lo))
            })
            .collect()
    }

    /// Byte offset of `member` in `struct name`, looking through anonymous
    /// struct and union members as C does.
    pub fn member_offset(&self, name: &str, member: &str) -> Result<u32, Error> {
        let not_found = || Error::NotFound(format!("struct {name} member {member}"));
        let id = self
            .types
            .iter()
            .position(|t| t.kind() == KIND_STRUCT && self.name(t.name_off) == Ok(name))
            .ok_or_else(not_found)?;
        let bits = self.find_member(id, member, 0)?.ok_or_else(not_found)?;
        if bits % 8 != 0 {
            return Err(Error::Malformed("member is a bitfield"));
        }
        Ok(bits / 8)
    }

    fn find_member(&self, idx: usize, member: &str, depth: u8) -> Result<Option<u32>, Error> {
        // Anonymous nesting in kernel structs is a few levels deep at most.
        if depth > 16 {
            return Err(Error::Malformed("anonymous members nest too deep"));
        }
        let t = &self.types[idx];
        for m in t.tail.as_chunks::<12>().0 {
            let name_off = u32_at(m, 0)?;
            let ty = u32_at(m, 4)? as usize;
            let raw = u32_at(m, 8)?;
            // With kflag, the top 8 bits hold the bitfield size.
            let off = if t.kflag() { raw & 0x00ff_ffff } else { raw };
            if name_off != 0 {
                if self.name(name_off)? == member {
                    return Ok(Some(off));
                }
                continue;
            }
            let inner = ty
                .checked_sub(1)
                .filter(|&i| i < self.types.len())
                .ok_or(Error::Malformed("member type id"))?;
            if matches!(self.types[inner].kind(), KIND_STRUCT | KIND_UNION)
                && let Some(o) = self.find_member(inner, member, depth + 1)?
            {
                return Ok(Some(off + o));
            }
        }
        Ok(None)
    }

    fn name(&self, off: u32) -> Result<&'a str, Error> {
        let s = self
            .strings
            .get(off as usize..)
            .ok_or(Error::Malformed("string offset"))?;
        let end = s
            .iter()
            .position(|&b| b == 0)
            .ok_or(Error::Malformed("unterminated string"))?;
        std::str::from_utf8(&s[..end]).map_err(|_| Error::Malformed("string is not UTF-8"))
    }
}

/// Bytes after the 12-byte common header for a type of this kind.
fn trailer_len(kind: u32, vlen: usize) -> Result<usize, Error> {
    Ok(match kind {
        KIND_INT | KIND_VAR | KIND_DECL_TAG => 4,
        KIND_ARRAY => 12,
        KIND_STRUCT | KIND_UNION | KIND_DATASEC | KIND_ENUM64 => 12 * vlen,
        KIND_ENUM | KIND_FUNC_PROTO => 8 * vlen,
        0 | KIND_UNKNOWN.. => return Err(Error::UnknownKind(kind)),
        // PTR, FWD, TYPEDEF, VOLATILE, CONST, RESTRICT, FUNC, FLOAT, TYPE_TAG
        _ => 0,
    })
}

fn u32_at(b: &[u8], off: usize) -> Result<u32, Error> {
    b.get(off..off + 4)
        .map(|s| u32::from_le_bytes(s.try_into().expect("4 bytes")))
        .ok_or(Error::Malformed("truncated"))
}
