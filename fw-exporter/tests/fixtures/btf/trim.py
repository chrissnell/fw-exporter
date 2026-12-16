#!/usr/bin/env python3
"""Trims kernel BTF to what fw-exporter's drops collector reads.

    python3 trim.py /sys/kernel/btf/vmlinux > vmlinux-trimmed.btf

Keeps, with their real names, values and offsets:
- enum skb_drop_reason, and enum skb_drop_reason_subsys before it as a decoy;
- the path to sk_buff.dev and net_device.ifindex: each struct or union on
  the way keeps only the member leading on, the last one keeps all its
  members (pointers become void *, everything else unsigned long).
Plus an int and a func_proto, so the reader has other kinds to skip.
"""
import struct
import sys

KINDS_TRAILER = {1: lambda v: 4, 3: lambda v: 12, 4: lambda v: 12 * v,
                 5: lambda v: 12 * v, 6: lambda v: 8 * v, 13: lambda v: 8 * v,
                 14: lambda v: 4, 15: lambda v: 12 * v, 17: lambda v: 4,
                 19: lambda v: 12 * v}
STRUCT, UNION, ENUM, ENUM64, PTR, INT, FUNC_PROTO = 4, 5, 6, 19, 2, 1, 13
MODIFIERS = {8, 9, 10, 11, 18}  # typedef, volatile, const, restrict, type_tag


def parse(data):
    magic, _ver, _flags, hdr_len, toff, tlen, soff, slen = struct.unpack_from("<HBBIIIII", data)
    assert magic == 0xEB9F
    tsec = data[hdr_len + toff:hdr_len + toff + tlen]
    strs = data[hdr_len + soff:hdr_len + soff + slen]
    types = [None]
    i = 0
    while i < len(tsec):
        name_off, info, size = struct.unpack_from("<III", tsec, i)
        kind, vlen = (info >> 24) & 0x1F, info & 0xFFFF
        n = KINDS_TRAILER.get(kind, lambda v: 0)(vlen)
        types.append((name_off, info, size, tsec[i + 12:i + 12 + n]))
        i += 12 + n
    return types, strs


def name(strs, off):
    return strs[off:strs.index(b"\0", off)].decode()


def members(t):
    tail = t[3]
    return [struct.unpack_from("<III", tail, j) for j in range(0, len(tail), 12)]


class Out:
    def __init__(self):
        self.strs = bytearray(b"\0")
        self.types = []
        self.idx = {}

    def s(self, text):
        if not text:
            return 0
        if text not in self.idx:
            self.idx[text] = len(self.strs)
            self.strs += text.encode() + b"\0"
        return self.idx[text]

    def add(self, name_off, info, size, tail=b""):
        self.types.append(struct.pack("<III", name_off, info, size) + tail)
        return len(self.types)

    def reserve(self):
        self.types.append(None)
        return len(self.types)

    def set(self, tid, name_off, info, size, tail):
        self.types[tid - 1] = struct.pack("<III", name_off, info, size) + tail

    def blob(self):
        t = b"".join(self.types)
        hdr = struct.pack("<HBBIIIII", 0xEB9F, 1, 0, 24, 0, len(t), len(t), len(self.strs))
        return hdr + t + bytes(self.strs)


def find(types, strs, kinds, wanted):
    for tid, t in enumerate(types[1:], 1):
        if (t[1] >> 24) & 0x1F in kinds and name(strs, t[0]) == wanted:
            return tid
    sys.exit(f"no {wanted}")


def path_to(types, strs, tid, member):
    """[(container id, member index)] down to `member`, through anonymous members."""
    for k, (moff, mtype, _) in enumerate(members(types[tid])):
        if moff and name(strs, moff) == member:
            return [(tid, k)]
        if not moff and (types[mtype][1] >> 24) & 0x1F in (STRUCT, UNION):
            rest = path_to(types, strs, mtype, member)
            if rest:
                return [(tid, k)] + rest
    return None


def main():
    types, strs = parse(open(sys.argv[1], "rb").read())
    out = Out()
    uint = out.add(out.s("unsigned int"), INT << 24, 4, struct.pack("<I", 32))
    ulong = out.add(out.s("long unsigned int"), INT << 24, 8, struct.pack("<I", 64))
    void_ptr = out.add(0, PTR << 24, 0)
    out.add(0, FUNC_PROTO << 24 | 2, uint, struct.pack("<IIII", 0, uint, 0, ulong))

    for enum in ("skb_drop_reason_subsys", "skb_drop_reason"):
        t = types[find(types, strs, (ENUM, ENUM64), enum)]
        stride = 8 if (t[1] >> 24) & 0x1F == ENUM else 12
        tail = bytearray()
        for j in range(0, len(t[3]), stride):
            vals = struct.unpack_from("<" + "I" * (stride // 4), t[3], j)
            tail += struct.pack("<I", out.s(name(strs, vals[0])))
            tail += struct.pack("<" + "I" * (stride // 4 - 1), *vals[1:])
        out.add(out.s(enum), t[1], t[2], bytes(tail))

    for sname, member in (("sk_buff", "dev"), ("net_device", "ifindex")):
        path = path_to(types, strs, find(types, strs, (STRUCT,), sname), member)
        ids = [out.reserve() for _ in path]
        for depth, (tid, k) in enumerate(path):
            t = types[tid]
            ms = members(t)
            last = depth == len(path) - 1
            keep = range(len(ms)) if last else [k]
            tail = bytearray()
            for j in keep:
                moff, mtype, off = ms[j]
                if not last:
                    new_type = ids[depth + 1]
                else:
                    r = mtype
                    while (types[r][1] >> 24) & 0x1F in MODIFIERS:
                        r = types[r][2]
                    new_type = void_ptr if (types[r][1] >> 24) & 0x1F == PTR else ulong
                tail += struct.pack("<III", out.s(name(strs, moff)) if moff else 0, new_type, off)
            info = (t[1] & ~0xFFFF) | len(keep)
            out.set(ids[depth], out.s(name(strs, t[0])) if t[0] else 0, info, t[2], bytes(tail))

    sys.stdout.buffer.write(out.blob())


main()
