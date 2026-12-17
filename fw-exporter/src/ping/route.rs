//! Default-route gateways from `/proc/net/route` and `/proc/net/ipv6_route`.
//! Both list only the main table.

use std::net::{Ipv4Addr, Ipv6Addr};

// linux/route.h
const RTF_UP: u32 = 0x0001;
const RTF_GATEWAY: u32 = 0x0002;
const RTF_REJECT: u32 = 0x0200;

fn usable(flags: u32) -> bool {
    flags & (RTF_UP | RTF_GATEWAY) == RTF_UP | RTF_GATEWAY && flags & RTF_REJECT == 0
}

/// The gateway and interface of the lowest-metric IPv4 default route via a
/// gateway. A point-to-point default (`dev ppp0`, no gateway) doesn't count.
pub fn default_v4(proc_net_route: &str) -> Option<(Ipv4Addr, String)> {
    // Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT;
    // addresses are the __be32 printed as a host-order %08X.
    let hex = |s: &str| u32::from_str_radix(s, 16).ok();
    proc_net_route
        .lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 8 {
                return None;
            }
            let (dst, gw, flags, metric, mask) = (
                hex(f[1])?,
                hex(f[2])?,
                hex(f[3])?,
                f[6].parse::<u32>().ok()?,
                hex(f[7])?,
            );
            (dst == 0 && mask == 0 && usable(flags))
                .then(|| (metric, Ipv4Addr::from(gw.to_ne_bytes()), f[0]))
        })
        .min_by_key(|&(metric, ..)| metric)
        .map(|(_, gw, iface)| (gw, iface.to_owned()))
}

/// The gateway and interface of the lowest-metric IPv6 default route via a
/// gateway, skipping the unreachable `::/0` entries the kernel keeps on `lo`.
pub fn default_v6(proc_net_ipv6_route: &str) -> Option<(Ipv6Addr, String)> {
    // dst dst_len src src_len nexthop metric refcnt use flags iface; hex fields.
    proc_net_ipv6_route
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 10 {
                return None;
            }
            let plen = u8::from_str_radix(f[1], 16).ok()?;
            let gw = u128::from_str_radix(f[4], 16).ok()?;
            let metric = u32::from_str_radix(f[5], 16).ok()?;
            let flags = u32::from_str_radix(f[8], 16).ok()?;
            (plen == 0 && usable(flags)).then(|| (metric, Ipv6Addr::from(gw), f[9]))
        })
        .min_by_key(|&(metric, ..)| metric)
        .map(|(_, gw, iface)| (gw, iface.to_owned()))
}
