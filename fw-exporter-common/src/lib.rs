//! Types shared by the BPF programs and userspace. Layouts are ABI: both sides
//! read the same map bytes, so every type here is `#[repr(C)]` with no padding.
#![no_std]

/// Key of the per-CPU drop counter map, filled by the `kfree_skb` tracepoint.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DropKey {
    /// `enum skb_drop_reason` value, resolved to a name from kernel BTF.
    pub reason: u32,
    /// `skb->dev->ifindex`, or 0 when the skb has no device.
    pub ifindex: u32,
}

const _: () = assert!(core::mem::size_of::<DropKey>() == 8);

// SAFETY: repr(C), only u32 fields, no padding; any bit pattern is valid.
#[cfg(all(feature = "user", target_os = "linux"))]
unsafe impl aya::Pod for DropKey {}
