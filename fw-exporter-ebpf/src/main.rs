//! BPF side of fw-exporter: counts kernel skb drops by reason and device.
#![no_std]
#![no_main]

#[allow(
    clippy::all,
    dead_code,
    non_camel_case_types,
    non_snake_case,
    non_upper_case_globals,
    unnecessary_transmutes,
    unsafe_op_in_unsafe_fn
)]
mod vmlinux;

use aya_ebpf::{
    macros::{btf_tracepoint, map},
    maps::PerCpuHashMap,
    programs::BtfTracePointContext,
};
use core::mem::offset_of;
use core::ptr::read_volatile;
use fw_exporter_common::DropKey;
use vmlinux::{net_device, sk_buff};

#[map]
static DROPS: PerCpuHashMap<DropKey, u64> = PerCpuHashMap::with_max_entries(4096, 0);

// Rust emits no CO-RE relocations, so a field access would bake in the
// builder's layout. Userspace overwrites these from the running kernel's BTF
// before load; the defaults are the layout the bindings were generated from.
// They live in frozen .rodata, so the verifier sees constants and still
// type-checks both loads against the kernel's BTF.
#[unsafe(no_mangle)]
static SKB_CONSUMED: u32 = 1;
#[unsafe(no_mangle)]
static SKB_DEV_OFF: u32 = offset_of!(
    sk_buff,
    __bindgen_anon_1.__bindgen_anon_1.__bindgen_anon_1.dev
) as u32;
#[unsafe(no_mangle)]
static DEV_IFINDEX_OFF: u32 = offset_of!(net_device, ifindex) as u32;

/// `trace_kfree_skb(skb, location, reason[, rx_sk])`; `rx_sk` arrived in 6.12,
/// so arguments are read by index.
#[btf_tracepoint(function = "kfree_skb")]
pub fn kfree_skb(ctx: BtfTracePointContext) -> i32 {
    let reason: u32 = ctx.arg(2);
    // SAFETY: plain reads of our own read-only globals; volatile so the
    // compiler can't fold in the defaults userspace replaces.
    let (consumed, dev_off, ifindex_off) = unsafe {
        (
            read_volatile(&SKB_CONSUMED),
            read_volatile(&SKB_DEV_OFF),
            read_volatile(&DEV_IFINDEX_OFF),
        )
    };
    if reason == consumed {
        return 0;
    }

    let skb: *const u8 = ctx.arg(0);
    // SAFETY: tp_btf arguments are BTF-typed kernel pointers, and the verifier
    // checks both offsets against the sk_buff and net_device layouts. `dev`
    // shares storage with UDP's `dev_scratch`; a bogus pointer faults to 0
    // under the kernel's exception-table loads, and userspace drops
    // ifindexes that name no interface.
    let ifindex = unsafe {
        let dev = *skb.add(dev_off as usize).cast::<*const u8>();
        if dev.is_null() {
            0
        } else {
            *dev.add(ifindex_off as usize).cast::<u32>()
        }
    };

    let key = DropKey { reason, ifindex };
    match DROPS.get_ptr_mut(&key) {
        // SAFETY: per-CPU slot; nothing else on this CPU writes it meanwhile.
        Some(n) => unsafe { *n += 1 },
        // If another CPU inserted the key since the lookup, BPF_ANY writes
        // only this CPU's slot, which is still 0, so nothing is lost. Fails
        // only when the map is full.
        None => {
            let _ = DROPS.insert(&key, &1, 0);
        }
    }
    0
}

// Required by no_std. A program that can still reach it after optimisation
// fails to load: the verifier rejects the unbounded loop.
#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

// tp_btf programs must be GPL-compatible to load.
#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
