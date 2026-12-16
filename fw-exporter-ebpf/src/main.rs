//! BPF side of fw-exporter.
#![no_std]
#![no_main]

use aya_ebpf::{macros::btf_tracepoint, programs::BtfTracePointContext};

#[btf_tracepoint(function = "kfree_skb")]
pub fn kfree_skb(_ctx: BtfTracePointContext) -> i32 {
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
