//! `fw_kernel_drops_total{reason,interface}` from the `kfree_skb` BPF program.
//!
//! Reason names come from `enum skb_drop_reason` in the running kernel's BTF,
//! in the kernel's own spelling with the `SKB_DROP_REASON_`/`SKB_` prefix
//! removed: `NETFILTER_DROP`, `NO_SOCKET`, as perf and drop_monitor print them.
//! The collector itself is Linux-only; naming is portable so it can be tested
//! anywhere.

use crate::btf::{self, Btf};
use crate::metrics::Metric;
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap};

pub const NAME: &str = "fw_kernel_drops_total";
const HELP: &str = "Packets freed by the kernel as dropped, by drop reason and device";

/// `skb_drop_reason` values above this carry a subsystem id in the upper 16
/// bits (`SKB_DROP_REASON_SUBSYS_SHIFT`); their names live in other enums.
const SUBSYS_SHIFT: u32 = 16;

/// Value-to-name table of `enum skb_drop_reason`.
#[derive(Debug, Default)]
pub struct Reasons {
    names: HashMap<u32, String>,
    /// `SKB_CONSUMED`: a normal free, which the BPF program skips.
    pub consumed: Option<u32>,
}

impl Reasons {
    pub fn from_btf(btf: &Btf) -> Result<Self, btf::Error> {
        let mut r = Reasons::default();
        for (name, value) in btf.enum_values("skb_drop_reason")? {
            // Bounds and masks declared in the enum, not reasons.
            if matches!(name, "SKB_DROP_REASON_MAX" | "SKB_DROP_REASON_SUBSYS_MASK") {
                continue;
            }
            let Ok(value) = u32::try_from(value) else {
                continue;
            };
            if name == "SKB_CONSUMED" {
                r.consumed = Some(value);
            }
            let short = name
                .strip_prefix("SKB_DROP_REASON_")
                .or_else(|| name.strip_prefix("SKB_"))
                .unwrap_or(name);
            r.names.insert(value, short.to_owned());
        }
        Ok(r)
    }

    /// The label for a reason value: its enum name, `subsys_<id>:<code>` for
    /// subsystem reasons, or the decimal value for a core reason this kernel's
    /// BTF doesn't name.
    pub fn name(&self, v: u32) -> String {
        match self.names.get(&v) {
            Some(n) => n.clone(),
            None if v >> SUBSYS_SHIFT != 0 => {
                format!(
                    "subsys_{}:{}",
                    v >> SUBSYS_SHIFT,
                    v & ((1 << SUBSYS_SHIFT) - 1)
                )
            }
            None => v.to_string(),
        }
    }
}

/// ifindex to interface name. Names are cached for good: a vanished
/// interface's counts still belong to the name it had. Misses are looked up
/// again every time, so a new interface is picked up on its first drop.
#[derive(Debug, Default)]
pub struct Ifnames(HashMap<u32, String>);

impl Ifnames {
    /// `none` for ifindex 0 (no device) and for anything `resolve` doesn't
    /// know: `skb->dev` aliases UDP's `dev_scratch`, so not every value is a
    /// real ifindex.
    pub fn name(&mut self, ifindex: u32, resolve: impl FnOnce(u32) -> Option<String>) -> &str {
        if ifindex == 0 {
            return "none";
        }
        match self.0.entry(ifindex) {
            Entry::Occupied(e) => e.into_mut(),
            Entry::Vacant(v) => match resolve(ifindex) {
                Some(n) => v.insert(n),
                None => "none",
            },
        }
    }
}

/// Builds the metric from `(reason, ifindex, count)` map entries. Keys that
/// land on the same labels (every unknown ifindex is `none`) are summed.
pub fn metric(
    entries: impl IntoIterator<Item = (u32, u32, u64)>,
    reasons: &Reasons,
    ifnames: &mut Ifnames,
    mut resolve: impl FnMut(u32) -> Option<String>,
) -> Metric {
    let mut sums: BTreeMap<(String, String), u64> = BTreeMap::new();
    for (reason, ifindex, n) in entries {
        let iface = ifnames.name(ifindex, &mut resolve).to_owned();
        let v = sums.entry((reasons.name(reason), iface)).or_default();
        *v = v.wrapping_add(n);
    }
    let mut m = Metric::counter(NAME, HELP);
    for ((reason, iface), n) in &sums {
        m.push(&[("reason", reason), ("interface", iface)], *n as f64);
    }
    m
}

#[cfg(target_os = "linux")]
pub use linux::ctor;

#[cfg(target_os = "linux")]
mod linux {
    use super::{Ifnames, Reasons, metric};
    use crate::btf::Btf;
    use crate::collector::Collector;
    use crate::opts::Opts;
    use crate::registry::Registry;
    use aya::maps::{MapData, PerCpuHashMap};
    use aya::programs::BtfTracePoint;
    use aya::{Ebpf, EbpfLoader, Endianness};
    use fw_exporter_common::DropKey;
    use std::error::Error;
    use std::ffi::CStr;
    use std::time::{Duration, Instant};

    const VMLINUX: &str = "/sys/kernel/btf/vmlinux";
    /// Longest wait between load attempts. A failed load is retried on the
    /// next tick, then after 2, 4, ... ticks up to this; collector_up stays 0
    /// with the last error meanwhile.
    const MAX_BACKOFF: Duration = Duration::from_secs(600);

    #[cfg(fw_exporter_ebpf)]
    fn object() -> Option<&'static [u8]> {
        Some(aya::include_bytes_aligned!(concat!(
            env!("OUT_DIR"),
            "/fw-exporter-ebpf.o"
        )))
    }

    #[cfg(not(fw_exporter_ebpf))]
    fn object() -> Option<&'static [u8]> {
        None
    }

    pub fn ctor(o: &Opts) -> Result<Option<Box<dyn Collector>>, String> {
        if !o.drops {
            return Ok(None);
        }
        let obj = object().ok_or(
            "drops: built without the BPF object (run `cargo xtask build-ebpf` and rebuild), \
             or pass --no-drops",
        )?;
        Ok(Some(Box::new(Drops {
            obj,
            loaded: None,
            ifnames: Ifnames::default(),
            retry: Retry {
                skip: 0,
                wait: 0,
                max_wait: (MAX_BACKOFF.as_secs() / o.interval.as_secs().max(1)).max(1) as u32,
                error: String::new(),
            },
        })))
    }

    struct Loaded {
        // Owns the program and its link; dropping it detaches.
        _bpf: Ebpf,
        map: PerCpuHashMap<MapData, DropKey, u64>,
        reasons: Reasons,
    }

    /// Load backoff, counted in ticks.
    struct Retry {
        skip: u32,
        wait: u32,
        max_wait: u32,
        error: String,
    }

    struct Drops {
        obj: &'static [u8],
        loaded: Option<Loaded>,
        ifnames: Ifnames,
        retry: Retry,
    }

    impl Collector for Drops {
        fn name(&self) -> &'static str {
            "drops"
        }

        fn tick(&mut self, reg: &Registry) {
            let started = Instant::now();
            reg.set("drops", self.collect(), started);
        }
    }

    impl Drops {
        fn collect(&mut self) -> Result<Vec<crate::metrics::Metric>, String> {
            if self.loaded.is_none() {
                let r = &mut self.retry;
                if r.skip > 0 {
                    r.skip -= 1;
                    return Err(r.error.clone());
                }
                match load(self.obj) {
                    Ok(l) => self.loaded = Some(l),
                    Err(e) => {
                        r.skip = r.wait;
                        r.wait = (r.wait * 2).clamp(1, r.max_wait);
                        r.error = format!("load: {e}");
                        return Err(r.error.clone());
                    }
                }
            }
            let l = self.loaded.as_ref().expect("loaded above");
            let mut entries = Vec::new();
            for kv in l.map.iter() {
                let (k, per_cpu) = kv.map_err(|e| format!("reading DROPS: {}", chain(&e)))?;
                let n = per_cpu.iter().fold(0u64, |a, &v| a.wrapping_add(v));
                entries.push((k.reason, k.ifindex, n));
            }
            Ok(vec![metric(
                entries,
                &l.reasons,
                &mut self.ifnames,
                if_name,
            )])
        }
    }

    fn load(obj: &[u8]) -> Result<Loaded, String> {
        let raw = std::fs::read(VMLINUX).map_err(|e| format!("{VMLINUX}: {e}"))?;
        let btf = Btf::parse(&raw).map_err(|e| format!("{VMLINUX}: {e}"))?;
        let reasons = Reasons::from_btf(&btf).map_err(|e| format!("{VMLINUX}: {e}"))?;
        let skb_dev = btf
            .member_offset("sk_buff", "dev")
            .map_err(|e| e.to_string())?;
        let ifindex = btf
            .member_offset("net_device", "ifindex")
            .map_err(|e| e.to_string())?;
        // Kernels without SKB_CONSUMED report normal frees elsewhere
        // (consume_skb); no reason value is u32::MAX.
        let consumed = reasons.consumed.unwrap_or(u32::MAX);

        let kbtf = aya::Btf::parse(&raw, Endianness::default()).map_err(|e| chain(&e))?;
        let mut bpf = EbpfLoader::new()
            .btf(&kbtf)
            .override_global("SKB_CONSUMED", &consumed, true)
            .override_global("SKB_DEV_OFF", &skb_dev, true)
            .override_global("DEV_IFINDEX_OFF", &ifindex, true)
            .load(obj)
            .map_err(|e| chain(&e))?;
        let prog: &mut BtfTracePoint = bpf
            .program_mut("kfree_skb")
            .ok_or("no kfree_skb program in the BPF object")?
            .try_into()
            .map_err(|e| format!("kfree_skb: {}", chain(&e)))?;
        prog.load("kfree_skb", &kbtf)
            .map_err(|e| format!("loading kfree_skb: {}", verifier_error(&e)))?;
        prog.attach()
            .map_err(|e| format!("attaching kfree_skb: {}", chain(&e)))?;
        let map = bpf
            .take_map("DROPS")
            .ok_or("no DROPS map in the BPF object")?;
        let map = PerCpuHashMap::try_from(map).map_err(|e| format!("DROPS: {}", chain(&e)))?;
        Ok(Loaded {
            _bpf: bpf,
            map,
            reasons,
        })
    }

    /// `e` and its sources: aya's top-level messages often leave out the errno.
    fn chain(e: &dyn Error) -> String {
        let mut s = e.to_string();
        let mut src = e.source();
        while let Some(c) = src {
            let t = c.to_string();
            // Some wrappers repeat their source's message.
            if !s.ends_with(&t) {
                s.push_str(": ");
                s.push_str(&t);
            }
            src = c.source();
        }
        s
    }

    /// The errno line plus the verifier log's last lines, which say why; the
    /// whole log can run to pages.
    fn verifier_error(e: &aya::programs::ProgramError) -> String {
        let s = e.to_string();
        let lines: Vec<&str> = s.lines().filter(|l| !l.trim().is_empty()).collect();
        if lines.len() <= 4 {
            return lines.join(" / ");
        }
        format!(
            "{} / ... / {}",
            lines[0],
            lines[lines.len() - 3..].join(" / ")
        )
    }

    fn if_name(ifindex: u32) -> Option<String> {
        let mut buf = [0u8; libc::IF_NAMESIZE];
        // SAFETY: buf is IF_NAMESIZE bytes, as if_indextoname requires.
        let p = unsafe { libc::if_indextoname(ifindex, buf.as_mut_ptr().cast()) };
        if p.is_null() {
            return None;
        }
        CStr::from_bytes_until_nul(&buf)
            .ok()
            .map(|s| s.to_string_lossy().into_owned())
    }
}
