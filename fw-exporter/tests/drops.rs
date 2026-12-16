use fw_exporter::btf::{Btf, Error};
use fw_exporter::drops::{Ifnames, Reasons, metric};
use fw_exporter::metrics::render;
use std::cell::Cell;

/// Trimmed from the builder's 6.18.67 aarch64 kernel by fixtures/btf/trim.py.
const VMLINUX: &[u8] = include_bytes!("fixtures/btf/vmlinux-trimmed.btf");

fn btf() -> Btf<'static> {
    Btf::parse(VMLINUX).expect("fixture parses")
}

#[test]
fn enum_values() {
    let v = btf().enum_values("skb_drop_reason").unwrap();
    assert_eq!(v.len(), 133);
    assert_eq!(v[0], ("SKB_NOT_DROPPED_YET", 0));
    assert_eq!(v[1], ("SKB_CONSUMED", 1));
    assert!(v.contains(&("SKB_DROP_REASON_NETFILTER_DROP", 12)));
    assert_eq!(
        v.last(),
        Some(&("SKB_DROP_REASON_SUBSYS_MASK", 0xffff_0000))
    );
    // The decoy enum comes first and must not be mistaken for it.
    assert_eq!(
        btf().enum_values("skb_drop_reason_subsys").unwrap().len(),
        4
    );
    assert_eq!(
        btf().enum_values("nope"),
        Err(Error::NotFound("enum nope".into()))
    );
}

#[test]
fn member_offsets_through_anonymous_members() {
    let b = btf();
    // sk_buff { union { struct { next; prev; union { dev; dev_scratch } } } }
    assert_eq!(b.member_offset("sk_buff", "dev"), Ok(16));
    assert_eq!(b.member_offset("sk_buff", "dev_scratch"), Ok(16));
    assert_eq!(b.member_offset("net_device", "ifindex"), Ok(224));
    assert!(matches!(
        b.member_offset("net_device", "nope"),
        Err(Error::NotFound(_))
    ));
    assert!(matches!(
        b.member_offset("skb_drop_reason", "dev"),
        Err(Error::NotFound(_))
    ));
}

#[test]
fn rejects_malformed() {
    assert!(matches!(Btf::parse(&[]), Err(Error::Malformed(_))));
    let mut swapped = VMLINUX.to_vec();
    swapped.swap(0, 1);
    assert!(matches!(Btf::parse(&swapped), Err(Error::Malformed(_))));
    // Type section claims more bytes than the blob has.
    let mut long = VMLINUX.to_vec();
    long[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(Btf::parse(&long), Err(Error::Malformed(_))));
    // First type's kind rewritten to 31, newer than the reader.
    let mut unknown = VMLINUX.to_vec();
    unknown[24 + 7] = 31;
    assert_eq!(Btf::parse(&unknown).err(), Some(Error::UnknownKind(31)));
}

#[test]
fn reason_names() {
    let r = Reasons::from_btf(&btf()).unwrap();
    assert_eq!(r.consumed, Some(1));
    assert_eq!(r.name(0), "NOT_DROPPED_YET");
    assert_eq!(r.name(1), "CONSUMED");
    assert_eq!(r.name(2), "NOT_SPECIFIED");
    assert_eq!(r.name(3), "NO_SOCKET");
    assert_eq!(r.name(12), "NETFILTER_DROP");
    // SKB_DROP_REASON_MAX and SUBSYS_MASK are enum members, not reasons.
    assert_eq!(r.name(131), "131");
    assert_eq!(r.name(0xffff_0000), "subsys_65535:0");
    assert_eq!(r.name(0x0002_0005), "subsys_2:5");
    assert_eq!(r.name(0x0001_ffff), "subsys_1:65535");
}

#[test]
fn ifindex_names() {
    let mut names = Ifnames::default();
    let calls = Cell::new(0);
    let resolve = |i: u32| {
        calls.set(calls.get() + 1);
        (i == 2).then(|| "lan".to_owned())
    };

    assert_eq!(names.name(0, resolve), "none");
    assert_eq!(calls.get(), 0, "ifindex 0 is never looked up");

    assert_eq!(names.name(2, resolve), "lan");
    assert_eq!(names.name(2, resolve), "lan");
    assert_eq!(calls.get(), 1, "hits are cached");

    assert_eq!(names.name(0x4000_0000, resolve), "none");
    assert_eq!(names.name(0x4000_0000, resolve), "none");
    assert_eq!(calls.get(), 3, "misses are looked up again");

    // A vanished interface keeps its name.
    assert_eq!(names.name(2, |_| None), "lan");
    // A miss that later appears is picked up.
    assert_eq!(names.name(9, |_| Some("wg0".into())), "wg0");
}

#[test]
fn metric_sums_keys_with_the_same_labels() {
    let r = Reasons::from_btf(&btf()).unwrap();
    let mut names = Ifnames::default();
    let resolve = |i: u32| (i == 2).then(|| "lan".to_owned());
    let entries = [
        (3, 0, 5),           // NO_SOCKET, no device
        (3, 0x7fff_1234, 2), // NO_SOCKET, dev_scratch garbage
        (12, 2, 7),          // NETFILTER_DROP on lan
        (0x0002_0001, 2, 1), // openvswitch subsystem reason
    ];
    let m = metric(entries, &r, &mut names, resolve);
    assert_eq!(
        render(&[m]),
        "# HELP fw_kernel_drops_total Packets freed by the kernel as dropped, by drop reason and device\n\
         # TYPE fw_kernel_drops_total counter\n\
         fw_kernel_drops_total{reason=\"NETFILTER_DROP\",interface=\"lan\"} 7\n\
         fw_kernel_drops_total{reason=\"NO_SOCKET\",interface=\"none\"} 7\n\
         fw_kernel_drops_total{reason=\"subsys_2:1\",interface=\"lan\"} 1\n"
    );
}
