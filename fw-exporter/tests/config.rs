use fw_exporter::config::{Error, parse_hosts, parse_nets, parse_tags};
use fw_exporter::flows;
use fw_exporter::opts::Opts;
use std::net::Ipv4Addr;

fn e(line: usize, msg: &str) -> Error {
    Error {
        line,
        msg: msg.into(),
    }
}

#[test]
fn tags() {
    let t =
        parse_tags("# generated\n\n0x01 lan_inet\n0x20 k8s_evan_proxy  # svc\n10 dns\n").unwrap();
    assert_eq!(
        t,
        [
            (1, "lan_inet".into()),
            (0x20, "k8s_evan_proxy".into()),
            (10, "dns".into())
        ]
    );
}

#[test]
fn tag_errors() {
    assert_eq!(parse_tags("0x1ff big"), Err(e(1, "bad mark \"0x1ff\"")));
    assert_eq!(parse_tags("0xzz x"), Err(e(1, "bad mark \"0xzz\"")));
    assert_eq!(
        parse_tags("\n0x01"),
        Err(e(2, "expected 2 fields, found 1"))
    );
    assert_eq!(
        parse_tags("0x01 a b"),
        Err(e(1, "expected 2 fields, found 3"))
    );
    assert_eq!(parse_tags("1 a\n0x01 b"), Err(e(2, "duplicate mark 0x01")));
    assert_eq!(parse_tags("1 a\n2 a"), Err(e(2, "duplicate tag a")));
    assert_eq!(
        parse_tags("1 lan-inet"),
        Err(e(1, "\"lan-inet\" must be [A-Za-z0-9_]"))
    );
}

#[test]
fn hosts() {
    let h = parse_hosts("10.50.0.35 pitcairn\n# x\n10.50.0.36\tsnow-gauge\n").unwrap();
    assert_eq!(
        h,
        [
            (Ipv4Addr::new(10, 50, 0, 35), "pitcairn".into()),
            (Ipv4Addr::new(10, 50, 0, 36), "snow-gauge".into()),
        ]
    );
    assert_eq!(
        parse_hosts("10.50.0.256 x"),
        Err(e(1, "bad IPv4 address \"10.50.0.256\""))
    );
    assert_eq!(
        parse_hosts("10.0.0.1 a\n\n10.0.0.1 b"),
        Err(e(3, "10.0.0.1 already on line 1"))
    );
}

#[test]
fn nets() {
    let n = parse_nets(
        "0.0.0.0/0 wan 1\n10.50.0.0/24 lan 2\n10.50.0.128/25 guest 3\n10.60.0.0/24 lan 2\n",
    )
    .unwrap();
    let names: Vec<_> = n.iter().map(|n| (n.name.as_str(), n.prefix)).collect();
    assert_eq!(
        names,
        [("guest", 25), ("lan", 24), ("lan", 24), ("wan", 0)],
        "most specific first"
    );
    assert_eq!(
        n.internal(Ipv4Addr::new(10, 50, 0, 200)).unwrap().name,
        "guest"
    );
    assert_eq!(n.internal(Ipv4Addr::new(10, 50, 0, 20)).unwrap().ifindex, 2);
    assert_eq!(n.internal(Ipv4Addr::new(10, 60, 0, 1)).unwrap().name, "lan");
    assert!(
        n.internal(Ipv4Addr::new(1, 1, 1, 1)).is_none(),
        "wan is never internal"
    );
    assert_eq!(n.wan().unwrap().ifindex, 1);
    assert_eq!(n.wan().unwrap().vlan, 0, "VLAN is optional");
}

#[test]
fn net_vlans() {
    let n = parse_nets("10.50.11.0/24 guest 11 11\n10.50.12.0/24 guest 11 11\n").unwrap();
    assert_eq!(n.internal(Ipv4Addr::new(10, 50, 12, 9)).unwrap().vlan, 11);
    assert_eq!(
        parse_nets("10.50.11.0/24 guest 11 4095"),
        Err(e(1, "bad VLAN ID \"4095\""))
    );
    assert_eq!(
        parse_nets("10.50.11.0/24 guest 11 11\n10.50.12.0/24 guest 11 12"),
        Err(e(2, "guest already has VLAN 11"))
    );
    assert_eq!(
        parse_nets("10.50.11.0/24 guest"),
        Err(e(1, "expected 3 to 4 fields, found 2"))
    );
}

#[test]
fn net_errors() {
    assert_eq!(
        parse_nets("10.50.0.0 lan 2"),
        Err(e(1, "\"10.50.0.0\" is not a CIDR"))
    );
    assert_eq!(
        parse_nets("10.50.0.0/33 lan 2"),
        Err(e(1, "bad prefix length \"33\""))
    );
    assert_eq!(
        parse_nets("10.50.0.1/24 lan 2"),
        Err(e(1, "10.50.0.1/24 has host bits set"))
    );
    assert_eq!(
        parse_nets("10.50.0.0/24 lan x"),
        Err(e(1, "bad ifindex \"x\""))
    );
    assert_eq!(
        parse_nets("10.50.0.0/24 lan 2\n10.60.0.0/24 lan 3"),
        Err(e(2, "lan already has ifindex 2"))
    );
    assert_eq!(
        parse_nets("10.50.0.0/24 lan 2\n10.50.0.0/24 iot 4"),
        Err(e(2, "duplicate net 10.50.0.0/24"))
    );
}

#[test]
fn load_prefixes_path() {
    let p = std::env::temp_dir().join(format!("fw-exporter-tags-{}", std::process::id()));
    std::fs::write(&p, "0x01 lan_inet\nbad\n").unwrap();
    let err = fw_exporter::config::load(&p, parse_tags).unwrap_err();
    std::fs::remove_file(&p).unwrap();
    assert_eq!(
        err,
        format!("{}: line 2: expected 2 fields, found 1", p.display())
    );
}

#[test]
fn flows_config_requirements() {
    assert!(
        flows::config(&Opts::default()).is_ok(),
        "all files optional"
    );
    let o = Opts {
        host_metrics: true,
        ..Opts::default()
    };
    assert_eq!(
        flows::config(&o).err().as_deref(),
        Some("--host-metrics needs --nets with at least one network")
    );
    let o = Opts {
        ipfix: Some("127.0.0.1:4739".parse().unwrap()),
        ..Opts::default()
    };
    assert_eq!(
        flows::config(&o).err().as_deref(),
        Some("--ipfix needs --nets with a wan line")
    );
    let nets = std::env::temp_dir().join(format!("fw-exporter-nets-{}", std::process::id()));
    std::fs::write(&nets, "10.50.0.0/24 lan 2\n").unwrap();
    let o = Opts {
        nets: Some(nets.clone()),
        ..o
    };
    let no_wan = flows::config(&o).err();
    std::fs::write(&nets, "0.0.0.0/0 wan 1\n10.50.0.0/24 lan 2\n").unwrap();
    let with_wan = flows::config(&o).is_ok();
    std::fs::remove_file(&nets).unwrap();
    assert_eq!(
        no_wan.as_deref(),
        Some("--ipfix needs --nets with a wan line")
    );
    assert!(with_wan);
    let o = Opts {
        tags: Some("/nonexistent/tags".into()),
        ..Opts::default()
    };
    assert!(
        flows::config(&o)
            .err()
            .unwrap()
            .starts_with("/nonexistent/tags: ")
    );
}
