use fw_exporter::opts::{ArgError, Opts};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

fn parse(args: &[&str]) -> Result<Opts, ArgError> {
    Opts::parse(args.iter().map(|s| s.to_string()))
}

fn invalid(args: &[&str]) -> String {
    match parse(args) {
        Err(ArgError::Invalid(e)) => e,
        other => panic!("expected Invalid for {args:?}, got {other:?}"),
    }
}

#[test]
fn defaults() {
    let o = parse(&[]).unwrap();
    assert_eq!(o, Opts::default());
    assert_eq!(o.listen, "127.0.0.1:9108".parse::<SocketAddr>().unwrap());
    assert_eq!(o.interval, Duration::from_secs(15));
    assert_eq!(o.rcvbuf, 8 * 1024 * 1024);
    assert!(o.drops && !o.host_metrics && !o.once);
    assert_eq!((o.ipfix, o.ipfix_domain), (None, 0));
}

#[test]
fn all_flags() {
    let o = parse(&[
        "--listen",
        "10.50.0.254:9108",
        "--interval",
        "30",
        "--rcvbuf",
        "16777216",
        "--host-metrics",
        "--tags",
        "/etc/fw/tags",
        "--hosts",
        "/etc/fw/hosts",
        "--nets",
        "/etc/fw/nets",
        "--ipfix",
        "10.0.0.5:4739",
        "--ipfix-domain",
        "7",
        "--ping",
        "gateway",
        "--ping",
        "fe80::1%wan",
        "--ping-interval",
        "0.5",
        "--ping-timeout",
        "2",
        "--no-drops",
        "--once",
        "--record",
        "/tmp/rec",
    ])
    .unwrap();
    assert_eq!(
        o,
        Opts {
            listen: "10.50.0.254:9108".parse().unwrap(),
            interval: Duration::from_secs(30),
            rcvbuf: 16 << 20,
            host_metrics: true,
            tags: Some(PathBuf::from("/etc/fw/tags")),
            hosts: Some(PathBuf::from("/etc/fw/hosts")),
            nets: Some(PathBuf::from("/etc/fw/nets")),
            ipfix: Some("10.0.0.5:4739".parse().unwrap()),
            ipfix_domain: 7,
            ping: vec!["gateway".parse().unwrap(), "fe80::1%wan".parse().unwrap()],
            ping_interval: Duration::from_millis(500),
            ping_timeout: Duration::from_secs(2),
            drops: false,
            once: true,
            record: Some(PathBuf::from("/tmp/rec")),
        }
    );
}

#[test]
fn last_value_wins() {
    let o = parse(&["--interval", "5", "--interval", "10"]).unwrap();
    assert_eq!(o.interval, Duration::from_secs(10));
}

#[test]
fn ipv6_listen() {
    let o = parse(&["--listen", "[::1]:9108"]).unwrap();
    assert_eq!(o.listen, "[::1]:9108".parse::<SocketAddr>().unwrap());
}

#[test]
fn help() {
    assert_eq!(parse(&["--help"]), Err(ArgError::Help));
    assert_eq!(parse(&["--once", "-h"]), Err(ArgError::Help));
}

#[test]
fn rejects_bad_input() {
    assert_eq!(invalid(&["--bogus"]), "unknown argument: --bogus");
    assert_eq!(invalid(&["--listen"]), "--listen requires a value");
    assert_eq!(
        invalid(&["--interval", "fast"]),
        r#"--interval: invalid value "fast""#
    );
    assert!(invalid(&["--interval", "0"]).contains("at least 1"));
    assert!(invalid(&["--interval", "-1"]).contains("invalid value"));
    assert!(invalid(&["--rcvbuf", "0"]).contains("--rcvbuf"));
    assert!(invalid(&["--rcvbuf", "4294967296"]).contains("--rcvbuf"));
    assert!(invalid(&["--listen", "localhost"]).contains("--listen"));
    assert!(invalid(&["--ipfix", "collector:4739"]).contains("--ipfix"));
    assert!(invalid(&["--ipfix-domain", "4294967296"]).contains("--ipfix-domain"));
    assert!(invalid(&["--ping", "router.lan"]).contains("not an IP address"));
    assert!(invalid(&["--ping", "10.0.0.1%wan"]).contains("only for IPv6"));
    assert!(invalid(&["--ping-interval", "0"]).contains("--ping-interval must be"));
    assert!(invalid(&["--ping-interval", "NaN"]).contains("--ping-interval must be"));
    assert!(invalid(&["--ping-timeout", "-1"]).contains("--ping-timeout must be"));
}
