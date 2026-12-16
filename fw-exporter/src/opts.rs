use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

pub const USAGE: &str = "usage: fw-exporter [options]
  --listen ADDR:PORT    HTTP listen address (default 127.0.0.1:9108)
  --interval SECS       collection interval (default 15)
  --rcvbuf BYTES        ctnetlink socket receive buffer (default 8388608)
  --host-metrics        export per-host byte and packet counters
  --tags FILE           mark-to-tag map, one \"0x01 lan_inet\" per line
  --hosts FILE          address-to-name map, one \"10.50.0.35 pitcairn\" per line
  --nets FILE           local networks, one \"10.50.0.0/24 lan 2 [vlan]\" per line
                        (CIDR, interface, IPFIX ifindex); \"0.0.0.0/0 wan 1\" is the WAN
  --ipfix ADDR:PORT     send IPFIX flow records to this collector (needs --nets)
  --ipfix-domain N      IPFIX observation domain ID (default 0)
  --no-drops            don't load the kernel drop counter BPF program
  --once                collect once, print metrics, exit (nonzero if any collector failed)
  --record DIR          debug: save one raw conntrack dump and --interval seconds
                        of destroy events to DIR, then exit
  -h, --help            show this help";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opts {
    pub listen: SocketAddr,
    pub interval: Duration,
    pub rcvbuf: usize,
    pub host_metrics: bool,
    pub tags: Option<PathBuf>,
    pub hosts: Option<PathBuf>,
    pub nets: Option<PathBuf>,
    pub ipfix: Option<SocketAddr>,
    pub ipfix_domain: u32,
    pub drops: bool,
    pub once: bool,
    pub record: Option<PathBuf>,
}

impl Default for Opts {
    fn default() -> Self {
        Opts {
            listen: SocketAddr::from(([127, 0, 0, 1], 9108)),
            interval: Duration::from_secs(15),
            rcvbuf: 8 << 20,
            host_metrics: false,
            tags: None,
            hosts: None,
            nets: None,
            ipfix: None,
            ipfix_domain: 0,
            drops: true,
            once: false,
            record: None,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ArgError {
    Help,
    Invalid(String),
}

impl Opts {
    /// Parses arguments, excluding the program name.
    pub fn parse<I: IntoIterator<Item = String>>(args: I) -> Result<Opts, ArgError> {
        let mut o = Opts::default();
        let mut args = args.into_iter();
        while let Some(flag) = args.next() {
            let mut val = || {
                args.next()
                    .ok_or_else(|| ArgError::Invalid(format!("{flag} requires a value")))
            };
            match flag.as_str() {
                "--listen" => o.listen = parse(&flag, val()?)?,
                "--interval" => o.interval = Duration::from_secs(parse(&flag, val()?)?),
                "--rcvbuf" => o.rcvbuf = parse(&flag, val()?)?,
                "--host-metrics" => o.host_metrics = true,
                "--tags" => o.tags = Some(val()?.into()),
                "--hosts" => o.hosts = Some(val()?.into()),
                "--nets" => o.nets = Some(val()?.into()),
                "--ipfix" => o.ipfix = Some(parse(&flag, val()?)?),
                "--ipfix-domain" => o.ipfix_domain = parse(&flag, val()?)?,
                "--no-drops" => o.drops = false,
                "--once" => o.once = true,
                "--record" => o.record = Some(val()?.into()),
                "-h" | "--help" => return Err(ArgError::Help),
                _ => return Err(ArgError::Invalid(format!("unknown argument: {flag}"))),
            }
        }
        if o.interval.is_zero() {
            return Err(ArgError::Invalid("--interval must be at least 1".into()));
        }
        // setsockopt takes a C int.
        if o.rcvbuf == 0 || o.rcvbuf > i32::MAX as usize {
            return Err(ArgError::Invalid(format!(
                "--rcvbuf must be between 1 and {}",
                i32::MAX
            )));
        }
        Ok(o)
    }
}

fn parse<T: std::str::FromStr>(flag: &str, s: String) -> Result<T, ArgError> {
    s.parse()
        .map_err(|_| ArgError::Invalid(format!("{flag}: invalid value {s:?}")))
}
