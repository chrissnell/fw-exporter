# fw-exporter

Prometheus exporter for a Linux nftables firewall. It answers two questions:
who is using the WAN, and what is the kernel dropping.

- **Flows**: per-tag and per-host byte, packet and flow counters from
  conntrack over netlink (`nf_conntrack_acct=1`), including flowtable-offloaded
  flows.
- **IPFIX**: the same flow records exported to a flow collector.
- **Drops**: kernel packet drops by reason and interface, counted by an eBPF
  program on `skb:kfree_skb`.

No async runtime: each collector owns one thread and publishes to a shared
registry once per interval; `GET /metrics` renders it.

## Usage

```
fw-exporter [options]
  --listen ADDR:PORT    HTTP listen address (default 127.0.0.1:9108)
  --interval SECS       collection interval (default 15)
  --rcvbuf BYTES        ctnetlink socket receive buffer (default 8388608)
  --host-metrics        export per-host byte and packet counters
  --tags FILE           mark-to-tag map, one "0x01 lan_inet" per line
  --hosts FILE          address-to-name map, one "10.50.0.35 pitcairn" per line
  --nets FILE           local networks, one "10.50.0.0/24 lan 2 [vlan]" per line
                        (CIDR, interface, IPFIX ifindex); "0.0.0.0/0 wan 1" is the WAN
  --ipfix ADDR:PORT     send IPFIX flow records to this collector (needs --nets)
  --ipfix-domain N      IPFIX observation domain ID (default 0)
  --no-drops            don't load the kernel drop counter BPF program
  --once                collect once, print metrics, exit (nonzero if any collector failed)
  --record DIR          debug: save one raw conntrack dump and --interval seconds
                        of destroy events to DIR, then exit
```

Every collector reports `fw_exporter_collector_up`,
`fw_exporter_collector_duration_seconds` and
`fw_exporter_collector_last_success_timestamp_seconds`, labelled by
`collector`; `fw_exporter_up` is 1 when all of them succeeded. A failed
collector drops its metrics rather than serving stale ones.

## IPFIX

With `--ipfix`, each active conntrack flow produces a record per interval for
each direction that moved traffic, carrying its byte and packet deltas, so downloads
appear as remote -> host. Final records are sent when the flow ends.

`--nets` is required, and must contain a `wan` line. Each line is
`CIDR interface ifindex [vlan]`. The ifindex and VLAN (default 0) are the
stable values the collector is configured with, not the kernel's. An
address takes the most specific matching net; anything else (internet, the
firewall's WAN address) takes the `wan` line's.

```
0.0.0.0/0      wan  1
10.50.0.0/24   lan  2
10.53.0.0/24   iot  4  53
```

**NAT fields.** With `o` the original tuple and `r` the reply tuple:

| Record | src : sport | dst : dport | NAT src (225/227) | NAT dst (226/228) |
|---|---|---|---|---|
| client -> server | o.src : o.sport | r.src : r.sport | r.dst : r.dport | o.dst : o.dport |
| server -> client | r.src : r.sport | o.src : o.sport | o.dst : o.dport | r.dst : r.dport |

The main address fields always carry the real endpoints, the client
(`o.src`) and the server (`r.src`), so a collector's default dimensions
group by the internal host. The postNAT/postNAPT fields carry the translated
side: the client as the server saw it, and the server as the client
addressed it. Without NAT they equal the main fields. This is deliberately
not the strict IPFIX pre/post-NAT reading, in which a download's destination
would be the WAN address.

**ICMP.** The source port is 0 and the destination port is
`type << 8 | code` of that record's direction (request type on the client
record, reply type on the server record): the NetFlow convention, equal to
`icmpTypeCodeIPv4`. The NAT ports are 0 and the echo ID is not exported.

## Layout

| Crate | Purpose |
|---|---|
| `fw-exporter` | the exporter binary and its library |
| `fw-exporter-common` | `#[repr(C)]` types shared with the BPF program; `user` feature adds aya traits |
| `fw-exporter-ebpf` | the BPF program, built for `bpfel-unknown-none`; excluded from the host workspace build |

## Building

```
cargo build --release
cargo test
```

The exporter runs on Linux; the parsers and metric code build and test on
macOS too.

### BPF program

`fw-exporter-ebpf` needs the nightly pinned in
`fw-exporter-ebpf/rust-toolchain.toml` (with `rust-src`, for
`-Z build-std=core`) and a `bpf-linker` built against the same LLVM major
version. On Linux, `fw-exporter/build.rs` embeds the object.

```
nix develop               # stable cargo, the pinned nightly, bpf-linker
cargo xtask build-ebpf    # -> fw-exporter-ebpf/target/bpfel-unknown-none/release/fw-exporter-ebpf
cargo build --release
sudo ./target/release/fw-exporter --once
```

Outside Nix, `cargo xtask build-ebpf` uses `rustup run <pinned nightly>`.
`bpf-linker` must be on `PATH`.

Without the object, the Linux build prints a warning and leaves the program
out; the binary then refuses to start unless run with `--no-drops`. That is
enough for working on the other collectors:

```
cargo build && ./target/debug/fw-exporter --no-drops --once
```

### Nix

The flake builds for `x86_64-linux` and `aarch64-linux`.

```
nix build .#ebpf                            # result/fw-exporter-ebpf.o
nix build                                   # result/bin/fw-exporter, with that object embedded
nix build .#packages.x86_64-linux.default   # the firewall's build, from another system
nix flake check                             # tests, clippy -D warnings, fmt, both builds
```

The BPF object is its own derivation, shared by the package, tests and
clippy, which all build with `cfg(fw_exporter_ebpf)` set. `nix flake check`
builds only the current system's checks; for the other one, build
`.#checks.<system>.{tests,clippy,fmt,fw-exporter,ebpf}`. NixOS
configurations can use `packages.<system>.default` or `overlays.default`,
which adds `pkgs.fw-exporter`.

## License

MIT
