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
  --nets FILE           local networks, one "10.50.0.0/24 lan 2" per line
                        (CIDR, interface name, IPFIX ifindex)
  --ipfix ADDR:PORT     send IPFIX flow records to this collector
  --ipfix-domain N      IPFIX observation domain ID (default 0)
  --no-drops            don't load the kernel drop counter BPF program
  --once                collect once, print metrics, exit (nonzero if any collector failed)
```

Every collector reports `fw_exporter_collector_up`,
`fw_exporter_collector_duration_seconds` and
`fw_exporter_collector_last_success_timestamp_seconds`, labelled by
`collector`; `fw_exporter_up` is 1 when all of them succeeded. A failed
collector drops its metrics rather than serving stale ones.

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
version. On Linux, `fw-exporter/build.rs` stages the object for embedding. If
no object is found it prints a warning and builds without the drops program.

```
nix develop               # stable cargo, the pinned nightly, bpf-linker
cargo xtask build-ebpf    # -> fw-exporter-ebpf/target/bpfel-unknown-none/release/fw-exporter-ebpf
cargo build --release
```

Outside Nix, `cargo xtask build-ebpf` uses `rustup run <pinned nightly>`.
`bpf-linker` must be on `PATH`.

### Nix

```
nix build .#ebpf       # the BPF object: result/fw-exporter-ebpf.o
nix build              # fw-exporter, built with that object (FW_EXPORTER_EBPF_OBJ)
```

## License

MIT
