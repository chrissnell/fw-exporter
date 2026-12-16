//! On Linux targets, copies the BPF object built from `fw-exporter-ebpf` to
//! `$OUT_DIR/fw-exporter-ebpf.o` and sets `cfg(fw_exporter_ebpf)`, so code can
//! embed it with `include_bytes_aligned!(concat!(env!("OUT_DIR"), "/fw-exporter-ebpf.o"))`.
//!
//! The object comes from `$FW_EXPORTER_EBPF_OBJ` (Nix sets it; a missing file
//! is then an error) or from where `cargo xtask build-ebpf` leaves it. Without
//! either, the cfg stays unset and a warning says how to build it.

use std::env;
use std::fs;
use std::path::PathBuf;

const OBJ_VAR: &str = "FW_EXPORTER_EBPF_OBJ";

fn main() {
    println!("cargo::rustc-check-cfg=cfg(fw_exporter_ebpf)");
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-env-changed={OBJ_VAR}");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        return;
    }

    let (src, required) = match env::var_os(OBJ_VAR) {
        Some(p) => (PathBuf::from(p), true),
        None => (
            PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"))
                .join("../fw-exporter-ebpf/target/bpfel-unknown-none/release/fw-exporter-ebpf"),
            false,
        ),
    };
    println!("cargo::rerun-if-changed={}", src.display());

    if !src.is_file() {
        if required {
            panic!("{OBJ_VAR}={} is not a file", src.display());
        }
        println!(
            "cargo::warning=no BPF object at {}; run `cargo xtask build-ebpf` to build it. \
             Building without the drops program.",
            src.display()
        );
        return;
    }

    let dst = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR")).join("fw-exporter-ebpf.o");
    if let Err(e) = fs::copy(&src, &dst) {
        panic!("copying {} to {}: {e}", src.display(), dst.display());
    }
    println!("cargo::rustc-cfg=fw_exporter_ebpf");
}
