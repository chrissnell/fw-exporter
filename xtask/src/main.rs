//! `cargo xtask build-ebpf`: builds `fw-exporter-ebpf` with the nightly pinned
//! in its `rust-toolchain.toml`, leaving the object where `fw-exporter`'s
//! build script looks for it.
//!
//! The toolchain comes from `$FW_EXPORTER_EBPF_CARGO` (set by the Nix dev
//! shell) or else from `rustup run <pinned channel>`. `bpf-linker` must be on
//! `PATH` and built against the same LLVM major as that nightly.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const USAGE: &str = "usage: cargo xtask build-ebpf";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let result = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["build-ebpf"] => build_ebpf(),
        ["-h" | "--help"] => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(obj) => {
            println!("{}", obj.display());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("xtask: {e}");
            ExitCode::FAILURE
        }
    }
}

fn build_ebpf() -> Result<PathBuf, String> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fw-exporter-ebpf");
    let dir = dir
        .canonicalize()
        .map_err(|e| format!("{}: {e}", dir.display()))?;

    let explicit = env::var_os("FW_EXPORTER_EBPF_CARGO").map(PathBuf::from);
    let mut cmd = match &explicit {
        Some(cargo) => Command::new(cargo),
        None => {
            let mut cmd = Command::new("rustup");
            cmd.args(["run", &pinned_channel(&dir)?, "cargo"]);
            cmd
        }
    };

    // The outer `cargo xtask` exports these for the host toolchain. Inherited,
    // they would select the wrong toolchain or replace the BPF rustflags
    // (`--btf`) from fw-exporter-ebpf/.cargo/config.toml.
    for var in [
        "RUSTUP_TOOLCHAIN",
        "RUSTC",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_BUILD_TARGET",
        "CARGO_TARGET_DIR",
    ] {
        cmd.env_remove(var);
    }
    // A bare toolchain cargo runs whatever rustc is on PATH; pin its sibling.
    if let Some(bin) = explicit.as_deref().and_then(Path::parent) {
        cmd.env("RUSTC", bin.join("rustc"));
    }

    let status = cmd
        .args(["build", "--release", "--locked"])
        .current_dir(&dir)
        .status()
        .map_err(|e| format!("running cargo for {}: {e}", dir.display()))?;
    if !status.success() {
        return Err(format!("fw-exporter-ebpf build failed: {status}"));
    }

    let obj = dir.join("target/bpfel-unknown-none/release/fw-exporter-ebpf");
    if !obj.is_file() {
        return Err(format!("build succeeded but {} is missing", obj.display()));
    }
    Ok(obj)
}

/// The `channel` from fw-exporter-ebpf/rust-toolchain.toml.
fn pinned_channel(dir: &Path) -> Result<String, String> {
    let path = dir.join("rust-toolchain.toml");
    let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    text.lines()
        .filter_map(|l| l.trim().strip_prefix("channel"))
        .filter_map(|rest| rest.trim_start().strip_prefix('='))
        .map(|v| v.trim().trim_matches('"').to_string())
        .next()
        .ok_or_else(|| format!("{}: no channel", path.display()))
}
