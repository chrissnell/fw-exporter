{
  description = "Prometheus and IPFIX exporter for a Linux nftables firewall";

  inputs = {
    # Same channel as nextgen-firewall, which deploys this.
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";
    crane.url = "github:ipetkov/crane";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      crane,
      rust-overlay,
    }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];

      perSystem =
        system:
        let
          pkgs = import nixpkgs {
            inherit system;
            overlays = [ rust-overlay.overlays.default ];
          };

          # Userspace: nixpkgs' stable rustc and cargo.
          craneLib = crane.mkLib pkgs;

          # BPF: the nightly pinned in fw-exporter-ebpf/rust-toolchain.toml. Its
          # LLVM major must equal the one pkgs.bpf-linker is linked against.
          nightly = pkgs.rust-bin.fromRustupToolchainFile ./fw-exporter-ebpf/rust-toolchain.toml;
          craneNightly = craneLib.overrideToolchain (_: nightly);

          # Cargo and Rust sources, plus binary test fixtures.
          src = pkgs.lib.cleanSourceWith {
            src = ./.;
            name = "source";
            filter =
              path: type:
              craneLib.filterCargoSources path type || pkgs.lib.hasInfix "/tests/fixtures/" path;
          };

          ebpf = craneNightly.mkCargoDerivation {
            pname = "fw-exporter-ebpf";
            version = "0.1.0";
            inherit src;
            cargoArtifacts = null;
            # -Z build-std=core resolves rust-src's own lockfile, so its
            # crates are vendored alongside the program's.
            cargoVendorDir = craneNightly.vendorMultipleCargoDeps {
              inherit (craneNightly.findCargoFiles src) cargoConfigs;
              cargoLockList = [
                ./fw-exporter-ebpf/Cargo.lock
                "${nightly.passthru.availableComponents.rust-src}/lib/rustlib/src/rust/library/Cargo.lock"
              ];
            };
            nativeBuildInputs = [ pkgs.bpf-linker ];
            # Target, build-std and --btf come from fw-exporter-ebpf/.cargo/config.toml.
            buildPhaseCargoCommand = ''
              cd fw-exporter-ebpf
              cargo build --release --locked
            '';
            installPhaseCommand = ''
              install -Dm444 target/bpfel-unknown-none/release/fw-exporter-ebpf $out/fw-exporter-ebpf.o
            '';
            doCheck = false;
            doInstallCargoArtifacts = false;
            dontFixup = true;
          };

          commonArgs = {
            inherit src;
            pname = "fw-exporter";
            strictDeps = true;
            cargoExtraArgs = "--locked --package fw-exporter";
          };

          cargoArtifacts = craneLib.buildDepsOnly commonArgs;

          fw-exporter = craneLib.buildPackage (
            commonArgs
            // {
              inherit cargoArtifacts;
              # fw-exporter/build.rs copies this into OUT_DIR for include_bytes_aligned!.
              FW_EXPORTER_EBPF_OBJ = "${ebpf}/fw-exporter-ebpf.o";
              postBuild = ''
                staged=$(find target -path '*/out/fw-exporter-ebpf.o')
                [ -n "$staged" ] || { echo "build.rs did not stage the BPF object" >&2; exit 1; }
                for f in $staged; do cmp "$f" "$FW_EXPORTER_EBPF_OBJ"; done
              '';
              meta.mainProgram = "fw-exporter";
            }
          );
        in
        {
          packages = {
            inherit ebpf fw-exporter;
            default = fw-exporter;
          };

          devShells.default = pkgs.mkShell {
            packages = [
              pkgs.cargo
              pkgs.rustc
              pkgs.clippy
              pkgs.rustfmt
              pkgs.bpf-linker
            ];
            # Used by `cargo xtask build-ebpf` in place of rustup.
            FW_EXPORTER_EBPF_CARGO = "${nightly}/bin/cargo";
          };
        };

      outputs = nixpkgs.lib.genAttrs systems perSystem;
    in
    {
      packages = nixpkgs.lib.mapAttrs (_: o: o.packages) outputs;
      devShells = nixpkgs.lib.mapAttrs (_: o: o.devShells) outputs;
    };
}
