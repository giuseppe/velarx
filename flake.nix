# SPDX-License-Identifier: Apache-2.0
{
  description = "Velarx development environment";

  inputs = {
    flake-utils.url = "github:numtide/flake-utils";
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    treefmt-nix = {
      url = "github:numtide/treefmt-nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    passt-src = {
      url = "git+https://passt.top/passt";
      flake = false;
    };
  };

  outputs =
    {
      flake-utils,
      nixpkgs,
      treefmt-nix,
      rust-overlay,
      passt-src,
      ...
    }:
    flake-utils.lib.eachSystem [ "x86_64-linux" "aarch64-linux" ] (
      system:
      let
        pkgs = import nixpkgs {
          inherit system;
          overlays = [ (import rust-overlay) ];
        };
        # Upstream names a release by its date and commit
        # (`2026_10_02.cba3570`), which `pasta --version` prints and velarx
        # compares with the release it needs.
        passtVersion =
          let
            d = passt-src.lastModifiedDate;
          in
          "${builtins.substring 0 4 d}_${builtins.substring 4 2 d}_${builtins.substring 6 2 d}.${passt-src.shortRev}";
        passt = pkgs.passt.overrideAttrs (_: {
          version = passtVersion;
          src = passt-src;
        });
        rustToolchain = pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml;
        # varlinkctl alone: all of systemd would put its other tools
        # (systemctl, systemd-run) before those of the running systemd.
        varlinkctl = pkgs.runCommand "varlinkctl" { } ''
          mkdir -p $out/bin
          ln -s ${pkgs.systemd}/bin/varlinkctl $out/bin/varlinkctl
        '';
        treefmtEval = treefmt-nix.lib.evalModule pkgs {
          projectRootFile = "flake.nix";
          programs.nixfmt.enable = true;
        };
      in
      {
        packages = {
          inherit passt;
        };

        devShells.default = pkgs.mkShell {
          packages = [
            rustToolchain
            passt
          ]
          ++ (with pkgs; [
            zstd
            openssl
            pkg-config
            sqlite
            protobuf
            crun
            varlinkctl
            bats
            xz
            bzip2
            git
            bc
            # `registry`: the registries of the end to end tests
            # (tools/test-registries)
            distribution
          ]);
          # newuidmap and newgidmap work only with privileges (setuid root or
          # file capabilities), which nothing of the Nix store has: they are
          # the system's, never the shell's.
          # The temporary files of the tests on tmpfs: some make thousands
          # of files durable, which takes minutes where fsync reaches a disk.
          shellHook = ''
            if [ -n "''${VELARX_TMPDIR:-}" ]; then
              TMPDIR="$VELARX_TMPDIR"
              mkdir -p -m 700 "$TMPDIR"
            else
              TMPDIR=$(mktemp -d "/dev/shm/velarx-$(id -u).XXXXXXXX") || exit 1
              # (the tests run programs they write: not on a noexec mount)
              printf '#!/bin/sh\n' >"$TMPDIR/exec" && chmod +x "$TMPDIR/exec"
              if "$TMPDIR/exec" 2>/dev/null; then
                rm "$TMPDIR/exec"
              else
                rm -rf "$TMPDIR"
                TMPDIR=$(mktemp -d -p /tmp "velarx-$(id -u).XXXXXXXX") || exit 1
              fi
            fi
            export TMPDIR
            for tool in newuidmap newgidmap; do
              case $(readlink -f "$(command -v "$tool")" 2>/dev/null) in
                "" | /nix/store/*)
                  echo "velarx: no $tool of the system on PATH: rootless containers map only your own id" >&2
                  ;;
              esac
            done
          '';
        };

        formatter = treefmtEval.config.build.wrapper;
      }
    );
}
