<!-- SPDX-License-Identifier: Apache-2.0 -->
# Building and installing the RPMs

`contrib/velarx.spec` builds the Fedora and RHEL packages from the tarball of
`make dist` and the vendored crates of `Cargo.lock`, offline.

## Build

```sh
make srpm        # the source RPM of HEAD
make rpm         # the source RPM, then the RPMs (rpmbuild --rebuild)
```

Both run `tools/rpm` in a scratch directory (`RPM_WORKDIR`, default
`/var/tmp/velarx-rpm`, emptied by each run) and print the files they made.
The tree must be clean: what is packaged is what is committed.  The steps:

1. `tools/dist` writes `velarx-VERSION.tar.gz` (Source0, `git archive` of
   HEAD plus a `.git-commit` file that gives `--version` the commit).
2. `cargo vendor` writes the crates.io crates of `Cargo.lock` into
   `velarx-VERSION-vendor.tar.xz` (Source1; it needs the registry index or a
   cache of it, `CARGOFLAGS=--offline` uses the cache).  The patched crates
   of `vendor/` are already in Source0.
3. `rpmbuild -bs`, then, for `make rpm`, `rpmbuild --rebuild`, which runs
   `make build-engine build-kube build-quadlet build-client build-api
   man licenses-binary install-files` offline, with `API=yes` and `P2P` and
   `CRI` set by the spec: what is installed does not depend on stray
   binaries (`--locked --offline`, the vendored crates replacing crates.io
   in `.cargo/config.toml`).

The `Version` of the spec must be the one of `Cargo.toml`; `tools/rpm` fails
when they differ.  Install the build dependencies first
(`dnf builddep contrib/velarx.spec`: rust and cargo 1.99 or later, gcc, make,
python3, pkgconf, and the development packages of zstd, sqlite and openssl).
The compiler goes through the `kache` cache when it is installed, as in every
build of the repository.  The release profile uses fat LTO: linking `velarx`
takes minutes and several GB of memory.

For a clean chroot use mock: `make rpm RPM_BUILDER=mock
MOCK_ROOT=fedora-rawhide-x86_64`.  `RPM_ARGS` passes more arguments to
rpmbuild or mock.

Check the result with `rpmlint -r contrib/velarx.rpmlintrc
/var/tmp/velarx-rpm/rpmbuild/RPMS/*/*.rpm /var/tmp/velarx-rpm/rpmbuild/SRPMS/*.rpm`;
the rpmlintrc filters four things: the spelling of the names of tools
(crun, tmpfiles, varlink, ...), the missing download location of the sources
(not decided yet), the 0700 mode of `/run/velarx` (the runtime directory
of the engine is private to root), and the crypto-policy warning of `velarx-registry` and
`velarx-kube`, whose HTTPS client (reqwest with native-tls) sets its own list
of ciphers instead of following the system's crypto policy.

## The packages

| Package | Carries |
| --- | --- |
| `velarx` (recommends `passt`, `catatonit` for the pause container and `--init`, `xz`, `bzip2`, `velarx-build`) | `velarx`, `velarx-monitor`, `velarx-registry`, `velarx-dir`, the units of the engine, the pulls, the store and the auto-update (system and user), the tmpfiles.d file, `config.toml.example`, the man pages, the completions |
| `velarx-client` | the thin client |
| `velarx-kube` | `velarx-kube` |
| `velarx-build` (recommended by `velarx`) | `velarx-build` (`velarx build`, the builds of `velarx-api` and `velarx-kube`, BuildKit's API for buildx: needs `protobuf-compiler` to build) and its socket and service units |
| `velarx-quadlet` | `velarx-quadlet`, the system and user Quadlet generators (links to it) and its man page |
| `velarx-api` | `velarx-api` and its socket and service units |
| `velarx-cri` | with `--with cri` (`RPM_ARGS="--with cri"`): the CRI frontend, needs `protobuf-compiler` |
| `velarx-p2p` | with `--with p2p`: the peer-to-peer service |

`xz` and `bzip2` are the programs that extract xz and bzip2 archives, in a
confined child: `ADD` of such an archive, and `load`, `import`, `oci-archive:`,
`docker-archive:` and `rootfs:` of such a file.  Without them these fail
with a message that names the package; nothing else needs them (the layers of
an image are never compressed so).

Every package carries `LICENSE`, `NOTICE` and the `THIRD-PARTY-LICENSES` of
its binaries (`%license`).  The package enables no unit: enable what you
want, for example `systemctl enable --now velarx-engine.socket`.  An upgrade
never restarts the engine, which may run containers.

## Install

```sh
sudo dnf install /var/tmp/velarx-rpm/rpmbuild/RPMS/x86_64/velarx-*.rpm
```

To look at a package without installing it: `rpm -qlp FILE.rpm`,
`rpm -qp --scripts FILE.rpm` and `rpm2cpio FILE.rpm | cpio -idm` in a scratch
directory.
