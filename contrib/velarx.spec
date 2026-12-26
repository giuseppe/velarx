# SPDX-License-Identifier: Apache-2.0
# The Fedora/COPR spec of velarx.  `make srpm` and `make rpm` (tools/rpm)
# make the two sources and build it; docs/PACKAGING.md says how.
#
# It builds from the release tarball that `make dist` makes (git archive of
# the commit, plus a .git-commit file that gives `--version` the commit
# without a git repository) and installs exactly what `make install-files
# PREFIX=/usr` lays out, which splits into the subpackages below (the
# Makefile is the one entry point of the build: it knows the per-binary
# cargo flags, e.g. the thin client is built with -p velarx-bin
# --no-default-features).
#
# The tarball carries no crates.io dependencies: they come vendored in a
# second source (Source1, below), which %%prep makes the crates-io source
# of cargo, so the build runs without a network, as Fedora and COPR
# builders do.
#
# velarx-p2p (libp2p, QUIC) and velarx-cri (gRPC, protoc) are built only
# with `--with p2p` and `--with cri`.

%bcond p2p 0
%bcond cri 0

# What the Makefile installs and lists is decided here, not by the binaries
# that happen to be in the target directory.
%global mkvars API=yes P2P=%{?with_p2p:yes} CRI=%{?with_cri:yes}

# no debuginfo package: the release profile of the workspace strips
%global debug_package %{nil}

# the Rust of the project and of the kernel interfaces it uses: x86_64 only
ExclusiveArch:  x86_64

Name:           velarx
Version:        0.1.0
Release:        1%{?dist}
Summary:        A container engine for Linux that runs OCI images

# The effective license of the package: Apache-2.0 for the project, and the
# licenses of the crates of THIRD-PARTY-LICENSES (a permissive option picked
# for each: MIT, BSD-3-Clause, Zlib, ...).
License:        Apache-2.0 AND BSD-3-Clause AND BSL-1.0 AND MIT AND Unicode-3.0 AND Zlib
URL:            https://github.com/velarx-project/velarx
# The tarball of the release, made with `make dist` on the signed tag and
# attached to it with its SHA256SUMS; the download location is not decided
# yet, so the file name only.
Source0:        %{name}-%{version}.tar.gz
# The crates.io crates of Cargo.lock, made from the tarball above with:
#   tar -xzf velarx-VERSION.tar.gz && cd velarx-VERSION &&
#   cargo vendor --locked --versioned-dirs cargo-vendor > /dev/null &&
#   tar -cJf ../velarx-VERSION-vendor.tar.xz cargo-vendor
# (cargo-vendor/, not vendor/: vendor/ holds the patched crates of the
# [patch.crates-io] of the tree, zlink-core, zlink-macros, zlink-idl and tar.)
# `make srpm` makes both.
Source1:        %{name}-%{version}-vendor.tar.xz

# The workspace needs rust 1.99 (rust-version of Cargo.toml).
BuildRequires:  rust >= 1.99
BuildRequires:  cargo >= 1.99
BuildRequires:  gcc
BuildRequires:  make
# tools/licenses-binary
BuildRequires:  python3
BuildRequires:  pkgconf-pkg-config
BuildRequires:  pkgconfig(libzstd)
# pkgconfig(sqlite3): rusqlite bundles it only without pkg-config; the
# workspace links the system libraries (zstd via the pkg-config feature).
BuildRequires:  pkgconfig(sqlite3)
BuildRequires:  pkgconfig(openssl)
# velarx-cri, and BuildKit's API of velarx-build (for buildx)
BuildRequires:  protobuf-compiler
# The units, the generators and the tmpfiles.d file: the systemd macros
# and the directory macros (%%{_unitdir} and friends).
BuildRequires:  systemd-rpm-macros
%{?systemd_requires}

# What a running velarx wants on the host (README.md, Requirements).
Requires:       crun >= 1.30
Recommends:     passt
# the init of the pause container and of --init
Recommends:     catatonit
# ADD of an xz or bzip2 archive, load and import of one run them
Recommends:     xz
Recommends:     bzip2
# `velarx build` runs velarx-build
Recommends:     %{name}-build%{?_isa} = %{version}-%{release}

%description
Velarx is a container engine for Linux written in Rust.  It runs OCI
containers with an OCI runtime such as crun, as root or rootless, with or
without a long-running daemon.  This package carries the velarx engine and
command line, the velarx-monitor process that owns one container, the
helpers that the engine starts (velarx-registry, velarx-dir), the systemd
units of the engine services, the tmpfiles.d file, the man pages and the
shell completions.

%package client
Summary:        The velarx command line as a thin client of a remote engine

%description client
velarx-client is the velarx command line built without the engine: it
talks to an engine that runs elsewhere (or on this host, from the velarx
package) and needs neither crun nor the engine's storage.

%package kube
Summary:        Kubernetes YAML for velarx: play, down, generate and apply
Requires:       %{name}%{?_isa} = %{version}-%{release}

%description kube
velarx-kube runs, stops, generates and applies Kubernetes YAML (pods,
deployments, volumes) on a velarx engine.  It is a frontend that calls the
engine over varlink and links no engine code.

%package build
Summary:        The builds of images for velarx (velarx build, buildx)
Requires:       %{name}%{?_isa} = %{version}-%{release}

%description build
velarx-build builds images from Containerfiles: `velarx build` runs it,
and its service (velarx-build.socket) builds the images of velarx-api,
velarx-kube and of buildx through velarx-api.  It is a client of the
engine over varlink and links no engine code; the containers of its RUN
steps are the engine's.

%package quadlet
Summary:        Quadlet generators for velarx
Requires:       %{name}%{?_isa} = %{version}-%{release}

%description quadlet
velarx-quadlet turns Quadlet files (.container, .pod, .volume, .network,
.kube, ...) into systemd units that run on velarx, as the system and the
user generators of systemd, and lists, prints, installs and removes the
files.

%package api
Summary:        REST API frontend of velarx
Requires:       %{name}%{?_isa} = %{version}-%{release}

%description api
velarx-api serves the Docker-compatible and libpod-compatible REST API on
a socket, started by its systemd socket unit.  It is a frontend that
decodes HTTP and calls the engine over varlink; it confines itself and has
no access to the storage or the credentials.

%if %{with cri}
%package cri
Summary:        Kubernetes CRI frontend of velarx
Requires:       %{name}%{?_isa} = %{version}-%{release}

%description cri
velarx-cri serves the Kubernetes Container Runtime Interface (gRPC) on a
socket, for a kubelet, on top of a velarx engine.
%endif

%if %{with p2p}
%package p2p
Summary:        Peer-to-peer sharing of image layers for velarx
Requires:       %{name}%{?_isa} = %{version}-%{release}

%description p2p
velarx-p2p shares the layers of the local store with the peers of the
network over QUIC, and fetches the layers a pull needs from them.
%endif

%prep
%autosetup -n %{name}-%{version} -a 1
# the vendored crates replace crates.io (a relative directory of a cargo
# configuration is one of the directory that holds .cargo/)
cat >> .cargo/config.toml << 'EOT'

[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "cargo-vendor"
EOT

%build
# Offline, exactly the versions of the lock file, with the release profile
# of the workspace (fat LTO, opt-level z, stripped).  rpm's %%build exports
# RUSTFLAGS (%%build_rustflags: -Cdebuginfo=2, -Copt-level=3, -Cstrip=none),
# which would override that profile, and full debug info under fat LTO takes
# more than 10 GB of memory to link velarx: unset.
unset RUSTFLAGS
# the binaries are in target/ of the build directory
unset CARGO_TARGET_DIR
export CARGOFLAGS="--locked --offline"
make build-engine build-kube build-build build-quadlet build-client build-api
%if %{with p2p}
make build-p2p
%endif
%if %{with cri}
make build-cri
%endif
# the man pages and the completions (the built velarx writes them)
make man %{mkvars}
# the licenses of the crates that each binary links (cargo metadata, offline)
make licenses-binary %{mkvars}

%install
unset CARGO_TARGET_DIR
# LICENSEDIR empty: %%license below installs the license files
make install-files DESTDIR=%{buildroot} PREFIX=%{_prefix} LICENSEDIR= %{mkvars}
# the generators are links to velarx-quadlet: relative, not absolute
for k in system user; do
    ln -srf %{buildroot}%{_bindir}/velarx-quadlet %{buildroot}%{_prefix}/lib/systemd/$k-generators/velarx-$k-generator
done

%check
unset CARGO_TARGET_DIR
for b in velarx velarx-client velarx-monitor velarx-registry velarx-dir velarx-kube velarx-build velarx-quadlet velarx-api %{?with_p2p:velarx-p2p} %{?with_cri:velarx-cri}; do
    target/release/$b --version
done

# The units are not enabled by the package (no preset file): whoever wants
# the engine as a service enables velarx-engine.socket.  The user units are
# picked up by the users' managers at their next start (the user scriptlets
# only apply the global presets, of which there are none), and the engine is
# never restarted on an upgrade: it may run containers.
%files
%license LICENSE NOTICE
%license THIRD-PARTY-LICENSES/THIRD-PARTY-LICENSES.velarx
%license THIRD-PARTY-LICENSES/THIRD-PARTY-LICENSES.velarx-monitor
%license THIRD-PARTY-LICENSES/THIRD-PARTY-LICENSES.velarx-registry
%license THIRD-PARTY-LICENSES/THIRD-PARTY-LICENSES.velarx-dir
%doc README.md
# rpm 4.20 (Fedora 42 and later) leaves %%{_docdir} unversioned, which is the
# share/doc/velarx of the Makefile's install; config.toml.example is a
# template, not a file the program reads.
%{_docdir}/%{name}/config.toml.example
%{_docdir}/%{name}/cri.toml.example
%{_bindir}/velarx
%{_bindir}/velarx-monitor
%{_bindir}/velarx-registry
%{_bindir}/velarx-dir
%{_unitdir}/velarx-auto-update.service
%{_unitdir}/velarx-auto-update.timer
%{_unitdir}/velarx-engine.service
%{_unitdir}/velarx-engine.socket
%{_unitdir}/velarx-pulls.service
%{_unitdir}/velarx-restart.service
%{_unitdir}/velarx-store.service
%{_unitdir}/velarx-store.socket
%{_userunitdir}/velarx-auto-update.service
%{_userunitdir}/velarx-auto-update.timer
%{_userunitdir}/velarx-engine.service
%{_userunitdir}/velarx-engine.socket
%{_userunitdir}/velarx-pulls.service
%{_userunitdir}/velarx-restart.service
%{_userunitdir}/velarx-store.service
%{_userunitdir}/velarx-store.socket
%{_userunitdir}/velarx-user-wait-network-online.service
%{_tmpfilesdir}/velarx.conf
# made at boot by the tmpfiles.d file (and by %%tmpfiles_create): owned, not shipped
%ghost %dir %attr(0700,root,root) %{_rundir}/velarx
# the pages of the commands of velarx; the thin client has its own copy of
# them (velarx-client-*), kube, build and quadlet theirs
%exclude %{_mandir}/man1/velarx-client*.1*
%exclude %{_mandir}/man1/velarx-kube.1*
%exclude %{_mandir}/man1/velarx-build*.1*
%exclude %{_mandir}/man1/velarx-quadlet.1*
%{_mandir}/man1/velarx*.1*
%{_mandir}/man5/velarx.conf.5*
%{_mandir}/man8/velarx-monitor.8*
%{_datadir}/bash-completion/completions/velarx
%{_datadir}/zsh/site-functions/_velarx
%{_datadir}/fish/vendor_completions.d/velarx.fish

%files client
%license LICENSE NOTICE
%license THIRD-PARTY-LICENSES/THIRD-PARTY-LICENSES.velarx-client
%{_bindir}/velarx-client
%{_mandir}/man1/velarx-client*.1*

%files kube
%license LICENSE NOTICE
%license THIRD-PARTY-LICENSES/THIRD-PARTY-LICENSES.velarx-kube
%{_bindir}/velarx-kube
%{_mandir}/man1/velarx-kube.1*

%files build
%license LICENSE NOTICE
%license THIRD-PARTY-LICENSES/THIRD-PARTY-LICENSES.velarx-build
%{_bindir}/velarx-build
%{_unitdir}/velarx-build.service
%{_unitdir}/velarx-build.socket
%{_userunitdir}/velarx-build.service
%{_userunitdir}/velarx-build.socket
%{_mandir}/man1/velarx-build*.1*

%files quadlet
%license LICENSE NOTICE
%license THIRD-PARTY-LICENSES/THIRD-PARTY-LICENSES.velarx-quadlet
%{_bindir}/velarx-quadlet
%{_systemdgeneratordir}/velarx-system-generator
%{_systemdusergeneratordir}/velarx-user-generator
%{_mandir}/man1/velarx-quadlet.1*

%files api
%license LICENSE NOTICE
%license THIRD-PARTY-LICENSES/THIRD-PARTY-LICENSES.velarx-api
%{_bindir}/velarx-api
%{_unitdir}/velarx-api.service
%{_unitdir}/velarx-api.socket
%{_userunitdir}/velarx-api.service
%{_userunitdir}/velarx-api.socket
%{_mandir}/man8/velarx-api.8*

%if %{with cri}
%files cri
%license LICENSE NOTICE
%license THIRD-PARTY-LICENSES/THIRD-PARTY-LICENSES.velarx-cri
%{_bindir}/velarx-cri
%{_unitdir}/velarx-cri.service
%{_unitdir}/velarx-cri.socket
%{_userunitdir}/velarx-cri.service
%{_userunitdir}/velarx-cri.socket
%endif

%if %{with p2p}
%files p2p
%license LICENSE NOTICE
%license THIRD-PARTY-LICENSES/THIRD-PARTY-LICENSES.velarx-p2p
%{_bindir}/velarx-p2p
%{_unitdir}/velarx-p2p.service
%{_unitdir}/velarx-p2p-overlay.service
%{_userunitdir}/velarx-p2p.service
%{_mandir}/man8/velarx-p2p*.8*
%endif

%post
%systemd_post velarx-auto-update.service velarx-auto-update.timer velarx-engine.service velarx-engine.socket velarx-pulls.service velarx-restart.service velarx-store.service velarx-store.socket
%systemd_user_post velarx-auto-update.service velarx-auto-update.timer velarx-engine.service velarx-engine.socket velarx-pulls.service velarx-restart.service velarx-store.service velarx-store.socket velarx-user-wait-network-online.service
%tmpfiles_create velarx.conf

%preun
%systemd_preun velarx-auto-update.service velarx-auto-update.timer velarx-engine.service velarx-engine.socket velarx-pulls.service velarx-restart.service velarx-store.service velarx-store.socket
%systemd_user_preun velarx-auto-update.service velarx-auto-update.timer velarx-engine.service velarx-engine.socket velarx-pulls.service velarx-restart.service velarx-store.service velarx-store.socket velarx-user-wait-network-online.service

%post api
%systemd_post velarx-api.service velarx-api.socket
%systemd_user_post velarx-api.service velarx-api.socket

%preun api
%systemd_preun velarx-api.service velarx-api.socket
%systemd_user_preun velarx-api.service velarx-api.socket

%if %{with cri}
%post cri
%systemd_post velarx-cri.service velarx-cri.socket
%systemd_user_post velarx-cri.service velarx-cri.socket

%preun cri
%systemd_preun velarx-cri.service velarx-cri.socket
%systemd_user_preun velarx-cri.service velarx-cri.socket
%endif

%if %{with p2p}
%post p2p
%systemd_post velarx-p2p.service velarx-p2p-overlay.service
%systemd_user_post velarx-p2p.service

%preun p2p
%systemd_preun velarx-p2p.service velarx-p2p-overlay.service
%systemd_user_preun velarx-p2p.service
%endif

%changelog
* Tue Nov 03 2026 Giuseppe Scrivano <giuseppe@scrivano.org> - 0.1.0-1
- First spec: builds the release tarball of make dist
