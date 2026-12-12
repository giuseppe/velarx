<!-- SPDX-License-Identifier: Apache-2.0 -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/velarx-dark.svg">
    <img src="docs/velarx.svg" alt="Velarx" width="300">
  </picture>
</p>

# Velarx

Velarx is a container engine for Linux written in Rust, fast and secure,
with a chain of trust. It runs containers as root or rootless.

The name is coined from Latin *velox* ("swift") and *arx* ("citadel",
fortress); it is pronounced VEL-arks.

It is experimental software: nothing is compatible between versions, so after
an upgrade start from an empty store (`/var/lib/velarx`, or
`~/.local/share/velarx` rootless).

* **Chain of trust.** A signature policy (`policy.json`, sigstore or GPG)
  covers the manifest, the manifest's digests cover the configuration and
  the layers, and every file is checked against its digest and stored by its
  fs-verity digest. Where the file system has fs-verity, the kernel checks
  the files on every read and each start checks the layer images against the
  manifest.
* **Lazy pulls.** `--lazy[=POLICY]` fetches only the table of contents of a
  zstd:chunked image; the files are fetched when a container reads them:
  `progressive` (what `--lazy` alone means) goes on with the rest in the
  background, `on-demand` fetches nothing else, `full` is the whole image
  (the default).
* **Peer-to-peer layer sharing.** The optional `velarx-p2p` service lets nodes
  pull layers from each other before asking the registry; what a peer sends
  is checked like what a registry sends.
* **Confinement.** The helpers that parse what the network sends (pull
  workers, fetchers) run under Landlock and seccomp.
* **No daemon needed.** `velarx` runs each command in its own process;
  `velarx varlink` is an optional engine service.
* **Interfaces.** A REST API for existing podman and Docker clients
  (`velarx-api`), a Kubernetes CRI server (`velarx-cri`) and `play`, `down`,
  `generate` and `apply` of Kubernetes YAML (`velarx-kube`).

## Quick start

```sh
velarx image pull docker.io/library/alpine:latest
velarx run --rm alpine echo hello
velarx container create --name box alpine sleep 3600
velarx container start box
velarx container exec -it box sh
```

Pull and run an image lazily. It must be zstd:chunked with the fs-verity
digest of every file, as `velarx image push --compression-format zstd:chunked`
writes it (a zstd:chunked layer is only ever pulled through its table of
contents, lazily or not, and one that cannot be is refused). The layers velarx
writes also carry that table in a binary form, with the digests of the
algorithm of the image (`--digest sha512` makes them sha512), which velarx
pulls them by; other tools read the JSON table and ignore it:

```sh
velarx image pull --lazy registry.example/app:chunked
velarx run --lazy registry.example/app:chunked
velarx image list --lazy
```

`--lazy=full` is the default (the whole image), `--lazy=on-demand` fetches
only the files a container reads and never completes the image in the
background (see [docs/STORAGE.md](docs/STORAGE.md)).

`image list --lazy` lists the images still being pulled too, with a `LAZY`
column (`{{.Lazy}}` of `--format`, the filter `lazy=true` lists those
alone).

A registry that does not serve range requests gives the blob whole, and the
files are still those of the table. If a layer does not qualify, the pull
fails and says which layer and why.

Serve the REST API:

```sh
velarx-api &
```

With systemd, `systemctl --user enable --now velarx-engine.socket
velarx-api.socket` starts the engine and the API on the first request.
`velarx --help` lists the commands; the man pages are made by `make man`.

### Quadlet units

The Quadlet files (`.container`, `.volume`, `.network`, `.pod`, `.build`,
`.kube`, `.image`, `.artifact`) are read from velarx's own directories:
`/etc/velarx/systemd` for system units and `~/.config/velarx/systemd`
(`$XDG_CONFIG_HOME/velarx/systemd`) for user units. `systemctl [--user]
daemon-reload` makes the units, which run velarx. The translation is done
by podman's `/usr/libexec/podman/quadlet` (podman's generator
is needed, and the RPM package velarx-quadlet requires podman: without it
no unit is made); no podman
storage, configuration or service is used. `velarx-quadlet` is the
generator and manages the files:

```sh
velarx-quadlet install web.container
velarx-quadlet list
velarx-quadlet print web.container
velarx-quadlet rm web.container
```

`install` runs the generator on the result and undoes the copy when it
finds an error; `rm` refuses a file whose unit is active unless `--force`
stops it. To move existing files over, move them and reload; do not copy
them, or both generators write the same unit:

```sh
mv /etc/containers/systemd/web.container /etc/velarx/systemd/
systemctl daemon-reload
```

## Building and installing

You need Rust 1.99 (pinned in `rust-toolchain.toml`; use rustup where the
distribution has an older one), `pkg-config`, `python3` (for
`make licenses-binary`), and the development packages of sqlite, zstd and
openssl, plus `protoc` for `velarx-cri`. On Fedora:

```sh
sudo dnf install git make gcc python3 pkgconf-pkg-config sqlite-devel \
    libzstd-devel openssl-devel protobuf-compiler rust cargo
make
make man licenses-binary
sudo make install-files PREFIX=/usr
```

`make help` lists the targets. `make` builds every program (`velarx-cri`
only when `protoc` is installed):

| Binary | Role |
| --- | --- |
| `velarx` | the engine and the command line; `velarx varlink` is the engine service |
| `velarx-client` | the command line as a thin client of the engine service |
| `velarx-monitor` | the process that owns one container |
| `velarx-registry` | the confined process that talks to registries, started by the engine |
| `velarx-dir` | the confined helper for directory content sources and path or archive pulls and pushes, started by the engine |
| `velarx-api` | the REST API as a frontend of the engine |
| `velarx-p2p` | the peer-to-peer service |
| `velarx-kube` | `play`, `down`, `generate` and `apply` of Kubernetes YAML; `peers`, the nodes of a cluster as the peers of `velarx-p2p` |
| `velarx-quadlet` | the Quadlet generator, and `list`, `print`, `rm` and `install` of the Quadlet files |
| `velarx-cri` | the Kubernetes CRI server |

## Requirements

* Linux on x86_64 with cgroup v2, EROFS, overlayfs and Landlock. The tests
  run on Fedora 44; other distributions are untested and aarch64 is
  unsupported.
* Linux 6.12 or later: Landlock ABI 6 (the scopes of signals and abstract
  sockets) for every confined process, and what earlier releases added:
  statmount and listmount (6.8), the overlay's `lowerdir+` and `datadir+`
  (6.8) and `verity=` (6.6).  EROFS images mounted from files (6.12) are
  used where the kernel has them; elsewhere the image server serves the
  layers.
* Rootless containers: Linux 6.16 or later (data-only layers in the overlay
  of a user namespace).
* Linux 7.1 or later (Landlock ABI 9) to confine the connections to UNIX
  sockets by path; earlier kernels run without that rule
  ([docs/THREAT-MODEL.md](docs/THREAT-MODEL.md)).
* glibc 2.36 or later: the binaries are linked with packed relative
  relocations (`DT_RELR`).
* crun 1.30 or later on `PATH`.
* `catatonit` for the init of the pause container and of `--init` (the RPM
  recommends it).
* Rootless: `pasta` 2026_10_02 or later (package `passt`), `newuidmap` and
  `newgidmap` with sub ids, and `/dev/fuse`.
* systemd is optional; without it standalone commands run containers without
  scopes and refuse resource limits (as root, `velarx varlink` still manages
  cgroups and limits through cgroupfs).
* Checkpoint and restore: CRIU 4.3 or later (the version tested).
* Optional: a file system with fs-verity (ext4, btrfs, f2fs).

Velarx reads its own configuration only: `config.toml`
([config.toml.example](config.toml.example)) and, in the formats of
containers-policy.json(5) and containers-registries.conf(5), `policy.json`
and `registries.conf` in `/etc/velarx` or `~/.config/velarx`.
It never reads `/etc/containers`. Without a `policy.json` every image is
accepted and no signature is verified.

`registries.conf` differs from containers-registries.conf(5) where the
reading of it was a risk.  A prefix ends at a component: `example.com` does
not govern `example.com:5000` (a prefix that names the port does).  A
mirror is insecure by its own entry only; it may reach private addresses
(`allow-private-addresses`; [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) lists
the addresses, and what the check does not cover) if the block of its own
location says so,
or the block that lists it, and the block of a registry that does not
list it gives it nothing.  A mirror for digests only is asked by the digest, never
by a tag, and bytes that do not match it skip that mirror only.  A mirror
that a block of its own location blocks is not used.  A `location` without
a path, for the name that is the prefix, is an error.  The credentials of
`--creds` go to the endpoints on the host that was named, not to a mirror
on another host nor to its token endpoint, nor to a registry that a
`location` moved to another host: those have what is stored for their own
host.

## Peer-to-peer

As root: create a swarm key once, copy it to every node, add the service as
a content source of `/etc/velarx/config.toml` with its settings
([config.toml.example](config.toml.example) has every setting) and start the
service, or enable `velarx-p2p.service`:

```sh
velarx-p2p generate-key /etc/velarx/swarm.key
```

```toml
[[sources.external]]
name = "p2p"
socket = "/run/velarx/services/p2p-fetcher.sock"

[sources.external.settings]     # read by velarx-p2p, not by the engine
private_key_path = "/etc/velarx/swarm.key"
listen_addresses = ["/ip4/<lan-ip>/tcp/4001"]   # the default is the loopback
bootstrap_peers = ["/ip4/<peer-ip>/tcp/4001"]

[pull]
sources = ["p2p", "registry"]
```

`velarx-p2p` reads the settings of the source named `p2p` (`--source` names
another).  A bootstrap peer may be named with its id too (`/p2p/<peer-id>` at
the end); without it any node of the swarm at that address is taken.  The id
of a node stays the same across restarts (`identity_path`).

```sh
velarx-p2p &
velarx-p2p status
```

The data goes over QUIC on the UDP port of the same number: open TCP and
UDP 4001 between the nodes.

What discovers the nodes of a cluster adds and removes bootstrap peers while
the service runs, with `org.velarx.Peers` on `p2p-peers.sock` next to the
control socket.  An added peer is dialed again like the others while the node
has fewer than `min_peers` peers, is forgotten when the service stops, and is
not exempt from the dial filter (`dial_allow`):

```sh
varlinkctl call unix:/run/velarx/services/p2p-peers.sock \
    org.velarx.Peers.AddPeer '{"address": "/ip4/192.0.2.7/tcp/4001"}'
```

The sources are asked in the order written (the default is
`["registry"]`): with `["p2p"]` alone the registry is never asked, and
images are pulled by digest only, unless `names = ["p2p"]` says that the
peers resolve a tag too: from the newest signature they have for `NAME:TAG`
that the node's `policy.json` accepts (the nodes that hold the image set
`serve_names = true`), see
[docs/SIGNING.md](docs/SIGNING.md#a-tag-among-peers-with-no-registry).

Nothing listens on the network until you set `listen_addresses`. See
[docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) for what a member of a swarm can
do.

## Documentation

* `interfaces/*.varlink`: the varlink interfaces.
* [docs/STORAGE.md](docs/STORAGE.md): the store and its guarantees.
* [docs/NETWORK.md](docs/NETWORK.md): the networks and the network drivers.
* [docs/SIGNING.md](docs/SIGNING.md): signed images.
* [docs/USERNS.md](docs/USERNS.md): user namespaces and id mappings.
* [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md): what is protected and from whom.
* [docs/CRI.md](docs/CRI.md): the CRI server.
* [docs/PACKAGING.md](docs/PACKAGING.md): building and installing the RPMs.

## License

Velarx is licensed under the [Apache License, version 2.0](LICENSE).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to build, test and send a
change. Contributions are accepted under the license above with the
[Developer Certificate of Origin](https://developercertificate.org/): sign
your commits with `git commit -s`.
