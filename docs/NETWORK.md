<!-- SPDX-License-Identifier: Apache-2.0 -->
# Networks

How Velarx gives containers their networks, and the interface of a network
driver, in the process or served on a socket.

## Overview

The engine decides and a network driver does.  The engine keeps the
networks (rows of its database: a name, a driver, options), gives the
addresses of the bridge and macvlan networks, reserves the published host
ports, owns the names and aliases, writes `/etc/resolv.conf` and
`/etc/hosts`, makes the network namespace of a container and refuses what a
driver cannot do.  A driver makes an attachment (a container on a network,
as the engine decided it) in that namespace and undoes it.  A driver never
reads the database and asks the engine nothing: what it needs is in the
attachment.

| Kind | Chosen by | A network row | Ports | Names |
|---|---|---|---|---|
| bridge | the default as root, `bridge`, a network by name | yes | nftables DNAT; rootless a relay | the DNS server of the bridges |
| macvlan | a network created with `--driver macvlan` | yes | none | none |
| pasta | the default rootless, `pasta[:OPTIONS]` | no | pasta's own | pasta's forwarder |
| CNI | `cni:NAME` (CRI pods) | no | the plugins | the plugins |
| a driver on a socket | a network created with `--driver NAME` (`[[network.driver]]`) | yes | when it has the word `ports` | its own |
| host, none, `container:`, `ns:` | the mode | host and none | - | - |

The rootless engine keeps its bridges in a network namespace of its own,
held by `velarx netns-holder` and connected to the host by pasta; that
namespace is the bridge driver's.  Which network namespace a container, a
pod or the bridges have, and which processes hold it, is recorded in the run
directory (`STATE_DIR/ns/namespaces`, docs/USERNS.md), not in the database.

## The driver interface

`NetDriver` (`crates/netkernel/src/driver.rs`) is blocking and reads no
database:

| Call | Meaning |
|---|---|
| `words` | what the driver does beyond attach and detach (below) |
| `attach(netns, attachment)` | make the attachment in the network namespace; what was done is undone on failure |
| `begin_detach(netns, attachment, fate)` | the first half of a detach: what a thread that Landlock confines may not do (run a program, read the `/proc` of a process outside its domain); it returns the rest, which runs after |

The detach of an attachment is best effort and repeatable: the engine and
the monitor of the container may both make it, and the namespace may be gone
(`netns` is then none).  `fate` says whether the namespace stays (a network
connected to a running container) or is released with the container, whose
interfaces the kernel then takes down.

An attachment carries the container, its name and aliases, the interface
in the container, the addresses and the MAC address the engine gave (none
for a driver that gives its own), the ports published through it, and
whether the network is the way out of the container.  The options of a
mechanism (pasta's, the CNI network and what its plugins are told) are typed
by its driver and opaque to the engine.

### Words

| Word | With it | Without it |
|---|---|---|
| `ports` | the published ports go to the attachment, which publishes them | a `-p` on that network is refused, naming it |
| `shareable` | an attachment can stay in a pooled namespace for the next container (`io.velarx.shareableNetworkNamespace`) | such a container is refused on that network |
| `live` | a container that was created is attached and detached (`network connect`, `network disconnect`) | refused, naming the network |
| `ipam` | it attaches with the addresses (`ip` and, on a dual-stack network, `ip6`), the MAC address and the interface name the attachment carries, and a network of it may have a subnet (the engine gives the addresses) | `network create --subnet` is refused, and a request for an address or a MAC address is its error |

A refusal answers an explicit request only.

### The release by the monitor

The monitor of a container releases its network when it ends, with no
engine alive: the engine builds the release once (`Detach` of
`crates/netdetach/src/teardown.rs`, the drivers' options among it) and the
plan of the monitor carries it.  The monitor runs the first halves before it
confines itself and the rests after; the engine runs both halves in a row
when no monitor is there.

## A driver on a socket

A driver can be a process of its own that serves the varlink interface
`org.velarx.Network` on a unix socket (`interfaces/org.velarx.Network.varlink`).
The configuration names it:

```toml
[[network.driver]]
name = "overlay"
socket = "/run/velarx/services/p2p-network.sock"
```

The name is none of the engine's drivers (bridge, macvlan, host, none, pasta,
cni).  The driver runs as the user of the engine or as root (the engine
checks the peer of the socket).  A network of it is made with
`velarx network create --driver overlay NET`, and a container joins it by its
name, `--network NET`, alone or with other networks.

Who gives the addresses is decided by the network: one made without a
subnet is addressed by the driver (the attachment has no address, the driver
answers with its own); one made with `--subnet S` (and `--gateway`, the first
address of S by default) is addressed by the engine, from its pool, as a
bridge network is, and only a driver with the word `ipam` is given such a
network (`network create` asks it, and refuses the subnet else).  The engine
gives the next address of the subnet after the last one given, never the
gateway, or the one a container asks for (`--network NET:ip=...`) when it is
free and inside the subnet.  The address goes in the attachment (`ip`), is
kept in the setup of the container for the release by the monitor, and in the
database (`network_attachments`, whose `remote` column names the driver: the
engine reads those rows as the driver's; the bridge setup and the pool leave
them out, and so does the bridge `network disconnect` where it counts the
networks left).  `network rm` of a network in use is refused as for a bridge
network, and `network rm -f` detaches the containers on it (the driver is told
for those that run) and removes their rows.  The subnet is IPv4; it may
not overlap another network's, a bridge network's or another such network's,
and a bridge network made without a subnet does not pick it.

Such a network may be dual-stack, as a bridge network is: with an IPv6
subnet (`--subnet fd00::/64`, and `--gateway`, the first address of it by
default) beside the IPv4 one, or with `--ipv6`, which picks a random unique
local /64.  The engine then gives an IPv6 address too (`ip6` of the
attachment, the `ip6` column of `network_attachments`), the next after the
last one given and never the gateway, or the one a container asks for
(`--network NET:ip6=...` or `--ip6`, `network connect --ip6`) when it is
free and inside the subnet; without an IPv6 subnet that request is refused.
The IPv6 subnet may not overlap another network's, a bridge network's or
another such network's, and a bridge network made without one does not pick
it.  An IPv6 subnet alone gets an IPv4 one picked as a
bridge network's is (a network that is IPv6 only is not made: the engine
addresses both families); `--ipv6` or a gateway without any subnet is
refused, as a network without a subnet is addressed by the driver.  A driver
without the word `ipam` is refused every subnet.  The attachment has no
prefix or gateway field, for IPv6 as for IPv4: the driver applies the `ip`
and `ip6` it is given with the prefix and gateway of its own network.

The columns are those of a database made by this version: a database made
before has no `remote` column and gets none (there is no migration).

For a container that runs, the engine names the interface (the first `ethN`
that none of its networks, the drivers' attachments or the namespace has),
passes it as the `ifname` of the attachment, and keeps it in the setup: the
driver uses that name or fails, and inspect shows it.  For one that is created
on the network the driver names it, unless the container asked for a name.

Every attachment carries what the container asked for it: its names (its
own, the aliases it has on every network and those of that network), and
the `ip`, `mac` and `interface_name` of `--network NET:...`, which the driver
answers or refuses with an error of its own (the overlay gives its own
address and MAC address and refuses a request for others; it names the
interface of a container that exists as asked, and of one made on it `eth0`).

The interface is the trait, made from its types (`crates/netkernel/src/remote.rs`):

| Method | When |
|---|---|
| `GetInfo` | first, on each connection: a client refuses another `proto`; the `capabilities` are the words |
| `Prepare(network, attachment)` | at the creation, before the spec is made: the interfaces of the host the runtime moves into the container, and its name server |
| `Attach(network, attachment)` | once the container runs, after its other networks; the network namespace is the one descriptor of the call (never a pid, which could be reused) |
| `Detach(network, attachment, fate)` | when it ends, or when its creation fails after `Prepare`; the namespace is its descriptor when it is still there; idempotent |

The interfaces `Prepare` gives are checked before they go into the spec of
the container: a name must be one the kernel accepts for an interface (at
most 15 bytes, a letter first, then letters, digits, `-`, `_` and `.`), not
`lo`; an interface of the host that was there before the call (`eth0`, the
one the host goes out by) is not the driver's to give; the name in the
container is not one the engine's own networks of the container have
(`eth0`...), and no name is given twice.  An answer that fails is an error of
the driver, and its networks are detached.

The engine calls them with the same blocking client the monitor of the
container uses (`Remote`), so these networks need no engine service: a
command of its own makes and releases them as the service does.  The first
network of such a driver is the way out of a container on no network of
the engine's, and gets its published ports.

The p2p overlay (`velarx-p2p overlay`) is such a driver, and has the word
`live`.  A container that was created on the network has its veth made in
`Prepare`, before the container exists, and the runtime moves the
container's end in.  For one that exists (`network connect` of a running
container), `Attach` makes the veth then, and the helper (the process that
holds the privileges of the overlay) moves it into the namespace of the
container, by its descriptor: it names it as the attachment asks, else the
first `ethN` the container does not have, gives it its address and routes it.
`Detach` (`network disconnect`) deletes the veth, the container's end with
it.  A container connected so keeps the `resolv.conf` it was made with: the
name server of the overlay is not in it.

The containers outlive the service.  The helper writes on the host's end of
each veth whose container it made the container's id and address, and, once
the container has started, its MAC and its name.  A service that starts
(after a restart, or a crash) waits until the one before it and its helper
have ended, then its helper finds those veths: a pair whose container's end
is still on the host has no container and is deleted; each other is given
back to the service with a packet socket, which serves it again, with its
address (no new container gets it), its DNS and its name, announced to the
peers.  A container that cannot be served again (no memory, no socket)
keeps its address and is not served: `network disconnect` and `connect`,
or its restart, bring it back.  A name that cannot be written on the veth
(it is too long with the rest) is not found again: the container has its
address and its packets, and not its name.

## Conformance

`velarx_netkernel::conformance::check` holds a driver to the contract of
the trait: its words are stable, an attachment is made and undone, a detach
is repeatable, also of an attachment never made and with the namespace gone,
and an attachment can be made again after its detach.  The tests run it on a
driver in the process and on the same driver served on a socket through
`Remote` (`crates/netkernel/src/conformance.rs`), and, as root, on the bridge
driver both ways (`tests/integration/bridge_tests.rs`).

## Between versions

`--network provider:NAME` and `[[network.providers]]` are gone:
a driver on a socket is a `[[network.driver]]` whose networks are rows, and
one that speaks the earlier protocol is refused by its `proto`.
