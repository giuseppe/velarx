<!-- SPDX-License-Identifier: Apache-2.0 -->
# Storage

How Velarx stores images, its security properties and limits, and the
interface of the storage driver.

## Overview

The composefs driver keeps what it stores in one directory of its own,
`<store>/composefs/`, which nothing else opens (a store without it is not a
composefs store).  The files of all the layers of all the images live in
`<store>/composefs/objects`, each regular file once, named by its
**fs-verity digest** (`objects/ab/cdef...`): SHA-256 (SHA-512 for an
image made with `--digest sha512`) over blocks of 4096 bytes, no salt. Layers are
tables of contents (TOC), not trees of files: the database
(`<store>/db.sqlite`) keeps a small row for each layer, and its TOC and
tar-split are two files of a directory of the layer, `<store>/layers/<name>/`
(`toc-<hex>.zst`, and `tarsplit-<hex>.zst` for a layer that is not canonical,
`<hex>` the digest of the file). A file is written before the row that names
it, and is never replaced by other bytes, since its name is its digest (a
layer pulled again with other bytes has the new file beside the old one, which
goes with the layer). The row has their digests, and a file is hashed against
its digest whenever it is read: a file that is not the one its row names is
refused. The table file of a layer pulled by its table (key `toc:`) is the
table as the registry sent it, which is what the store service gives; that of
any other layer is the zstd of the JSON of its TOC. A layer marked incomplete
has a row that says it has no tar-split, and the next pull of it makes it
complete.

A root file system is an EROFS image of metadata (`<store>/composefs/`, the
images of the layers, their indexes and the startup profiles of the images
beside `objects`) whose regular files point to objects; the kernel
(overlayfs with data-only layers) or a FUSE file system ("Who serves the FUSE
file systems") puts the objects behind it.
Per-file work (hashing, fs-verity, the EROFS images) is done when the pull
ends, so that running an image costs the same however big it is. A lazy pull
(zstd:chunked) fetches only the TOC to start a container; files come on
demand. It is transient until it is complete: nothing of its staging is made
durable and a reboot discards it; its completion makes the layers and the
image durable before they are named in the store. The policy of a lazy pull
is `--lazy[=POLICY]` (`NAME[:KEY=VALUE,...]`; none of the policies has an
option yet, and a new policy or option does not need a new flag): `full` (the
default without the flag) fetches the whole image; `progressive` (what `--lazy`
alone means) fetches the files a container reads and the engine service
fetches the rest in the background (`[pull] lazy_completers` and the other
`lazy_` settings); `on-demand` fetches the files a container reads and nothing else: a
miss fetches the missed file alone (no start set, no program or libraries
ahead of the start, no startup profile, no files that follow it in its
directory: `[pull] lazy_window_files` does not apply to a layer that only
on-demand pulls name): no completer ever takes it, for a large
image of which a few files are read and that nothing needs afterwards.  An
`on-demand` pull is a pull in progress that is never complete: `image pulls`
lists it as `on-demand` (and `image list` with the `LAZY` column `yes`, for
as long as it stays), the engine service neither queues nor resumes it, and
`velarx system check` has nothing to say of it (it is not stalled).  The fetchers
of the pull (`[pull] sources`, the registry) must stay reachable for the life
of the image: a read of a file that cannot be fetched fails with an I/O error
in the container, as for any lazy pull.  `image rm` cancels it as any pull in
progress, and the staging goes with the image; `system prune` does not remove it;
like every lazy pull it does not survive a reboot.  The policy belongs to the pull, and
the first pull of an image sets it: a lazy pull of the same image with another
policy joins the pull in progress as it is (its policy wins, and the command
says nothing), a pull without `--lazy` or with `--lazy=full`, `image complete`
and a `run` or `create` without `--lazy` or with `--lazy=full` fetch every
missing file and make it an ordinary image, which leaves the staging.  A
container never changes the policy: `run --lazy`, `--lazy=progressive` and
`--lazy=on-demand` run on the pull as it is (a policy other than the pull's
is not an error, the engine logs it at info and the pull's wins), so an
on-demand pull stays on-demand and a progressive one is still completed in
the background.  A command that completes an on-demand pull (`full`, `image
complete`) opens it: if that command dies the service goes on completing it
as a progressive pull.  The credentials of a pull from a private registry
(`--creds`, `--cert-dir`, an auth file) are kept in the memory of the engine
service, for the reads of its containers as for a completion, and never
written to a disk.  For a restart they are kept, all of them in one sealed
memory file, in the file descriptor store of the service manager (systemd's
`FDSTORE=1`, named `velarx-lazy-access.N`; the units have
`FileDescriptorStoreMax` and `FileDescriptorStorePreserve=yes`, so that a
stop or an idle exit keeps them too, until `systemctl clean
--what=fdstore velarx-engine`), which hands it to the next engine, and a
reload (`SIGHUP`) passes it on itself; they go from it with the last lazy
pull of their repository.  An engine with no service manager (no
`NOTIFY_SOCKET`, one a command started) or a unit without a store loses them
when it stops, and an on-demand image of such a registry reads no more file
it lacks until a lazy pull of it (`image pull --lazy=on-demand --creds ...`)
or `image complete --creds` brings them again.  What is kept is what was
given: a user and password get a new token whenever the registry asks, a
bearer token (`registrytoken`) that expired is refused, and a refresh token
(`identitytoken`) lasts as long as the registry honours it.  The service keeps them by repository and `--creds` and
`--cert-dir` are used only for the repository the command names, never for
another, the same registry's included: a layer that two pulls share is fetched
from the repository of the last one, so a command about the other may be
asked for credentials until it names that one.  The entries of an auth file
are used by their keys, and those of an earlier command are kept for the ones
its keys do not name (an earlier `host/repository` still beats a later
`host`).  `image complete` by the id of a pull known under several
repositories refuses `--creds` and `--cert-dir`.  The containers of one
pull share its staging: a file is fetched once.  A container that
completes the pull (`full`) does not break the others on it: they go on,
and read from the store when it is complete.
`image list --filter lazy` and
the `LAZY` column say whether the image is still a pull in progress, not
which policy it has.  Which to
use: `full` when the image is used whole or lasts; `progressive` to start a
container at once on an image that will be used whole, which the service then
makes an ordinary image; `on-demand` for a large image of which a few files
are read, that is not needed afterwards, and whose registry stays there while
it runs.
Names appear only for whole, checked files and the database is written
after the names are durable: the files of a layer are written with the images
of the layers, before the barrier of the store that makes them durable, and the
row that names the layer comes after it. The collection removes the directory
of a layer with its row, and the directories no row names (a pull that wrote
its files and did not commit) and the temporary files of a writer that died,
which the start of the daemon, the first start of a boot and the storage
service at its start remove too, when no pull holds the store.

What a pull, a commit or a build in progress uses is told by a hold: a
directory `staging/pull-<id>` or `staging/build-<id>` that is live while a
process has an `flock` on it (the owner takes it shared and keeps it, so the
kernel lets it go when the process ends however it ends; whoever judges or
removes a hold tries to take it exclusive without waiting, and a failed try
counts as live). A hold is made under a temporary name, locked, and renamed,
so no directory of that name is ever seen unlocked while its owner lives. The last user to let go does it under a gate (a lock on `staging` itself that a look takes shared): it renames the hold away and removes it after the gate is free, so a look never sees the instant between the unlock and the removal and never waits for a tree. The
file `pins` in it lists the layers and images the owner uses (`layer KEY`,
`image ID`); the pins of a hold nobody holds count for nothing. The
collection and `system check` ask the directory, so several commands on one
store with no service need nothing else, and a hold left by a process that
died is reported by `system check` as `stale_staging` and removed by
`--repair` and by the next collection.

The EROFS image of a layer is made from its table of contents alone (and,
for a layer that holds small files, those files: see "Files inside the
image"), so it is the same file in every image that has the layer, whatever is
below it.
The root of a layer is its `./` entry, or a plain directory (0755, owned by
root, no time, no attributes) when it has none, and so is a directory it has
entries in but does not list: its attributes replace those of the directory
below, whose entries stay, in every view of the image (the overlay,
`build`, `commit --squash`, `cp`). A hard link names a file of its own
layer. An opaque marker (`.wh..wh..opq`) in the root of a layer hides
nothing, as in the kernel's overlay, whose root is the merge of the roots of
all its layers.

A named volume is a directory `volumes/NAME` (0700) next to the store, holding
`_data` (the volume's files) and `volume.json` (its labels, options, creation
time and state). The directory is the volume; its database row is a copy.
`system check` holds `volumes.lock` exclusive and reports what a change that
died leaves: a directory without a row or a row without a directory, a row or
a `volume.json` that differs or is missing, the shell of a removal or of a
create, a mode other than 0700, and anything else under `volumes`.
`--repair` makes the rows and files say what the directories say and removes
only shells, with `unlink` and `rmdir`: it never deletes data, and what is
not a volume is left untouched.

## The `[[store]]` table

A store is a `[[store]]` of the configuration; with none, it is one composefs
store at `[storage] root`.

    [[store]]
    name = "local"
    kind = "composefs"            # or "command", "socket": a store in another process
    path = "/mnt/fast/velarx"     # the store directory; default: [storage] root
    mode = "rw"                   # rw (the default) or ro
    options = {}                  # what only the kind knows, which it checks
    additional = ["/mnt/images/store"]   # read-only roots, see below

`kind` names the storage driver; any other value is an error that names the
kinds there are.  The engine writes to one `rw` store at most; with none, it
writes to the composefs store at `[storage] root`.  A `ro` store needs a
`path`, the root of another velarx, and is used as an additional store, as the
roots of `additional` are.  `path` is the store directory, `[storage] root`
the engine's root (see below): only a store whose `path` is its root can be
the additional store of another velarx, which reads the database there.
`options` is what only the kind knows, and the kind checks it: a composefs
store has `inline_threshold` (below), and any other name or a value it does
not take is an error that names the driver and the option.  The settings
that are not the store's (`fsverity`, ...) are in `[storage]`.
`--storage-opt NAME=VALUE` (repeatable, the last one of a name wins) is a
global option that sets options for one command, over those of the `rw`
store (or of the composefs store at `[storage] root` when none is
configured).  It is the command's own engine that takes them: with
`--socket`, `--remote`, `--url` or `VELARX_HOST` it is refused, and so is a
lazy pull, which the engine service of the store makes with the options of
the configuration.
`--storage-driver` and `VELARX_STORAGE_DRIVER` can name only the kind of the
store.

A store can be a process of its own that serves `org.velarx.Storage`
(`interfaces/org.velarx.Storage.varlink`, the two driver traits below as
varlink; `velarx_graph::varlink::serve` serves a driver of Rust):

    [[store]]
    name = "mine"
    kind = "command"
    command = ["/usr/libexec/my-store", "--root", "/srv/store"]

    [[store]]
    name = "shared"
    kind = "socket"
    socket = "/run/my-store.sock"

A `command` store is started by each engine process, with the connection as
its descriptor 3, nothing added to its arguments and an empty environment;
it serves the connections the engine asks for on it and ends when they all
closed.  A `socket` store runs as a service of the same user or root.  At the
start the engine asks the store who it is: one that speaks another version of
the interface is refused, naming both versions, and the options the store
cannot do are refused up front as for any driver.  Such a store has no lazy
layers, and its mounts have at most 240 layers (their descriptors are in one
message).  It is the store the engine writes to: it takes no `options` and
cannot be `ro`.  The layers the engine makes for it hold no file in their
images (`inline_threshold` 0); `[storage] composefs_digests` holds for it as
for any store.
A store links the files of a `Put` by their name, and copies those it
cannot link: a directory of an engine in another mount namespace is on
another mount.
The service of a rootless user runs in the namespaces of the user
(`velarx unshare /usr/libexec/my-store ...`), as the engines that use it
do: the store owns files of the subordinate ids (the writable layers of
the containers), and the engines mount the layers it mounts.

The directory of the store the engine writes to has a marker, `store.toml`,
written at its first use and checked at every open.  It names the kind and an
id of the store, which the database keeps too.  A store of another kind is
not opened, and neither is one whose id this database does not know: another
engine writes to it (the error names the store and both ids).  If this
engine is its writer and its database was lost, `velarx system check
--repair` adopts the store: the new database takes the id of the marker, and
what it does not name is removed by the next collection.  The id goes with
the directory, so a store
that is moved, bind mounted or reached in another mount namespace is still
the same.  The read-only stores need no marker: nothing writes to them.

### Several engines on one store

A store in another process may be used by several engines, each a TENANT
named by the id of its marker (the engine's database, `store_settings`
`store`).  The first call of every connection after `GetInfo` is `Claim`;
every call after it is about that tenant, and a call before it fails
`unclaimed`.  The store binds a tenant to the user at the other end of the
socket (`SO_PEERCRED`, also on the socketpair of a `command` store) at its
first `Claim`, and refuses it to another user, and a tenant beyond the
`tenants` of its capabilities: both fail `claimed`, naming the tenant.  A
store written in a few lines declares `tenants: 1` and keeps one tenant.
`velarx_graph::varlink::serve` does the rest of this for every Rust store, in
its state directory (the example store's is `<root>/serve`): what a tenant
declared, what it put, its generation and its user.

*What a store removes.*  A key (a layer, an image of the profiles, a pull in
progress, a file of the pool) is removed only when no tenant retains it.  A
tenant retains what its last collection kept (`Collect`), what its last sweep
named (`Sweep`: the files its rows name) and what it put since, which the
store notes before it links anything (`Put`: the files, the layers and every
file their images name, those the store held already too).  `HoldsObject`
retains nothing: a `Put` whose layer names a file that it does not bring and
that another tenant's collection took meanwhile fails `not_found`, notes and
links nothing, and the engine pulls the image once more, this time with a
copy of every file it takes from the store.  `Collect`, `Sweep` and
`RemoveFiles` are about the tenant that calls them: they replace what it
declared, end its journal, and remove what no tenant retains; the driver is
given the union of the sets of all tenants, as it is given the one set of the
one engine of a store of this process.  A dry run declares nothing.
`Leftovers` finds as strays only what the engine does not record and no other
tenant names (what it put and has no row for is its own to find: the grace
protects a put in flight, and the lock of a repair ends it), and a recorded
file that is gone is gone for the engine that records it.  `Destroy` (`system
reset`) forgets the tenant and removes what no other retains; the last
tenant removes everything.  What a mount holds is physical and counts for
every tenant (`LockUnusedLayers`).  A tenant whose engine is gone for good
(its directory deleted) retains its files until the store forgets it:
`composefs-store --forget TENANT ROOT` for the example store, and its
`Status` lists the tenants with their user and last claim.  There is no
time limit: an engine that is down for a month does not lose its images.
No count of users is kept: whether a key is retained is the union of sets, so
what a crash leaves is exact.  A key put by an engine that died before its
rows is the engine's own, and goes with its next declaration.

*Whether the store went back.*  `Claim` and `Sync` answer the id of the
store and the generation of the tenant, which is one more for each `Sync`
that made layers of the tenant durable, and the same for a `Sync` of
nothing.  The engine records both in the transaction of the rows of a pull,
never less than before.  At its start the engine compares: a store it never
wrote to is recorded; the same store at a smaller generation went back (a
restore, a wiped root) and the engine warns once and marks the layers the
store lacks (`HasLayers`) incomplete, so that the next pull brings them
again; another store is refused with both ids, until `velarx system check
--repair` adopts it.  A store whose `HasLayers` knows no layer of the engine
(its rows are in the engine's database, as the reference store's are not)
makes every layer pulled again, which is safe.

*Locks.*  The engine's order is `users.lock`, `storage.lock`, the hold of a
pull, then the call to the store.  The store holds `tenants.lock` for the
length of one call (shared by what adds files, `Put` and the making of a
layer or a volume; exclusive by a claim and by what removes) and a lock of
its own for the generation of one tenant, in that order, then the layer locks
of the driver, never blocking on one while it holds `tenants.lock`.  It
never waits for the engine, which it cannot call, and never holds a lock
after its reply, so no cycle is possible.  `Collect`, `Sweep`, `RemoveFiles`,
`Leftovers` with `repair` and `Destroy` are made by an engine that holds its
exclusive `storage.lock`, which is what ends the puts of its own tenant.
Two engines that run from copies of one database are one tenant, and each
one's collection removes what only the other put: a clone and a restored
database cannot be told apart, and the restored one's behaviour is the right
one.  A shared store shows by key what content exists (`HoldsObject`).

### Testing a store

A store that serves `org.velarx.Storage` is tested with `store-conformance`
(`tools/store-conformance`, `cargo build -p velarx-store-conformance`):

    store-conformance --command /usr/libexec/my-store --root /srv/scratch
    store-conformance --socket /run/my-store.sock

It runs the cases of a store that several engines use
(`velarx_graph::conformance::tenants`) against a scratch store, each as an
engine of a name of its own: a call before `Claim`, a second tenant, a
tenant of another user, what one engine collects of another's, a put that
is kept until its engine declares (and the files its layers name), the
generation, the end of a tenant.  A case the store says it cannot do (a
second tenant of a store of one) or the host cannot do (another user,
without root) is skipped.  The cases hand the
store directories of files to link, which they make in `TMPDIR` (on another
file system than the store, it copies them).  The status is 1 when a case
fails, or when the store cannot be reached or speaks another version of the
interface.
The example store (`examples/composefs-store.rs`) passes it as both kinds.

### Which files live where

The engine takes every path below from one place (`StorePaths` of the
configuration), so that nothing writes a file where another part reads it
from elsewhere.  The store directory (`path`, `[storage] root` when it is not
said) has what the store holds:

| file | what |
|---|---|
| `store.toml` | the marker |
| `composefs/` | the data of the driver: the objects, the EROFS images of the layers, their indexes, the profiles |
| `layers/` | the table of contents and the tar-split of each layer |
| `staging/` | what pulls stage, on the file system of the objects they become |
| `locks/` | the locks of single things (the commit of a layer, the pause image) |
| `storage.lock` | the lock of the store (pulls shared, the collection exclusive) |
| `users.lock` | held by every process that keeps the store open (see "Reset") |

The engine's root (`[storage] root`) has the engine's state: `db.sqlite` and
its side files (the database reads the files of `layers/` in the store
directory), `shared/` (the shared checkpoints), `build/` (the work of the
builds) and `run/` (what a store service learnt of the kernel).  The rest of the
state of the engine (containers, volumes, secrets, the events log) is in
`[server] root_dir`, and what lives only while the machine runs in `[server]
state_dir`.

### Who serves the FUSE file systems

Where the kernel does not mount the EROFS images of the layers, the engine
makes the FUSE mount (it opens `/dev/fuse` and mounts the file system,
detached) and passes `/dev/fuse` to the process that serves it, with the layer
images, the object directories and, for a lazy image, its indexes.  The engine
keeps no descriptor of `/dev/fuse`: a server that dies fails the requests
(`ENOTCONN`) and does not leave them waiting.

* The root and the image mounts of a container are served by its monitor.  It
  is started before the overlays are made, serves them, and only then reads
  its configuration.  At its end it lets go of its mounts and its lock, and
  exits when the last reference to the file systems is gone.  Its messages
  about them are in `image-server.log` in the bundle directory of the
  container, those of the monitor itself in `monitor.log`.
* While something else holds a file or a mount of a container that ended, the
  process serves it on as `velarx-files: ...` (`ps`): it holds no lock and is
  no monitor any more, the container can be started again, and a start moves
  it out of the container's systemd scope.  In a service unit (a main process
  that told systemd, or a `--conmon-pidfile`) it ends with the container
  instead, as everything left in the unit's cgroup does.
* A mount with no monitor (the image volumes a command reads, a store
  service's mounts, the mounts of `run --no-monitor`) is served by
  `velarx-monitor --fs-server` (`velarx-files: ...` in `ps`), one process
  that does nothing else and exits when the file system is unmounted.

The files go with the process that serves them.  A monitor that is killed, or
crashes, leaves the container's processes running and the engine follows them,
but what they look up in the root fails (`ENOTCONN`) apart from what the
kernel has cached: stop the container and start it again.

### Reset

`velarx system reset` gives a new store: it removes the containers, pods,
networks, volumes, images, secrets and artifacts through the engine, then
what the driver keeps (`destroy`), then the engine's state of the store: the
marker, the database, `layers/`, `staging/`, `locks/`, the shared checkpoints
and the work of the builds.  The configuration files, the events log (the
history of the engine, not of the store) and the keys of velarx-p2p stay, and
so do `storage.lock` and `users.lock`: a process that waits for them holds
those files.  Rootless, the pause process of the user namespaces is stopped
(docs/USERNS.md), unless the engine service does the reset: it lives on in
them.  The engine starts again on the new store.

A process that keeps the store open would go on with a database and a
staging area that are gone, so each one (an engine, a store service,
velarx-p2p) holds `users.lock` shared for as long as it lives, with a lock of
`fcntl`, which the kernel releases at its end and whose holder it names.  The
reset holds it exclusive before it removes anything: while another process
uses the store, the reset is refused, naming its pid (stop that process, then
run the reset again), and a process that starts during the reset waits for
the engine to start again, then opens the new store.  The engine's own store
service is a thread of its process and starts again with it.

## The driver traits

The engine owns the network, the pull, the verification, the identities (diff
ids, EROFS digests, owners) and the reachability of everything (what is kept).
The **storage driver** owns where the bytes live and how a root file system is
made of them.  The pull is the engine's (`velarx_graph::pull`): it fetches into
a staging session in `staging/pull-<id>`, verifies every file and links each
one, by the descriptor it measured, into the `put/` directory of the session
(laid out like the objects, and never handed to a fetcher), makes the identity
and the EROFS image of every layer, writes the table of contents and the
tar-split of each, and gives the driver `put/` and the images: `put` links
the files into its objects by name and writes the images, and `sync` is its
one barrier.  What the driver already has it says by plain calls
(`holds_object`, `open_file`), so that nothing but data and descriptors cross
the interface.  The interface is two Rust traits (`crates/graph/src/lib.rs`):
`LayerStore`, the layers (put, read back, check, collect, usage), and `ContainerRoots`, what a
container has (its writable layer and the mount plan of its root and of its
image volumes).  The changes of a writable layer are read by the engine from
the root the driver gives (`writable_root`), in the form of the overlay the
engine makes (`velarx_graph::writable`).  They are apart because a container's
root can be made in another way over the same layers.  `StorageDriver` is a
driver that implements both; the driver, `composefs`, is in the engine's process, and the
conformance suite of `crates/graph` is run against it.

The engine never names a path of the driver's directory.  What it does with
the files it asks the driver: `open_file` gives the content of a key as a
range of a file (the object whole, or the extent of the image of a layer that
holds the file), `holds` says which keys it has as files of their own,
`check_files` and `enable_verity` are what `system check` does to them,
`leftovers` finds (and, with `--repair`, removes) what nothing accounts for,
`remove_files` and `sweep` remove the files no layer names (the engine keeps
the index of the files each layer names, in its database, and tells the driver
which keys are live), `profile` gives the startup profile of an image, and
`destroy` removes everything the driver keeps in the store (`system reset` calls
it, after it removed the images and the containers).  The
table of contents and the tar-split of each layer, the database and the
digests that identify a layer are the engine's, and are in `<store>/layers`
and `db.sqlite`.

What is not in the traits because it is the engine's own: the stream of a
layer's diff id (`objects::open_layer`, from the tar-split and `open_object`, or
from the table of contents alone for a layer that is a canonical tar, which has
no tar-split),
the owners of the files of the layers (`objects::image_owners`), the digest of
the merged image a sealed manifest states, the mode of `composefs_digests`, and
what is served to peers (the store service serves the objects when the driver
says `serve_content`, and nothing otherwise).

## Files inside the image

The store option `inline_threshold` (`options = { inline_threshold = N }` of
a `[[store]]`, `velarx --storage-opt inline_threshold=N` for one command)
makes the EROFS image of a layer hold the regular files of 1 to N bytes
itself (-1: every file with content, 0, the default: none), as data of the
image: they have no object, no `files` row and no stub.  With -1 a layer is
one self-contained image, plus its table of contents and tar-split.  Files
above N are objects, stubs and lazy as before: `pull --lazy` with a
threshold fetches the files of at most N bytes before it makes the image of a
layer, keeps them staged with the layer until its completion commits it, and
the rest comes on demand (with -1 nothing is left to come and the pull is
complete at once).  The layers a pull, a load, a build, a commit or an import
make take the value of the store, or the one of `--storage-opt`.  A layer the store
has, or has staged, keeps the value it was made with, silently, even when the
command line says another; an image can have layers of different values
(`velarx rmi` and a pull again make a layer with another).  A file the store
already has, as an object or inside the image of a layer, is copied, not
fetched.

`layers.inline` records the value and the table `inlined_files` where each
file is in the image (`offset`, `size`); those files are not in `files` and
`file_refs`, so they are no objects and collection needs nothing of them.
"The content of the file with digest d" is asked store by store (this one,
then the read-only ones, in their order): the first store that has it
answers, with its object, else its extent of the image of a layer of that
store (`Database::inlined_file_in`; the image is the one of that store,
whatever another store has under the layer's id).  What reads a file by its
digest (push, save, commit, squash, `cp`, `COPY --from`) finds it either way,
and an extent is read back as a temporary copy of it, hashed against its
digest as any object without fs-verity is.  A peer is served the same way:
an extent is a range of the image, as a chunk is a range of an object.  At
run time a held file is read from the image: by the overlay of the kernel as
any lower file, by the FUSE server with `pread` of the descriptor of the
image (an error of the file system under it is `EIO`).  Two layers that hold
one file each have its bytes: that is what holding is.

The image of such a layer is not the one its table of contents alone makes,
so the digest of it that a manifest states can never be the recorded one:
`composefs_digests = "require"`, `verity=enforce` and the chain held by
default fail for it as for any other mismatch.  A manifest that velarx writes states the digest of the image
made from the table of contents alone.  A full `system check` reads the image
in pieces against its record and each held file against its digest.  A check
never fetches: a damaged image of a stored layer is the only copy of its
small files, so `--repair` leaves the layer as it is and says in the debug
log that it is removed with `velarx rmi` and pulled again (as is a layer to
be made with another threshold).  A damaged image of a staged lazy layer is
made again offline from its staged files.

### An additional image store on NFS

A store filled with -1 has everything a container needs in its layer
images, so a read-only NFS export of it works as an additional image store
of other machines, rootful or rootless:

    # on the machine that fills it (the store is the one of --root)
    [[store]]
    name = "fill"
    kind = "composefs"
    options = { inline_threshold = -1 }

    # on the others, after mounting the export read-only
    [[store]]
    name = "local"
    kind = "composefs"
    additional = ["/mnt/images/store"]

Fill it with `pull` (or `build`, `commit`, `load`) while the setting is on,
then export it.  The readers write nothing to it.  With N larger than 0 the
objects of the files above N are read from the export too (NFS asks the
server for the right to execute an object a container executes, which is
why objects have the execute bits).  NFS has no fs-verity: the files and
the images there are held to nothing (see below), and enforced digests
refuse its images, naming the store.  A reader can pull a lazy image into
its own store whose base layers are in the export.  NFSv3 and NFSv4 both
work.

The export is read at every start of an engine (its database) and by every
container of its images.  On a `hard` mount (the default) a server that
does not answer blocks them until it answers again; on a `soft` one they
fail with the error of the mount (`EIO`, `ETIMEDOUT`).  An engine that
starts while the export cannot be read (or is not mounted) goes on without
it and pulls nothing until it is back (see "Security properties and
limits").  A store the server
replaced while it was mounted may be seen as it was until the client looks
again (the `actimeo` of the mount).  A container that runs keeps the files
it has open, on NFSv4; on NFSv3 a file removed on the server is `ESTALE`.

The store velarx writes to can be on NFS too, and so can `[server]
root_dir`, as far as the kernel allows (see the next section): pulls, runs,
removals and prunes work with a store there.  The kernel's own limits stay:
an overlay takes no upper directory on a network file system, so a
container whose writable layer would be in such a `root_dir` does not
start, and its error is the error of the mount (`fsconfig_create failed:
...`); fs-verity is not there, so nothing is enforced by the kernel (see
"Security properties and limits"); a `hard` mount blocks while its server
does not answer.

### What a file system needs to hold a store or root_dir

The engine asks the file system of the store it writes and of `[server]
root_dir` for what it needs by trying it there when it starts, with a file
of a unique name that it removes: a feature that is missing is refused at
the start, with an error that names the directory and the feature (`the
store /x: its file system has no file locks (flock), which velarx needs
there (...)`), before anything is made there.  Nothing is decided by the
kind of the file system.

| needed | where | for |
|---|---|---|
| files created exclusively (`O_EXCL`) | store, root_dir | every new file and lock file |
| hard links (`link`) | store | an object gets its name in the pool by a link |
| file locks (`flock`) | store, root_dir | `users.lock`, `storage.lock`, the holds of the staging, `volumes.lock` |
| record locks (`fcntl`) | store | the database (`db.sqlite`) |
| a sync of a directory (`fsync`) | store, root_dir | durable names |
| extended attributes `user.*` (in a user namespace) or `trusted.*` | root_dir | what an overlay keeps in its upper directory |

Two calls have another way, used where the kernel answers `EOPNOTSUPP` or
`EINVAL`, and are not asked:

* **Files with no name (`O_TMPFILE`).**  A file that is written before it
  gets its name is made as `.velarx-tmp-<unique>` with `O_EXCL` in the same
  directory instead, written the same way, linked to its name and its
  temporary name removed.  Its writer holds an `flock` on it until then:
  the sweep of the staging at the start and by the collection removes the
  temporary files nobody holds (a writer that died), and the pool's own
  sweep those in the pool.  A file that is never to be named loses its
  temporary name at once.
* **Renames that never replace (`RENAME_NOREPLACE`).**  A file is linked to
  the new name (which fails where the name exists) and its old name
  removed; a directory (a hold of the staging, a volume) is renamed, which
  the kernel refuses over a directory that has entries: the directories
  moved so are never empty.

What only a mount can tell (whether an overlay takes an upper directory
there) is not tried at the start: the first container start fails with the
error of the mount.

### Additional image stores are the driver's business

The `additional` roots of `[[store]]` (and the `ro` stores) are handed to the
storage driver, which opens each root its own way
(`LayerStore::open_additional`).  The engine reads only the catalog (the
images and the layer rows) of each root, from its database, read-only.

The composefs driver looks for a layer or a file by its key in its own store
first, then in the additional stores in the order of the configuration.  It
opens nothing of them for writing, takes no lock on them (an NFS export is
fine) and writes nothing there: the paths, sizes and times of a root are the
same after any use.  Its own images never depend on one: a file that only an
additional store has is copied (or reflinked) into the own pool when a pull
needs it, so an image of this store keeps running when the other store goes
away.  A layer whose image lives in an additional store that is gone cannot
be run: the error names the layer and the store, and nothing is pulled; the
remedy is to remove the store from the configuration and pull the image.

## What survives a crash of the machine

The database is a WAL with `synchronous = NORMAL`: a commit appends to the
log and syncs nothing, and a crash of the machine (a power loss, a kernel
panic) loses the commits no sync covered, a suffix of them.  What is left
is always a prefix of the commits, never a torn one.  On top of that the
store keeps one contract, and every table is in one of its three classes
(`crates/db/src/persistence.rs`, whose test fails on a table without one):

- **Durable**: what the user made and nothing can make again.  The rows are
  synced before the operation returns, once per operation: the file systems
  the operation wrote (a `syncfs` of each, resolved as the writes resolved
  them), then the log and its directory (`Database::sync_log`,
  `Database::sync_commits`).  A row of a container thrown away (`--rm`, a
  build step) is not durable: such a container does not survive a crash.
- **Claims**: a row that says data is on disk is committed only after that
  data was synced: the data first, then the row that points at it.  A crash
  loses the row at worst (the sweep at the next boot removes what no row
  names); a row whose data is not there cannot be left.  Where it is cheap
  the data is checked when it is used (a container thrown away whose bundle
  is gone is removed by the pass of the next boot).
- **Recoverable**: a cache, a hint, a counter, a pool.  Never synced on its
  own (it rides on the syncs of the durable writes around it); a lost row
  is made again or not needed, by the path named in `persistence.rs`, each
  with a test.

| Table | Class | Why | After a crash |
| --- | --- | --- | --- |
| `images`, `image_tags`, `image_digest_names`, `image_name_history`, `manifest_lists`, `manifest_list_names`, `pulled_images` | durable | a pull, a tag, a commit, a build of the user | synced by the operation |
| `store_settings` | durable | the settings the store was made with | written with the tables, in the first commit of the store |
| `layers`, `image_layers`, `files`, `file_refs`, `chunk_locations`, `inlined_files` | claim | they say the files of a layer are in the pool (the file tables key a file by its fs-verity digest and a chunk by its content digest, each a tag byte that names its kind, algorithm and fs-verity block size, then its bytes; a layer by `layers.n`; `WITHOUT ROWID`) | written after the syncs of the staging area and of the store; a lost row is a layer or a file the store does not know: swept, and pulled again |
| `containers`, `container_ext`, `container_layers`, `container_deps`, `pod_joiners`, `secret_users` | durable (claim on the bundle) | a container the user made | its files synced before its row, the log after |
| `secrets` | durable (claim on the data of the file driver) | a secret the user made | its file and directory synced before its row |
| `networks`, `network_ipam`, `network_owners`, `network_attachments`, `host_ports`, `sandbox_levels`, `userns_allocations` | durable | networks and the reservations of containers | synced by the operation |
| `volumes` | durable (a copy of `volume.json`) | a volume the user made | its directory synced before its row; `system check --repair` makes a lost row again from the directory |
| `build_cache` | recoverable | a cache of the build steps | a miss: the step runs again |
| `image_checks` | recoverable | when `system check` looked at an image | checked again |
| `blob_sources` | recoverable | where a blob may be mounted from on a push | pushed whole |
| `netns_pool` | recoverable | the namespaces made ahead of time | a slot whose namespace is gone is forgotten |
| `container_inserts` | recoverable | a counter compared in one process | none outlives a crash |
| the run state of a container (`state`, `pid`, the times, the exit code) | recoverable | what the monitor and the runtime say | the pass of a new boot stops what ran, `refresh_state` asks the runtime |

A delete of a row whose data lives outside it is in two phases: the row is
marked first, in one transaction with the check that allows the delete (a
secret `deleting`, a container `removing`), and synced when the row is
durable; then the data goes (already absent data is no error); then the row.
An interrupted removal is finished by the next process that opens the store,
and a crash never brings back a row whose data was deleted.  A volume is the
exception that keeps its directory as the truth: its directory is moved to a
`.dead-` name and its row deleted, both synced, before its data goes.

A change of the state of a container is written only over the state that was
read (`update_container_state` compares it), so that a listing that read a
container running does not write it back over the exit a monitor recorded in
the meantime.

The SQLite library must not have the bug of the reset of the WAL (3.7.0 to
3.51.2, fixed in 3.51.3, 3.50.7 and 3.44.6): with two connections that write
and checkpoint at the same instant, it may lose commits or corrupt the
store.  velarx refuses to open a store with a library that has it.

## Between versions

Nothing is compatible between versions (README); the version of
`org.velarx.Storage` is a number that every change of the shape or of the
meaning of a call raises (`PROTO`), and a store of another is refused, both
numbers said.  A database of another
schema version is not opened (`remove the store, or use the velarx that made
it`); a store of another build with the same version fails at the first
statement that needs what changed, and `system check` stops on a table of
contents of the old form and removes nothing.  A store whose driver this velarx does not have is not
opened either; a client asks an engine service whose interface, version or
digest is not its own to `Restart` from the installed binary; a monitor or a
p2p service of another version is refused with an error.

## The model of the inline threshold

`tools/verify/inline-model` is a model, written by hand in Lean, of the files a
layer image holds itself (the store option `inline_threshold`): the rule that picks them, where
the streaming writer of `layer_image` puts each one, the rows of
`inlined_files` and the lookup of the content of a digest in the stores.  It
proves, for every layer and every threshold, that the extents are exactly the
files of at most N bytes (none at 0, every file with content at -1), lie in the
image, never overlap, read back as the bytes written, follow the block rules,
that the writer only goes up the image, that a layer has one row for each
digest (the first extent), and that the lookup answers with the object, else
the first row, the first store deciding.  It assumes the model is the code (a
layer image of at most 2^32 blocks, a file with content is not empty, the rows
of a table are read in one fixed order) and says nothing of the real EROFS
headers or the database.  `tools/verify/run inline-model` checks it, in about a
minute and with no Mathlib.

## Security properties and limits

What the design gives:

* **Content is checked on entry.**  Every chunk is verified against its
  sha256 and every file against the fs-verity digest the TOC gives before it
  can get a name; every layer
  against its diff id and the configuration; the merged EROFS against the
  digest the manifest states; the manifest by policy.  Sources and peers are
  untrusted: everything they send is verified, and a lazy file is verified
  chunk by chunk and as a whole.
* **Immutability where the file system has fs-verity.**  Files of the store
  (0555: read-only, and executable by an overlay that opens one to execute
  it with its own credentials) and the images in `composefs/` have
  fs-verity enabled before they
  have their names.  No process can write them, including by an old
  descriptor, and the kernel checks every page against the Merkle tree.
* **The kernel enforces the image.**  With `verity=on` overlayfs refuses a file
  whose measured digest is not the one in the stub; with `require` also a file
  with none.  The layer images are checked against their digest before they
  are mounted.  On the FUSE path with passthrough the kernel checks the pages
  of the backing file.
* **Staging is not trusted.**  A lazy commit opens with `O_NOFOLLOW`, has the
  kernel measure the file through the descriptor (its name must be the
  digest), and links that inode; for a file that can still be written, it
  copies and hashes the copy.
* **Decompression is bounded as it happens.**  A layer (gzip, zstd, the
  files of a zstd:chunked layer) or an archive given to `load` may inflate to
  `max_inflate_ratio` (128) times its compressed size, or `inflate_floor_mib`
  (64 MiB) if more, never above `max_layer_gib` (`max_archive_gib` for an
  archive).  The decompressed bytes are counted as they are produced and the
  stream is cut at the limit, before they are written or staged, so a 1 KB
  bomb writes at most 64 MiB.  The entries of a layer or an archive are
  bounded too (4 Mi for a layer, 1 Mi for an archive), as are the names, the
  extension headers and the xattrs of a tar entry.
* **The memory of a pull is bounded, the disk is the file system's.**  A
  write that finds the file system full (or the quota of the user spent)
  fails with the error of the file system, and the pull removes what it
  wrote.  A layer that the manifest announces larger than
  `max_layer_gib`, or whose table of contents gives its files more bytes
  than that, is not fetched, and a download (a layer, a blob, a range,
  a manifest, a URL) that brings less than `min_speed_kib` KiB per second
  over `min_speed_secs` seconds of waiting fails: the read timeout (60 s)
  restarts with every byte.  The pull workers run in a
  cgroup (`pulls/<id>` below the daemon when its unit has
  `OOMPolicy=continue`, else a systemd scope per worker, decided when the
  first worker of the process starts) with
  `memory_high_mib`, `memory_max_mib` and `pids_max`; a worker the kernel
  kills for its memory fails the pull naming the knob, and only the pull.  The
  lazy files the engine stages, for a miss or a completion, are bounded by
  their table of contents.
* **Names are validated.**  An object name is `fsverity-sha256-12:` and 64
  lowercase hex digits, or `fsverity-sha512-12:` and 128, and nothing else
  (`Object::new`); a digest from a peer or a source is checked before it names
  a path.

What an attacker with write access to the store (the user, or root) can do:

* Edit `files`, the files of a layer's directory (`layers/<name>/`, whose
  digests the rows keep: a change is found when the file is read, a change of
  the row and the file together is not) or the images' records and sidecars (the
  `.verity`, `.id`, `*.json` files), and replace any file that has no
  fs-verity, or delete and recreate one that has.  The checks above compare
  what a file *is* with what the store *says*, and the store says what its
  writer wants.  fs-verity makes accidental or low-privilege modification
  fail; it is not a defence against whoever owns the store directory.  The
  content behind a name is only re-established by `system check`.

What an attacker with that access cannot do: make the kernel serve a file
whose measured digest differs from the one in an *unmodified* image stub;
modify a file with fs-verity in place; make a staged file enter the store
under a digest it does not have; make a half-written file appear under an
object name.

**Not implemented / known limits**

* **The chain of trust is held by default where the store can hold it.**  With `[storage] fsverity` not
  off, on a file system with fs-verity, for an image that is all in the store whose
  layers were pulled with it (`layers.sealed`: no probe of the store at a
  start, and a sealed layer that cannot be measured is refused, never run
  unheld), a start holds the files to the chain when the
  container was made from a digest (`NAME@sha256:...`, `--mount
  type=image,source=NAME@sha256:...`), when `--verify-image` gives the digest
  of the manifest of the image (an index digest is not accepted), or when the
  image has a signature the signature policy accepts now and accepted at the
  pull; with no option.  The digest is hashed against the manifest again at every
  start (a plain `start` goes by the digest recorded at the create), the
  configuration and the layers are hashed back to the manifest (the
  manifest a signature covers too), each layer image is held to the digest
  the manifest states (`io.containers.composefs.digest`), the overlay has
  `verity=require`, and the monitor reads the mount back.  A layer whose
  manifest states none of ours (no annotation, another writer's values, or
  one the EROFS image made here does not have) is refused at the start,
  naming the layer: the digest the store recorded when it made the image is
  the store's own, and a writer of the store who edits it with the EROFS
  image would be believed, as nothing chains it to the signed or typed
  digest.  Such an image runs with `--security-opt verity=off`, or pulled
  from a manifest that states the digests (`velarx image push` writes
  them).  Signatures kept with the pull that no longer verify (removed,
  or another manifest's) refuse the start where the policy of now requires
  a signature for the image; where it accepts the image without one, it is
  held to nothing.  An image named by a tag that no signature vouches
  for, an image that is not all in the store (a lazy pull, until it is
  complete), layers recorded when the file system had no
  fs-verity (a pull of the image, and a full `system check`, seal a layer
  whose EROFS image the kernel measures as the digest recorded for it, one
  ioctl each, and never otherwise) are held to nothing, silently; the debug
  log says `verity chain: OFF (reason)` for each.  `--security-opt verity=off` and `[storage]
  verity_chain = "off"` turn it off, and are refused where the digests or
  signatures are required (`composefs_digests = "require"`,
  `image_signature = "require"`, `signature=require`, `verity=enforce`).
  `[storage] verity_chain = "require"` makes a start whose image cannot be
  held (any of the reasons above) an error with the reason, and refuses
  `verity=off`.  A layer that holds small files (an `inline_threshold`)
  cannot be held: its image differs from the one a manifest declares (see
  "Files inside the image"), so a manifest's digests never match it, and
  its start is refused unless the chain is off for it.
  A container with an image mount holds the chain for all of its images or
  for none (the monitor enforces for the container).  Rootless, on a kernel
  without `redirect_dir=followdata`, the files of the layers above the lowest
  are checked on open by the FUSE server.  The files a layer holds in its
  image are covered by the digest of the image: the kernel checks the pages
  of the image as they are read, and the file-by-file digest of an object is
  not lost, since a held file is checked against its digest whenever it is
  read back as an object.
* **The images of the layers are held to the manifest at every start by the
  engine.**  The stored manifest is hashed against the image id, and each
  layer image is opened once, measured (fs-verity, constant time) and held to
  the digests the manifest states (`io.containers.composefs.digest`), or to
  the layer's record when the manifest states none and nothing is held
  (the chain held by default, `--security-opt verity=enforce` and
  `[storage] composefs_digests = "require"` demand the manifest's own
  digests, strictly); the open file that
  was measured is what is mounted.  A
  restart of a container by its own monitor checks nothing again.  A file
  without fs-verity, or on a file system whose blocks are smaller than 4096
  bytes, cannot be measured that way; `system check` reads it.  A signature
  over the manifest covers these digests.  The layers of a lazy image are
  unproven until completion, and its files are not fs-verity checked by the
  kernel before they are fetched.
* **No composefs-rs image in the store.**  The merged EROFS of an image is
  made for its digest and not kept: the store cannot be mounted with
  `mount.composefs`, and a manifest that does not state the digest gets it
  only when it is pushed again.
* **Without fs-verity** (`fsverity = false`, or a file system that lacks it)
  files are named by a computed digest, nothing is enforced, and the store
  is only as safe as its permissions.
* **Block size.**  fs-verity uses a Merkle block of 4096 bytes, or the file
  system's block size if smaller (an ext4 of 1 KiB blocks refuses a larger
  one).  On such a file system the kernel's digest differs from the one
  composefs-rs computes; the objects are named by the kernel's (`checked`),
  the images of the layers redirect to them, and the merged EROFS digest
  is not what `cfsctl` computes.  Such a store also cannot share objects with
  a repository of composefs-rs.
* **mmap and SIGBUS.**  The FUSE server maps (never loads) its EROFS images and the index into
  memory for its lifetime.  They are read-only; with fs-verity they cannot be
  truncated.  Without it, a file truncated or lost under the mapping kills the
  FUSE server with `SIGBUS` (there is no handler); the container loses its root
  file system, and its monitor, which is that server, dies with it.  The files served from `composefs/objects` and the files a layer holds in its
  image are read with `pread`, not mapped, and a file that is shorter than the image says is an `EIO`.  This
  is not guarded on purpose: reading the image into memory instead would
  cost its size in resident memory per container and time at every start
  (a run of a big image must cost what a run of alpine does), to protect
  against someone who can already write the store, who can do worse; the
  image is a file nobody writes (0444, in a directory only the store's user
  can write) and, with fs-verity, one that cannot be changed.
* **Kernel.**  The root file system needs `datadir+`/`lowerdir+` and
  statmount (Linux 6.8; Velarx as a whole needs 6.12) and, rootless, data-only
  layers in the overlay of a user namespace (6.16); EROFS images are mounted
  from files where the kernel can (6.12), else the FUSE server serves them;
  the `volatile` option of the throw-away containers needs 5.10; fs-verity
  needs a file system that has it (ext4, f2fs, btrfs).
* **Hashing cost.**  The fs-verity digest of a file on a file system without
  fs-verity is computed by software at commit.  A layer read whole is the exception: the pass that
  hashes each file also measures its fs-verity digest (one more SHA-256 tree
  over the bytes), because the store can only be asked for a file by that
  digest; a file the store has is then not written, and not read again at the
  commit, and a file it lacks is measured once more by the kernel or by the
  commit.
* **The binary table.**  A zstd:chunked layer that velarx writes has, beside
  its JSON TOC, the same table of contents in records of fixed size: a
  skippable frame before the TOC, named by the annotations `table-position`
  and `table-checksum`, which other readers ignore.  Every digest of it is of
  the algorithm of the layer (the one of `--digest` or `[build] digest` when
  the image was made), `table-checksum` too.  A layer gets one when each of
  its paths is there once and in the order of the paths, a directory before
  what it holds, with hard links to an earlier file: every layer velarx
  builds.  A pull of a layer that has one, lazy or not, fetches and checks
  the table instead of the JSON TOC (its checksum against the descriptor,
  then every record where it is, see `crates/storage/src/table.rs`, whose
  rules hold what the checks of a JSON TOC test: each path once and in
  order, one size for a digest, an fs-verity digest for each file), makes
  the entries the layer is stored by from it in one pass, and never reads
  the JSON: a table that cannot be used is an error that names the layer.
  Its key is `toc:` and the table's checksum, so the layer is not the one
  a pull by its JSON TOC stored.
* **Layers of other tools.**  A zstd:chunked layer whose TOC gives no
  fs-verity digest for a file (containers/storage writes none unless asked)
  is not pulled by its TOC: the whole blob is pulled, as containers/storage
  does with a layer it cannot pull in part, checked against the image's
  diff id and stored by the blob's digest.  Push such an image again with
  velarx (`push --compression-format zstd:chunked`) to make one it pulls in
  part.  A zstd:chunked layer of an archive or a directory, which have no
  ranges to read the TOC by, is refused (`load` of such an image is not
  supported yet), and so is a layer whose tar-split does not describe the
  entries of its TOC.
* **Names that are not UTF-8.**  A TOC, its JSON and the code that reads it
  have the names of files and the targets of symbolic links as text.  Each
  byte that is not part of valid UTF-8 is written there as a NUL, which no
  name has, followed by the character of its value (U+0080 to U+00FF); a
  name in UTF-8 is itself.  The table of contents in binary, the canonical
  tar, the file system and the tar streams have the bytes.
* Only the main store is written; additional stores are read-only.
  A store whose database has a write-ahead log or a journal with content is
  skipped with a warning: another velarx is running on it, or one ended and
  left its log (one that was killed, or one whose writes were all volatile,
  such as a daemon or a `container run --rm`, which does not write the log
  back at its end).  The log holds changes that are not in the database file, which is
  all that is read, so the store would show an old state.  Any command that
  writes nothing, run by its owner when no other velarx runs on the store,
  writes the log back and removes it.  A store whose database cannot be
  reached (absent, an export that is not mounted, or that does not answer)
  is skipped with a warning too, and remembered: what is in the store of
  the engine works (its images, its containers: `ps`, `rm`, `stop`,
  `logs`, a run of a local image), and every pull is refused, naming the
  store, while it is missing, since the image may be one of it and a pull
  would copy it into every store that shares it.  A store of another schema
  version or without a composefs store fails the start.
