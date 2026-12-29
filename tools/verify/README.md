<!-- SPDX-License-Identifier: Apache-2.0 -->
# Lean proofs of Velarx

Each directory here is one crate (or one model) with its proofs.  The Rust of
a crate is translated to Lean (Charon, then Aeneas) and the claims are proved
of that translation.  What a crate claims is in its `lean/*/Spec.lean`, in
words and in statements; a claim is worth what its statement says, so each
has a "Not claimed" paragraph.  Read `Spec.lean` and trust nothing else.

A directory with `MODEL_ONLY=1` in `options` is a model written by hand: its
claims are about the model, and nothing checks that the Rust agrees with it.

## Reading a Spec.lean

The comment of each `Spec.lean` lists the notation of that file; the symbols
every file shares are here.

- `f x ⦃ r => P r ⦄`: the Rust function `f`, given `x`, returns (it does
  not panic and does not loop for ever) and its answer `r` satisfies `P r`.
  `f x = ok r` says the same with the answer `r` named, and
  `f x ⦃ a => g a ⦃ r => P r ⦄ ⦄` that `g` of the answer of `f` returns too.
- `∀ x, P` is "for every x, P"; `∃ x, P` is "there is an x such that P";
  `∧` is "and", `∨` is "or", `→` is "if ... then", `↔` is "exactly when",
  `¬` is "not", `≠` is "is not equal to", `x ∈ l` is "x is an element of the
  list l", `[]` is the empty list.
- `a ≤ b`, `a < b` as usual; `a ^ b` is a to the power b; `n / m` and `n % m`
  are the whole quotient and the remainder; `q.1`, `q.2` are the two parts of
  a pair.
- `x.val` is the number a machine integer holds; `v.val` the list inside a
  slice or a `Vec`; `l[i]?` the element `i` of a list if there is one;
  `some x` and `none` are Rust's `Some(x)` and `None`.
- `a ++ b` is the list `a` followed by `b`; `x :: l` is the list `l` with `x`
  before it.

## Run

    tools/verify/run                  # every crate, in a container (RUNTIME, VERIFY_CACHE)
    tools/verify/run a b              # these crates only, side by side
    tools/verify/run 'a|b'            # the same (one argument joined with | or ,)
    tools/verify/run -j 4 a b c       # at most 4 at a time (--jobs N, VERIFY_JOBS); -j 1: in turn
    make test-lean                    # the same (VERIFY_CRATES="a b" for some, VERIFY_JOBS=N)

Crates run side by side, `-j N` at a time; the default is the number of
processors, whatever the memory.  A container of a warm crate peaks at 0.3
to 0.6 GB (page cache of the mapped oleans included; six side by side took
1.5 to 2.4 GB of the machine), so 24 of them take about 12 GB, and one with
an empty cache (Charon building the crate, the Mathlib download) 1.9 GB.  On
a smaller machine give `-j N` (or `VERIFY_JOBS=N`), or `VERIFY_MEMORY=4g`,
which gives each container `--memory 4g`.  The output of a crate is kept in
a log and printed when the crate finishes, so two crates never mix their
lines (with `-j 1` it is printed as it comes).  INT or TERM stops the
containers and the run.  `run` needs bash 5.1 or later.

After the first crate that fails no other is started; those that run
finish.  The run ends with one line per crate: the seconds of the whole
crate, those of each phase (waiting for the locks, starting the
container, Charon, Aeneas, `lake build`, the proofs), the most memory the
container held in MB, and the line "all N claims of M.Spec are proved" of a
crate that passed, `FAILED`, or `not run`.  A name that is not a crate is
refused before anything runs, and so is an argument with no name in it.  A
name given twice runs once, and a crate is never run twice at the same time
(`$VERIFY_CACHE/CRATE.lock`).

Six warm crates (fetchwalk, imgpath, mount, stage, volspec, xchg-core) took
14.5 s with the default `-j` and 52 s with `-j 1` (24 cores).  Where the
time of a crate goes, in seconds, `-j 1`: container start under 0.1,
Charon 0.2, Aeneas 0.6 to 0.8 (2.3 for volspec-core), `lake build` 3.3,
the proofs 3.8.  A crate with an empty `$VERIFY_CACHE/CRATE` (first run of
it) took 33 s: Charon 16 s (it builds the crate), `lake build` 10 s.  Older
versions of `run` downloaded Mathlib's build (9117 files, 458 MB) into
every crate, and that crate took 40 s (`lake build` 19 s); now only the run
that builds `packages-H` does.  That saves about 9 to 16 s per crate,
depending on the network.

The first run builds the image and downloads and builds Mathlib (about
8 GB of cache, once: `$VERIFY_CACHE/packages-H` holds the lake packages
and is mounted in every run, so a crate builds only its own files; H
hashes `AENEAS` and `LEAN` of `pins`, a bump of either builds a new one,
and the old one can be deleted).  A run holds the lock `packages-H.lock`
of it: shared, with the packages mounted read-only, once the file
`packages-H/.built` says a run passed (a run writes nothing of
`packages-H` then: a crate runs the same on a read-only mount, even one
whose own cache is empty, and no file of it changes its mtime or ctime),
alone before, so the first run waits for no other and the others wait for
it.  Mathlib's build (the 9117 files, 458 MB) is downloaded once, by the run
that holds the lock alone (the post-update hook of Mathlib, which lake
runs when it makes the manifest of a crate; the files go to
`$VERIFY_CACHE/packages-H.dl`, deleted when the run passes and `.built`
is written, so a failed first run does not download them again); a run that finds `.built` sets
`MATHLIB_NO_CACHE_ON_UPDATE=1`, so no crate downloads it and two runs side
by side never do.  What the directory of a crate, `$VERIFY_CACHE/CRATE`,
holds is about 180 MB: Charon's cache in `xdg` (`CHARON_CACHE_DIR`, 112 MB,
and the times of the phases), the registry in `cargo` (49 MB), its own Lean
in `work` (19 MB) and `target` (2 MB).
A model needs no Mathlib.

Older versions of `run` built the packages in every crate, in
`$VERIFY_CACHE/CRATE/work/.lake/packages` (about 8 GB each): they are not
used any more and can be deleted.  When the first run was interrupted,
`packages-H` is half built: delete it and run again.

`tools/tests-for-diff` names the crates whose Lean to run for a change.

## Shared Lean files

`Ok.lean` (the notion "if it returns"), `Lists.lean` (facts about the first
elements of a list that loops keep true) and `Steps.lean` (facts about what
Aeneas gives: a call that returns, a `Vec`, a saturating sum) are copied by
`run` next to a crate's proofs.  A crate that uses one lists it as a
`lean_lib` in its `lakefile.lean.in` and writes `import Lists` (or `Steps`).
A lemma that two crates need goes there, once.

## What each directory proves

"Trusted" is what the claims rest on and a statement does not show: for a
crate, Charon, Aeneas (versions in `pins`) and the models of the standard
library Aeneas has, plus the hand-written `Models.lean` where noted.  The
last column is the first item of the "Not claimed" paragraph; the rest is in
the `Spec.lean` of the crate.

| Directory | What it proves | Trusted besides | Not claimed (first item) |
| --- | --- | --- | --- |
| `activation-model` | the serve loop of a service (`serve_loop_refusing` of crates/content): no connection is served when the loop leaves, and a `Keep` is lost only in one window | the model itself (no Rust) | that the exit path serves what was queued |
| `addr-core` | which network addresses are local (this machine, private networks, cloud metadata services), for IPv4 and IPv6 and their embedded forms | - | that the table of prefixes is the right one |
| `answer-core` | how the engine accepts the mount a storage driver answers, and the descriptors it passes the monitor: the fs-verity digests are accepted exactly when the rules say | - | that the mount is what the driver says |
| `auth-core` | which credential of an auth file a request to a registry carries: the Hub under its one name, keys matched by host and whole path components, `normalize` idempotent | - | that the keys of a file are the right ones and how they are read |
| `bpf-core` | the seccomp program of the confined threads: for every table it answers exactly what the table says | - | what `velarx-sys` does around the program |
| `broadcast-core` | the arithmetic of the broadcasts a p2p node takes: an origin sends no more than its rate at any times; a message timely twice is still remembered | - | the set of messages remembered, restarts, the total rate |
| `caps-core` | the five capability sets of a container process from a request and what the engine can give | - | the conversion of capability names to bits |
| `chunk-core` | the judgement of the chunks of one file of a zstd:chunked layer: what is accepted tiles the file exactly | - | the shell that reads the table and builds the file |
| `commit-core` | the decision that gives a staged file a name in the object store | - | that the shell observes truthfully (the measure is of the inode it links) |
| `confine-core` | which confinement a container gets from its request (`--privileged`, `--security-opt`, `unmask=`) | - | the default lists of paths themselves |
| `digest-core` | the grammar of a digest `algorithm:hex`: sha256 with 64 and sha512 with 128 lower-case hex digits, exactly, the four readers of a whole text (OCI, fs-verity, the TOC form, a key), the digits alone and an image id, the first fault named exactly, decode and encode as inverses | - | the hashing, and the types and messages around the core (`Digest` of crates/types) |
| `dns-core` | the DNS messages of the container name servers: a query any container sends is read without panic, replies are well formed | - | anything of the shell and the servers that use it |
| `erofs-core` | the layout arithmetic of the EROFS image writer: the least multiple, the ceiling of a size in blocks, where the data of a directory, a link or a file goes (inline when it fits after the inode, else the fewest blocks), the first slot where an inode record does not cross a block, the blocks and the size of the image, nids, the bytes of an attribute and its count, and the cut of the entries of a directory in blocks that fit; no sum wraps, for every input. And the reader of an image (`read.rs`, what `velarx-fuse` reads layers with), for every image and every argument: each function returns (no panic), and what it answers lies in the image: inodes, their attributes and tails, the blocks of a directory, the names of entries and of attributes, the content of a held file, the target of a link; the lookup returns | - | the shell (`layer_erofs.rs`, `erofs_tree.rs`, `erofs_read.rs`: that it uses the places answered, its loops over entries and attributes, the mapping of the image), that what is read is what was written (`find` returns, which nid is not stated), and that the kernel reads the layout |
| `endpoint-core` | which registries a reference is fetched from (`select`, mirrors, blocked registries) | - | the reading of registries.conf |
| `fetchwalk-core` | the decisions of the walk of a staged fetch: a fetcher is asked unless it failed in the walk (the origin only if the walk asks it), the places of the files not given, a file named by a fetcher is taken once (a second naming is a skip, an object outside the call is a lie), the bytes counted for an object are the highest total told, whatever the order, and what is not given is taken back without wrapping, what a fault does to a fetcher (busy does not trip, io loses the connection, a refusal tells the layer again), the end of a call (a fatal event, a lie, the origin refusing end the pull; any other fault goes on with the next fetcher), the end of a batch (whole exactly when every file is given, else the first file not given with its cause), which fetchers are told of a layer, and the merge of the answers to a probe (a layer is answered once, a reply outside the call is dropped, a binary table is asked only of a fetcher that reads it, the origin's reason stays) | - | that the shell calls these functions as the claims need (the loop, the `JoinSet`, the atomics and the awaits are its own: read and tested, not proved) |
| `glob-core` | the patterns of a build: `class` and `glob` return for every input, `glob` (which goes back to the last `*` only) answers yes exactly when a recursive reference matches, with and without classes, a class is Go's (`!` is a member, a first `]` is one, `^` negates, without classes `[` is itself), `match_parts` (bottom-up) is the recursive definition with `**` any number of components, `ignored` is decided by the last pattern that hits the path or a parent, a walk that skips the ignored directories for which `may_take_back` is false drops no file, and `pattern_components` leaves `..` only at the start of a relative pattern | - | that the reference is Go's `filepath.Match` or BuildKit (it is read by a reviewer: `/` is not special and a malformed pattern is no error), that `may_take_back` says yes only when it must, the shell that reads the file of patterns |
| `copykey-core` | the bytes a build hashes to key a COPY, an ADD or a RUN mount: the parameters and each record of what the step sees are written as said, and two different inputs never give the same bytes, so they share a key only by a collision of the hash; no image digest is among the inputs | - | the hashing, that the confined worker records the right files in the order of the copy, the times of the files |
| `group-core` | the turns of a group fetch of the peer-to-peer provider: at most the peers, one search at a time, hedges, and when a group ends | - | that a group ends |
| `health-core` | the decisions of the monitor on health results and of the database on an exit: a failure counts in the streak unless it ended in the start period of a container that is not healthy, a pass heals with a streak of 0, the container is unhealthy exactly when the streak reaches the failures allowed (0 is 1), the startup check passes with the passes needed or restarts at its retries (never with none), the log keeps the newest results (10000 at most), and an exit is stale exactly when both runs are known and the exit's started earlier | - | that the shells give the right arguments (the clock of the tracker, the times the database parses with chrono) |
| `http-core` | the decisions of the registry HTTP client on bytes from a stranger: the 24-byte frame header of a pull worker is read exactly as its layout says, a body is cut at the limit, the head and the last `realm`/`service` of a `WWW-Authenticate` challenge, and a `Link` header names only a path of the list being read | - | the shells (the loops and error messages) and which link of a header is taken |
| `idmap-core` | the id mappings of a user namespace: the checks, the sets of ids and the `--userns=auto` layouts | - | anything of the shell (syntax of the options, the files) |
| `imgpath-core` | the paths in the tree of the image of a base that a build reads: the walk that follows the links of an image (a state machine the shell drives, over any tree): every state is sound (no panic, no overflow), the resolved path is `/` or `/a/b/c` with no empty, `.`, `..` or `/` component (so never above the root), a `..` takes one component off and stays at the root, at most 40 links are followed and the 41st is refused, no driven run goes on for ever, and the walk IS a reference resolution written on lists of components (a relative link is read in the directory it is in, an absolute one from the root, a missing name is kept, a refused link is the reference's error, the end of the walk is the end of the reference); the destination of a COPY (`dest`, a decision table: a final link is followed only to a directory); the count of `pivot` | - | that the reference is the kernel's (it is an in-root resolver and knowingly differs: a link with an empty target disappears, a trailing `/` does not force a directory, a file in the middle of a path acts as a missing name, a `..` after a missing component is lexical), that the shell asks the tree what the walk asks and answers what it holds (tested, not proved), `glob_in_tree` (the shell's pattern and its `fnmatch`), the other resolutions of image paths outside the core (`COPY --from`, `RUN --mount from`), and `url_file_name` |
| `inline-core` | the inline threshold: `holds_inline` holds exactly the files with content, all for -1, those of at most the threshold above 0 | - | that the callers ask it for every file they place |
| `inline-model` | the inline threshold: which files a layer holds in its EROFS image and how the store answers by digest | the model itself (no Rust) | that the content of a digest is the file of that digest |
| `landlock-core` | the rights of a Landlock ruleset by kernel ABI: the floor is required, later rights are best effort | `Assumed: Refused`, the rule by which the `landlock` crate refuses a process; the table of rights, compared with <linux/landlock.h> by a reviewer | the system calls and what the kernel does with a ruleset |
| `lazy-core` | `step`, the state machine of the lazy pull: every event, every verdict of a failure, the invariants (among them: a pull is complete only when every group of every layer it lacks is done, and no step records more completer places than there are, if that was so before) | hand-written `Models.lean` (nine std functions); `WellTold`, the shell's promise about `Prepared` (not checked); `Stored` and `Done` are what the caller answered | memory exhaustion |
| `lazy-policy-core` | the decisions of the lazy policies (`--lazy=full`, `progressive`, `on-demand`), for every policy, reason and state: under on-demand a fetch is allowed exactly for a miss (progressive: every reason, full: none), the table serves a miss under every lazy policy (the miss path itself is unconditional and does not ask it), a completer takes exactly the queued, running and waiting-for-space pulls and never an on-demand one, a new pull is open unless on-demand, a pull that meets one in progress changes nothing, one that waits for credentials is opened again, a failed or cancelled one starts over as the new pull says, what a command for the whole image does to each state, a run without a lazy policy completes first, the program ahead of a container, the window of a layer is off exactly when every pull that names it is on-demand | - | that the shells call it where they decide (their unit tests check tables written apart), the miss path, and the reading of the policy text |
| `limit-core` | the arithmetic of resource limits: what a number of a request becomes in a cgroup v2 file, or is refused | hand-written `Models.lean` (`float::weight`, `?` on an option) | the weight `float::weight` gives between the ends (monotonicity is an assumption, `WeightGrowsWithShares`), fractions, exponents and the `+` sign of a size, the refusal of other malformed sizes |
| `lock-core` | the protocols of the engine that hold file locks, for every order of N actors: a volume made, used and taken away (exclusive excludes, a collection excludes everyone, a create keeps its mount source, a directory is never made over one, no directory without a row, lock order, no deadlock), also with deaths at any step and on any number of volume names (what a death leaves is one of three listed states, the check of the volumes ends in a world at rest and removes no directory, a step changes the volume of its name only), the start lock of a container (the service never ends the monitor of a starter at work, no actor ends holding it), the claim of an id and a name by creates (one winner, the loser leaves nothing and touches nothing of the winner, a bundle is never made over one), the lease of a staging against its sweep (the sweep removes only what nothing needs, no actor ends holding the lease), the store lock with its world (a collection removes only a layer no image names, no container keeps and no pull pins; an image goes only when no container uses it; a create keeps its image and layer for its whole length; the sweep of unowned files takes no bundle of a create; a pull's pinned layer stays until its image is recorded; the lease before the store, no deadlock) | the rules of `flock`, `mkdir`, `open` and the unique indexes, written by hand in the `*Model.lean` of the crate | that the shells run the programs: the real code calls the decisions (`volumes_mode`, `store_mode`, `verdict`, `repair`, `layer_verdict`, `image_verdict`, `pull_finds`, `orphan_goes`, `adopt_verdict`, `check`, `sweep_may_remove`) and follows the order of the steps by hand; the list of what each must keep is in `Spec.lean` |
| `manifest-core` | the decisions on the manifests, indexes and descriptors a registry sends: the size caps, the exact table of the Docker media types (any case) and of the layer media types, whether a document is an index, an image manifest or both (refused), the size a descriptor announces, how deep indexes go, and whether a blob is as long as its descriptor says | - | the reading of the JSON, and the removal of the parameters of a media type |
| `mcs-core` | the SELinux MCS levels of the containers: what `parse` accepts, the canonical label of a pair, the fresh level is separate | - | that the random numbers are uniform |
| `monitor-core` | the decisions of the monitor on numbers and flags: the output of the container is not read while an attach client holds more than the high-water mark and the init runs (and always once it exited), a client is dropped exactly above the maximum queue, at most the maximum of connections are taken, an idle, stalled or lingering client goes exactly when its limit is reached and the idle rule (fresh, nothing going on) holds, the deadlines are combined by the sooner, the poll timeout is one more than what is left, in 1..=2147483647 and never falls for a later deadline (no deadline: -1), the state clients are told, which call is served in which state (boot connection, `Stop` or `Quit`, `Kill`, `Pause`/`Resume`, `RunHealthCheck`), what `Remove` does (a running container only with `force`) and the exit status (0 after a checkpoint, -1 after the time limit, else the status or 255) | - | that the shell calls the functions with the right facts and acts on the answer (the clients, the poll set, the timers and the minimum of the deadlines are the shell's) |
| `mount-core` | the decisions that stack the layers of a storage driver into an overlay: no layer leaves its mount, the id mapping and the verity enforcement are exactly as the rules say; and the plan of the composefs driver before it (`driver`): a mount is refused exactly for the first of four reasons that holds (a lazy image at an enforced start, too many layers, an owner not shown, no fs-verity to enforce with), the kernel mounts exactly a whole image whose owners are kept, the layers are idmapped exactly for the kernel and a mapping, the overlay is `verity=require` whenever the digests are enforced (and `on` only where the store asks and its file system has it), an enforced mount is held to exactly one list per layer, strictly, and makes `decide` require | - | that the driver fills the facts of the plan with the truth (the shell reads the options, the files and the mapping and writes the words: tested, not proved), and that the driver's directory is the right one |
| `net-addr-core` | the address arithmetic of the bridge networks: which addresses a subnet holds, when two overlap, the free address and the first free subnet of a pool | - | that a caller gives the right numbers |
| `nft-subnet-core` | what nftables compares for `ip daddr NET/LEN`: the first `len` bits of the address, whole bytes or masked, for every net and every length | the model of how nft evaluates the three expressions (`run`, `sized`), by hand; `exprsOf`, the shell's three lines | that the host bits of `net` are zero |
| `notify-core` | the rule by which the monitor lets container messages reach the service manager (`sd_notify`) | - | that the datagram is UTF-8 |
| `nri-model` | the rules of the NRI merge and policy of crates/nri-core: conflicts, ownership of keys, the policy keeps its invariants | the model itself (no Rust) | that the shell converts the protobuf and the OCI spec to the model faithfully |
| `overlay-core` | what an entry of an image may bring to the overlay file system: which extended attributes and whiteouts are refused | - | what the callers do with a refused entry |
| `overlay-helper-core` | the checks of the privileged helper of the p2p overlay, for every address and prefix: the node's subnet is no larger than the overlay, inside it and at most a /30, a container's address is in the subnet and not its network, the node's or its broadcast address (so always in the overlay), and two containers never share a veth name or an address | - | what netlink and the kernel do, which namespace `Started` is given (the shell, tested not proved), and the DNS routing checks (`dns_routing`, tested) |
| `overlay-route-core` | the routes and packet checks of the p2p container overlay: a subnet goes to its only claimant, a container sends only from its own address, a name answers only from a record routed to its peer and is not taken from its owner | - | who owns a name (the first to be answered); the order the shell lists the records in |
| `plan-core` | the planning of a lazy pull: which files are fetched, in which groups, which layers wait for which group | - | that the groups come in a good order |
| `platform-core` | which image of an index runs for the platform asked for: the entry chosen is the best acceptable one, and none exactly when nothing matches; asked for the platform of that entry, the same one is chosen (what a pull takes, the start accepts) | - | the reading of the index (JSON) |
| `policy-core` | the decision of the signature policy of an image | - | what `velarx-signature` does around the decision |
| `range-core` | the checks of the answer to a multi-range request: `Content-Range` is exactly `bytes A-B/T`, the boundary, the `Range` header, the steps of the multipart parser (a part is accepted only if it is the range asked, in order) | - | the shell that holds the buffers, and that the bytes of a part are those of the blob |
| `reconcile-core` | the rules by which a store that several engines use decides what it may remove (what a collection, a sweep and a removal hand the driver, every tenant looked at), and whether it went back | hand-written `Models.lean` (`Vec::default`, spoken of by no claim) | that a removal frees every key it could (needs the lists the shell reads to be sorted sets: tested in Rust, not proved; a list that is not a set frees nothing, so safety does not need it); that the shells keep what the functions are given |
| `recv-core` | what a node accepts of an untrusted peer: the answer to a request, the items taken and the filters (whole and delta) | - | that the chunk taken is the one asked (the shell checks the digest; the type `Checked` of p2p makes the sink take only a chunk that was) |
| `ref-core` | the grammar of an image reference `[host/]path[:tag][@digest]`: `parse`, `normalize` and their round trip | - | the canonical spelling of an IPv6 address |
| `request-core` | the head of a chunk request over QUIC: when it is done, needs more bytes or is bad | - | that the shell reads exactly those bytes |
| `restart-core` | the restart decisions of the monitor: a stop on purpose is never followed by a restart, a health restart always is, the policy rule (always and unless-stopped yes, no never, on-failure a failed status below the limit, 0 is no limit) and on-failure stops at its limit; the wait is `100 * 2^n` ms below 6 restarts, else 5000, never below 100 or above 5000, and does not fall | - | that the shell fills the arguments right and counts the restarts (`Restarts` of the monitor) |
| `revoke-core` | which revocation lists a p2p node adopts: exactly the verified parts newer than every number held; which parts of a text are checked: the first two newer ones of each authority, whatever the others hold | - | the verification of a signature, that the shell calls `ask` as the claims say |
| `send-core` | the send loop of the registry client: redirects are followed only as allowed, no downgrade, the authorization goes only to the host it was asked for | - | that the shell reports the facts truthfully |
| `signed-core` | the bytes the node key signs (a broadcast, the open and the answer of a stream, the request for a certificate): each kind is injective in its fields, no two kinds are the same bytes | - | ed25519, that no kind begins as TLS 1.3 or Noise sign (tested in Rust, not proved), that TLS and Noise begin as stated, that the exporter is of the connection, what the key of a CA signs |
| `sigparse-core` | the reading of the bytes of an OpenPGP signature from a registry or a file nobody vouched for: `packets` accepts exactly the data that RFC 4880 4.2 reads (old and new headers, one-, two-, five-octet and partial lengths, the tag bits) with at most `MAX_PACKETS` pieces, and refuses nothing else; the signature packet and its subpackets (times and key flags of the hashed area only, no unknown critical subpacket); DER elements (a high tag number is refused, a length is definite and inside the data) | - | partial lengths for the tags 9 and 18 (refused) and the 512 octet minimum of the first piece (not checked); which signatures are valid (the cryptography of `velarx-signature`) |
| `sigstore-core` | the decisions of a sigstore signature made on bytes: base64 (`decode` accepts exactly the canonical text, the inverse of `encode`), the frame of a signature blob (the first newline), the shape of a digest (`sha256:`, `sha384:`, `sha512:` and the right number of lower case hex digits), the shape of the trust roots of a requirement | - | the cryptography, the JSON, PEM and certificates, and the Rekor time (the shell hands it to OpenSSL; there is no inclusion proof in the bundle) |
| `stage-core` | the order the stages of a Containerfile are built in: which stage a name or number refers to (the first of that name whatever the case, else the number if below), which stages a stage uses, which the target needs (exactly the closure it uses, or all up to it), and the schedule of `--jobs`: in every state of every build at most `jobs` stages run, a stage starts once and only after the needed stages it uses are done, none after a failure, the output is flushed in stage order, and the build never waits for a stage nothing starts | - | that the shell drives the build as the model says (starts only what `next_start` offers, finishes only what runs) |
| `tar-core` | the decisions of the streaming tar reader: the type flag (exactly 13 flags accepted, sparse and the rest refused), only a regular file has data, the order of the sources of a field, the cap and padding of an extension header and the bound on how many, the magics and the prefix field, the number of path components and the checks of names | - | the shell that reads the stream (`tar.rs`), the number fields and PAX records (`tarsplit-header`), UTF-8 of names |
| `tarsplit-header` | the arithmetic of a tar header read from an archive nobody vouched for: a number field without the marker bit is accepted exactly when, after the NULs and spaces in front of it (as Go's `parseOctal`), what is before its first NUL is spaces, octal digits, spaces (the value is the number the digits spell, else `Overflow` above 2^64, every other byte, a sign or a space between digits is `Invalid`); a base-256 field is its value below 2^64, a negative one and a larger one are refused; `decimal` accepts exactly one or more digits; `checksum_ok` is the sum of the bytes with the checksum field as 8 spaces, unsigned or signed; padding of a size; no function panics or overflows; the writing of a canonical tar (`emit`) is read back | hand-written `Models.lean` (eight std functions) | what `tar.rs` does with the numbers, that `12 \0junk` is refused as Go does, that `pax_time` and `pax_record` read what the bytes spell, that the CRC-64 is the ISO one, `seal` and `put_time` |
| `toc-core` | the numbers of the zstd:chunked metadata: a position is read exactly as its grammar says, the range asked for the table and the tar-split lies inside the blob, no sum of sizes wraps round, and the ranges of the chunks are cut into batches in order | - | the shells (annotations, registry, requests) and the merging of ranges by cost |
| `ttrpc-core` | the two heads of ttrpc over the multiplexed socket of NRI are what the bytes say and are read back | - | that the payload is there |
| `user-core` | the user a container runs as: the `--user` of a run, the `User` of an image against passwd and group | hand-written `Models.lean` (`Option::branch`, `from_residual`, `eq`) | which refusal is answered for a bad group, and the order of the groups beyond the gid first |
| `volspec-core` | the grammar of the mounts a user asks for (`-v`, `--mount`, `--tmpfs`): the CSV of `--mount` (with `\r` and `\n` as ordinary bytes of a field: `parse_mount` refuses them before it reads) and what `push_field` writes is read back as exactly the fields given, whatever bytes they hold (a `,` or a `"` in a path makes no option), a text has one reading as a record, `fields` (the reader of the engine) reads exactly the CSV records and their fields, a volume name is accepted exactly when it is podman's, a sub path exactly when it is not empty, has no NUL and no component `..`, and the options of `-v` (`parse_options`): accepted exactly when each is of the table of words, at most one is `bind` or `rbind` and an overlay keeps its rules, and they change only the flags, the runtime options (each named by an option: `nodev` never gives `dev`) and the directories and `idmap` of an option (no `,`), never the source, the target or the sub path, and `clean_target` (a target is accepted exactly when it begins with `/`, has no NUL and does not clean to `/`, it is cleaned as Go's `filepath.Clean` does, and what is appended is a clean absolute path: no `.`, `..`, empty component or NUL) and `validate` (refuses exactly the mounts that break its list: the source each kind needs, `rro` and `O` with their kinds, a sub path with `U`, `idmap` and the kinds, the relabeling, a sub path with no `..`), `parse_volume`, `parse_mount` and `parse_tmpfs` return on every argument (no panic, no overflow, no loop that does not end) and answer only a clean target, with `MountRules` for `-v` and `--mount` and, for `-v`, only options of the table (`AreOptions`, `OverlayRules`, extra options named by an option of the argument), and `-v` is cut at its colons (`TheVolumeIsCutAtItsColons`: the source is what is before the first colon and the rest has at most one more, a bind mount exactly when the source begins with `/`, else a volume name, never `.` or `~`), the eight propagation words are their names (`propagation` and `propagation_word` are inverse), and `from_values`, the mount of values that every caller builds (the type, the source and the sub path are the spans given, the target cleaned, a clean target, only options of the table with no `,` in a value, `validate` kept) | - | what the parsers answer beyond that (which word or key sets which flag, that the target of `-v` is its second part, the keys of `--mount`, that `--tmpfs` is not validated: tested on every short string), that the table of words is podman's (it is not: case folding, more runtime words, repeated options are accepted, listed in Spec.lean), which inputs `from_values` refuses, a print and parse round trip of a whole mount (the core has no printer), and the shell that calls the writer |
| `ws-core` | how the CRI streaming server reads the head of a WebSocket frame (`head`) and that `unmask` is the xor | - | that the payload bytes are there |
| `xchg-core` | the frames a confined pull worker sends in one exchange: the bytes accepted never exceed the budget asked (the sum of the ranges or chunks), the frames come in order (a payload read after each data frame, nothing after a reply or an error), a worker is clean only after an empty reply or error with every payload read, a stream is whole and in order, data lies only in the ranges asked, a chunk comes once at its size (binary search over the chunks), a push ends at its size, and a worker may ask the daemon to authorize `pull` of a brokered endpoint only | - | that the shell calls the core on every frame and puts back in the pool only a clean worker (read and tested, not proved) |
