// SPDX-License-Identifier: Apache-2.0
//! What the engine decides when a storage driver answers a mount, and what
//! the monitor decides when it takes the descriptors the engine passes it.
//! A driver is not trusted to say what enforces the digests or who maps the
//! ids, and a plan names its descriptors by a number, so the rules are here,
//! once:
//!
//! 1. The digests.  With the digests enforced the answer is accepted exactly
//!    when something enforces them, a server checks the files when that is
//!    what enforces them, the driver measured one image for each layer and
//!    each measured digest is one the manifest accepts for that layer, by
//!    position (`check_verity`).  With them not enforced it is accepted
//!    exactly when nothing is said to enforce them.
//! 2. The id mapping (`check_idmap`): the monitor is left the mapping only
//!    when it may and the plan says it does; a container with a mapping gets
//!    one from the driver or from the monitor; none is said where none was
//!    asked.  The plan says the monitor maps exactly for `Idmap::Mount`.
//! 3. The descriptors.  A mount takes its own, then its server's pidfd, then
//!    its lease, and each is a place among the first `max` (`fits`).  The
//!    mounts of an answer take consecutive places (`places`), so no two
//!    ranges overlap; the monitor refuses a plan whose ranges do
//!    (`first_clash`) and finds each pidfd and lease where the engine put it
//!    (`followers`).
//!
//! The code is plain loops over a flag, so that Aeneas can translate it
//! (tools/verify): `while i < n && ok`, no `loop`, no return or `?` in a
//! loop, no closure, no iterator.

/// What enforces the digests of a mount (`VerityDone`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verity {
    /// Nothing.
    None,
    /// The kernel, for every file the overlay opens.
    Kernel,
    /// The kernel and a process that serves the mount.
    OnOpen,
}

/// Who put the id mapping on a mount (`IdmapDone`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Idmap {
    /// No mapping was asked.
    None,
    /// The driver delivers the container's ids.
    Applied,
    /// The monitor puts the mapping on the mount it attaches.
    Mount,
}

/// Why the digests of an answer are refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerityRefused {
    /// A server or a lease without the mount they follow.
    FollowerWithoutMount,
    /// The digests are not enforced and the driver says they are.
    NotAsked,
    /// The digests are enforced and the mount enforces none.
    NoneDone,
    /// A server checks the digests, and there is none.
    NoServer,
    /// The driver measured another number of images than there are layers.
    Count,
    /// The image of the layer at this place (the first is 0) was measured as
    /// a digest the manifest does not accept.
    Unaccepted(usize),
}

/// Whether two digests are the same bytes.
fn same(a: &[u8], b: &[u8]) -> bool {
    let mut ok = a.len() == b.len();
    let mut i = 0;
    while ok && i < a.len() {
        ok = a[i] == b[i];
        i += 1;
    }
    ok
}

/// Whether `digest` is one of `accepted`.
fn accepts(accepted: &[Vec<u8>], digest: &[u8]) -> bool {
    let mut found = false;
    let mut i = 0;
    while !found && i < accepted.len() {
        found = same(&accepted[i], digest);
        i += 1;
    }
    found
}

/// The place of the first layer whose measured digest is not accepted, or
/// the number of layers (`measured` and `accepted` have as many).
fn first_unaccepted(accepted: &[Vec<Vec<u8>>], measured: &[Vec<u8>]) -> usize {
    let mut i = 0;
    while i < measured.len() && accepts(&accepted[i], &measured[i]) {
        i += 1;
    }
    i
}

/// The digests of an answer against what was asked.  `enforce` is whether
/// the engine asked for them to be enforced, with `accepted` the digests of
/// each layer the manifest accepts; `done` what the driver says enforces
/// them and `measured` the digest it measured on each layer's image;
/// `fd`, `server` and `lease` say what descriptors the answer has.
pub fn check_verity(
    enforce: bool,
    accepted: &[Vec<Vec<u8>>],
    done: Verity,
    measured: &[Vec<u8>],
    (fd, server, lease): (bool, bool, bool),
) -> Result<(), VerityRefused> {
    if (server || lease) && !fd {
        return Err(VerityRefused::FollowerWithoutMount);
    }
    if !enforce {
        if done == Verity::None && measured.is_empty() {
            return Ok(());
        }
        return Err(VerityRefused::NotAsked);
    }
    if done == Verity::None {
        return Err(VerityRefused::NoneDone);
    }
    if done == Verity::OnOpen && !server {
        return Err(VerityRefused::NoServer);
    }
    if measured.len() != accepted.len() {
        return Err(VerityRefused::Count);
    }
    let n = first_unaccepted(accepted, measured);
    if n < measured.len() {
        return Err(VerityRefused::Unaccepted(n));
    }
    Ok(())
}

/// What the engine asked of the id mapping and the label of one mount.
#[derive(Debug, Clone, Copy)]
pub struct AskedIds {
    /// The container has a user namespace of its own: a mapping was asked.
    pub mapped: bool,
    /// The monitor may put the mapping on the mount.
    pub idmap_mount: bool,
    /// A label was asked for.
    pub label: bool,
}

/// Why the mapping or the label of an answer is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdmapRefused {
    /// The driver put a label and none was asked.
    LabelNotAsked,
    /// The mapping is left to the monitor, which was not asked to put one.
    MountNotAllowed,
    /// The mapping is left to the monitor, and the plan does not say so.
    MountNotPlanned,
    /// A mapping was asked and the driver maps no ids.
    NoneForMapped,
    /// The driver says it mapped the ids and none was asked.
    AppliedNotAsked,
    /// The driver says it mapped the ids and the plan has the monitor map
    /// them as well.
    AppliedAndPlanned,
}

/// The mapping and the label of an answer against what was asked:
/// `plan_maps` is whether the driver's plan has the monitor put a mapping,
/// `idmap` who the driver says did, `labelled` whether it put a label.
pub fn check_idmap(
    ask: AskedIds,
    plan_maps: bool,
    idmap: Idmap,
    labelled: bool,
) -> Result<(), IdmapRefused> {
    if labelled && !ask.label {
        return Err(IdmapRefused::LabelNotAsked);
    }
    if idmap == Idmap::Mount {
        if !ask.idmap_mount {
            return Err(IdmapRefused::MountNotAllowed);
        }
        if !plan_maps {
            return Err(IdmapRefused::MountNotPlanned);
        }
    } else {
        if idmap == Idmap::None && ask.mapped {
            return Err(IdmapRefused::NoneForMapped);
        }
        if idmap == Idmap::Applied && !ask.mapped {
            return Err(IdmapRefused::AppliedNotAsked);
        }
        if plan_maps {
            return Err(IdmapRefused::AppliedAndPlanned);
        }
    }
    Ok(())
}

/// Whether the plan the monitor reads has it put the mapping on the mount:
/// exactly when the answer leaves the mapping to it, whatever the driver's
/// plan said.
pub fn plan_idmap(idmap: Idmap) -> bool {
    idmap == Idmap::Mount
}

/// Whether an image mount lacks the label that was asked for: the engine
/// cannot label the files of one itself.
pub fn label_missing(asked: bool, labelled: bool) -> bool {
    asked && !labelled
}

/// What the monitor does with the digests of a mount, from what the engine
/// says enforces them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Way {
    /// The attached mount must carry the enforcement (`verity=require`).
    pub kernel_verity: bool,
    /// A server checks the files, and the mount is not taken without it.
    pub on_open: bool,
}

/// The way of a mount that `verity` enforces the digests of.
pub fn way_of(verity: Verity) -> Way {
    Way {
        kernel_verity: verity != Verity::None,
        on_open: verity == Verity::OnOpen,
    }
}

/// Whether the monitor must refuse the mount: a server checks the digests
/// and the engine passed none.
pub fn server_missing(on_open: bool, server: bool) -> bool {
    on_open && !server
}

/// How many descriptors a mount has: its own, its server's pidfd and its
/// lease.
pub fn width(server: bool, lease: bool) -> u32 {
    let mut n = 1;
    if server {
        n += 1;
    }
    if lease {
        n += 1;
    }
    n
}

/// Whether the descriptors of a mount at `index` are all places among the
/// first `max`: `index + width` is at most `max`, with no wrap whatever the
/// index.
pub fn fits(index: u32, server: bool, lease: bool, max: u32) -> bool {
    index as u64 + width(server, lease) as u64 <= max as u64
}

/// What a mount of an answer has after its own descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shape {
    pub server: bool,
    pub lease: bool,
}

/// The places of the mounts of an answer that have a descriptor, in order,
/// the first at `first`: each takes the place after the last descriptor of
/// the one before.  The error is the place in `shapes` of the first mount
/// whose descriptors do not all fit among the first `max`.
pub fn places(first: u32, shapes: &[Shape], max: u32) -> Result<Vec<u32>, usize> {
    let mut out = Vec::new();
    let mut at = first;
    let mut i = 0;
    let mut bad = shapes.len();
    while bad == shapes.len() && i < shapes.len() {
        if fits(at, shapes[i].server, shapes[i].lease, max) {
            out.push(at);
            at += width(shapes[i].server, shapes[i].lease);
        } else {
            bad = i;
        }
        i += 1;
    }
    if bad < shapes.len() {
        return Err(bad);
    }
    Ok(out)
}

/// The descriptors of a mount in the plan: its place and its shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Range {
    pub index: u32,
    pub server: bool,
    pub lease: bool,
}

/// Whether two mounts have a descriptor in common.
pub fn overlap(a: Range, b: Range) -> bool {
    let end_a = a.index as u64 + width(a.server, a.lease) as u64;
    let end_b = b.index as u64 + width(b.server, b.lease) as u64;
    (a.index as u64) < end_b && (b.index as u64) < end_a
}

/// Two mounts of a plan that have a descriptor in common.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Clash {
    /// The place in the list of the first of the two.
    pub earlier: usize,
    /// The place of the second, the first one that has one in common with
    /// one before it.
    pub later: usize,
}

/// The first mount of `ranges` (the root's first) that has a descriptor in
/// common with one before it, and the first it has one in common with.
pub fn first_clash(ranges: &[Range]) -> Option<Clash> {
    let mut later = 1;
    let mut found = None;
    while found.is_none() && later < ranges.len() {
        let mut earlier = 0;
        while earlier < later && !overlap(ranges[earlier], ranges[later]) {
            earlier += 1;
        }
        if earlier < later {
            found = Some(Clash { earlier, later });
        }
        later += 1;
    }
    found
}

/// The places of the pidfd of a server and of a lease, after their mount's.
#[derive(Clone, Copy)]
pub struct Followers {
    pub server: Option<u32>,
    pub lease: Option<u32>,
}

/// Where the monitor finds what follows the mount at `index`, in the order
/// the engine passes them (the mount, its server, its lease), or nothing if
/// they do not all fit among the first `max`.
pub fn followers(index: u32, server: bool, lease: bool, max: u32) -> Option<Followers> {
    if !fits(index, server, lease, max) {
        return None;
    }
    let mut next = index + 1;
    let mut at_server = None;
    let mut at_lease = None;
    if server {
        at_server = Some(next);
        next += 1;
    }
    if lease {
        at_lease = Some(next);
    }
    Some(Followers {
        server: at_server,
        lease: at_lease,
    })
}

#[cfg(test)]
mod walk;
