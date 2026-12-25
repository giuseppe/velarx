// SPDX-License-Identifier: Apache-2.0
//! The lock of the store (`storage.lock`) with a world: who holds it in
//! which mode while an image is pulled, a container is made on it, an image
//! is removed and the layers no image names are collected.
//!
//! The mode follows what an operation does to the store: one that adds to
//! it or relies on what it has (a pull, a create, a settle) holds it SHARED
//! and never waits for another of its kind; one that takes something away
//! (a collection, the removal of an image, the sweep of what no row names)
//! holds it EXCLUSIVE, so nothing that relies on the store runs meanwhile
//! ([`store_mode`]).  A pull does not hold the store while it downloads: it
//! pins its layers instead (a hold that the collection reads).
//!
//! The world, in the Lean model (tools/verify/lock-core): the image row, the
//! layer it names (rows and files), and for each actor its pin (a pull in
//! flight), its bundle directory and its container row.  The actors, each
//! with its steps in [`step`]:
//!
//! - a pull (`image/pull.rs`): the store shared to look at what the store
//!   has ([`pull_finds`]: an image whose layers are there only gets its
//!   names); else the lease of the layers, the store shared to pin them,
//!   let go for the download, shared again from the commit of the layers to
//!   the record of the image, the pin dropped before the last release;
//! - a create (`container/create.rs`): the store shared for its whole
//!   length; it looks that the image is there ([`create_verdict`]), makes
//!   its bundle, then writes its row;
//! - the `--rm` settle (`settle/remove.rs`): the store shared while its
//!   files go and its row; with `--rmi` the shared hold is let go and the
//!   store taken exclusive for the row and the image ([`image_verdict`]);
//! - the removal of an image (`image.rs`): exclusive for the check and the
//!   delete of the row, then, with the lock let go, the release of the layers
//!   it freed (`release_unused_layers`: a collection of the layers alone);
//!   one that is not forced (`rmi`, a prune) leaves an image a build pins,
//!   a forced one (`rmi -f`) removes it as podman does;
//! - a build (`velarx-build`, through the engine's `ImagePin`): the store
//!   shared to look that the image is there and pin it in its hold, which
//!   the build keeps open; the pin ends when the hold does, with no lock
//!   (the build ended, or its process died: the kernel drops the `flock`);
//! - a collection (`gc.rs` `collect`): exclusive; the staging of a layer is removed
//!   only while its lease is held, and the lease is only TRIED (a puller
//!   holds it and waits for the store, so waiting for it would be a
//!   deadlock); a layer is removed when [`layer_verdict`] says so;
//! - the sweep of what no row names (`unowned.rs`): the store TRIED
//!   exclusive, and never waited for.
//!
//! The order of the locks: the lease, then the store; the volumes lock
//! comes after the store (volume.rs) and no actor here takes it.

use crate::{Hold, Mode};

/// What an operation does to the store.
#[derive(Clone, Copy)]
pub enum Role {
    /// It adds to the store or relies on what it has.
    Use,
    /// It takes something away from the store.
    Take,
}

/// The mode in which the lock of the store is taken for `role`.
pub fn store_mode(role: Role) -> Mode {
    match role {
        Role::Use => Mode::Shared,
        Role::Take => Mode::Exclusive,
    }
}

/// What a pull finds of the image it was asked for.
#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub enum Found {
    /// The image has its row and its layers: only its names are added.
    Stored,
    /// Something is missing: the pull fetches.
    Fetch,
}

/// What a pull finds, from whether the image has its row (`image`) and
/// whether the layers it names are stored (`layers`): only an image with
/// both is `Stored`.
pub fn pull_finds(image: bool, layers: bool) -> Found {
    if image && layers {
        Found::Stored
    } else {
        Found::Fetch
    }
}

/// What a collection does with a layer it holds the store exclusive for:
/// `present` (it has a row), `named` (an image names it), `used` (a
/// container row keeps it), `pinned` (a pull in flight pins it).
#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub enum Layer {
    /// The layer stays: a row or a pull still needs it, or it is not there.
    Keep,
    /// No image names it, no container keeps it, no pull pins it.
    Remove,
}

/// What a collection does with a layer: it goes only when it is there and
/// nothing needs it (see [`Layer`]).
pub fn layer_verdict(present: bool, named: bool, used: bool, pinned: bool) -> Layer {
    if present && !named && !used && !pinned {
        Layer::Remove
    } else {
        Layer::Keep
    }
}

/// What the removal of an image finds (the store held exclusive): the image
/// is not there, a container uses it (`used`), a build pins it and the
/// removal is not forced, or it goes.
#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub enum Image {
    /// The image has no row (it went already).
    Absent,
    /// A container row uses the image: it is refused.
    InUse,
    /// A live build pins the image and the removal is not forced: it is
    /// refused (a prune leaves it).
    Pinned,
    /// The image row is deleted.
    Go,
}

/// What the removal of an image does, from whether it is there (`present`),
/// whether a container uses it (`used`), whether the hold of a live build
/// pins it (`pinned`) and whether the removal is forced (`force`, podman's
/// `rmi -f`, which removes an image a build uses: the build then fails
/// when it reads it).
pub fn image_verdict(present: bool, used: bool, pinned: bool, force: bool) -> Image {
    if !present {
        Image::Absent
    } else if used {
        Image::InUse
    } else if pinned && !force {
        Image::Pinned
    } else {
        Image::Go
    }
}

/// What a create finds of its image (the store held shared).
#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub enum Create {
    /// The image is there: the create goes on and makes its bundle.
    Go,
    /// The image is not there: nothing is made.
    Refuse,
}

/// What a create does, from whether its image is there (`image`): a stored
/// row, or a pull in progress that has the name (it has no row, and its
/// layers are held by the pull).
pub fn create_verdict(image: bool) -> Create {
    if image {
        Create::Go
    } else {
        Create::Refuse
    }
}

/// Whether the sweep removes the files of a container id it found on disk:
/// when no row names it (`row`).
pub fn orphan_goes(row: bool) -> bool {
    !row
}

/// The locks, in the order they are taken: the lease of a layer's staging,
/// then the store.
#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub enum Lock {
    Lease,
    Store,
}

/// Where an actor is.  The `bool` of a pull is whether the layer was there
/// when it pinned it; of a settle, whether it is a `--rmi`; of the removal
/// of an image, whether it is forced.
#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub enum Pc {
    PullStart,
    PullLooks,
    PullNaming,
    PullNamed,
    PullLeasing,
    PullLeased,
    PullPlans,
    PullPinned(bool),
    PullDownloading(bool),
    PullCommit(bool),
    PullLayered(bool),
    PullRecorded,
    PullUnpinned,
    PullLetGo,
    CreateStart,
    CreateLooks,
    CreateBundled,
    CreateRowed,
    CreateRefused,
    SettleStart(bool),
    SettleHeld(bool),
    SettleDirGone(bool),
    SettleRowGone,
    SettleRmiFree,
    SettleRmiTaken,
    SettleRmiRow,
    SettleRmiEnd,
    RmStart(bool),
    RmLooks(bool),
    RmDeleted,
    RmRefused,
    ReleaseStart,
    GcStart,
    GcStaging,
    GcStaged,
    GcLooks,
    GcRemoving,
    GcEnd,
    UnownedStart,
    UnownedHeld,
    UnownedEnd,
    BuildStart,
    BuildLooks,
    BuildPinned,
    BuildRefused,
    BuildHolding,
    Done,
}

/// What an actor sees of the world when it is about to take its step.
#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub struct Obs {
    /// The image has its row.
    pub image: bool,
    /// The layer has its row.
    pub layer: bool,
    /// Some container row exists (for a settle: another than its own).
    pub rows: bool,
    /// Some pull in flight pins the layer.
    pub pinned: bool,
    /// No other actor holds the lock a `TryLock` asks for.
    pub free: bool,
    /// The hold of some live build pins the image.
    pub image_pinned: bool,
}

/// What a step does to the locks and the world.
#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub enum Op {
    /// Nothing but the choice of the next step.
    Nop,
    /// Wait for the lock and take it.
    Lock(Lock, Mode),
    /// Take the lock if no other holds it, else go on without it.
    TryLock(Lock, Mode),
    Unlock(Lock),
    /// The names of an image that is stored are added.
    AddNames,
    /// The pull pins its layers.
    Pin,
    Unpin,
    /// The layer is committed (rows and files).
    StoreLayer,
    /// The row of the image, which names the layer.
    StoreImage,
    /// The bundle directory of the actor's container is made.
    MakeDir,
    /// The row of the actor's container is written.
    StoreRow,
    /// The files of the actor's container are removed.
    RemoveDir,
    /// The row of the actor's container is deleted.
    DeleteRow,
    DeleteImage,
    RemoveLayer,
    /// The files of every container no row names are removed.
    RemoveOrphans,
    /// The build pins the image in its hold.
    PinImage,
    /// The hold of the build ends (with no lock: the build ended or died).
    UnpinImage,
}

#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub struct Step {
    pub op: Op,
    pub next: Pc,
}

fn go(op: Op, next: Pc) -> Step {
    Step { op, next }
}

/// The locks an actor holds when it is at `pc`: the lease, then the store.
pub fn held(pc: Pc) -> (Hold, Hold) {
    match pc {
        Pc::PullLooks
        | Pc::PullNaming
        | Pc::PullNamed
        | Pc::CreateLooks
        | Pc::CreateBundled
        | Pc::CreateRowed
        | Pc::CreateRefused
        | Pc::SettleHeld(_)
        | Pc::SettleDirGone(_)
        | Pc::SettleRowGone
        | Pc::BuildLooks
        | Pc::BuildPinned
        | Pc::BuildRefused => (Hold::No, Hold::Shared),
        Pc::PullPlans | Pc::PullPinned(_) => (Hold::Exclusive, Hold::Shared),
        Pc::PullCommit(_) | Pc::PullLayered(_) | Pc::PullRecorded | Pc::PullUnpinned => {
            (Hold::Exclusive, Hold::Shared)
        }
        Pc::PullLeased | Pc::PullDownloading(_) | Pc::PullLetGo => (Hold::Exclusive, Hold::No),
        Pc::SettleRmiTaken
        | Pc::SettleRmiRow
        | Pc::SettleRmiEnd
        | Pc::RmLooks(_)
        | Pc::RmDeleted
        | Pc::RmRefused
        | Pc::GcStaging
        | Pc::GcLooks
        | Pc::GcRemoving
        | Pc::GcEnd
        | Pc::UnownedHeld
        | Pc::UnownedEnd => (Hold::No, Hold::Exclusive),
        Pc::GcStaged => (Hold::Exclusive, Hold::Exclusive),
        Pc::PullStart
        | Pc::PullLeasing
        | Pc::CreateStart
        | Pc::SettleStart(_)
        | Pc::SettleRmiFree
        | Pc::RmStart(_)
        | Pc::ReleaseStart
        | Pc::GcStart
        | Pc::UnownedStart
        | Pc::BuildStart
        | Pc::BuildHolding
        | Pc::Done => (Hold::No, Hold::No),
    }
}

/// The step of an actor at `pc`.  At `Done` there is none: it answers
/// `Nop` and stays.
pub fn step(pc: Pc, obs: Obs) -> Step {
    match pc {
        Pc::PullStart => go(Op::Lock(Lock::Store, store_mode(Role::Use)), Pc::PullLooks),
        Pc::PullLooks => match pull_finds(obs.image, obs.layer) {
            Found::Stored => go(Op::Nop, Pc::PullNaming),
            Found::Fetch => go(Op::Unlock(Lock::Store), Pc::PullLeasing),
        },
        Pc::PullNaming => go(Op::AddNames, Pc::PullNamed),
        Pc::PullNamed => go(Op::Unlock(Lock::Store), Pc::Done),
        Pc::PullLeasing => go(Op::Lock(Lock::Lease, Mode::Exclusive), Pc::PullLeased),
        Pc::PullLeased => go(Op::Lock(Lock::Store, store_mode(Role::Use)), Pc::PullPlans),
        Pc::PullPlans => go(Op::Pin, Pc::PullPinned(obs.layer)),
        Pc::PullPinned(found) => go(Op::Unlock(Lock::Store), Pc::PullDownloading(found)),
        Pc::PullDownloading(found) => go(
            Op::Lock(Lock::Store, store_mode(Role::Use)),
            Pc::PullCommit(found),
        ),
        Pc::PullCommit(found) => go(Op::StoreLayer, Pc::PullLayered(found)),
        Pc::PullLayered(_) => go(Op::StoreImage, Pc::PullRecorded),
        Pc::PullRecorded => go(Op::Unpin, Pc::PullUnpinned),
        Pc::PullUnpinned => go(Op::Unlock(Lock::Store), Pc::PullLetGo),
        Pc::PullLetGo => go(Op::Unlock(Lock::Lease), Pc::Done),

        Pc::CreateStart => go(
            Op::Lock(Lock::Store, store_mode(Role::Use)),
            Pc::CreateLooks,
        ),
        Pc::CreateLooks => match create_verdict(obs.image) {
            Create::Go => go(Op::MakeDir, Pc::CreateBundled),
            Create::Refuse => go(Op::Nop, Pc::CreateRefused),
        },
        Pc::CreateBundled => go(Op::StoreRow, Pc::CreateRowed),
        Pc::CreateRowed | Pc::CreateRefused => go(Op::Unlock(Lock::Store), Pc::Done),

        Pc::SettleStart(rmi) => go(
            Op::Lock(Lock::Store, store_mode(Role::Use)),
            Pc::SettleHeld(rmi),
        ),
        Pc::SettleHeld(rmi) => go(Op::RemoveDir, Pc::SettleDirGone(rmi)),
        Pc::SettleDirGone(false) => go(Op::DeleteRow, Pc::SettleRowGone),
        Pc::SettleDirGone(true) => go(Op::Unlock(Lock::Store), Pc::SettleRmiFree),
        Pc::SettleRowGone => go(Op::Unlock(Lock::Store), Pc::Done),
        Pc::SettleRmiFree => go(
            Op::Lock(Lock::Store, store_mode(Role::Take)),
            Pc::SettleRmiTaken,
        ),
        Pc::SettleRmiTaken => go(Op::DeleteRow, Pc::SettleRmiRow),
        Pc::SettleRmiRow => match image_verdict(obs.image, obs.rows, obs.image_pinned, false) {
            Image::Go => go(Op::DeleteImage, Pc::SettleRmiEnd),
            Image::Absent | Image::InUse | Image::Pinned => go(Op::Nop, Pc::SettleRmiEnd),
        },
        Pc::SettleRmiEnd => go(Op::Unlock(Lock::Store), Pc::Done),

        Pc::RmStart(force) => go(
            Op::Lock(Lock::Store, store_mode(Role::Take)),
            Pc::RmLooks(force),
        ),
        Pc::RmLooks(force) => match image_verdict(obs.image, obs.rows, obs.image_pinned, force) {
            Image::Go => go(Op::DeleteImage, Pc::RmDeleted),
            Image::Absent | Image::InUse | Image::Pinned => go(Op::Nop, Pc::RmRefused),
        },
        Pc::RmDeleted => go(Op::Unlock(Lock::Store), Pc::ReleaseStart),
        Pc::ReleaseStart => go(Op::Lock(Lock::Store, store_mode(Role::Take)), Pc::GcLooks),
        Pc::RmRefused => go(Op::Unlock(Lock::Store), Pc::Done),

        Pc::GcStart => go(Op::Lock(Lock::Store, store_mode(Role::Take)), Pc::GcStaging),
        Pc::GcStaging => go(Op::TryLock(Lock::Lease, Mode::Exclusive), {
            if obs.free {
                Pc::GcStaged
            } else {
                Pc::GcLooks
            }
        }),
        Pc::GcStaged => go(Op::Unlock(Lock::Lease), Pc::GcLooks),
        Pc::GcLooks => match layer_verdict(obs.layer, obs.image, obs.rows, obs.pinned) {
            Layer::Remove => go(Op::Nop, Pc::GcRemoving),
            Layer::Keep => go(Op::Nop, Pc::GcEnd),
        },
        Pc::GcRemoving => go(Op::RemoveLayer, Pc::GcEnd),
        Pc::GcEnd => go(Op::Unlock(Lock::Store), Pc::Done),

        Pc::UnownedStart => go(Op::TryLock(Lock::Store, store_mode(Role::Take)), {
            if obs.free {
                Pc::UnownedHeld
            } else {
                Pc::Done
            }
        }),
        Pc::UnownedHeld => go(Op::RemoveOrphans, Pc::UnownedEnd),
        Pc::UnownedEnd => go(Op::Unlock(Lock::Store), Pc::Done),

        Pc::BuildStart => go(Op::Lock(Lock::Store, store_mode(Role::Use)), Pc::BuildLooks),
        Pc::BuildLooks => {
            if obs.image {
                go(Op::PinImage, Pc::BuildPinned)
            } else {
                go(Op::Nop, Pc::BuildRefused)
            }
        }
        Pc::BuildPinned => go(Op::Unlock(Lock::Store), Pc::BuildHolding),
        Pc::BuildRefused => go(Op::Unlock(Lock::Store), Pc::Done),
        Pc::BuildHolding => go(Op::UnpinImage, Pc::Done),

        Pc::Done => go(Op::Nop, Pc::Done),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obs(image: bool, layer: bool, rows: bool, pinned: bool) -> Obs {
        Obs {
            image,
            layer,
            rows,
            pinned,
            free: true,
            image_pinned: false,
        }
    }

    #[test]
    fn what_adds_holds_the_store_shared_and_what_takes_away_exclusive() {
        assert_eq!(store_mode(Role::Use), Mode::Shared);
        assert_eq!(store_mode(Role::Take), Mode::Exclusive);
    }

    #[test]
    fn an_image_is_stored_when_it_has_its_row_and_its_layers() {
        assert_eq!(pull_finds(true, true), Found::Stored);
        assert_eq!(pull_finds(true, false), Found::Fetch);
        assert_eq!(pull_finds(false, true), Found::Fetch);
        assert_eq!(pull_finds(false, false), Found::Fetch);
    }

    #[test]
    fn only_a_layer_nothing_names_nor_uses_nor_pins_is_removed() {
        for bits in 0..16u8 {
            let (present, named, used, pinned) =
                (bits & 1 != 0, bits & 2 != 0, bits & 4 != 0, bits & 8 != 0);
            let free = present && !named && !used && !pinned;
            assert_eq!(
                layer_verdict(present, named, used, pinned),
                if free { Layer::Remove } else { Layer::Keep }
            );
        }
    }

    #[test]
    fn an_image_goes_only_when_it_is_there_no_container_uses_it_and_no_build_keeps_it() {
        for bits in 0..16u8 {
            let (present, used, pinned, force) =
                (bits & 1 != 0, bits & 2 != 0, bits & 4 != 0, bits & 8 != 0);
            let want = if !present {
                Image::Absent
            } else if used {
                Image::InUse
            } else if pinned && !force {
                Image::Pinned
            } else {
                Image::Go
            };
            assert_eq!(image_verdict(present, used, pinned, force), want);
        }
    }

    /// A build pins the image under the store shared, only when it is
    /// there; an image it pins is left by a removal that is not forced,
    /// and taken by a forced one.
    #[test]
    fn a_build_pins_its_image_and_only_a_forced_removal_takes_it() {
        let kept = Obs {
            image_pinned: true,
            ..obs(true, true, false, false)
        };
        assert_eq!(step(Pc::BuildLooks, kept).op, Op::PinImage);
        assert_eq!(held(Pc::BuildLooks), (Hold::No, Hold::Shared));
        let gone = obs(false, true, false, false);
        assert_eq!(step(Pc::BuildLooks, gone).next, Pc::BuildRefused);
        assert_eq!(step(Pc::RmLooks(false), kept).op, Op::Nop);
        assert_eq!(step(Pc::RmLooks(true), kept).op, Op::DeleteImage);
        assert_eq!(step(Pc::SettleRmiRow, kept).op, Op::Nop);
        assert_eq!(step(Pc::BuildHolding, kept).op, Op::UnpinImage);
        assert_eq!(held(Pc::BuildHolding), (Hold::No, Hold::No));
    }

    #[test]
    fn a_create_needs_its_image_and_the_sweep_only_what_no_row_names() {
        assert_eq!(create_verdict(true), Create::Go);
        assert_eq!(create_verdict(false), Create::Refuse);
        assert!(orphan_goes(false));
        assert!(!orphan_goes(true));
    }

    /// Every program ends when it runs alone, with the world it needs, and
    /// lets go of what it took.
    #[test]
    fn a_run_alone_ends_and_lets_go_of_what_it_took() {
        let starts = [
            Pc::PullStart,
            Pc::CreateStart,
            Pc::SettleStart(false),
            Pc::SettleStart(true),
            Pc::RmStart(false),
            Pc::RmStart(true),
            Pc::GcStart,
            Pc::UnownedStart,
            Pc::BuildStart,
        ];
        for start in starts {
            // (image, layer, rows, pinned)
            let mut world = (true, true, false, false);
            let (mut pc, mut n) = (start, 0);
            while pc != Pc::Done {
                let s = step(pc, obs(world.0, world.1, world.2, world.3));
                match s.op {
                    Op::Pin => world.3 = true,
                    Op::Unpin => world.3 = false,
                    Op::StoreLayer => world.1 = true,
                    Op::StoreImage => world.0 = true,
                    Op::DeleteImage => world.0 = false,
                    Op::RemoveLayer => world.1 = false,
                    _ => {}
                }
                pc = s.next;
                n += 1;
                assert!(n < 30, "{start:?} does not end");
            }
            assert_eq!(held(pc), (Hold::No, Hold::No));
        }
    }

    /// The lease is only tried while the store is held, and the store is
    /// asked for with the lease held, never the other way: the order that
    /// leaves no deadlock.
    #[test]
    fn the_lease_is_waited_for_only_with_no_store_held() {
        let pcs = [
            Pc::PullStart,
            Pc::PullLooks,
            Pc::PullNaming,
            Pc::PullNamed,
            Pc::PullLeasing,
            Pc::PullLeased,
            Pc::PullPlans,
            Pc::PullPinned(true),
            Pc::PullDownloading(true),
            Pc::PullCommit(false),
            Pc::PullLayered(false),
            Pc::PullRecorded,
            Pc::PullUnpinned,
            Pc::PullLetGo,
            Pc::CreateStart,
            Pc::CreateLooks,
            Pc::CreateBundled,
            Pc::CreateRowed,
            Pc::CreateRefused,
            Pc::SettleStart(true),
            Pc::SettleHeld(true),
            Pc::SettleDirGone(true),
            Pc::SettleDirGone(false),
            Pc::SettleRowGone,
            Pc::SettleRmiFree,
            Pc::SettleRmiTaken,
            Pc::SettleRmiRow,
            Pc::SettleRmiEnd,
            Pc::RmStart(false),
            Pc::RmLooks(false),
            Pc::RmStart(true),
            Pc::RmLooks(true),
            Pc::BuildStart,
            Pc::BuildLooks,
            Pc::BuildPinned,
            Pc::BuildRefused,
            Pc::BuildHolding,
            Pc::RmDeleted,
            Pc::RmRefused,
            Pc::ReleaseStart,
            Pc::GcStart,
            Pc::GcStaging,
            Pc::GcStaged,
            Pc::GcLooks,
            Pc::GcRemoving,
            Pc::GcEnd,
            Pc::UnownedStart,
            Pc::UnownedHeld,
            Pc::UnownedEnd,
            Pc::Done,
        ];
        for pc in pcs {
            for bits in 0..32u8 {
                let o = Obs {
                    image: bits & 1 != 0,
                    layer: bits & 2 != 0,
                    rows: bits & 4 != 0,
                    pinned: false,
                    free: bits & 8 != 0,
                    image_pinned: bits & 16 != 0,
                };
                if let Op::Lock(Lock::Lease, _) = step(pc, o).op {
                    assert_eq!(held(pc).1, Hold::No, "{pc:?} waits for the lease");
                }
                if let Op::Lock(Lock::Store, _) = step(pc, o).op {
                    assert_eq!(held(pc).1, Hold::No, "{pc:?} asks for the store it holds");
                }
            }
        }
    }
}
