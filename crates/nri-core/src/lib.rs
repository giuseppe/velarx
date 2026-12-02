// SPDX-License-Identifier: Apache-2.0
//! What NRI plugins may change in a container, in plain data and plain
//! functions: no dependency, no I/O.  NRI is the plugin interface of
//! containerd and CRI-O; velarx runs its protocol in the CRI frontend
//! (`velarx-cri`), and the engine, which builds the container, applies and
//! polices what the plugins asked for.  This crate is what both share.
//!
//! # The API in short
//!
//! The frontend, for the creation of one container:
//!
//! 1. makes a [`Merged`] and, for each plugin in the order of their index,
//!    converts its `CreateContainerResponse` to an [`Adjustment`] and calls
//!    [`Merged::merge`].  A [`Conflict`] fails the creation (its `Display`
//!    is the text nri's Go code gives).  Between plugins, [`apply`] of
//!    [`Merged::adjustment`] on a copy of the [`Spec`] gives the container
//!    the next plugin is shown.
//! 2. for the updates a plugin answers for other containers, calls
//!    [`Updates::merge`] (an [`UpdateError`] fails the call); the merged
//!    updates are [`Updates::updates`].
//! 3. sends [`Merged::adjustment`] and [`Merged::owners`] to the plugins
//!    that validate, and the adjustment to the engine.
//!
//! The engine, with the [`Spec`] it generated and its [`Facts`]:
//!
//! 1. makes the CDI devices the plugins name (it resolves them with its
//!    own trust check), so that the next steps see what they add;
//! 2. calls [`apply`] on the spec with them;
//! 3. fills [`Facts::linked`] and [`Facts::own_linked`] with the paths of
//!    mounts and devices that have a symbolic link of the image (or of the
//!    directory of a `--rootfs` container) among their components (the
//!    policy compares text and refuses such a path: it does not follow a
//!    link);
//! 4. calls [`policy::check`] on the [`Merged`] with the [`Policy`] of its
//!    configuration and the [`Facts`] of the container: a
//!    [`Refusal`] names the plugin and the rule and fails the creation (and
//!    [`policy::check_update`] on the [`Updates`], before the engine amends
//!    running containers);
//! 5. calls [`policy::kept`] on the spec as the engine generated it (before
//!    the CDI devices) and the result: the invariants that the
//!    check is meant to give, as a function of the two specs, which also
//!    hold what the CDI devices added to the rules of what a plugin adds.  It states
//!    in Rust what `tools/verify/nri-model` proves of a model of the rules
//!    written by hand; `kept` itself is tested, not proved.
//!
//! Resources of a running container change with [`Resources::apply`].
//!
//! # Rules
//!
//! The merge rules (one owner per field and per key, no winner, who may
//! take what back) are in the header of the `owners` module and are those
//! of containerd/nri, where its main branch fixes what its v0.12.5 got
//! wrong: the removal of an environment variable or a device of the
//! container is kept (v0.12.5 lost it); a resource limit of a type is one
//! entry, whichever way the type is spelled; the update of the pids limit
//! is read from the update.  The policy (what the engine refuses of a
//! plugin) is in the header of `policy`.
//!
//! NRI is on by default in `velarx-cri`: its socket is bound when the
//! frontend starts, a missing directory of plugins is no error, and a
//! socket that cannot be bound is a warning unless `--nri` was given.  That
//! is the frontend's, not this crate's.
//!
//! The crate is not translated to Lean: `tools/verify/nri-model` is a
//! model of its rules written by hand, and what it proves is proved of the
//! model, not of this code.  The tests here restate the same rules
//! plainly, and they and the fuzz targets (`nri_merge`, `nri_apply`) run
//! [`policy::kept`] on random adjustments; that is what ties the code to
//! the model.

pub mod adjust;
pub mod field;
pub mod fuzzing;
pub mod model;
pub mod owners;
pub mod path;
pub mod policy;
pub mod update;

pub use adjust::apply;
pub use field::Field;
pub use model::{
    Adjustment, Args, Cpu, Device, DeviceRule, Edit, Hook, Hooks, Hugepage, IoPriority, KeyValue,
    Memory, MemoryPolicy, Mount, Namespace, NetDevice, Rdt, RdtEdit, Resources, Rlimit, Scheduler,
    Seccomp, SeccompPolicy, Spec, Syscall, SyscallArg, Update,
};
pub use owners::{Conflict, Merged, Owners, ResourceMerge, UpdateError, Updates};
pub use policy::{Facts, Policy, Refusal, Rule};
