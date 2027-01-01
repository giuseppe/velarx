// SPDX-License-Identifier: Apache-2.0
//! Builds from a Containerfile.
//!
//! Every RUN, COPY and ADD is a commit: RUN runs in a container of the
//! current image and its upper directory is committed; COPY and ADD fill a new directory in a confined worker
//! (`worker`), which is committed on top of the current image.  The other
//! instructions change the configuration, committed with the next layer
//! (or at the end of the stage).  Each commit is an image.  With `layers`
//! (the default) the intermediate images stay, recorded in the build cache
//! by their parent and the key of their step (what the commit is made of:
//! the command and its environment, or the digest of the files copied), and
//! a step whose key is there on the same parent takes the image; without,
//! they are removed at the end.  `--squash` merges the changes of the last
//! stage into one layer on top of its base (and does not use the cache);
//! `--squash-all` replaces the image of the last stage by one whose only
//! layer is its merged tree (the steps use the cache).
//!
//! The build reaches the engine (its images, registries, build cache and
//! containers) only through [`BuildBackend`], whose one implementation is
//! a client of `org.velarx.Engine` ([`varlink`]).  The binary
//! `velarx-build` runs the builds of its command line ([`cli`]) and serves
//! those of the frontends ([`builder`]).

mod admission;
mod args;
mod backend;
mod base;
pub mod builder;
#[cfg(feature = "buildkit")]
mod buildkit;
mod cache;
mod cancel;
pub mod cli;
mod commit;
mod context;
pub mod copy;
mod copystep;
pub mod entitlement;
pub mod entry;
pub mod filecache;
pub mod front;
pub mod git;
mod helper;
mod imagetree;
mod mounted;
mod mounts;
mod options;
mod policy;
mod remote;
mod run;
mod runmount;
mod sbom;
mod schedule;
mod selinux;
mod service;
mod squash;
mod stage;
mod state;
mod util;
pub mod varlink;
pub mod worker;

pub use admission::*;
use args::*;
pub use backend::*;
use base::*;
pub use cancel::Cancel;
pub use context::*;
use copy::{CopyJob, Item, ParentDir, Source};
use copystep::*;
use imagetree::*;
pub use mounted::MountedImage;
pub use options::*;
use rustix::fd::{AsFd, OwnedFd};
use rustix::fs::{Mode, OFlags, ResolveFlags};
use schedule::*;
use serde_json::{json, Map, Value};
pub use service::*;
pub(crate) use state::*;
use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use thiserror::Error;
use tokio::sync::mpsc;
use tracing::{info, warn};
pub use util::{blocking, new_id, off_thread, ByteStream};
use velarx_archive::dirtar;
pub use velarx_files::build_cache::{cache_mounts_dir, context_files_dir, prune_cache_mounts};
use velarx_proto::buildwork::ConfigEdit;
use velarx_proto::buildwork::{LayerCommit, Walk, WalkMtime, WalkRoot};
use velarx_proto::request::CreateContainerRequest;
use velarx_proto::workload::TransferProgress;
use velarx_types::digest::{Algorithm, Digest, DigestWriter};
use velarx_types::ImageError;
pub use velarx_wire::parse::{Containerfile, Ignore, Instr};
use velarx_wire::request::NetworkMode;
use velarx_wire::{parse, redact};
use worker::{JobSource, Runner};

#[derive(Error, Debug)]
pub enum BuildError {
    #[error("{0}")]
    Parse(String),
    #[error("{0}")]
    StepFailed(String),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("image error: {0}")]
    Image(#[from] ImageError),
    #[error("container error: {0}")]
    Container(String),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("the build was cancelled")]
    Cancelled,
}

pub type BuildResult<T> = Result<T, BuildError>;

/// How the files of a commit's directory are read, as the walk of the
/// commit says.
pub fn walk_options(w: &Walk) -> dirtar::Options {
    dirtar::Options {
        exclude: w.exclude.clone(),
        root: match w.root {
            WalkRoot::Never => dirtar::Root::Never,
            WalkRoot::Changed => dirtar::Root::Changed,
            WalkRoot::Always => dirtar::Root::Always,
        },
        mtime: match w.mtime {
            WalkMtime::Keep => dirtar::Mtime::Keep,
            WalkMtime::Fixed(t) => dirtar::Mtime::Fixed(t),
            WalkMtime::Clamp(t) => dirtar::Mtime::Clamp(t),
        },
        ..Default::default()
    }
}

/// What a build tells as it goes.
#[derive(Debug, Clone)]
pub enum BuildProgress {
    Started {
        total_steps: usize,
    },
    /// `instruction` is the line to show (`[1/2] STEP 1/5: FROM alpine`).
    StepStarted {
        step: usize,
        instruction: String,
    },
    /// What the build says of a step (`COMMIT`, `--> ID`): buildah's
    /// standard output, which `--quiet` leaves out.
    StepOutput {
        step: usize,
        output: String,
    },
    /// What a RUN writes, on the stream it writes it to (`--quiet` keeps it).
    RunOutput {
        step: usize,
        stderr: bool,
        output: String,
    },
    /// The pulls of the bases: buildah's report writer, the standard error
    /// (nothing with `--quiet`).
    Report {
        output: String,
    },
    StepCompleted {
        step: usize,
    },
    /// The build for a platform of several starts (`os/arch[/variant]`).
    Platform {
        platform: String,
    },
    /// A blob the step pulls, writes or stores.
    Blob(TransferProgress),
    Completed {
        image_id: String,
    },
    Error {
        message: String,
    },
}
