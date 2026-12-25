// SPDX-License-Identifier: Apache-2.0
pub mod artifact;
pub mod boot;
pub mod build;
mod build_engine;
mod cancel;
mod cgroup;
pub mod cgroups_mode;
mod check;
pub mod checkpoint;
mod container;
pub use velarx_graph::cpview;
mod crarchive;
pub mod crcheckpoint;
mod crstats;
pub mod delegate;
mod etc_files;
mod exec;
mod gc;
pub mod hooks;
pub(crate) mod image;
pub use velarx_graph::imagecopy;
mod lifecycle;
mod logs;
pub mod metrics;
mod persist;
mod pod;
pub mod podlogs;
pub mod procpin;
pub mod reconcile;
mod reset;
mod retry;
pub mod sandbox;
pub mod scope;
mod secrets;
mod server;
mod supervise;
mod unowned;
mod volcheck;
pub mod volcopy;
mod volume;

/// The bytes an operation reads (an archive, a context) or writes, as they
/// come.
pub type ByteStream =
    std::pin::Pin<Box<dyn futures::Stream<Item = std::io::Result<bytes::Bytes>> + Send>>;

pub use build::*;
pub use build_engine::EngineBackend;
pub use cancel::Cancel;
pub use cgroup::*;
pub use check::*;
pub use container::*;
pub use crcheckpoint::{sweep_checkpoint_staging, CHECKPOINT_UPLOAD_MAX};
pub use etc_files::*;
pub use exec::{condition_of as exec_condition_of, ExecEvent, ExecStream};
pub use gc::*;
pub use image::*;
pub use lifecycle::conn::Input;
/// The file of a bundle that says why the seccomp notifier stopped the
/// container.
pub use lifecycle::notifier::MESSAGE_FILE as SECCOMP_NOTIFIER_MESSAGE;
/// The one driver call of a start, checked and written in the bundle (for the
/// tests that start a monitor with what the engine asked of a driver).
#[doc(hidden)]
pub use lifecycle::root_fd::start_mounts;
pub use lifecycle::{
    parse_signal, pod_digests_refusal, signal_name, stop_settings, verify_image_digests,
    AttachEvent, AttachStream, ContainerNotice, MemberImage, StartCheck, Stop, MONITOR_PID_FILE,
};
pub use logs::*;
pub use pod::*;
pub use reset::{claim_store, reset_store};
pub use retry::{retried, Attempt};
pub use secrets::*;
pub use server::*;
pub use velarx_wire::request::*;

pub use supervise::{Supervision, SystemdCgroups};
pub use volcheck::{VolumeCheck, VolumeFinding};
pub use volume::*;
