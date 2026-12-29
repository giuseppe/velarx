// SPDX-License-Identifier: Apache-2.0
//! The front of the builds: what a client asks (the spec of a frontend, the
//! request of the command line) made a build of the build service, with its
//! context (from a pipe, a directory descriptor or a directory of the host)
//! and its secrets and named contexts, and the progress told as events.
//! It works over the services and the configuration; the engine gives it
//! what is its own ([`Host`]: its events, the export of a container) and
//! says its errors to its clients.

mod cli;
mod credentials;
mod pipe;
mod spec;

pub use cli::{prepare_build, BrokerAgents, Build, LocalDirs, Source};
pub use credentials::{Asks, StreamAsker};
pub use pipe::PipeSource;
pub use spec::{build_of, build_prune, cli_events, dir_build_of, local_build_of, BuildRun};

use super::BuildService;
use crate::ByteStream;
use std::future::Future;
use std::sync::Arc;
use thiserror::Error;
use velarx_proto::buildspec::BuildEvent;
use velarx_types::ImageError;

/// What the builds of a process share.
pub struct Front {
    pub builds: Arc<BuildService>,
    pub config: Arc<velarx_config::Config>,
    /// The questions for credentials of the builds that stream their events
    pub asks: Arc<Asks>,
}

impl Front {
    pub fn new(builds: Arc<BuildService>, config: Arc<velarx_config::Config>) -> Self {
        Self {
            builds,
            config,
            asks: Default::default(),
        }
    }
}

/// What a build request did wrong or what failed: the kind says the answer
/// of the API.
#[derive(Debug, Error)]
pub enum FrontError {
    /// The request is not valid
    #[error("{0}")]
    Invalid(String),
    /// A path of the host the request names does not exist
    #[error("{0}")]
    NotFound(String),
    /// Nothing of the upload came for too long
    #[error("{0}")]
    Stalled(String),
    /// The upload is too large
    #[error("{0}")]
    TooLarge(String),
    /// As many builds run or wait as may
    #[error("{0}")]
    Busy(String),
    /// No room for the upload
    #[error("{0}")]
    NoRoom(String),
    #[error("{0}")]
    Failed(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Image(#[from] ImageError),
}

pub type FrontResult<T> = Result<T, FrontError>;

impl FrontError {
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::Invalid(message.into())
    }

    pub fn failed(message: impl std::fmt::Display) -> Self {
        Self::Failed(message.to_string())
    }
}

/// What the front needs of the engine it runs in.
#[async_trait::async_trait]
pub trait Host: Send + Sync {
    /// The event `action` (`build`, `remove`) of the image `id`.
    async fn image_event(&self, action: &str, id: &str);

    /// The tar of the root file system of the container `id`.
    async fn export(&self, id: &str) -> Result<ByteStream, String>;
}

/// Where the events of a build go, while its reader is there.
pub trait EventOut: Send {
    /// False when the reader is gone.
    fn send(&mut self, event: &BuildEvent) -> impl Future<Output = bool> + Send;

    /// The result of `f`, or none if the reader went away first.
    fn while_there<T: Send>(
        &self,
        f: impl Future<Output = T> + Send,
    ) -> impl Future<Output = Option<T>> + Send;
}
