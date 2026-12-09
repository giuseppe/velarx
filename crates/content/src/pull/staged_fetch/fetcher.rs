// SPDX-License-Identifier: Apache-2.0
//! One fetcher of the list of a pull, its connections, and what a call learns of them.

use crate::fetcher::fetch::FetchEvent;
use crate::fetcher::fetch_client::{CallError, FetchConn, Scoping};
use std::sync::{Arc, Mutex};
use tracing::debug;
use velarx_base::sync::Locked;
use velarx_fetchwalk_core as fw;
use velarx_proto::transfer::{next, Failure, FailureClass, Step};
use velarx_types::ImageError;

pub(super) fn fetcher_error(party: &str, e: CallError) -> ImageError {
    use crate::fetcher::fetch::FetcherError;
    let (class, reason) = match e {
        CallError::Fetcher(FetcherError::Failed { failure }) => (failure.class, failure.reason),
        e @ CallError::NoMethod => (FailureClass::Unavailable, e.to_string()),
        e => (FailureClass::Transient, e.to_string()),
    };
    ImageError::transfer(party, class, reason)
}

/// What a `failed` event of the fetcher `party` is, as an error, and what the
/// walk does with it.
pub(super) fn failed_event(party: &str, is_origin: bool, event: &FetchEvent) -> (ImageError, Step) {
    let failure = event.failure.clone().unwrap_or_else(|| Failure {
        class: FailureClass::Failed,
        reason: "failed".into(),
    });
    failure_step(party, is_origin, failure)
}

/// What a failure of the fetcher `party` is, as an error, and what the walk
/// does with it.
pub(super) fn failure_step(party: &str, is_origin: bool, failure: Failure) -> (ImageError, Step) {
    let step = next(failure.class, is_origin);
    (
        ImageError::transfer(party, failure.class, failure.reason),
        step,
    )
}

/// What a fetcher that did not bring what it claims did: `Contradicted`
/// (what the checks of a staged file and of a table of contents say) is that
/// fetcher's, and nobody else is asked.
pub(super) fn by(party: &str, object: &str, e: ImageError) -> ImageError {
    match e {
        ImageError::Contradicted(why) => {
            ImageError::transfer_of(party, object.to_string(), FailureClass::Invalid, why)
        }
        e => e,
    }
}

/// The per-call connections this process has open to fetchers, at most:
/// below the limit a fetcher keeps for one client (`[services]
/// max_per_client`), so a busy engine waits for one of its own calls
/// instead of being refused.
const CONNECTIONS: usize = 128;

pub(crate) static CONNECTED: std::sync::LazyLock<Arc<tokio::sync::Semaphore>> =
    std::sync::LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(CONNECTIONS)));

/// A fetcher of `[pull] sources` other than the registry fetcher (a socket
/// of `[[sources.external]]`), as the engine connected to it.
pub struct Link {
    /// Its name in `[pull] sources`
    pub name: String,
    pub conn: FetchConn,
    /// How long it may be silent in a call (`idle_timeout_secs`)
    pub idle: std::time::Duration,
}

/// How long a fetcher of a test may be silent in a call (the default of
/// `[pull] idle_timeout_secs`).
#[cfg(test)]
pub(crate) const TEST_IDLE: std::time::Duration = std::time::Duration::from_secs(120);

/// One fetcher of the list of a pull: the connection that has its scope.
pub(super) struct Fetcher {
    pub(super) name: String,
    /// Calls with replies to come go on connections it gives
    pub(super) control: tokio::sync::Mutex<FetchConn>,
    /// How long it may be silent in a call
    pub(super) idle: std::time::Duration,
    pub(super) max_objects: usize,
    /// It announces `reuse`: it is given the chunks of the store
    pub(super) reuse: bool,
    /// It announces `handover`: it hands the small files it fetches over as
    /// descriptors when the pull keeps them in the engine
    pub(super) handover: bool,
    /// It announces `table`: it is asked for the layers that have a binary
    /// table, which it finds and reads
    pub(super) table: bool,
    /// Its connection failed (the peer restarted, the socket went): the
    /// scope it was given is gone with it
    pub(super) lost: std::sync::atomic::AtomicBool,
    /// The scope the registry fetcher is given by the first call that needs
    /// it (none: it has it, or is not the registry's)
    pub(super) pending: Mutex<Option<Pending>>,
}

/// What `Open` gives the registry fetcher.
pub(super) struct Pending {
    pub(super) verity: bool,
    pub(super) repository: String,
    pub(super) tls_verify: bool,
    /// The JSON of a `RegistryAccess`
    pub(super) access: Option<zeroize::Zeroizing<Vec<u8>>>,
}

/// What one call learnt of the fetchers of the list: the breaker.  One
/// whose connection failed is not asked again by this call, and by no
/// other: a fetcher that failed once (a peer that was away) is asked again
/// by the next call of a service that lives on.
pub(super) struct Breaker {
    broken: Vec<std::sync::atomic::AtomicBool>,
    /// Why each tripped
    pub(super) why: Vec<Mutex<Option<String>>>,
}

impl Breaker {
    pub(super) fn new(fetchers: usize) -> Self {
        Self {
            broken: (0..fetchers).map(|_| Default::default()).collect(),
            why: (0..fetchers).map(|_| Mutex::default()).collect(),
        }
    }

    pub(super) fn usable(&self, at: usize) -> bool {
        !self.broken[at].load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The call to `fetcher` failed with `e`: it is not asked again by this
    /// call, and if its connection failed, its scope is gone, unless
    /// `tripped` says that no connection for now is not a fetcher that
    /// failed.
    pub(super) fn trip(&self, at: usize, fetcher: &Fetcher, e: &CallError) {
        let tripped = fw::tripped(fault(e));
        if tripped.loses {
            fetcher
                .lost
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
        if tripped.trips {
            self.distrust(at, fetcher, &e.to_string());
        }
    }

    /// Some fetcher of the list is not asked again by this call.
    pub(super) fn any_tripped(&self) -> bool {
        self.broken
            .iter()
            .any(|b| b.load(std::sync::atomic::Ordering::Relaxed))
    }

    /// `fetcher` said what is not so (a file staged that is not): it is
    /// not asked again by this call.
    pub(super) fn distrust(&self, at: usize, fetcher: &Fetcher, why: &str) {
        debug!(
            "The fetcher {} is not asked again by this call: {why}",
            fetcher.name
        );
        self.broken[at].store(true, std::sync::atomic::Ordering::Relaxed);
        self.why[at].locked().get_or_insert_with(|| why.to_string());
    }
}

impl Fetcher {
    /// A connection for one call, and the place of it among those of the
    /// process ([`CONNECTIONS`]): held while the connection is used.  The
    /// fetcher is silent for its idle time at most, as in a call.
    pub(super) async fn connection(
        &self,
    ) -> Result<(FetchConn, tokio::sync::OwnedSemaphorePermit), CallError> {
        let permit = CONNECTED
            .clone()
            .acquire_owned()
            .await
            .map_err(|e| CallError::Protocol(e.to_string()))?;
        let mut control = self.control().await?;
        let conn = crate::idle::within(self.idle, control.connect()).await?;
        Ok((conn, permit))
    }

    /// The scope still to open (registry fetcher only).
    pub(super) fn pending(&self) -> std::sync::MutexGuard<'_, Option<Pending>> {
        self.pending.locked()
    }

    /// The control connection, with its scope open: the registry fetcher is
    /// given its scope by the first call that reaches it, so a pull that
    /// the other fetchers serve never opens it.
    pub(super) async fn control(
        &self,
    ) -> Result<tokio::sync::MutexGuard<'_, FetchConn>, CallError> {
        let mut control = self.control.lock().await;
        let Some(scope) = self.pending().take() else {
            return Ok(control);
        };
        let opened = async {
            let access = scope
                .access
                .as_ref()
                .map(|a| velarx_base::sealed::sealed_memory(a))
                .transpose()?;
            let opened = control.open(Scoping {
                verity: scope.verity,
                source: Some(&scope.repository),
                tls_verify: Some(scope.tls_verify),
                mirrors: true,
                target: None,
                access,
                idle: self.idle,
            });
            crate::idle::within(self.idle, opened).await
        };
        // (a scope that failed to open is no scope: the next call opens it
        // again, and fails as this one did)
        if let Err(e) = opened.await {
            *self.pending() = Some(scope);
            return Err(e);
        }
        Ok(control)
    }
}

/// What the walk makes of the error of a call.
pub(super) fn fault(e: &CallError) -> fw::Fault {
    use crate::fetcher::fetch::FetcherError;
    match e {
        CallError::Fetcher(FetcherError::Busy { .. }) => fw::Fault::Busy,
        CallError::Io(_) => fw::Fault::Io,
        CallError::Fetcher(FetcherError::InvalidArgument { .. }) => fw::Fault::Refused,
        _ => fw::Fault::Other,
    }
}

/// Whether the error of a call is a refusal: the fetcher refused the
/// request itself (it is wrong for every fetcher), not what it lacks.
pub(super) fn refused(e: &CallError) -> bool {
    matches!(fault(e), fw::Fault::Refused)
}
