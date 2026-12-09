// SPDX-License-Identifier: Apache-2.0
//! The frontends that hold the engine, and the descriptors they pass.

use super::*;

/// The frontends that hold an engine a frontend started (no service manager
/// starts it): each passed the end of a socket with `Hold` and keeps the
/// other.  The engine lives while the frontend that started it does, and
/// while any of these does; a hold also keeps an engine that leaves when
/// idle from leaving.  Once the engine decided to stop ([`Holds::none`]
/// returned) it takes no more holds: a frontend that comes then is refused
/// and starts the engine again.
#[derive(Clone, Default)]
pub struct Holds(Arc<HoldsInner>);

impl std::ops::Deref for Holds {
    type Target = HoldsInner;

    fn deref(&self) -> &HoldsInner {
        &self.0
    }
}

/// What the clones of [`Holds`] share.
#[derive(Default)]
pub struct HoldsInner {
    /// How many hold the engine, and whether it stopped taking holds
    state: tokio::sync::watch::Sender<(usize, bool)>,
    /// The connections of the service, when it is served
    pub(super) activity: std::sync::OnceLock<Arc<Activity>>,
    /// A copy of the end of each hold, for a restart of the engine, which
    /// executes the program again: the hold goes on, its frontend sees
    /// nothing
    kept: std::sync::Mutex<Vec<(u64, OwnedFd)>>,
    next: std::sync::atomic::AtomicU64,
}

/// The ends of the holds refused because the engine stops: open until the
/// process exits (or executes a new engine), which their frontends wait
/// for.  Not a field of [`Holds`]: those are dropped when the service ends,
/// before the process has finished with the store.
pub(super) static LATE: std::sync::Mutex<Vec<std::os::unix::net::UnixStream>> =
    std::sync::Mutex::new(Vec::new());

/// The most refused hold ends kept open at once: a client that opens
/// connections while the engine stops cannot exhaust its descriptors, the
/// excess is closed (the refusal it sees is the same).
pub(super) const MAX_LATE: usize = 64;

/// Keep `stream` open in `late` unless `cap` ends are kept already.
pub(super) fn keep_late(
    late: &mut Vec<std::os::unix::net::UnixStream>,
    stream: std::os::unix::net::UnixStream,
    cap: usize,
) -> bool {
    if late.len() >= cap {
        return false;
    }
    late.push(stream);
    true
}

/// The variable that names the descriptors of the holds a restarted engine
/// gets: their numbers, separated by commas.
pub const HOLD_FDS_ENV: &str = "VELARX_HOLD_FDS";

/// The most holds at once.
pub(super) const MAX_HOLDS: usize = 64;

/// A hold, counted while it lives (and the service busy while it lives).
pub(super) struct Hold {
    holds: Holds,
    id: u64,
    _busy: Option<activation::Busy>,
}

impl Drop for Hold {
    fn drop(&mut self) {
        let id = self.id;
        self.holds.kept.locked().retain(|(i, _)| *i != id);
        self.holds.state.send_modify(|(n, _)| *n -= 1);
    }
}

/// Why a hold is refused.
#[derive(Debug, PartialEq)]
pub(super) enum NoHold {
    Stopping,
    TooMany,
    Failed(String),
}

impl std::fmt::Display for NoHold {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Stopping => f.write_str("the engine is stopping"),
            Self::TooMany => write!(f, "at most {MAX_HOLDS} holds"),
            Self::Failed(why) => f.write_str(why),
        }
    }
}

impl Holds {
    /// Count a hold whose end is `keep` (a copy, for a restart).
    pub(super) fn add(&self, keep: OwnedFd) -> Result<Hold, NoHold> {
        let mut refused = None;
        self.state.send_if_modified(|(n, stopping)| {
            refused = if *stopping {
                Some(NoHold::Stopping)
            } else if *n >= MAX_HOLDS {
                Some(NoHold::TooMany)
            } else {
                None
            };
            if refused.is_none() {
                *n += 1;
            }
            refused.is_none()
        });
        match refused {
            Some(why) => Err(why),
            None => {
                let id = self.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                self.kept.locked().push((id, keep));
                Ok(Hold {
                    holds: self.clone(),
                    id,
                    _busy: self.activity.get().map(activation::Busy::new),
                })
            }
        }
    }

    /// Copies of the ends of the holds, to pass to the engine that executes
    /// this program again.
    pub fn fds(&self) -> io::Result<Vec<OwnedFd>> {
        self.kept
            .locked()
            .iter()
            .map(|(_, fd)| Ok(rustix::io::fcntl_dupfd_cloexec(fd, 10)?))
            .collect()
    }

    /// Hold the engine with `fd`, the end of a hold a previous engine
    /// process had; on the runtime that is current.
    pub fn adopt(&self, fd: OwnedFd) {
        if let Err(e) = self.watch(fd) {
            warn!("cannot keep a hold across the restart: {e}");
        }
    }

    /// Count the hold of the socket `fd` while the other end is open.  A
    /// refusal because the engine stops keeps `fd` open: its frontend sees
    /// it hang up when the engine has exited.
    pub(super) fn watch(&self, fd: OwnedFd) -> Result<(), NoHold> {
        use tokio::io::AsyncReadExt;
        let keep =
            rustix::io::fcntl_dupfd_cloexec(&fd, 10).map_err(|e| NoHold::Failed(e.to_string()))?;
        let stream = std::os::unix::net::UnixStream::from(fd);
        let hold = match self.add(keep) {
            Ok(hold) => hold,
            Err(NoHold::Stopping) => {
                keep_late(&mut LATE.locked(), stream, MAX_LATE);
                return Err(NoHold::Stopping);
            }
            Err(why) => return Err(why),
        };
        stream
            .set_nonblocking(true)
            .map_err(|e| NoHold::Failed(e.to_string()))?;
        let mut stream =
            tokio::net::UnixStream::from_std(stream).map_err(|e| NoHold::Failed(e.to_string()))?;
        tokio::spawn(async move {
            let _hold = hold;
            let mut byte = [0u8; 1];
            // (nothing is ever sent: a read returns when it is closed)
            while stream.read(&mut byte).await.is_ok_and(|n| n > 0) {}
        });
        Ok(())
    }

    /// Something running for a frontend (a stream), that keeps the engine
    /// from leaving when idle until it is dropped.
    pub(super) fn busy(&self) -> Option<activation::Busy> {
        self.activity.get().map(activation::Busy::new)
    }

    /// The service of these holds: a hold keeps it from leaving when idle.
    pub(super) fn served_by(&self, activity: &Arc<Activity>) {
        let _ = self.activity.set(activity.clone());
    }

    /// How many hold the engine.
    pub fn count(&self) -> usize {
        self.state.borrow().0
    }

    /// Return when no frontend holds the engine; from then on it takes no
    /// more holds (the engine stops: one that came now would be lost).
    pub async fn none(&self) {
        let mut rx = self.state.subscribe();
        loop {
            let _ = rx.wait_for(|(n, _)| *n == 0).await;
            // (a hold may come between the wait and here)
            let stopped = self.state.send_if_modified(|(n, stopping)| {
                *stopping = *n == 0;
                *stopping
            });
            if stopped {
                return;
            }
        }
    }
}

/// The holds a previous process of this engine passed on
/// ([`HOLD_FDS_ENV`]).
///
/// Call it once, early, before anything else adopts descriptors.
pub fn take_hold_fds(startup: &velarx_sys::fd::Startup) -> Vec<OwnedFd> {
    use std::os::fd::IntoRawFd;
    // (the variable is ours, but the environment is not to be trusted:
    // numbers of digits only, at most MAX_HOLDS, each descriptor checked)
    let numbers: Vec<i32> = std::env::var(HOLD_FDS_ENV)
        .unwrap_or_default()
        .split(',')
        .filter(|v| !v.is_empty() && v.len() <= 9 && v.bytes().all(|b| b.is_ascii_digit()))
        .filter_map(|v| v.parse::<i32>().ok())
        .filter(|fd| *fd > 2)
        .take(MAX_HOLDS)
        .collect();
    std::env::remove_var(HOLD_FDS_ENV);
    numbers
        .into_iter()
        .filter_map(|fd| {
            // (a number that is no descriptor is not ours to close; one
            // that is no hold is not taken, nor closed, nor passed to a child)
            let owned = startup.adopt(fd)?;
            if rustix::io::fcntl_setfd(&owned, rustix::io::FdFlags::CLOEXEC).is_ok()
                && is_hold_socket(std::os::fd::AsFd::as_fd(&owned))
            {
                Some(owned)
            } else {
                let _ = owned.into_raw_fd();
                None
            }
        })
        .collect()
}

/// Whether `fd` may be the end of a hold: a connected unix stream socket
/// (not a listener) whose peer is a user that may hold the engine.
pub(super) fn is_hold_socket(fd: std::os::fd::BorrowedFd<'_>) -> bool {
    use rustix::net::sockopt;
    matches!(
        sockopt::socket_type(fd),
        Ok(rustix::net::SocketType::STREAM)
    ) && matches!(sockopt::socket_domain(fd), Ok(d) if d == rustix::net::AddressFamily::UNIX)
        && matches!(sockopt::socket_acceptconn(fd), Ok(false))
        && sockopt::socket_peercred(fd).is_ok_and(|c| velarx_base::ipc::trusted_uid(c.uid.as_raw()))
}

// (last in the file: the lint of `testing.rs` takes what follows the first
// `#[cfg(test)]` of a file for test code)
#[cfg(test)]
impl Holds {
    /// Return once `n` hold the engine (at once when they do).
    pub async fn wait_count(&self, n: usize) {
        let _ = self
            .state
            .subscribe()
            .wait_for(|(held, _)| *held == n)
            .await;
    }
}
