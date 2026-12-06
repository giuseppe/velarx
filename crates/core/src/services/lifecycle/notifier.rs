// SPDX-License-Identifier: Apache-2.0
//! The seccomp notifier of a container (CRI-O's
//! `io.kubernetes.cri-o.seccompNotifierAction`), as the engine sees it: the
//! system calls the profile of the container refuses with an error wait for
//! its monitor (`velarx_runtime::monitor::notifier`), which answers them
//! with the same error for the life of the container, whether an engine runs
//! or not, and with the action `stop` stops the container.
//!
//! The engine rewrites the profile when the container starts, so that what
//! it denies is notified to a socket of its state directory, and tells the
//! monitor which socket and action.  When it is connected it hears of the
//! calls: it logs them, and says in the bundle why the container was
//! stopped.  The monitor drops what the engine is not there to hear.

use super::*;
use serde_json::Value;
pub use velarx_runtime::monitor::notifier::{action_of, Action};
use velarx_runtime::monitor::notifier::{is_notifier_socket, rewrite, NotifierConfig};
use velarx_wire::monitor::proto::SeccompCall;

/// The annotation of the request that asks for the notifier: `stop` or
/// empty (the calls are only logged).
pub use velarx_proto::request::SECCOMP_NOTIFIER_ACTION as ACTION_ANNOTATION;

/// The file of the bundle that says why the notifier stopped the container.
pub const MESSAGE_FILE: &str = "seccomp-notifier.message";

impl ContainerService {
    /// Make the container `id` notify, when its request asked for it: the
    /// profile of `bundle` is rewritten, and what the monitor needs to bind
    /// the socket and answer is returned.
    pub(super) fn prepare_notifier(
        self: &Arc<Self>,
        id: &str,
        bundle: &Path,
        config: &ContainerConfig,
    ) -> ContainerResult<Option<NotifierConfig>> {
        let invalid = |m: String| ContainerError::InvalidArgument(m);
        let Some(value) = config.options.annotations.get(ACTION_ANNOTATION) else {
            self.refuse_foreign_listener(bundle)?;
            return Ok(None);
        };
        let action = action_of(value).map_err(invalid)?;
        // (a name of this start alone)
        let mut unique = [0u8; 6];
        rustix::rand::getrandom(&mut unique, rustix::rand::GetRandomFlags::empty())
            .map_err(io::Error::from)?;
        let unique: String = unique.iter().map(|b| format!("{b:02x}")).collect();
        let socket = self
            .state_dir
            .join(format!("sn-{}-{unique}.sock", &id[..id.len().min(12)]));
        if socket.as_os_str().len() >= 100 {
            return Err(invalid(format!(
                "the path of the notifier's socket is too long: {}",
                socket.display()
            )));
        }
        let path = bundle.join("config.json");
        let mut spec: Value = serde_json::from_slice(&std::fs::read(&path)?)
            .map_err(|e| ContainerError::Io(io::Error::other(e)))?;
        let old = spec["linux"]["seccomp"]["listenerPath"]
            .as_str()
            .map(PathBuf::from);
        let errnos = rewrite(&mut spec, &socket.to_string_lossy()).map_err(invalid)?;
        std::fs::write(
            &path,
            serde_json::to_vec(&spec).map_err(|e| ContainerError::Io(io::Error::other(e)))?,
        )?;
        // (the socket of an earlier start of this container, of a monitor
        // that ended; a path of the profile that is not one of ours is the
        // user's)
        let own = format!("sn-{}-", &id[..id.len().min(12)]);
        let is_own = |o: &Path| {
            is_notifier_socket(&self.state_dir, o)
                && o.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(&own))
        };
        if let Some(old) = old.filter(|o| is_own(o)) {
            let _ = std::fs::remove_file(old);
        }
        let _ = std::fs::remove_file(bundle.join(MESSAGE_FILE));
        Ok(Some(NotifierConfig {
            socket,
            state_dir: self.state_dir.clone(),
            stop: action == Action::Stop,
            errnos,
        }))
    }

    fn refuse_foreign_listener(&self, bundle: &Path) -> ContainerResult<()> {
        let text = std::fs::read_to_string(bundle.join("config.json"))?;
        foreign_listener(&self.state_dir, &text)
    }

    /// The monitor of the container `id` answered a call its profile
    /// denies: the engine logs it, and with the action `stop` says in the
    /// bundle why the container was stopped.
    pub(super) async fn seccomp_called(&self, id: &str, call: &SeccompCall) {
        warn!(
            "seccomp notifier of {id}: {}, which the profile denies, has been called {} time(s) (the last by the process {})",
            call.call, call.times, call.pid
        );
        if call.stopped {
            let message = self.bundle_dir(id).join(MESSAGE_FILE);
            let text = format!(
                "seccomp notifier: the container called {}, which its profile denies, and was stopped",
                call.call
            );
            // (written before the events that follow are handled: the exit
            // is told after this one)
            if let Err(e) = velarx_runtime::off_thread(move || std::fs::write(&message, text)).await
            {
                warn!("cannot write the message of the seccomp notifier of {id}: {e}");
            }
        }
    }
}

/// A container with no notifier whose profile (in the configuration `text`)
/// names a socket of a notifier (of `state_dir`) would send its listener to
/// the notifier of another container: refused.  Another path is the user's
/// own listener.
fn foreign_listener(state_dir: &Path, text: &str) -> ContainerResult<()> {
    if !text.contains("listenerPath") {
        return Ok(());
    }
    let spec: Value =
        serde_json::from_str(text).map_err(|e| ContainerError::Io(io::Error::other(e)))?;
    match spec["linux"]["seccomp"]["listenerPath"].as_str() {
        Some(path) if is_notifier_socket(state_dir, Path::new(path)) => {
            Err(ContainerError::InvalidArgument(format!(
                "the seccomp profile names {path}, a socket of the seccomp notifier of the engine"
            )))
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_profile_without_a_notifier_may_not_name_the_socket_of_one() {
        let state = Path::new("/run/velarx");
        let spec = |path: &str| {
            format!(
                r#"{{"linux": {{"seccomp": {{"defaultAction": "SCMP_ACT_ALLOW", "listenerPath": "{path}"}}}}}}"#
            )
        };
        assert!(foreign_listener(state, &spec("/run/velarx/sn-abc-01.sock")).is_err());
        // a listener of the user's own, and a profile with none
        assert!(foreign_listener(state, &spec("/run/user/1000/my.sock")).is_ok());
        assert!(foreign_listener(state, r#"{"linux": {}}"#).is_ok());
    }
}
