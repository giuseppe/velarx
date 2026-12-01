// SPDX-License-Identifier: Apache-2.0
//! NRI, the Node Resource Interface: the plugins of a node that follow the
//! pods and containers of the CRI and may change what a container is made
//! with.  This frontend is the runtime side of the protocol; the engine
//! applies what the plugins ask for to the container it makes and polices
//! it (`velarx_nri_core::policy`).
//!
//! - [`adaptation`]: the plugins that connect, their registration, the
//!   calls to them and what becomes of a plugin that fails;
//! - [`convert`]: the protobuf messages of NRI and the plain model of
//!   `velarx-nri-core`, one into the other;
//! - [`view`]: the pods and containers of the engine as NRI shows them;
//! - [`host`]: the engine as the state the plugins are synchronized with and
//!   the hands that change containers when plugins ask.

pub mod adaptation;
pub mod containers;
pub mod convert;
pub mod create;
pub mod host;
pub mod pods;
pub mod state;
pub mod updates;
pub mod view;

pub use adaptation::{
    Adaptation, Config, Eviction, Failure, Host, Named, Notice, Plugin, Reply, Snapshot,
};
pub use state::{Nri, Pending};

/// Serve the plugins that connect: each is registered, configured and
/// synchronized in a task of its own.  A plugin that does not register is
/// a warning, not the end of the others.
pub async fn accept<S>(adaptation: Adaptation, mut incoming: S)
where
    S: futures::Stream<Item = std::io::Result<tokio::net::UnixStream>> + Unpin + Send + 'static,
{
    use futures::StreamExt;
    while let Some(accepted) = incoming.next().await {
        match accepted {
            Ok(stream) => {
                let adaptation = adaptation.clone();
                tokio::spawn(async move {
                    if let Err(e) = adaptation.connect(stream, None).await {
                        tracing::warn!("NRI: a plugin is not served: {e}");
                    }
                });
            }
            Err(e) => tracing::warn!("NRI: accepting a plugin failed: {e}"),
        }
    }
}

/// Start the pre-installed plugins, each in a task of its own: the helper
/// starts the program, which registers on the socket it was given as its
/// descriptor 3.  A plugin that cannot be started or does not register is a
/// warning, and the others are served.
pub fn start_plugins(
    adaptation: &Adaptation,
    launcher: std::sync::Arc<velarx_sys::launcher::Launcher>,
) {
    for (i, program) in launcher.programs().iter().enumerate() {
        let named = Named {
            index: program.index.clone(),
            name: program.name.clone(),
        };
        let (adaptation, launcher, id) = (adaptation.clone(), launcher.clone(), program.id());
        tokio::spawn(async move {
            let started = tokio::task::spawn_blocking(move || launcher.launch(i)).await;
            let stream = match started {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => return tracing::warn!("NRI: the plugin {id} cannot be started: {e}"),
                Err(e) => return tracing::warn!("NRI: the plugin {id} cannot be started: {e}"),
            };
            let stream = stream
                .set_nonblocking(true)
                .and_then(|()| tokio::net::UnixStream::from_std(stream));
            match stream {
                Ok(stream) => {
                    if let Err(e) = adaptation.connect(stream, Some(named)).await {
                        tracing::warn!("NRI: the plugin {id} is not served: {e}");
                    }
                }
                Err(e) => tracing::warn!("NRI: the plugin {id}: {e}"),
            }
        });
    }
}
