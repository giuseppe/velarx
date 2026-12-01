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
pub mod convert;
pub mod host;
pub mod view;

pub use adaptation::{
    Adaptation, Config, Eviction, Failure, Host, Named, Notice, Plugin, Reply, Snapshot,
};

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
