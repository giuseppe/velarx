// SPDX-License-Identifier: Apache-2.0
//! The builds of BuildKit's API (`velarx_buildkit`): those of the
//! [`Builder`], whose session the BuildKit client syncs into a directory of
//! the builder.

use crate::builder::Builder;
use crate::front::{self, EventOut};
use std::collections::BTreeMap;
use std::sync::Arc;
use velarx_proto::buildspec::BuildEvent;
use velarx_registry::auth::Credentials;

/// The builds of a [`Builder`], as BuildKit's API starts them.
pub struct Builds(pub Arc<Builder>);

/// The events of a build on a channel: the receiver that is dropped stops
/// the build.
struct ChannelEvents(tokio::sync::mpsc::Sender<BuildEvent>);

impl EventOut for ChannelEvents {
    async fn send(&mut self, event: &BuildEvent) -> bool {
        self.0.send(event.clone()).await.is_ok()
    }

    async fn while_there<T: Send>(
        &self,
        f: impl std::future::Future<Output = T> + Send,
    ) -> Option<T> {
        tokio::select! {
            v = f => Some(v),
            () = self.0.closed() => None,
        }
    }
}

#[async_trait::async_trait]
impl velarx_buildkit::Builds for Builds {
    async fn build(
        &self,
        req: velarx_buildkit::BuildRequest,
    ) -> Result<tokio::sync::mpsc::Receiver<BuildEvent>, String> {
        let velarx_buildkit::BuildRequest {
            spec,
            context,
            containerfile,
            access,
            agents,
        } = req;
        let builder = &self.0;
        let run = match context {
            Some(dir) => front::dir_build_of(&builder.front, spec, access, dir).await,
            None => {
                front::build_of(&builder.front, spec, access, front::PipeSource(None), false).await
            }
        }
        .map_err(|e| e.to_string())?;
        let run = match containerfile {
            Some(text) => run.with_containerfile_text(text),
            None => run,
        };
        let run = match agents {
            Some(broker) => run.with_broker(broker),
            None => run,
        };
        let (tx, rx) = tokio::sync::mpsc::channel(100);
        let host = builder.host.clone();
        let busy = builder.busy();
        tokio::spawn(async move {
            run.run(&*host, ChannelEvents(tx)).await;
            drop(busy);
        });
        Ok(rx)
    }

    async fn answer(&self, ask: &str, creds: BTreeMap<String, Credentials>) -> Result<(), String> {
        if self.0.front.asks.answer(ask, creds) {
            Ok(())
        } else {
            Err("no build asks for credentials".into())
        }
    }

    async fn prune(&self) -> Result<(Vec<String>, u64), String> {
        self.0.prune().await.map(|p| (p.ids, p.space))
    }
}
