// SPDX-License-Identifier: Apache-2.0
//! The messages to every member, for the programs of the node
//! (`org.velarx.Broadcast`, on `p2p-broadcast.sock` next to the control
//! socket): what they send goes to the swarm, what the swarm sends on the
//! topics they subscribe to comes to them ([`crate::broadcast`]).

use crate::broadcast::Dropped;
use crate::{P2PError, P2PNode};
use std::sync::Arc;
use velarx_proto::broadcast::{
    BroadcastBackend, BroadcastError, BroadcastService, Call, Message, Messages, MAX_SIZE, PROTO,
    RATE,
};
use velarx_proto::info::Info;

/// What a node with no broadcasts answers.
fn off() -> BroadcastError {
    BroadcastError::Failed {
        reason: "broadcasts are not enabled on this node (`enabled` of \
                 [sources.external.settings.broadcast])"
            .into(),
    }
}

/// The error of the node as the interface names it.
fn failed(e: P2PError) -> BroadcastError {
    match e {
        P2PError::Broadcast(Dropped::InvalidTopic(topic)) => BroadcastError::InvalidTopic { topic },
        P2PError::Broadcast(Dropped::TooLarge(limit)) => BroadcastError::TooLarge {
            limit: limit as u64,
        },
        P2PError::Broadcast(
            e @ (Dropped::Limited(_) | Dropped::Crowded(_) | Dropped::TooManyTopics(_)),
        ) => BroadcastError::Limited {
            reason: e.to_string(),
        },
        e => BroadcastError::Failed {
            reason: e.to_string(),
        },
    }
}

/// What the calls of the interface do on the node.
#[derive(Clone)]
pub(crate) struct Backend(pub(crate) Arc<P2PNode>);

impl Backend {
    /// The interface served by this backend.
    pub(crate) fn service(self) -> BroadcastService {
        BroadcastService(Arc::new(self))
    }
}

impl BroadcastBackend for Backend {
    fn info(&self) -> Info {
        let limits = self
            .0
            .broadcasts()
            .map(|hub| hub.limits().clone())
            .unwrap_or_default();
        Info {
            name: "p2p".into(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            proto: PROTO,
            limits: [
                (MAX_SIZE.to_string(), limits.max_size as u64),
                (RATE.to_string(), u64::from(limits.rate)),
            ]
            .into(),
            ..Info::default()
        }
    }

    fn broadcast(&self, topic: String, payload: String) -> Call<'_, ()> {
        Box::pin(async move {
            if self.0.broadcasts().is_none() {
                return Err(off());
            }
            self.0.broadcast(topic, payload).await.map_err(failed)
        })
    }

    fn subscribe(&self, topic: String) -> Result<Messages, BroadcastError> {
        let hub = self.0.broadcasts().ok_or_else(off)?;
        let rx = hub
            .subscribe(&topic)
            .map_err(|e| failed(P2PError::Broadcast(e)))?;
        Ok(messages(rx))
    }
}

/// The messages of a subscription, until the subscriber is more than the
/// queue behind (the channel holds the queue, a power of two, exactly).
fn messages(rx: tokio::sync::broadcast::Receiver<Arc<crate::broadcast::Message>>) -> Messages {
    Box::pin(futures::stream::unfold(Some(rx), move |rx| async move {
        use tokio::sync::broadcast::error::RecvError;
        let mut rx = rx?;
        match rx.recv().await {
            Ok(m) => {
                let message = Message {
                    topic: m.topic.clone(),
                    origin: m.origin.to_string(),
                    sent: m.sent,
                    payload: m.payload.clone(),
                };
                Some((Ok(message), Some(rx)))
            }
            Err(RecvError::Lagged(missed)) => Some((Err(BroadcastError::Lagged { missed }), None)),
            Err(RecvError::Closed) => None,
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(n: u64) -> Arc<crate::broadcast::Message> {
        Arc::new(crate::broadcast::Message {
            topic: "t".into(),
            origin: libp2p::PeerId::random(),
            sent: n,
            payload: n.to_string(),
        })
    }

    #[tokio::test]
    async fn a_subscriber_more_than_the_queue_behind_is_cut_off() {
        use futures::StreamExt;
        let (tx, rx) = tokio::sync::broadcast::channel(4);
        let mut within = messages(rx);
        for n in 0..4 {
            tx.send(message(n)).unwrap();
        }
        for n in 0..4 {
            assert_eq!(within.next().await.unwrap().unwrap().sent, n);
        }

        // (six arrive while the receiver waits for none: two are lost)
        let mut behind = messages(tx.subscribe());
        for n in 0..6 {
            tx.send(message(n)).unwrap();
        }
        assert_eq!(
            behind.next().await.unwrap(),
            Err(BroadcastError::Lagged { missed: 2 })
        );
        assert!(behind.next().await.is_none());
    }

    #[test]
    fn the_errors_of_a_message_are_named() {
        assert_eq!(
            failed(P2PError::Broadcast(Dropped::InvalidTopic("t".into()))),
            BroadcastError::InvalidTopic { topic: "t".into() }
        );
        assert_eq!(
            failed(P2PError::Broadcast(Dropped::TooLarge(8))),
            BroadcastError::TooLarge { limit: 8 }
        );
        assert!(matches!(
            failed(P2PError::Broadcast(Dropped::Limited(2))),
            BroadcastError::Limited { .. }
        ));
        assert!(matches!(
            failed(P2PError::NotConnected),
            BroadcastError::Failed { .. }
        ));
    }
}
