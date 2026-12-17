// SPDX-License-Identifier: Apache-2.0
//! The varlink interface `org.velarx.Broadcast`
//! (`interfaces/org.velarx.Broadcast.varlink`): messages to every member of
//! the swarm of a peer-to-peer service, and the messages of the members.
//!
//! The types, the errors and the proxy (the client side) are here, and the
//! service ([`BroadcastService`]) that answers the calls by the
//! [`BroadcastBackend`] of the program that serves it.  The text of the
//! interface is generated from the service by the test
//! `broadcast::tests::the_interface_file_is_current`.

#[cfg(feature = "service")]
use crate::info::Info;
use serde::{Deserialize, Serialize};
use zlink::introspect;

/// The name of the interface.
pub const INTERFACE: &str = "org.velarx.Broadcast";

/// The version of the protocol of the interface.
pub const PROTO: u32 = 1;

/// The limit of `GetInfo` that is the longest payload, in bytes.
pub const MAX_SIZE: &str = "max_size";

/// The limit of `GetInfo` that is the messages a second of one origin.
pub const RATE: &str = "rate";

/// What a call that returns nothing answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, introspect::Type)]
pub struct Ack {}

/// What GetInfo answers: what every service says of itself ([`Info`]).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, introspect::Type)]
pub struct BroadcastInfo {
    pub name: String,
    /// The version of the package
    pub version: String,
    /// The version of the protocol (1): compared for equality, it changes
    /// only for a deliberate break
    pub proto: u32,
    /// Words; a client ignores those it does not know
    pub capabilities: Vec<String>,
    /// Named limits (`max_size`, `rate`); a client ignores those it does not know
    pub limits: std::collections::BTreeMap<String, u64>,
}

/// A message of a member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, introspect::Type)]
pub struct Message {
    pub topic: String,
    /// The peer id of the member that sent it, as its signature proves
    pub origin: String,
    /// When the member sent it, by its clock, in milliseconds since the epoch
    pub sent: u64,
    pub payload: String,
}

/// A reply of Subscribe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, introspect::Type)]
pub struct Received {
    /// None in the first reply: the subscription is armed, what is sent
    /// after it is received
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<Message>,
}

/// Why a call of `org.velarx.Broadcast` failed.
#[derive(Debug, Clone, PartialEq, zlink::ReplyError, introspect::ReplyError)]
#[zlink(interface = "org.velarx.Broadcast")]
pub enum BroadcastError {
    /// Not a topic: 1 to 128 letters, digits, `-`, `_` and `.`
    InvalidTopic { topic: String },
    /// A payload of more than `limit` bytes
    TooLarge { limit: u64 },
    /// More messages of this node than the rate of the settings, or more
    /// topics subscribed at once than the service follows: again later
    Limited { reason: String },
    /// The subscriber was more than the queue of the settings behind: the
    /// subscription ends, `missed` messages were not received
    Lagged { missed: u64 },
    /// The service is stopping, or the call was not made as it must be
    Failed { reason: String },
    /// The service is at its limit of connections and refuses this one, as
    /// the answer to its first call: the caller asks again later
    Unavailable { reason: String },
}

impl std::fmt::Display for BroadcastError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidTopic { topic } => write!(
                f,
                "`{topic}` is not a topic: 1 to 128 letters, digits, `-`, `_` and `.`"
            ),
            Self::TooLarge { limit } => write!(f, "the payload is more than {limit} bytes"),
            Self::Lagged { missed } => write!(f, "too far behind: {missed} messages missed"),
            Self::Limited { reason } | Self::Failed { reason } | Self::Unavailable { reason } => {
                write!(f, "{reason}")
            }
        }
    }
}

impl std::error::Error for BroadcastError {}

/// The calls of the interface, as a client makes them.
#[zlink::proxy("org.velarx.Broadcast")]
pub trait BroadcastProxy {
    async fn get_info(&mut self) -> zlink::Result<Result<BroadcastInfo, BroadcastError>>;

    async fn broadcast(
        &mut self,
        topic: &str,
        payload: &str,
    ) -> zlink::Result<Result<Ack, BroadcastError>>;

    #[zlink(more)]
    async fn subscribe(
        &mut self,
        topic: &str,
    ) -> zlink::Result<
        impl zlink::futures_util::Stream<Item = zlink::Result<Result<Received, BroadcastError>>>,
    >;
}

/// The end of a call of a [`BroadcastBackend`].
#[cfg(feature = "service")]
pub type Call<'a, T> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<T, BroadcastError>> + Send + 'a>>;

/// The messages of a subscription, as the backend gives them.
#[cfg(feature = "service")]
pub type Messages = std::pin::Pin<
    Box<dyn zlink::futures_util::Stream<Item = Result<Message, BroadcastError>> + Send>,
>;

/// What a program that serves the interface does for each call.
#[cfg(feature = "service")]
pub trait BroadcastBackend: Send + Sync {
    /// Who serves the interface: its name and version, `PROTO`, and the
    /// limits `MAX_SIZE` and `RATE`.
    fn info(&self) -> Info;

    /// Send `payload` on `topic` to every member.
    fn broadcast(&self, topic: String, payload: String) -> Call<'_, ()>;

    /// The messages on `topic` from now on, until the stream ends (an
    /// error ends it).
    fn subscribe(&self, topic: String) -> Result<Messages, BroadcastError>;
}

/// The calls of `org.velarx.Broadcast`, answered by a [`BroadcastBackend`].
#[cfg(feature = "service")]
#[derive(Clone)]
pub struct BroadcastService(pub std::sync::Arc<dyn BroadcastBackend>);

#[cfg(feature = "service")]
type Replies = std::pin::Pin<
    Box<dyn zlink::futures_util::Stream<Item = Result<zlink::Reply<Received>, BroadcastError>>>,
>;

#[cfg(feature = "service")]
#[zlink::service(
    interface = "org.velarx.Broadcast",
    description = |_| crate::interfaces::broadcast(),
    vendor = "org.velarx",
    product = "velarx",
    version = env!("CARGO_PKG_VERSION"),
    url = env!("CARGO_PKG_REPOSITORY")
)]
impl BroadcastService {
    /// Who serves the interface and what it can do.  The limits are `max_size`, the longest payload in bytes, and `rate`,
    /// the messages a second of one member.
    async fn get_info(&self) -> BroadcastInfo {
        let Info {
            name,
            version,
            proto,
            capabilities,
            limits,
        } = self.0.info();
        BroadcastInfo {
            name,
            version,
            proto,
            capabilities,
            limits,
        }
    }

    /// Send `payload` on `topic` to every member of the swarm, this node
    /// included, signed by the key of this node.  Best effort: a member
    /// that is away misses it, and the members may receive the messages of
    /// different senders in different orders.
    async fn broadcast(&self, topic: String, payload: String) -> Result<Ack, BroadcastError> {
        self.0.broadcast(topic, payload).await?;
        Ok(Ack {})
    }

    /// The messages on `topic`, one a reply, called with `more`: the first
    /// reply has no message and says the subscription is armed, a message
    /// sent after it is received.  The subscription ends when the client
    /// closes the connection, or with the error Lagged.
    #[zlink(more)]
    async fn subscribe(
        &self,
        more: bool,
        topic: String,
    ) -> impl zlink::futures_util::Stream<Item = Result<zlink::Reply<Received>, BroadcastError>> + Unpin
    {
        use zlink::futures_util::StreamExt;
        let replies: Replies = match (more, self.0.subscribe(topic)) {
            (false, _) => Box::pin(zlink::futures_util::stream::once(async {
                Err(BroadcastError::Failed {
                    reason: "Subscribe is called with `more`".into(),
                })
            })),
            (true, Err(e)) => Box::pin(zlink::futures_util::stream::once(async { Err(e) })),
            (true, Ok(messages)) => {
                let armed =
                    zlink::Reply::new(Some(Received { message: None })).set_continues(Some(true));
                Box::pin(
                    zlink::futures_util::stream::once(async { Ok(armed) }).chain(messages.map(
                        |m| {
                            m.map(|message| {
                                zlink::Reply::new(Some(Received {
                                    message: Some(message),
                                }))
                                .set_continues(Some(true))
                            })
                        },
                    )),
                )
            }
        };
        replies
    }
}

/// The text of the interface definition
/// (`interfaces/org.velarx.Broadcast.varlink`), made from the types and the
/// methods above, with the rules in its header.
#[cfg(all(test, feature = "service"))]
fn definition() -> String {
    format!(
        "# SPDX-License-Identifier: Apache-2.0\n\
         #\n\
         # The interface org.velarx.Broadcast: messages to every member of the\n\
         # swarm of a peer-to-peer service, signed by the node that sent them,\n\
         # passed on by every node that takes them.  Best effort: no order, no\n\
         # history, a member that is away misses them.  A topic is any name of\n\
         # 1 to 128 letters, digits, `-`, `_` and `.`, a service that has\n\
         # broadcasts takes them all, payloads of at most `max_size` bytes and\n\
         # `rate` messages a second of each member.  A client calls GetInfo on\n\
         # each connection and refuses a `proto` other than its own (1).\n\
         # Generated from the Rust types (crates/proto/src/broadcast.rs) by the\n\
         # test `broadcast::tests::the_interface_file_is_current`:\n\
         # VELARX_WRITE_INTERFACES=1 cargo test -p velarx-proto --lib broadcast\n\
         # writes it.\n\
         # Who may call: a peer of the same user or root (SO_PEERCRED); any\n\
         # accepted peer may make every call.\n\
         \n{}\n",
        __BroadcastService_INTERFACE_0
    )
}

#[cfg(all(test, feature = "service"))]
mod tests {
    use super::*;

    /// A backend that gives every message sent to the subscribers of its
    /// topic.
    struct Echo(tokio::sync::broadcast::Sender<Message>);

    impl BroadcastBackend for Echo {
        fn info(&self) -> Info {
            Info::default()
        }

        fn broadcast(&self, topic: String, payload: String) -> Call<'_, ()> {
            let _ = self.0.send(Message {
                topic,
                origin: "me".into(),
                sent: 1,
                payload,
            });
            Box::pin(async { Ok(()) })
        }

        fn subscribe(&self, _topic: String) -> Result<Messages, BroadcastError> {
            let rx = self.0.subscribe();
            Ok(Box::pin(zlink::futures_util::stream::unfold(
                rx,
                |mut rx| async move { rx.recv().await.ok().map(|m| (Ok(m), rx)) },
            )))
        }
    }

    /// One call on `stream`, as the wire carries it.
    async fn call(stream: &mut tokio::net::UnixStream, call: serde_json::Value) {
        use tokio::io::AsyncWriteExt;
        let mut bytes = serde_json::to_vec(&call).unwrap();
        bytes.push(0);
        stream.write_all(&bytes).await.unwrap();
    }

    /// The next reply on `reader`, as the wire carries it.
    async fn reply(reader: &mut tokio::io::BufReader<tokio::net::UnixStream>) -> serde_json::Value {
        use tokio::io::AsyncBufReadExt;
        let mut bytes = Vec::new();
        reader.read_until(0, &mut bytes).await.unwrap();
        assert_eq!(bytes.pop(), Some(0));
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn a_subscription_is_armed_before_its_first_reply() {
        use serde_json::json;
        tokio::task::LocalSet::new()
            .run_until(async {
                let dir = tempfile::tempdir().unwrap();
                let socket = dir.path().join("broadcast.sock");
                let listener = tokio::net::UnixListener::bind(&socket).unwrap();
                let backend: std::sync::Arc<dyn BroadcastBackend> =
                    std::sync::Arc::new(Echo(tokio::sync::broadcast::channel(8).0));
                tokio::task::spawn_local(async move {
                    loop {
                        let (stream, _) = listener.accept().await.unwrap();
                        let stream = zlink::tokio::unix::Stream::try_from(stream).unwrap();
                        let server = zlink::Server::new(
                            zlink::ReadyListener::new(stream),
                            BroadcastService(backend.clone()),
                        );
                        tokio::task::spawn_local(async move {
                            let _ = server.run().await;
                        });
                    }
                });

                let mut subscriber = tokio::net::UnixStream::connect(&socket).await.unwrap();
                call(
                    &mut subscriber,
                    json!({ "method": "org.velarx.Broadcast.Subscribe",
                            "parameters": { "topic": "t" }, "more": true }),
                )
                .await;
                let mut subscriber = tokio::io::BufReader::new(subscriber);
                let armed = reply(&mut subscriber).await;
                assert_eq!(armed["continues"], true, "{armed}");
                assert!(armed["parameters"].get("message").is_none(), "{armed}");

                // (sent on another connection after the first reply: received)
                let mut sender = tokio::net::UnixStream::connect(&socket).await.unwrap();
                call(
                    &mut sender,
                    json!({ "method": "org.velarx.Broadcast.Broadcast",
                            "parameters": { "topic": "t", "payload": "hi" } }),
                )
                .await;
                let mut sender = tokio::io::BufReader::new(sender);
                let sent = reply(&mut sender).await;
                assert!(sent.get("error").is_none(), "{sent}");
                let got = reply(&mut subscriber).await;
                assert_eq!(got["continues"], true, "{got}");
                assert_eq!(got["parameters"]["message"]["payload"], "hi", "{got}");
            })
            .await;
    }

    #[test]
    fn the_interface_file_is_current() {
        let text = definition();
        velarx_base::testing::assert_interface_file(
            "interfaces/org.velarx.Broadcast.varlink",
            &text,
        );
        for method in ["GetInfo", "Broadcast", "Subscribe"] {
            assert!(text.contains(&format!("method {method}(")), "{method}");
        }
        assert!(text.contains(&format!("than its own ({PROTO})")));
    }

    /// The service answers with the description of the file.
    #[test]
    fn the_service_describes_the_file() {
        let file = include_str!("../../../interfaces/org.velarx.Broadcast.varlink");
        assert!(file.ends_with(&format!("{}\n", crate::interfaces::broadcast())));
    }
}
