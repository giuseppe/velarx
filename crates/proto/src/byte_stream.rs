// SPDX-License-Identifier: Apache-2.0
//! The varlink interface `org.velarx.Stream`
//! (`interfaces/org.velarx.Stream.varlink`): a byte stream between two
//! members of the swarm of a peer-to-peer service, to a named service.  The
//! service that carries it knows nothing of what flows in it.
//!
//! The types, the errors and the proxy (the client side) are here, and the
//! service ([`StreamService`]) that answers the calls by the
//! [`StreamBackend`] of the program that serves it.  The text of the
//! interface is generated from the service by the test
//! `byte_stream::tests::the_interface_file_is_current`.

#[cfg(feature = "service")]
use crate::info::Info;
use serde::{Deserialize, Serialize};
#[cfg(feature = "service")]
use std::os::fd::OwnedFd;
use zlink::introspect;

/// The name of the interface.
pub const INTERFACE: &str = "org.velarx.Stream";

/// The version of the protocol of the interface.
pub const PROTO: u32 = 1;

/// The limit of `GetInfo` that is the streams open at once on the node.
pub const MAX_STREAMS: &str = "max_streams";

/// The limit of `GetInfo` that is the streams open at once with one member.
pub const MAX_PER_PEER: &str = "max_per_peer";

/// The limit of `GetInfo` that is the seconds an open may take.
pub const OPEN_TIMEOUT_SECS: &str = "open_timeout_secs";

/// What GetInfo answers: what every service says of itself ([`Info`]), and
/// the peer id of the node.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, introspect::Type)]
pub struct StreamInfo {
    pub name: String,
    /// The version of the package
    pub version: String,
    /// The version of the protocol (1): compared for equality, it changes
    /// only for a deliberate break
    pub proto: u32,
    /// Words; a client ignores those it does not know
    pub capabilities: Vec<String>,
    /// Named limits (`max_streams`, `max_per_peer`, `open_timeout_secs`); a
    /// client ignores those it does not know
    pub limits: std::collections::BTreeMap<String, u64>,
    /// The peer id of this node: what the members connect to
    pub peer: String,
}

/// A reply of Listen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, introspect::Type)]
pub struct Listened {
    /// The peer id of the member that opened the stream; none in the first
    /// reply, which says the listener is armed
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<String>,
    /// The descriptor of the stream (its position among the descriptors of
    /// the reply): a connected unix stream socket
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<u32>,
}

/// The reply of Connect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, introspect::Type)]
pub struct Connected {
    /// The descriptor of the stream (its position among the descriptors of
    /// the reply): a connected unix stream socket
    pub stream: u32,
}

/// Why a call of `org.velarx.Stream` failed.
#[derive(Debug, Clone, PartialEq, zlink::ReplyError, introspect::ReplyError)]
#[zlink(interface = "org.velarx.Stream")]
pub enum StreamError {
    /// Not a service: 1 to 128 letters, digits, `-`, `_` and `.`
    InvalidService { service: String },
    /// Another client listens on this service on this node
    ServiceTaken { service: String },
    /// Nothing listens on `service` on `peer`
    NoListener { peer: String, service: String },
    /// No stream could be made to `peer`: not a member connected to this
    /// node, no path to it, no answer within the time to open
    Unreachable { peer: String, reason: String },
    /// More streams than the limits of this node or of the peer allow, or a
    /// listener that is behind: again later
    Limited { reason: String },
    /// The call was not made as it must be (Listen without `more`), or the
    /// node is stopping
    Failed { reason: String },
    /// The node has no streams (off in its settings), or the service is at
    /// its limit of connections and refuses this one, as the answer to its
    /// first call
    Unavailable { reason: String },
}

impl std::fmt::Display for StreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidService { service } => write!(
                f,
                "`{service}` is not a service: 1 to 128 letters, digits, `-`, `_` and `.`"
            ),
            Self::ServiceTaken { service } => {
                write!(f, "another client listens on `{service}` on this node")
            }
            Self::NoListener { peer, service } => {
                write!(f, "nothing listens on `{service}` on {peer}")
            }
            Self::Unreachable { peer, reason } => write!(f, "{peer} cannot be reached: {reason}"),
            Self::Limited { reason } | Self::Failed { reason } | Self::Unavailable { reason } => {
                write!(f, "{reason}")
            }
        }
    }
}

impl std::error::Error for StreamError {}

/// The calls of the interface, as a client makes them.
#[zlink::proxy("org.velarx.Stream")]
pub trait StreamProxy {
    async fn get_info(&mut self) -> zlink::Result<Result<StreamInfo, StreamError>>;

    #[zlink(more, return_fds)]
    async fn listen(
        &mut self,
        service: &str,
    ) -> zlink::Result<
        impl zlink::futures_util::Stream<
            Item = zlink::Result<(Result<Listened, StreamError>, Vec<std::os::fd::OwnedFd>)>,
        >,
    >;

    #[zlink(return_fds)]
    async fn connect(
        &mut self,
        peer: &str,
        service: &str,
    ) -> zlink::Result<(Result<Connected, StreamError>, Vec<std::os::fd::OwnedFd>)>;
}

/// The end of a call of a [`StreamBackend`].
#[cfg(feature = "service")]
pub type Call<'a, T> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<T, StreamError>> + Send + 'a>>;

/// The streams a listener is given, each with the peer id of the member
/// that opened it, as the backend gives them.
#[cfg(feature = "service")]
pub type Incoming = std::pin::Pin<
    Box<dyn zlink::futures_util::Stream<Item = Result<(String, OwnedFd), StreamError>> + Send>,
>;

/// What a program that serves the interface does for each call.
#[cfg(feature = "service")]
pub trait StreamBackend: Send + Sync {
    /// Who serves the interface: its name and version, `PROTO`, and the
    /// limits `MAX_STREAMS`, `MAX_PER_PEER` and `OPEN_TIMEOUT_SECS`.
    fn info(&self) -> Info;

    /// The peer id of the node.
    fn peer(&self) -> String;

    /// Take the streams opened to `service` from now on, until the stream
    /// of them is dropped (the listener is gone then) or ends.
    fn listen(&self, service: String) -> Result<Incoming, StreamError>;

    /// A stream to `service` on `peer`, the local end of it.
    fn connect(&self, peer: String, service: String) -> Call<'_, OwnedFd>;
}

/// The calls of `org.velarx.Stream`, answered by a [`StreamBackend`].
#[cfg(feature = "service")]
#[derive(Clone)]
pub struct StreamService(pub std::sync::Arc<dyn StreamBackend>);

#[cfg(feature = "service")]
type Replies = std::pin::Pin<
    Box<
        dyn zlink::futures_util::Stream<
            Item = (Result<zlink::Reply<Listened>, StreamError>, Vec<OwnedFd>),
        >,
    >,
>;

#[cfg(feature = "service")]
#[zlink::service(
    interface = "org.velarx.Stream",
    description = |_| crate::interfaces::stream(),
    vendor = "org.velarx",
    product = "velarx",
    version = env!("CARGO_PKG_VERSION"),
    url = env!("CARGO_PKG_REPOSITORY")
)]
impl StreamService {
    /// Who serves the interface and what it can do, and the peer id of the
    /// node.  The limits are `max_streams`, the streams open at once on the
    /// node, `max_per_peer`, those with one member, and `open_timeout_secs`,
    /// the time an open may take.
    async fn get_info(&self) -> StreamInfo {
        let Info {
            name,
            version,
            proto,
            capabilities,
            limits,
        } = self.0.info();
        StreamInfo {
            name,
            version,
            proto,
            capabilities,
            limits,
            peer: self.0.peer(),
        }
    }

    /// Take the streams the members open to `service` on this node, called
    /// with `more`: the first reply has neither peer nor stream and says
    /// the listener is armed; then one reply a stream, the peer id of the
    /// member that opened it and the descriptor `stream`, a connected unix
    /// stream socket.  Bytes go both ways; shutdown(SHUT_WR) on either side
    /// is the end of what it sends, carried to the other end, which reads
    /// the end of the file, and can still send.  An end that goes away (a
    /// close with bytes left unread, the node that stops, the connection
    /// lost) closes the other one both ways: its reads end, its writes fail.
    /// It ends when the client closes the connection.  One listener per
    /// service at a time: another is refused with ServiceTaken.
    #[zlink(more, return_fds)]
    async fn listen(
        &self,
        more: bool,
        service: String,
    ) -> impl zlink::futures_util::Stream<
        Item = (Result<zlink::Reply<Listened>, StreamError>, Vec<OwnedFd>),
    > + Unpin {
        use zlink::futures_util::StreamExt;
        let once = |e: StreamError| -> Replies {
            Box::pin(zlink::futures_util::stream::once(async move {
                (Err(e), Vec::new())
            }))
        };
        let replies: Replies = match (more, self.0.listen(service)) {
            (false, _) => once(StreamError::Failed {
                reason: "Listen is called with `more`".into(),
            }),
            (true, Err(e)) => once(e),
            (true, Ok(incoming)) => {
                let armed = zlink::Reply::new(Some(Listened {
                    peer: None,
                    stream: None,
                }))
                .set_continues(Some(true));
                Box::pin(
                    zlink::futures_util::stream::once(async { (Ok(armed), Vec::new()) }).chain(
                        incoming.map(|got| match got {
                            Ok((peer, fd)) => (
                                Ok(zlink::Reply::new(Some(Listened {
                                    peer: Some(peer),
                                    stream: Some(0),
                                }))
                                .set_continues(Some(true))),
                                vec![fd],
                            ),
                            Err(e) => (Err(e), Vec::new()),
                        }),
                    ),
                )
            }
        };
        replies
    }

    /// Open a stream to `service` on the member `peer` (a peer id): the
    /// reply carries the descriptor `stream`, a connected unix stream socket,
    /// as Listen gives one.
    #[zlink(return_fds)]
    async fn connect(
        &self,
        peer: String,
        service: String,
    ) -> (Result<Connected, StreamError>, Vec<OwnedFd>) {
        match self.0.connect(peer, service).await {
            Ok(fd) => (Ok(Connected { stream: 0 }), vec![fd]),
            Err(e) => (Err(e), Vec::new()),
        }
    }
}

/// The text of the interface definition
/// (`interfaces/org.velarx.Stream.varlink`), made from the types and the
/// methods above, with the rules in its header.
#[cfg(all(test, feature = "service"))]
fn definition() -> String {
    format!(
        "# SPDX-License-Identifier: Apache-2.0\n\
         #\n\
         # The interface org.velarx.Stream: byte streams between two members of\n\
         # the swarm of a peer-to-peer service, to a named service, carried\n\
         # over the authenticated transport of the members.  The service knows\n\
         # nothing of what flows in a stream: the listener decides what it\n\
         # serves, by the peer id of the member that opened it (proved by the\n\
         # key of that member).  A service is any name of 1 to 128 letters,\n\
         # digits, `-`, `_` and `.`.  A client calls GetInfo on each\n\
         # connection and refuses a `proto` other than its own (1).\n\
         # Generated from the Rust types (crates/proto/src/byte_stream.rs) by\n\
         # the test `byte_stream::tests::the_interface_file_is_current`:\n\
         # VELARX_WRITE_INTERFACES=1 cargo test -p velarx-proto --lib byte_stream\n\
         # writes it.\n\
         # Who may call: a peer of the same user or root (SO_PEERCRED); any\n\
         # accepted peer may make every call.\n\
         \n{}\n",
        __StreamService_INTERFACE_0
    )
}

#[cfg(all(test, feature = "service"))]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    /// A backend whose streams are the ends of socket pairs: Connect hands
    /// one end to the caller and the other to the listener of the service.
    struct Loop(std::sync::Mutex<Option<tokio::sync::mpsc::UnboundedSender<(String, OwnedFd)>>>);

    impl StreamBackend for Loop {
        fn info(&self) -> Info {
            Info::default()
        }

        fn peer(&self) -> String {
            "me".into()
        }

        fn listen(&self, service: String) -> Result<Incoming, StreamError> {
            let mut listener = self.0.lock().unwrap();
            if listener.as_ref().is_some_and(|tx| !tx.is_closed()) {
                return Err(StreamError::ServiceTaken { service });
            }
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
            *listener = Some(tx);
            Ok(Box::pin(zlink::futures_util::stream::unfold(
                rx,
                |mut rx| async move { rx.recv().await.map(|got| (Ok(got), rx)) },
            )))
        }

        fn connect(&self, _peer: String, _service: String) -> Call<'_, OwnedFd> {
            Box::pin(async move {
                let (mine, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
                let tx = self.0.lock().unwrap().clone();
                tx.ok_or(StreamError::NoListener {
                    peer: "me".into(),
                    service: "s".into(),
                })?
                .send(("me".into(), theirs.into()))
                .map_err(|_| StreamError::NoListener {
                    peer: "me".into(),
                    service: "s".into(),
                })?;
                Ok(mine.into())
            })
        }
    }

    #[tokio::test]
    async fn a_listener_is_armed_then_given_the_streams() {
        use zlink::futures_util::StreamExt;
        tokio::task::LocalSet::new()
            .run_until(async {
                let dir = tempfile::tempdir().unwrap();
                let socket = dir.path().join("stream.sock");
                let listener = tokio::net::UnixListener::bind(&socket).unwrap();
                let backend: std::sync::Arc<dyn StreamBackend> =
                    std::sync::Arc::new(Loop(Default::default()));
                tokio::task::spawn_local(async move {
                    loop {
                        let (stream, _) = listener.accept().await.unwrap();
                        let stream = zlink::tokio::unix::Stream::try_from(stream).unwrap();
                        let server = zlink::Server::new(
                            zlink::ReadyListener::new(stream),
                            StreamService(backend.clone()),
                        );
                        tokio::task::spawn_local(async move {
                            let _ = server.run().await;
                        });
                    }
                });
                let connect = || async {
                    let stream = tokio::net::UnixStream::connect(&socket).await.unwrap();
                    zlink::Connection::new(zlink::tokio::unix::Stream::try_from(stream).unwrap())
                };

                let mut listening = connect().await;
                let mut replies = Box::pin(listening.listen("s").await.unwrap());
                let (armed, fds) = replies.next().await.unwrap().unwrap();
                assert_eq!(armed.unwrap().peer, None);
                assert!(fds.is_empty());

                let mut second = connect().await;
                let mut refused = Box::pin(second.listen("s").await.unwrap());
                let (taken, _) = refused.next().await.unwrap().unwrap();
                assert_eq!(
                    taken,
                    Err(StreamError::ServiceTaken {
                        service: "s".into()
                    })
                );

                let mut caller = connect().await;
                let (connected, fds) = caller.connect("me", "s").await.unwrap();
                assert_eq!(connected.unwrap().stream, 0);
                let mut mine =
                    std::os::unix::net::UnixStream::from(fds.into_iter().next().unwrap());
                let (given, fds) = replies.next().await.unwrap().unwrap();
                assert_eq!(given.unwrap().peer.as_deref(), Some("me"));
                let mut theirs =
                    std::os::unix::net::UnixStream::from(fds.into_iter().next().unwrap());
                mine.write_all(b"hi").unwrap();
                mine.shutdown(std::net::Shutdown::Write).unwrap();
                let mut got = String::new();
                theirs.read_to_string(&mut got).unwrap();
                assert_eq!(got, "hi");
            })
            .await;
    }

    #[test]
    fn the_interface_file_is_current() {
        let text = definition();
        velarx_base::testing::assert_interface_file("interfaces/org.velarx.Stream.varlink", &text);
        for method in ["GetInfo", "Listen", "Connect"] {
            assert!(text.contains(&format!("method {method}(")), "{method}");
        }
        assert!(text.contains(&format!("than its own ({PROTO})")));
    }

    /// The service answers with the description of the file.
    #[test]
    fn the_service_describes_the_file() {
        let file = include_str!("../../../interfaces/org.velarx.Stream.varlink");
        assert!(file.ends_with(&format!("{}\n", crate::interfaces::stream())));
    }
}
