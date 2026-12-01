// SPDX-License-Identifier: Apache-2.0
//! The interface between the image server of an image that is being pulled
//! lazily and the engine service of its store: `org.velarx.ImageFetch`.
//!
//! The image server (the FUSE side, `velarx-monitor --image-server`) has
//! exactly one kind of connection for the files its image lacks: to this
//! interface, served by the engine service of the store (`velarx varlink`),
//! which owns every lazy pull.  It knows no fetcher.  On the lookup of a file that is in
//! neither the store nor the staging of the layer, it asks `Fetch` and holds
//! the lookup until the engine answers; the engine fetches the files through
//! its own list of fetchers, measures each one (its fs-verity digest, or the
//! hash of the same descriptor) and hands it over as a descriptor of the
//! reply, which the image server serves.  The image server still takes the
//! kernel's fs-verity measure of the descriptor it serves: nothing the
//! engine says is believed beyond a measure.  A miss is always on demand (a
//! process of the container waits); what to read ahead of it is the
//! engine's choice.
//!
//! The socket is `<services>/image-fetch/engine`: ONE for the store, in a
//! directory a confined image server may connect beneath, the same path for
//! the next engine service (one started after a crash binds it again, and
//! the image servers reconnect to it by that name).  A connection is scoped
//! to ONE layer by `OpenLayer`, which carries the token of the layer (`token`
//! in its directory of the staging area, handed to the image server at its
//! start): a connection that does not have it asks for nothing.  The server
//! checks that its client runs as its own user; the client checks the same
//! of the server.
//!
//! Crashes: no engine service answers: the miss is `EIO` for the container
//! until the next command starts the service; the files that are there
//! already are served as before.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;
pub use velarx_proto::transfer::{Failure, FailureClass};
use velarx_wire::varlink::{CallError, Conn, Method};
use zlink::introspect;

/// The varlink interface.
pub const INTERFACE: &str = "org.velarx.ImageFetch";

/// The number `GetInfo` reports.
pub const PROTO: u32 = 1;

/// The directory of the socket, in the services directory.
pub const DIR: &str = "image-fetch";

/// The name of the socket in [`DIR`].
pub const SOCKET: &str = "engine";

/// The socket of the store whose services directory is `services`.
pub fn socket(services: &Path) -> PathBuf {
    services.join(DIR).join(SOCKET)
}

/// A connection to the socket at `path`, whatever its length: one longer
/// than a socket address holds is reached through a descriptor of its
/// directory (`/proc/self/fd/N/NAME`), as the engine binds it.
pub fn connect(path: &Path) -> io::Result<std::os::unix::net::UnixStream> {
    use std::os::unix::ffi::OsStrExt;
    if path.as_os_str().as_bytes().len() < 108 {
        return std::os::unix::net::UnixStream::connect(path);
    }
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a socket path without a directory",
        ));
    };
    let dir = rustix::fs::open(
        dir,
        rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?;
    std::os::unix::net::UnixStream::connect(velarx_sys::fd::proc_path(&dir).join(name))
}

/// What a call that returns nothing answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, introspect::Type)]
pub struct Ack {}

/// What `GetProfile` answers: the profile is in the sealed memory file
/// `file` of the reply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, introspect::Type)]
pub struct ProfileReply {
    pub file: u32,
}

/// One file of what `Fetch` answers, in the order asked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, introspect::CustomType)]
pub struct Fetched {
    pub digest: String,
    /// The position of the file among the descriptors of the reply: open
    /// for reading, and the engine measured that same descriptor
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fd: Option<u32>,
    /// Why there is none
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<Failure>,
    /// The fetcher that failed or gave invalid content
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub party: Option<String>,
}

/// What `Fetch` answers: one item for each digest asked, its descriptors
/// with the reply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, introspect::Type)]
pub struct FetchReply {
    pub items: Vec<Fetched>,
}

/// Why a call failed.
#[derive(Debug, Clone, PartialEq, zlink::ReplyError, introspect::ReplyError)]
#[zlink(interface = "org.velarx.ImageFetch")]
pub enum ImageFetchError {
    /// A call before `OpenLayer`, an `OpenLayer` twice
    NotScoped {
        reason: String,
    },
    /// Not the token of the layer; a layer that is not staged
    Refused {
        reason: String,
    },
    InvalidArgument {
        reason: String,
    },
    /// `party`: the fetcher that failed or gave invalid content (`invalid`)
    Failed {
        failure: Failure,
        party: Option<String>,
    },
}

impl std::fmt::Display for ImageFetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotScoped { reason } => write!(f, "not scoped: {reason}"),
            Self::Refused { reason } => write!(f, "refused: {reason}"),
            Self::InvalidArgument { reason } => write!(f, "invalid argument: {reason}"),
            Self::Failed { failure, party } => {
                write!(f, "{}: {}", failure.class.word(), failure.reason)?;
                match party {
                    Some(party) => write!(f, " (party {party})"),
                    None => Ok(()),
                }
            }
        }
    }
}

impl std::error::Error for ImageFetchError {}

/// `GetInfo`: who serves the interface and what it can do.
#[derive(Serialize)]
pub struct GetInfo {}

impl Method for GetInfo {
    const INTERFACE: &'static str = INTERFACE;
    const NAME: &'static str = "GetInfo";
    type Reply = velarx_proto::info::Info;
}

/// `OpenLayer`: scope the connection to the layer `layer`, once.
#[derive(Serialize)]
pub struct OpenLayer<'a> {
    pub layer: &'a str,
    pub token: &'a str,
}

impl Method for OpenLayer<'_> {
    const INTERFACE: &'static str = INTERFACE;
    const NAME: &'static str = "OpenLayer";
    type Reply = Ack;
}

/// `Fetch`: these files of the layer are in neither the store nor the
/// staging of the layer: bring them.
#[derive(Serialize)]
pub struct Fetch<'a> {
    pub digests: &'a [String],
}

impl Method for Fetch<'_> {
    const INTERFACE: &'static str = INTERFACE;
    const NAME: &'static str = "Fetch";
    type Reply = FetchReply;
}

/// `GetProfile`: the startup profile of the image `image`, at most `max`
/// bytes.
#[derive(Serialize)]
pub struct GetProfile<'a> {
    pub image: &'a str,
    pub max: u64,
}

impl Method for GetProfile<'_> {
    const INTERFACE: &'static str = INTERFACE;
    const NAME: &'static str = "GetProfile";
    type Reply = ProfileReply;
}

/// The blocking client of the image server: one connection per layer and
/// call at a time, kept for the next (for a few layers, `KEEP`); a
/// connection that broke (the engine went, a new one bound the socket
/// again) is replaced once, at once, by a new one.  A connection is scoped
/// to its layer (`OpenLayer`) when it is made.
pub struct Client {
    /// What makes the connections: the process looks up no socket by name
    connector: std::sync::Arc<velarx_sys::connector::Connector>,
    /// The socket the connector was started for (for the messages)
    socket: PathBuf,
    /// The id of the image, the profile's
    image: String,
    /// The token of each staged layer of the image, by its key
    tokens: HashMap<String, String>,
    /// The connection kept for each layer
    idle: Mutex<HashMap<String, Conn>>,
}

/// The connections kept idle, one for each of these many layers: the
/// engine counts the connections of a process against a limit, and an image
/// of many lazy layers would hold one for each.  A miss that finds none
/// connects anew.
const KEEP: usize = 8;

/// What one file of a `Fetch` came to: the measured file, or what the engine
/// said of its failure.
pub type FetchedFile = Result<std::fs::File, ImageFetchError>;

impl Client {
    /// The client of the image `image`, whose staged layers have the tokens
    /// `tokens` (the key of the layer and its token), whose connections come
    /// through `connector` (to the socket it was started for, `socket`).
    pub fn through(
        connector: std::sync::Arc<velarx_sys::connector::Connector>,
        socket: PathBuf,
        image: String,
        tokens: HashMap<String, String>,
    ) -> Self {
        Self {
            connector,
            socket,
            image,
            tokens,
            idle: Mutex::new(HashMap::new()),
        }
    }

    /// A connection to the engine, checked and scoped to `layer`.
    fn connect(&self, layer: &str) -> Result<Conn, CallError> {
        let token = self
            .tokens
            .get(layer)
            .ok_or_else(|| CallError::Protocol(format!("{layer} is not a layer with a token")))?;
        let stream = self.connector.connect().map_err(|e| {
            CallError::Io(io::Error::new(
                e.kind(),
                format!(
                    "no engine service serves the pulls of the store ({}): {e}",
                    self.socket.display()
                ),
            ))
        })?;
        velarx_base::ipc::check_client(&stream, velarx_base::ipc::trusted_uid)?;
        let mut conn = Conn::from_stream(stream);
        let (info, _) = conn.call_method(&GetInfo {}, &[])?;
        velarx_proto::info::check(INTERFACE, &info, PROTO)
            .map_err(|e| CallError::Protocol(e.to_string()))?;
        conn.call_method(&OpenLayer { layer, token }, &[])?;
        Ok(conn)
    }

    /// One call on the connection of `layer`, kept or new; a kept one that
    /// broke is replaced by a new one once.
    fn call<M: Method>(
        &self,
        layer: &str,
        m: &M,
        deadline: Option<Instant>,
    ) -> Result<(M::Reply, Vec<std::os::fd::OwnedFd>), CallError> {
        let kept = self
            .idle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(layer);
        let fresh = kept.is_none();
        let mut conn = match kept {
            Some(c) => c,
            None => self.connect(layer)?,
        };
        match Self::once(&mut conn, m, deadline) {
            Ok(v) => {
                self.keep(layer, conn);
                Ok(v)
            }
            Err(e) if !fresh && retried(&e) => {
                let mut conn = self.connect(layer)?;
                let v = Self::once(&mut conn, m, deadline)?;
                self.keep(layer, conn);
                Ok(v)
            }
            Err(e) => Err(e),
        }
    }

    fn once<M: Method>(
        conn: &mut Conn,
        m: &M,
        deadline: Option<Instant>,
    ) -> Result<(M::Reply, Vec<std::os::fd::OwnedFd>), CallError> {
        match deadline {
            Some(deadline) => conn.set_deadline(deadline),
            None => conn.clear_deadline(),
        }
        conn.call_method(m, &[])
    }

    fn keep(&self, layer: &str, conn: Conn) {
        let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        if idle.len() < KEEP {
            idle.insert(layer.to_string(), conn);
        }
    }

    /// Ask the engine for the files `digests` of `layer` (at most
    /// [`velarx_wire::varlink::MAX_FDS`]), until `deadline` (none: until it
    /// answers; the engine ends the call when this side hangs up).  One
    /// answer for each digest, in the order asked: the file, which the
    /// engine measured, or the failure, which names its class and the party
    /// in its text.
    pub fn fetch(
        &self,
        layer: &str,
        digests: &[String],
        deadline: Option<Instant>,
    ) -> Result<Vec<FetchedFile>, CallError> {
        let (reply, fds) = self.call(layer, &Fetch { digests }, deadline)?;
        files(reply, fds, digests)
    }

    /// The startup profile the engine's fetchers have for the image: at
    /// most `max` bytes of digests, one a line.  It is asked on the
    /// connection of any layer the image has a token for.
    pub fn profile(&self, max: u64, deadline: Option<Instant>) -> Result<Vec<String>, CallError> {
        let layer = self
            .tokens
            .keys()
            .next()
            .ok_or_else(|| CallError::Protocol("the image has no layer with a token".into()))?;
        let (reply, fds) = self.call(
            layer,
            &GetProfile {
                image: &self.image,
                max,
            },
            deadline,
        )?;
        let file = fds
            .into_iter()
            .nth(reply.file as usize)
            .map(std::fs::File::from)
            .ok_or_else(|| CallError::Protocol("a profile without its file".into()))?;
        let text = velarx_base::sealed::read_sealed_whole(&file, max)
            .map_err(|w| CallError::Protocol(format!("the profile {w}")))?;
        Ok(String::from_utf8_lossy(&text)
            .lines()
            .map(str::to_string)
            .collect())
    }
}

/// The files a `Fetch` of `digests` answered: one for each digest, in the
/// order asked, each the file at its position among the descriptors `fds` of
/// the reply or the failure that took its place.
pub fn files(
    reply: FetchReply,
    fds: Vec<std::os::fd::OwnedFd>,
    digests: &[String],
) -> Result<Vec<FetchedFile>, CallError> {
    let mut fds: Vec<Option<std::os::fd::OwnedFd>> = fds.into_iter().map(Some).collect();
    if reply.items.len() != digests.len() {
        return Err(CallError::Protocol(format!(
            "{} files for {} asked",
            reply.items.len(),
            digests.len()
        )));
    }
    reply
        .items
        .into_iter()
        .zip(digests)
        .map(|(item, asked)| {
            if item.digest != *asked {
                return Err(CallError::Protocol(format!(
                    "{} for {asked} asked",
                    item.digest
                )));
            }
            match (item.fd, item.failure) {
                (Some(at), None) => fds
                    .get_mut(at as usize)
                    .and_then(Option::take)
                    .map(|fd| Ok(std::fs::File::from(fd)))
                    .ok_or_else(|| {
                        CallError::Protocol(format!("{asked} has no descriptor at {at}"))
                    }),
                (None, Some(failure)) => Ok(Err(ImageFetchError::Failed {
                    failure,
                    party: item.party,
                })),
                _ => Err(CallError::Protocol(format!(
                    "{asked} has both a file and a failure, or neither"
                ))),
            }
        })
        .collect()
}

/// A failure on a kept connection that a new connection may not have: the
/// engine that served it went (its socket bound again since).
fn retried(e: &CallError) -> bool {
    match e {
        CallError::Io(e) => !matches!(e.kind(), io::ErrorKind::TimedOut),
        CallError::Remote { .. } | CallError::Protocol(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_socket_of_the_store_is_one_in_its_directory() {
        let s = socket(Path::new("/run/user/1000/velarx/services"));
        assert_eq!(
            s,
            Path::new("/run/user/1000/velarx/services/image-fetch/engine")
        );
    }

    /// A socket in a directory longer than a socket address holds is
    /// reached all the same.
    #[test]
    fn a_long_socket_path_is_reached() {
        let tmp = tempfile::tempdir().unwrap();
        let mut dir = tmp.path().to_path_buf();
        while dir.as_os_str().len() < 120 {
            dir.push("a-long-directory");
        }
        let path = socket(&dir);
        let _listener = velarx_base::ipc::bind_private_long(&path).unwrap();
        assert!(connect(&path).is_ok());
        assert_eq!(
            connect(&dir.join("none")).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn a_kept_connection_is_replaced_when_its_engine_went() {
        assert!(retried(&CallError::Io(io::ErrorKind::BrokenPipe.into())));
        assert!(retried(&CallError::Io(io::ErrorKind::UnexpectedEof.into())));
        assert!(!retried(&CallError::Io(io::ErrorKind::TimedOut.into())));
        assert!(!retried(&CallError::Remote {
            error: "org.velarx.ImageFetch.Refused".into(),
            reason: String::new()
        }));
    }
}
