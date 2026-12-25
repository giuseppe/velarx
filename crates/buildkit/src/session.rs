// SPDX-License-Identifier: Apache-2.0
//! The sessions of the clients (`POST /session`): each is an HTTP/2
//! connection on which the client serves gRPC (its files, its secrets, its
//! ssh agents, its credentials) and this end calls it.  A build names its
//! session by the id the client gave it (`X-Docker-Expose-Session-Uuid`,
//! the `Session` of a `Solve`); the session and the control connection
//! arrive in either order, so a build waits for its session a while.

use crate::h2::{Channel, ORIGIN};
use crate::proto::moby::buildkit::secrets::v1::{secrets_client::SecretsClient, GetSecretRequest};
use crate::proto::moby::filesync::v1::{auth_client::AuthClient, CredentialsRequest};
use crate::proto::moby::sshforward::v1::{ssh_client::SshClient, CheckAgentRequest};
use crate::Options;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncRead, AsyncWrite};
use tonic::{Code, Status};

/// The header with the id of a session.
const HEADER_UUID: &str = "x-docker-expose-session-uuid";
/// The header with the name of a session (the client's, for the logs).
const HEADER_NAME: &str = "x-docker-expose-session-name";
/// The headers with the gRPC methods a session serves.
const HEADER_METHOD: &str = "x-docker-expose-session-grpc-method";

/// The method of the session that sends the files of a directory.
pub(crate) const DIFF_COPY: &str = "/moby.filesync.v1.FileSync/DiffCopy";
const GET_SECRET: &str = "/moby.buildkit.secrets.v1.Secrets/GetSecret";
const CHECK_AGENT: &str = "/moby.sshforward.v1.SSH/CheckAgent";
const FORWARD_AGENT: &str = "/moby.sshforward.v1.SSH/ForwardAgent";
const CREDENTIALS: &str = "/moby.filesync.v1.Auth/Credentials";

/// The metadata key that names the agent of a forward.
const SSH_ID: &str = "buildkit.ssh.id";

/// A client's session, while its connection is open.
pub(crate) struct Session {
    pub(crate) id: String,
    name: String,
    methods: HashSet<String>,
    channel: Channel,
}

impl Session {
    /// Whether the session serves the gRPC method `method`.
    pub(crate) fn serves(&self, method: &str) -> bool {
        self.methods.contains(method)
    }

    pub(crate) fn channel(&self) -> Channel {
        self.channel.clone()
    }

    fn origin() -> http::Uri {
        http::Uri::from_static(ORIGIN)
    }

    /// The secret `id`; none when the client has no such secret.
    pub(crate) async fn secret(&self, id: &str) -> Result<Option<Vec<u8>>, Status> {
        if !self.serves(GET_SECRET) {
            return Ok(None);
        }
        let mut client = SecretsClient::with_origin(self.channel(), Self::origin());
        let asked = client
            .get_secret(GetSecretRequest {
                id: id.to_string(),
                annotations: HashMap::new(),
            })
            .await;
        match asked {
            Ok(r) => Ok(Some(r.into_inner().data)),
            Err(s) if matches!(s.code(), Code::NotFound | Code::Unimplemented) => Ok(None),
            Err(s) => Err(Status::new(
                s.code(),
                format!("the secret {id} of the client: {}", s.message()),
            )),
        }
    }

    /// Whether the client forwards an ssh agent named `id`.
    pub(crate) async fn has_agent(&self, id: &str) -> bool {
        if !self.serves(CHECK_AGENT) || !self.serves(FORWARD_AGENT) {
            return false;
        }
        let mut client = SshClient::with_origin(self.channel(), Self::origin());
        client
            .check_agent(CheckAgentRequest { id: id.to_string() })
            .await
            .is_ok()
    }

    /// A connection to the client's ssh agent `id`: what goes into the
    /// sender reaches the agent, what the agent answers comes out of the
    /// stream.
    pub(crate) async fn forward_agent(
        &self,
        id: &str,
        outgoing: impl tokio_stream::Stream<Item = crate::proto::moby::sshforward::v1::BytesMessage>
            + Send
            + 'static,
    ) -> Result<tonic::Streaming<crate::proto::moby::sshforward::v1::BytesMessage>, Status> {
        let mut client = SshClient::with_origin(self.channel(), Self::origin());
        let mut request = tonic::Request::new(outgoing);
        request.metadata_mut().insert(
            SSH_ID,
            id.parse()
                .map_err(|_| Status::invalid_argument(format!("the ssh agent id {id:?}")))?,
        );
        Ok(client.forward_agent(request).await?.into_inner())
    }

    /// The credentials the client has for the registry `host`; none when
    /// it has none (or does not answer for credentials).
    pub(crate) async fn credentials(
        &self,
        host: &str,
    ) -> Result<Option<velarx_registry::auth::Credentials>, Status> {
        if !self.serves(CREDENTIALS) {
            return Ok(None);
        }
        let mut client = AuthClient::with_origin(self.channel(), Self::origin());
        let r = client
            .credentials(CredentialsRequest {
                host: host.to_string(),
            })
            .await?
            .into_inner();
        Ok(match (r.username.is_empty(), r.secret.is_empty()) {
            (_, true) => None,
            // (a secret without a user is an identity token, as BuildKit's
            // clients answer it)
            (true, false) => Some(velarx_registry::auth::Credentials {
                identity_token: Some(r.secret),
                ..Default::default()
            }),
            (false, false) => Some(velarx_registry::auth::Credentials::basic(
                &r.username,
                &r.secret,
            )),
        })
    }
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("id", &self.id)
            .field("name", &self.name)
            .finish()
    }
}

/// What the connections of one builder share: the sessions that are
/// open, the builds and their progress.  Clones share it.
#[derive(Clone)]
pub struct Sessions {
    pub(crate) options: Arc<Options>,
    open: Arc<Mutex<HashMap<String, Arc<Session>>>>,
    /// Bumped at each session that opens
    opened: Arc<tokio::sync::watch::Sender<u64>>,
    pub(crate) jobs: crate::control::Jobs,
}

impl Sessions {
    pub fn new(options: Options) -> Self {
        Self {
            options: Arc::new(options),
            open: Arc::default(),
            opened: Arc::new(tokio::sync::watch::channel(0).0),
            jobs: crate::control::Jobs::default(),
        }
    }

    /// The session `id`, once it is open: a client opens it next to its
    /// build, in either order.  An error once `Options::session_wait`
    /// passed without it.
    pub(crate) async fn get(&self, id: &str) -> Result<Arc<Session>, Status> {
        let mut opened = self.opened.subscribe();
        let wait = async {
            loop {
                if let Some(s) = self.lookup(id) {
                    return s;
                }
                if opened.changed().await.is_err() {
                    std::future::pending::<()>().await;
                }
            }
        };
        tokio::time::timeout(self.options.session_wait, wait)
            .await
            .map_err(|_| {
                Status::failed_precondition(format!(
                    "no session {id} is open: the client did not open it (POST /session) in {}s",
                    self.options.session_wait.as_secs()
                ))
            })
    }

    fn lookup(&self, id: &str) -> Option<Arc<Session>> {
        self.open
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)
            .cloned()
    }

    fn open(&self, session: Arc<Session>) -> Result<(), String> {
        {
            let mut open = self.open.lock().unwrap_or_else(|e| e.into_inner());
            if open.contains_key(&session.id) {
                return Err(format!("the session {} is open already", session.id));
            }
            open.insert(session.id.clone(), session);
        }
        self.opened.send_modify(|n| *n += 1);
        Ok(())
    }

    fn close(&self, id: &str) {
        self.open
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id);
    }
}

/// The first value of the header `name`.
pub(crate) fn header<'a>(
    headers: &'a BTreeMap<String, Vec<String>>,
    name: &str,
) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.first())
        .map(String::as_str)
}

/// Serve the session a client opened on `io` (`POST /session`, upgraded
/// to h2c and relayed): this end is the HTTP/2 client, and calls the
/// services the client serves on it while builds use the session.  It
/// returns when the connection ends; `headers` are the request's
/// (`X-Docker-Expose-Session-Uuid`, `-Name`, `-Grpc-Method`), by their
/// names in lower case.
pub async fn serve_session<I>(
    io: I,
    headers: &BTreeMap<String, Vec<String>>,
    sessions: &Sessions,
) -> Result<(), String>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let id = header(headers, HEADER_UUID)
        .filter(|id| !id.is_empty())
        .ok_or("a session without an id (X-Docker-Expose-Session-Uuid)")?
        .to_string();
    let name = header(headers, HEADER_NAME).unwrap_or("").to_string();
    let methods = headers
        .get(HEADER_METHOD)
        .into_iter()
        .flatten()
        .cloned()
        .collect();
    let (channel, conn) = crate::h2::client(io)
        .await
        .map_err(|e| format!("the session {id}: {e}"))?;
    sessions.open(Arc::new(Session {
        id: id.clone(),
        name: name.clone(),
        methods,
        channel,
    }))?;
    tracing::debug!("the session {id} ({name}) is open");
    let ended = conn.await;
    sessions.close(&id);
    tracing::debug!("the session {id} ended");
    ended.map_err(|e| format!("the session {id}: {e}"))
}
