// SPDX-License-Identifier: Apache-2.0
//! `kube peers`: the nodes of a Kubernetes cluster are the bootstrap peers
//! of the service of the peers of this node (`org.velarx.Peers`,
//! `interfaces/org.velarx.Peers.varlink`).
//!
//! The command runs in a pod of a DaemonSet, one on each node next to that
//! service.  It watches the pods of its own DaemonSet (a label selector, in
//! one namespace): a pod that is ready says that the command runs on its
//! node, which it does only while it has a connection to a service
//! there, so the address of that node (`status.hostIP`) is one a peer
//! answers on.  Of those nodes it keeps a few as bootstrap peers
//! ([`chosen`]): twice the `min_peers` of the service, so that every node
//! does not dial every other.  The peers added to the service while it runs
//! are this command's: it removes one that is not a node it chose, whoever
//! added it (those of the settings of the service are not its own).
//!
//! The command gives the same nodes to each service of a list (each takes
//! as many as twice its own `min_peers`, in the same order: services that keep
//! the same number get the same peers).  Each has a
//! loop of its own (its connection, its list of the pods and its watch, its
//! waits), so one that does not answer, or that is slow, does not hold up the
//! others.
//!
//! The address of a node is given to a service with the port that service
//! says its peers listen on (`port` of its `GetInfo`), or with `--port` when
//! it says none.  A service is taken to listen on the same port on every
//! node: the command asks only the one of its own node.
//!
//! With several services the pod is ready once any one of them answers, so
//! the other nodes add this node for a service that is down on it too: they
//! dial it in vain, and it takes one of their bootstrap peers for nothing.
//! One DaemonSet for each service avoids that.
//!
//! Nothing here asks for the state again and again.  The pods come from a
//! watch of the API server, and each service is one connection that stays
//! open: when a service ends it (it stopped, it started again and forgot
//! what it was given) the command fails, and the kubelet starts it again;
//! it then asks each service what it was given before (`ListPeers`) and
//! removes what is no longer a node.  A service that does not answer when
//! the command starts is tried again after a wait, as long as another
//! answers; when none does the command fails.  An API server that fails is another
//! matter: the pod stays ready, as its node still has its peer, and the
//! server is asked again after a wait that doubles each time (`Again`).

use crate::apply::{self, Server};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;
use velarx_proto::connect::{self, Conn, Dial};
use velarx_proto::peers::{PeersError, PeersProxy, INTERFACE, MIN_PEERS, PROTO};

/// The pods of one answer of a list.
pub(crate) const PAGE: usize = 500;
/// Where a pod finds its service account: the token, the authorities of the
/// cluster and its namespace.
const SERVICE_ACCOUNT: &str = "/var/run/secrets/kubernetes.io/serviceaccount";
/// The most bytes of one answer of a list.
pub(crate) const MAX_PAGE: usize = 64 * 1024 * 1024;
/// The most bytes of one event of a watch (an object is at most what etcd
/// stores of it).
pub(crate) const MAX_EVENT: usize = 4 * 1024 * 1024;
/// How long one request of a list may take, answer included.
pub(crate) const LIST_TIMEOUT: Duration = Duration::from_secs(120);
/// How long the API server keeps a watch at least, in seconds, and how much
/// longer by the node (so that the nodes do not come back together).
pub(crate) const WATCH_SECS: u64 = 300;
pub(crate) const WATCH_SPREAD_SECS: u64 = 300;
/// How much longer than that this process waits for the server to end it.
pub(crate) const WATCH_GRACE: Duration = Duration::from_secs(60);
/// A watch that ended sooner than this was not kept: the server failed.
pub(crate) const WATCH_AT_LEAST: Duration = Duration::from_secs(WATCH_SECS / 2);
/// The first wait before an API server that failed is asked again, and the
/// longest, in seconds.
const RETRY_SECS: u64 = 1;
const RETRY_MAX_SECS: u64 = 60;

/// The answer of a call, or why there is none.
fn answered<T>(what: &str, reply: zlink::Result<Result<T, PeersError>>) -> Result<T, String> {
    match reply {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(format!("{what}: {e}")),
        Err(e) => Err(format!("{what}: the service of the peers: {e}")),
    }
}

/// Why there is no connection to a service of the peers.
enum Down {
    /// Nothing answers on its socket (yet): it is tried again after a wait
    Unreachable(String),
    /// Something answers that this command does not use: another user,
    /// another protocol
    Refused(String),
}

/// The service of the peers of this node, on one connection that stays
/// open as long as the service runs.
struct Service {
    /// Where it is (its socket), to say which one a message is about
    label: String,
    conn: Conn,
    /// The connections it keeps up (the limit `min_peers` of its `GetInfo`)
    min_peers: u64,
    /// The TCP port its peers listen on, when it tells one (`port` of its
    /// `GetInfo`)
    port: Option<u16>,
    /// The same socket, to wait on for its end
    end: tokio::net::UnixStream,
}

impl Service {
    /// Connect to the service by `dial`: its user is checked, and the
    /// version of its protocol.  It has `answer` to tell it.  Only a
    /// service that is not one this command may use (another user, another
    /// protocol, no `min_peers`) is [`Down::Refused`]: one that does not
    /// answer, or whose connection fails, is tried again.
    async fn connect(dial: &Dial, answer: Duration) -> Result<Self, Down> {
        use std::os::fd::AsFd;
        let socket = dial.socket().display();
        let unreachable = |why: &dyn std::fmt::Display| {
            Down::Unreachable(format!(
                "the service of the peers does not answer on {socket}: {why}"
            ))
        };
        let mut conn = connect::connect_via(dial).await.map_err(|e| match e {
            connect::ConnectError::Untrusted { uid } => {
                Down::Refused(format!("the service of the peers is served by uid {uid}"))
            }
            connect::ConnectError::Unreachable { source, .. } => unreachable(&source),
            e => unreachable(&e),
        })?;
        let (info, port) = match tokio::time::timeout(answer, conn.get_info()).await {
            Err(_) => return Err(unreachable(&format!("no answer to GetInfo in {answer:?}"))),
            // (a reply that is not the one of the interface, or the answer of the
            // varlink service that it has no such interface or method, is a
            // service this command cannot use; one that fails to come is tried
            // again, and an error of the interface itself is a failed call)
            Ok(Err(
                e @ (zlink::Error::Json(_)
                | zlink::Error::InvalidUtf8(_)
                | zlink::Error::MissingParameters
                | zlink::Error::VarlinkService(_)),
            )) => {
                return Err(Down::Refused(format!(
                    "the service of the peers answers GetInfo with what the interface does not say: {e}"
                )))
            }
            // (a service at its limit of connections answers `Unavailable` to the
            // first call of a connection it refuses, which is this one: it is
            // tried again, as is every other error of the interface; a call
            // of a connection that was taken is never refused that way)
            Ok(reply) => answered("GetInfo", reply)
                .map_err(|e| unreachable(&e))?
                .into_parts(),
        };
        velarx_proto::info::check(INTERFACE, &info, PROTO)
            .map_err(|e| Down::Refused(e.to_string()))?;
        let min_peers = info.limit(MIN_PEERS).ok_or_else(|| {
            Down::Refused("the service of the peers does not tell its min_peers".into())
        })?;
        let port = port
            .map(|p| {
                u16::try_from(p).ok().filter(|p| *p != 0).ok_or_else(|| {
                    Down::Refused(format!(
                        "the service of the peers says it listens on the port {p}, \
                         which is none of TCP"
                    ))
                })
            })
            .transpose()?;
        let end = conn
            .read()
            .read_half()
            .as_fd()
            .try_clone_to_owned()
            .map(std::os::unix::net::UnixStream::from)
            .and_then(tokio::net::UnixStream::from_std)
            .map_err(|e| unreachable(&e))?;
        Ok(Self {
            label: dial.socket().display().to_string(),
            conn,
            min_peers,
            port,
            end,
        })
    }

    /// What the service was given and has not been told to remove.
    async fn list(&mut self) -> Result<Vec<String>, String> {
        answered("ListPeers", self.conn.list_peers().await).map(|l| l.addresses)
    }

    /// Add the bootstrap peer at `address`: false when the dial filter of
    /// the service refuses the address.
    async fn add(&mut self, address: &str) -> Result<bool, String> {
        match self.conn.add_peer(address).await {
            Ok(Err(PeersError::Refused { reason })) => {
                eprintln!(
                    "Warning: {}: the service of the peers refuses {address}: {reason}",
                    self.label
                );
                Ok(false)
            }
            reply => answered("AddPeer", reply).map(|_| true),
        }
    }

    /// Remove the bootstrap peer at `address` (one of the settings of the
    /// service is not removed: it was not this command's).
    async fn remove(&mut self, address: &str) -> Result<(), String> {
        match self.conn.remove_peer(address).await {
            Ok(Err(PeersError::Configured { .. })) => Ok(()),
            reply => answered("RemovePeer", reply).map(|_| ()),
        }
    }

    /// Wait until the service ends the connection.  Between two calls only:
    /// the answer of a call is not an end.
    async fn ended(&self) {
        use tokio::io::Interest;
        loop {
            if self.end.readable().await.is_err() {
                return;
            }
            // (what woke this may be the answer of an earlier call, read
            // since on the other descriptor)
            let silent = || {
                if velarx_sys::fd::peer_silent(&self.end) {
                    Err(std::io::ErrorKind::WouldBlock.into())
                } else {
                    Ok(())
                }
            };
            match self.end.try_io(Interest::READABLE, silent) {
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                _ => return,
            }
        }
    }
}

/// Why the command cannot go on as it does.
enum Failure {
    /// The service of the peers: the command fails, for what runs it to
    /// start it again
    Service(String),
    /// The API server: it is asked again after a while
    Api(String),
}

/// `work` with the API server, unless the service ends its connection
/// first.
async fn while_served<T>(
    service: &Service,
    work: impl std::future::Future<Output = Result<T, String>>,
) -> Result<T, Failure> {
    tokio::select! {
        done = work => done.map_err(Failure::Api),
        () = service.ended() => Err(Failure::Service(
            "the service of the peers ended the connection (it stopped, or it started \
             again without the peers it was given)"
                .into(),
        )),
    }
}

/// The cluster whose nodes are the peers: its API server, who the requests
/// are, and the namespace of the pods.
#[derive(Debug, Clone)]
pub struct Cluster {
    pub server: Server,
    /// The file of the bearer token, read for each request (the kubelet
    /// replaces the token of a pod before it expires)
    pub token_file: Option<PathBuf>,
    pub namespace: String,
}

impl Cluster {
    /// The cluster of the kubeconfig file `kubeconfig`; the pods are in
    /// `namespace` (default: `default`).
    pub fn of_kubeconfig(kubeconfig: &str, namespace: Option<&str>) -> Result<Self, String> {
        let (server, token_file) = apply::server_and_token_file(kubeconfig, "")?;
        Ok(Self {
            server,
            token_file,
            namespace: namespace.unwrap_or("default").to_string(),
        })
    }

    /// The cluster of the pod this process runs in: the API server at
    /// `host` and `port` (`KUBERNETES_SERVICE_HOST`, `KUBERNETES_SERVICE_PORT`)
    /// and the service account of the pod, whose files are in `dir`; the
    /// pods are in `namespace` (default: the namespace of this pod).
    pub fn of_pod(
        dir: &Path,
        host: &str,
        port: &str,
        namespace: Option<&str>,
    ) -> Result<Self, String> {
        let read = |name: &str| {
            let path = dir.join(name);
            std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))
        };
        let port: u16 = port
            .parse()
            .map_err(|_| format!("the port of the API server `{port}` is not a port"))?;
        let host = match host.parse::<IpAddr>() {
            Ok(IpAddr::V6(ip)) => format!("[{ip}]"),
            _ if host.is_empty() => return Err("no API server (not in a pod?)".into()),
            _ => host.to_string(),
        };
        let namespace = match namespace {
            Some(ns) => ns.to_string(),
            None => read("namespace")?.trim().to_string(),
        };
        Ok(Self {
            server: Server {
                url: format!("https://{host}:{port}"),
                port,
                insecure: false,
                secrets: apply::Secrets {
                    ca: Some(read("ca.crt")?),
                    ..Default::default()
                },
            },
            token_file: Some(dir.join("token")),
            namespace,
        })
    }

    /// The cluster of `kubeconfig`, or else of the pod this process runs in.
    /// A command that asks for pods finds them in `namespace` (default: the
    /// namespace of this pod; with a kubeconfig, `default`).
    pub fn of(kubeconfig: Option<&Path>, namespace: Option<&str>) -> Result<Self, String> {
        match kubeconfig {
            Some(k) => Self::of_kubeconfig(&k.to_string_lossy(), namespace),
            None => Self::of_pod(
                Path::new(SERVICE_ACCOUNT),
                &std::env::var("KUBERNETES_SERVICE_HOST").unwrap_or_default(),
                &std::env::var("KUBERNETES_SERVICE_PORT").unwrap_or_default(),
                namespace,
            ),
        }
    }

    /// What stays readable of the service account of a pod: the directory
    /// of its token, which the kubelet replaces.
    pub fn service_account(&self) -> Vec<PathBuf> {
        self.token_file
            .iter()
            .filter_map(|t| t.parent())
            .map(Path::to_path_buf)
            .collect()
    }

    pub(crate) fn token(&self) -> Result<Option<String>, String> {
        match &self.token_file {
            Some(path) => std::fs::read_to_string(path)
                .map(|t| Some(t.trim().to_string()))
                .map_err(|e| format!("{}: {e}", path.display())),
            None => Ok(self.server.secrets.token.clone()),
        }
    }
}

#[derive(Default, Deserialize)]
struct Meta {
    #[serde(default)]
    uid: String,
    #[serde(default, rename = "resourceVersion")]
    version: String,
    #[serde(default, rename = "deletionTimestamp")]
    deleted: Option<String>,
    #[serde(default, rename = "continue")]
    more: Option<String>,
}

#[derive(Default, Deserialize)]
struct Condition {
    #[serde(default, rename = "type")]
    kind: String,
    #[serde(default)]
    status: String,
}

#[derive(Default, Deserialize)]
struct PodStatus {
    #[serde(default, rename = "hostIP")]
    host_ip: Option<String>,
    #[serde(default)]
    conditions: Vec<Condition>,
}

/// What this command reads of a pod.
#[derive(Default, Deserialize)]
struct Pod {
    #[serde(default)]
    metadata: Meta,
    #[serde(default)]
    status: PodStatus,
}

impl Pod {
    /// The address of the node of the pod, when the pod says a peer answers
    /// there: it is ready and not being deleted.
    fn node(&self) -> Option<IpAddr> {
        let ready = self
            .status
            .conditions
            .iter()
            .any(|c| c.kind == "Ready" && c.status == "True");
        if !ready || self.metadata.deleted.is_some() {
            return None;
        }
        self.status.host_ip.as_deref()?.parse().ok()
    }
}

#[derive(Deserialize)]
struct PodList {
    #[serde(default)]
    metadata: Meta,
    #[serde(default)]
    items: Vec<Pod>,
}

/// The nodes a peer answers on, by the pod that says so.
#[derive(Default)]
struct Nodes(BTreeMap<String, IpAddr>);

impl Nodes {
    /// What the pod `uid` says now (no address: nothing answers there, or
    /// the pod is gone): whether that changes the nodes.
    fn set(&mut self, uid: &str, node: Option<IpAddr>) -> bool {
        match node {
            Some(ip) => self.0.insert(uid.to_string(), ip) != Some(ip),
            None => self.0.remove(uid).is_some(),
        }
    }

    fn addresses(&self) -> BTreeSet<IpAddr> {
        self.0.values().copied().collect()
    }
}

/// What a line of a watch says.
#[derive(Debug, PartialEq, Eq)]
enum Event {
    /// The pod `uid` is on the node at the address, or says no node; the
    /// version of the watch after it
    Pod(String, Option<IpAddr>, String),
    /// The version of the watch, nothing else
    Bookmark(String),
    /// The version the watch was asked from is gone: the pods are listed
    /// again
    Expired,
}

fn event(line: &[u8]) -> Result<Event, String> {
    #[derive(Deserialize)]
    struct Kind {
        r#type: String,
    }
    #[derive(Deserialize)]
    struct OfPod {
        object: Pod,
    }
    #[derive(Deserialize)]
    struct Status {
        #[serde(default)]
        code: u16,
        #[serde(default)]
        message: String,
    }
    #[derive(Deserialize)]
    struct OfStatus {
        object: Status,
    }
    let bad = |e: serde_json::Error| format!("an event of the watch: {e}");
    let kind: Kind = serde_json::from_slice(line).map_err(bad)?;
    match kind.r#type.as_str() {
        "ADDED" | "MODIFIED" | "DELETED" | "BOOKMARK" => {
            let pod = serde_json::from_slice::<OfPod>(line).map_err(bad)?.object;
            let node = pod.node();
            let Meta { uid, version, .. } = pod.metadata;
            Ok(match kind.r#type.as_str() {
                "BOOKMARK" => Event::Bookmark(version),
                "DELETED" => Event::Pod(uid, None, version),
                _ => Event::Pod(uid, node, version),
            })
        }
        "ERROR" => {
            let status = serde_json::from_slice::<OfStatus>(line)
                .map_err(bad)?
                .object;
            if status.code == 410 {
                Ok(Event::Expired)
            } else {
                Err(format!(
                    "the watch of the pods: status {}: {}",
                    status.code, status.message
                ))
            }
        }
        other => Err(format!("an event of the watch of type `{other}`")),
    }
}

/// The body of an answer, at most `max` bytes of it.
pub(crate) async fn body(
    mut res: reqwest::Response,
    url: &str,
    max: usize,
) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    while let Some(chunk) = res.chunk().await.map_err(|e| format!("{url}: {e}"))? {
        if body.len() + chunk.len() > max {
            return Err(format!("{url}: an answer larger than {max} bytes"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// A watch of the API server: the lines of its answer.
pub(crate) struct Watch {
    res: reqwest::Response,
    url: String,
    /// What came and is not a whole line yet, from `read` on
    buffer: Vec<u8>,
    read: usize,
}

impl Watch {
    /// The watch whose answer is `res`, asked at `url`.
    pub(crate) fn new(res: reqwest::Response, url: String) -> Self {
        Self {
            res,
            url,
            buffer: Vec::new(),
            read: 0,
        }
    }

    /// The next event, none when the server ended the watch (it does after
    /// the time it was asked to keep it).
    pub(crate) async fn line(&mut self) -> Result<Option<Vec<u8>>, String> {
        loop {
            let rest = &self.buffer[self.read..];
            let end = rest.iter().position(|b| *b == b'\n');
            if end.unwrap_or(rest.len()) > MAX_EVENT {
                return Err(format!(
                    "{}: an event larger than {MAX_EVENT} bytes",
                    self.url
                ));
            }
            if let Some(end) = end {
                let line = rest[..end].to_vec();
                self.read += end + 1;
                if line.iter().all(u8::is_ascii_whitespace) {
                    continue;
                }
                return Ok(Some(line));
            }
            self.buffer.drain(..self.read);
            self.read = 0;
            match self.res.chunk().await {
                Ok(Some(chunk)) => self.buffer.extend_from_slice(&chunk),
                Ok(None) => return Ok(None),
                // (a server that did not end the watch when it was to)
                Err(e) if e.is_timeout() => return Ok(None),
                Err(e) => return Err(format!("{}: {e}", self.url)),
            }
        }
    }
}

/// The pods of the selector in the namespace, as the API server tells them.
struct Api {
    client: reqwest::Client,
    cluster: Cluster,
    pods: url::Url,
    watch_secs: u64,
}

impl Api {
    fn new(cluster: Cluster, selector: &str, watch_secs: u64) -> Result<Self, String> {
        let mut pods = url::Url::parse(&format!(
            "{}/api/v1/namespaces/{}/pods",
            cluster.server.url, cluster.namespace
        ))
        .map_err(|e| format!("the API server {:?}: {e}", cluster.server.url))?;
        pods.query_pairs_mut()
            .append_pair("labelSelector", selector);
        Ok(Self {
            client: apply::client(cluster.server.insecure, &cluster.server.secrets)?,
            cluster,
            pods,
            watch_secs,
        })
    }

    async fn get(
        &self,
        query: &[(&str, &str)],
        timeout: Duration,
    ) -> Result<(reqwest::Response, String), String> {
        let mut url = self.pods.clone();
        url.query_pairs_mut().extend_pairs(query);
        let mut req = self.client.get(url.clone()).timeout(timeout);
        if let Some(token) = self.cluster.token()? {
            req = req.bearer_auth(token);
        }
        let url = url.to_string();
        let res = req.send().await.map_err(|e| format!("{url}: {e}"))?;
        Ok((res, url))
    }

    /// The nodes of the pods there are, and the version to watch from.
    async fn list(&self) -> Result<(Nodes, String), String> {
        let mut nodes = Nodes::default();
        let page = PAGE.to_string();
        let mut more = String::new();
        loop {
            let mut query = vec![("limit", page.as_str())];
            if !more.is_empty() {
                query.push(("continue", &more));
            }
            let (res, url) = self.get(&query, LIST_TIMEOUT).await?;
            if res.status().as_u16() != 200 {
                return Err(apply::refusal(res, &url).await);
            }
            let list: PodList = serde_json::from_slice(&body(res, &url, MAX_PAGE).await?)
                .map_err(|e| format!("{url}: {e}"))?;
            for pod in &list.items {
                nodes.set(&pod.metadata.uid, pod.node());
            }
            match list.metadata.more.filter(|m| !m.is_empty()) {
                Some(next) => more = next,
                None => return Ok((nodes, list.metadata.version)),
            }
        }
    }

    /// The changes of the pods after `version`; none when that version is
    /// gone (the pods are listed again).
    async fn watch(&self, version: &str) -> Result<Option<Watch>, String> {
        let secs = self.watch_secs.to_string();
        let (res, url) = self
            .get(
                &[
                    ("watch", "true"),
                    ("allowWatchBookmarks", "true"),
                    ("resourceVersion", version),
                    ("timeoutSeconds", &secs),
                ],
                Duration::from_secs(self.watch_secs) + WATCH_GRACE,
            )
            .await?;
        match res.status().as_u16() {
            200 => Ok(Some(Watch::new(res, url))),
            410 => Ok(None),
            _ => Err(apply::refusal(res, &url).await),
        }
    }
}

/// A number of `what`, the same each time this build computes it (a node
/// orders the others for itself: no two nodes compare theirs).
pub(crate) fn number(what: impl std::hash::Hash) -> u64 {
    use std::hash::Hasher;
    let mut hasher = std::hash::DefaultHasher::new();
    what.hash(&mut hasher);
    hasher.finish()
}

/// The `count` nodes of `nodes` that the node at `own` takes as bootstrap
/// peers (never itself).  The first is the node after it in the order of
/// the addresses, the first node after the last one: the nodes are a ring,
/// so no group of them is cut off from the others, whatever the rest of the
/// choice.  For the rest each node orders the others by a number of the
/// pair, so the nodes do not all take the same ones.  A node that comes or
/// goes changes one peer of a node at most.
pub fn chosen(own: IpAddr, nodes: &BTreeSet<IpAddr>, count: usize) -> Vec<IpAddr> {
    use std::ops::Bound::{Excluded, Unbounded};
    let next = nodes
        .range((Excluded(own), Unbounded))
        .next()
        .or_else(|| nodes.first())
        .copied()
        .filter(|ip| *ip != own);
    let mut others: Vec<(u64, IpAddr)> = nodes
        .iter()
        .filter(|ip| **ip != own && Some(**ip) != next)
        .map(|ip| (number((own, *ip)), *ip))
        .collect();
    others.sort_unstable();
    next.into_iter()
        .chain(others.into_iter().map(|(_, ip)| ip))
        .take(count)
        .collect()
}

/// The multiaddress of the peer of the node at `ip`.
fn address(ip: IpAddr, port: u16) -> String {
    match ip {
        IpAddr::V4(ip) => format!("/ip4/{ip}/tcp/{port}"),
        IpAddr::V6(ip) => format!("/ip6/{ip}/tcp/{port}"),
    }
}

/// What `kube peers` reads of the command line and the configuration to
/// reach the services of the peers.
#[derive(Debug)]
pub struct Settings {
    /// The sockets of the services that offer the interface
    pub sockets: Vec<PathBuf>,
    /// How long a socket has to take a connection (`[kube]
    /// connect_timeout_secs`)
    pub connect: Duration,
    /// How long a service has to answer `GetInfo` on a new connection
    /// (`[kube] answer_timeout_secs`)
    pub answer: Duration,
}

/// The settings of the configuration file `config` names (the defaults when
/// there is none).  The sockets are `explicit` (`--peers-socket`, which take
/// the place of the list) or else `[kube] peers`, which is not looked at when
/// `explicit` is not empty.  There is no default and no search: no socket is
/// an error that names the key.
pub fn settings(
    explicit: &[PathBuf],
    config: impl FnOnce() -> PathBuf,
) -> Result<Settings, String> {
    let file = config();
    let in_file = |e: velarx_config::ConfigError| format!("{}: {e}", file.display());
    let kube = velarx_config::Config::load_or_default(&file)
        .map_err(in_file)?
        .kube;
    let connect = Duration::from_secs(kube.connect_timeout_secs);
    let answer = Duration::from_secs(kube.answer_timeout_secs);
    let sockets = if explicit.is_empty() {
        kube.validate().map_err(in_file)?;
        if kube.peers.is_empty() {
            return Err(format!(
                "no service of the peers to give the nodes to: list its socket in \
                 `[kube] peers` of {} or pass --peers-socket",
                file.display()
            ));
        }
        kube.peers
    } else {
        kube.validate_timeouts().map_err(in_file)?;
        explicit.to_vec()
    };
    let mut absolute = Vec::new();
    for socket in sockets {
        let socket =
            std::path::absolute(&socket).map_err(|e| format!("{}: {e}", socket.display()))?;
        if absolute.contains(&socket) {
            return Err(format!("{}: the socket is listed twice", socket.display()));
        }
        absolute.push(socket);
    }
    Ok(Settings {
        sockets: absolute,
        connect,
        answer,
    })
}

/// What `kube peers` was asked.
pub struct Options {
    /// The label selector of the pods of this command (its DaemonSet)
    pub selector: String,
    /// The address of this node (`status.hostIP` of this pod)
    pub own: IpAddr,
    /// The TCP port the peers of a service that tells none listen on, the
    /// same on every node
    pub port: u16,
    /// How long a service has to answer `GetInfo` on a new connection
    pub answer: Duration,
}

/// The bootstrap peers the service has from this command.
struct Kept {
    service: Service,
    /// The nodes whose address the service refuses
    refused: BTreeSet<IpAddr>,
    count: usize,
    own: IpAddr,
    port: u16,
}

impl Kept {
    /// Make the bootstrap peers of the service those chosen of `nodes`:
    /// the new ones are added before the others are removed.  What the
    /// service has is asked each time: another caller may have changed it.
    async fn keep(&mut self, nodes: &Nodes) -> Result<(), String> {
        let mut all = nodes.addresses();
        loop {
            let have: BTreeSet<String> = self.service.list().await?.into_iter().collect();
            all.retain(|ip| !self.refused.contains(ip));
            let want = chosen(self.own, &all, self.count);
            let mut refused = false;
            for ip in &want {
                let address = address(*ip, self.port);
                if have.contains(&address) {
                    continue;
                }
                if self.service.add(&address).await? {
                    eprintln!("{}: added the peer {address}", self.service.label);
                } else {
                    self.refused.insert(*ip);
                    refused = true;
                }
            }
            // (another node takes the place of one that was refused)
            if refused {
                continue;
            }
            let want: BTreeSet<String> = want.iter().map(|ip| address(*ip, self.port)).collect();
            for address in have.difference(&want) {
                self.service.remove(address).await?;
                eprintln!("{}: removed the peer {address}", self.service.label);
            }
            return Ok(());
        }
    }
}

/// How long the API server is asked to keep the watches of the node at
/// `own`, in seconds.
fn watch_secs(own: IpAddr) -> u64 {
    WATCH_SECS + number(own) % WATCH_SPREAD_SECS
}

/// How long the command waits before it asks an API server that failed
/// again: `RETRY_SECS` the first time, then twice as long each time, up to
/// `RETRY_MAX_SECS`, each wait cut by up to half by the node, so that the
/// nodes a server failed together do not return together.
struct Again {
    own: IpAddr,
    /// How many times it failed since it last kept a watch
    failed: u32,
}

/// The wait before an API server that failed `failed` times is asked again,
/// cut by up to half by `who` asks.
pub(crate) fn retry_wait(who: impl std::hash::Hash, failed: u32) -> Duration {
    let whole = RETRY_SECS
        .saturating_mul(1 << failed.min(16))
        .min(RETRY_MAX_SECS)
        * 1000;
    let cut = number((who, failed)) % (whole / 2 + 1);
    Duration::from_millis(whole - cut)
}

impl Again {
    fn wait(&mut self) -> Duration {
        let wait = retry_wait(self.own, self.failed);
        self.failed = self.failed.saturating_add(1);
        wait
    }

    fn kept_a_watch(&mut self) {
        self.failed = 0;
    }

    /// Say that the API server failed (`why`) and wait, unless the service
    /// ends its connection first.
    async fn pause(&mut self, service: &Service, why: &str) -> Result<(), Failure> {
        let wait = self.wait();
        eprintln!(
            "Warning: {}: {why}: the API server is asked again in {} ms",
            service.label,
            wait.as_millis()
        );
        while_served(service, async {
            tokio::time::sleep(wait).await;
            Ok(())
        })
        .await
    }
}

/// One list of the pods and the watches after it, until the pods are to be
/// listed again (the version of a watch is gone) or something fails.
///
/// A watch the server did not keep (it ended, or its version was gone,
/// sooner than `WATCH_AT_LEAST`) is a failure of the server whatever it
/// told meanwhile: the next request waits, longer each time, so a server
/// that keeps no watch is not asked without end.
async fn follow(api: &Api, kept: &mut Kept, again: &mut Again) -> Result<(), Failure> {
    let (mut nodes, mut version) = while_served(&kept.service, api.list()).await?;
    eprintln!(
        "{}: {} nodes have a peer",
        kept.service.label,
        nodes.addresses().len()
    );
    kept.keep(&nodes).await.map_err(Failure::Service)?;
    loop {
        let started = tokio::time::Instant::now();
        let mut gone = false;
        match while_served(&kept.service, api.watch(&version)).await? {
            None => gone = true,
            Some(mut watch) => {
                while let Some(line) = while_served(&kept.service, watch.line()).await? {
                    match event(&line).map_err(Failure::Api)? {
                        Event::Pod(uid, node, after) => {
                            version = after;
                            if nodes.set(&uid, node) {
                                kept.keep(&nodes).await.map_err(Failure::Service)?;
                            }
                        }
                        Event::Bookmark(after) => version = after,
                        Event::Expired => {
                            gone = true;
                            break;
                        }
                    }
                }
            }
        }
        let lasted = started.elapsed();
        if lasted >= WATCH_AT_LEAST {
            again.kept_a_watch();
        } else {
            let why = format!(
                "the API server {} a watch of {} seconds after {} ms",
                if gone { "took back" } else { "ended" },
                api.watch_secs,
                lasted.as_millis()
            );
            again.pause(&kept.service, &why).await?;
        }
        if gone {
            return Ok(());
        }
    }
}

/// How the first attempts to connect to the services of the list came out:
/// the command goes on while one of them is up, or others may still be.
struct Start {
    /// The services that have not been tried yet
    untried: std::cell::Cell<usize>,
    /// Whether one is connected
    up: std::cell::Cell<bool>,
    /// Why each that was tried and does not answer does not
    unreachable: std::cell::RefCell<Vec<String>>,
}

impl Start {
    /// The first attempt to connect to a service came out as `unreachable`
    /// says (none: it is connected).  The error of the command when that was
    /// the last attempt and no service is up.
    fn tried(&self, unreachable: Option<&str>) -> Option<String> {
        self.untried.set(self.untried.get() - 1);
        match unreachable {
            None => self.up.set(true),
            Some(why) => self.unreachable.borrow_mut().push(why.to_string()),
        }
        (self.untried.get() == 0 && !self.up.get()).then(|| self.unreachable.borrow().join("; "))
    }

    /// A service is connected, on a retry or not: the command goes on
    /// whatever the attempts still to come say.
    fn connected(&self) {
        self.up.set(true);
    }
}

/// Keep the bootstrap peers of the one service reached by `dial` the nodes
/// of `cluster`: it is tried until it answers (`start` says whether the
/// command goes on without any), and then until it fails.
async fn serve(
    cluster: Cluster,
    dial: &Dial,
    opts: &Options,
    start: &Start,
) -> Result<Infallible, String> {
    let label = dial.socket().display().to_string();
    let mut again = Again {
        own: opts.own,
        failed: 0,
    };
    let mut counted = false;
    let service = loop {
        match Service::connect(dial, opts.answer).await {
            Ok(service) => {
                if counted {
                    start.connected();
                } else {
                    start.tried(None);
                }
                break service;
            }
            Err(Down::Refused(why)) => return Err(format!("{label}: {why}")),
            Err(Down::Unreachable(why)) => {
                if !counted {
                    counted = true;
                    if let Some(all) = start.tried(Some(&why)) {
                        return Err(all);
                    }
                }
                let wait = again.wait();
                eprintln!(
                    "Warning: {why}: it is asked again in {} ms",
                    wait.as_millis()
                );
                tokio::time::sleep(wait).await;
            }
        }
    };
    again.kept_a_watch();
    // (a service that keeps no connection up is still given one peer to
    // join by)
    let count = usize::try_from(service.min_peers.saturating_mul(2))
        .unwrap_or(usize::MAX)
        .max(1);
    eprintln!(
        "{label}: the service of the peers keeps {} connections up: {count} nodes are its bootstrap peers",
        service.min_peers
    );
    // (the peers of the same service on the other nodes are taken to listen
    // where this one says its own do)
    let port = service.port.unwrap_or(opts.port);
    let mut kept = Kept {
        service,
        refused: BTreeSet::new(),
        count,
        own: opts.own,
        port,
    };
    let api = Api::new(cluster, &opts.selector, watch_secs(opts.own))?;
    loop {
        let failed = match follow(&api, &mut kept, &mut again).await {
            Ok(()) => continue,
            Err(Failure::Service(e)) => return Err(format!("{label}: {e}")),
            Err(Failure::Api(e)) => e,
        };
        if let Err(Failure::Service(e)) = again.pause(&kept.service, &failed).await {
            return Err(format!("{label}: {e}"));
        }
    }
}

/// The loop of one service.
type Loop<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<Infallible, String>> + 'a>>;

/// Keep the bootstrap peers of each service reached by `dials` the nodes of
/// `cluster`, the same on all of them, until one fails: it ended its
/// connection after it was up, or it is not one this command uses (another
/// user, another version of the protocol), or none answers on the first try.
/// Each service has a loop of its own, with its own connection, its own
/// list of the pods and its own waits, so that one that does not answer yet
/// does not hold up the others: it is tried again after a wait that doubles
/// each time.  An API server that fails is asked again after a while
/// (`Again`): the services keep the peers they have meanwhile.
pub async fn run(cluster: &Cluster, dials: &[Dial], opts: &Options) -> Result<Infallible, String> {
    if dials.is_empty() {
        return Err("no service of the peers to give the nodes to".into());
    }
    let start = Start {
        untried: std::cell::Cell::new(dials.len()),
        up: std::cell::Cell::new(false),
        unreachable: std::cell::RefCell::new(Vec::new()),
    };
    let mut loops: Vec<Loop<'_>> = dials
        .iter()
        .map(|dial| Box::pin(serve(cluster.clone(), dial, opts, &start)) as Loop<'_>)
        .collect();
    // (the first loop to end ends them all: they are polled by turns on
    // this task, no loop is a task of its own)
    std::future::poll_fn(|cx| {
        for l in &mut loops {
            if let std::task::Poll::Ready(done) = l.as_mut().poll(cx) {
                return std::task::Poll::Ready(done);
            }
        }
        std::task::Poll::Pending
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn pod(uid: &str, host: &str, ready: &str) -> String {
        format!(
            r#"{{"metadata":{{"uid":"{uid}","resourceVersion":"7","name":"p"}},"spec":{{"nodeName":"n"}},"status":{{"hostIP":"{host}","phase":"Running","conditions":[{{"type":"Initialized","status":"True"}},{{"type":"Ready","status":"{ready}"}}]}}}}"#
        )
    }

    #[test]
    fn a_pod_names_its_node_when_it_is_ready_and_stays() {
        let node = |text: &str| serde_json::from_str::<Pod>(text).unwrap().node();
        assert_eq!(node(&pod("a", "10.0.0.1", "True")), Some(ip("10.0.0.1")));
        assert_eq!(node(&pod("a", "fd00::1", "True")), Some(ip("fd00::1")));
        assert_eq!(node(&pod("a", "10.0.0.1", "False")), None);
        assert_eq!(node(&pod("a", "", "True")), None);
        assert_eq!(node(&pod("a", "a-name", "True")), None);
        // not scheduled yet: no status at all
        assert_eq!(node(r#"{"metadata":{"uid":"a"}}"#), None);
        assert_eq!(node("{}"), None);
        let deleted = pod("a", "10.0.0.1", "True").replace(
            r#""name":"p""#,
            r#""deletionTimestamp":"2026-12-11T00:00:00Z""#,
        );
        assert_eq!(node(&deleted), None);
    }

    #[test]
    fn the_nodes_change_when_an_address_does() {
        let mut nodes = Nodes::default();
        assert!(nodes.set("a", Some(ip("10.0.0.1"))));
        assert!(!nodes.set("a", Some(ip("10.0.0.1"))));
        assert!(nodes.set("a", Some(ip("10.0.0.2"))));
        // two pods of one node (the one that goes and the one that comes)
        assert!(nodes.set("b", Some(ip("10.0.0.2"))));
        assert_eq!(nodes.addresses().len(), 1);
        assert!(nodes.set("a", None));
        assert_eq!(nodes.addresses(), BTreeSet::from([ip("10.0.0.2")]));
        assert!(!nodes.set("a", None));
        assert!(nodes.set("b", None));
        assert!(nodes.addresses().is_empty());
    }

    #[test]
    fn the_events_of_a_watch_are_read() {
        let of = |kind: &str, object: &str| {
            event(format!(r#"{{"type":"{kind}","object":{object}}}"#).as_bytes())
        };
        let up = pod("a", "10.0.0.1", "True");
        for kind in ["ADDED", "MODIFIED"] {
            assert_eq!(
                of(kind, &up),
                Ok(Event::Pod("a".into(), Some(ip("10.0.0.1")), "7".into()))
            );
        }
        assert_eq!(
            of("MODIFIED", &pod("a", "10.0.0.1", "False")),
            Ok(Event::Pod("a".into(), None, "7".into()))
        );
        assert_eq!(
            of("DELETED", &up),
            Ok(Event::Pod("a".into(), None, "7".into()))
        );
        assert_eq!(
            of(
                "BOOKMARK",
                r#"{"kind":"Pod","metadata":{"resourceVersion":"12"}}"#
            ),
            Ok(Event::Bookmark("12".into()))
        );
        assert_eq!(
            of(
                "ERROR",
                r#"{"kind":"Status","status":"Failure","message":"too old resource version: 1 (9)","reason":"Expired","code":410}"#
            ),
            Ok(Event::Expired)
        );
        let failed = of(
            "ERROR",
            r#"{"kind":"Status","status":"Failure","message":"etcd is down","code":500}"#,
        )
        .unwrap_err();
        assert!(failed.ends_with("status 500: etcd is down"), "{failed}");
        assert!(of("RENAMED", &up).is_err());
        assert!(event(b"not json").is_err());
    }

    fn nodes(count: u8) -> BTreeSet<IpAddr> {
        (1..=count).map(|n| IpAddr::from([10, 0, 0, n])).collect()
    }

    #[test]
    fn a_node_takes_a_few_of_the_others_and_never_itself() {
        let all = nodes(50);
        let own = ip("10.0.0.7");
        let peers = chosen(own, &all, 8);
        assert_eq!(peers.len(), 8);
        assert!(!peers.contains(&own));
        assert_eq!(peers.iter().collect::<BTreeSet<_>>().len(), 8);
        assert_eq!(peers, chosen(own, &all, 8), "the same when asked again");
        // fewer nodes than it takes: all the others
        assert_eq!(chosen(own, &nodes(8), 8).len(), 7);
        assert!(chosen(own, &BTreeSet::from([own]), 8).is_empty());
        assert!(chosen(own, &all, 0).is_empty());
    }

    /// How many groups of nodes the choices of all of them leave, a group
    /// being nodes that reach each other through the peers they took.
    fn groups(all: &BTreeSet<IpAddr>, count: usize) -> usize {
        let mut group: BTreeMap<IpAddr, IpAddr> = all.iter().map(|ip| (*ip, *ip)).collect();
        for own in all {
            for peer in chosen(*own, all, count) {
                let (to, from) = (group[own], group[&peer]);
                for g in group.values_mut().filter(|g| **g == from) {
                    *g = to;
                }
            }
        }
        group.values().collect::<BTreeSet<_>>().len()
    }

    #[test]
    fn no_group_of_nodes_is_cut_off_from_the_others() {
        // (six nodes that their numbers alone split in two groups of three)
        let six: BTreeSet<IpAddr> = [
            "10.249.198.117",
            "10.204.75.128",
            "10.176.94.41",
            "10.105.195.129",
            "10.213.28.176",
            "10.112.237.63",
        ]
        .into_iter()
        .map(ip)
        .collect();
        for count in 1..=5 {
            assert_eq!(groups(&six, count), 1, "{count} peers each");
        }
        // one peer each is the ring alone
        for size in [2, 3, 7, 50] {
            assert_eq!(groups(&nodes(size), 1), 1, "{size} nodes");
        }
        let last = ip("10.0.0.50");
        assert_eq!(chosen(last, &nodes(50), 1), [ip("10.0.0.1")]);
    }

    #[test]
    fn the_nodes_do_not_all_take_the_same_peers() {
        let all = nodes(50);
        let mut taken: BTreeMap<IpAddr, usize> = BTreeMap::new();
        for own in &all {
            for peer in chosen(*own, &all, 8) {
                *taken.entry(peer).or_default() += 1;
            }
        }
        // 400 choices over 50 nodes: 8 each on average
        assert!(taken.len() >= 45, "{} nodes are peers", taken.len());
        let most = taken.values().max().unwrap();
        assert!(*most <= 24, "one node is the peer of {most}");
    }

    #[test]
    fn a_node_that_goes_or_comes_changes_one_peer_at_most() {
        let all = nodes(50);
        let own = ip("10.0.0.7");
        let before: BTreeSet<IpAddr> = chosen(own, &all, 8).into_iter().collect();
        for gone in &all {
            let mut fewer = all.clone();
            fewer.remove(gone);
            let after: BTreeSet<IpAddr> = chosen(own, &fewer, 8).into_iter().collect();
            let kept = before.intersection(&after).count();
            if before.contains(gone) {
                assert_eq!(kept, 7, "{gone} was a peer");
            } else {
                assert_eq!(after, before, "{gone} was not a peer");
            }
        }
        let mut more = all.clone();
        more.insert(ip("10.0.1.1"));
        let after: BTreeSet<IpAddr> = chosen(own, &more, 8).into_iter().collect();
        assert!(before.intersection(&after).count() >= 7);
    }

    #[test]
    fn the_address_of_a_peer_is_a_multiaddress() {
        assert_eq!(address(ip("10.0.0.1"), 4001), "/ip4/10.0.0.1/tcp/4001");
        assert_eq!(address(ip("fd00::1"), 4001), "/ip6/fd00::1/tcp/4001");
    }

    #[test]
    fn the_watches_of_the_nodes_end_at_different_times() {
        let secs: BTreeSet<u64> = nodes(50).into_iter().map(watch_secs).collect();
        assert!(secs.len() > 25, "{}", secs.len());
        assert!(secs
            .iter()
            .all(|s| (WATCH_SECS..WATCH_SECS + WATCH_SPREAD_SECS).contains(s)));
    }

    #[test]
    fn an_api_server_that_failed_is_asked_again_after_longer_and_longer() {
        let mut again = Again {
            own: ip("10.0.0.7"),
            failed: 0,
        };
        let mut whole = 1000;
        for _ in 0..10 {
            let wait = again.wait().as_millis();
            assert!((whole / 2..=whole).contains(&wait), "{wait} of {whole}");
            whole = (whole * 2).min(60_000);
        }
        again.kept_a_watch();
        assert!(again.wait().as_millis() <= 1000);
        let firsts: BTreeSet<Duration> = nodes(50)
            .into_iter()
            .map(|own| Again { own, failed: 0 }.wait())
            .collect();
        assert!(firsts.len() > 25, "{}", firsts.len());
    }

    #[test]
    fn the_cluster_of_a_pod_is_its_service_account() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("namespace"), "kube-system\n").unwrap();
        std::fs::write(dir.path().join("ca.crt"), "PEM").unwrap();
        std::fs::write(dir.path().join("token"), "t0k\n").unwrap();
        let cluster = Cluster::of_pod(dir.path(), "10.96.0.1", "443", None).unwrap();
        assert_eq!(cluster.server.url, "https://10.96.0.1:443");
        assert_eq!(cluster.server.port, 443);
        assert!(!cluster.server.insecure);
        assert_eq!(cluster.server.secrets.ca.as_deref(), Some("PEM"));
        assert_eq!(cluster.namespace, "kube-system");
        assert_eq!(cluster.token().unwrap().as_deref(), Some("t0k"));
        // the kubelet replaced the token
        std::fs::write(dir.path().join("token"), "next").unwrap();
        assert_eq!(cluster.token().unwrap().as_deref(), Some("next"));
        let v6 = Cluster::of_pod(dir.path(), "fd00::1", "6443", Some("other")).unwrap();
        assert_eq!(v6.server.url, "https://[fd00::1]:6443");
        assert_eq!(v6.namespace, "other");
        assert!(Cluster::of_pod(dir.path(), "", "443", None).is_err());
        assert!(Cluster::of_pod(dir.path(), "10.96.0.1", "", None).is_err());
        std::fs::remove_file(dir.path().join("ca.crt")).unwrap();
        let missing = Cluster::of_pod(dir.path(), "10.96.0.1", "443", None).unwrap_err();
        assert!(missing.contains("ca.crt"), "{missing}");
    }

    #[test]
    fn the_services_are_the_flags_or_else_the_configuration() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        std::fs::write(
            &config,
            "[kube]\npeers = [\"/run/a/peers.sock\", \"/run/b/peers.sock\"]\n",
        )
        .unwrap();
        assert_eq!(
            settings(&[], || config.clone()).unwrap().sockets,
            [
                PathBuf::from("/run/a/peers.sock"),
                PathBuf::from("/run/b/peers.sock")
            ]
        );
        // the flags take the place of the list, they do not add to it
        let flags = [PathBuf::from("/run/c/peers.sock")];
        assert_eq!(settings(&flags, || config.clone()).unwrap().sockets, flags);
        // (a flag may be relative, as the other sockets of the command line)
        let relative = settings(&[PathBuf::from("peers.sock")], || config.clone())
            .unwrap()
            .sockets;
        assert!(relative[0].is_absolute());
        let twice = [flags[0].clone(), flags[0].clone()];
        let e = settings(&twice, || config.clone()).unwrap_err();
        assert!(e.contains("listed twice"), "{e}");
        // a list that is not valid is the error of the file, whatever else
        std::fs::write(&config, "[kube]\npeers = [\"peers.sock\"]\n").unwrap();
        let e = settings(&[], || config.clone()).unwrap_err();
        assert!(e.contains("not an absolute path"), "{e}");
        assert_eq!(settings(&flags, || config.clone()).unwrap().sockets, flags);
    }

    #[test]
    fn the_timeouts_are_those_of_the_configuration_with_the_flags_or_without() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        let flags = [PathBuf::from("/run/c/peers.sock")];
        let timeouts =
            |flags: &[PathBuf]| settings(flags, || config.clone()).map(|s| (s.connect, s.answer));
        let secs = |c, a| (Duration::from_secs(c), Duration::from_secs(a));
        // no file: the flags work, with the defaults
        assert_eq!(timeouts(&flags).unwrap(), secs(5, 10));
        std::fs::write(
            &config,
            "[kube]\npeers = [\"/run/a.sock\"]\nconnect_timeout_secs = 2\n\
             answer_timeout_secs = 30\n",
        )
        .unwrap();
        assert_eq!(timeouts(&[]).unwrap(), secs(2, 30));
        assert_eq!(timeouts(&flags).unwrap(), secs(2, 30));
        for key in ["connect_timeout_secs", "answer_timeout_secs"] {
            let text = format!("[kube]\npeers = [\"/run/a.sock\"]\n{key} = 0\n");
            std::fs::write(&config, text).unwrap();
            for flags in [&[][..], &flags] {
                let e = timeouts(flags).unwrap_err();
                assert!(e.contains(&format!("[kube] {key} must not be 0")), "{e}");
            }
        }
    }

    #[test]
    fn no_service_is_an_error_that_names_the_key() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        // no file, a file without the key, and an empty list
        for text in [None, Some(""), Some("[kube]\npeers = []\n")] {
            if let Some(text) = text {
                std::fs::write(&config, text).unwrap();
            }
            let e = settings(&[], || config.clone()).unwrap_err();
            assert!(e.contains("`[kube] peers`"), "{e}");
            assert!(e.contains("--peers-socket"), "{e}");
        }
    }
}
