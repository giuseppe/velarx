// SPDX-License-Identifier: Apache-2.0
//! The service (`velarx-p2p`): the only process that talks to peers.
//!
//! One service runs per server.  It holds the node identity, the peer
//! connections and the DHT, and serves the content of the local stores to
//! peers that ask for a digest, even when no container runs, with no daemon;
//! it tells the peers the layers it holds as a filter, and its images and
//! the DHT its layers only with `announce_images`: the
//! content and what may be announced come from the store service
//! (`velarx_core::store_service`).  It is a fetcher (`org.velarx.Fetcher`, on
//! its own socket) for the pulls.  Its commands (`velarx-p2p status`, ...)
//! ask it on its control socket (a line of text, [`crate::control`]); the
//! bootstrap peers are added and removed on another (`org.velarx.Peers`,
//! [`crate::peers_service`]).  The overlay network of the containers is
//! another process ([`crate::overlay_service`]).

use super::provider::{PeerSource, Policy};
use super::staged::{Given, Staged};
use super::store::{follow_store_on_thread, StoreContent};
use super::{P2PConfig as NodeConfig, P2PNode};
use crate::control::{
    self, Advertised, Belief, Decision, Peer, PeerFilter, PeerTraffic, RemoteImage, Serving, Slots,
    Stats, Status, Step,
};
use crate::settings::Settings;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tracing::{info, warn};
use velarx_config::Config;
use velarx_core::store_service::Announcement;

/// What the handlers share
struct Service {
    node: Arc<P2PNode>,
    /// What the pulls of this node fetched from each peer
    knowledge: Arc<super::knowledge::Knowledge>,
    /// The recent decisions of the pulls
    decisions: Arc<super::explain::Decisions>,
    /// The store service: the images whose layers an `Explain` names
    store_socket: PathBuf,
}

/// What the pulls of this node fetched from each peer.
fn peer_traffic(knowledge: &super::knowledge::Knowledge) -> Vec<PeerTraffic> {
    let ms = |d: Duration| (d.as_secs_f64() * 1e4).round() / 10.0;
    knowledge
        .traffic()
        .into_iter()
        .map(|(peer, t)| PeerTraffic {
            peer_id: peer.to_string(),
            requests: t.requests,
            failures: t.failures,
            chunks_received: t.chunks,
            bytes_received: t.bytes,
            chunks_wrong: t.wrong,
            average_ms: t.average().map(ms),
            rtt_ms: knowledge.rtt(&peer).map(ms),
            busy: t.busy,
        })
        .collect()
}

/// A record of the ring as the interface tells it.
fn decision(r: super::explain::Record) -> Decision {
    use super::explain::{Event, Outcome};
    let ms = |d: Duration| (d.as_secs_f64() * 1e4).round() / 10.0;
    let mut steps = Vec::new();
    let mut sent = 0u64;
    let mut unsent: Option<(usize, &str)> = None;
    for event in &r.events {
        match event {
            Event::Candidates(peers) => steps.extend(
                peers
                    .iter()
                    .map(|(p, why)| Step::new("candidate", Some(p), why.name())),
            ),
            Event::Filters { maybe, no, unknown } => steps.push(Step::new(
                "filters",
                None,
                format!(
                    "{maybe} peers' filters say maybe, {no} say no (not asked, not probed), \
                     {unknown} have no filter that is believed"
                ),
            )),
            Event::Probe { peer, answer } => steps.push(Step::new("probe", Some(peer), *answer)),
            Event::Striped(peers) => steps.extend(
                peers
                    .iter()
                    .map(|p| Step::new("striped", Some(p), "the group is spread over it")),
            ),
            Event::Asked {
                peer,
                outcome,
                took,
            } => {
                let (detail, chunks, bytes) = match outcome {
                    Outcome::Sent(n, b) => {
                        sent += n;
                        ("sent".to_string(), Some(*n), Some(*b))
                    }
                    Outcome::NoPath(e) => (format!("no QUIC (UDP) path: {e}"), None, None),
                    Outcome::Failed(e) => (format!("failed: {e}"), None, None),
                    other => (other.name().to_string(), None, None),
                };
                steps.push(Step {
                    took_ms: Some(ms(*took)),
                    chunks,
                    bytes,
                    ..Step::new("asked", Some(peer), detail)
                });
            }
            Event::Slow { rate, best } => steps.push(Step::new(
                "slow",
                None,
                format!(
                    "the peers give {} KiB/s, they gave {} KiB/s before",
                    rate >> 10,
                    best >> 10
                ),
            )),
            Event::Unsent { items, reason } => {
                unsent = Some((*items, reason));
                steps.push(Step {
                    chunks: Some(*items as u64),
                    ..Step::new("unsent", None, *reason)
                });
            }
        }
    }
    let summary = match unsent {
        Some((n, why)) => format!("{n} of {} left to the next source: {why}", r.items),
        None => format!("the peers gave {sent} chunks of {}", r.items),
    };
    Decision {
        id: r.id,
        at: r.at,
        kind: r.kind.name().into(),
        layer: r.layer,
        first: r.first,
        items: r.items as u64,
        steps,
        dropped: r.dropped as u64,
        summary,
    }
}

/// Tell the peers what the store service says may be announced: the layers
/// go in the filter (and the DHT, for a node that announces its images), the
/// images are told only by a node that announces them.
pub(super) async fn announce_to_peers(node: &P2PNode, announcement: Announcement) {
    if !announcement.layers.is_empty() {
        if let Err(e) = node.announce_layers(announcement.layers).await {
            warn!("Failed to announce layers: {}", e);
        }
    }
    if !announcement.images.is_empty() {
        node.announce_images(announcement.images).await;
    }
}

/// One connection of the control socket ([`crate::control`]): the request
/// line (read within `wait`), the reply of `answer` to it (`ok` and the JSON,
/// or `error: REASON`), and the end of the connection.
async fn exchange<F>(
    mut stream: tokio::net::UnixStream,
    wait: Duration,
    answer: impl FnOnce(String) -> F,
) where
    F: std::future::Future<Output = Result<String, String>>,
{
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
    let mut line = Vec::new();
    let limited = (&mut stream).take(control::MAX_REQUEST);
    let read = tokio::time::timeout(
        wait,
        tokio::io::BufReader::new(limited).read_until(b'\n', &mut line),
    )
    .await;
    let reply = match read {
        Err(_) => return,
        Ok(Err(e)) => Err(e.to_string()),
        Ok(Ok(_)) if line.pop() != Some(b'\n') => {
            Err("a request is one line of 1 KiB at most".to_string())
        }
        Ok(Ok(_)) => match String::from_utf8(line) {
            Ok(request) => answer(request).await,
            Err(_) => Err("a request is text".to_string()),
        },
    };
    let text = match reply {
        Ok(json) => format!("ok\n{json}\n"),
        Err(reason) => format!("error: {reason}\n"),
    };
    let _ = tokio::time::timeout(wait, stream.write_all(text.as_bytes())).await;
}

/// What the control socket answers.
impl Service {
    /// The JSON that answers `request`, `COMMAND [ARG]`.
    async fn answer(&self, request: &str) -> Result<String, String> {
        let (command, arg) = request.split_once(' ').unwrap_or((request, ""));
        match command {
            "status" => pretty(&self.status().await),
            "peers" => pretty(&self.peers().await),
            "stats" => {
                let stats = self.node.get_stats().await;
                pretty(&Stats {
                    chunks_sent: stats.chunks_sent,
                    bytes_sent: stats.bytes_sent,
                })
            }
            "advertised" => pretty(&self.advertised().await),
            "serving" => pretty(&self.serving()),
            "knowledge" => pretty(&self.beliefs((!arg.is_empty()).then_some(arg))),
            "explain" => pretty(&self.explain(arg).await),
            "images" => pretty(&self.images().await?),
            _ => Err(format!("unknown command `{command}`")),
        }
    }

    /// What the node is: its id, addresses, peers and the DHT.
    async fn status(&self) -> Status {
        let status = self.node.status();
        let served = self.node.get_stats().await;
        Status {
            peer_id: status.peer_id.to_string(),
            listen_addresses: status
                .listen_addresses
                .iter()
                .map(|a| a.to_string())
                .collect(),
            connected_peers: status.connected.len() as u64,
            connected_without_quic: self.node.without_quic().await as u64,
            provider_records: status.provider_records as u64,
            peers: peer_traffic(&self.knowledge),
            chunks_sent: served.chunks_sent,
            bytes_sent: served.bytes_sent,
            lookups: self.node.lookups().await,
            certificate: self.node.authority().map(|a| a.this_node().into()),
            admission_refused: self.node.authority().map_or(0, |a| a.refused()),
        }
    }

    /// The peers it is connected to, and what it moved with each.
    async fn peers(&self) -> Vec<Peer> {
        let mut traffic: std::collections::HashMap<String, PeerTraffic> =
            peer_traffic(&self.knowledge)
                .into_iter()
                .map(|t| (t.peer_id.clone(), t))
                .collect();
        let mut filters = self.knowledge.filter_infos();
        let mut peers = Vec::new();
        for p in self.node.peers().await {
            let (has, lacks) = self.knowledge.layers_of(&p.peer_id);
            peers.push(Peer {
                peer_id: p.peer_id.to_string(),
                addresses: p.addresses.iter().map(|a| a.to_string()).collect(),
                no_quic_path: self.node.no_quic_path(p.peer_id).await,
                filter: filters.remove(&p.peer_id).map(|f| PeerFilter {
                    keys: f.keys as u64,
                    bytes: f.bytes as u64,
                    version: f.version,
                    estimated_fpr: f.estimated_fpr,
                    age_secs: f.age.as_secs(),
                    believed: f.believed,
                    behind: f.behind,
                    hits: f.hits,
                    false_positives: f.false_positives,
                    refused: f.refused,
                    last_refused: f.last_refused.map(|r| r.to_string()),
                }),
                believed_has: has as u64,
                believed_lacks: lacks as u64,
                certificate: self
                    .node
                    .authority()
                    .and_then(|a| a.who(&p.peer_id))
                    .map(Into::into),
                traffic: traffic.remove(&p.peer_id.to_string()),
            });
        }
        peers
    }

    /// What the node tells the peers of the layers and images it has.
    async fn advertised(&self) -> Advertised {
        let own = self.node.advertised();
        Advertised {
            announcing: self.node.gossip().is_announcing(),
            filter: self.node.advertises(),
            layers: own.keys as u64,
            filter_bytes: own.bytes as u64,
            filter_hashes: own.hashes as u64,
            filter_version: own.version,
            estimated_fpr: own.estimated_fpr,
            fulls_sent: own.sent.fulls,
            deltas_sent: own.sent.deltas,
            bytes_sent: own.sent.bytes,
            images: self.node.gossip().images_told().await as u64,
            dht_records: self.node.status().provider_records as u64,
        }
    }

    /// What the node is serving and has admitted: the slots of its QUIC
    /// server and the upload credit.
    fn serving(&self) -> Serving {
        let state = self.node.serving_state();
        let slots = |(used, total): (usize, usize)| Slots {
            used: used as u64,
            total: total as u64,
        };
        Serving {
            quic_slots: slots(state.quic_slots),
            upload_bytes_per_sec: state.admission.upload.bytes_per_sec,
            upload_waiting_callers: state.admission.upload.waiting_callers as u64,
            upload_waiting_requests: state.admission.upload.waiting_requests as u64,
        }
    }

    /// What the node believes of the layers and the peers: which peers
    /// have a layer (they served it lately) and which lack it (they did
    /// not when asked lately); of `layer` only, when given.
    fn beliefs(&self, layer: Option<&str>) -> Vec<Belief> {
        self.knowledge
            .beliefs(layer)
            .into_iter()
            .map(|b| Belief {
                layer: b.layer,
                peer_id: b.peer.to_string(),
                has: b.has,
                age_secs: b.age.as_secs(),
            })
            .collect()
    }

    /// Why the pulls asked the peers they did: the recent decisions about
    /// `target` (a digest or the start of one, a layer, a chunk or an image
    /// id; the name of an image the store has), the last first; all of them
    /// when `target` is empty.
    async fn explain(&self, target: &str) -> Vec<Decision> {
        let also = crate::store::layers_of_image(&self.store_socket, target).await;
        self.decisions
            .about(target, &also)
            .into_iter()
            .map(decision)
            .collect()
    }

    /// The images of the other nodes, who are asked to refresh first and
    /// answer within a moment.
    async fn images(&self) -> Result<Vec<RemoteImage>, String> {
        self.node
            .query_peer_images()
            .await
            .map_err(|e| format!("unavailable: {e}"))?;
        Ok(self
            .node
            .get_remote_images()
            .await
            .into_iter()
            .map(|(peer, image)| RemoteImage {
                peer_id: peer.to_string(),
                image,
            })
            .collect())
    }
}

/// The JSON of a reply, as the commands print it.
fn pretty<T: serde::Serialize>(value: &T) -> Result<String, String> {
    serde_json::to_string_pretty(value).map_err(|e| e.to_string())
}

/// Serve the varlink service `service` from a thread of its own, on
/// `listener`, until the returned guard is dropped.
pub(crate) fn serve_on_thread<S>(
    listener: std::os::unix::net::UnixListener,
    name: &'static str,
    limits: velarx_content::activation::Limits,
    service: S,
) -> std::io::Result<tokio::sync::oneshot::Sender<()>>
where
    S: zlink::Service<zlink::tokio::unix::Stream> + Clone + Send + 'static,
{
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    std::thread::Builder::new()
        .name(name.into())
        .spawn(move || {
            let served = || -> std::io::Result<()> {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                tokio::task::LocalSet::new().block_on(&runtime, async move {
                    listener.set_nonblocking(true)?;
                    let listener = tokio::net::UnixListener::from_std(listener)?;
                    tokio::select! {
                        _ = velarx_content::activation::serve_varlink(
                            listener, None, velarx_base::ipc::trusted_uid, limits, name, service,
                        ) => {}
                        // (the guard was dropped: the sender is gone)
                        _ = stopped => {}
                    }
                    Ok(())
                })
            };
            if let Err(e) = served() {
                warn!("{name}: {e}");
            }
        })?;
    Ok(stop)
}

/// Answer the requests that come to the control socket, a connection each
/// in a task of its own; one over the limits is answered why.
async fn serve_requests(
    listener: tokio::net::UnixListener,
    limits: velarx_content::activation::Limits,
    svc: Arc<Service>,
) {
    use velarx_content::activation::{serve_loop_refusing, Activity};
    let wait = limits.first_call;
    serve_loop_refusing(
        listener,
        None,
        velarx_base::ipc::trusted_uid,
        Activity::new(limits),
        "p2p-control",
        move |stream, busy| {
            let svc = svc.clone();
            tokio::spawn(async move {
                let _busy = busy;
                exchange(
                    stream,
                    wait,
                    |request| async move { svc.answer(&request).await },
                )
                .await;
            });
        },
        move |stream, reason| {
            tokio::spawn(exchange(stream, wait, |_| async move { Err(reason) }));
        },
    )
    .await;
}

/// The store service is reached through a process forked now (this one has
/// one thread): once confined, this process looks up no socket by name.
pub fn reach_store_by_connector(config: &Config) -> anyhow::Result<()> {
    let socket = velarx_core::store_service::socket_path(config);
    let connector = velarx_sys::connector::Connector::start(&socket)
        .map_err(|e| anyhow::anyhow!("cannot start the connector of the store service: {e}"))?;
    velarx_content::activation::connect_through(socket, connector);
    Ok(())
}

/// Start the store service the service reads the store from, if nothing
/// serves it (the daemon, systemd): before the service confines itself,
/// which starts no process.  It stays while the service is connected to it.
/// The process started, if one was, is the caller's to reap.
pub fn start_store_service(
    config: &Config,
    config_path: &std::path::Path,
) -> anyhow::Result<Option<std::process::Child>> {
    let exe = velarx_base::spawn::sibling("velarx");
    velarx_core::store_service::start_if_absent(
        config,
        config_path,
        &exe,
        Some(velarx_core::store_service::STARTED_IDLE),
    )
    .map_err(|e| anyhow::anyhow!("cannot start the store service ({}): {e}", exe.display()))
}

/// The sockets of the service, bound before it confines itself (the
/// confined service makes no socket by name and removes none: they are
/// removed when it is gone, `velarx_base::ipc::remove_when_gone`).
pub struct Sockets {
    control: std::os::unix::net::UnixListener,
    fetcher: std::os::unix::net::UnixListener,
    peers: std::os::unix::net::UnixListener,
    broadcast: std::os::unix::net::UnixListener,
    stream: std::os::unix::net::UnixListener,
    /// Their paths
    pub paths: Vec<PathBuf>,
}

/// Bind the sockets of the service.
pub fn bind_sockets(config: &Config, settings: &Settings) -> anyhow::Result<Sockets> {
    let mut paths = Vec::new();
    // (`varlink`: whether the socket speaks Varlink, tagged so; the control
    // socket speaks lines of text)
    let mut bind = |socket: PathBuf, varlink: bool| {
        let listener = velarx_base::ipc::bind_private(&socket)
            .map_err(|e| anyhow::anyhow!("cannot create the socket {}: {e}", socket.display()))?;
        if varlink {
            velarx_base::ipc::tag_varlink(&listener, Some(&socket));
        }
        paths.push(socket);
        anyhow::Ok(listener)
    };
    // The socket first: a service nobody can talk to is not worth starting.
    let control = bind(settings.control_socket(config), false)?;
    // And the socket on which the pulls ask for chunks
    let fetcher = bind(settings.fetcher_socket(config), true)?;
    // And the one on which the bootstrap peers are added and removed
    let peers = bind(settings.peers_socket(config), true)?;
    // And the one of the messages to every member
    let broadcast = bind(settings.broadcast_socket(config), true)?;
    // And the one of the streams between members
    let stream = bind(settings.stream_socket(config), true)?;
    Ok(Sockets {
        control,
        fetcher,
        peers,
        broadcast,
        stream,
        paths,
    })
}

/// Tell the service manager that `what` is ready, if one waits for it.
pub(crate) fn tell_ready(ready: Option<&velarx_base::sdnotify::Notifier>, what: &str) {
    let Some(ready) = ready else {
        return;
    };
    match ready.notify("READY=1") {
        Ok(()) => info!("{what} is ready: told {}", ready.path().to_string_lossy()),
        Err(e) => warn!("{what} is ready, and cannot say so: {e}"),
    }
}

/// The node of the settings: its transports, its swarm and its limits.
pub(crate) async fn start_node(
    p2p: &Settings,
    role: super::Role,
    identity: libp2p::identity::Keypair,
    authority: Option<Arc<crate::authority::Authority>>,
) -> anyhow::Result<Arc<P2PNode>> {
    // (the swarm key, or the authority: the node refuses to start with
    // neither)
    let private_key = std::env::var("VELARX_P2P_SWARM_KEY")
        .ok()
        .filter(|k| !k.trim().is_empty());

    Ok(Arc::new(
        P2PNode::with_config(NodeConfig {
            role,
            listen_addrs: p2p.listen_addresses.clone(),
            bootstrap_peers: p2p.bootstrap_peers.clone(),
            dial: crate::dial_filter::Rules {
                allow: p2p.dial_allow.clone(),
            },
            enable_mdns: p2p.mdns,
            identity: Some(identity),
            authority,
            private_key,
            private_key_path: p2p.private_key_path.clone(),
            quic_port: p2p.quic_port,
            quic_streams: p2p.quic_streams,
            announce_images: p2p.announce_images,
            filter: crate::filter::Config {
                advertise: p2p.advertise_layers && role == super::Role::Content,
                fpr: p2p.filter_fpr,
                max_bytes: p2p.filter_max_kib << 10,
                interval: std::time::Duration::from_secs(p2p.filter_interval_secs),
            },
            max_incoming: p2p.max_incoming,
            max_outgoing: p2p.max_outgoing,
            idle_timeout: std::time::Duration::from_secs(p2p.idle_timeout_secs),
            min_peers: p2p.min_peers,
            bootstrap_backoff: (
                std::time::Duration::from_secs(1),
                std::time::Duration::from_secs(p2p.bootstrap_retry_max_secs.max(1)),
            ),
            serving: p2p.serving,
            broadcast: (role == super::Role::Content && p2p.broadcast.enabled)
                .then(|| p2p.broadcast.limits()),
            stream: (role == super::Role::Content && p2p.stream.enabled)
                .then(|| p2p.stream.limits()),
        })
        .await?,
    ))
}

/// A node that gives the files of `dir` to its peers (`serve --dir`): no
/// engine, no store service, no confinement; the swarm, the addresses and the
/// limits are the settings'.  Until `shutdown`.
pub async fn serve_dir(
    settings: Settings,
    dir: &std::path::Path,
    identity: libp2p::identity::Keypair,
    authority: Option<Arc<crate::authority::Authority>>,
) -> anyhow::Result<()> {
    let files = crate::directory::Directory::open(dir)
        .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", dir.display()))?;
    let digests = files.digests();
    let node = start_node(&settings, super::Role::Content, identity, authority).await?;
    node.set_chunk_provider(Arc::new(files))?;
    info!(
        "P2P node {} serves the {} files of {}",
        node.peer_id(),
        digests.len(),
        dir.display()
    );
    tokio::signal::ctrl_c().await?;
    Ok(())
}

/// `run` with the sockets bound (`bind_sockets`) before the service
/// confined itself; `ready` is told `READY=1` once the node listens and
/// every socket is served.
pub async fn run_with(
    config: Config,
    settings: Settings,
    sockets: Sockets,
    identity: libp2p::identity::Keypair,
    authority: Option<Arc<crate::authority::Authority>>,
    ready: Option<velarx_base::sdnotify::Notifier>,
) -> anyhow::Result<()> {
    let p2p = &settings;
    let limits = velarx_content::activation::Limits::of(&config.services);
    let Sockets {
        control: listener,
        fetcher: fetcher_listener,
        peers: peers_listener,
        broadcast: broadcast_listener,
        stream: stream_listener,
        ..
    } = sockets;

    let node = start_node(p2p, super::Role::Content, identity, authority).await?;
    info!("P2P node {} started", node.peer_id());

    // The chunks of the store, for the peers, come from the store service
    let store_socket = velarx_core::store_service::socket_path(&config);
    let staged = Arc::new(Staged::default());
    node.set_chunk_provider(Arc::new(Given {
        store: Arc::new(StoreContent::new(store_socket.clone())),
        staged: staged.clone(),
        names: p2p.serve_names,
    }))?;

    let (shutdown_tx, _) = tokio::sync::broadcast::channel::<()>(1);

    // What the store has and gets, told to the peers (the filter of the
    // layers, the images and the DHT): the store is not followed when
    // nothing is told
    let follower = if p2p.announce_images || p2p.advertise_layers {
        Some(follow_store_on_thread(
            Arc::clone(&node),
            store_socket.clone(),
            shutdown_tx.subscribe(),
        )?)
    } else {
        None
    };

    // (the store service started for this one leaves when nothing is
    // connected to it, and cannot be started again once this one is
    // confined: the follower holds a connection, or this one does)
    let _store = match &follower {
        Some(_) => None,
        None => velarx_core::store_service::connect(&store_socket)
            .await
            .ok(),
    };

    // The peers as a fetcher of the pulls
    let peer_source = Arc::new(
        PeerSource::new(Arc::clone(&node))
            .with_staged(staged)
            .with_policy(Policy {
                hedge: p2p.hedge,
                hedge_delay: (p2p.hedge_ms > 0).then(|| Duration::from_millis(p2p.hedge_ms)),
                stripe_peers: p2p.stripe_peers,
                query_peers: p2p.query_peers,
            }),
    );
    let knowledge = peer_source.knowledge().clone();
    let decisions = peer_source.decisions().clone();
    let _fetcher =
        velarx_content::serve_fetch::serve_in_thread(fetcher_listener, peer_source, limits)?;
    let _peers = serve_on_thread(
        peers_listener,
        "p2p-peers",
        limits,
        crate::peers_service::Backend(
            Arc::clone(&node),
            p2p.min_peers as u64,
            crate::peers_service::listen_port(&p2p.listen_addresses),
        )
        .service(),
    )?;
    let _broadcast = serve_on_thread(
        broadcast_listener,
        "p2p-broadcast",
        limits,
        crate::broadcast_service::Backend(Arc::clone(&node)).service(),
    )?;
    let _stream = serve_on_thread(
        stream_listener,
        "p2p-stream",
        limits,
        crate::stream_service::Backend {
            node: Arc::clone(&node),
            runtime: tokio::runtime::Handle::current(),
        }
        .service(),
    )?;

    let svc = Arc::new(Service {
        node: Arc::clone(&node),
        knowledge,
        decisions,
        store_socket,
    });
    listener.set_nonblocking(true)?;
    let control = tokio::spawn(serve_requests(
        tokio::net::UnixListener::from_std(listener)?,
        limits,
        svc,
    ));
    tell_ready(ready.as_ref(), "the P2P service");

    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = sigterm.recv() => {}
    }
    info!("P2P service shutting down");
    control.abort();
    let _ = shutdown_tx.send(());
    if let Some(follower) = follower {
        let _ = tokio::task::spawn_blocking(move || follower.join()).await;
    }
    let _ = node.shutdown().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use libp2p::PeerId;

    /// A reply carries what the node knows: nothing in it is a constant or a
    /// counter nobody counts (the DHT mode, the size of a routing table that
    /// is not read, the bytes and chunks a peer is never counted to have
    /// sent, the files and the DHT requests).
    #[test]
    fn no_reply_carries_a_value_the_node_does_not_have() {
        let stats = serde_json::to_value(Stats {
            chunks_sent: 1,
            bytes_sent: 10,
        })
        .unwrap();
        assert_eq!(stats.as_object().unwrap().len(), 2);
        let peer = serde_json::to_value(Peer {
            peer_id: String::new(),
            addresses: Vec::new(),
            no_quic_path: None,
            filter: None,
            believed_has: 0,
            believed_lacks: 0,
            certificate: None,
            traffic: None,
        })
        .unwrap();
        assert!(peer.get("bytes_received").is_none() && peer.get("chunks_received").is_none());
    }

    #[test]
    fn a_decision_is_told_with_its_steps_and_a_summary() {
        use crate::explain::{Decisions, Event, Kind, Outcome, Why};
        let (a, b) = (PeerId::random(), PeerId::random());
        let d = Decisions::default();
        let log = d.start(Kind::Chunks, Some("sha256:l"), "sha256:c", 5);
        log.add(Event::Candidates(vec![
            (a, Why::Filter),
            (b, Why::Connected),
        ]));
        log.add(Event::Asked {
            peer: a,
            outcome: Outcome::Sent(3, 300),
            took: Duration::from_millis(7),
        });
        log.add(Event::Asked {
            peer: b,
            outcome: Outcome::Busy,
            took: Duration::from_millis(1),
        });
        log.add(Event::Unsent {
            items: 2,
            reason: "every peer asked had no room",
        });
        let told = decision(d.about("", &[]).remove(0));
        let kinds: Vec<&str> = told.steps.iter().map(|s| s.what.as_str()).collect();
        assert_eq!(
            kinds,
            ["candidate", "candidate", "asked", "asked", "unsent"]
        );
        assert_eq!(told.steps[0].detail, "filter-said-maybe");
        assert_eq!(
            (told.steps[2].chunks, told.steps[2].bytes),
            (Some(3), Some(300))
        );
        assert_eq!(told.steps[3].detail, "busy");
        assert_eq!(
            told.summary,
            "2 of 5 left to the next source: every peer asked had no room"
        );
        assert_eq!(
            (told.kind.as_str(), told.items, told.layer.as_deref()),
            ("chunks", 5, Some("sha256:l"))
        );
    }

    #[test]
    fn the_status_tells_what_each_peer_sent() {
        let k = super::super::knowledge::Knowledge::default();
        let a = PeerId::random();
        k.count(a, Duration::from_millis(12), Some((3, 300)));
        k.count(a, Duration::from_secs(9), None);
        let peers = peer_traffic(&k);
        assert_eq!(
            peers,
            [PeerTraffic {
                peer_id: a.to_string(),
                requests: 2,
                failures: 1,
                chunks_received: 3,
                bytes_received: 300,
                chunks_wrong: 0,
                average_ms: Some(12.0),
                rtt_ms: None,
                busy: 0,
            }]
        );
    }
}
