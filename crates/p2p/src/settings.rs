// SPDX-License-Identifier: Apache-2.0
//! The settings of `velarx-p2p`: the table `settings` of its source in the
//! configuration of the engine (`[[sources.external]]`, the one named by
//! `--source`), with `settings.serving` and `settings.overlay` in it and
//! every key in `config.toml.example`.  The engine does not read them; the
//! paths of the engine (the services directory the sockets are in) come from
//! the rest of the configuration.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use velarx_config::Config;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(default)]
pub struct Settings {
    /// Control socket; the sockets of the fetcher, of the bootstrap peers,
    /// of the broadcasts, of the streams and of the overlay network are
    /// next to it
    pub socket: Option<PathBuf>,
    /// Where the node listens (multiaddr); loopback by default, so that
    /// starting the service opens nothing to the network until the file
    /// names an address
    pub listen_addresses: Vec<String>,
    pub bootstrap_peers: Vec<String>,
    /// Where the node may dial (the addresses of the DHT, of the peers it
    /// is told of and of mDNS, not the bootstrap peers named above).  Refused
    /// unless allowed: loopback, link-local, multicast, unspecified and
    /// reserved addresses and the addresses of the interfaces of the node
    /// itself; `dial_allow` (networks, `10.0.0.0/8`) lets addresses through
    /// those refusals
    pub dial_allow: Vec<ipnet::IpNet>,
    /// The connections the node keeps: with fewer the bootstrap peers are
    /// dialed again, after 1 s, then twice as long each time up to
    /// `bootstrap_retry_max_secs` (0: they are dialed once, at the start)
    pub min_peers: usize,
    /// The longest wait between two attempts to reach the bootstrap peers
    pub bootstrap_retry_max_secs: u64,
    /// Connections accepted from the peers, and made to them
    pub max_incoming: u32,
    pub max_outgoing: u32,
    /// Seconds a connection that nothing uses is kept (a day by default: a
    /// connection is what makes a peer a member of the node's tables)
    pub idle_timeout_secs: u64,
    /// Find nodes of the same swarm on the local network with mDNS
    pub mdns: bool,
    /// The private network (swarm) key file
    pub private_key_path: Option<PathBuf>,
    /// The swarm key, read before the confinement ([`Self::read_swarm_key`])
    #[serde(skip)]
    pub swarm_key: Option<crate::SwarmKey>,
    /// The certificate authority of the swarm (`velarx-p2p ca init`): the
    /// PEM file with the certificate of one or more authorities, and the
    /// certificate of this node (`ca sign`).  Both set, the peers are
    /// admitted by their certificates, in the QUIC handshake and when a
    /// libp2p connection is made, and `private_key_path` becomes optional
    /// (an outer layer of the TCP transport only); both files are read again
    /// when they change.  Their directories are readable by the service
    pub ca_path: Option<PathBuf>,
    pub certificate_path: Option<PathBuf>,
    /// The revocation lists the authority signed (`ca revoke`), read again
    /// when the file changes and passed along on new connections
    pub revocation_path: Option<PathBuf>,
    /// No peer is admitted when the revocation file was not read (validly)
    /// for this long (0: not checked)
    pub revocation_max_age_secs: u64,
    /// Only the peers with these names (of their certificates) or peer ids
    /// are admitted (the node itself need not be one); both empty: every
    /// certificate of the authority
    pub allow_names: Vec<String>,
    pub allow_peers: Vec<String>,
    /// Seconds between two readings of the authority's files and two
    /// judgements of the peers admitted (a revoked or expired peer is cut
    /// off at the next; 1 to 3600)
    pub ca_sweep_secs: u64,
    /// The file of the identity of the node (its peer id), made at the first
    /// start; by default `p2p/identity.key` in the root directory of the
    /// engine
    pub identity_path: Option<PathBuf>,
    /// The UDP port of the QUIC endpoint, which carries all the data (0: any,
    /// for tests); by default the port of the first TCP listen address
    pub quic_port: Option<u16>,
    /// The QUIC streams a request for chunks to one peer is spread over
    /// (1 to 8)
    pub quic_streams: usize,
    /// Ask a second peer for chunks when the first is slow to answer
    pub hedge: bool,
    /// Milliseconds to wait for a peer before the second is asked; 0: three
    /// times the time that peer usually takes (50 ms to 2 s)
    pub hedge_ms: u64,
    /// The peers a big group of chunks is spread over (0 or 1: one at a time)
    pub stripe_peers: usize,
    /// Tell the peers the images this node has (they can list them) and
    /// publish its layers in the DHT; off, a peer can only test a layer in
    /// the filter or ask for one digest
    pub announce_images: bool,
    /// Answer the peers that ask for the signatures kept with a name and
    /// tag (so that they can resolve the tag of an image this node pulled);
    /// off, only those of a manifest digest are given
    pub serve_names: bool,
    /// Tell the peers a filter of the layers this node holds (a member can
    /// test a layer it knows in it, not list them); off, the peers ask the
    /// node one digest at a time
    pub advertise_layers: bool,
    /// The rate at which the filter says "maybe" to a layer the node does
    /// not hold (0.0001 to 0.1)
    pub filter_fpr: f64,
    /// The largest filter the node sends, in KiB (1 to 4096)
    pub filter_max_kib: usize,
    /// The least time between two updates of the filter sent to the peers,
    /// in seconds: the layers that complete meanwhile go in one (1 to 3600)
    pub filter_interval_secs: u64,
    /// The connected peers asked at once whether they have a chunk when no
    /// peer is known to (0: none)
    pub query_peers: usize,
    /// What the node serves to the peers, at most
    pub serving: crate::Serving,
    pub overlay: Overlay,
    pub broadcast: Broadcast,
    pub stream: Stream,
}

/// The byte streams between members (`org.velarx.Stream` on
/// `p2p-stream.sock`, [`crate::stream`]); on by default: a stream reaches
/// only a service a program of the node listens on
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(default)]
pub struct Stream {
    /// Whether the node opens and takes streams; off: neither
    pub enabled: bool,
    /// The streams open at once on the node, both ways (1 to 65536)
    pub max_streams: usize,
    /// The streams open at once with one member, both ways (1 to 1024, at
    /// most `max_streams`)
    pub max_per_peer: usize,
    /// The time an open may take, from the connection to the answer of the
    /// peer (1 to 300)
    pub open_timeout_secs: u64,
}

impl Default for Stream {
    fn default() -> Self {
        let limits = crate::stream::Limits::default();
        Self {
            enabled: true,
            max_streams: limits.max_streams,
            max_per_peer: limits.max_per_peer,
            open_timeout_secs: limits.open_timeout.as_secs(),
        }
    }
}

impl Stream {
    fn validate(&self) -> anyhow::Result<()> {
        if !(1..=65536).contains(&self.max_streams) {
            anyhow::bail!("stream.max_streams must be 1 to 65536");
        }
        if !(1..=1024).contains(&self.max_per_peer) || self.max_per_peer > self.max_streams {
            anyhow::bail!("stream.max_per_peer must be 1 to 1024, and at most max_streams");
        }
        if !(1..=300).contains(&self.open_timeout_secs) {
            anyhow::bail!("stream.open_timeout_secs must be 1 to 300");
        }
        Ok(())
    }

    /// What the node takes.
    pub fn limits(&self) -> crate::stream::Limits {
        crate::stream::Limits {
            max_streams: self.max_streams,
            max_per_peer: self.max_per_peer,
            open_timeout: std::time::Duration::from_secs(self.open_timeout_secs),
        }
    }
}

/// The messages to every member of the swarm (`org.velarx.Broadcast` on
/// `p2p-broadcast.sock`, [`crate::broadcast`]), on any topic; on by
/// default, since a node that is off passes nothing on
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(default)]
pub struct Broadcast {
    /// Whether the node sends, takes and passes on broadcasts; off: none
    pub enabled: bool,
    /// The longest payload, in bytes (1 to 1 MiB)
    pub max_size: usize,
    /// How old, or ahead of the node's clock, a message may be (10 to
    /// 86400): the clocks of the members must agree that well
    pub max_age_secs: u64,
    /// Messages a second of one origin (1 to 10000)
    pub rate: u32,
    /// The messages a subscriber may be behind before it is cut off (1 to
    /// 65536)
    pub queue: usize,
}

impl Default for Broadcast {
    fn default() -> Self {
        let limits = crate::broadcast::Limits::default();
        Self {
            enabled: true,
            max_size: limits.max_size,
            max_age_secs: limits.max_age.as_secs(),
            rate: limits.rate,
            queue: limits.queue,
        }
    }
}

impl Broadcast {
    fn validate(&self) -> anyhow::Result<()> {
        if !(1..=1 << 20).contains(&self.max_size) {
            anyhow::bail!("broadcast.max_size must be 1 to 1048576");
        }
        if !(10..=86400).contains(&self.max_age_secs) {
            anyhow::bail!("broadcast.max_age_secs must be 10 to 86400");
        }
        if !(1..=10000).contains(&self.rate) {
            anyhow::bail!("broadcast.rate must be 1 to 10000");
        }
        if !(1..=65536).contains(&self.queue) || !self.queue.is_power_of_two() {
            anyhow::bail!("broadcast.queue must be a power of two, 1 to 65536");
        }
        Ok(())
    }

    /// What the node takes.
    pub fn limits(&self) -> crate::broadcast::Limits {
        crate::broadcast::Limits {
            max_size: self.max_size,
            max_age: std::time::Duration::from_secs(self.max_age_secs),
            rate: self.rate,
            queue: self.queue,
        }
    }
}

/// The overlay network of the containers: the networks of the driver of a
/// `[[network.driver]]` whose socket is `p2p-network.sock`
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(default)]
pub struct Overlay {
    /// Where the overlay node listens (multiaddr); it is a member of the
    /// swarm of its own (`velarx-p2p overlay`): the same swarm key or
    /// authority, its own identity, port and DHT
    pub listen_addresses: Vec<String>,
    /// The overlay ports of other nodes
    pub bootstrap_peers: Vec<String>,
    /// The file of the identity of the overlay node; by default
    /// `p2p/overlay-identity.key` in the root directory of the engine
    pub identity_path: Option<PathBuf>,
    /// With an authority (`ca_path`), the certificate of the overlay node
    /// (`ca request --identity` of its identity file, then `ca sign`)
    pub certificate_path: Option<PathBuf>,
    /// The range each node takes a /24 of (a /8 to a /16)
    pub cidr: String,
    /// The number of the /24 of the node among the 16 its peer id gives
    pub subnet_attempt: u8,
    /// The name servers the containers' names that are not containers go
    /// to (an address, with a port or without: 53); none: those of the
    /// host's `/etc/resolv.conf`
    pub dns_upstreams: Vec<String>,
    /// The routing table where the node's address (the containers' name
    /// server) is local; change it when the host uses 53053
    pub dns_table: u32,
    /// The priority of the rules that send the DNS of the containers to
    /// that table (1 to 32765); change it when the host uses 5353
    pub dns_rule_priority: u32,
}

impl Default for Overlay {
    fn default() -> Self {
        Self {
            listen_addresses: vec!["/ip4/127.0.0.1/tcp/4002".to_string()],
            bootstrap_peers: Vec::new(),
            identity_path: None,
            certificate_path: None,
            cidr: "10.192.0.0/10".to_string(),
            subnet_attempt: 0,
            dns_upstreams: Vec::new(),
            dns_table: crate::overlay_helper::DnsRouting::DEFAULT.table,
            dns_rule_priority: crate::overlay_helper::DnsRouting::DEFAULT.rule_priority,
        }
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            socket: None,
            listen_addresses: vec!["/ip4/127.0.0.1/tcp/4001".to_string()],
            bootstrap_peers: Vec::new(),
            dial_allow: Vec::new(),
            min_peers: 4,
            bootstrap_retry_max_secs: 60,
            max_incoming: 100,
            max_outgoing: 50,
            idle_timeout_secs: 24 * 3600,
            mdns: false,
            private_key_path: None,
            swarm_key: None,
            ca_path: None,
            certificate_path: None,
            revocation_path: None,
            revocation_max_age_secs: 0,
            allow_names: Vec::new(),
            allow_peers: Vec::new(),
            ca_sweep_secs: 10,
            identity_path: None,
            quic_port: None,
            quic_streams: 4,
            hedge: true,
            hedge_ms: 0,
            stripe_peers: 3,
            announce_images: false,
            serve_names: false,
            advertise_layers: true,
            filter_fpr: crate::filter::Config::default().fpr,
            filter_max_kib: crate::filter::Config::default().max_bytes >> 10,
            filter_interval_secs: crate::filter::Config::default().interval.as_secs(),
            query_peers: 8,
            serving: crate::Serving::default(),
            overlay: Overlay::default(),
            broadcast: Broadcast::default(),
            stream: Stream::default(),
        }
    }
}

impl Settings {
    /// The settings of the source `name` of the configuration (its
    /// `settings` in `[[sources.external]]`; the defaults when there is no
    /// such source); a relative key path is relative to the directory of the
    /// configuration file.
    pub fn load(config: &Config, name: &str, config_dir: &Path) -> anyhow::Result<Self> {
        let table = config
            .sources
            .external
            .iter()
            .find(|source| source.name == name)
            .map(|source| source.settings.clone())
            .unwrap_or_default();
        Self::from_table(table, config_dir)
            .map_err(|e| anyhow::anyhow!("the settings of the source `{name}`: {e}"))
    }

    fn from_table(table: toml::Table, config_dir: &Path) -> anyhow::Result<Self> {
        let mut settings: Self = toml::Value::Table(table).try_into()?;
        for file in [
            &mut settings.private_key_path,
            &mut settings.identity_path,
            &mut settings.ca_path,
            &mut settings.certificate_path,
            &mut settings.revocation_path,
            &mut settings.overlay.identity_path,
            &mut settings.overlay.certificate_path,
        ] {
            if let Some(name) = file.as_ref().filter(|name| name.is_relative()) {
                *file = Some(config_dir.join(name));
            }
        }
        settings.validate()?;
        Ok(settings)
    }

    /// Listen on `addresses` in place of `listen_addresses` (of the
    /// overlay's with `overlay`), refused as the settings would be.
    pub fn listen_on(&mut self, addresses: Vec<String>, overlay: bool) -> anyhow::Result<()> {
        if overlay {
            self.overlay.listen_addresses = addresses;
        } else {
            self.listen_addresses = addresses;
        }
        self.validate()
    }

    /// Add the peers at `addresses` to `bootstrap_peers` (to the overlay's
    /// with `overlay`), refused as the settings would be.
    pub fn add_peers(&mut self, addresses: Vec<String>, overlay: bool) -> anyhow::Result<()> {
        let peers = if overlay {
            &mut self.overlay.bootstrap_peers
        } else {
            &mut self.bootstrap_peers
        };
        for address in addresses {
            if !peers.contains(&address) {
                peers.push(address);
            }
        }
        self.validate()
    }

    /// The swarm key in the file `path` in place of `private_key_path`,
    /// read now (`/proc/self/fd/N` names an inherited descriptor).
    pub fn swarm_key_file(&mut self, path: &Path) -> anyhow::Result<()> {
        let path = std::path::absolute(path)?;
        self.swarm_key = Some(crate::SwarmKey::read(&path)?);
        self.private_key_path = Some(path);
        Ok(())
    }

    /// Read the swarm key now, before the confinement, which reads no file
    /// of it: the one of `--swarm-key-file`, else `VELARX_P2P_SWARM_KEY`,
    /// else the file `private_key_path`; none with neither.
    pub fn read_swarm_key(&mut self) -> anyhow::Result<()> {
        if self.swarm_key.is_some() {
            return Ok(());
        }
        if let Some(content) = std::env::var("VELARX_P2P_SWARM_KEY")
            .ok()
            .filter(|k| !k.trim().is_empty())
        {
            self.swarm_key = Some(crate::SwarmKey {
                content,
                origin: "VELARX_P2P_SWARM_KEY".to_string(),
            });
        } else if let Some(path) = &self.private_key_path {
            let key = crate::SwarmKey::read(path)
                .map_err(|e| anyhow::anyhow!("private_key_path: {e}"))?;
            self.swarm_key = Some(key);
        }
        Ok(())
    }

    /// Refuse settings that do not mean what they say.
    pub fn validate(&self) -> anyhow::Result<()> {
        if !(1..=8).contains(&self.quic_streams) {
            anyhow::bail!("quic_streams must be 1 to 8");
        }
        if self.query_peers > 64 {
            anyhow::bail!("query_peers must be 0 to 64");
        }
        if self.max_incoming == 0 || self.max_outgoing == 0 {
            anyhow::bail!("max_incoming and max_outgoing must not be 0");
        }
        if self.min_peers as u64 > u64::from(self.max_outgoing) {
            anyhow::bail!("min_peers must not be more than max_outgoing");
        }
        if self.min_peers > 0 && self.bootstrap_retry_max_secs == 0 {
            anyhow::bail!("bootstrap_retry_max_secs must not be 0 (min_peers = 0 dials once)");
        }
        if self.idle_timeout_secs == 0 {
            anyhow::bail!("idle_timeout_secs must not be 0");
        }
        if !(0.0001..=0.1).contains(&self.filter_fpr) {
            anyhow::bail!("filter_fpr must be 0.0001 to 0.1");
        }
        if !(1..=4096).contains(&self.filter_max_kib) {
            anyhow::bail!("filter_max_kib must be 1 to 4096");
        }
        if !(1..=3600).contains(&self.filter_interval_secs) {
            anyhow::bail!("filter_interval_secs must be 1 to 3600");
        }
        if !(1..=3600).contains(&self.ca_sweep_secs) {
            anyhow::bail!("ca_sweep_secs must be 1 to 3600");
        }
        self.serving.validate().map_err(|e| anyhow::anyhow!(e))?;
        self.broadcast.validate()?;
        self.stream.validate()?;
        for (key, addresses) in [
            ("listen_addresses", &self.listen_addresses),
            ("bootstrap_peers", &self.bootstrap_peers),
            (
                "settings.overlay.listen_addresses",
                &self.overlay.listen_addresses,
            ),
            (
                "settings.overlay.bootstrap_peers",
                &self.overlay.bootstrap_peers,
            ),
        ] {
            for a in addresses {
                a.parse::<libp2p::Multiaddr>()
                    .map_err(|e| anyhow::anyhow!("{key}: `{a}` is not a multiaddress: {e}"))?;
            }
        }
        if self.listen_addresses.is_empty() || self.overlay.listen_addresses.is_empty() {
            anyhow::bail!("listen_addresses must name at least one address");
        }
        if self.ca_path.is_some() != self.certificate_path.is_some() {
            anyhow::bail!("ca_path and certificate_path are set together: the authorities and the certificate of this node");
        }
        if self.ca_path.is_none()
            && (self.revocation_path.is_some()
                || self.revocation_max_age_secs > 0
                || !self.allow_names.is_empty()
                || !self.allow_peers.is_empty())
        {
            anyhow::bail!(
                "revocation_path, revocation_max_age_secs, allow_names and allow_peers need ca_path"
            );
        }
        crate::overlay_helper::DnsRouting::check(
            self.overlay.dns_table,
            self.overlay.dns_rule_priority,
        )
        .map_err(|e| anyhow::anyhow!("settings.overlay.dns_table, dns_rule_priority: {e}"))?;
        Ok(())
    }

    /// The authority of the settings, for the node with the key `identity`;
    /// none without `ca_path`.
    pub fn authority(
        &self,
        identity: &libp2p::identity::Keypair,
    ) -> anyhow::Result<Option<std::sync::Arc<crate::authority::Authority>>> {
        let (Some(ca_path), Some(certificate_path)) = (&self.ca_path, &self.certificate_path)
        else {
            return Ok(None);
        };
        let allow_peers = self
            .allow_peers
            .iter()
            .map(|p| p.parse())
            .collect::<Result<_, _>>()?;
        crate::authority::Authority::load(
            crate::authority::Config {
                ca_path: ca_path.clone(),
                certificate_path: certificate_path.clone(),
                revocation_path: self.revocation_path.clone(),
                revocation_max_age: std::time::Duration::from_secs(self.revocation_max_age_secs),
                allow_names: self.allow_names.clone(),
                allow_peers,
                sweep: std::time::Duration::from_secs(self.ca_sweep_secs),
            },
            identity,
        )
        .map(Some)
        .map_err(|e| anyhow::anyhow!("the certificate authority: {e}"))
    }

    /// The settings of the overlay node: those of the service with its own
    /// addresses, identity and certificate, and no mDNS (it would find the
    /// content nodes).
    pub fn of_overlay(&self, config: &Config) -> anyhow::Result<Self> {
        let overlay = &self.overlay;
        if self.ca_path.is_some() && overlay.certificate_path.is_none() {
            anyhow::bail!(
                "settings.overlay.certificate_path: with ca_path the overlay node needs a certificate \
                 of its own identity"
            );
        }
        let settings = Self {
            listen_addresses: overlay.listen_addresses.clone(),
            bootstrap_peers: overlay.bootstrap_peers.clone(),
            identity_path: Some(overlay.identity_path.clone().unwrap_or_else(|| {
                config
                    .server
                    .root_dir
                    .join("p2p")
                    .join("overlay-identity.key")
            })),
            certificate_path: overlay.certificate_path.clone(),
            mdns: false,
            ..self.clone()
        };
        settings.validate()?;
        Ok(settings)
    }

    /// The file of the identity of the node: in the state that outlives
    /// the run directory, not in it.
    pub fn identity_file(&self, config: &Config) -> PathBuf {
        self.identity_path
            .clone()
            .unwrap_or_else(|| config.server.root_dir.join("p2p").join("identity.key"))
    }

    /// The control socket (`velarx-p2p status` asks it).
    pub fn control_socket(&self, config: &Config) -> PathBuf {
        self.socket
            .clone()
            .unwrap_or_else(|| config.services_dir().join("p2p.sock"))
    }

    /// The socket on which the service is a fetcher (`org.velarx.Fetcher`):
    /// the sources of the engine name it.
    pub fn fetcher_socket(&self, config: &Config) -> PathBuf {
        self.sibling_socket(config, "p2p-fetcher.sock")
    }

    /// The socket on which the bootstrap peers are added and removed
    /// (`org.velarx.Peers`).
    pub fn peers_socket(&self, config: &Config) -> PathBuf {
        self.sibling_socket(config, "p2p-peers.sock")
    }

    /// The socket of the messages to every member (`org.velarx.Broadcast`).
    pub fn broadcast_socket(&self, config: &Config) -> PathBuf {
        self.sibling_socket(config, "p2p-broadcast.sock")
    }

    /// The socket of the byte streams between members (`org.velarx.Stream`).
    pub fn stream_socket(&self, config: &Config) -> PathBuf {
        self.sibling_socket(config, "p2p-stream.sock")
    }

    /// The socket of the overlay network (`org.velarx.Network`): a network
    /// provider of the engine names it.
    pub fn network_socket(&self, config: &Config) -> PathBuf {
        self.sibling_socket(config, "p2p-network.sock")
    }

    fn sibling_socket(&self, config: &Config, name: &str) -> PathBuf {
        match &self.socket {
            Some(socket) => socket.with_file_name(name),
            None => config.services_dir().join(name),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_streams_of_a_member_are_at_most_those_of_the_node() {
        for (max_streams, max_per_peer, ok) in [
            (256, 32, true),
            (8, 8, true),
            (8, 9, false),
            (256, 0, false),
            (0, 0, false),
        ] {
            let s = Stream {
                max_streams,
                max_per_peer,
                ..Stream::default()
            };
            assert_eq!(s.validate().is_ok(), ok, "{max_streams} {max_per_peer}");
        }
    }

    #[test]
    fn the_broadcast_queue_is_a_power_of_two() {
        for (queue, ok) in [
            (1, true),
            (1024, true),
            (65536, true),
            (3, false),
            (0, false),
        ] {
            let b = Broadcast {
                queue,
                ..Broadcast::default()
            };
            assert_eq!(b.validate().is_ok(), ok, "{queue}");
        }
    }

    /// The header of the overlay's settings.
    const OVERLAY: &str = "[sources.external.settings.overlay]\n";

    /// The settings of the source `p2p` with this text in them.
    fn parse(text: &str) -> anyhow::Result<Settings> {
        let config: Config = toml::from_str(&format!(
            "[[sources.external]]\nname = \"p2p\"\nsocket = \"/s\"\n\
             [sources.external.settings]\n{text}"
        ))?;
        Settings::load(&config, "p2p", Path::new("/etc/velarx"))
    }

    /// The settings of the source `p2p` of the example configuration.
    fn example() -> Settings {
        let config: Config = toml::from_str(include_str!("../../../config.toml.example")).unwrap();
        Settings::load(&config, "p2p", Path::new("/etc/velarx")).unwrap()
    }

    /// The settings are those of the source named, as they are written, and
    /// the defaults when no source has the name.
    #[test]
    fn the_settings_are_those_of_the_source_named() {
        let config: Config = toml::from_str(
            "[[sources.external]]\nname = \"other\"\nsocket = \"/o\"\n\
             [sources.external.settings]\nquic_streams = 9\n\
             [[sources.external]]\nname = \"peers\"\nsocket = \"/p\"\n\
             [sources.external.settings]\nquic_streams = 2\nmdns = true\n\
             [sources.external.settings.serving]\nquic_slots = 7\n",
        )
        .unwrap();
        let s = Settings::load(&config, "peers", Path::new("/etc/velarx")).unwrap();
        assert_eq!((s.quic_streams, s.mdns, s.serving.quic_slots), (2, true, 7));
        let e = Settings::load(&config, "other", Path::new("/etc/velarx")).unwrap_err();
        assert!(e.to_string().contains("`other`"), "{e}");
        let s = Settings::load(&config, "p2p", Path::new("/etc/velarx")).unwrap();
        assert_eq!(s.quic_streams, 4);
    }

    /// A table or a priority of the DNS routing that is the kernel's is
    /// refused when the settings are read, not when the overlay starts.
    #[test]
    fn the_kernels_routing_tables_are_refused() {
        assert!(parse(&format!("{OVERLAY}dns_table = 254\n")).is_err());
        assert!(parse(&format!("{OVERLAY}dns_rule_priority = 32766\n")).is_err());
        let s = parse(&format!(
            "{OVERLAY}dns_table = 7777\ndns_rule_priority = 700\n"
        ))
        .unwrap();
        assert_eq!(
            (s.overlay.dns_table, s.overlay.dns_rule_priority),
            (7777, 700)
        );
    }

    /// An address that is not a multiaddress is refused when the settings
    /// are read: skipped, the node would listen on none and its QUIC
    /// endpoint would bind every interface.
    #[test]
    fn a_listen_or_bootstrap_address_that_is_no_multiaddr_is_refused() {
        assert!(parse("listen_addresses = [\"/ip4/127.0.0.1/tcpx/1\"]\n").is_err());
        assert!(parse("listen_addresses = [\"127.0.0.1:4001\"]\n").is_err());
        assert!(parse("bootstrap_peers = [\"/ip4/10.0.0.1/tcp\"]\n").is_err());
        assert!(parse("listen_addresses = []\n").is_err());
        assert!(parse(
            "listen_addresses = [\"/ip4/127.0.0.1/tcp/4001\"]\nbootstrap_peers = [\"/ip4/10.0.0.1/tcp/4001\"]\n"
        )
        .is_ok());
    }

    #[test]
    fn the_addresses_of_the_command_line_replace_those_of_the_settings() {
        let mut s = Settings::default();
        let lan = vec!["/ip4/192.0.2.7/tcp/4001".to_string()];
        s.listen_on(lan.clone(), false).unwrap();
        assert_eq!(s.listen_addresses, lan);
        assert_eq!(s.overlay.listen_addresses, ["/ip4/127.0.0.1/tcp/4002"]);
        s.listen_on(vec!["/ip4/192.0.2.7/tcp/4002".into()], true)
            .unwrap();
        assert_eq!(s.overlay.listen_addresses, ["/ip4/192.0.2.7/tcp/4002"]);
        assert!(s.listen_on(vec!["192.0.2.7:4001".into()], false).is_err());
        assert!(s.listen_on(Vec::new(), false).is_err());
    }

    #[test]
    fn the_peers_of_the_command_line_are_added_to_those_of_the_settings() {
        let mut s = parse("bootstrap_peers = [\"/ip4/192.0.2.7/tcp/4001\"]\n").unwrap();
        let other = "/ip4/192.0.2.8/tcp/4001".to_string();
        s.add_peers(vec![other.clone(), "/ip4/192.0.2.7/tcp/4001".into()], false)
            .unwrap();
        assert_eq!(s.bootstrap_peers, ["/ip4/192.0.2.7/tcp/4001", &other]);
        assert!(s.overlay.bootstrap_peers.is_empty());
        s.add_peers(vec!["/ip4/192.0.2.8/tcp/4002".into()], true)
            .unwrap();
        assert_eq!(s.overlay.bootstrap_peers, ["/ip4/192.0.2.8/tcp/4002"]);
        assert!(s.add_peers(vec!["192.0.2.9:4001".into()], false).is_err());
    }

    #[test]
    fn the_key_file_of_the_command_line_is_checked_and_replaces_that_of_the_settings() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("swarm.key");
        std::fs::write(&key, "key").unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        let mut s = parse("private_key_path = \"swarm.key\"\n").unwrap();
        assert!(s.swarm_key_file(&key).is_err());
        assert_eq!(s.private_key_path, Some("/etc/velarx/swarm.key".into()));
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        s.swarm_key_file(&key).unwrap();
        assert_eq!(s.private_key_path, Some(key.clone()));
        assert_eq!(s.swarm_key.as_ref().unwrap().content, "key");
        assert_eq!(
            s.of_overlay(&Config::default()).unwrap().private_key_path,
            Some(key)
        );
        assert!(s.swarm_key_file(&dir.path().join("none")).is_err());
    }

    #[test]
    fn no_settings_are_the_defaults() {
        let s = Settings::load(&Config::default(), "p2p", Path::new("/etc/velarx")).unwrap();
        assert_eq!(s.quic_streams, 4);
        assert!(!s.announce_images, "no list of images is told by default");
        assert!(!s.serve_names, "no name is answered by default");
        assert!(
            s.advertise_layers,
            "the filter of the layers is told by default"
        );
        assert_eq!(s.filter_fpr, 0.01);
        assert_eq!(s.query_peers, 8);
    }

    #[test]
    fn quic_streams_are_checked() {
        assert!(parse("quic_streams = 0\n").is_err());
        assert!(parse("quic_streams = 9\n").is_err());
        assert_eq!(parse("quic_streams = 2\n").unwrap().quic_streams, 2);
        assert!(parse("query_peers = 65\n").is_err());
        assert!(parse("announce_images = true\n").unwrap().announce_images);
        assert!(
            !parse("advertise_layers = false\n")
                .unwrap()
                .advertise_layers
        );
        for bad in [
            "filter_fpr = 0.5\n",
            "filter_fpr = 0.0\n",
            "filter_max_kib = 0\n",
            "filter_max_kib = 5000\n",
            "filter_interval_secs = 0\n",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_key_that_is_not_a_setting_is_an_error() {
        assert!(parse("quicc = true\n").is_err());
        assert!(parse(&format!("{OVERLAY}x = 1\n")).is_err());
    }

    #[test]
    fn the_identity_is_in_the_state_of_the_engine_unless_named() {
        let config = Config::default();
        let s = Settings::default();
        assert_eq!(
            s.identity_file(&config),
            config.server.root_dir.join("p2p/identity.key")
        );
        let s = parse("identity_path = \"me.key\"\n").unwrap();
        assert_eq!(s.identity_file(&config), Path::new("/etc/velarx/me.key"));
    }

    #[test]
    fn the_key_is_relative_to_the_configuration_file() {
        let s = parse("private_key_path = \"swarm.key\"\n").unwrap();
        assert_eq!(s.private_key_path, Some("/etc/velarx/swarm.key".into()));
    }

    #[test]
    fn the_sockets_are_next_to_each_other() {
        let mut config = Config::default();
        config.server.socket = "/run/x/velarx.sock".into();
        let s = Settings::default();
        assert_eq!(
            s.control_socket(&config),
            Path::new("/run/x/services/p2p.sock")
        );
        assert_eq!(
            s.fetcher_socket(&config),
            Path::new("/run/x/services/p2p-fetcher.sock")
        );
        assert_eq!(
            s.peers_socket(&config),
            Path::new("/run/x/services/p2p-peers.sock")
        );
        let s = parse("socket = \"/other/p.sock\"\n").unwrap();
        assert_eq!(
            s.network_socket(&config),
            Path::new("/other/p2p-network.sock")
        );
    }

    /// Starting the service opens nothing to the network until the file
    /// says so: loopback, no mDNS (an empty table and the example agree).
    #[test]
    fn the_defaults_open_nothing_to_the_network() {
        let s = parse("").unwrap();
        assert_eq!(s.listen_addresses, ["/ip4/127.0.0.1/tcp/4001"]);
        assert!(!s.mdns);
        let e = example();
        assert_eq!(e.listen_addresses, s.listen_addresses);
        assert!(!e.mdns);
    }

    /// The overlay node is a member of the swarm with its own address,
    /// identity and certificate, and no mDNS.
    #[test]
    fn the_overlay_node_has_its_own_address_identity_and_certificate() {
        let config = Config::default();
        let s = parse(&format!(
            "mdns = true\nca_path = \"/ca\"\ncertificate_path = \"/node.crt\"\n\
             {OVERLAY}certificate_path = \"/overlay.crt\"\n\
             listen_addresses = [\"/ip4/192.0.2.1/tcp/4002\"]\n",
        ))
        .unwrap();
        let o = s.of_overlay(&config).unwrap();
        assert_eq!(o.listen_addresses, ["/ip4/192.0.2.1/tcp/4002"]);
        assert_eq!(o.certificate_path, Some(PathBuf::from("/overlay.crt")));
        assert_eq!(o.ca_path, s.ca_path);
        assert!(!o.mdns);
        assert_eq!(
            o.identity_file(&config),
            config.server.root_dir.join("p2p/overlay-identity.key")
        );
        assert_ne!(o.identity_file(&config), s.identity_file(&config));
        // an authority without a certificate for the overlay node is refused
        assert!(
            parse("ca_path = \"/ca\"\ncertificate_path = \"/node.crt\"\n")
                .unwrap()
                .of_overlay(&config)
                .is_err()
        );
        // (the overlay's addresses are checked as the node's are)
        assert!(parse(&format!(
            "{OVERLAY}listen_addresses = [\"127.0.0.1:4002\"]\n"
        ))
        .is_err());
    }

    #[test]
    fn the_authority_is_set_by_its_two_files_together() {
        assert!(parse("ca_path = \"/a\"\n").is_err());
        assert!(parse("certificate_path = \"/a\"\n").is_err());
        assert!(parse("ca_path = \"/a\"\ncertificate_path = \"/b\"\n").is_ok());
        // what only an authority has needs it
        for text in [
            "revocation_path = \"/r\"\n",
            "allow_names = [\"a\"]\n",
            "allow_peers = [\"12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN\"]\n",
        ] {
            assert!(parse(text).is_err(), "{text}");
        }
        let with = |extra: &str| {
            parse(&format!(
                "ca_path = \"/a\"\ncertificate_path = \"/b\"\n{extra}"
            ))
        };
        let s = with("revocation_path = \"r\"\n").unwrap();
        assert!(s.revocation_path.unwrap().ends_with("r"));
        assert!(with("ca_sweep_secs = 0\n").is_err());
        assert!(with("ca_sweep_secs = 3601\n").is_err());
    }

    /// Every key is in the example, which is a valid file.
    #[test]
    fn the_example_has_every_key() {
        fn names(v: &toml::Value, out: &mut Vec<String>) {
            if let toml::Value::Table(t) = v {
                for (k, v) in t {
                    out.push(k.clone());
                    names(v, out);
                }
            }
        }
        let text = include_str!("../../../config.toml.example");
        let block = text
            .lines()
            .skip_while(|l| !l.starts_with("[sources.external.settings]"));
        let v = toml::Value::try_from(Settings::default()).unwrap();
        let mut keys = Vec::new();
        names(&v, &mut keys);
        // `socket` and `private_key_path` have no default value to print
        keys.extend([
            "socket".into(),
            "private_key_path".into(),
            "ca_path".into(),
            "certificate_path".into(),
            "revocation_path".into(),
            "identity_path".into(),
            "quic_port".into(),
        ]);
        let missing: Vec<_> = keys
            .iter()
            .filter(|k| {
                !block.clone().any(|l| {
                    l.trim_start_matches([' ', '#'])
                        .split(['.', '[', ']', '='])
                        .any(|p| p.trim() == k.as_str())
                })
            })
            .collect();
        assert!(missing.is_empty(), "the example has no {missing:?}");
        assert!(example().private_key_path.is_some());
    }
}
