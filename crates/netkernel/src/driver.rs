// SPDX-License-Identifier: Apache-2.0
//! The interface of a network driver: what the engine asks of a mechanism
//! that makes the networks of containers.
//!
//! The engine decides (the networks, the addresses, the names, the ports to
//! reserve, the database); a driver does.  A driver never reads the
//! database, so the monitor of a container, which has no engine, can
//! detach it.  Every call blocks.  A container is on its networks one
//! [`Attachment`] at a time, each with the driver of its network.

use crate::bridge::{Bridge, BridgeOptions, NetDef, NetnsFate};
use crate::cni::{Cni, CniConfig, CniOptions};
use crate::error::NetworkError;
use crate::error::NetworkResult;
use crate::macvlan::Macvlan;
use crate::pasta::{Pasta, PastaOptions, Supervisor};
use crate::remote::Remote;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use velarx_wire::addr::{Mac, PortSpec};
use zlink_core::introspect::CustomType;

/// A container on a network, as the engine decided it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, CustomType)]
#[zlink(crate = "zlink_core")]
pub struct Attachment {
    /// The id of the container
    pub container: String,
    /// The name of the container, which the other containers resolve
    pub name: String,
    /// The interface in the container, `eth0`...; empty: the driver's
    pub ifname: String,
    /// None: the driver gives it
    #[serde(default)]
    pub ip: Option<Ipv4Addr>,
    /// On a dual-stack network
    #[serde(default)]
    pub ip6: Option<Ipv6Addr>,
    /// None: the kernel picks one
    #[serde(default)]
    pub mac: Option<Mac>,
    /// The other names of the container on the network
    #[serde(default)]
    pub aliases: Vec<String>,
    /// The ports published through this attachment
    #[serde(default)]
    pub ports: Vec<PortSpec>,
    /// The network is the way out of the container (no other network
    /// is)
    #[serde(default)]
    pub default_route: bool,
}

/// What a driver does beyond attach and detach: the engine refuses a
/// request that needs a word the driver of its network lacks.  A driver
/// served over a socket says them in the `capabilities` of its `GetInfo`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Words {
    /// `ports`: it publishes ports of the container on the host.
    pub ports: bool,
    /// `shareable`: its attachments can stay in a namespace of the pool,
    /// for the next container (`io.velarx.shareableNetworkNamespace`).
    pub shareable: bool,
    /// `live`: it attaches a container that runs (`network connect`) and
    /// detaches one (`network disconnect`).
    pub live: bool,
    /// `ipam`: it attaches the container with the address, the MAC address
    /// and the interface name the attachment carries (the engine gives the
    /// addresses of a network of it that has a subnet); without it a request
    /// for one is its error, and `network create --subnet` is refused.
    pub ipam: bool,
}

impl Words {
    /// The words of the capabilities of a `GetInfo` (the others are
    /// ignored).
    pub fn of(capabilities: &[String]) -> Self {
        let has = |w: &str| capabilities.iter().any(|c| c == w);
        Self {
            ports: has("ports"),
            shareable: has("shareable"),
            live: has("live"),
            ipam: has("ipam"),
        }
    }
}

/// What is left of a detach once what a confined thread may not do is
/// done.
pub type Rest = Box<dyn FnOnce() -> NetworkResult<()> + Send>;

pub trait NetDriver: Send {
    fn words(&self) -> NetworkResult<Words>;

    /// Make the attachment A in the network namespace NETNS.  What was done
    /// is undone on failure.
    fn attach(&self, netns: &Path, a: &Attachment) -> NetworkResult<()>;

    /// Begin to undo `attach` (best effort, repeatable): here what a thread
    /// that Landlock confines may not do (run a program, read the `/proc`
    /// of a process outside its domain), the rest is returned, to run
    /// after.  NETNS is None when the namespace is gone.
    fn begin_detach(
        &self,
        netns: Option<&Path>,
        a: &Attachment,
        fate: NetnsFate,
    ) -> NetworkResult<Rest>;

    /// In a process that holds the namespace NETNS again (an engine that
    /// started while the attachment A lived): look after what `attach`
    /// left to the process before it, the watch of a helper (started again
    /// when it died meanwhile).  Nothing for most drivers.
    fn watch_again(&self, _netns: &Path, _a: &Attachment) -> NetworkResult<()> {
        Ok(())
    }
}

/// Both halves of a detach in a row.
pub fn detach(
    d: &dyn NetDriver,
    netns: Option<&Path>,
    a: &Attachment,
    fate: NetnsFate,
) -> NetworkResult<()> {
    d.begin_detach(netns, a, fate)?()
}

/// A network the engine stores, with the attachment of a container to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnNetwork {
    pub net: NetDef,
    pub at: Attachment,
}

/// What the drivers are made with: built once by the engine, and
/// serialised into the plan of the monitor of a container.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Drivers {
    /// Where the bridges live and what they run; its state directory is
    /// pasta's too
    pub bridge: BridgeOptions,
    pub cni: CniConfig,
    /// The drivers that are processes of their own: their sockets, by
    /// name (`[[network.driver]]`)
    pub remote: BTreeMap<String, PathBuf>,
    /// The watch of the pastas of the engine: none in a monitor
    #[serde(skip)]
    pub supervisor: Option<Arc<Supervisor>>,
}

impl Drivers {
    /// The driver of the stored network NET: macvlan networks have their
    /// own, every other is a bridge.
    pub fn network(&self, net: NetDef) -> Box<dyn NetDriver> {
        match net.macvlan {
            Some(_) => Box::new(Macvlan::new(self.bridge.clone(), net)),
            None => Box::new(Bridge::new(self.bridge.clone(), net)),
        }
    }

    pub fn pasta(&self, options: PastaOptions) -> Box<dyn NetDriver> {
        Box::new(Pasta::new(
            &self.bridge.state_dir,
            options,
            self.supervisor.clone(),
        ))
    }

    pub fn cni(&self, options: CniOptions) -> Box<dyn NetDriver> {
        Box::new(Cni::new(self.cni.clone(), options))
    }

    /// The driver DRIVER of the configuration, for its network NETWORK.
    pub fn remote(&self, driver: &str, network: &str) -> NetworkResult<Remote> {
        let socket = self.remote.get(driver).ok_or_else(|| {
            NetworkError::InvalidConfig(format!(
                "the network `{network}` has the driver `{driver}`, which no \
                 [[network.driver]] of the configuration defines"
            ))
        })?;
        Ok(Remote::new(driver, socket, network))
    }

    /// The attachments of the stored networks ON, each with its driver.
    pub fn on(&self, on: &[OnNetwork]) -> Vec<Attached> {
        on.iter()
            .map(|n| Attached {
                driver: self.network(n.net.clone()),
                at: n.at.clone(),
            })
            .collect()
    }
}

/// An attachment with its driver.
pub struct Attached {
    pub driver: Box<dyn NetDriver>,
    pub at: Attachment,
}

/// Attach the container to its networks, in order.  When one fails, the
/// ones before it are detached and the namespace stays.
pub fn attach_all(netns: &Path, all: &[Attached]) -> NetworkResult<()> {
    for (i, a) in all.iter().enumerate() {
        if let Err(e) = a.driver.attach(netns, &a.at) {
            let _ = detach_all(Some(netns), &all[..i], NetnsFate::Stays);
            return Err(e);
        }
    }
    Ok(())
}

/// Begin to detach the container from its networks ([`NetDriver::begin_detach`]):
/// the rest of each, and the last error of the ones that could not begin.
pub fn begin_detach_all(
    netns: Option<&Path>,
    all: &[Attached],
    fate: NetnsFate,
) -> (Vec<Rest>, NetworkResult<()>) {
    let mut rests = Vec::new();
    let mut result = Ok(());
    for a in all {
        match a.driver.begin_detach(netns, &a.at, fate) {
            Ok(rest) => rests.push(rest),
            Err(e) => result = Err(e),
        }
    }
    (rests, result)
}

/// Run each of REST: the error is the last one.
pub fn finish_all(rests: Vec<Rest>) -> NetworkResult<()> {
    let mut result = Ok(());
    for rest in rests {
        if let Err(e) = rest() {
            result = Err(e);
        }
    }
    result
}

/// Detach the container from its networks.  Every one is tried: the error
/// is the last one.
pub fn detach_all(netns: Option<&Path>, all: &[Attached], fate: NetnsFate) -> NetworkResult<()> {
    let (rests, begun) = begin_detach_all(netns, all, fate);
    finish_all(rests).and(begun)
}
