// SPDX-License-Identifier: Apache-2.0
//! What the network setup keeps of a container, as the database has it.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use velarx_netkernel::cni::CniOptions;
use velarx_netkernel::error::{NetworkError, NetworkResult};
use velarx_netkernel::pasta::PastaOptions;
use velarx_proto::workload::NetworkDriver;
use velarx_wire::addr::PortSpec;

/// What the network setup keeps of a container.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetSpec {
    /// The kind of its network: `bridge` for the networks the engine
    /// stores (each attachment by the driver of its network: bridge,
    /// macvlan), `pasta`, `cni`, `host`, `none`; None when the engine sets
    /// nothing up (`container:`, `ns:`, networks of `remote` drivers
    /// alone).
    pub mode: Option<NetworkDriver>,
    #[serde(default)]
    pub name: String,
    /// Published ports, the host ports resolved.
    #[serde(default)]
    pub ports: Vec<String>,
    #[serde(default)]
    pub mac: Option<String>,
    /// The MAC addresses `network connect` asked for, by network id.
    #[serde(default)]
    pub macs: BTreeMap<String, String>,
    /// The interface names that are not `eth<idx>`, by network id: those
    /// `--network NAME:interface_name=` asked for, and the first free
    /// `ethN` of a network whose `eth<idx>` another one has.
    #[serde(default)]
    pub ifnames: BTreeMap<String, String>,
    #[serde(default)]
    pub shareable: bool,
    /// `--network pasta:OPTIONS`.
    #[serde(default)]
    pub pasta: PastaOptions,
    /// `cni:NAME` and what the plugins are told.
    #[serde(default)]
    pub cni: CniOptions,
    /// The networks of drivers that are processes of their own, attached
    /// after the others whatever the mode.
    #[serde(default)]
    pub remote: Vec<RemoteNet>,
}

/// A network of a driver that is a process of its own
/// (`[[network.driver]]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteNet {
    /// The name of the network
    pub network: String,
    pub driver: String,
    /// What the container asked of its attachment (`--network
    /// NAME:ip=...,mac=...,alias=...,interface_name=...`): the driver
    /// gives the addresses, so these are requests it answers or refuses.
    #[serde(default)]
    pub options: RemoteOptions,
}

/// The requests of a container for its attachment to a network of a
/// driver that is a process of its own.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteOptions {
    /// The names of the container on the network: its own, those it was
    /// given for every network and those of this one
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub ip: Option<std::net::Ipv4Addr>,
    #[serde(default)]
    pub ip6: Option<std::net::Ipv6Addr>,
    #[serde(default)]
    pub mac: Option<velarx_wire::addr::Mac>,
    #[serde(default)]
    pub ifname: Option<String>,
}

impl RemoteNet {
    /// Whether both are the network of one driver, whatever was asked of
    /// the attachment.
    pub fn is(&self, other: &Self) -> bool {
        self.network == other.network && self.driver == other.driver
    }
}

/// The setup of a container as the database has it.
pub fn parse_spec(id: &str, text: &str) -> NetworkResult<NetSpec> {
    serde_json::from_str(text).map_err(|e| {
        NetworkError::Unreadable(format!(
            "the network setup of container {id} cannot be read: {e}"
        ))
    })
}

impl NetSpec {
    /// The name of the interface on the network `network_id`, which is the
    /// attachment `idx` of the container.
    pub fn ifname(&self, network_id: &str, idx: u32) -> String {
        self.ifnames
            .get(network_id)
            .cloned()
            .unwrap_or_else(|| format!("eth{idx}"))
    }

    pub fn port_specs(&self) -> NetworkResult<Vec<PortSpec>> {
        self.ports
            .iter()
            .map(|p| PortSpec::parse(p).map_err(NetworkError::InvalidConfig))
            .collect()
    }
}

/// The setup of the container `id` as the database has it.
pub fn read_spec(a: &impl velarx_db::sync::Access, id: &str) -> NetworkResult<Option<NetSpec>> {
    let owned = id.to_string();
    a.call(move |c| velarx_db::network_ext::net_container_spec(c, &owned))?
        .map(|s| parse_spec(id, &s))
        .transpose()
}
