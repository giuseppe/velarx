// SPDX-License-Identifier: Apache-2.0
//! What the setup and teardown of the networks of a container need, from
//! the rows.

use crate::def::NetworkDef;
use crate::spec::NetSpec;
use velarx_config::BridgeConfig;
use velarx_db::sync::Access;
use velarx_netkernel::driver::{Attached, Attachment, Drivers, OnNetwork};
use velarx_netkernel::error::{NetworkError, NetworkResult};
use velarx_netkernel::remote::Remote;
use velarx_proto::workload::NetworkDriver;
use velarx_wire::addr;

/// The interface of a container on a CNI network.
pub const CNI_IFNAME: &str = "eth0";

/// The bridge network with the id (or name) `id`.
pub fn network_by_id(a: &impl Access, cfg: &BridgeConfig, id: &str) -> NetworkResult<NetworkDef> {
    let builtin = NetworkDef::builtin(cfg)?;
    if id == builtin.id {
        return Ok(builtin);
    }
    let owned = id.to_string();
    let r = a.call(move |c| velarx_db::get_network(c, &owned))?;
    NetworkDef::from_record(&r)?
        .ok_or_else(|| NetworkError::InvalidConfig(format!("`{}` is not a bridge network", r.name)))
}

/// The stored networks of the container `id` (whose setup is SPEC) that the
/// engine attaches, as its attachments, in order: all of them, or ONLY one
/// (connect/disconnect: without the published ports).  The published ports
/// are on the first.
pub fn networks_of(
    a: &impl Access,
    cfg: &BridgeConfig,
    id: &str,
    spec: &NetSpec,
    only: Option<&str>,
) -> NetworkResult<Vec<OnNetwork>> {
    let mut on = Vec::new();
    let owned = id.to_string();
    for row in a.call(move |c| velarx_db::network_ext::net_attachments_of_container(c, &owned))? {
        // (a network of a driver that is a process of its own is
        // attached by it: `remote_attachments`)
        if row.remote.is_some() || only.is_some_and(|o| o != row.network_id) {
            continue;
        }
        // (a network removed meanwhile: its removal takes down its bridge
        // and rules; one that cannot be read is an error)
        let n = match network_by_id(a, cfg, &row.network_id) {
            Ok(n) => n,
            Err(NetworkError::Database(velarx_types::DbError::NotFound(_))) => continue,
            Err(e) => return Err(e),
        };
        let mac = match (spec.macs.get(&row.network_id), &spec.mac, row.idx) {
            (Some(m), ..) | (None, Some(m), 0) => addr::parse_mac(m),
            _ => row.ip.map(addr::derive_mac),
        };
        on.push(OnNetwork {
            net: n.net_def(),
            at: Attachment {
                container: id.to_string(),
                name: spec.name.clone(),
                ifname: spec.ifname(&row.network_id, row.idx),
                ip: row.ip,
                ip6: row.ip6,
                mac: mac.map(addr::Mac),
                aliases: row.aliases,
                ports: Vec::new(),
                default_route: false,
            },
        });
    }
    if only.is_none() {
        if let Some(first) = on.first_mut() {
            first.at.ports = spec.port_specs()?;
        }
    }
    Ok(on)
}

/// The attachments of the container `id`, whose setup is SPEC, each with
/// its driver: those of its stored networks, or the one of its pasta or
/// of its CNI network.  None for the other kinds.
pub fn attachments(
    a: &impl Access,
    cfg: &BridgeConfig,
    drivers: &Drivers,
    id: &str,
    spec: &NetSpec,
) -> NetworkResult<Vec<Attached>> {
    let own = |ifname: &str| -> NetworkResult<Attachment> {
        Ok(Attachment {
            container: id.to_string(),
            name: spec.name.clone(),
            ifname: ifname.to_string(),
            ip: None,
            ip6: None,
            mac: spec.mac.as_deref().and_then(addr::parse_mac).map(addr::Mac),
            aliases: Vec::new(),
            ports: spec.port_specs()?,
            default_route: false,
        })
    };
    Ok(match spec.mode {
        Some(NetworkDriver::Bridge) => drivers.on(&networks_of(a, cfg, id, spec, None)?),
        // (pasta copies the interface of the host, with its name)
        Some(NetworkDriver::Pasta) => vec![Attached {
            driver: drivers.pasta(spec.pasta.clone()),
            at: own("")?,
        }],
        Some(NetworkDriver::Cni) => vec![Attached {
            driver: drivers.cni(spec.cni.clone()),
            at: Attachment {
                mac: None,
                ..own(CNI_IFNAME)?
            },
        }],
        _ => Vec::new(),
    })
}

/// The attachments of the container `id`, whose setup is SPEC, to its
/// networks of drivers that are processes of their own, each with its
/// driver.  The first is the way out of a container that has no other
/// network, and publishes its ports.
pub fn remote_attachments(
    drivers: &Drivers,
    id: &str,
    spec: &NetSpec,
) -> NetworkResult<Vec<(Remote, Attachment)>> {
    let other_way_out = matches!(
        spec.mode,
        Some(NetworkDriver::Bridge | NetworkDriver::Pasta | NetworkDriver::Host)
    );
    spec.remote
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let first = i == 0 && spec.mode.is_none();
            let at = Attachment {
                container: id.to_string(),
                name: spec.name.clone(),
                ifname: r.options.ifname.clone().unwrap_or_default(),
                ip: r.options.ip,
                ip6: r.options.ip6,
                mac: r.options.mac,
                aliases: r.options.aliases.clone(),
                ports: if first {
                    spec.port_specs()?
                } else {
                    Vec::new()
                },
                default_route: i == 0 && !other_way_out,
            };
            Ok((drivers.remote(&r.driver, &r.network)?, at))
        })
        .collect()
}
