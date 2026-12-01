// SPDX-License-Identifier: Apache-2.0
//! The macvlan driver: a network is a parent interface of the host, and a
//! container has a macvlan interface on it, made in its namespace.  No
//! bridge, no firewall rule, no DNS server: the parent is not ours.

use crate::bridge::{
    configure_netns, container_on, in_netns, macvlan_mode, unconfigure_netns, where_bridges,
    BridgeOptions, NetDef, NetnsFate,
};
use crate::driver::{self, Attachment, NetDriver, Rest, Words};
use crate::error::{NetworkError, NetworkResult};
use crate::netlink::Netlink;
use std::fs::File;
use std::io;
use std::os::fd::AsFd;
use std::path::Path;

pub struct Macvlan {
    opts: BridgeOptions,
    net: NetDef,
}

impl Macvlan {
    pub fn new(opts: BridgeOptions, net: NetDef) -> Self {
        Self { opts, net }
    }
}

fn open_netns(netns: &Path) -> io::Result<File> {
    File::open(netns)
        .map_err(|e| io::Error::new(e.kind(), format!("open {}: {e}", netns.display())))
}

impl NetDriver for Macvlan {
    /// No port is published: the containers are on the LAN of the parent.
    fn words(&self) -> NetworkResult<Words> {
        Ok(Words {
            ports: false,
            shareable: false,
            live: true,
        })
    }

    /// Make the interface of A in the namespace NETNS on the parent of the
    /// network, and configure it.  On failure the interface goes.
    fn attach(&self, netns: &Path, a: &Attachment) -> NetworkResult<()> {
        let c = container_on(&self.net, a)?;
        c.validate()?;
        let (net, path) = (self.net.clone(), netns.to_path_buf());
        let made = where_bridges(&self.opts, move || {
            let ns = open_netns(&path)?;
            let mut nl = Netlink::open()?;
            let parent = nl.link_index(&net.bridge)?;
            if parent == 0 {
                return Err(NetworkError::Netlink(format!(
                    "the parent interface `{}` of the network `{}` does not exist",
                    net.bridge, net.name
                )));
            }
            let at = &c.attachments[0];
            nl.macvlan_add(
                parent,
                &at.ifname,
                macvlan_mode(net.macvlan.as_deref().unwrap_or_default())?,
                at.mac,
                net.mtu,
                ns.as_fd(),
            )?;
            in_netns(ns.as_fd(), move || configure_netns(&c))
                .map_err(|e| NetworkError::Netlink(format!("configure the network namespace: {e}")))
        });
        if made.is_err() {
            let _ = driver::detach(self, Some(netns), a, NetnsFate::Stays);
        }
        made
    }

    /// The rest deletes the interface in NETNS (when it is still there and
    /// stays).
    fn begin_detach(
        &self,
        netns: Option<&Path>,
        a: &Attachment,
        fate: NetnsFate,
    ) -> NetworkResult<Rest> {
        let c = container_on(&self.net, a)?;
        c.validate()?;
        let (netns, id) = (netns.map(Path::to_path_buf), a.container.clone());
        Ok(Box::new(move || {
            let (NetnsFate::Stays, Some(ns)) = (fate, netns.and_then(|p| File::open(p).ok()))
            else {
                return Ok(());
            };
            in_netns(ns.as_fd(), move || unconfigure_netns(&c))
                .map_err(|e| NetworkError::Netlink(format!("remove the interface of {id}: {e}")))
        }))
    }
}
