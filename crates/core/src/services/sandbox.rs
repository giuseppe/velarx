// SPDX-License-Identifier: Apache-2.0
//! The sandbox of a pod with no infra container.
//!
//! The network, IPC, UTS and user namespaces the members share are made when
//! the pod starts and kept by descriptors: of this process, and of the monitor
//! of every member, each recorded as a holder of them (the records of the
//! namespaces in the run directory, `velarx_nsid::store`).  No process lives in them, nothing is mounted for them, and
//! the last descriptor closed ends them.  What the pod has configured (the
//! network, published ports, `/etc` files, `/dev/shm`, the SELinux label, the
//! user mappings) is owned by the pod (`container::sandbox`).

use crate::container::ContainerConfig;
use crate::services::container::{config_has_network_mode, ContainerService, SandboxGate};
use crate::services::etc_files::HostsConfig;
use crate::services::{ContainerError, ContainerResult, NetworkMode};
use std::collections::HashMap;
use std::io;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tracing::warn;
use velarx_base::sync::Locked;
use velarx_netkernel::netns::Netns;
use velarx_nsid::{Kind, NamespaceId};
use velarx_wire::request::IdMapping;

pub mod kept;

/// Whether the sysctl `key` is one of the IPC namespace.
pub(in crate::services) fn of_ipc(key: &str) -> bool {
    let key = key.replace('/', ".");
    key.starts_with("fs.mqueue.")
        || ["kernel.shm", "kernel.msg", "kernel.sem"]
            .iter()
            .any(|p| key.starts_with(p))
}

/// Whether the sysctl `key` is of one interface that is not made with the
/// namespace (`net.ipv4.conf.eth0.rp_filter`): the network of the pod
/// attaches it later.
fn of_interface(key: &str) -> bool {
    let key = key.replace('/', ".");
    let mut parts = key.split('.');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some("net"), Some("ipv4" | "ipv6"), Some("conf" | "neigh"), Some(name)) => {
            !matches!(name, "all" | "default" | "lo")
        }
        // (`net.mpls.conf.eth0.input`)
        (Some("net"), Some("mpls"), Some("conf"), Some(name)) => {
            !matches!(name, "all" | "default" | "lo")
        }
        _ => false,
    }
}

fn set_sysctl((key, value): &(String, String)) -> io::Result<()> {
    let path = if key.contains('/') {
        format!("/proc/sys/{key}")
    } else {
        format!("/proc/sys/{}", key.replace('.', "/"))
    };
    std::fs::write(path, value).map_err(|e| io::Error::new(e.kind(), format!("sysctl {key}: {e}")))
}

/// The value of the sysctl `key` as this process writes it for a pod whose
/// group ids are `gids` (none: those of this process): the groups of
/// `net.ipv4.ping_group_range` are read in the user namespace of who writes
/// them, each end on its own, as the kernel does.
fn as_written(key: &str, value: &str, gids: &[IdMapping]) -> io::Result<String> {
    if gids.is_empty() || key.replace('/', ".") != "net.ipv4.ping_group_range" {
        return Ok(value.to_string());
    }
    let ends = value
        .split_whitespace()
        .map(|id| {
            let id: u32 = id.parse().ok()?;
            let m = gids
                .iter()
                .find(|m| (m.container_id..m.container_id.saturating_add(m.size)).contains(&id))?;
            Some((m.host_id + (id - m.container_id)).to_string())
        })
        .collect::<Option<Vec<_>>>();
    match ends {
        Some(ends) if ends.len() == 2 => Ok(ends.join(" ")),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("sysctl {key}: {value:?} is not a range of the groups of the pod"),
        )),
    }
}

/// Set `sysctls` in the network namespace `net`, from a thread that joins it.
fn set_late_sysctls(net: &OwnedFd, sysctls: &[(String, String)]) -> io::Result<()> {
    use rustix::thread::{move_into_link_name_space, LinkNameSpaceType};
    std::thread::scope(|s| {
        s.spawn(|| {
            move_into_link_name_space(net.as_fd(), Some(LinkNameSpaceType::Network))?;
            sysctls.iter().try_for_each(set_sysctl)
        })
        .join()
        .map_err(|_| io::Error::other("the namespace thread panicked"))?
    })
}

/// The namespaces, besides the network and the user ones, that the members
/// of a pod share.
#[derive(Clone, Copy)]
pub struct Share {
    pub ipc: bool,
    pub uts: bool,
}

/// The namespaces of a sandbox (and its `/dev/shm`), held by this process.
///
/// The `/dev/shm` of a sandbox that shares its IPC namespace (and is
/// `shareable`) is a tmpfs in no mount table, which lives as long as one of
/// its holders, as the namespaces do: the engine that made it or held the
/// sandbox again, and the monitors of the members that join its IPC
/// namespace (members or not), or that keep the namespaces for a restore
/// (`hold/`).  Each gives a copy of it to who asks (`HeldFd`): the monitors
/// on their sockets, the engine service on one in the run directory of the
/// sandbox (`sandbox_serve_shm`), so it is found from any process.  An
/// engine that starts again takes a copy from one of those monitors as it
/// holds the sandbox again (`sandbox_adopt`) and keeps it until the sandbox
/// is closed: a member that joins after the last one ended gets the same.
/// When no holder of the namespaces is left, the sandbox is not ready, and
/// the next start makes both again; when only containers that do not join
/// its IPC namespace are left, the engine service that holds it again makes
/// another `/dev/shm`.  Any other process that finds no holder of it is
/// refused the join (`sandbox_shm`): never a `/dev/shm` of its own.
pub struct Sandbox {
    net: Option<Netns>,
    /// The user, IPC and UTS namespaces it has
    others: Vec<(Kind, Arc<OwnedFd>)>,
    /// The rootless namespace of the bridge networks
    _bridge_netns: Option<OwnedFd>,
    /// The published ports, reserved
    ports: Mutex<Vec<OwnedFd>>,
    /// The ids of its namespaces
    ids: Ids,
    /// It is the one this process holds for its pod (not a view opened
    /// through a holder)
    kept: bool,
    /// Its `/dev/shm`, which the monitors of its members get copies of
    shm: Option<Arc<OwnedFd>>,
    /// The socket the engine service serves it on
    _served: Option<Served>,
    /// What the engine service keeps of it for the next engine
    stored: Mutex<Option<kept::Kept>>,
}

/// The socket an engine service serves the `/dev/shm` of a sandbox on,
/// ended and removed with the sandbox (unless another took its place), and
/// the connections it serves, shut down with it (none is taken after).
struct Served {
    task: tokio::task::AbortHandle,
    conns: Conns,
    path: PathBuf,
    file: (u64, u64),
    /// A copy of the listener, kept for the next engine with the sandbox
    listener: OwnedFd,
    /// The next engine serves it on the same socket: it stays
    stays: bool,
}

/// The connections being served, by a number of their own; none once the
/// socket is let go of.
type Conns = Arc<Mutex<Option<HashMap<u64, std::os::unix::net::UnixStream>>>>;

impl Drop for Served {
    fn drop(&mut self) {
        use std::os::unix::fs::MetadataExt;
        self.task.abort();
        for conn in self
            .conns
            .locked()
            .take()
            .into_iter()
            .flat_map(|c| c.into_values())
        {
            let _ = conn.shutdown(std::net::Shutdown::Both);
        }
        if !self.stays
            && std::fs::symlink_metadata(&self.path).is_ok_and(|m| (m.dev(), m.ino()) == self.file)
        {
            let _ = std::fs::remove_file(&self.path);
            let _ = self.path.parent().map(std::fs::remove_dir);
        }
    }
}

/// What it holds is let go when it goes: then (for a test) the point
/// `sandbox released` of the one this process held, once its namespaces,
/// ports and `/dev/shm` (with the socket that serves it) are closed here.
impl Drop for Sandbox {
    fn drop(&mut self) {
        // (one kept for the next engine is served by it on the same socket)
        if self.stored.locked().is_some() {
            if let Some(served) = self._served.as_mut() {
                served.stays = true;
            }
        }
        if !self.kept || !velarx_base::trace::enabled() {
            return;
        }
        drop(std::mem::take(&mut *self.ports.locked()));
        drop(self.stored.locked().take());
        drop((
            self.net.take(),
            std::mem::take(&mut self.others),
            self._bridge_netns.take(),
            self.shm.take(),
            self._served.take(),
        ));
        velarx_base::trace::point("sandbox released");
    }
}

impl Sandbox {
    /// Its network namespace; none for a pod in that of the host.
    pub fn netns(&self) -> Option<&Netns> {
        self.net.as_ref()
    }

    /// Every namespace of the sandbox but the network one, which the members
    /// join as they join that of any container.
    pub fn others(&self) -> &[(Kind, Arc<OwnedFd>)] {
        &self.others
    }

    fn new(
        net: Option<Netns>,
        others: Vec<(Kind, Arc<OwnedFd>)>,
        bridge_netns: Option<OwnedFd>,
        ports: Vec<OwnedFd>,
    ) -> io::Result<Self> {
        let ids = {
            let net = net.iter().map(|n| (Kind::Net, n.fd()));
            let fds = others.iter().map(|(k, fd)| (*k, fd.as_fd()));
            net.chain(fds)
                .map(|(kind, fd)| Ok((kind, velarx_nsid::id_of(fd)?)))
                .collect::<io::Result<_>>()?
        };
        Ok(Self {
            net,
            others,
            _bridge_netns: bridge_netns,
            ports: Mutex::new(ports),
            ids,
            kept: false,
            shm: None,
            _served: None,
            stored: Mutex::new(None),
        })
    }

    fn numbers(&self) -> Vec<(Kind, i32)> {
        let net = self.net.iter().map(|n| (Kind::Net, n.fd().as_raw_fd()));
        let others = self.others.iter().map(|(k, fd)| (*k, fd.as_raw_fd()));
        net.chain(others).collect()
    }
}

/// The sandboxes this process holds, by the id of their pods.
#[derive(Default)]
pub(crate) struct Sandboxes {
    held: Mutex<HashMap<String, Arc<Sandbox>>>,
    /// The published ports of those let go whose network is not released,
    /// with the namespaces recorded for their pods: its rules may still
    /// send what comes to them to the pod's address.  Kept until those
    /// records go, with the network ([`ContainerService::sandbox_drop`]).
    /// With what is kept of them for the next engine.
    stranded: Mutex<Vec<Stranded>>,
    /// The changes of the records when they were looked at last
    seen: Mutex<Option<i64>>,
    /// Where the engine service keeps them for the next engine
    keeper: std::sync::OnceLock<kept::Keeper>,
}

type Ids = Vec<(Kind, NamespaceId)>;

/// The published ports of a sandbox let go whose network is not released:
/// its pod, the namespaces recorded for it, and what is kept of it for the
/// next engine.
type Stranded = (String, Ids, Vec<OwnedFd>, Option<kept::Kept>);

/// The namespaces to make for a sandbox and what is set in them.
struct Wanted {
    net: bool,
    ipc: bool,
    uts: bool,
    uid_mappings: Vec<IdMapping>,
    gid_mappings: Vec<IdMapping>,
    hostname: Option<String>,
    domainname: Option<String>,
    sysctls: Vec<(String, String)>,
    /// Those of interfaces the network attaches after the namespaces are made
    late_sysctls: Vec<(String, String)>,
    /// The interfaces of the host to move into the network namespace, and
    /// the names they have in it
    devices: Vec<(String, String)>,
}

impl Wanted {
    /// What the specification of the sandbox says a runtime would set.
    fn set_from_spec(&mut self, spec: &Path) -> io::Result<()> {
        let spec: serde_json::Value = serde_json::from_slice(&std::fs::read(spec)?)?;
        let text = |key: &str| spec[key].as_str().map(str::to_string);
        self.hostname = text("hostname").filter(|_| self.uts);
        self.domainname = text("domainname").filter(|_| self.uts);
        if let Some(all) = spec["linux"]["sysctl"].as_object() {
            (self.late_sysctls, self.sysctls) = all
                .iter()
                .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string())))
                .partition(|(k, _)| of_interface(k));
        }
        Ok(())
    }

    /// Move the interfaces of the host into the network namespace of `made`.
    fn move_devices(&self, made: &[(Kind, OwnedFd)]) -> io::Result<()> {
        let Some((_, net)) = made.iter().find(|(kind, _)| *kind == Kind::Net) else {
            return Ok(());
        };
        let mut nl = velarx_netkernel::netlink::Netlink::open()?;
        for (host, _) in &self.devices {
            let index = nl.link_index(host)?;
            if index == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("the interface {host} of a network driver is not there"),
                ));
            }
            nl.link_to_netns(index, net.as_fd())?;
        }
        Ok(())
    }

    fn flags(&self) -> rustix::thread::UnshareFlags {
        use rustix::thread::UnshareFlags;
        let mut flags = UnshareFlags::empty();
        flags.set(UnshareFlags::NEWNET, self.net);
        flags.set(UnshareFlags::NEWIPC, self.ipc);
        flags.set(UnshareFlags::NEWUTS, self.uts);
        flags
    }

    fn kinds(&self) -> impl Iterator<Item = Kind> + '_ {
        let user = !self.uid_mappings.is_empty();
        [
            (Kind::User, user),
            (Kind::Net, self.net),
            (Kind::Ipc, self.ipc),
            (Kind::Uts, self.uts),
        ]
        .into_iter()
        .filter_map(|(kind, wanted)| wanted.then_some(kind))
    }

    /// Make the namespaces, those that are not the user one owned by it when
    /// there is one, and set them up.
    fn make(&self) -> io::Result<Vec<(Kind, OwnedFd)>> {
        let made = if self.uid_mappings.is_empty() {
            std::thread::scope(|s| {
                s.spawn(|| {
                    velarx_sys::ns::unshare(self.flags())?;
                    self.open_of("thread-self")
                })
                .join()
                .map_err(|_| io::Error::other("the namespace thread panicked"))?
            })?
        } else {
            self.make_in_userns()?
        };
        self.move_devices(&made)?;
        self.set_up(&made)?;
        Ok(made)
    }

    fn open_of(&self, pid: &str) -> io::Result<Vec<(Kind, OwnedFd)>> {
        self.kinds()
            .map(|kind| Ok((kind, velarx_nsid::open_of(pid, kind)?)))
            .collect()
    }

    /// The namespaces of a child born in them, which is gone once they are
    /// open.
    fn make_in_userns(&self) -> io::Result<Vec<(Kind, OwnedFd)>> {
        struct Child(i32);
        impl Drop for Child {
            fn drop(&mut self) {
                let _ = velarx_sys::process::kill(self.0, libc::SIGKILL);
                let _ = velarx_sys::process::wait_exit_code(self.0);
            }
        }
        let child = Child(velarx_sys::ns::start_namespace_holder(self.flags())?);
        let map = |mappings: &[IdMapping]| -> String {
            mappings
                .iter()
                .map(|m| format!("{} {} {}\n", m.container_id, m.host_id, m.size))
                .collect()
        };
        std::fs::write(
            format!("/proc/{}/uid_map", child.0),
            map(&self.uid_mappings),
        )?;
        std::fs::write(
            format!("/proc/{}/gid_map", child.0),
            map(&self.gid_mappings),
        )?;
        self.open_of(&child.0.to_string())
    }

    /// Make this thread, which ends next, the root of the user namespace:
    /// the sysctls of an IPC namespace are its owner's alone, not those of
    /// who has the capability over it.
    fn become_root_of_userns(&self) -> io::Result<()> {
        use rustix::process::{Gid, Uid};
        let root = |mappings: &[IdMapping]| {
            mappings
                .iter()
                .find(|m| m.container_id == 0)
                .map(|m| m.host_id)
        };
        // (the group first, while the thread may still change it)
        if let Some(gid) = root(&self.gid_mappings) {
            let gid = Some(Gid::from_raw(gid));
            rustix::thread::set_thread_res_gid(gid, gid, gid)?;
        }
        if let Some(uid) = root(&self.uid_mappings) {
            let uid = Some(Uid::from_raw(uid));
            rustix::thread::set_thread_res_uid(uid, uid, uid)?;
        }
        Ok(())
    }

    /// The loopback, the host name and the sysctls, from a thread that joins
    /// the namespaces and ends.
    fn set_up(&self, made: &[(Kind, OwnedFd)]) -> io::Result<()> {
        use rustix::thread::{move_into_link_name_space, LinkNameSpaceType};
        std::thread::scope(|s| {
            s.spawn(|| {
                for (kind, fd) in made {
                    let kind = match kind {
                        Kind::Net => LinkNameSpaceType::Network,
                        Kind::Ipc => LinkNameSpaceType::InterProcessCommunication,
                        Kind::Uts => LinkNameSpaceType::HostNameAndNISDomainName,
                        _ => continue,
                    };
                    move_into_link_name_space(fd.as_fd(), Some(kind))?;
                }
                if self.net {
                    let mut nl = velarx_netkernel::netlink::Netlink::open()?;
                    let lo = nl.link_index("lo")?;
                    nl.link_up(lo)?;
                    // (by their indexes, each first to a name of the engine's
                    // own: the name one is given may be another's still.
                    // None that a device has or is given)
                    let taken = |n: &str| self.devices.iter().any(|(h, c)| h == n || c == n);
                    let mut free = (0..).map(|i| format!("vx-mv{i}")).filter(|n| !taken(n));
                    let mut moved = Vec::new();
                    for (host, name) in &self.devices {
                        let index = nl.link_index(host)?;
                        let temporary = free.next().unwrap_or_default();
                        nl.link_rename(index, &temporary)?;
                        moved.push((index, name));
                    }
                    for (index, name) in moved {
                        nl.link_rename(index, name)?;
                    }
                }
                if let Some(name) = &self.hostname {
                    rustix::system::sethostname(name.as_bytes())?;
                }
                if let Some(name) = &self.domainname {
                    rustix::system::setdomainname(name.as_bytes())?;
                }
                let (ipc, others): (Vec<_>, Vec<_>) =
                    self.sysctls.iter().partition(|(k, _)| of_ipc(k));
                for (key, value) in others {
                    set_sysctl(&(key.clone(), as_written(key, value, &self.gid_mappings)?))?;
                }
                // (without an IPC namespace of its own they are the host's)
                if !ipc.is_empty() && self.ipc {
                    self.become_root_of_userns()?;
                    ipc.into_iter().try_for_each(set_sysctl)?;
                }
                Ok(())
            })
            .join()
            .map_err(|_| io::Error::other("the namespace thread panicked"))?
        })
    }
}

fn failed(what: &str, e: impl std::fmt::Display) -> ContainerError {
    ContainerError::Io(io::Error::other(format!("{what} of the sandbox: {e}")))
}

impl ContainerService {
    /// Whether a pod of the OCI runtime `name` (the default one when none)
    /// has an infra container even when its members share no PID namespace.
    /// An error when the runtime is not one the engine has.
    pub(crate) fn runtime_needs_infra(&self, name: Option<&str>) -> ContainerResult<bool> {
        let name = name.unwrap_or_default();
        // (a runtime the engine cannot run is an error whatever the table says)
        let path = self
            .find_runtime(name)
            .map_err(ContainerError::InvalidArgument)?;
        if let Some(said) = self.handler(name).and_then(|t| t.infra_container) {
            return Ok(said);
        }
        Ok(!matches!(
            path.file_name().and_then(|n| n.to_str()),
            Some("crun" | "runc" | "youki")
        ))
    }

    /// Make the namespaces of the sandbox of the pod `pod`, configured as
    /// `config` says, and set its network up.  Nothing to do for one that is
    /// held already.
    pub(in crate::services) async fn sandbox_open(
        self: &Arc<Self>,
        gate: &SandboxGate,
        config: &ContainerConfig,
        share: Share,
    ) -> ContainerResult<()> {
        let pod = gate.pod();
        // (one that opens and cannot be held is there: its network is
        // not released for that)
        if self.sandbox_adopt(gate).await? {
            return Ok(());
        }
        // (what a sandbox that is gone left: a sandbox that was stopped left
        // nothing, and what a network driver prepared for the first start is
        // not released)
        if self.network.records().pod_recorded(pod) {
            self.sandbox_close(gate).await?;
        }
        // (its published ports are its own before the rules that forward
        // them are made, and until those of a start that failed are gone)
        let mut ports = self.sandbox_hold_ports(pod).await?;
        match self.sandbox_make(pod, config, share, &mut ports).await {
            Ok(()) => Ok(()),
            Err(e) => {
                // (its network namespace, which only this process holds yet:
                // the release drops it, done or not)
                let net = self.network.held(pod);
                if let Err(c) = self.sandbox_close(gate).await {
                    warn!("The sandbox of the pod {pod} was not removed: {c}");
                    self.sandbox_strand_kept(pod, ports, net).await;
                }
                Err(e)
            }
        }
    }

    async fn sandbox_make(
        self: &Arc<Self>,
        pod: &str,
        config: &ContainerConfig,
        share: Share,
        ports: &mut Vec<OwnedFd>,
    ) -> ContainerResult<()> {
        // (the members keep the namespaces they join: one none joins would
        // not outlive the engine)
        let mut wanted = Wanted {
            net: !config_has_network_mode(config, &NetworkMode::Host),
            ipc: share.ipc && config.options.ipc_ns != "host",
            uts: share.uts && config.options.uts_ns != "host",
            uid_mappings: config.uid_mappings.clone(),
            gid_mappings: config.gid_mappings.clone(),
            hostname: None,
            domainname: None,
            sysctls: Vec::new(),
            late_sysctls: Vec::new(),
            devices: Vec::new(),
        };
        wanted.set_from_spec(&self.bundle_dir(pod).join("config.json"))?;
        // (before anything of the network is made, the drivers asked to
        // prepare it included: what a close releases; on disk first, or a
        // crash would leave a network no recovery detaches)
        let marker = self.sandbox_setup_marker(pod);
        crate::off_thread(move || {
            let dir = marker.parent().unwrap_or(Path::new("/"));
            std::fs::create_dir_all(dir)?;
            std::fs::File::create(&marker)?.sync_all()?;
            std::fs::File::open(dir)?.sync_all()
        })
        .await?;
        // (the drivers of the networks that are processes of their own make
        // the interfaces of this start: the ones of the last were released)
        if let (true, Some(spec)) = (wanted.net, self.network.spec(pod).await?) {
            // (the names the engine's own networks have, those the create
            // checked the drivers against)
            let own = self.network.own_ifnames(pod, &spec).await?;
            let prepared = self
                .network
                .prepare_remote(pod, &spec, own)
                .await
                .map_err(|e| failed("the network drivers", e))?;
            // (the name server of this start, which the members find, or
            // none: the file of a start before is not kept)
            self.sandbox_name_server(pod, prepared.dns).await;
            wanted.devices = prepared
                .devices
                .into_iter()
                .map(|d| (d.host, d.container))
                .collect();
        }
        let ipc = wanted.ipc;
        let late = std::mem::take(&mut wanted.late_sysctls);
        let made = tokio::task::spawn_blocking(move || wanted.make())
            .await
            .map_err(|e| failed("the namespaces", e))?
            .map_err(|e| failed("the namespaces", e))?;

        let mut ids = Vec::new();
        let mut net = None;
        let mut others = Vec::new();
        for (kind, fd) in made {
            ids.push((kind, velarx_nsid::id_of(fd.as_fd())?));
            match kind {
                Kind::Net => net = Some(Netns::from(fd)),
                _ => others.push((kind, Arc::new(fd))),
            }
        }
        self.network.records().record_pod(pod, &ids)?;
        let shm = match ipc && config.options.shm_shareable {
            true => super::lifecycle::make_shm(config)?.map(Arc::new),
            false => None,
        };
        if let Some(net) = &net {
            self.network.hold_made(pod, net).await?;
            let status = self.network.setup(pod, None).await?;
            // (a network that gives the address as it attaches, CNI's: the
            // names of the pod are on it, not on the loopback; on the
            // loopback again when this start gave none, as the file is the
            // one of the start before)
            let ip = status.iter().flat_map(|s| &s.interfaces).find_map(|i| i.ip);
            if let Some(names) = config.hosts_names.clone() {
                let ip = ip.map_or_else(|| "127.0.0.1".to_string(), |ip| ip.to_string());
                self.edit_hosts(&self.bundle_dir(pod), move |content| {
                    HostsConfig::with_names_on(content, &names, &ip)
                })
                .await;
                self.sandbox_hosts_copies(pod).await;
            }
            self.network.attach_remote(pod, net.path()).await?;
            if !late.is_empty() {
                let fd = net.fd().try_clone_to_owned()?;
                tokio::task::spawn_blocking(move || set_late_sysctls(&fd, &late))
                    .await
                    .map_err(|e| failed("the sysctls", e))?
                    .map_err(|e| failed("the sysctls", e))?;
            }
        }
        self.sandbox_keep(pod, net, others, ports, shm, None).await
    }

    /// The published ports of the sandbox of `pod`, bound.  Only the engine
    /// reserves them: what a command of its own reserves ends with it, and
    /// what the engine holds of a sandbox that command closed is let go
    /// here.
    async fn sandbox_hold_ports(self: &Arc<Self>, pod: &str) -> ContainerResult<Vec<OwnedFd>> {
        if !self.outlives_the_call() {
            return Ok(Vec::new());
        }
        let wanted = self.network.held_ports(pod).await?;
        // (only a sandbox that holds ports may keep another's)
        if !wanted.is_empty() {
            // (the records and the files it looks at, off the async threads)
            let svc = Arc::clone(self);
            let _ = crate::off_thread(move || {
                svc.sandbox_prune();
                Ok(())
            })
            .await;
        }
        wanted
            .iter()
            .map(|p| velarx_wire::addr::PortSpec::parse(p).map_err(io::Error::other))
            .collect::<io::Result<Vec<_>>>()
            .and_then(|specs| velarx_wire::addr::hold_ports(&specs))
            .map_err(|e| failed("the published ports", e))
    }

    /// Hold the namespaces `net` and `others` of the sandbox of `pod` and
    /// what goes with them, its published ports `ports` among them (taken
    /// once it is held: the caller keeps them when it is not), and record
    /// this process as their holder.  It is kept for the next engine as
    /// what the engine before kept of it, `restored`, else as what it
    /// holds.
    async fn sandbox_keep(
        &self,
        pod: &str,
        net: Option<Netns>,
        others: Vec<(Kind, Arc<OwnedFd>)>,
        ports: &mut Vec<OwnedFd>,
        shm: Option<Arc<OwnedFd>>,
        restored: Option<kept::Restored>,
    ) -> ContainerResult<()> {
        let (kept, served) = match restored {
            Some(r) => (Some(r.kept), r.served),
            None => (None, None),
        };
        let kept_at = served.as_ref().map(|(_, at)| *at);
        let extra = self.network.for_monitor(pod).await?;
        let mut sandbox = Sandbox::new(net, others, extra.bridge_netns, Vec::new())?;
        sandbox.kept = true;
        // (only the engine service: what a command of its own served would
        // end with it)
        if let (true, Some(shm)) = (self.outlives_the_call(), &shm) {
            match self.sandbox_serve_shm(pod, shm, served) {
                Ok(served) => sandbox._served = Some(served),
                Err(e) => warn!("Cannot serve the /dev/shm of the sandbox of the pod {pod}: {e}"),
            }
        }
        sandbox.shm = shm;
        // (what was kept names a socket that is not the one served now)
        let kept = match kept {
            Some(k) if sandbox._served.as_ref().map(|s| s.file) != kept_at => {
                self.sandbox_unstore(Some(k));
                None
            }
            kept => kept,
        };
        let (records, owned, numbers) = (
            self.network.records().clone(),
            pod.to_string(),
            sandbox.numbers(),
        );
        crate::off_thread(move || {
            records.add_pod_holder(&owned, std::process::id() as i32, &numbers, "engine")
        })
        .await?;
        self.sandbox_store(pod, &sandbox, ports, kept);
        sandbox.ports = Mutex::new(std::mem::take(ports));
        self.sandboxes
            .held
            .locked()
            .insert(pod.to_string(), Arc::new(sandbox));
        Ok(())
    }

    /// Hold the sandbox of `pod` again, if this process does not and a
    /// holder of its namespaces lives (an engine that restarted).  Whether
    /// it holds it now: false when no holder lives, an error when the
    /// namespaces open and cannot be held.
    pub(in crate::services) async fn sandbox_adopt(
        self: &Arc<Self>,
        gate: &SandboxGate,
    ) -> ContainerResult<bool> {
        let pod = gate.pod();
        if self.sandbox_kept_checked(pod).await.is_some() {
            return Ok(true);
        }
        // (what the engine before kept of it, its namespaces with it: those
        // of a sandbox no member keeps live only there)
        let restored = self.sandbox_restored(pod).await;
        let open = match &restored {
            Some((_, held)) => Some(kept::namespaces_of(held)?),
            None => self.sandbox_open_recorded(pod).await?,
        };
        let Some(open) = open else {
            return Ok(false);
        };
        let mut net = None;
        let mut others = Vec::new();
        for (kind, fd) in open {
            match kind {
                Kind::Net => net = Some(Netns::from(fd)),
                _ => others.push((kind, Arc::new(fd))),
            }
        }
        // (before its network is held again: a process that may not hold
        // it leaves it)
        let kept_shm = restored.as_ref().and_then(|(_, held)| kept::shm_of(held));
        let shm = match self.sandbox_shm_config(pod, &others).await? {
            Some(_) if kept_shm.is_some() => kept_shm,
            Some(config) => match self.donors_shm(pod).await? {
                Some(fd) => Some(fd),
                // (no holder of it is left: only containers that do not join
                // its IPC namespace; the one it had ended with the engine
                // that held it)
                None if self.outlives_the_call() => super::lifecycle::make_shm(&config)?,
                None => return Err(self.shm_elsewhere(pod)),
            },
            None => None,
        };
        if let Some(net) = &net {
            let (network, owned, ns) = (Arc::clone(&self.network), pod.to_string(), net.clone());
            crate::off_thread(move || {
                network.hold_again(&owned, &ns);
                Ok(())
            })
            .await?;
            // (its pasta was watched by the engine before; only the engine
            // service watches it: a command of its own that ends would
            // leave it, and two would restart it both)
            if self.outlives_the_call() {
                self.network.watch_again(pod, net).await?;
            }
        }
        // (the ports the engine before kept, never let go of since)
        let (mut ports, restored) = match restored {
            Some((kept, held)) => kept::Restored::of(kept, held),
            None => (self.sandbox_hold_ports(pod).await?, None),
        };
        match self
            .sandbox_keep(pod, net, others, &mut ports, shm.map(Arc::new), restored)
            .await
        {
            Ok(()) => Ok(true),
            // (the rules of the engine before may send what comes to them
            // to it: its ports stay reserved until it is closed)
            Err(e) => {
                self.sandbox_strand_kept(pod, ports, None).await;
                Err(e)
            }
        }
    }

    /// The namespaces recorded for the sandbox of `pod`, opened through a
    /// holder that lives, else through a member in them; none when neither
    /// is there.
    async fn sandbox_open_recorded(
        &self,
        pod: &str,
    ) -> ContainerResult<Option<Vec<(Kind, OwnedFd)>>> {
        // (the records are files under a lock another process may hold:
        // read and written off the async threads, as is all of this)
        let records = self.network.records().clone();
        let owned = pod.to_string();
        let open = crate::off_thread(move || Ok(records.open_pod(&owned, &[]))).await?;
        Ok(match open {
            Some(open) => Some(open),
            // (no holder lives and the kernel has no handles: the members
            // whose processes are still in them)
            None => {
                let pids = self.sandbox_member_pids(pod).await;
                let records = self.network.records().clone();
                let owned = pod.to_string();
                crate::off_thread(move || Ok(records.open_pod(&owned, &pids))).await?
            }
        })
    }

    /// The processes of the containers that join a namespace of the
    /// sandbox of `pod` themselves, as their records say.
    async fn sandbox_member_pids(&self, pod: &str) -> Vec<i32> {
        let Ok(alive) = self.db.list_alive_containers().await else {
            return Vec::new();
        };
        alive
            .into_iter()
            .filter(|rec| {
                serde_json::from_str::<ContainerConfig>(&rec.config).is_ok_and(|c| {
                    crate::services::container::joined_targets(&c)
                        .iter()
                        .any(|(_, t)| *t == Some(pod))
                })
            })
            .filter_map(|rec| rec.pid.filter(|p| *p > 0))
            .collect()
    }

    /// Keep `ports`, the published ports of the sandbox of `pod` whose
    /// network may not be released, until the namespaces recorded for it go
    /// (none recorded: none were made, nor its rules); and `net`, its
    /// network namespace, which only this process held: a release tried
    /// again, by any process, opens it through the copy kept with them.
    async fn sandbox_strand_kept(&self, pod: &str, mut ports: Vec<OwnedFd>, net: Option<Netns>) {
        let (records, owned) = (self.network.records().clone(), pod.to_string());
        // (the records, off the async threads)
        let looked = crate::off_thread(move || {
            let Some(s) = records
                .load(&owned)
                .ok()
                .filter(|s| !s.namespaces.is_empty())
            else {
                return Ok(None);
            };
            let kept = net.map(|net| records.keep_pod_net(&owned, &net, "engine"));
            Ok(Some((s.namespaces, kept)))
        })
        .await;
        let Ok(Some((namespaces, kept))) = looked else {
            return;
        };
        match kept {
            Some(Ok(kept)) => ports.push(kept),
            Some(Err(e)) => warn!("The network namespace of the pod {pod} is not kept: {e}"),
            None => {}
        }
        let stranded = (pod.to_string(), namespaces, ports, None);
        self.sandboxes.stranded.locked().push(stranded);
    }

    /// The configuration of the sandbox of `pod`, whose namespaces besides
    /// the network one are `others`, if it has a `/dev/shm` (`sandbox_make`);
    /// an error when that cannot be known.
    async fn sandbox_shm_config(
        &self,
        pod: &str,
        others: &[(Kind, Arc<OwnedFd>)],
    ) -> ContainerResult<Option<ContainerConfig>> {
        if !others.iter().any(|(k, _)| *k == Kind::Ipc) {
            return Ok(None);
        }
        let config = self.sandbox_pod_read(pod).await?.and_then(|p| p.sandbox);
        Ok(config.map(|c| *c).filter(|c| c.options.shm_shareable))
    }

    /// A copy of the `/dev/shm` of the sandbox of `pod` from another
    /// process that holds it: the monitor of a container that joins its IPC
    /// namespace (`monitor_shm`): a member, a container of its own, or one
    /// that joins the IPC namespace of one of those, at any depth (as
    /// `share_shm` follows `container:`); else the engine service.  None
    /// only once none of them may hold it; an error when one that may does
    /// not answer.
    async fn donors_shm(&self, pod: &str) -> ContainerResult<Option<OwnedFd>> {
        let unanswered = |e: &dyn std::fmt::Display| {
            ContainerError::NotRunning(format!(
                "a holder of the /dev/shm of the sandbox of the pod {pod} does not answer: {e}"
            ))
        };
        // (each with the one whose IPC namespace it must join to have it)
        let mut next: Vec<(String, String)> = (self.sandbox_joiners(pod).await)
            .map_err(|e| unanswered(&e))?
            .into_iter()
            .map(|id| (id, pod.to_string()))
            .collect();
        // (a container is a dependent of each it joins a namespace of: it is
        // seen once for each, as its IPC namespace is of only one of them)
        let mut seen = std::collections::HashSet::new();
        while let Some((id, target)) = next.pop() {
            if !seen.insert((id.clone(), target.clone())) {
                continue;
            }
            let rec = match self.db.get_container(&id).await {
                Ok(rec) => rec,
                Err(velarx_types::DbError::NotFound(_)) => continue,
                Err(e) => return Err(unanswered(&e)),
            };
            let config = super::container::stored_config(&rec).map_err(|e| unanswered(&e))?;
            if config.options.ipc_ns != format!("container:{target}") {
                continue;
            }
            if let Some(fd) = self.monitor_shm(&id).await.map_err(|e| unanswered(&e))? {
                return Ok(Some(fd));
            }
            let dependents =
                (self.db.container_dependents(&id, "").await).map_err(|e| unanswered(&e))?;
            next.extend(dependents.into_iter().map(|d| (d, id.clone())));
        }
        let dir = self.sandbox_run_dir(pod);
        tokio::task::spawn_blocking(move || super::lifecycle::held_shm(&dir))
            .await
            .map_err(|e| unanswered(&e))?
            .map_err(|e| unanswered(&e))
    }

    /// The `/dev/shm` of the sandbox of `pod`: the one this process holds
    /// with it, else a copy from another process that holds it.  None for a
    /// pod with no sandbox up or one without a `/dev/shm`; an error when no
    /// process that holds it answers.
    pub(in crate::services) async fn sandbox_shm(
        &self,
        pod: &str,
    ) -> ContainerResult<Option<OwnedFd>> {
        if let Some(held) = self.sandbox_kept(pod) {
            return Ok(held.shm.as_deref().map(OwnedFd::try_clone).transpose()?);
        }
        if let Some(fd) = self.donors_shm(pod).await? {
            return Ok(Some(fd));
        }
        let Some(s) = self.sandbox(pod) else {
            return Ok(None);
        };
        match self.sandbox_shm_config(pod, s.others()).await? {
            Some(_) => Err(self.shm_elsewhere(pod)),
            None => Ok(None),
        }
    }

    fn shm_elsewhere(&self, pod: &str) -> ContainerError {
        ContainerError::NotRunning(format!(
            "the /dev/shm of the sandbox of the pod {pod}: no process that holds it answers"
        ))
    }

    /// The run directory of the sandbox of `pod`: the socket its
    /// `/dev/shm` is served on.
    fn sandbox_run_dir(&self, pod: &str) -> PathBuf {
        self.state_dir
            .join("sandbox")
            .join(&pod[..pod.len().min(12)])
    }

    /// Serve the `/dev/shm` of the sandbox of `pod` to other processes, as
    /// a monitor serves its own (`HeldFd`), while the sandbox is held.  A
    /// socket an engine that ended left is replaced.
    fn sandbox_serve_shm(
        &self,
        pod: &str,
        shm: &Arc<OwnedFd>,
        kept: Option<(OwnedFd, (u64, u64))>,
    ) -> io::Result<Served> {
        serve_shm(&self.sandbox_run_dir(pod), pod, shm, kept)
    }

    /// The sandbox of the pod `pod`: the one this process holds, else one
    /// opened through a holder that lives, for as long as the caller keeps it.
    pub fn sandbox(&self, pod: &str) -> Option<Arc<Sandbox>> {
        if let Some(held) = self.sandbox_kept(pod) {
            return Some(held);
        }
        let open = self.network.records().open_pod(pod, &[])?;
        let mut net = None;
        let mut others = Vec::new();
        for (kind, fd) in open {
            match kind {
                Kind::Net => net = Some(Netns::from(fd)),
                _ => others.push((kind, Arc::new(fd))),
            }
        }
        Sandbox::new(net, others, None, Vec::new())
            .ok()
            .map(Arc::new)
    }

    /// A path to the network namespace of the sandbox of `pod`, for another
    /// program: the descriptor a member's monitor keeps, which outlives an
    /// engine, else this process's, else the engine service's.  None for the host network and for a
    /// sandbox that is not up.
    pub fn sandbox_netns_path(&self, pod: &str) -> Option<PathBuf> {
        let records = self.network.records();
        records
            .held_path(pod, "monitor")
            .or_else(|| Some(self.sandbox_kept(pod)?.netns()?.path()))
            // (the engine service that holds it, for a command of its own)
            .or_else(|| records.held_path(pod, "engine"))
    }

    /// The sandbox of `pod` this process holds, unless a command of its own
    /// process has stopped it or made another since: what is recorded is
    /// what the pod has.
    fn sandbox_kept(&self, pod: &str) -> Option<Arc<Sandbox>> {
        let held = Arc::clone(self.sandboxes.held.locked().get(pod)?);
        if self.sandbox_is_stale(pod, &held) {
            self.sandbox_evict(pod, &held, None);
            return None;
        }
        Some(held)
    }

    /// Whether [`Self::sandbox`] has one for each of `pods`, off the async
    /// workers: the records of those this process holds are looked at once
    /// for all (a list of the pods of a node asks for each).
    pub async fn sandboxes_up(self: &Arc<Self>, pods: Vec<String>) -> Vec<bool> {
        let (svc, n) = (Arc::clone(self), pods.len());
        let up = tokio::task::spawn_blocking(move || {
            let kept: Vec<_> = (pods.iter())
                .map(|p| svc.sandboxes.held.locked().get(p).cloned())
                .collect();
            let asked: Vec<_> = (pods.iter().zip(&kept))
                .filter_map(|(p, k)| Some((p.as_str(), k.as_ref()?.ids.clone())))
                .collect();
            // (records that cannot be read keep what is held, as one look)
            let mut same = svc
                .network
                .records()
                .pods_are(&asked)
                .unwrap_or_default()
                .into_iter();
            (pods.iter().zip(kept))
                .map(|(pod, kept)| match kept {
                    Some(held) if same.next() == Some(false) => {
                        svc.sandbox_evict(pod, &held, None);
                        svc.sandbox(pod).is_some()
                    }
                    Some(_) => true,
                    None => svc.sandbox(pod).is_some(),
                })
                .collect()
        });
        up.await.unwrap_or_else(|_| vec![false; n])
    }

    /// Let go of `held`, the sandbox of `pod` found stale, unless another
    /// has taken its place since; its published ports too unless the
    /// namespaces `kept` are still recorded for the pod.
    fn sandbox_evict(&self, pod: &str, held: &Arc<Sandbox>, kept: Option<Ids>) {
        let mut all = self.sandboxes.held.locked();
        if all.get(pod).is_some_and(|c| Arc::ptr_eq(c, held)) {
            all.remove(pod);
            self.network.let_go(pod);
            let stored = held.stored.locked().take();
            match kept {
                Some(ids) => {
                    let ports = std::mem::take(&mut *held.ports.locked());
                    self.sandboxes
                        .stranded
                        .locked()
                        .push((pod.into(), ids, ports, stored));
                }
                None => self.sandbox_unstore(stored),
            }
        }
    }

    /// [`Self::sandbox_kept`], its records read off the async threads.
    async fn sandbox_kept_checked(&self, pod: &str) -> Option<Arc<Sandbox>> {
        let held = Arc::clone(self.sandboxes.held.locked().get(pod)?);
        let (records, owned, ids) = (
            self.network.records().clone(),
            pod.to_string(),
            held.ids.clone(),
        );
        let same = crate::off_thread(move || records.pod_is(&owned, &ids)).await;
        if matches!(same, Ok(false)) {
            self.sandbox_evict(pod, &held, None);
            return None;
        }
        Some(held)
    }

    fn sandbox_is_stale(&self, pod: &str, held: &Sandbox) -> bool {
        matches!(self.network.records().pod_is(pod, &held.ids), Ok(false))
    }

    /// Let go of every sandbox this process holds that a command of its own
    /// process has stopped or removed, with its published ports: another pod
    /// or a process of the host may bind them.  The records are looked at
    /// once for all, and only when they changed since: what else changed
    /// is the pods removed.
    fn sandbox_prune(&self) {
        // (read before the sandboxes are: a change after it is seen by the
        // next pass, never taken as looked at by this one)
        let changes = self.network.records().changes().ok();
        let kept: Vec<_> = (self.sandboxes.held.locked().iter())
            .map(|(pod, s)| (pod.clone(), Arc::clone(s), s.ids.clone()))
            .collect();
        let stranded: Vec<_> = (self.sandboxes.stranded.locked().iter())
            .map(|(pod, ids, _, _)| (pod.clone(), ids.clone()))
            .collect();
        if kept.is_empty() && stranded.is_empty() {
            return;
        }
        let asked: Vec<_> = (kept.iter().map(|(pod, _, ids)| (pod, ids)))
            .chain(stranded.iter().map(|(pod, ids)| (pod, ids)))
            .map(|(pod, ids)| (pod.as_str(), ids.clone()))
            .collect();
        let looked = *self.sandboxes.seen.locked();
        let same = match changes.is_some() && changes == looked {
            true => vec![true; asked.len()],
            false => match self.network.records().pods_are(&asked) {
                Ok(same) => same,
                Err(_) => return,
            },
        };
        *self.sandboxes.seen.locked() = changes;
        let (same, gone) = same.split_at(kept.len());
        let pods = self.root_dir.join("pods");
        for ((pod, held, ids), same) in kept.into_iter().zip(same) {
            if !same {
                self.sandbox_evict(&pod, &held, None);
            } else if !pods.join(format!("{pod}.json")).exists() {
                // (its pod was removed while its network was not released:
                // the records stay for the sweep, the ports with them)
                self.sandbox_evict(&pod, &held, Some(ids));
            }
        }
        // (those whose records went or changed: their network is released.
        // By what they are: another prune may have taken some out since)
        let gone: Vec<_> = (stranded.iter().zip(gone))
            .filter(|(_, same)| !**same)
            .map(|(stranded, _)| stranded)
            .collect();
        let released: Vec<_> = {
            let mut all = self.sandboxes.stranded.locked();
            let (released, kept) = std::mem::take(&mut *all)
                .into_iter()
                .partition(|(pod, ids, _, _)| gone.iter().any(|(p, i)| p == pod && i == ids));
            *all = kept;
            released
        };
        for (_, _, _, stored) in released {
            self.sandbox_unstore(stored);
        }
    }

    /// In the engine service: let go of the published ports of a sandbox
    /// another process stopped or removed as soon as it has (it tells the
    /// others by what it changed).
    pub fn release_ports_of_closed_sandboxes(self: &Arc<Self>) {
        let Ok(mut watch) = self.db.watch_changes() else {
            return;
        };
        let svc = Arc::clone(self);
        tokio::spawn(async move {
            // (one that stopped before the watch was there is let go first)
            loop {
                let svc = Arc::clone(&svc);
                let svc = Arc::clone(&svc);
                let _ = tokio::task::spawn_blocking(move || svc.sandbox_prune()).await;
                if watch.changed().await.is_err() {
                    break;
                }
            }
        });
    }

    /// The monitor of a member of the pod `pod`, process `monitor`, holds
    /// the namespaces of its sandbox as the descriptors of `fds`.
    pub(crate) fn sandbox_holds(&self, pod: &str, monitor: i32, fds: &[(Kind, i32)]) {
        if let Err(e) = self
            .network
            .records()
            .add_pod_holder(pod, monitor, fds, "monitor")
        {
            warn!("Cannot record a holder of the sandbox of the pod {pod}: {e}");
        }
    }

    /// Whether the sandbox of `pod` publishes host ports that only the engine
    /// service reserves, and this process is not it.
    pub async fn sandbox_needs_engine(&self, pod: &str) -> bool {
        !self.outlives_the_call()
            && self
                .network
                .for_monitor(pod)
                .await
                .is_ok_and(|e| !e.hold_ports.is_empty())
    }

    /// Whether this process is the engine service, which holds what it opens
    /// for longer than the call that asked for it.
    pub fn outlives_the_call(&self) -> bool {
        self.supervision.observe
    }

    /// Whether only this process keeps the namespaces of the sandbox of
    /// `pod`, which end with it then.
    pub fn sandbox_ends_with_us(&self, pod: &str) -> bool {
        self.sandbox_kept(pod).is_some()
            && matches!(self.network.records().pod_held_elsewhere(pod), Ok(false))
    }

    /// Release the network of the sandbox of `pod` and let its namespaces go.
    pub(in crate::services) async fn sandbox_close(
        &self,
        gate: &SandboxGate,
    ) -> ContainerResult<()> {
        let pod = gate.pod();
        // (a sandbox whose setup never began has no network to release: its
        // drivers were never asked to prepare one, nor are they asked to
        // detach it)
        // (an error is no answer: the sandbox is kept for a retry)
        let marker = self.sandbox_setup_marker(pod);
        if crate::off_thread(move || marker.try_exists()).await? {
            // (kept until the network is released in them: when that fails,
            // they and their records stay for a retry)
            self.network.teardown(pod).await?;
        }
        self.sandbox_drop(pod).await;
        Ok(())
    }

    /// The file that says that the setup of the network of the sandbox of
    /// `pod` began, until it is released: in its bundle, named by the whole
    /// id, which a reboot keeps (the network of a driver of its own may
    /// outlive one).
    pub(in crate::services) fn sandbox_setup_marker(&self, pod: &str) -> PathBuf {
        self.bundle_dir(pod).join("network-setup")
    }

    /// Let go of the sandbox of `pod` whatever became of its network: its
    /// descriptors, its published ports, its records.  A stop that could not
    /// release the network keeps them to try again.
    pub(crate) async fn sandbox_drop(&self, pod: &str) {
        // (the records, a write, and the mark off the async threads)
        let (records, owned) = (self.network.records().clone(), pod.to_string());
        let marker = self.sandbox_setup_marker(pod);
        let forgot = crate::off_thread(move || {
            let forgot = records.forget(&owned);
            match std::fs::remove_file(&marker) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => {
                    warn!("Cannot remove the setup mark of the sandbox of the pod {owned}: {e}");
                }
                _ => {}
            }
            forgot
        })
        .await;
        if let Err(e) = forgot {
            warn!("Cannot forget the namespaces of the pod {pod}: {e}");
        }
        self.sandbox_let_go(pod);
    }

    /// Let go of the descriptors and the published ports of the sandbox of
    /// `pod`, in this process and (once its pod is gone, or its records
    /// changed) in the engine service.
    pub(crate) fn sandbox_let_go(&self, pod: &str) {
        let held = self.sandboxes.held.locked().remove(pod);
        if let Some(held) = held {
            self.sandbox_unstore(held.stored.locked().take());
        }
        self.network.let_go(pod);
        // (an engine service holds its published ports until it sees this)
        self.db.announce_change();
    }

    /// [`Self::sandbox_let_go`] of the sandbox of `pod`, whose network is
    /// not released: its published ports stay reserved until it is.
    pub(crate) fn sandbox_strand(&self, pod: &str) {
        let held = self.sandboxes.held.locked().get(pod).cloned();
        match held {
            Some(held) => self.sandbox_evict(pod, &held, Some(held.ids.clone())),
            None => self.sandbox_let_go(pod),
        }
        self.db.announce_change();
    }
}

/// Serve `shm`, the `/dev/shm` of the sandbox `id`, on the socket of `dir` as
/// a monitor serves its own ([`Served`]): on `kept`, the listener the engine
/// before served it on, when the socket file is still the one it was bound
/// at, else on one bound here.
fn serve_shm(
    dir: &Path,
    id: &str,
    shm: &Arc<OwnedFd>,
    kept: Option<(OwnedFd, (u64, u64))>,
) -> io::Result<Served> {
    use std::os::unix::fs::MetadataExt;
    use velarx_wire::monitor::{client, iface::HELD_SHM, proto};
    std::fs::create_dir_all(dir)?;
    let path = dir.join(proto::SOCKET);
    let file = std::fs::symlink_metadata(&path)
        .ok()
        .map(|m| (m.dev(), m.ino()));
    let listener = match kept.filter(|(_, at)| Some(*at) == file) {
        Some((listener, _)) => std::os::unix::net::UnixListener::from(listener),
        None => bind_shm_socket(dir, &path)?,
    };
    let meta = std::fs::symlink_metadata(&path)?;
    let copy = listener.try_clone()?.into();
    listener.set_nonblocking(true)?;
    let listener = tokio::net::UnixListener::from_std(listener)?;
    let (id, shm) = (id.to_string(), Arc::clone(shm));
    let conns: Conns = Arc::new(Mutex::new(Some(HashMap::new())));
    let served = Arc::clone(&conns);
    let task = tokio::spawn(async move {
        let mut n = 0u64;
        while let Ok((stream, _)) = listener.accept().await {
            let Ok(stream) = stream.into_std() else {
                continue;
            };
            n += 1;
            {
                let mut all = served.locked();
                // (let go of meanwhile: it is closed)
                let Some(all) = all.as_mut() else {
                    break;
                };
                let Ok(kept) = stream.try_clone() else {
                    continue;
                };
                all.insert(n, kept);
            }
            let (id, shm, served) = (id.clone(), Arc::clone(&shm), Arc::clone(&served));
            tokio::task::spawn_blocking(move || {
                let _ = stream.set_nonblocking(false);
                let _ = client::serve_held(stream, &id, HELD_SHM, shm.as_fd());
                if let Some(all) = served.locked().as_mut() {
                    all.remove(&n);
                }
            });
        }
    });
    Ok(Served {
        task: task.abort_handle(),
        conns,
        path,
        file: (meta.dev(), meta.ino()),
        listener: copy,
        stays: false,
    })
}

/// The listener of the socket `path` in `dir`, bound in place of what is
/// there.
fn bind_shm_socket(dir: &Path, path: &Path) -> io::Result<std::os::unix::net::UnixListener> {
    use velarx_wire::monitor::proto;
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    // (through a descriptor of the directory: its path may be longer
    // than a socket address allows)
    let dirfd = rustix::fs::open(
        dir,
        rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?;
    std::os::unix::net::UnixListener::bind(proto::socket_path(&dirfd, proto::SOCKET))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the engine serves the `/dev/shm` of a sandbox on gives it as a
    /// monitor does; once let go of, the socket is gone and a client still
    /// connected is cut off (nothing keeps the descriptor).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_served_dev_shm_goes_with_its_sandbox_and_its_clients() {
        use velarx_wire::monitor::{client, iface};
        let dir = tempfile::tempdir().unwrap();
        let at = dir.path().join("sb");
        let shm = Arc::new(OwnedFd::from(std::fs::File::open(dir.path()).unwrap()));
        let served = serve_shm(&at, "pod", &shm, None).unwrap();
        let dir2 = at.clone();
        let got = tokio::task::spawn_blocking(move || {
            let held = super::super::lifecycle::held_shm(&dir2).unwrap().unwrap();
            // (a client that stays)
            (held, client::connect(&dir2).unwrap())
        })
        .await
        .unwrap();
        let (held, mut conn) = got;
        assert_eq!(
            rustix::fs::fstat(&held).unwrap().st_ino,
            rustix::fs::fstat(&*shm).unwrap().st_ino
        );
        drop(served);
        assert!(!at.exists(), "the socket stays");
        let cut =
            tokio::task::spawn_blocking(move || conn.call_method(&iface::GetInfo {}, &[]).is_err());
        assert!(cut.await.unwrap(), "a client is still served");
        assert!(super::super::lifecycle::held_shm(&at).unwrap().is_none());
    }

    /// No holder: nothing serves, or a socket nobody listens on any more;
    /// a holder that does not answer is an error, never "none".
    #[test]
    fn a_holder_that_does_not_answer_is_not_taken_for_none() {
        use super::super::lifecycle::held_shm;
        use velarx_wire::monitor::proto;
        let dir = tempfile::tempdir().unwrap();
        assert!(held_shm(&dir.path().join("none")).unwrap().is_none());
        let sock = dir.path().join(proto::SOCKET);
        drop(std::os::unix::net::UnixListener::bind(&sock).unwrap());
        assert!(held_shm(dir.path()).unwrap().is_none(), "a stale socket");
        std::fs::remove_file(&sock).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let t = std::thread::spawn(move || drop(listener.accept().unwrap()));
        assert!(held_shm(dir.path()).is_err(), "a holder that hung up");
        t.join().unwrap();
    }

    /// The groups of ping are written as this process sees those of the pod.
    #[test]
    fn the_groups_of_ping_are_those_of_the_pod() {
        let gids = [IdMapping {
            container_id: 0,
            host_id: 3000000,
            size: 65536,
        }];
        let key = "net.ipv4.ping_group_range";
        assert_eq!(as_written(key, "0 0", &gids).unwrap(), "3000000 3000000");
        assert_eq!(as_written(key, "1 10", &gids).unwrap(), "3000001 3000010");
        assert_eq!(
            as_written("net/ipv4/ping_group_range", "0 0", &gids).unwrap(),
            "3000000 3000000"
        );
        assert!(as_written(key, "0 2147483647", &gids).is_err());
        assert_eq!(as_written(key, "0 0", &[]).unwrap(), "0 0");
        assert_eq!(as_written("net.ipv4.ip_forward", "1", &gids).unwrap(), "1");
    }

    /// What is set after the interfaces are attached are those named for one.
    #[test]
    fn a_sysctl_of_one_interface_waits_for_it() {
        for late in [
            "net.ipv4.conf.eth0.rp_filter",
            "net/ipv6/conf/eth1/disable_ipv6",
            "net.ipv4.neigh.eth0.gc_stale_time",
            "net.mpls.conf.eth0.input",
        ] {
            assert!(of_interface(late), "{late}");
        }
        for early in [
            "net.ipv4.conf.all.rp_filter",
            "net.ipv4.conf.default.rp_filter",
            "net.ipv4.conf.lo.rp_filter",
            "net.ipv4.ip_forward",
            "net.mpls.platform_labels",
            "kernel.shmmax",
        ] {
            assert!(!of_interface(early), "{early}");
        }
    }

    /// The interfaces of the host a driver made are moved into
    /// the network namespace of the sandbox and renamed there, the name of
    /// one the name another had on the host.  Root in a network namespace
    /// of its own (`unshare -n`), else it does nothing.
    #[test]
    fn the_interfaces_of_a_driver_are_moved_into_the_sandbox() {
        use std::os::unix::fs::MetadataExt;
        let ino = |p: &str| std::fs::metadata(p).map(|m| m.ino()).ok();
        if !rustix::process::geteuid().is_root()
            || ino("/proc/self/ns/net") == ino("/proc/1/ns/net")
        {
            eprintln!("skipped: root in a network namespace of its own");
            return;
        }
        let mut nl = velarx_netkernel::netlink::Netlink::open().unwrap();
        nl.veth_pair_add("vxt-a", "vxt-b").unwrap();
        nl.veth_pair_add("vxt-c", "vxt-d").unwrap();
        nl.veth_pair_add("vx-mv0", "vxt-e").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let spec = dir.path().join("config.json");
        std::fs::write(&spec, r#"{"hostname": "h"}"#).unwrap();
        let mut wanted = Wanted {
            net: true,
            ipc: false,
            uts: false,
            uid_mappings: Vec::new(),
            gid_mappings: Vec::new(),
            hostname: None,
            domainname: None,
            sysctls: Vec::new(),
            late_sysctls: Vec::new(),
            devices: vec![
                ("vxt-a".into(), "vxt-c".into()),
                ("vxt-c".into(), "vxt-a".into()),
                // (a name the engine would give one first)
                ("vx-mv0".into(), "vx-mv1".into()),
            ],
        };
        wanted.set_from_spec(&spec).unwrap();
        let made = wanted.make().unwrap();
        assert_eq!(nl.link_index("vxt-a").unwrap(), 0, "it left the host");
        assert_eq!(nl.link_index("vxt-c").unwrap(), 0, "it left the host");
        let net = made[0].1.try_clone().unwrap();
        // (by their peers on the host: vxt-a was the peer of vxt-b)
        let there = velarx_netkernel::bridge::in_netns(net.as_fd(), || {
            Ok(velarx_netkernel::netlink::Netlink::open()?
                .links()?
                .into_iter()
                .map(|l| (l.name, l.link))
                .collect::<Vec<_>>())
        })
        .unwrap();
        let peer_of = |name: &str| there.iter().find(|(n, _)| n == name).map(|(_, p)| *p);
        assert_eq!(
            peer_of("vxt-c"),
            Some(nl.link_index("vxt-b").unwrap()),
            "{there:?}"
        );
        assert_eq!(
            peer_of("vxt-a"),
            Some(nl.link_index("vxt-d").unwrap()),
            "{there:?}"
        );
        assert_eq!(
            peer_of("vx-mv1"),
            Some(nl.link_index("vxt-e").unwrap()),
            "{there:?}"
        );
    }
}
