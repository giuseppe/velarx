// SPDX-License-Identifier: Apache-2.0
//! What the engine service holds of the sandbox of a pod, kept for the next
//! engine: one descriptor a sandbox, in the file descriptor store of the
//! service manager (`velarx-pod.ID.N`, N the inode of the descriptor) and
//! handed on by the engine itself at a reload.  It is a socket whose queue
//! holds one message that carries the descriptors (SCM_RIGHTS) and says what
//! each is; the next engine reads it without taking it (`MSG_PEEK`), so the
//! message stays for the one after.  More descriptors than a message carries
//! go in sockets of the same kind that it carries.

use super::{Ids, Sandbox};
use crate::services::container::ContainerService;
use std::collections::HashMap;
use std::ffi::OsString;
use std::io;
use std::io::{IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::sync::Mutex;
use tracing::warn;
use velarx_base::sync::Locked;
use velarx_nsid::Kind;

/// The names of the descriptors of the sandboxes in the store: the prefix,
/// the id of the pod, the inode of the descriptor.
pub const NAME_PREFIX: &str = "velarx-pod.";

/// The most descriptors one message carries (the kernel's `SCM_MAX_FD` is
/// 253).
const MAX_FDS: usize = 250;

/// What a descriptor of a kept sandbox is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    /// A published port, reserved
    Port,
    /// A namespace of the sandbox
    Namespace(Kind),
    /// Its `/dev/shm`
    Shm,
    /// The listener its `/dev/shm` is served on, bound at the socket file
    /// `(dev, ino)`
    Served(u64, u64),
    /// A socket of the same kind with more of them
    More,
}

impl Role {
    fn text(&self) -> String {
        match self {
            Role::Port => "port".into(),
            Role::Namespace(kind) => format!("ns:{}", kind.name()),
            Role::Shm => "shm".into(),
            Role::Served(dev, ino) => format!("served:{dev}.{ino}"),
            Role::More => "more".into(),
        }
    }

    fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "port" => Role::Port,
            "shm" => Role::Shm,
            "more" => Role::More,
            _ => match text.split_once(':')? {
                ("ns", name) => Role::Namespace(*Kind::ALL.iter().find(|k| k.name() == name)?),
                ("served", file) => {
                    let (dev, ino) = file.split_once('.')?;
                    Role::Served(dev.parse().ok()?, ino.parse().ok()?)
                }
                _ => return None,
            },
        })
    }
}

/// The name in the store of `kept`, the descriptor of the sandbox of `pod`.
pub(crate) fn name_of(pod: &str, kept: &OwnedFd) -> io::Result<String> {
    Ok(format!(
        "{NAME_PREFIX}{pod}.{}",
        rustix::fs::fstat(kept)?.st_ino
    ))
}

/// The pod of a name in the store; none for the name of another descriptor.
pub fn pod_of(name: &str) -> Option<&str> {
    let (pod, n) = name.strip_prefix(NAME_PREFIX)?.rsplit_once('.')?;
    let id = !pod.is_empty() && pod.bytes().all(|b| b.is_ascii_hexdigit());
    (id && !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())).then_some(pod)
}

/// One descriptor that carries `items`.
pub(crate) fn bundle(items: &[(Role, BorrowedFd<'_>)]) -> io::Result<OwnedFd> {
    if items.len() > MAX_FDS {
        let inner: Vec<OwnedFd> = items
            .chunks(MAX_FDS)
            .map(bundle)
            .collect::<io::Result<_>>()?;
        let more: Vec<_> = inner.iter().map(|fd| (Role::More, fd.as_fd())).collect();
        return bundle(&more);
    }
    use rustix::net::{
        sendmsg, socketpair, AddressFamily, SendAncillaryBuffer, SendAncillaryMessage, SendFlags,
        SocketFlags, SocketType,
    };
    let (kept, sender) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?;
    let roles: Vec<String> = items.iter().map(|(role, _)| role.text()).collect();
    let text = roles.join("\n");
    let fds: Vec<BorrowedFd<'_>> = items.iter().map(|(_, fd)| *fd).collect();
    let mut space = vec![MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !control.push(SendAncillaryMessage::ScmRights(&fds)) {
        return Err(io::Error::other("the descriptors do not fit in a message"));
    }
    // (one byte at least: a message with no data carries no descriptors)
    let iov = [IoSlice::new(if text.is_empty() {
        b"\n"
    } else {
        text.as_bytes()
    })];
    loop {
        match sendmsg(&sender, &iov, &mut control, SendFlags::NOSIGNAL) {
            Ok(_) => return Ok(kept),
            Err(rustix::io::Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
    }
}

/// What `kept` carries, read without taking it.
pub(crate) fn unbundle(kept: BorrowedFd<'_>) -> io::Result<Vec<(Role, OwnedFd)>> {
    use rustix::net::{recvmsg, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags};
    let mut buf = vec![0u8; 64 << 10];
    let mut space = vec![MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let received = loop {
        let mut iov = [IoSliceMut::new(&mut buf)];
        let flags = RecvFlags::PEEK | RecvFlags::DONTWAIT | RecvFlags::CMSG_CLOEXEC;
        match recvmsg(kept, &mut iov, &mut control, flags) {
            Ok(r) => break r,
            Err(rustix::io::Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
    };
    let mut fds = Vec::new();
    for m in control.drain() {
        if let RecvAncillaryMessage::ScmRights(got) = m {
            fds.extend(got);
        }
    }
    let invalid = |what: &str| io::Error::new(io::ErrorKind::InvalidData, what.to_string());
    if received.flags.contains(rustix::net::ReturnFlags::CTRUNC) {
        return Err(invalid("the descriptors of a kept sandbox were cut"));
    }
    let text = std::str::from_utf8(&buf[..received.bytes])
        .map_err(|_| invalid("a kept sandbox says nothing it is"))?;
    let roles: Vec<Role> = text
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| Role::parse(l).ok_or_else(|| invalid("a kept sandbox has an unknown descriptor")))
        .collect::<io::Result<_>>()?;
    if roles.len() != fds.len() {
        return Err(invalid("a kept sandbox has not the descriptors it says"));
    }
    let mut out = Vec::new();
    for (role, fd) in roles.into_iter().zip(fds) {
        match role {
            Role::More => out.extend(unbundle(fd.as_fd())?),
            role => out.push((role, fd)),
        }
    }
    Ok(out)
}

/// The descriptor of a kept sandbox and its name in the store.
pub(super) struct Kept {
    pub(super) name: String,
    pub(super) fd: OwnedFd,
}

/// What a kept sandbox holds, read again ([`unbundle`]).
pub(super) type Held = Vec<(Role, OwnedFd)>;

/// Where the engine service keeps the sandboxes it holds for the next
/// engine.
pub(super) struct Keeper {
    /// The notification socket of a service manager that keeps them
    store: Option<OsString>,
    /// What the engine before this one kept, by pod, until it holds the
    /// sandbox again
    restored: Mutex<HashMap<String, Vec<(Kept, Held)>>>,
}

impl Keeper {
    fn store(&self, kept: &Kept) {
        if let Some(path) = &self.store {
            let stored =
                velarx_wire::sdnotify::store_fd_to(path.as_bytes(), &kept.name, kept.fd.as_fd());
            if let Err(e) = stored {
                warn!("The service manager does not keep {}: {e}", kept.name);
            }
        }
    }

    fn unstore(&self, name: &str) {
        if let Some(path) = &self.store {
            if let Err(e) = velarx_wire::sdnotify::remove_stored_to(path.as_bytes(), name) {
                warn!("Cannot take {name} out of the store of the service manager: {e}");
            }
        }
    }
}

/// The namespaces among `held`, by their ids.
fn ids_of(held: &Held) -> Ids {
    held.iter()
        .filter_map(|(role, fd)| match role {
            Role::Namespace(kind) => Some((*kind, velarx_nsid::id_of(fd.as_fd()).ok()?)),
            _ => None,
        })
        .collect()
}

/// Copies of the namespaces among `held`.
pub(super) fn namespaces_of(held: &Held) -> io::Result<Vec<(Kind, OwnedFd)>> {
    held.iter()
        .filter_map(|(role, fd)| match role {
            Role::Namespace(kind) => Some(fd.try_clone().map(|fd| (*kind, fd))),
            _ => None,
        })
        .collect()
}

/// A copy of the `/dev/shm` among `held`.
pub(super) fn shm_of(held: &Held) -> Option<OwnedFd> {
    let (_, fd) = held.iter().find(|(role, _)| *role == Role::Shm)?;
    fd.try_clone().ok()
}

/// What the engine before kept of a sandbox, for the one that holds it
/// again: the descriptor of the store, and the listener its `/dev/shm` was
/// served on with the socket file it was bound at.
pub(super) struct Restored {
    pub(super) kept: Kept,
    pub(super) served: Option<(OwnedFd, (u64, u64))>,
}

impl Restored {
    /// The published ports among `held`, and the rest of what is used again.
    pub(super) fn of(kept: Kept, held: Held) -> (Vec<OwnedFd>, Option<Self>) {
        let mut ports = Vec::new();
        let mut served = None;
        for (role, fd) in held {
            match role {
                Role::Port => ports.push(fd),
                Role::Served(dev, ino) => served = Some((fd, (dev, ino))),
                _ => {}
            }
        }
        (ports, Some(Self { kept, served }))
    }
}

/// The published ports among `held`.
pub(super) fn ports_of(held: Held) -> Vec<OwnedFd> {
    held.into_iter()
        .filter(|(role, _)| *role == Role::Port)
        .map(|(_, fd)| fd)
        .collect()
}

impl ContainerService {
    /// Keep the sandboxes this engine service holds for the next engine, in
    /// the file descriptor store of the service manager of `store` (none:
    /// for a restart of this process only), from their published ports
    /// on; `restored` is what the engine before this one kept, by its names
    /// in the store ([`pod_of`]).  What it holds of a sandbox that is not
    /// there any more goes; the published ports of one whose pod is gone
    /// and whose network is not released stay reserved until it is.  Call
    /// it once, before the sandboxes are held again.
    pub async fn keep_sandboxes_in(
        self: &std::sync::Arc<Self>,
        store: Option<OsString>,
        restored: Vec<(String, OwnedFd)>,
    ) {
        let keeper = Keeper {
            store: store.filter(|s| !s.is_empty()),
            restored: Mutex::default(),
        };
        let records = self.network.records().clone();
        let pods = self.root_dir.join("pods");
        let sorted = crate::off_thread(move || {
            let mut stranded = Vec::new();
            for (name, fd) in restored {
                let Some(pod) = pod_of(&name).map(str::to_string) else {
                    continue;
                };
                let held = match unbundle(fd.as_fd()) {
                    Ok(held) => held,
                    Err(e) => {
                        warn!("The sandbox of the pod {pod} the last engine kept is lost: {e}");
                        keeper.unstore(&name);
                        continue;
                    }
                };
                let ids = ids_of(&held);
                // (a sandbox stopped or started again since: its own
                // records went, and what it held with them)
                if ids.is_empty() || !records.pod_is(&pod, &ids).unwrap_or(false) {
                    keeper.unstore(&name);
                    continue;
                }
                let kept = Kept { name, fd };
                match pods.join(format!("{pod}.json")).exists() {
                    true => keeper
                        .restored
                        .locked()
                        .entry(pod)
                        .or_default()
                        .push((kept, held)),
                    false => stranded.push((pod, ids, ports_of(held), Some(kept))),
                }
            }
            Ok((keeper, stranded))
        })
        .await;
        match sorted {
            Ok((keeper, stranded)) => {
                self.sandboxes.stranded.locked().extend(stranded);
                let _ = self.sandboxes.keeper.set(keeper);
            }
            Err(e) => warn!("The sandboxes the last engine kept are lost: {e}"),
        }
    }

    /// What the engine before this one kept of the sandbox of `pod` that is
    /// the one its records name now; what it kept of another goes.
    pub(super) async fn sandbox_restored(&self, pod: &str) -> Option<(Kept, Held)> {
        let keeper = self.sandboxes.keeper.get()?;
        let all = keeper.restored.locked().remove(pod)?;
        // (the records, off the async threads)
        let (records, owned) = (self.network.records().clone(), pod.to_string());
        let asked: Vec<Ids> = all.iter().map(|(_, held)| ids_of(held)).collect();
        let same = crate::off_thread(move || {
            let asked: Vec<_> = asked.into_iter().map(|ids| (owned.as_str(), ids)).collect();
            records.pods_are(&asked)
        })
        .await
        .unwrap_or_default();
        let mut found = None;
        for ((kept, held), same) in all
            .into_iter()
            .zip(same.into_iter().chain(std::iter::repeat(false)))
        {
            if found.is_none() && same {
                found = Some((kept, held));
            } else {
                keeper.unstore(&kept.name);
            }
        }
        found
    }

    /// Keep `sandbox`, the one of `pod` this process holds now, for the
    /// next engine: `kept` when it is what the engine before kept, else
    /// made of what it holds, with its published ports `ports`.
    pub(super) fn sandbox_store(
        &self,
        pod: &str,
        sandbox: &Sandbox,
        ports: &[OwnedFd],
        kept: Option<Kept>,
    ) {
        let Some(keeper) = self.sandboxes.keeper.get() else {
            return;
        };
        let kept = match kept {
            Some(kept) => kept,
            None => {
                let net = sandbox
                    .net
                    .iter()
                    .map(|n| (Role::Namespace(Kind::Net), n.fd()));
                let others =
                    (sandbox.others.iter()).map(|(k, fd)| (Role::Namespace(*k), fd.as_fd()));
                let ports = ports.iter().map(|p| (Role::Port, p.as_fd()));
                let shm = sandbox.shm.iter().map(|fd| (Role::Shm, fd.as_fd()));
                let served = (sandbox._served.iter())
                    .map(|s| (Role::Served(s.file.0, s.file.1), s.listener.as_fd()));
                let items: Vec<_> = (net.chain(others).chain(ports))
                    .chain(shm)
                    .chain(served)
                    .collect();
                let made = bundle(&items).and_then(|fd| {
                    let name = name_of(pod, &fd)?;
                    Ok(Kept { name, fd })
                });
                match made {
                    Ok(kept) => kept,
                    Err(e) => {
                        warn!("The sandbox of the pod {pod} is not kept for the next engine: {e}");
                        return;
                    }
                }
            }
        };
        // (stored again when it was already: the manager keeps one of the
        // same descriptor)
        keeper.store(&kept);
        *sandbox.stored.locked() = Some(kept);
    }

    /// The sandbox kept as `kept` is let go of: it goes from the store.
    pub(super) fn sandbox_unstore(&self, kept: Option<Kept>) {
        if let (Some(keeper), Some(kept)) = (self.sandboxes.keeper.get(), kept) {
            keeper.unstore(&kept.name);
        }
    }

    /// Copies of what this process keeps of the sandboxes, by their names in
    /// the store, for the engine it executes (a reload).
    pub fn sandboxes_passed_on(&self) -> Vec<(String, OwnedFd)> {
        let held: Vec<_> = self.sandboxes.held.locked().values().cloned().collect();
        let mut out = Vec::new();
        for sandbox in held {
            if let Some(kept) = sandbox.stored.locked().as_ref() {
                out.extend(kept.fd.try_clone().ok().map(|fd| (kept.name.clone(), fd)));
            }
        }
        for (_, _, _, kept) in self.sandboxes.stranded.locked().iter() {
            if let Some(kept) = kept {
                out.extend(kept.fd.try_clone().ok().map(|fd| (kept.name.clone(), fd)));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ino(fd: &OwnedFd) -> u64 {
        rustix::fs::fstat(fd).unwrap().st_ino
    }

    /// What is kept is read again, as many times as asked, more than one
    /// message carries too.
    #[test]
    fn a_bundle_is_read_again_and_again() {
        let dir = tempfile::tempdir().unwrap();
        let files: Vec<OwnedFd> = (0..600)
            .map(|i| {
                let path = dir.path().join(i.to_string());
                std::fs::write(&path, b"").unwrap();
                std::fs::File::open(path).unwrap().into()
            })
            .collect();
        let mut items = vec![
            (Role::Namespace(Kind::Net), files[0].as_fd()),
            (Role::Shm, files[1].as_fd()),
            (Role::Served(7, 9), files[2].as_fd()),
        ];
        items.extend(files[3..].iter().map(|f| (Role::Port, f.as_fd())));
        let kept = bundle(&items).unwrap();
        for _ in 0..2 {
            let got = unbundle(kept.as_fd()).unwrap();
            assert_eq!(got.len(), files.len());
            for ((role, fd), (want, file)) in got.iter().zip(items.iter().zip(&files)) {
                assert_eq!(role, &want.0);
                assert_eq!(ino(fd), ino(file));
            }
        }
        let none = bundle(&[]).unwrap();
        assert!(unbundle(none.as_fd()).unwrap().is_empty());
    }

    #[test]
    fn the_names_say_the_pod() {
        let pod = "ab".repeat(32);
        let kept = bundle(&[]).unwrap();
        let name = name_of(&pod, &kept).unwrap();
        assert!(velarx_wire::sdnotify::fdname_is_valid(&name));
        assert_eq!(pod_of(&name), Some(pod.as_str()));
        for other in [
            "velarx-pod.",
            "velarx-pod.ab",
            "velarx-pod.ab.x",
            "velarx-pod.zz.1",
        ] {
            assert_eq!(pod_of(other), None, "{other}");
        }
    }
}
