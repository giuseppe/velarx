// SPDX-License-Identifier: Apache-2.0
//! The identity of namespaces, of any kind, and who lives in them.
//!
//! A namespace file (`/proc/PID/ns/KIND`) has a file handle
//! (`name_to_handle_at`, Linux 6.18): it carries the unique id of the
//! namespace, which an inode number does not (that one is reused).  So a
//! recorded [`NamespaceId`] tells whether a namespace is still the one that
//! was recorded, and [`open`] makes a descriptor of it from the handle
//! (`open_by_handle_at`) where the kernel lets the caller.  The processes
//! that live in the namespaces are [`Holder`]s with their start times, and
//! the [`store`] keeps both per boot in files of the run directory.

use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

pub mod store;

/// The directory of the records of the namespaces, below the run
/// directory (`<run>/ns`).
pub const RUN_DIR: &str = "ns";

/// The boot id of the running kernel.
pub fn boot_id() -> io::Result<String> {
    Ok(std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .to_string())
}

/// The kinds of namespace, named as in `/proc/PID/ns/`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    User,
    Mnt,
    Net,
    Pid,
    Ipc,
    Uts,
    Cgroup,
    Time,
}

impl Kind {
    pub const ALL: [Kind; 8] = [
        Kind::User,
        Kind::Mnt,
        Kind::Net,
        Kind::Pid,
        Kind::Ipc,
        Kind::Uts,
        Kind::Cgroup,
        Kind::Time,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Kind::User => "user",
            Kind::Mnt => "mnt",
            Kind::Net => "net",
            Kind::Pid => "pid",
            Kind::Ipc => "ipc",
            Kind::Uts => "uts",
            Kind::Cgroup => "cgroup",
            Kind::Time => "time",
        }
    }

    pub fn parse(name: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.name() == name)
    }

    /// The namespace file of process `pid` (`self` for this one).
    pub fn file(self, pid: &str) -> String {
        format!("/proc/{pid}/ns/{}", self.name())
    }
}

/// A file handle of `name_to_handle_at` of a namespace file.
pub use velarx_sys::fs::FileHandle as Handle;

/// Which namespace: the device and inode of its file, and its file handle
/// when the kernel gives one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamespaceId {
    pub dev: u64,
    pub ino: u64,
    pub handle: Option<Handle>,
}

impl NamespaceId {
    /// Whether `other` is the same namespace.  The id of the mount that
    /// reports the handle is not compared: only the handle says which
    /// namespace it is.
    pub fn is_same(&self, other: &NamespaceId) -> bool {
        self.dev == other.dev
            && self.ino == other.ino
            && match (&self.handle, &other.handle) {
                (Some(a), Some(b)) => a.handle_type == b.handle_type && a.bytes == b.bytes,
                (None, None) => true,
                _ => false,
            }
    }
}

impl NamespaceId {
    /// The fields of the records of the run directory: `DEV INO TYPE
    /// MOUNT HANDLE` (the handle in hexadecimal), `-` for each of the last
    /// three when there is no handle.
    pub fn to_fields(&self) -> String {
        match &self.handle {
            Some(h) => format!(
                "{} {} {} {} {}",
                self.dev,
                self.ino,
                h.handle_type,
                h.mount_id,
                h.bytes
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            ),
            None => format!("{} {} - - -", self.dev, self.ino),
        }
    }

    /// The namespace of the next five `fields` ([`NamespaceId::to_fields`]).
    pub fn from_fields<'a>(fields: &mut impl Iterator<Item = &'a str>) -> Option<Self> {
        let dev = fields.next()?.parse().ok()?;
        let ino = fields.next()?.parse().ok()?;
        let handle = match (fields.next()?, fields.next()?, fields.next()?) {
            ("-", "-", "-") => None,
            (t, m, hex) => Some(Handle {
                handle_type: t.parse().ok()?,
                mount_id: m.parse().ok()?,
                bytes: (0..hex.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok())
                    .collect::<Option<_>>()?,
            }),
        };
        Some(NamespaceId { dev, ino, handle })
    }
}

/// A process that lives in the namespaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holder {
    pub pid: i32,
    /// Field 22 of `/proc/PID/stat`: another process with the pid has
    /// another start time.
    pub start: u64,
    /// What it is, for whoever debugs: `monitor`, `pasta`, `engine`...
    pub role: String,
}

/// What is recorded for a scope: its namespaces and the processes that
/// live in them.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Stored {
    pub namespaces: Vec<(Kind, NamespaceId)>,
    pub holders: Vec<Holder>,
}

impl Stored {
    pub fn namespace(&self, kind: Kind) -> Option<&NamespaceId> {
        self.namespaces
            .iter()
            .find(|(k, _)| *k == kind)
            .map(|(_, id)| id)
    }
}

/// Field 22 of `stat`, the time the process started (in clock ticks after
/// the boot): `stat` is `PID (COMM) STATE ...` and the name may hold
/// anything, spaces and parentheses included.
fn start_field(stat: &str) -> Option<u64> {
    let after_name = &stat[stat.rfind(')')? + 1..];
    after_name.split_whitespace().nth(19)?.parse().ok()
}

/// When process `pid` started; None when there is no such process.
pub fn start_time(pid: i32) -> Option<u64> {
    start_field(&std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
}

/// Which namespace the file `fd` is.
pub fn id_of(fd: BorrowedFd<'_>) -> io::Result<NamespaceId> {
    let st = rustix::fs::fstat(fd)?;
    Ok(NamespaceId {
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
        // none on a kernel older than 6.18, which has no handles of
        // namespaces: they are told by their inode only
        handle: velarx_sys::fs::handle_of(fd),
    })
}

/// A descriptor of the namespace file at `path` (`/proc/PID/ns/KIND`, or a
/// pin of it).
pub fn open_file(path: &str) -> io::Result<OwnedFd> {
    std::fs::File::open(path).map(OwnedFd::from).map_err(|e| {
        let what = format!("open {path}: {e}");
        io::Error::new(e.kind(), what)
    })
}

/// The namespace a process keeps as `/proc/PID/fd/N`.  The number may be
/// another file by now: nothing is waited for when it is opened (a FIFO, a
/// terminal), and only a namespace is returned.
pub fn open_held(path: &str) -> io::Result<OwnedFd> {
    use rustix::fs::{Mode, OFlags};
    // (the magic of nsfs, linux/magic.h)
    const NSFS_MAGIC: u64 = 0x6e73_6673;
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    let fd = rustix::fs::open(path, flags, Mode::empty())?;
    if rustix::fs::fstatfs(&fd)?.f_type as u64 != NSFS_MAGIC {
        return Err(io::Error::other(format!("{path} is no namespace")));
    }
    Ok(fd)
}

/// The namespace of `kind` of process `pid` (`self` for this one).
pub fn open_of(pid: &str, kind: Kind) -> io::Result<OwnedFd> {
    open_file(&kind.file(pid))
}

/// Which namespace of `kind` this process is in.
pub fn own(kind: Kind) -> io::Result<NamespaceId> {
    id_of(open_of("self", kind)?.as_fd())
}

/// Join the user namespace `user`, unless this process is in it already (a
/// process may not join its own: `EINVAL`).  Before any thread: a process
/// of more than one cannot join a user namespace.
pub fn join_user(user: BorrowedFd<'_>) -> io::Result<()> {
    if id_of(user)?.is_same(&own(Kind::User)?) {
        return Ok(());
    }
    setns(user, rustix::thread::LinkNameSpaceType::User, "user")
}

/// Join the user namespace `user` ([`join_user`]) and the mount namespace
/// `mnt` of it, which leaves this process at its root.
pub fn join_user_and_mount(user: BorrowedFd<'_>, mnt: BorrowedFd<'_>) -> io::Result<()> {
    join_user(user)?;
    setns(mnt, rustix::thread::LinkNameSpaceType::Mount, "mount")
}

fn setns(
    fd: BorrowedFd<'_>,
    kind: rustix::thread::LinkNameSpaceType,
    what: &str,
) -> io::Result<()> {
    rustix::thread::move_into_link_name_space(fd, Some(kind)).map_err(|e| {
        let e = io::Error::from(e);
        io::Error::new(e.kind(), format!("cannot join the {what} namespace: {e}"))
    })
}

/// A descriptor of the namespace `id` is, made from its handle
/// (`open_by_handle_at`), whether or not a process or a file holds it open
/// now.  The kernel decides who may: root of the initial user namespace
/// and a process that is in the namespace already.  `ENOENT` when `id` has
/// no handle; `ESTALE` when the namespace is gone and also when the caller
/// may not open it (a rootless process that owns the namespace's user
/// namespace but is not in the namespace itself).  The namespace opened is
/// checked to be the one recorded.
pub fn open(id: &NamespaceId) -> io::Result<OwnedFd> {
    let h = id
        .handle
        .as_ref()
        .ok_or_else(|| io::Error::from_raw_os_error(rustix::io::Errno::NOENT.raw_os_error()))?;
    let fd = velarx_sys::fs::open_handle(velarx_sys::fs::NSFS_ROOT, h)?;
    if id_of(fd.as_fd())?.is_same(id) {
        Ok(fd)
    } else {
        Err(io::Error::from_raw_os_error(
            rustix::io::Errno::STALE.raw_os_error(),
        ))
    }
}

/// What the spec of a container that joins a namespace the monitor holds
/// names until the monitor starts the runtime: it writes the path of its
/// own descriptor (`path_in`) then.  No runtime can join this path, so a
/// spec that was not written fails instead of joining another namespace.
pub const HELD: &str = "/proc/self/fd/-1";

/// The path with which another process opens the descriptor `raw` of
/// process `pid` (the same user's), for what must outlive the opener: a
/// `pasta` ends when the process of its `--netns` path does.
pub fn path_in(pid: u32, raw: i32) -> String {
    format!("/proc/{pid}/fd/{raw}")
}

/// The number of the descriptor of process `pid` that is the namespace `id`,
/// if it holds one: `/proc/PID/fd/N` names the namespace for as long as that
/// process lives.  Only the descriptors of a namespace of `kind` (their link
/// reads `KIND:[inode]`) are opened.
pub fn fd_of(pid: u32, kind: Kind, id: &NamespaceId) -> Option<i32> {
    let prefix = format!("{}:[", kind.name());
    std::fs::read_dir(format!("/proc/{pid}/fd"))
        .ok()?
        .flatten()
        .filter(|e| {
            std::fs::read_link(e.path())
                .ok()
                .is_some_and(|l| l.to_string_lossy().starts_with(&prefix))
        })
        .find(|e| {
            open_file(&e.path().to_string_lossy())
                .and_then(|fd| id_of(fd.as_fd()))
                .is_ok_and(|found| found.is_same(id))
        })
        .and_then(|e| e.file_name().to_str()?.parse().ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_descriptor_is_named_by_the_process_that_holds_it() {
        assert_eq!(super::path_in(7, 9), "/proc/7/fd/9");
    }

    #[test]
    fn a_descriptor_of_a_namespace_is_found_by_its_identity() {
        use std::os::fd::AsFd;
        let held = open_of("self", Kind::Net).unwrap();
        let id = id_of(held.as_fd()).unwrap();
        let me = std::process::id();
        let n = fd_of(me, Kind::Net, &id).expect("held by this process");
        assert!(n >= 0);
        let found = open_file(&path_in(me, n)).unwrap();
        assert!(id_of(found.as_fd()).unwrap().is_same(&id));
        // not another kind of namespace, not a process without it
        assert_eq!(fd_of(me, Kind::Mnt, &id), None);
        assert_eq!(fd_of(u32::MAX, Kind::Net, &id), None);
    }

    #[test]
    fn the_start_time_is_field_22_whatever_the_name_holds() {
        let stat = "123 (a) b) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 99 20";
        assert_eq!(start_field(stat), Some(99));
        assert_eq!(start_field("1 (x"), None);
        assert_eq!(start_field("1 (x) S 2"), None);
        assert_eq!(start_field("garbage"), None);
        assert!(start_time(std::process::id() as i32).is_some());
        assert_eq!(start_time(i32::MAX), None);
    }

    #[test]
    fn kinds_are_named_as_in_proc_and_parse_back() {
        for k in Kind::ALL {
            assert_eq!(Kind::parse(k.name()), Some(k));
            assert!(std::path::Path::new(&k.file("self")).exists() || k == Kind::Time);
        }
        assert_eq!(Kind::Net.file("12"), "/proc/12/ns/net");
        assert_eq!(Kind::parse("nope"), None);
    }

    fn id(ino: u64, with_handle: bool) -> NamespaceId {
        NamespaceId {
            dev: 4,
            ino,
            handle: with_handle.then(|| Handle {
                handle_type: 241,
                mount_id: 7,
                bytes: ino.to_le_bytes().to_vec(),
            }),
        }
    }

    #[test]
    fn the_same_namespace_has_the_same_handle() {
        let a = id(10, true);
        let mut b = a.clone();
        b.handle.as_mut().unwrap().mount_id = 99;
        assert!(a.is_same(&b));
        assert!(!a.is_same(&id(11, true)));
        // a reused inode number is another namespace when the handle says so
        let mut c = a.clone();
        c.handle.as_mut().unwrap().bytes[0] ^= 1;
        assert!(!a.is_same(&c));
        assert!(!a.is_same(&id(10, false)));
        assert!(id(10, false).is_same(&id(10, false)));
    }

    #[test]
    fn a_namespace_has_one_id_however_it_is_opened() {
        for kind in [Kind::User, Kind::Mnt, Kind::Net] {
            let a = id_of(open_of("self", kind).unwrap().as_fd()).unwrap();
            assert!(a.is_same(&own(kind).unwrap()));
            let pid = std::process::id();
            let b = id_of(open_of(&pid.to_string(), kind).unwrap().as_fd()).unwrap();
            assert!(a.is_same(&b));
        }
        assert!(open_of("self", Kind::Net).is_ok());
        assert!(open_file("/proc/self/ns/nope").is_err());
    }

    #[test]
    fn a_namespace_the_process_is_in_opens_from_its_handle() {
        let me = own(Kind::Net).unwrap();
        if me.handle.is_none() {
            return; // a kernel without handles of namespaces
        }
        let fd = open(&me).unwrap();
        assert!(id_of(fd.as_fd()).unwrap().is_same(&me));
        // a handle that names nothing is refused, and so is no handle
        let mut other = me.clone();
        other
            .handle
            .as_mut()
            .unwrap()
            .bytes
            .iter_mut()
            .for_each(|b| *b ^= 0xff);
        assert!(open(&other).is_err());
        let none = NamespaceId { handle: None, ..me };
        assert_eq!(open(&none).unwrap_err().kind(), io::ErrorKind::NotFound);
    }

    /// A process that left a namespace for a new user namespace of its own
    /// (so with no privilege over the old one, root or not) cannot open the
    /// old one from its handle: `ESTALE`, as for a namespace that is gone.
    /// The namespace it is in now opens.
    #[test]
    fn a_namespace_the_process_is_not_in_does_not_open() {
        velarx_base::testing::in_child(|| {
            let before = own(Kind::Net).unwrap();
            if before.handle.is_none() {
                return; // a kernel without handles of namespaces
            }
            if velarx_sys::ns::unshare(
                rustix::thread::UnshareFlags::NEWUSER | rustix::thread::UnshareFlags::NEWNET,
            )
            .is_err()
            {
                return; // no user namespaces for this user
            }
            let e = open(&before).unwrap_err();
            assert_eq!(
                e.raw_os_error(),
                Some(rustix::io::Errno::STALE.raw_os_error()),
                "{e}"
            );
            let now = own(Kind::Net).unwrap();
            assert!(!now.is_same(&before));
            assert!(id_of(open(&now).unwrap().as_fd()).unwrap().is_same(&now));
        });
    }
}
