// SPDX-License-Identifier: Apache-2.0
//! Directories opened by descriptor, for the copy-up of volumes and the
//! mounts of a container: never through a link that was planted.

use rustix::fs::{self, Mode, OFlags};
use rustix::io::Errno;
use std::io;
use std::os::fd::{BorrowedFd, OwnedFd};

/// Open a directory by path, not following a symbolic link in the last
/// component.
pub fn open_dir(path: &std::path::Path) -> io::Result<OwnedFd> {
    fs::openat(
        fs::CWD,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NOCTTY,
        Mode::empty(),
    )
    .map_err(io::Error::from)
}

/// Open `path`, which is relative to the directory `root`, as if `root` was
/// the root of the file system: absolute links and `..` stay inside.  `None`
/// when it does not exist or is not a directory.
pub fn open_dir_in_root(root: BorrowedFd<'_>, path: &str) -> io::Result<Option<OwnedFd>> {
    open_in_root(
        root,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOCTTY,
    )
}

/// Look up `path` inside `root` as `open_dir_in_root` does, whatever it is
/// (a directory, a file, a socket): a descriptor that only names it
/// (`O_PATH`).  `None` when it does not exist.
pub fn open_path_in_root(root: BorrowedFd<'_>, path: &str) -> io::Result<Option<OwnedFd>> {
    open_in_root(root, path, OFlags::PATH | OFlags::CLOEXEC)
}

fn open_in_root(root: BorrowedFd<'_>, path: &str, flags: OFlags) -> io::Result<Option<OwnedFd>> {
    let rel = path.trim_start_matches('/');
    let rel = if rel.is_empty() { "." } else { rel };
    match velarx_sys::fs::openat2_retry(
        root,
        rel,
        flags,
        Mode::empty(),
        fs::ResolveFlags::IN_ROOT | fs::ResolveFlags::NO_MAGICLINKS,
    ) {
        Ok(fd) => Ok(Some(fd)),
        Err(Errno::NOENT | Errno::NOTDIR) => Ok(None),
        Err(e) => Err(io::Error::from(e)),
    }
}

/// What [`lookup_in_root`] found: a descriptor that only names it (`O_PATH`)
/// and what it is.
pub struct Found {
    pub fd: OwnedFd,
    pub is_dir: bool,
    /// A link (only when the last component was not followed)
    pub is_link: bool,
}

/// `rel` inside the directory `root` (a volume's data directory, or another
/// directory a container may write to), as if `root` was the root of the file
/// system: a link, absolute or not, and `..` cannot lead out of it, and no
/// magic link is followed.  The descriptor is what is mounted afterwards
/// (`open_tree` of it), so a link that is put in the place of a component
/// after this call changes nothing: the source is the inode found here.
/// `want_dir` refuses a file.
pub fn lookup_in_root(root: &std::path::Path, rel: &str, want_dir: bool) -> io::Result<Found> {
    lookup(root, rel, want_dir, true)
}

/// [`lookup_in_root`] that does not follow a link at the end of `rel`: the
/// link is what is found.
pub fn lookup_link_in_root(root: &std::path::Path, rel: &str) -> io::Result<Found> {
    lookup(root, rel, false, false)
}

fn lookup(root: &std::path::Path, rel: &str, want_dir: bool, follow: bool) -> io::Result<Found> {
    let dir =
        open_dir(root).map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", root.display())))?;
    let mut flags = OFlags::PATH | OFlags::CLOEXEC;
    if !follow {
        flags |= OFlags::NOFOLLOW;
    }
    let fd = open_in_root(std::os::fd::AsFd::as_fd(&dir), rel, flags)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "{} has no {rel} (a path inside the data directory of a volume, \
             or of a directory laid out as one, `volumes/NAME/_data`, is \
             looked up inside it: a link in it does not leave it)",
                root.display()
            ),
        )
    })?;
    let kind = fs::FileType::from_raw_mode(fs::fstat(&fd)?.st_mode);
    let is_dir = kind == fs::FileType::Directory;
    if want_dir && !is_dir {
        return Err(io::Error::other(format!(
            "{} of {} is not a directory",
            rel,
            root.display()
        )));
    }
    Ok(Found {
        fd,
        is_dir,
        is_link: kind == fs::FileType::Symlink,
    })
}

/// Make `path`, a place in the bundle where a mount is made, a directory or
/// (`dir` false) a file: what is there that is another kind is removed, and a
/// link there never followed.  A link may be there from an earlier start, made
/// for a link of a volume (`no-dereference`) whose text another container chose.
pub fn mountpoint(path: &std::path::Path, dir: bool) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() && dir => return Ok(()),
        Ok(m) if m.is_dir() => std::fs::remove_dir(path)?,
        Ok(m) if m.file_type().is_file() && !dir => return Ok(()),
        Ok(_) => std::fs::remove_file(path)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    if dir {
        std::fs::create_dir_all(path)
    } else {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map(drop)
    }
}

/// (`mountpoint` removes a link as well: this one is a second line of defence
/// for the callers that detach what is at the path before they make it, and
/// costs one `lstat`.)
///
/// Remove a link at `path` (never what it names): where a mount is to be made
/// and an earlier start left a link.  Anything else is left.
pub fn remove_link(path: &std::path::Path) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => std::fs::remove_file(path),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// The directory `path` as a descriptor that names it (`O_PATH`), when it is
/// still the directory that was meant: the last name is not followed (a link
/// put there is refused) and, when `identity` is given, the inode is the one
/// recorded.  The device number of the recording is not compared: it is not
/// stable (a loop or device-mapper minor depends on the order of the
/// activation, and btrfs, NFS, overlay and FUSE number their mounts at each
/// mount), the inode of a directory of a file system is.  The path of a
/// `--rootfs` is made real when the container is made; a directory that was
/// removed and replaced by a link (to `/etc`, say) or by another directory is
/// not the root file system of the container.
pub fn open_same_dir(path: &std::path::Path, identity: Option<(u64, u64)>) -> io::Result<OwnedFd> {
    open_same_dir_with(path, identity, None)
}

/// [`open_same_dir`] that also compares the file system (`stable`, when it was
/// recorded and one can be told now): the inode of the root of a file system
/// is the same in every file system of its kind (2 for ext4, 128 for xfs, 256
/// for btrfs, 1 for tmpfs), so the inode alone takes a file system mounted in
/// its place for the directory.
pub fn open_same_dir_with(
    path: &std::path::Path,
    identity: Option<(u64, u64)>,
    stable: Option<&StableId>,
) -> io::Result<OwnedFd> {
    let fd = fs::openat2(
        fs::CWD,
        path,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        fs::ResolveFlags::NO_MAGICLINKS,
    )
    .map_err(|e| match e {
        // (a link, or a file, where the directory was)
        Errno::NOTDIR | Errno::LOOP => io::Error::other(format!(
            "{} is not the directory the container was made with (it was replaced by a link or a file); make the container again to use it",
            path.display()
        )),
        e => io::Error::new(
            io::Error::from(e).kind(),
            format!("{}: {e}", path.display()),
        ),
    })?;
    if let Some(want) = identity {
        let st = fs::fstat(&fd)?;
        if st.st_ino as u64 != want.1 {
            return Err(io::Error::other(format!(
                "{} is not the directory the container was made with (it was replaced by another one); make the container again to use it",
                path.display()
            )));
        }
    }
    if let Some(saved) = stable {
        if let Err(why) = saved.same_as(&StableId::of(&fd)) {
            return Err(io::Error::other(format!(
                "{} is not the directory the container was made with ({why}); make the container again to use it",
                path.display()
            )));
        }
    }
    Ok(fd)
}

/// What tells the file system of a directory from another when its device
/// number does not (that changes with the activation of a loop or a
/// device-mapper device and, for btrfs, NFS, overlay and FUSE, with each
/// mount): the UUID of the file system (`FS_IOC_GETFSUUID`), and for btrfs,
/// which has none to give that way, its `f_fsid` (one for each subvolume).
/// The `f_fsid` of other file systems is not used: xfs makes it of the device
/// number, and an overlay has the one of its upper file system.  Each is kept
/// as the number the kernel gave and each is compared when both sides have it
/// (the UUID first): what is not told is not compared, so that a kernel that
/// tells more later, or a file system that cannot be asked at one time, does not
/// make a container refuse its directory.  A tmpfs has a new UUID at each mount: a
/// `--rootfs` on one is another directory after a remount, and is refused.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StableId {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lenient"
    )]
    pub uuid: Option<[u8; 16]>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lenient"
    )]
    pub fsid: Option<[i32; 2]>,
}

/// A field that is what it should be, else none (a record written as text by
/// an earlier version has none, and loads).
fn lenient<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    use serde::Deserialize;
    let v = Option::<serde_json::Value>::deserialize(d)?;
    Ok(v.and_then(|v| serde_json::from_value(v).ok()))
}

/// `struct fsuuid` of `FS_IOC_GETFSUUID`.
#[repr(C)]
struct FsUuid {
    len: u8,
    uuid: [u8; 16],
}

/// `_IOR(0x15, 0, struct fsuuid)`.
const FS_IOC_GETFSUUID: libc::c_ulong = 0x8011_1500;

/// `BTRFS_SUPER_MAGIC`.
const BTRFS_SUPER_MAGIC: i64 = 0x9123_683e;

impl StableId {
    /// The id of the file system of the directory open as `fd`.
    pub fn of(fd: &OwnedFd) -> Self {
        let uuid = || -> Option<[u8; 16]> {
            // (a descriptor to ask with: an `O_PATH` one cannot)
            let dir = fs::openat(
                fd,
                ".",
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .ok()?;
            let mut arg = FsUuid {
                len: 0,
                uuid: [0; 16],
            };
            velarx_sys::ioctl::fill_arg(std::os::fd::AsFd::as_fd(&dir), FS_IOC_GETFSUUID, &mut arg)
                .ok()?;
            (arg.len == 16).then_some(arg.uuid)
        };
        let (fs_type, fsid) = velarx_sys::fs::statfs_ids(std::os::fd::AsFd::as_fd(fd))
            .map(|(t, id)| (t, Some(id)))
            .unwrap_or((0, None));
        Self::from_parts(uuid(), fs_type, fsid)
    }

    /// The id from what the kernel said: the UUID if there is one (not zero),
    /// else, for btrfs only, the `f_fsid`.
    pub fn from_parts(uuid: Option<[u8; 16]>, fs_type: i64, fsid: Option<[i32; 2]>) -> Self {
        let uuid = uuid.filter(|u| u.iter().any(|b| *b != 0));
        let fsid = match (&uuid, fs_type) {
            (None, BTRFS_SUPER_MAGIC) => fsid.filter(|id| *id != [0, 0]),
            _ => None,
        };
        StableId { uuid, fsid }
    }

    /// Whether `now` is the file system that was recorded in `self`: the UUIDs
    /// when both have one, else the `f_fsid` when both have one; what is not
    /// known on either side matches.
    pub fn same_as(&self, now: &StableId) -> Result<(), &'static str> {
        const WHY: &str = "it is on another file system, or the same one mounted again where each mount is a new one, as a tmpfs";
        match (&self.uuid, &now.uuid, &self.fsid, &now.fsid) {
            (Some(a), Some(b), _, _) if a != b => Err(WHY),
            (Some(_), Some(_), _, _) => Ok(()),
            (_, _, Some(a), Some(b)) if a != b => Err(WHY),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    /// A volume with `a/b/file`, `outside` next to it (the host) and links.
    fn volume() -> (tempfile::TempDir, std::path::PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("volume");
        std::fs::create_dir_all(root.join("a/b")).unwrap();
        std::fs::write(root.join("a/b/file"), "inside").unwrap();
        std::fs::create_dir_all(d.path().join("outside")).unwrap();
        std::fs::write(d.path().join("outside/secret"), "host").unwrap();
        (d, root)
    }

    /// What the descriptor found says: its text, or the error.
    fn read(root: &std::path::Path, rel: &str) -> Result<String, String> {
        let f = lookup_in_root(root, rel, false).map_err(|e| e.to_string())?;
        std::fs::read_to_string(velarx_sys::fd::proc_path(&f.fd)).map_err(|e| e.to_string())
    }

    #[test]
    fn a_path_of_the_volume_is_found() {
        let (_d, root) = volume();
        assert_eq!(read(&root, "a/b/file").unwrap(), "inside");
        assert!(lookup_in_root(&root, "a/b", true).unwrap().is_dir);
        assert!(!lookup_in_root(&root, "a/b/file", false).unwrap().is_dir);
        assert!(lookup_in_root(&root, "/a/./b", true).unwrap().is_dir);
    }

    #[test]
    fn a_link_to_a_place_of_the_volume_is_followed_inside_it() {
        let (_d, root) = volume();
        symlink("b/file", root.join("a/rel")).unwrap();
        symlink("/a/b/file", root.join("abs")).unwrap();
        symlink("../a", root.join("a/up")).unwrap();
        assert_eq!(read(&root, "a/rel").unwrap(), "inside");
        // (an absolute link is the volume's root, not the host's)
        assert_eq!(read(&root, "abs").unwrap(), "inside");
        assert_eq!(read(&root, "a/up/b/file").unwrap(), "inside");
    }

    #[test]
    fn a_link_that_goes_out_of_the_volume_finds_nothing_of_the_host() {
        let (d, root) = volume();
        let host = d.path().join("outside");
        // swapped in the place of a component, as another container may
        symlink(&host, root.join("a/swapped")).unwrap();
        symlink(host.join("secret"), root.join("a/file-swapped")).unwrap();
        symlink("../../outside", root.join("a/relative")).unwrap();
        symlink("/etc/passwd", root.join("passwd")).unwrap();
        for rel in [
            "a/swapped/secret",
            "a/file-swapped",
            "a/relative/secret",
            "passwd",
        ] {
            let e = read(&root, rel).unwrap_err();
            assert!(e.contains("has no"), "{rel}: {e}");
        }
        // `..` stops at the root of the volume
        assert!(read(&root, "../outside/secret")
            .unwrap_err()
            .contains("has no"));
        assert!(read(&root, "a/../../outside/secret")
            .unwrap_err()
            .contains("has no"));
    }

    #[test]
    fn a_link_that_goes_out_finds_what_the_volume_has_in_that_place() {
        let (d, root) = volume();
        // the volume's /outside is not the host's: the link has the host's
        // path, and the volume has the same in it
        let host = d.path().join("outside");
        let same = root.join(host.strip_prefix("/").unwrap());
        std::fs::create_dir_all(&same).unwrap();
        std::fs::write(same.join("secret"), "the volume's").unwrap();
        symlink(&host, root.join("a/swapped")).unwrap();
        assert_eq!(read(&root, "a/swapped/secret").unwrap(), "the volume's");
    }

    #[test]
    fn a_magic_link_is_not_followed() {
        let (_d, root) = volume();
        symlink("/proc/self/root", root.join("a/magic")).unwrap();
        symlink("/proc/self/fd/0", root.join("a/fd")).unwrap();
        for rel in ["a/magic", "a/magic/etc", "a/fd"] {
            assert!(lookup_in_root(&root, rel, false).is_err(), "{rel}");
        }
        // (the descriptor of a file in /proc is not found through the volume
        // either: the link is read in it, where /proc has nothing)
        assert!(lookup_in_root(&root, "proc/self/root", false).is_err());
    }

    #[test]
    fn what_is_not_there_or_not_of_the_type_is_refused() {
        let (_d, root) = volume();
        let e = lookup_in_root(&root, "a/none", false).err().unwrap();
        assert!(e.to_string().contains("has no a/none"), "{e}");
        let e = lookup_in_root(&root, "a/b/file", true).err().unwrap();
        assert!(e.to_string().contains("not a directory"), "{e}");
        // (a file is not a directory to look in)
        assert!(lookup_in_root(&root, "a/b/file/x", false).is_err());
        let e = lookup_in_root(&root.join("missing"), "a", false)
            .err()
            .unwrap();
        assert!(e.to_string().contains("missing"), "{e}");
    }

    #[test]
    fn a_root_that_is_a_link_is_not_followed() {
        let (d, root) = volume();
        symlink(&root, d.path().join("link")).unwrap();
        assert!(lookup_in_root(&d.path().join("link"), "a", false).is_err());
    }

    #[test]
    fn a_mountpoint_is_never_made_through_a_link_left_by_an_earlier_start() {
        use std::os::unix::fs::FileTypeExt;
        let d = tempfile::tempdir().unwrap();
        let outside = d.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        let fifo = d.path().join("fifo");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        let target = d.path().join("pin");
        // a link to a host file that is not there, to a fifo, to a directory
        for (to, dir) in [
            (outside.join("new"), false),
            (fifo.clone(), false),
            (outside.clone(), true),
        ] {
            let _ = std::fs::remove_file(&target);
            symlink(&to, &target).unwrap();
            mountpoint(&target, dir).unwrap();
            let m = std::fs::symlink_metadata(&target).unwrap();
            assert!(!m.file_type().is_symlink());
            assert_eq!(m.is_dir(), dir);
            assert!(!outside.join("new").exists());
            assert!(std::fs::symlink_metadata(&fifo)
                .unwrap()
                .file_type()
                .is_fifo());
            if dir {
                std::fs::remove_dir(&target).unwrap();
            }
        }
        // a directory where a file is wanted, and the reverse
        mountpoint(&target, false).unwrap();
        mountpoint(&target, true).unwrap();
        assert!(target.is_dir());
        mountpoint(&target, false).unwrap();
        assert!(target.is_file());
    }

    #[test]
    fn the_file_system_of_the_directory_is_told_and_compared() {
        let d = tempfile::tempdir().unwrap();
        let fd = open_same_dir(d.path(), None).unwrap();
        let now = StableId::of(&fd);
        // (the same file system: the same id, as the directory is opened again)
        assert_eq!(now, StableId::of(&open_same_dir(d.path(), None).unwrap()));
        // an id that was recorded and is not the one now: refused, said
        let saved = StableId {
            uuid: Some([7; 16]),
            fsid: None,
        };
        if now.uuid.is_some() {
            let e = open_same_dir_with(d.path(), None, Some(&saved))
                .unwrap_err()
                .to_string();
            assert!(
                e.contains("another file system") && e.contains("make the container again"),
                "{e}"
            );
        }
        open_same_dir_with(d.path(), None, Some(&now)).unwrap();
        // not recorded (a container of before), or not told: not compared
        open_same_dir_with(d.path(), None, Some(&StableId::default())).unwrap();
    }

    #[test]
    fn what_is_compared_is_what_both_sides_know() {
        let id = |uuid: Option<u8>, fsid: Option<i32>| StableId {
            uuid: uuid.map(|b| [b; 16]),
            fsid: fsid.map(|f| [f, f]),
        };
        // a UUID that both have decides
        assert!(id(Some(1), None).same_as(&id(Some(1), None)).is_ok());
        assert!(id(Some(1), None).same_as(&id(Some(2), None)).is_err());
        // the UUID that appears later (the kernel learned the ioctl for this
        // file system): the recorded f_fsid is compared, not a UUID it never had
        assert!(id(None, Some(5)).same_as(&id(Some(9), Some(5))).is_ok());
        assert!(id(None, Some(5)).same_as(&id(Some(9), Some(6))).is_err());
        // the ioctl that was there and is not (or cannot be asked now): nothing
        // to compare it with, as a recorded f_fsid that is not there now
        assert!(id(Some(1), None).same_as(&id(None, Some(5))).is_ok());
        assert!(id(Some(1), Some(5)).same_as(&id(None, Some(5))).is_ok());
        assert!(id(Some(1), Some(5)).same_as(&id(None, Some(6))).is_err());
        // only the f_fsid, on both sides
        assert!(id(None, Some(5)).same_as(&id(None, Some(5))).is_ok());
        assert!(id(None, Some(5)).same_as(&id(None, Some(6))).is_err());
        // nothing known: matches
        assert!(StableId::default().same_as(&id(Some(1), Some(2))).is_ok());
    }

    #[test]
    fn the_f_fsid_is_used_for_btrfs_alone_and_only_without_a_uuid() {
        let fsid = Some([0x1111, 0x2222]);
        let btrfs = StableId::from_parts(None, BTRFS_SUPER_MAGIC, fsid);
        assert_eq!(btrfs.fsid, fsid);
        // (xfs makes it of the device number, an overlay has the one of its
        // upper file system: not a name of the directory)
        for other in [
            0x5846_5342i64, /* xfs */
            0x794c_7630,    /* overlay */
            0xef53,         /* ext4 */
        ] {
            assert_eq!(
                StableId::from_parts(None, other, fsid),
                StableId::default(),
                "{other:x}"
            );
        }
        // a UUID is there: it is the id
        let with = StableId::from_parts(Some([3; 16]), BTRFS_SUPER_MAGIC, fsid);
        assert_eq!((with.uuid, with.fsid), (Some([3; 16]), None));
        // (a UUID of zeroes is none)
        assert_eq!(
            StableId::from_parts(Some([0; 16]), 0xef53, None),
            StableId::default()
        );
    }

    #[test]
    fn a_record_of_an_earlier_version_loads() {
        // (the ids were text: they are none, and nothing else is lost)
        let old: StableId = serde_json::from_str(r#"{"fsid":"uuid:0123abcd"}"#).unwrap();
        assert_eq!(old, StableId::default());
        let new = StableId {
            uuid: Some([1; 16]),
            fsid: Some([2, 3]),
        };
        let text = serde_json::to_string(&new).unwrap();
        assert_eq!(serde_json::from_str::<StableId>(&text).unwrap(), new);
    }

    #[test]
    fn a_directory_replaced_by_a_link_or_another_directory_is_refused() {
        use std::os::unix::fs::MetadataExt;
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let m = std::fs::metadata(&root).unwrap();
        let id = Some((m.dev(), m.ino()));
        open_same_dir(&root, id).unwrap();
        // the device number changed (another minor, a new mount of a file
        // system that numbers them at each mount) and the directory is the same
        open_same_dir(&root, id.map(|(dev, ino)| (dev + 1, ino))).unwrap();
        // replaced by a link to a directory of the host
        std::fs::remove_dir(&root).unwrap();
        symlink(d.path(), &root).unwrap();
        let e = open_same_dir(&root, id).unwrap_err().to_string();
        assert!(
            e.contains("replaced") && e.contains("make the container again"),
            "{e}"
        );
        assert!(open_same_dir(&root, None).is_err());
        // replaced by another directory
        std::fs::remove_file(&root).unwrap();
        std::fs::create_dir(&root).unwrap();
        let other = std::fs::metadata(&root).unwrap();
        if (other.dev(), other.ino()) != (m.dev(), m.ino()) {
            let e = open_same_dir(&root, id).unwrap_err().to_string();
            assert!(e.contains("replaced"), "{e}");
        }
    }
}
