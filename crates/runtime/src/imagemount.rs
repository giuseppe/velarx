// SPDX-License-Identifier: Apache-2.0
//! The kernel mounts of a composefs image, as detached mounts: the EROFS
//! file systems of the layers, the data-only directories of the store, and
//! the overlay over them (read only for an image mount, with the upper layer
//! of the container for a root file system).  A caller attaches the result
//! where it wants it.
//!
//! Two callers use the same code: the storage driver of the engine, which
//! mounts the EROFS images of a root engine's containers and hands the
//! overlay to the monitor as a mount descriptor, and the image server, for
//! the overlay over the layers it serves by FUSE.

use crate::container::IdMapping;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use velarx_fuse::erofs_tree::Stubs;

fn io_err(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

/// A system call of a mount that failed, with the error the kernel gave
/// ([`errno`] finds it again).
#[derive(Debug)]
struct Failed {
    what: &'static str,
    errno: rustix::io::Errno,
}

impl std::fmt::Display for Failed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} failed: {}", self.what, self.errno)
    }
}

impl std::error::Error for Failed {}

fn failed(what: &'static str, errno: rustix::io::Errno) -> io::Error {
    io::Error::new(io::Error::from(errno).kind(), Failed { what, errno })
}

/// The error the kernel gave to the call of the mount that `e` says failed
/// ([`mount_erofs`], [`erofs_of_file`]).
fn errno(e: &io::Error) -> Option<rustix::io::Errno> {
    e.get_ref()?.downcast_ref::<Failed>().map(|f| f.errno)
}

/// The error the kernel gave to the call of a mount, or to the opening of
/// what it is made of ([`velarx_fuse::composefs::open_layer_image`] too),
/// that failed with `e`.
fn kernel_errno(e: &io::Error) -> Option<rustix::io::Errno> {
    e.raw_os_error()
        .map(rustix::io::Errno::from_raw_os_error)
        .or_else(|| errno(e))
        .or_else(|| velarx_fuse::composefs::open_errno(e))
}

/// Whether `e` (`kernel_errno`) is the process having no more descriptors
/// (`EMFILE`: its limit of open files).
pub fn out_of_descriptors(e: &io::Error) -> bool {
    kernel_errno(e) == Some(rustix::io::Errno::MFILE)
}

/// Whether `e` (`kernel_errno`) is the system having no more open files
/// (`ENFILE`: `fs.file-max`) or no memory for one: nothing about the image.
pub fn out_of_system_files(e: &io::Error) -> bool {
    matches!(
        kernel_errno(e),
        Some(rustix::io::Errno::NFILE | rustix::io::Errno::NOMEM)
    )
}

/// Whether `e`, the failure of [`mount_erofs`] or [`erofs_of_file`], is the
/// kernel's refusal of an open file as the source of an EROFS: a file system
/// the kernel cannot read the image through is `EINVAL` or `ENODEV`, a
/// stacked one (an overlay, a file-backed EROFS) is `ENOTBLK`.  Any other
/// failure (no memory, no descriptor, no privilege) says nothing of it.
pub fn refuses_a_file(e: &io::Error) -> bool {
    use rustix::io::Errno;
    errno(e).is_some_and(|n| matches!(n, Errno::NOTBLK | Errno::INVAL | Errno::NODEV))
}

/// What a kernel mount is made of: the EROFS images of the layers, each
/// mounted, the top one first, and the directories of the files of the
/// store, the data-only layers, each as a detached mount of its own; for a
/// container with a user namespace, with its mapping on all.
pub struct Parts {
    pub metas: Vec<OwnedFd>,
    pub files: Vec<OwnedFd>,
}

impl Parts {
    /// The mounts of the images `metas` (the top layer first) and the open
    /// directories `data` of the objects.
    pub fn new(metas: Vec<OwnedFd>, data: Vec<OwnedFd>) -> io::Result<Self> {
        let files = data
            .iter()
            .map(|d| clone_fd(d.as_fd()))
            .collect::<io::Result<_>>()?;
        Ok(Self { metas, files })
    }

    /// The mapping `t` on every image and every directory of objects: the
    /// owners of the files are ids of the container.
    pub fn idmapped(&mut self, t: &velarx_fuse::IdTranslate) -> io::Result<()> {
        let userns = holder_userns(t)?;
        for (what, mount) in self
            .metas
            .iter()
            .map(|m| ("the image", m))
            .chain(self.files.iter().map(|f| ("the files", f)))
        {
            crate::userns::idmap_mount(mount.as_fd(), userns.as_fd())
                .map_err(|e| io_err(format!("idmapping {what}: {e}")))?;
        }
        Ok(())
    }
}

/// The user namespace that holds the container's id mapping, for
/// `MOUNT_ATTR_IDMAP` (the container's own does not exist before its
/// runtime makes it).
pub fn holder_userns(t: &velarx_fuse::IdTranslate) -> io::Result<OwnedFd> {
    let tuples = |maps: &[IdMapping]| -> Vec<(u32, u32, u32)> {
        maps.iter()
            .map(|m| (m.container_id, m.host_id, m.size))
            .collect()
    };
    crate::userns::create_userns_for_idmap(&tuples(&t.uid), &tuples(&t.gid))
}

/// The EROFS image `image`, mounted read only and detached; with `share`
/// the mounts of the same image share one superblock (`erofs_of_file`).
pub fn mount_erofs(image: &std::fs::File, share: bool) -> io::Result<OwnedFd> {
    use rustix::mount::{fsmount, FsMountFlags, MountAttrFlags};
    let erofs = erofs_of_file(image, share)?;
    fsmount(
        erofs.as_fd(),
        FsMountFlags::FSMOUNT_CLOEXEC,
        MountAttrFlags::MOUNT_ATTR_RDONLY,
    )
    .map_err(|e| failed("fsmount(erofs)", e))
}

/// The EROFS file system of the open image `image`, not yet mounted.  The
/// kernel opens the file by the path of its descriptor and keeps its own
/// open file, not ours: the lock the image holds
/// ([`velarx_fuse::composefs::open_layer_image`]) is not held by the mount,
/// and whoever must keep the layer in use holds it ([`lease`]).  The file
/// system may refuse the call ([`refuses_a_file`]).  With `share` (the
/// feature `erofs-superblock-share`; a kernel without it refuses the
/// option) the mounts of the same image with the same options are one
/// superblock.
pub fn erofs_of_file(image: &std::fs::File, share: bool) -> io::Result<std::os::fd::OwnedFd> {
    use rustix::mount::{
        fsconfig_create, fsconfig_set_flag, fsconfig_set_string, fsopen, FsOpenFlags,
    };
    let erofs =
        fsopen("erofs", FsOpenFlags::FSOPEN_CLOEXEC).map_err(|e| failed("fsopen(erofs)", e))?;
    fsconfig_set_string(
        erofs.as_fd(),
        "source",
        velarx_sys::fd::proc_str(&image.as_fd()),
    )
    .map_err(|e| failed("fsconfig(source)", e))?;
    if share {
        fsconfig_set_flag(erofs.as_fd(), "superblock_share")
            .map_err(|e| failed("fsconfig(superblock_share)", e))?;
    }
    fsconfig_create(erofs.as_fd()).map_err(|e| failed("fsconfig_create(erofs)", e))?;
    Ok(erofs)
}

/// One descriptor that keeps the shared locks of the open `images` for as
/// long as it is open: the files wait in a socket nobody reads, which keeps
/// the open files, and so their locks, however many the layers are.
pub fn lease(images: &[std::fs::File]) -> io::Result<OwnedFd> {
    let (keep, hold) = std::os::unix::net::UnixStream::pair()?;
    for chunk in images.chunks(velarx_sys::scm::MAX_PER_MESSAGE) {
        let fds: Vec<_> = chunk.iter().map(AsFd::as_fd).collect();
        velarx_sys::scm::send(&hold, b"+", &fds)?;
    }
    Ok(keep.into())
}

/// The options of an overlay whose layers are stubs that redirect to
/// its data-only layers, which it checks with `verity` (off, on or
/// require): as root `metacopy=on` and `redirect_dir=on` make it follow
/// the stubs; with `userxattr` (a user namespace, which refuses those
/// two) it follows them without.
pub fn stub_options(verity: &str, userxattr: bool, followdata: bool) -> Vec<(&'static str, &str)> {
    let root = [("metacopy", "on"), ("redirect_dir", "on")];
    let mut options = if userxattr { Vec::new() } else { root.to_vec() };
    if userxattr && followdata {
        options.push(FOLLOWDATA);
    }
    options.push(("verity", verity));
    options
}

/// The option that makes the overlay of a user namespace follow the
/// redirect of a stub into a data-only layer from any lower layer (a
/// stock kernel does from the lowest only).
pub const FOLLOWDATA: (&str, &str) = ("redirect_dir", "followdata");

/// Whether the overlay of a user namespace needs `FOLLOWDATA`: it has a
/// data-only layer and several layers of stubs above it, which it
/// follows in every layer (`Stubs::Every`; with `Stubs::Lowest` the
/// layers above have no stubs).
pub fn needs_followdata(userxattr: bool, stubs: Stubs, lowers: usize, datas: usize) -> bool {
    userxattr && stubs == Stubs::Every && lowers > 1 && datas > 0
}

/// The error of an option the kernel refused: `FOLLOWDATA` is named,
/// with the reason, as it is the one a kernel may not know; that error
/// is `Unsupported` (the probe of the stubs takes it as the kernel's
/// answer).
pub fn option_error(key: &str, value: &str, e: rustix::io::Errno) -> io::Error {
    if (key, value) == FOLLOWDATA && e == rustix::io::Errno::INVAL {
        return io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "this image needs the overlay mount option {key}={value} (its layers are \
                 stubs that redirect into the data-only layer, which the overlay of a user \
                 namespace follows from the lowest layer only without it), which this \
                 kernel does not have: {e}"
            ),
        );
    }
    io_err(format!("fsconfig({key}) failed: {e}"))
}

/// A read-only overlay, detached: `lowers` the top one first, stubs that
/// redirect to the data-only layers `datas` (`stub_options`); with the
/// SELinux context `label`.
pub fn readonly_overlay(
    lowers: &[Layer<'_>],
    datas: &[Layer<'_>],
    verity: &str,
    userxattr: bool,
    stubs: Stubs,
    label: Option<&str>,
) -> io::Result<std::os::fd::OwnedFd> {
    use rustix::mount::{
        fsconfig_create, fsconfig_set_flag, fsconfig_set_string, fsmount, fsopen, FsMountFlags,
        FsOpenFlags, MountAttrFlags,
    };
    let mut stack = Stack::default();
    let layers = stack.layers(lowers, datas);
    stack.run(|_| {
        let fail = |what: &str, e: rustix::io::Errno| io_err(format!("{what} failed: {e}"));
        let fs = fsopen("overlay", FsOpenFlags::FSOPEN_CLOEXEC)
            .map_err(|e| fail("fsopen(overlay)", e))?;
        set_layers(fs.as_fd(), &layers)?;
        for (key, value) in stub_options(
            verity,
            userxattr,
            needs_followdata(userxattr, stubs, lowers.len(), datas.len()),
        ) {
            fsconfig_set_string(fs.as_fd(), key, value).map_err(|e| option_error(key, value, e))?;
        }
        if userxattr {
            fsconfig_set_flag(fs.as_fd(), "userxattr")
                .map_err(|e| fail("fsconfig(userxattr)", e))?;
        }
        if let Some(label) = label {
            fsconfig_set_string(fs.as_fd(), "context", label)
                .map_err(|e| fail("fsconfig(context)", e))?;
        }
        fsconfig_set_flag(fs.as_fd(), "ro").map_err(|e| fail("fsconfig(ro)", e))?;
        fsconfig_create(fs.as_fd()).map_err(|e| fail("fsconfig_create(overlay)", e))?;
        fsmount(
            fs.as_fd(),
            FsMountFlags::FSMOUNT_CLOEXEC,
            MountAttrFlags::MOUNT_ATTR_RDONLY | MountAttrFlags::MOUNT_ATTR_NODEV,
        )
        .map_err(|e| fail("fsmount(overlay)", e))
    })
}

/// The flags of the overlay of the root file system.
pub fn overlay_flags(userxattr: bool, volatile: bool) -> Vec<&'static str> {
    [(userxattr, "userxattr"), (volatile, "volatile")]
        .into_iter()
        .filter_map(|(on, flag)| on.then_some(flag))
        .collect()
}

/// podman's `/etc/mtab` in a root file system whose image has none: a
/// link to `/proc/mounts`, which `mount` in the container reads, owned
/// as `/etc` is.  A root without `/etc` is left as it is.
pub fn mtab_link(root: std::os::fd::BorrowedFd<'_>) -> rustix::io::Result<()> {
    use rustix::fs::{AtFlags, Gid, Mode, OFlags, ResolveFlags, Uid};
    let etc = match velarx_sys::fs::openat2_retry(
        root,
        "etc",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::IN_ROOT,
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT | rustix::io::Errno::NOTDIR) => return Ok(()),
        Err(e) => return Err(e),
    };
    match rustix::fs::symlinkat("/proc/mounts", &etc, "mtab") {
        Err(rustix::io::Errno::EXIST) => return Ok(()),
        r => r?,
    }
    let st = rustix::fs::fstat(&etc)?;
    let (uid, gid) = (Uid::from_raw(st.st_uid), Gid::from_raw(st.st_gid));
    match rustix::fs::chownat(
        &etc,
        "mtab",
        Some(uid),
        Some(gid),
        AtFlags::SYMLINK_NOFOLLOW,
    ) {
        // (a link of the user that may not give it away is the user's)
        Err(rustix::io::Errno::PERM) => Ok(()),
        r => r,
    }
}

/// The overlay of a container at its root file system: `lowers` the top one
/// first, with its upper layer; with `verity` (`stub_options`) the lower
/// layers are stubs that redirect to the data-only layers `datas`, else
/// plain directories.  With `volatile` the kernel does not sync the upper
/// layer: the container is thrown away.
pub struct RootOverlay<'a> {
    pub lowers: &'a [Layer<'a>],
    pub datas: &'a [Layer<'a>],
    pub dirs: Dirs<'a>,
    pub verity: Option<&'a str>,
    pub userxattr: bool,
    pub volatile: bool,
    pub stubs: Stubs,
    /// The SELinux context of every file of the overlay.
    pub label: Option<&'a str>,
}

/// The upper and the work directory of a [`RootOverlay`].
pub enum Dirs<'a> {
    /// The directories at these paths, made if they are not there.
    Paths { upper: &'a Path, work: &'a Path },
    /// The directories `upper` and `work` of a directory somebody else
    /// owns, made if they are not there: they are looked up beneath the
    /// descriptor (no link is followed and none is a mount point), never by
    /// a path.
    Beneath(BorrowedFd<'a>),
}

/// A directory of an overlay: the directory `sub` of the detached mount
/// `mount` (empty: its root).  An overlay uses the mount up: it is attached
/// in the namespace of `Stack::run` and goes with it, and only a mount of
/// the caller's namespace could be copied instead (before Linux 6.15).
pub struct Layer<'a> {
    pub mount: BorrowedFd<'a>,
    pub sub: String,
}

impl<'a> Layer<'a> {
    /// The root of the detached mount `mount`.
    pub fn root(mount: BorrowedFd<'a>) -> Self {
        Self {
            mount,
            sub: String::new(),
        }
    }
}

/// A detached mount of the directory open as `dir`: how a directory of
/// this namespace joins an overlay.
pub fn clone_fd(dir: BorrowedFd<'_>) -> io::Result<OwnedFd> {
    use rustix::mount::{open_tree, OpenTreeFlags};
    open_tree(
        dir,
        "",
        OpenTreeFlags::OPEN_TREE_CLONE
            | OpenTreeFlags::OPEN_TREE_CLOEXEC
            | OpenTreeFlags::AT_EMPTY_PATH,
    )
    .map_err(|e| failed("open_tree", e))
}

/// `clone_fd` of the directory `path`.
pub fn clone_dir(path: &Path) -> io::Result<OwnedFd> {
    use rustix::fs::{open, Mode, OFlags};
    let dir = open(
        path,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| io_err(format!("open {} failed: {e}", path.display())))?;
    clone_fd(dir.as_fd())
}

/// The detached mounts an overlay is made over, each with the name of its
/// directory in the mount namespace the overlay is made in ([`Stack::run`]).
///
/// The kernel takes the directories of an overlay only as names of mounts of
/// the namespace of the caller: a detached mount is not one (before Linux
/// 6.15), and a descriptor is a name only from Linux 6.13.  So the mounts are
/// attached, each as a short name, in a namespace that goes away with the
/// thread that made the overlay; the overlay keeps its own copies of them.
#[derive(Default)]
pub(crate) struct Stack<'a> {
    /// The mounts of the layers, each with its name.
    mounts: Vec<(BorrowedFd<'a>, String)>,
    /// The upper and the work directory.
    writable: Option<(Writable, Writable)>,
}

/// The upper or the work directory of an overlay of a [`Stack`].
pub(crate) enum Writable {
    /// A directory of the host, opened in the namespace of the stack.
    Path(PathBuf),
    /// A directory inside the directory (the data directory of a volume),
    /// made if it is not there and looked up in the namespace of the stack
    /// as if that was the root of the file system.
    InRoot(PathBuf, String),
    /// The directory `name` of the mount of the stack that is called
    /// `mount`, which is there already: looked up beneath it.
    Beneath { mount: String, name: &'static str },
}

impl<'a> Stack<'a> {
    /// The name of `layer`: its mount's (attached under its place, the
    /// first time) and its directory in it.
    pub(crate) fn layer(&mut self, layer: &Layer<'a>) -> String {
        use std::os::fd::AsRawFd;
        let given = layer.mount.as_raw_fd();
        let at = match self.mounts.iter().position(|(m, _)| m.as_raw_fd() == given) {
            Some(n) => n,
            None => {
                self.mounts
                    .push((layer.mount, self.mounts.len().to_string()));
                self.mounts.len() - 1
            }
        };
        let name = &self.mounts[at].1;
        match layer.sub.is_empty() {
            true => name.clone(),
            false => format!("{name}/{}", layer.sub),
        }
    }

    /// The names of the layers, the lower ones and then the data-only ones,
    /// with the key each is given by.
    fn layers(&mut self, lowers: &[Layer<'a>], datas: &[Layer<'a>]) -> Vec<(&'static str, String)> {
        lowers
            .iter()
            .map(|l| ("lowerdir+", l))
            .chain(datas.iter().map(|l| ("datadir+", l)))
            .map(|(key, l)| (key, self.layer(l)))
            .collect()
    }

    /// The upper and the work directory of the overlay, which `build` of
    /// [`Stack::run`] gets by their names.
    pub(crate) fn writable(&mut self, upper: &Path, work: &Path) {
        self.writable = Some((Writable::Path(upper.into()), Writable::Path(work.into())));
    }

    /// The upper and the work directory of the overlay are the directories
    /// `upper` and `work` of `dir`, which is attached with the layers.
    pub(crate) fn writable_beneath(&mut self, dir: &Layer<'a>) {
        let mount = self.layer(dir);
        self.writable = Some((
            Writable::Beneath {
                mount: mount.clone(),
                name: "upper",
            },
            Writable::Beneath {
                mount,
                name: "work",
            },
        ));
    }

    /// [`Stack::writable`] for directories that may be inside a volume.
    pub(crate) fn writable_dirs(&mut self, upper: Writable, work: Writable) {
        self.writable = Some((upper, work));
    }

    /// `build` in a mount namespace made for it, where the mounts are
    /// attached under their names, which are relative to the directory the
    /// namespace has as its root.  The namespace is the thread's own, and
    /// it is gone with the thread.
    ///
    /// `build` gets `upperdir` and `workdir` with their names: the
    /// directories are opened in the namespace and named
    /// `/proc/self/fd/N`, whatever their paths are (a string is at most
    /// 256 bytes, and the kernel reads a backslash as an escape).
    pub(crate) fn run<R: Send>(
        self,
        build: impl FnOnce(&[(&str, String)]) -> io::Result<R> + Send,
    ) -> io::Result<R> {
        use rustix::mount::{
            fsconfig_create, fsmount, fsopen, mount_change, move_mount, FsMountFlags, FsOpenFlags,
            MountAttrFlags, MountPropagationFlags, MoveMountFlags,
        };
        let enter = || -> io::Result<Vec<(&str, OwnedFd)>> {
            let fail = |what: &str, e: rustix::io::Errno| io_err(format!("{what} failed: {e}"));
            velarx_sys::ns::unshare(rustix::thread::UnshareFlags::NEWNS)?;
            // (after the unshare: the kernel takes as a layer a mount of the
            // namespace of the caller, and a directory opened before is on a
            // mount of the namespace this one was copied from)
            let open = |dir: &Path| {
                rustix::fs::open(
                    dir,
                    rustix::fs::OFlags::PATH
                        | rustix::fs::OFlags::DIRECTORY
                        | rustix::fs::OFlags::CLOEXEC,
                    rustix::fs::Mode::empty(),
                )
                .map_err(|e| io_err(format!("open {} failed: {e}", dir.display())))
            };
            // (what is attached below must not reach the namespace it was
            // copied from)
            mount_change(
                "/",
                MountPropagationFlags::REC | MountPropagationFlags::PRIVATE,
            )
            .map_err(|e| fail("mount_change", e))?;
            // a file system of directories to hold the mounts, over the root
            let tmpfs = fsopen("tmpfs", FsOpenFlags::FSOPEN_CLOEXEC)
                .map_err(|e| fail("fsopen(tmpfs)", e))?;
            fsconfig_create(tmpfs.as_fd()).map_err(|e| fail("fsconfig_create(tmpfs)", e))?;
            let top = fsmount(
                tmpfs.as_fd(),
                FsMountFlags::FSMOUNT_CLOEXEC,
                MountAttrFlags::MOUNT_ATTR_NODEV
                    | MountAttrFlags::MOUNT_ATTR_NOSUID
                    | MountAttrFlags::MOUNT_ATTR_NOEXEC,
            )
            .map_err(|e| fail("fsmount(tmpfs)", e))?;
            let attach = |mount: BorrowedFd<'_>, at: &str| {
                move_mount(
                    mount,
                    "",
                    rustix::fs::CWD,
                    at,
                    MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH,
                )
                .map_err(|e| fail(&format!("move_mount({at})"), e))
            };
            attach(top.as_fd(), "/")?;
            // (a lookup of `/` stays on the mount that was covered, the root
            // of the thread, so `/proc` is still where it was: the
            // descriptor of the new one is the way in)
            rustix::process::fchdir(&top).map_err(|e| fail("fchdir", e))?;
            for (mount, name) in &self.mounts {
                rustix::fs::mkdir(name.as_str(), rustix::fs::Mode::from_raw_mode(0o755))
                    .map_err(|e| fail(&format!("mkdir({name})"), e))?;
                attach(*mount, name)?;
            }
            let writable = match &self.writable {
                Some((upper, work)) => {
                    let mut dirs = Vec::new();
                    for (key, dir) in [("upperdir", upper), ("workdir", work)] {
                        dirs.push((
                            key,
                            match dir {
                                Writable::Path(p) => open(p)?,
                                Writable::InRoot(root, rel) => {
                                    velarx_base::volroot::make_dir_in_root(root, rel)?
                                }
                                Writable::Beneath { mount, name } => {
                                    let dir = rustix::fs::openat(
                                        &top,
                                        mount.as_str(),
                                        rustix::fs::OFlags::PATH
                                            | rustix::fs::OFlags::DIRECTORY
                                            | rustix::fs::OFlags::NOFOLLOW
                                            | rustix::fs::OFlags::CLOEXEC,
                                        rustix::fs::Mode::empty(),
                                    )
                                    .map_err(|e| io_err(format!("open {mount} failed: {e}")))?;
                                    velarx_sys::fs::open_beneath_with(
                                        dir.as_fd(),
                                        Path::new(name),
                                        velarx_sys::fs::Beneath::DirectoryPath,
                                        rustix::fs::ResolveFlags::NO_XDEV,
                                    )
                                    .map_err(|e| io_err(format!("{name}: {e}")))?
                                }
                            },
                        ));
                    }
                    dirs
                }
                None => Vec::new(),
            };
            // (the kernel wants the upper and the work directory on one mount,
            // and says only that the arguments are invalid; two mounts of one
            // file system are refused, and two file systems are too: the
            // copy up would fail between them)
            if let [(_, upper), (_, work)] = &writable[..] {
                let id = |fd: &OwnedFd| {
                    rustix::fs::statx(
                        fd,
                        "",
                        rustix::fs::AtFlags::EMPTY_PATH,
                        rustix::fs::StatxFlags::MNT_ID,
                    )
                    .map(|st| {
                        let dev = (st.stx_dev_major, st.stx_dev_minor);
                        let mnt = (st.stx_mask & rustix::fs::StatxFlags::MNT_ID.bits() != 0)
                            .then_some(st.stx_mnt_id);
                        (dev, mnt)
                    })
                    .map_err(io::Error::from)
                };
                let ((du, mu), (dw, mw)) = (id(upper)?, id(work)?);
                if du != dw {
                    return Err(io_err(
                        "the upperdir and the workdir of an overlay must be on the same file system",
                    ));
                }
                if mu.is_some() && mu != mw {
                    return Err(io_err(
                        "the upperdir and the workdir of an overlay must be on the same mount",
                    ));
                }
            }
            Ok(writable)
        };
        std::thread::scope(|s| {
            std::thread::Builder::new()
                .spawn_scoped(s, || {
                    use std::os::fd::AsRawFd;
                    // (open while the overlay is made)
                    let writable = enter()?;
                    let names: Vec<_> = writable
                        .iter()
                        .map(|(key, dir)| (*key, format!("/proc/self/fd/{}", dir.as_raw_fd())))
                        .collect();
                    build(&names)
                })?
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
        })
    }
}

/// Give the overlay being made (`fs`) its layers, by the names `Stack` gave.
pub(crate) fn set_layers(fs: BorrowedFd<'_>, layers: &[(&str, String)]) -> io::Result<()> {
    layers
        .iter()
        .try_for_each(|(key, name)| set_dir(fs, key, name))
}

/// Give the directory `name` to the overlay being made (`fs`) as its `key`
/// (a layer, `upperdir`, `workdir`): a name of the stack.
pub(crate) fn set_dir(fs: BorrowedFd<'_>, key: &str, name: &str) -> io::Result<()> {
    rustix::mount::fsconfig_set_string(fs, key, name)
        .map_err(|e| io_err(format!("fsconfig({key} {name}) failed: {e}")))
}

/// The writable overlay of `o`, detached.
pub fn writable_overlay(o: &RootOverlay<'_>) -> io::Result<OwnedFd> {
    use rustix::mount::{
        fsconfig_create, fsconfig_set_flag, fsconfig_set_string, fsmount, fsopen, FsMountFlags,
        FsOpenFlags, MountAttrFlags,
    };
    // (the mount of the directory that holds them, for `Dirs::Beneath`)
    let mut holder = None;
    match &o.dirs {
        Dirs::Paths { upper, work } => {
            std::fs::create_dir_all(upper)?;
            std::fs::create_dir_all(work)?;
            // The kernel marks the work directory of a volatile overlay and
            // refuses to mount it again, after a clean unmount as well: the
            // mark goes before each mount, as containers/storage removes it.
            match velarx_base::tree::remove_dir_all(work.join("work/incompat/volatile")) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
        Dirs::Beneath(dir) => {
            velarx_sys::fs::make_dir_beneath(*dir, "upper")?;
            velarx_sys::fs::make_dir_beneath(*dir, "work")?;
            // (a mount of another mount namespace is no mount to clone)
            holder = Some(clone_fd(*dir).map_err(|e| match errno(&e) {
                Some(rustix::io::Errno::INVAL) => {
                    io_err(
                        "the writable directory is not in the engine's mount namespace (or has submounts the engine cannot clone)",
                    )
                }
                _ => e,
            })?);
        }
    }
    let mut stack = Stack::default();
    // The layers one by one, the top one first; the data-only layers
    // last.
    let layers = stack.layers(o.lowers, o.datas);
    match (&o.dirs, &holder) {
        (Dirs::Paths { upper, work }, _) => stack.writable(upper, work),
        (Dirs::Beneath(_), Some(holder)) => stack.writable_beneath(&Layer::root(holder.as_fd())),
        (Dirs::Beneath(_), None) => unreachable!("the holder is made with the directories"),
    }
    stack.run(|writable| {
        let fail = |what: &str, e: rustix::io::Errno| io_err(format!("{what} failed: {e}"));
        let fs_fd = fsopen("overlay", FsOpenFlags::FSOPEN_CLOEXEC)
            .map_err(|e| fail("fsopen(overlay)", e))?;
        set_layers(fs_fd.as_fd(), &layers)?;
        set_layers(fs_fd.as_fd(), writable)?;
        let followdata = needs_followdata(o.userxattr, o.stubs, o.lowers.len(), o.datas.len());
        for (key, value) in o
            .verity
            .map(|v| stub_options(v, o.userxattr, followdata))
            .unwrap_or_default()
        {
            fsconfig_set_string(fs_fd.as_fd(), key, value)
                .map_err(|e| option_error(key, value, e))?;
        }
        for flag in overlay_flags(o.userxattr, o.volatile) {
            fsconfig_set_flag(fs_fd.as_fd(), flag)
                .map_err(|e| fail(&format!("fsconfig({flag})"), e))?;
        }
        if let Some(label) = o.label {
            // every file of the overlay shows the label of the container
            fsconfig_set_string(fs_fd.as_fd(), "context", label)
                .map_err(|e| fail("fsconfig(context)", e))?;
        }
        fsconfig_create(fs_fd.as_fd()).map_err(|e| fail("fsconfig_create", e))?;
        fsmount(
            fs_fd.as_fd(),
            FsMountFlags::FSMOUNT_CLOEXEC,
            MountAttrFlags::MOUNT_ATTR_NODEV,
        )
        .map_err(|e| fail("fsmount", e))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The detached mounts of the directories `paths`, and them as layers.
    fn mounts(paths: &[String]) -> Vec<OwnedFd> {
        paths
            .iter()
            .map(|p| clone_dir(Path::new(p)).unwrap())
            .collect()
    }

    fn layers(mounts: &[OwnedFd]) -> Vec<Layer<'_>> {
        mounts.iter().map(|m| Layer::root(m.as_fd())).collect()
    }

    /// The upper layer of a container is never a lower layer: the kernel
    /// refuses the overlay of a root file system whose lower or data-only
    /// layer is its upper or work directory, lies under one, or reaches it
    /// by a link, so no check of the engine stands in front of it.
    #[test]
    fn the_upper_layer_is_never_a_lower_layer() {
        velarx_base::testing::in_child(|| {
            if !velarx_base::testing::private_namespace() {
                return;
            }
            let d = tempfile::tempdir().unwrap();
            let p = |n: &str| d.path().join(n).to_string_lossy().into_owned();
            for n in ["image", "data", "upper/usr", "work"] {
                std::fs::create_dir_all(p(n)).unwrap();
            }
            std::os::unix::fs::symlink(p("upper"), p("link")).unwrap();
            let (upper, work) = (p("upper"), p("work"));
            let mount = |lowers: &[String], datas: &[String]| {
                let (lowers, datas) = (mounts(lowers), mounts(datas));
                writable_overlay(&RootOverlay {
                    lowers: &layers(&lowers),
                    datas: &layers(&datas),
                    dirs: Dirs::Paths {
                        upper: Path::new(&upper),
                        work: Path::new(&work),
                    },
                    verity: None,
                    userxattr: true,
                    volatile: false,
                    stubs: Stubs::Every,
                    label: None,
                })
            };
            let image = [p("image")];
            mount(&image, &[]).unwrap();
            mount(&image, &[p("data")]).unwrap();
            let refused = rustix::io::Errno::LOOP.to_string();
            for bad in ["upper", "upper/usr", "link", "work", "work/work"] {
                let e = mount(&[p(bad)], &[]).unwrap_err().to_string();
                assert!(e.contains(&refused), "lower {bad}: {e}");
                let e = mount(&image, &[p(bad)]).unwrap_err().to_string();
                assert!(e.contains(&refused), "data {bad}: {e}");
            }
        });
    }

    /// Upper and work directories whose paths a string for `fsconfig`
    /// could not carry are mounted, and the upper one is written: a path
    /// over 256 bytes (also the part below the directory both are in), a
    /// backslash, a comma, a blank, bytes that are not UTF-8.
    #[test]
    fn upper_and_work_directories_of_any_path_are_mounted() {
        use std::os::unix::ffi::OsStrExt;
        velarx_base::testing::in_child(|| {
            if !velarx_base::testing::private_namespace() {
                return;
            }
            let d = tempfile::tempdir().unwrap();
            let image = d.path().join("image");
            std::fs::create_dir(&image).unwrap();
            let mut deep = d.path().to_path_buf();
            while deep.as_os_str().len() < 300 {
                deep.push("d".repeat(50));
            }
            let far = "e".repeat(200);
            let odd = d
                .path()
                .join(std::ffi::OsStr::from_bytes(b"a\\b,c=d e\xffz"));
            for (upper, work) in [
                (
                    deep.join(&far).join("upper"),
                    deep.join(&far).join("w/work"),
                ),
                (odd.join("upper"), odd.join("work")),
            ] {
                let lowers = mounts(&[image.to_string_lossy().into_owned()]);
                let m = writable_overlay(&RootOverlay {
                    lowers: &layers(&lowers),
                    datas: &[],
                    dirs: Dirs::Paths {
                        upper: &upper,
                        work: &work,
                    },
                    verity: None,
                    userxattr: true,
                    volatile: false,
                    stubs: Stubs::Every,
                    label: None,
                })
                .unwrap();
                rustix::fs::openat(
                    &m,
                    "new",
                    rustix::fs::OFlags::CREATE | rustix::fs::OFlags::WRONLY,
                    rustix::fs::Mode::from_raw_mode(0o644),
                )
                .unwrap();
                assert!(upper.join("new").exists(), "{}", upper.display());
            }
        });
    }

    /// The upper and work directories that a descriptor holds are made in
    /// it and the overlay writes into them; a link in the place of one, to
    /// a directory outside or inside, is refused and nothing is written
    /// there.
    #[test]
    fn the_directories_beneath_a_descriptor_hold_the_writable_layer() {
        velarx_base::testing::in_child(|| {
            if !velarx_base::testing::private_namespace() {
                return;
            }
            let d = tempfile::tempdir().unwrap();
            let image = d.path().join("image");
            std::fs::create_dir(&image).unwrap();
            std::fs::write(image.join("in-image"), b"x").unwrap();
            let holder = d.path().join("holder");
            std::fs::create_dir(&holder).unwrap();
            let held = std::fs::File::open(&holder).unwrap();
            let mount = || {
                let lowers = mounts(&[image.to_string_lossy().into_owned()]);
                writable_overlay(&RootOverlay {
                    lowers: &layers(&lowers),
                    datas: &[],
                    dirs: Dirs::Beneath(held.as_fd()),
                    verity: None,
                    userxattr: true,
                    volatile: false,
                    stubs: Stubs::Every,
                    label: None,
                })
            };
            let m = mount().unwrap();
            assert!(holder.join("upper").is_dir() && holder.join("work").is_dir());
            rustix::fs::openat(
                &m,
                "new",
                rustix::fs::OFlags::CREATE | rustix::fs::OFlags::WRONLY,
                rustix::fs::Mode::from_raw_mode(0o644),
            )
            .unwrap();
            assert!(holder.join("upper/new").exists());
            // (the same directory again: what was written is seen)
            let m = mount().unwrap();
            assert!(rustix::fs::statat(&m, "new", rustix::fs::AtFlags::empty()).is_ok());
            assert!(rustix::fs::statat(&m, "in-image", rustix::fs::AtFlags::empty()).is_ok());
            drop(m);
            // a link in place of the upper directory
            let outside = d.path().join("outside");
            std::fs::create_dir(&outside).unwrap();
            std::fs::remove_dir_all(holder.join("upper")).unwrap();
            std::os::unix::fs::symlink(&outside, holder.join("upper")).unwrap();
            assert!(mount().is_err());
            assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
        });
    }

    /// The lower and data-only layers of a path over the 256 bytes of a
    /// string for `fsconfig` are mounted, by the writable and by the
    /// read-only overlay: they go by descriptor too.
    #[test]
    fn layers_with_a_long_path_are_mounted() {
        velarx_base::testing::in_child(|| {
            if !velarx_base::testing::private_namespace() {
                return;
            }
            let d = tempfile::tempdir().unwrap();
            let mut deep = d.path().to_path_buf();
            while deep.as_os_str().len() < 300 {
                deep.push("d".repeat(50));
            }
            let p = |n: &str| deep.join(n).to_string_lossy().into_owned();
            for n in ["lower1", "lower2", "data"] {
                std::fs::create_dir_all(p(n)).unwrap();
            }
            std::fs::create_dir(d.path().join("upper")).unwrap();
            std::fs::create_dir(d.path().join("work")).unwrap();
            let (lowers, datas) = (mounts(&[p("lower1"), p("lower2")]), mounts(&[p("data")]));
            let (lowers, datas) = (layers(&lowers), layers(&datas));
            writable_overlay(&RootOverlay {
                lowers: &lowers,
                datas: &datas,
                dirs: Dirs::Paths {
                    upper: &d.path().join("upper"),
                    work: &d.path().join("work"),
                },
                verity: None,
                userxattr: true,
                volatile: false,
                stubs: Stubs::Every,
                label: None,
            })
            .unwrap();
            // (an overlay uses its layers up: new mounts of them)
            let readonly = |stubs| {
                let (lowers, datas) = (mounts(&[p("lower1"), p("lower2")]), mounts(&[p("data")]));
                readonly_overlay(&layers(&lowers), &layers(&datas), "off", true, stubs, None)
            };
            // (a kernel without `FOLLOWDATA` follows the stubs of the
            // lowest layer only)
            match readonly(Stubs::Every) {
                Err(e) if e.kind() == io::ErrorKind::Unsupported => readonly(Stubs::Lowest),
                mounted => mounted,
            }
            .unwrap();
        });
    }

    /// No descriptor left (`EMFILE`) is told apart from the system having
    /// none (`ENFILE`) and from what is wrong with an image, also when the
    /// opening of an image fails with it.
    #[test]
    fn no_descriptor_left_is_told_apart() {
        use rustix::io::Errno;
        let os = |e: Errno| io::Error::from_raw_os_error(e.raw_os_error());
        assert!(out_of_descriptors(&os(Errno::MFILE)));
        assert!(out_of_descriptors(&failed("fsopen(erofs)", Errno::MFILE)));
        for other in [Errno::NFILE, Errno::NOENT, Errno::INVAL, Errno::IO] {
            assert!(!out_of_descriptors(&os(other)), "{other}");
            assert!(!out_of_descriptors(&failed("fsmount", other)), "{other}");
        }
        assert!(out_of_system_files(&os(Errno::NFILE)));
        assert!(out_of_system_files(&failed("fsmount", Errno::NOMEM)));
        assert!(!out_of_system_files(&os(Errno::MFILE)));
        assert!(!out_of_system_files(&os(Errno::IO)));
        velarx_base::testing::in_child(|| {
            let dir = tempfile::tempdir().unwrap();
            let image = dir.path().join("layer.erofs");
            std::fs::write(&image, b"x").unwrap();
            // (the lowest free number is the limit: nothing more opens)
            let free = std::fs::File::open("/dev/null").unwrap();
            let limit = std::os::fd::AsRawFd::as_raw_fd(&free) as u64;
            drop(free);
            rustix::process::setrlimit(
                rustix::process::Resource::Nofile,
                rustix::process::Rlimit {
                    current: Some(limit),
                    maximum: rustix::process::getrlimit(rustix::process::Resource::Nofile).maximum,
                },
            )
            .unwrap();
            let e = velarx_fuse::composefs::open_layer_image(&image).unwrap_err();
            assert!(out_of_descriptors(&e), "{e}");
            assert!(!out_of_system_files(&e), "{e}");
        });
    }

    /// An EROFS image of one file, `f`, in a directory of /var/tmp (not
    /// tmpfs: the kernel cannot mount an image from there); None where there
    /// is no root, no EROFS or no mkfs.erofs.
    fn image_with_a_file() -> Option<(tempfile::TempDir, PathBuf)> {
        if !rustix::process::geteuid().is_root() || erofs_unavailable() {
            eprintln!("skipped: needs root and the kernel's EROFS");
            return None;
        }
        let dir = tempfile::tempdir_in("/var/tmp").unwrap();
        let tree = dir.path().join("tree");
        std::fs::create_dir(&tree).unwrap();
        std::fs::write(tree.join("f"), b"contents").unwrap();
        let image = dir.path().join("layer.erofs");
        match std::process::Command::new("mkfs.erofs")
            .arg(&image)
            .arg(&tree)
            .output()
        {
            Ok(o) if o.status.success() => Some((dir, image)),
            _ => {
                eprintln!("skipped: no mkfs.erofs");
                None
            }
        }
    }

    fn mounted(erofs: &OwnedFd) -> OwnedFd {
        rustix::mount::fsmount(
            erofs.as_fd(),
            rustix::mount::FsMountFlags::FSMOUNT_CLOEXEC,
            rustix::mount::MountAttrFlags::MOUNT_ATTR_RDONLY,
        )
        .unwrap()
    }

    /// The contents of `f` read through the mount `root`.
    fn read_f(root: &OwnedFd) -> String {
        use std::io::Read;
        let fd = rustix::fs::openat(
            root,
            "f",
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .unwrap();
        let mut out = String::new();
        std::fs::File::from(fd).read_to_string(&mut out).unwrap();
        out
    }

    fn exclusive_lock_of(f: &std::fs::File) -> rustix::io::Result<()> {
        rustix::fs::flock(f, rustix::fs::FlockOperation::NonBlockingLockExclusive)
    }

    /// The kernel mounts the open image through its path in `/proc`, and
    /// the mount does not hold the lock of the image: the lease does, for as
    /// long as it is open, with every descriptor of ours closed.  A file
    /// system that cannot be read refuses the call.
    /// (in a process of its own: a process that another test forks shares
    /// the open files, and their locks, until it runs its program)
    #[test]
    fn the_lease_keeps_the_lock_of_a_mounted_image() {
        velarx_base::testing::in_child(|| {
            let Some((dir, image)) = image_with_a_file() else {
                return;
            };
            let file = velarx_fuse::composefs::open_layer_image(&image).unwrap();
            std::fs::hard_link(&image, dir.path().join("kept.erofs")).unwrap();
            let asker = std::fs::File::open(dir.path().join("kept.erofs")).unwrap();
            let erofs = match erofs_of_file(&file, false) {
                Ok(erofs) => erofs,
                Err(e) => {
                    assert!(refuses_a_file(&e), "{e}");
                    return eprintln!("skipped: no file-backed EROFS: {e}");
                }
            };
            let root = mounted(&erofs);
            assert_eq!(read_f(&root), "contents");
            let lease = lease(std::slice::from_ref(&file)).unwrap();
            drop(file);
            drop(erofs);
            assert_eq!(
                exclusive_lock_of(&asker),
                Err(rustix::io::Errno::WOULDBLOCK)
            );
            assert_eq!(read_f(&root), "contents");
            drop(lease);
            assert_eq!(exclusive_lock_of(&asker), Ok(()));
        });
    }

    /// The lease of more images than one message of descriptors holds keeps
    /// all their locks.
    #[test]
    fn a_lease_of_many_images_keeps_every_lock() {
        velarx_base::testing::in_child(|| {
            let dir = tempfile::tempdir().unwrap();
            let files: Vec<_> = (0..300)
                .map(|i| {
                    let path = dir.path().join(format!("{i}"));
                    std::fs::write(&path, b"x").unwrap();
                    let file = std::fs::File::open(&path).unwrap();
                    rustix::fs::flock(&file, rustix::fs::FlockOperation::LockShared).unwrap();
                    (path, file)
                })
                .collect();
            let held = lease(
                &files
                    .iter()
                    .map(|(_, f)| f.try_clone().unwrap())
                    .collect::<Vec<_>>(),
            )
            .unwrap();
            let paths: Vec<_> = files.iter().map(|(p, _)| p.clone()).collect();
            drop(files);
            for p in &paths {
                let f = std::fs::File::open(p).unwrap();
                assert!(exclusive_lock_of(&f).is_err());
            }
            drop(held);
            for p in &paths {
                let f = std::fs::File::open(p).unwrap();
                assert_eq!(exclusive_lock_of(&f), Ok(()));
            }
        });
    }

    /// Two mounts of one image with `superblock_share` are one superblock (one
    /// device); a kernel without the option refuses it.
    #[test]
    fn mounts_of_one_image_share_a_superblock_or_the_kernel_refuses() {
        velarx_base::testing::in_child(|| {
            let Some((_dir, image)) = image_with_a_file() else {
                return;
            };
            let file = velarx_fuse::composefs::open_layer_image(&image).unwrap();
            let other = velarx_fuse::composefs::open_layer_image(&image).unwrap();
            let first = match mount_erofs(&file, true) {
                Ok(first) => first,
                Err(e) if refuses_a_file(&e) => {
                    return eprintln!("skipped: no superblock_share: {e}")
                }
                Err(e) => panic!("{e}"),
            };
            let second = mount_erofs(&other, true).unwrap();
            assert_eq!(
                rustix::fs::fstat(&first).unwrap().st_dev,
                rustix::fs::fstat(&second).unwrap().st_dev
            );
            drop((file, other, first));
            assert_eq!(read_f(&second), "contents");
        });
    }

    fn erofs_unavailable() -> bool {
        rustix::mount::fsopen("erofs", rustix::mount::FsOpenFlags::FSOPEN_CLOEXEC).is_err()
    }

    /// As root the overlay follows the stubs with `metacopy` and
    /// `redirect_dir`, in a user namespace without; `verity` the same.
    #[test]
    fn the_options_of_an_overlay_of_stubs() {
        assert_eq!(
            stub_options("on", false, true),
            [("metacopy", "on"), ("redirect_dir", "on"), ("verity", "on")]
        );
        assert_eq!(
            stub_options("require", true, false),
            [("verity", "require")]
        );
        assert_eq!(
            stub_options("require", true, true),
            [("redirect_dir", "followdata"), ("verity", "require")]
        );
    }

    /// The option only where a user namespace has a data-only layer and
    /// several layers of stubs that the kernel follows.
    #[test]
    fn followdata_needs_a_data_layer_and_several_layers() {
        for (userxattr, stubs, lowers, datas, want) in [
            (true, Stubs::Every, 2, 1, true),
            (true, Stubs::Every, 5, 2, true),
            (true, Stubs::Every, 1, 1, false),
            (true, Stubs::Every, 3, 0, false),
            (true, Stubs::Lowest, 3, 1, false),
            (false, Stubs::Every, 3, 1, false),
        ] {
            assert_eq!(
                needs_followdata(userxattr, stubs, lowers, datas),
                want,
                "{userxattr} {stubs:?} {lowers} {datas}"
            );
        }
    }

    /// A kernel that does not know the option is told by name.
    #[test]
    fn followdata_refused_by_name() {
        let e = option_error("redirect_dir", "followdata", rustix::io::Errno::INVAL);
        assert!(e.to_string().contains("redirect_dir=followdata"), "{e}");
        assert_eq!(e.kind(), io::ErrorKind::Unsupported);
        let e = option_error("verity", "on", rustix::io::Errno::INVAL);
        assert!(!e.to_string().contains("followdata"), "{e}");
        assert_ne!(e.kind(), io::ErrorKind::Unsupported);
    }

    /// Only the refusals of a file as the source of an EROFS are the kernel's
    /// answer that it mounts none; the failure of any other call, or of one
    /// that is no call of the mount, is not.
    #[test]
    fn the_refusal_of_a_file_is_told_from_other_failures() {
        use rustix::io::Errno;
        for no in [Errno::NOTBLK, Errno::INVAL, Errno::NODEV] {
            assert!(
                refuses_a_file(&failed("fsconfig_create(erofs)", no)),
                "{no}"
            );
        }
        for other in [
            Errno::NOMEM,
            Errno::MFILE,
            Errno::IO,
            Errno::PERM,
            Errno::NOSPC,
        ] {
            assert!(!refuses_a_file(&failed("fsopen(erofs)", other)), "{other}");
        }
        assert!(!refuses_a_file(&io::Error::other("x")));
        let e = failed("fsmount(erofs)", Errno::NODEV);
        assert_eq!(errno(&e), Some(Errno::NODEV));
        assert!(e.to_string().starts_with("fsmount(erofs) failed: "), "{e}");
    }

    /// `volatile` is only for the overlay of a container thrown away.
    #[test]
    fn the_flags_of_the_overlay_of_the_root() {
        assert_eq!(overlay_flags(false, false), Vec::<&str>::new());
        assert_eq!(overlay_flags(true, false), ["userxattr"]);
        assert_eq!(overlay_flags(false, true), ["volatile"]);
        assert_eq!(overlay_flags(true, true), ["userxattr", "volatile"]);
    }
}
