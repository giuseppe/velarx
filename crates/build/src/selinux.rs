// SPDX-License-Identifier: Apache-2.0
//! What a build asks of SELinux: whether it is there, and the label the
//! files it made for a step get.  Only those are relabeled: a source of the
//! user's that a mount names with `z` or `Z` is copied for the step, and the
//! copy is.

use rustix::fd::BorrowedFd;
use std::ffi::OsStr;
use std::path::Path;
use velarx_base::walk::{Visit, Walk};

const XATTR: &str = "security.selinux";
const MAX_DEPTH: usize = 256;

/// SELinux is enabled on the host.
pub fn enabled() -> bool {
    Path::new("/sys/fs/selinux/enforce").exists()
}

/// Give the file `fd` is open on (`O_PATH` will do) and, for a directory,
/// what is below it (no link followed, no other file system entered) the
/// label `label`.  Only for what the build made: no name of the tree it is
/// in is looked up.
pub fn relabel(fd: BorrowedFd<'_>, label: &str) -> std::io::Result<()> {
    use rustix::fs::{fstat, openat, FileType, Mode, OFlags, XattrFlags};
    let st = fstat(fd)?;
    // (the magic link of the descriptor is the file itself)
    let proc = velarx_sys::fd::proc_path(&fd);
    match rustix::fs::setxattr(&proc, XATTR, label.as_bytes(), XattrFlags::empty()) {
        Ok(()) => {}
        // (a file system without labels)
        Err(rustix::io::Errno::OPNOTSUPP) => return Ok(()),
        Err(e) => return Err(e.into()),
    }
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
        return Ok(());
    }
    let dir = openat(
        fd,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    Walk {
        max_depth: MAX_DEPTH,
        sorted: false,
        skip_gone: true,
        lenient: false,
    }
    .run(
        dir,
        (),
        &mut Relabel {
            label,
            dev: st.st_dev,
        },
    )?;
    Ok(())
}

/// The walk of what is below a directory to relabel, on the device `dev`.
struct Relabel<'a> {
    label: &'a str,
    dev: u64,
}

impl Visit for Relabel<'_> {
    type Dir = ();

    fn entry(
        &mut self,
        dir: BorrowedFd<'_>,
        name: &OsStr,
        st: &rustix::fs::Stat,
        _: usize,
        _: &mut (),
    ) -> std::io::Result<Option<()>> {
        use rustix::fs::FileType;
        if st.st_dev != self.dev {
            return Ok(None);
        }
        // (one name of a held directory, and a link is labeled itself)
        let path = velarx_sys::fd::proc_path(&dir).join(name);
        match rustix::fs::lsetxattr(
            &path,
            XATTR,
            self.label.as_bytes(),
            rustix::fs::XattrFlags::empty(),
        ) {
            Ok(()) | Err(rustix::io::Errno::OPNOTSUPP | rustix::io::Errno::NOENT) => {}
            Err(e) => return Err(e.into()),
        }
        Ok((FileType::from_raw_mode(st.st_mode) == FileType::Directory).then_some(()))
    }
}
