// SPDX-License-Identifier: Apache-2.0
//! What a build asks of SELinux: the contexts of the container policy, and
//! the label the files it made for a step get.  Only those are relabeled: a
//! source of the user's that a mount names with `z` or `Z` is copied for the
//! step, and the copy is.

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

/// The contexts of the policy for containers (`lxc_contexts`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contexts {
    pub user: String,
    pub role: String,
    pub typ: String,
    pub file_user: String,
    pub file_role: String,
    pub file_type: String,
}

/// The value of `key` in a file of `key=value` or `key = "value"` lines.
fn config_value(text: &str, key: &str) -> Option<String> {
    text.lines().find_map(|l| {
        let rest = l.trim_start().strip_prefix(key)?.trim_start();
        let v = rest.strip_prefix('=')?;
        Some(v.trim().trim_matches('"').to_string())
    })
}

/// A user, role or type: no separator.
fn valid_name(v: &str) -> bool {
    !v.is_empty()
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
}

/// `user:role:type:level`: the first three.
fn split_context(c: &str) -> Option<(String, String, String)> {
    let at = velarx_mcs_core::context_colons(c.as_bytes())?;
    let (u, r, t, l) = (
        &c[..at[0]],
        &c[at[0] + 1..at[1]],
        &c[at[1] + 1..at[2]],
        &c[at[2] + 1..],
    );
    (valid_name(u)
        && valid_name(r)
        && valid_name(t)
        && velarx_mcs_core::parse(l.as_bytes()).is_some())
    .then(|| (u.into(), r.into(), t.into()))
}

impl Contexts {
    /// Read the contexts below `root` (`/` for the host); the defaults of
    /// the container policy when the files say nothing.
    pub fn load(root: &Path) -> Self {
        let read = |p: std::path::PathBuf| std::fs::read_to_string(p).unwrap_or_default();
        let policy = config_value(&read(root.join("etc/selinux/config")), "SELINUXTYPE")
            .filter(|p| valid_name(p));
        let lxc = policy
            .map(|p| read(root.join(format!("etc/selinux/{p}/contexts/lxc_contexts"))))
            .unwrap_or_default();
        let get = |k: &str| config_value(&lxc, k).and_then(|c| split_context(&c));
        let (user, role, typ) = get("process")
            .unwrap_or_else(|| ("system_u".into(), "system_r".into(), "container_t".into()));
        let (file_user, file_role, file_type) = get("file").unwrap_or_else(|| {
            (
                "system_u".into(),
                "object_r".into(),
                "container_file_t".into(),
            )
        });
        Contexts {
            user,
            role,
            typ,
            file_user,
            file_role,
            file_type,
        }
    }

    /// The contexts of the host, read once.
    pub fn host() -> &'static Contexts {
        static HOST: std::sync::OnceLock<Contexts> = std::sync::OnceLock::new();
        HOST.get_or_init(|| Contexts::load(Path::new("/")))
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_contexts_are_the_policy_s_or_the_defaults() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(Contexts::load(d.path()).typ, "container_t");
        std::fs::create_dir_all(d.path().join("etc/selinux/t/contexts")).unwrap();
        std::fs::write(d.path().join("etc/selinux/config"), "SELINUXTYPE=t\n").unwrap();
        std::fs::write(
            d.path().join("etc/selinux/t/contexts/lxc_contexts"),
            "process = \"u:r:c_t:s0\"\nfile = \"u:object_r:cf_t:s0\"\n",
        )
        .unwrap();
        let c = Contexts::load(d.path());
        assert_eq!((c.user.as_str(), c.typ.as_str()), ("u", "c_t"));
        assert_eq!(c.file_type, "cf_t");
    }
}
