// SPDX-License-Identifier: Apache-2.0
//! The build context: a directory held open, and the Containerfile.

use super::*;
use rustix::fd::BorrowedFd;
use std::ffi::OsStr;
use velarx_base::walk::{Visit, Walk};

/// The ignore files of a context, the first there is applying.
const IGNORE_FILES: [&str; 2] = [".containerignore", ".dockerignore"];

/// Whether `ignore` leaves anything out of what `rel` of the tree `root`
/// shows (`""`: all of it): the source, a link on the way to it or
/// something below it.  A source with nothing left out is mounted where it
/// is.  Only what is below the source is looked at; what may not be read
/// there counts as left out, as it cannot be told that nothing is.
pub(super) fn leaves_out(root: OwnedFd, rel: &str, ignore: &Ignore) -> std::io::Result<bool> {
    struct Look<'a> {
        ignore: &'a Ignore,
        found: bool,
    }
    impl Visit for Look<'_> {
        type Dir = String;

        fn entry(
            &mut self,
            _: BorrowedFd<'_>,
            name: &OsStr,
            st: &rustix::fs::Stat,
            _: usize,
            parent: &mut String,
        ) -> std::io::Result<Option<String>> {
            // (a name that is not UTF-8 is matched as the copy would fail
            // on it)
            let path = format!("{parent}{}", name.to_string_lossy());
            self.found = self.found || self.ignore.ignored(&path);
            let dir =
                rustix::fs::FileType::from_raw_mode(st.st_mode) == rustix::fs::FileType::Directory;
            Ok((dir && !self.found).then(|| format!("{path}/")))
        }
    }
    if ignore.is_empty() {
        return Ok(false);
    }
    // (a source that does not resolve is for the mount to report)
    let Ok(found) = super::copy::resolve(root.as_fd(), rel) else {
        return Ok(false);
    };
    let to = found.to.to_string_lossy().into_owned();
    if found.links.iter().any(|link| ignore.ignored(link)) || ignore.ignored(&to) {
        return Ok(true);
    }
    let top = match velarx_sys::fs::openat_in_root(
        root.as_fd(),
        if to.is_empty() { "." } else { &to },
        OFlags::RDONLY | OFlags::DIRECTORY,
        ResolveFlags::empty(),
    ) {
        Ok(top) => top,
        Err(rustix::io::Errno::ACCESS) => return Ok(true),
        Err(rustix::io::Errno::NOENT | rustix::io::Errno::NOTDIR) => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    let prefix = match to.is_empty() {
        true => to,
        false => to + "/",
    };
    let mut look = Look {
        ignore,
        found: false,
    };
    let walked = Walk {
        max_depth: velarx_wire::cp::MAX_DEPTH,
        sorted: false,
        skip_gone: true,
        lenient: false,
    }
    .run(top, prefix, &mut look);
    match walked {
        Ok(_) => Ok(look.found),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Ok(true),
        Err(e) => Err(e),
    }
}

/// The build context: a directory, and the Containerfile.
///
/// The directory is held open and the build reads the tree through that
/// descriptor, never through a path: COPY and ADD and their digests (in the
/// confined worker), the Containerfile and the ignore files, so what a
/// context is does not change when the path it was opened by is renamed or
/// replaced.  COPY and ADD read the tree as it is when a step reads it (a
/// file that changes while the build runs is read as it is then).  The
/// digest a COPY step is looked up in the cache by is taken before it
/// copies: a copy that finds a node it copied changed since (its ctime, see
/// `CopyJob::unchanged_since`) records the step under the digest of what it
/// copied instead, and a RUN step one of whose mount sources changed so,
/// copied from the context or mounted where it is (looked at once the step
/// is over), is not recorded in the cache.  The times say less than the
/// content: an edit that keeps a file's ctime (a write through a mapping
/// may set it late), a FUSE or network file system that reports the times
/// of its backend, or a clock skewed from the one that stamps the files is
/// not seen.  The sources of the mounts of
/// RUN and the SBOM scan are mounted where the engine has the directory
/// (`path`) when the ignore file leaves nothing out below them; otherwise
/// one filtered copy of each source is made per build and every step and
/// the SBOM scan mount it (see `run::DirRoot`).
#[derive(Debug, Clone)]
pub struct BuildContext {
    pub(super) root: Arc<OwnedFd>,
    /// Where the directory is when the engine made it or was told its name
    /// (an extracted, cloned or downloaded context, podman's `local_dir`):
    /// the mounts of a step bind it there, and SELinux labels what the build
    /// owns.  A directory the client sent as a descriptor has none: it may be
    /// a mount of the client's mount namespace, and nothing of it is mounted
    /// or relabeled.
    pub(super) path: Option<PathBuf>,
    /// Relative to the context; `Containerfile` or `Dockerfile` if none.
    pub containerfile: Option<PathBuf>,
    /// A Containerfile that is not in the context (`-f` outside of it):
    /// its text, never one of the files COPY sees.
    pub containerfile_text: Option<String>,
    /// The ignore file a client added with that Containerfile
    /// (`<name>.dockerignore`, taken out with it): the one it applied.
    ignore_text: Option<String>,
}

impl BuildContext {
    /// The directory `dir` of the engine's host, opened now.
    pub fn new(dir: &Path, containerfile: Option<&Path>) -> BuildResult<Self> {
        let root = open_path_dir(dir).map_err(|_| {
            BuildError::Parse(format!(
                "the build context {} is not a directory",
                redact::urls(&dir.display().to_string())
            ))
        })?;
        Ok(Self {
            root: Arc::new(root),
            path: Some(dir.to_path_buf()),
            containerfile: containerfile.map(Path::to_path_buf),
            containerfile_text: None,
            ignore_text: None,
        })
    }

    /// The directory the descriptor `dir` is, which a client opened and
    /// sent.
    pub fn from_fd(dir: OwnedFd, containerfile: Option<&Path>) -> BuildResult<Self> {
        let root = rustix::fs::openat(
            &dir,
            ".",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| BuildError::Parse("the build context is not a directory".into()))?;
        Ok(Self {
            root: Arc::new(root),
            path: None,
            containerfile: containerfile.map(Path::to_path_buf),
            containerfile_text: None,
            ignore_text: None,
        })
    }

    /// A descriptor of the directory of the context for a job or a mount.
    pub(super) fn fd(&self) -> std::io::Result<OwnedFd> {
        self.root.try_clone()
    }

    /// Read a file of the context, links resolved in it.
    pub(super) fn read(&self, name: &Path, max: u64) -> std::io::Result<Option<String>> {
        let fd = match velarx_sys::fs::open_in_root(self.root.as_fd(), name, ResolveFlags::empty())
        {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let st = rustix::fs::fstat(&fd)?;
        if rustix::fs::FileType::from_raw_mode(st.st_mode) != rustix::fs::FileType::RegularFile {
            return Err(std::io::Error::other(format!(
                "`{}` is not a file",
                name.display()
            )));
        }
        if st.st_size as u64 > max {
            return Err(std::io::Error::other(format!(
                "`{}` is too large",
                name.display()
            )));
        }
        let mut s = String::new();
        std::fs::File::from(fd).take(max).read_to_string(&mut s)?;
        Ok(Some(s))
    }

    /// The Containerfile is a file a client added to the context: read it
    /// and remove it, COPY does not see it.
    pub fn take_containerfile(mut self) -> BuildResult<Self> {
        let name = self
            .containerfile
            .clone()
            .ok_or_else(|| BuildError::Parse("no Containerfile was named".into()))?;
        // A name at the top of the context: nothing on the way to follow.
        if name.components().count() != 1
            || !matches!(
                name.components().next(),
                Some(std::path::Component::Normal(_))
            )
        {
            return Err(BuildError::Parse(format!(
                "the added Containerfile `{}` is not at the top of the context",
                name.display()
            )));
        }
        let text = self.containerfile()?;
        let root = &self.root;
        rustix::fs::unlinkat(root, &name, rustix::fs::AtFlags::empty())
            .map_err(std::io::Error::from)?;
        self.containerfile_text = Some(text);
        // (the ignore file the client applied, when it is not the one the
        // context has: `--ignorefile`, that of a Containerfile outside)
        let mut companion = name.into_os_string();
        companion.push(".dockerignore");
        let companion = PathBuf::from(companion);
        if let Some(text) = self.read(&companion, parse::MAX_FILE)? {
            rustix::fs::unlinkat(root, &companion, rustix::fs::AtFlags::empty())
                .map_err(std::io::Error::from)?;
            self.ignore_text = Some(text);
        }
        Ok(self)
    }

    /// `--ignorefile`: the file `name` of the context is the ignore file,
    /// the context's own are not read.
    pub fn with_ignore_file(mut self, name: &Path) -> BuildResult<Self> {
        let text = self.read(name, parse::MAX_FILE)?.ok_or_else(|| {
            BuildError::Parse(format!(
                "the ignore file {} is not in the context",
                name.display()
            ))
        })?;
        self.ignore_text = Some(text);
        Ok(self)
    }

    pub(super) fn containerfile(&self) -> BuildResult<String> {
        if let Some(text) = &self.containerfile_text {
            return Ok(text.clone());
        }
        let names: Vec<PathBuf> = match &self.containerfile {
            Some(p) => vec![p.clone()],
            None => vec!["Containerfile".into(), "Dockerfile".into()],
        };
        for n in &names {
            if let Some(s) = self.read(n, parse::MAX_FILE)? {
                return Ok(s);
            }
        }
        Err(BuildError::Parse(format!(
            "no Containerfile or Dockerfile in the build context ({})",
            names
                .iter()
                .map(|n| n.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        )))
    }

    /// The ignore file the client added, else that of the Containerfile
    /// (`<file>.dockerignore` before `<file>.containerignore`), else the
    /// context's, as buildah's.
    pub(super) fn ignore(&self) -> BuildResult<Ignore> {
        if let Some(text) = &self.ignore_text {
            return Ok(Ignore::parse(text));
        }
        // (with no name, the Containerfile is the first of the two the
        // context has: the other one's ignore file is not its)
        let file: Option<String> = match &self.containerfile {
            Some(p) => Some(p.display().to_string()),
            // (one of a URL: no file of the context)
            None if self.containerfile_text.is_some() => None,
            None => {
                let mut found = None;
                for n in ["Containerfile", "Dockerfile"] {
                    if self.read(Path::new(n), parse::MAX_FILE)?.is_some() {
                        found = Some(n.to_string());
                        break;
                    }
                }
                found
            }
        };
        let names: Vec<String> = file
            .iter()
            .flat_map(|f| [format!("{f}.dockerignore"), format!("{f}.containerignore")])
            .chain(IGNORE_FILES.map(String::from))
            .collect();
        self.first_ignore(&names)
    }

    /// The ignore file of the named context at `dir`, as BuildKit reads the
    /// one of each of its directory contexts.
    pub(super) fn ignore_of_dir(dir: &Path) -> BuildResult<Ignore> {
        Self::new(dir, None)?.first_ignore(&IGNORE_FILES.map(String::from))
    }

    /// The first of the files `names` there is, else no pattern.
    fn first_ignore(&self, names: &[String]) -> BuildResult<Ignore> {
        for n in names {
            if let Some(s) = self.read(Path::new(n), parse::MAX_FILE)? {
                return Ok(Ignore::parse(&s));
            }
        }
        Ok(Ignore::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tree_is_looked_through_for_what_is_left_out() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("a/b")).unwrap();
        std::fs::create_dir_all(d.path().join("c")).unwrap();
        std::fs::write(d.path().join("a/b/secret"), "").unwrap();
        std::os::unix::fs::symlink("../c", d.path().join("a/link")).unwrap();
        let out = |rel: &str, patterns: &str| {
            let root = open_path_dir(d.path()).unwrap();
            leaves_out(root, rel, &Ignore::parse(patterns)).unwrap()
        };
        assert!(!out("", ""));
        assert!(!out("", "secret\nb"));
        assert!(out("", "a/b/secret"));
        assert!(out("", "**/secret"));
        assert!(out("", "a\n!a/b"));
        // (only what the source shows matters)
        assert!(!out("c", "a/b/secret"));
        assert!(!out("a/b", "c"));
        assert!(out("a/b", "a/b/secret"));
        assert!(out("a/b/secret", "a/b/secret"));
        assert!(out("a/link", "c"));
        assert!(out("a/link", "a/link"));
        assert!(!out("nothing", "a"));
    }
}
