// SPDX-License-Identifier: Apache-2.0
//! The changes in a directory as the tar stream of a layer
//! (`velarx_archive::dirtar`), with the image below given by the tree of a
//! driver: [`lower`] and [`below_entry`] make what the walk takes of an
//! `ImageTree` and of the entries of a table of contents.

use std::sync::Arc;
pub use velarx_archive::dirtar::*;
use velarx_fuse::view::ImageTree;
use velarx_storage::{ObjectOpener, TocEntry, TocEntryType};

/// The image `tree` of a driver below an upper directory, its objects read
/// through `objects`.
pub fn lower(tree: Arc<dyn ImageTree>, objects: Arc<dyn ObjectOpener>) -> Lower {
    Lower {
        tree: Arc::new(Tree(tree)),
        objects,
    }
}

/// An `ImageTree` as the image below of a walk.
struct Tree(Arc<dyn ImageTree>);

impl BelowTree for Tree {
    fn resolve(&self, path: &str) -> Option<usize> {
        self.0.resolve(path)
    }

    fn node(&self, id: usize) -> Option<BelowNode> {
        let n = self.0.node(id)?;
        Some(BelowNode {
            entry: below_entry(&n.entry),
            nlink: n.nlink,
            key: n.key,
        })
    }

    fn children(&self, dir: usize) -> std::io::Result<Vec<(String, usize)>> {
        self.0.children(dir)
    }
}

/// The entry `e` of a table of contents as the walk takes it: its xattrs
/// that go in a layer (not the overlay's or SELinux's), sorted.
pub fn below_entry(e: &TocEntry) -> BelowEntry {
    use base64::Engine;
    let mut xattrs: Vec<(Vec<u8>, Vec<u8>)> = e
        .xattrs
        .iter()
        .filter(|(k, _)| !velarx_fuse::hidden_xattr(k))
        .filter_map(|(k, v)| {
            base64::engine::general_purpose::STANDARD
                .decode(v)
                .ok()
                .map(|v| (k.as_bytes().to_vec(), v))
        })
        .collect();
    xattrs.sort();
    BelowEntry {
        kind: match e.entry_type {
            TocEntryType::Dir => BelowKind::Dir,
            TocEntryType::Reg => BelowKind::Reg,
            TocEntryType::Chunk => BelowKind::Chunk,
            TocEntryType::Hardlink => BelowKind::Hardlink,
            TocEntryType::Symlink => BelowKind::Symlink,
            TocEntryType::Char => BelowKind::Char,
            TocEntryType::Block => BelowKind::Block,
            TocEntryType::Fifo => BelowKind::Fifo,
        },
        mode: e.mode,
        uid: e.uid,
        gid: e.gid,
        mtime: e.mtime().0,
        xattrs,
        size: e.size,
        link_name: e.link_name.clone(),
        dev_major: e.dev_major.unwrap_or(0),
        dev_minor: e.dev_minor.unwrap_or(0),
        key: e.verity(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::fd::AsFd;
    use rustix::fd::OwnedFd;
    use rustix::fs::{openat, Mode, OFlags};
    use std::collections::HashMap;
    use std::ffi::CString;
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    fn entries(tar: &[u8]) -> Vec<(String, tar::EntryType, Option<String>)> {
        tar::Archive::new(tar)
            .entries()
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                (
                    e.path().unwrap().to_string_lossy().to_string(),
                    e.header().entry_type(),
                    e.link_name()
                        .unwrap()
                        .map(|l| l.to_string_lossy().to_string()),
                )
            })
            .collect()
    }

    fn open(dir: &std::path::Path) -> OwnedFd {
        openat(
            rustix::fs::CWD,
            dir,
            OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .unwrap()
    }

    fn run(dir: &std::path::Path, opts: &Options) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        write(open(dir).as_fd(), opts, &mut out)?;
        Ok(out)
    }

    /// The xattrs of a root taken from the image go in the tar in the same
    /// order whatever the order of the map they are kept in.
    #[test]
    fn root_xattrs_are_sorted() {
        use base64::Engine;
        let tmp = tempfile::tempdir().unwrap();
        let build = |e: velarx_storage::TocEntry| {
            let opts = Options {
                root: Root::Always,
                below: Some(Arc::new(below_entry(&e))),
                ..Options::default()
            };
            run(tmp.path(), &opts).unwrap()
        };
        let first = (0..32)
            .map(|_| {
                let mut e = velarx_fuse::dir_entry("");
                e.mode = 0o755;
                for i in 0..16 {
                    let v = base64::engine::general_purpose::STANDARD.encode([i as u8]);
                    e.xattrs.insert(format!("user.k{i}"), v);
                }
                build(e)
            })
            .collect::<Vec<_>>();
        assert!(first.windows(2).all(|w| w[0] == w[1]));
    }

    fn set_xattr(path: &std::path::Path, name: &str, value: &[u8]) -> bool {
        let path = CString::new(path.as_os_str().as_bytes()).unwrap();
        let name = CString::new(name).unwrap();
        rustix::fs::lsetxattr(&path, &name, value, rustix::fs::XattrFlags::empty()).is_ok()
    }

    /// Objects that are no files of the engine's store to open by path:
    /// each is read back as a copy in an unnamed file, as the default
    /// `open_object` of a driver does, and counted.
    struct Spooled {
        store: Arc<velarx_storage::FileStore>,
        opened: std::sync::atomic::AtomicUsize,
    }

    impl velarx_storage::ObjectOpener for Spooled {
        fn object_file(&self, key: &str, size: u64) -> io::Result<std::fs::File> {
            use std::io::Seek;
            let mut file = self.store.object_file(key, size)?;
            let mut copy = tempfile::tempfile()?;
            io::copy(&mut file, &mut copy)?;
            copy.rewind()?;
            self.opened
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(copy)
        }
    }

    /// The image below: the files `etc/old` and `opt/d/{a,b}` (and an empty
    /// `run`), with their
    /// data in a store.
    fn lower(tmp: &std::path::Path) -> (Arc<Lower>, Vec<(&'static str, Vec<u8>)>) {
        let (lower, files, _) = lower_with(tmp);
        (lower, files)
    }

    /// What a test layer is: the layer, its files, and the objects it reads through.
    type Built = (Arc<Lower>, Vec<(&'static str, Vec<u8>)>, Arc<Spooled>);

    /// [`lower`], and the objects it reads through.
    fn lower_with(tmp: &std::path::Path) -> Built {
        lower_of(tmp, false)
    }

    /// [`lower_with`], and with `linked` the file `opt/d/a` is a hard link to
    /// `etc/old`.
    fn lower_of(tmp: &std::path::Path, linked: bool) -> Built {
        use velarx_storage::{Toc, TocEntryType};
        let store = Arc::new(velarx_storage::FileStore::new(tmp.join("files")).unwrap());
        let mut entries = Vec::new();
        let mut files = Vec::new();
        for (name, data) in [
            ("etc/old", b"old content".to_vec()),
            ("opt/d/a", b"aaa".to_vec()),
            ("opt/d/b", b"bbbb".to_vec()),
        ] {
            let digest = store
                .put(velarx_types::digest::Algorithm::Sha256, &data)
                .unwrap();
            let mut e = velarx_fuse::dir_entry(name);
            e.entry_type = TocEntryType::Reg;
            (e.mode, e.size, e.fsverity) =
                (0o644, data.len() as u64, velarx_storage::to_toc(&digest));
            if linked && name == "opt/d/a" {
                e.entry_type = TocEntryType::Hardlink;
                (e.size, e.fsverity) = (0, None);
                e.link_name = Some("etc/old".into());
            }
            entries.push(e);
            files.push((name, data));
        }
        for d in ["etc", "opt", "opt/d", "run"] {
            let mut e = velarx_fuse::dir_entry(d);
            e.mode = 0o755;
            entries.insert(0, e);
        }
        let toc = Toc {
            version: 1,
            entries,
            tar_split_digest: None,
        };
        let image = velarx_fuse::layer_erofs::layer_image(&toc.entries)
            .unwrap()
            .image;
        let tree = velarx_fuse::view::ImageView::new(vec![velarx_fuse::erofs_tree::Layer::open(
            Box::new(image),
        )
        .unwrap()]);
        let objects = Arc::new(Spooled {
            store,
            opened: Default::default(),
        });
        (
            Arc::new(super::lower(Arc::new(tree), objects.clone())),
            files,
            objects,
        )
    }

    /// The upper directory of an overlay with metacopy: a file whose metadata
    /// changed and one renamed, without their data, and a directory renamed,
    /// without what it holds.
    fn metacopy_upper(p: &std::path::Path) -> bool {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(p.join("etc")).unwrap();
        std::fs::create_dir_all(p.join("opt/ren")).unwrap();
        // chmod of etc/old: the data stays below
        std::fs::write(p.join("etc/old"), "").unwrap();
        std::fs::set_permissions(p.join("etc/old"), std::fs::Permissions::from_mode(0o600))
            .unwrap();
        let mut ok = set_xattr(&p.join("etc/old"), "user.overlay.metacopy", b"");
        ok &= set_xattr(&p.join("etc/old"), "user.overlay.redirect", b"/etc/old");
        // etc/moved was etc/old, and etc/old is deleted
        std::fs::write(p.join("etc/moved"), "").unwrap();
        ok &= set_xattr(&p.join("etc/moved"), "user.overlay.metacopy", b"");
        ok &= set_xattr(&p.join("etc/moved"), "user.overlay.redirect", b"old");
        // opt/ren was opt/d, with a new file, and b deleted
        std::fs::write(p.join("opt/ren/new"), "n").unwrap();
        std::fs::write(p.join("opt/ren/b"), "").unwrap();
        ok &= set_xattr(&p.join("opt/ren/b"), "user.overlay.whiteout", b"y");
        ok & set_xattr(&p.join("opt/ren"), "user.overlay.redirect", b"/opt/d")
    }

    /// An engine file is no change of the container, but the removal of
    /// one the image has is.
    #[test]
    fn test_an_engine_file_removed_from_the_image_is_a_whiteout() {
        let d = tempfile::tempdir().unwrap();
        let upper = d.path().join("upper");
        std::fs::create_dir_all(upper.join("etc")).unwrap();
        let mut ok = true;
        for name in ["old", "hosts"] {
            std::fs::write(upper.join("etc").join(name), "").unwrap();
            ok &= set_xattr(&upper.join("etc").join(name), "user.overlay.whiteout", b"y");
        }
        std::fs::write(upper.join("etc/resolv.conf"), "nameserver 1.1.1.1").unwrap();
        if !ok {
            eprintln!("skipped: no user xattrs here");
            return;
        }
        let (lower, _) = lower(d.path());
        let opts = Options {
            lower: Some(lower),
            exclude: ["/etc/old", "/etc/hosts", "/etc/resolv.conf"]
                .map(String::from)
                .to_vec(),
            ..Default::default()
        };
        let names: Vec<String> = entries(&run(&upper, &opts).unwrap())
            .into_iter()
            .map(|e| e.0)
            .collect();
        assert_eq!(names, ["etc/", "etc/.wh.old"]);
    }

    #[test]
    fn test_the_data_of_metadata_only_files_and_the_content_of_renamed_directories() {
        let d = tempfile::tempdir().unwrap();
        let upper = d.path().join("upper");
        if !metacopy_upper(&upper) {
            eprintln!("skipped: no user xattrs here");
            return;
        }
        let (lower, _, objects) = lower_with(d.path());
        let opts = Options {
            lower: Some(lower),
            ..Default::default()
        };
        let tar = run(&upper, &opts).unwrap();
        // (the content of the image below is read through its objects)
        assert!(objects.opened.load(std::sync::atomic::Ordering::SeqCst) >= 2);
        let mut got: Vec<(String, String)> = Vec::new();
        for e in tar::Archive::new(tar.as_slice()).entries().unwrap() {
            let mut e = e.unwrap();
            let mut data = String::new();
            std::io::Read::read_to_string(&mut e, &mut data).unwrap();
            got.push((e.path().unwrap().to_string_lossy().into_owned(), data));
        }
        let got: HashMap<_, _> = got.into_iter().collect();
        // the data comes from the store
        assert_eq!(got["etc/old"], "old content");
        assert_eq!(got["etc/moved"], "old content");
        // the directory renamed has what it held, but what was deleted in it
        assert_eq!(got["opt/ren/a"], "aaa");
        assert_eq!(got["opt/ren/new"], "n");
        assert!(!got.contains_key("opt/ren/b"));
        assert!(!got.contains_key("opt/ren/.wh.b"));
        // and the mode is the upper file's
        let mut a = tar::Archive::new(tar.as_slice());
        let old = a
            .entries()
            .unwrap()
            .map(|e| e.unwrap())
            .find(|e| e.path().unwrap().to_str() == Some("etc/old"))
            .unwrap();
        assert_eq!(old.header().mode().unwrap() & 0o7777, 0o600);
        // without the image they are not understood
        assert!(run(&upper, &Options::default()).is_err());

        // the changes
        let list = changes(open(&upper).as_fd(), &opts).unwrap();
        let list: Vec<String> = list
            .iter()
            .map(|(p, c)| format!("{} {p}", c.letter()))
            .collect();
        assert_eq!(
            list,
            [
                "C /etc",
                "A /etc/moved",
                "C /etc/old",
                "C /opt",
                "A /opt/ren",
                "A /opt/ren/a",
                "A /opt/ren/new",
            ]
        );
    }

    #[test]
    fn an_opaque_mount_point_the_image_lacks_is_not_a_change() {
        let d = tempfile::tempdir().unwrap();
        let upper = d.path().join("upper");
        // the runtime made /mnt/point (/mnt is not in the image) and
        // /opt/point (/opt is, and the step made it opaque)
        std::fs::create_dir_all(upper.join("mnt/point")).unwrap();
        std::fs::create_dir_all(upper.join("opt/point")).unwrap();
        if !(set_xattr(&upper.join("mnt"), "user.overlay.opaque", b"y")
            && set_xattr(&upper.join("opt"), "user.overlay.opaque", b"y"))
        {
            eprintln!("skipped: no user xattrs here");
            return;
        }
        let (lower, _) = lower(d.path());
        let opts = Options {
            lower: Some(lower),
            exclude: vec!["/mnt/point".into(), "/opt/point".into()],
            ..Default::default()
        };
        let tar = run(&upper, &opts).unwrap();
        let e = entries(&tar);
        let names: Vec<_> = e.iter().map(|e| e.0.as_str()).collect();
        // (an opaque directory over one of the image hides it: a change)
        assert_eq!(names, ["opt/", "opt/.wh..wh..opq"]);
        // the marker has an owner, root, as every reader of a tar reads it
        let mut ar = tar::Archive::new(&tar[..]);
        let marker = ar.entries().unwrap().nth(1).unwrap().unwrap();
        assert_eq!(
            (
                marker.header().uid().unwrap(),
                marker.header().gid().unwrap()
            ),
            (0, 0)
        );
    }

    #[test]
    fn test_a_directory_with_only_engine_files_is_not_a_change() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path();
        std::fs::create_dir_all(p.join("etc")).unwrap();
        std::fs::create_dir_all(p.join("run")).unwrap();
        std::fs::write(p.join("etc/hosts"), "x").unwrap();
        std::fs::write(p.join("etc/resolv.conf"), "x").unwrap();
        std::fs::write(p.join("run/.containerenv"), "").unwrap();
        std::fs::write(p.join("new"), "n").unwrap();
        let store_dir = tempfile::tempdir().unwrap();
        let (below, _) = lower(store_dir.path());
        let opts = Options {
            exclude: ENGINE_FILES.iter().map(|s| s.to_string()).collect(),
            lower: Some(below),
            ..Default::default()
        };
        let e = entries(&run(p, &opts).unwrap());
        let names: Vec<_> = e.iter().map(|e| e.0.as_str()).collect();
        assert_eq!(names, ["new"]);
        // Another file in /etc keeps the directory.
        std::fs::write(p.join("etc/motd"), "m").unwrap();
        let e = entries(&run(p, &opts).unwrap());
        let names: Vec<_> = e.iter().map(|e| e.0.as_str()).collect();
        assert_eq!(names, ["etc/", "etc/motd", "new"]);

        let list = changes(open(p).as_fd(), &opts).unwrap();
        assert_eq!(
            list,
            [
                ("/etc".to_string(), Change::Modified),
                ("/etc/motd".to_string(), Change::Added),
                ("/new".to_string(), Change::Added)
            ]
        );
    }

    #[test]
    fn test_a_directory_as_the_image_has_it_is_not_a_change() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let d = tempfile::tempdir().unwrap();
        let p = d.path();
        std::fs::create_dir_all(p.join("opt/d")).unwrap();
        std::fs::write(p.join("opt/d/a"), "new").unwrap();
        // as the overlay copies them up: the mode and time of the image
        for dir in ["opt/d", "opt"] {
            std::fs::set_permissions(p.join(dir), std::fs::Permissions::from_mode(0o755)).unwrap();
            let f = std::fs::File::open(p.join(dir)).unwrap();
            f.set_modified(std::time::UNIX_EPOCH).unwrap();
        }
        let store_dir = tempfile::tempdir().unwrap();
        let (below, _) = lower(store_dir.path());
        let meta = std::fs::metadata(p).unwrap();
        let root = |host| {
            vec![IdRange {
                container: 0,
                host,
                size: 1,
            }]
        };
        let opts = Options {
            lower: Some(below),
            uid_map: root(meta.uid()),
            gid_map: root(meta.gid()),
            ..Default::default()
        };
        let list = changes(open(p).as_fd(), &opts).unwrap();
        assert_eq!(list, [("/opt/d/a".to_string(), Change::Modified)]);
        // another mode is a change of the directory
        std::fs::set_permissions(p.join("opt"), std::fs::Permissions::from_mode(0o700)).unwrap();
        let list = changes(open(p).as_fd(), &opts).unwrap();
        assert_eq!(
            list,
            [
                ("/opt".to_string(), Change::Modified),
                ("/opt/d/a".to_string(), Change::Modified)
            ]
        );
    }

    #[test]
    fn test_long_names_and_the_layer_writer() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path();
        let long = "d".repeat(120);
        std::fs::create_dir(p.join(&long)).unwrap();
        std::fs::write(p.join(&long).join("f".repeat(150)), "data").unwrap();
        symlink("t".repeat(200), p.join("link")).unwrap();
        let tar = run(p, &Options::default()).unwrap();
        let e = entries(&tar);
        assert_eq!(e[1].0, format!("{long}/{}", "f".repeat(150)));
        assert_eq!(e[2].2.as_deref(), Some("t".repeat(200).as_str()));
        // The stream is one the layer writer takes.
        let mut out = Vec::new();
        let w = crate::layer::writer::write_layer(
            &tar[..],
            velarx_types::digest::Algorithm::Sha256,
            crate::layer::writer::Compression::ZstdChunked,
            &mut out,
        )
        .unwrap();
        assert_eq!(w.diff_id, crate::sha256(&tar));
    }

    /// A directory the container renamed: what the image has below it is in
    /// the layer in the order of the image, the parents first.
    #[test]
    fn test_a_renamed_directory_has_the_entries_of_the_image_in_order() {
        let d = tempfile::tempdir().unwrap();
        let upper = d.path().join("upper");
        std::fs::create_dir_all(upper.join("ren")).unwrap();
        if !set_xattr(&upper.join("ren"), "user.overlay.redirect", b"/opt") {
            eprintln!("skipped: no user xattrs here");
            return;
        }
        let (lower, _) = lower(d.path());
        let opts = Options {
            lower: Some(lower),
            ..Default::default()
        };
        let names: Vec<String> = entries(&run(&upper, &opts).unwrap())
            .into_iter()
            .map(|e| e.0)
            .collect();
        assert_eq!(names, ["ren/", "ren/d/", "ren/d/a", "ren/d/b"]);
    }

    /// The layer of an upper directory, or the reason it is not one: the
    /// walk, its entries in the order of the tar, and the rules of the tar.
    /// Each entry as its name, a `*` and the target for a link, and its size.
    fn layer_of(
        tmp: &std::path::Path,
        upper: &std::path::Path,
        opts: &Options,
    ) -> io::Result<Vec<(String, u64)>> {
        let session = crate::pull::session::Session::create(
            &tmp.join("staging"),
            Arc::new(velarx_storage::FileStore::new(tmp.join("store")).unwrap()),
        )
        .unwrap();
        let sink: Arc<crate::pull::session::Session> = session;
        let (made, _) = crate::pull::made::from_dir(
            open(upper).as_fd(),
            opts,
            &sink,
            velarx_types::digest::Algorithm::Sha256,
            u64::MAX,
            &Default::default(),
            Box::new(|_| Ok(())),
        )?;
        Ok(made
            .toc
            .entries
            .iter()
            .map(|e| match &e.link_name {
                Some(l) => (format!("{}*{l}", e.name), e.size),
                None => (e.name.clone(), e.size),
            })
            .collect())
    }

    /// The image has `etc/old` and `opt/d/a`, one file; the upper renames
    /// the directories so that the walk gives the path that is later in the
    /// tar first: `aaa` is `opt`, and `aaa/n`, in it, is `etc`.  The walk
    /// gives what `aaa` has of its own and its `n` before what `aaa` has of
    /// `opt`, so `aaa/n/old` is where the file is and `aaa/d/a` a link to
    /// it.  In the tar the first path of the file is `aaa/d/a`: it has the
    /// file, and `aaa/n/old` is the link.
    #[test]
    fn test_the_first_path_in_the_tar_of_a_hard_linked_pair_has_the_file() {
        let d = tempfile::tempdir().unwrap();
        let upper = d.path().join("upper");
        std::fs::create_dir_all(upper.join("aaa/n")).unwrap();
        // another file of two paths, in order, in the same layer
        std::fs::write(upper.join("zz1"), "pair").unwrap();
        std::fs::hard_link(upper.join("zz1"), upper.join("zz2")).unwrap();
        if !set_xattr(&upper.join("aaa"), "user.overlay.redirect", b"/opt")
            || !set_xattr(&upper.join("aaa/n"), "user.overlay.redirect", b"/etc")
        {
            eprintln!("skipped: no user xattrs here");
            return;
        }
        let (lower, _, _) = lower_of(d.path(), true);
        let opts = Options {
            lower: Some(lower),
            ..Default::default()
        };
        let walked = record(open(&upper).as_fd(), &opts).unwrap();
        let paths = |entries: &[Recorded]| -> Vec<String> {
            entries.iter().map(|e| e.path.clone()).collect()
        };
        assert_eq!(
            paths(&walked),
            [
                "aaa/",
                "aaa/n/",
                "aaa/n/old",
                "aaa/d/",
                "aaa/d/a",
                "aaa/d/b",
                "zz1",
                "zz2"
            ]
        );
        // (the content of `etc/old` is 11 bytes, and not the size of the
        // link of the image)
        assert_eq!(
            layer_of(d.path(), &upper, &opts).unwrap(),
            [
                ("./aaa/".to_string(), 0),
                ("./aaa/d/".to_string(), 0),
                ("./aaa/d/a".to_string(), 11),
                ("./aaa/d/b".to_string(), 4),
                ("./aaa/n/".to_string(), 0),
                ("./aaa/n/old*./aaa/d/a".to_string(), 0),
                ("./zz1".to_string(), 4),
                ("./zz2*./zz1".to_string(), 0),
            ]
        );
    }

    /// The paths of a file the container made, three of them, recorded with
    /// the file at the one that is last in the tar and the others links to
    /// it (the order the walk of a renamed directory can give): the first
    /// in the tar has the file, with its bytes read from the upper
    /// directory, and the other two are links to it.
    #[test]
    fn test_the_first_of_three_paths_of_an_upper_file_has_the_content() {
        let d = tempfile::tempdir().unwrap();
        let upper = d.path().join("upper");
        std::fs::create_dir_all(&upper).unwrap();
        std::fs::write(upper.join("f1"), "upper bytes").unwrap();
        std::fs::hard_link(upper.join("f1"), upper.join("f2")).unwrap();
        std::fs::hard_link(upper.join("f1"), upper.join("f3")).unwrap();
        let opts = Options::default();
        let mut entries = record(open(&upper).as_fd(), &opts).unwrap();
        // (f1 has the file and f2, f3 are links to it: now it is in the
        // order ccc, bbb, aaa)
        for (e, name) in entries.iter_mut().zip(["ccc", "bbb", "aaa"]) {
            e.path = name.to_string();
            if e.link.is_some() {
                e.link = Some(PathBuf::from("ccc"));
            }
        }
        sort_canonical(&mut entries);
        let session = crate::pull::session::Session::create(
            &d.path().join("staging"),
            Arc::new(velarx_storage::FileStore::new(d.path().join("store")).unwrap()),
        )
        .unwrap();
        let sink: Arc<crate::pull::session::Session> = session;
        let dir = open(&upper);
        let (made, _) = crate::pull::made::from_walk(
            &sink,
            velarx_types::digest::Algorithm::Sha256,
            u64::MAX,
            Box::new(|_| Ok(())),
            |out| entries.iter().try_for_each(|e| replay(e, dir.as_fd(), out)),
        )
        .unwrap();
        let layer: Vec<_> = made
            .toc
            .entries
            .iter()
            .map(|e| (e.name.clone(), e.link_name.clone(), e.size))
            .collect();
        assert_eq!(
            layer,
            [
                ("./aaa".to_string(), None, 11),
                ("./bbb".to_string(), Some("./aaa".to_string()), 0),
                ("./ccc".to_string(), Some("./aaa".to_string()), 0),
            ]
        );
    }

    /// The same file when the walk gives the first path in the tar first:
    /// nothing changes, `ccc/d/a` is the link.
    #[test]
    fn test_a_hard_linked_pair_in_the_order_of_the_walk_is_as_it_was() {
        let d = tempfile::tempdir().unwrap();
        let upper = d.path().join("upper");
        for dir in ["aaa", "ccc"] {
            std::fs::create_dir_all(upper.join(dir)).unwrap();
        }
        std::fs::write(upper.join("bbb"), "").unwrap();
        if !set_xattr(&upper.join("aaa"), "user.overlay.redirect", b"/etc")
            || !set_xattr(&upper.join("ccc"), "user.overlay.redirect", b"/opt")
            || !set_xattr(&upper.join("bbb"), "user.overlay.whiteout", b"y")
        {
            eprintln!("skipped: no user xattrs here");
            return;
        }
        let (lower, _, _) = lower_of(d.path(), true);
        let opts = Options {
            lower: Some(lower),
            ..Default::default()
        };
        assert_eq!(
            layer_of(d.path(), &upper, &opts).unwrap(),
            [
                ("./.wh.bbb".to_string(), 0),
                ("./aaa/".to_string(), 0),
                ("./aaa/old".to_string(), 11),
                ("./ccc/".to_string(), 0),
                ("./ccc/d/".to_string(), 0),
                ("./ccc/d/a*./aaa/old".to_string(), 0),
                ("./ccc/d/b".to_string(), 4),
            ]
        );
    }

    /// A whiteout between the two renamed directories that hold the paths
    /// of a hard-linked file goes where its name says, and the pair stays in
    /// order.
    #[test]
    fn test_a_hard_linked_pair_across_a_whiteout_is_in_order() {
        let d = tempfile::tempdir().unwrap();
        let upper = d.path().join("upper");
        for dir in ["aaa", "ccc"] {
            std::fs::create_dir_all(upper.join(dir)).unwrap();
        }
        std::fs::write(upper.join("bbb"), "").unwrap();
        if !set_xattr(&upper.join("aaa"), "user.overlay.redirect", b"/opt")
            || !set_xattr(&upper.join("ccc"), "user.overlay.redirect", b"/etc")
            || !set_xattr(&upper.join("bbb"), "user.overlay.whiteout", b"y")
        {
            eprintln!("skipped: no user xattrs here");
            return;
        }
        let (lower, _, _) = lower_of(d.path(), true);
        let opts = Options {
            lower: Some(lower),
            ..Default::default()
        };
        let names: Vec<_> = layer_of(d.path(), &upper, &opts)
            .unwrap()
            .into_iter()
            .map(|e| e.0)
            .collect();
        assert_eq!(
            names,
            [
                "./.wh.bbb",
                "./aaa/",
                "./aaa/d/",
                "./aaa/d/a",
                "./aaa/d/b",
                "./ccc/",
                "./ccc/old*./aaa/d/a"
            ]
        );
    }
}
