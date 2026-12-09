// SPDX-License-Identifier: Apache-2.0
//! Paths in the tree of an image: links followed inside the image and never
//! above its root, globs, and the destination of a COPY.

use super::*;

/// The paths of the image `pattern` matches, sorted: its glob components
/// are matched against the names of the directories, resolved in the image
/// (links followed in it).
pub(super) fn glob_in_tree(tree: &MergedTree, pattern: &str) -> Result<Vec<String>, String> {
    const MAX_MATCHES: usize = 100_000;
    let mut found = vec![String::new()];
    for c in pattern.split('/').filter(|c| !c.is_empty() && *c != ".") {
        if c == ".." {
            return Err(format!("`{pattern}` goes up"));
        }
        if !parse::has_glob(c) {
            for p in &mut found {
                p.push('/');
                p.push_str(c);
            }
            continue;
        }
        let mut next = Vec::new();
        for p in &found {
            let path = if p.is_empty() { "/" } else { p.as_str() };
            let Ok((_, Some(node))) = resolve_in_tree(tree, path) else {
                continue;
            };
            let Some(n) = tree.node(node) else { continue };
            if n.entry.entry_type != TocEntryType::Dir {
                continue;
            }
            for name in n.children.keys().filter(|name| parse::fnmatch(c, name)) {
                next.push(format!("{p}/{name}"));
                if next.len() > MAX_MATCHES {
                    return Err(format!("`{pattern}` matches too many files"));
                }
            }
        }
        found = next;
    }
    found.sort();
    Ok(found)
}

/// The node of a clean absolute path in the image, links followed
/// (absolute ones from the root of the image, `..` stopping there), and
/// the path it resolves to; `None` for the node of a path that does not
/// exist (its missing components are kept as they are).
pub(super) fn resolve_in_tree(
    tree: &MergedTree,
    path: &str,
) -> Result<(String, Option<usize>), String> {
    const MAX_LINKS: usize = 40;
    let mut todo: Vec<String> = path
        .split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .map(str::to_string)
        .rev()
        .collect();
    // The components so far and their nodes (`None` past a missing one).
    let mut stack: Vec<(String, Option<usize>)> = Vec::new();
    let mut links = 0;
    while let Some(c) = todo.pop() {
        if c == ".." {
            stack.pop();
            continue;
        }
        let parent = match stack.last() {
            None => Some(velarx_fuse::ROOT),
            Some((_, n)) => *n,
        };
        let Some(node) = parent.and_then(|p| tree.lookup(p, &c)) else {
            stack.push((c, None));
            continue;
        };
        let entry = tree.node(node).map(|n| &n.entry);
        match entry {
            Some(e) if e.entry_type == TocEntryType::Symlink => {
                links += 1;
                if links > MAX_LINKS {
                    return Err(format!("too many links to resolve `{path}`"));
                }
                let target = e.link_name.clone().unwrap_or_default();
                if target.starts_with('/') {
                    stack.clear();
                }
                todo.extend(
                    target
                        .split('/')
                        .filter(|c| !c.is_empty() && *c != ".")
                        .map(str::to_string)
                        .rev(),
                );
            }
            _ => stack.push((c, Some(node))),
        }
    }
    let resolved = format!(
        "/{}",
        stack
            .iter()
            .map(|(c, _)| c.as_str())
            .collect::<Vec<_>>()
            .join("/")
    );
    let node = match stack.last() {
        None => Some(velarx_fuse::ROOT),
        Some((_, n)) => *n,
    };
    Ok((resolved, node))
}

/// Whether `path` is in the image and no directory.
pub(super) fn is_file_in_tree(tree: &MergedTree, path: &str) -> bool {
    resolve_in_tree(tree, path)
        .ok()
        .and_then(|(_, n)| n)
        .and_then(|n| tree.node(n))
        .is_some_and(|n| n.entry.entry_type != TocEntryType::Dir)
}

/// Where a COPY writes `dst` in the image: its parents resolved (a link on
/// the way is followed, not replaced), and whether it is a directory.  The
/// last component is followed only to a directory: a link to a file is
/// replaced, as a file is.
pub(super) fn resolve_dest(tree: &MergedTree, dst: &str) -> Result<(String, bool), String> {
    let is_dir = |n: Option<usize>| {
        n.and_then(|n| tree.node(n))
            .is_some_and(|n| n.entry.entry_type == TocEntryType::Dir)
    };
    let Some((parent, name)) = dst.rsplit_once('/').filter(|(_, n)| !n.is_empty()) else {
        return Ok(("/".into(), true));
    };
    let (parent, parent_node) =
        resolve_in_tree(tree, if parent.is_empty() { "/" } else { parent })?;
    let literal = velarx_wire::cp::clean_path(&format!("{parent}/{name}"));
    let Some(node) = parent_node.and_then(|p| tree.lookup(p, name)) else {
        return Ok((literal, false));
    };
    match tree.node(node).map(|n| n.entry.entry_type) {
        Some(TocEntryType::Dir) => Ok((literal, true)),
        Some(TocEntryType::Symlink) => {
            let (target, target_node) = resolve_in_tree(tree, &literal)?;
            if is_dir(target_node) {
                Ok((target, true))
            } else {
                Ok((literal, false))
            }
        }
        _ => Ok((literal, false)),
    }
}

/// `f` with the files of the image of the layers `tocs`, as a stopped
/// container without changes has them.
pub(super) fn with_image_view<T>(
    tocs: &[Toc],
    store: &crate::services::ImageService,
    f: impl FnOnce(&MergedTree, &crate::services::cpview::StoppedView<'_>) -> std::io::Result<T>,
) -> std::io::Result<T> {
    let refs: Vec<&Toc> = tocs.iter().collect();
    let tree = MergedTree::build(&refs).map_err(std::io::Error::other)?;
    // (the files are read through the images of the layers, as a container
    // reads them)
    let images = tocs
        .iter()
        .map(|t| {
            velarx_fuse::layer_erofs::layer_image(&t.entries)
                .and_then(|b| velarx_fuse::erofs_tree::Layer::open(Box::new(b.image)))
                .map_err(std::io::Error::other)
        })
        .collect::<std::io::Result<Vec<_>>>()?;
    let image = velarx_fuse::view::ImageView::new(images);
    let empty = tempfile::tempdir()?;
    let layers: Vec<String> = Vec::new();
    let translate = velarx_fuse::IdTranslate::default();
    let objects = store.objects();
    let view = crate::services::cpview::StoppedView::overlay(
        open_path_dir(empty.path())?,
        crate::services::imagecopy::TreeSource {
            tree: &image,
            layers: &layers,
            objects: &objects,
            verity: store.verity(),
            fetcher: None,
            translate: &translate,
        },
    );
    f(&tree, &view)
}

#[cfg(test)]
mod tests {
    use super::*;
    use velarx_storage::TocEntry;

    fn tree(entries: &[(&str, Option<&str>)]) -> MergedTree {
        let entries: Vec<TocEntry> = entries
            .iter()
            .map(|(name, link)| {
                let mut e = velarx_fuse::dir_entry(name);
                if let Some(l) = link {
                    e.entry_type = TocEntryType::Symlink;
                    e.link_name = Some(l.to_string());
                } else if name.ends_with(".txt") {
                    e.entry_type = TocEntryType::Reg;
                }
                e
            })
            .collect();
        let toc = Toc {
            version: 1,
            entries,
            tar_split_digest: None,
        };
        MergedTree::build(&[&toc]).unwrap()
    }

    #[test]
    fn test_globs_in_an_image() {
        let t = tree(&[
            ("app", None),
            ("app/a.txt", None),
            ("app/b.txt", None),
            ("app/sub", None),
            ("app/sub/c.txt", None),
            ("link", Some("/app")),
            ("top.txt", None),
        ]);
        assert_eq!(
            glob_in_tree(&t, "app/*.txt").unwrap(),
            ["/app/a.txt", "/app/b.txt"]
        );
        assert_eq!(
            glob_in_tree(&t, "/*/sub/?.txt").unwrap(),
            ["/app/sub/c.txt", "/link/sub/c.txt"]
        );
        // A link to a directory is followed in the image.
        assert_eq!(glob_in_tree(&t, "link/[b]*").unwrap(), ["/link/b.txt"]);
        assert_eq!(glob_in_tree(&t, "*.txt").unwrap(), ["/top.txt"]);
        assert!(glob_in_tree(&t, "app/*.none").unwrap().is_empty());
        assert!(glob_in_tree(&t, "../*").is_err());
    }

    #[test]
    fn test_destinations_follow_the_links_of_the_image() {
        let t = tree(&[
            ("usr", None),
            ("usr/lib", None),
            ("lib", Some("usr/lib")),
            ("run", None),
            ("var", None),
            ("var/run", Some("../run")),
            ("app", None),
            ("app/file.txt", None),
            ("tolib", Some("/usr/lib")),
            ("tofile", Some("app/file.txt")),
            ("loop", Some("loop")),
            ("escape", Some("../../../../etc")),
        ]);
        let r = |p: &str| resolve_dest(&t, p).unwrap();
        assert_eq!(r("/lib/foo"), ("/usr/lib/foo".into(), false));
        assert_eq!(r("/var/run/x"), ("/run/x".into(), false));
        assert_eq!(r("/app"), ("/app".into(), true));
        assert_eq!(r("/app/file.txt"), ("/app/file.txt".into(), false));
        // A link to a directory is followed, a link to a file replaced.
        assert_eq!(r("/tolib"), ("/usr/lib".into(), true));
        assert_eq!(r("/tofile"), ("/tofile".into(), false));
        assert_eq!(r("/new/dir/x"), ("/new/dir/x".into(), false));
        assert_eq!(r("/"), ("/".into(), true));
        // `..` stops at the root of the image.
        assert_eq!(r("/escape/x"), ("/etc/x".into(), false));
        assert!(resolve_dest(&t, "/loop/x").is_err());
    }

    #[test]
    fn test_a_file_is_no_destination_of_parents() {
        let t = tree(&[
            ("app", None),
            ("app/file.txt", None),
            ("tofile", Some("app/file.txt")),
        ]);
        assert!(is_file_in_tree(&t, "/app/file.txt"));
        assert!(is_file_in_tree(&t, "/tofile"));
        assert!(!is_file_in_tree(&t, "/app"));
        assert!(!is_file_in_tree(&t, "/missing"));
    }
}
