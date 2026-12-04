// SPDX-License-Identifier: Apache-2.0
//! Paths compared as text: no file system is looked at.

/// The path with its `.`, `..` and repeated `/` resolved, as Go's
/// `filepath.Clean` does: an absolute path never goes above `/`, a relative
/// one keeps the `..` it cannot resolve, and the empty path is `.`.
pub fn clean(path: &str) -> String {
    let rooted = path.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => match parts.last() {
                Some(&last) if last != ".." => {
                    parts.pop();
                }
                _ if rooted => {}
                _ => parts.push(".."),
            },
            p => parts.push(p),
        }
    }
    let joined = parts.join("/");
    match (rooted, joined.is_empty()) {
        (true, _) => format!("/{joined}"),
        (false, true) => ".".to_string(),
        (false, false) => joined,
    }
}

/// `path` made absolute below `/` and then cleaned: `..` never leaves the
/// root.
pub fn clean_rooted(path: &str) -> String {
    clean(&format!("/{path}"))
}

/// The number of components of the clean `path`: `/` has none.
pub fn depth(path: &str) -> usize {
    clean(path).split('/').filter(|c| !c.is_empty()).count()
}

/// Sort `mounts` by the depth of their destination (`dest` gives it), the
/// way podman's `sortMounts` does: a mount is made before those under it,
/// and mounts of one depth keep their order.  The one order of the
/// spec the engine generates, of an adjustment of a plugin and of the
/// injection of a CDI device.
pub fn sort_mounts<T>(mounts: &mut [T], dest: impl Fn(&T) -> &str) {
    mounts.sort_by_cached_key(|m| depth(dest(m)));
}

/// Whether the clean path `path` is `base` or below it.
pub fn at_or_under(path: &str, base: &str) -> bool {
    if base == "/" {
        return path.starts_with('/');
    }
    path == base
        || path
            .strip_prefix(base)
            .is_some_and(|rest| rest.starts_with('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_is_cleaned_as_go_cleans_it() {
        for (path, want) in [
            ("/", "/"),
            ("", "."),
            ("//a//b/", "/a/b"),
            ("/a/./b/../c", "/a/c"),
            ("/../..", "/"),
            ("/a/../../b", "/b"),
            ("a/../..", ".."),
            ("../a", "../a"),
            ("a/b/..", "a"),
            ("/proc/../sys/x", "/sys/x"),
            (".", "."),
            ("./", "."),
            ("a", "a"),
            ("a/", "a"),
            ("./a//b/./", "a/b"),
            ("a/../b", "b"),
            ("a/b/../../c/d", "c/d"),
            ("a/..", "."),
            ("..", ".."),
            ("a/../../b", "../b"),
            ("/a", "/a"),
            ("/../a", "/a"),
        ] {
            assert_eq!(clean(path), want, "{path:?}");
        }
    }

    #[test]
    fn a_rooted_clean_never_leaves_the_root() {
        for (path, want) in [
            ("", "/"),
            ("a/../..", "/"),
            ("../x", "/x"),
            ("/a//b/./c/", "/a/b/c"),
            ("a/b", "/a/b"),
        ] {
            assert_eq!(clean_rooted(path), want, "{path:?}");
        }
    }

    #[test]
    fn at_or_under_is_by_component() {
        assert!(at_or_under("/proc", "/proc"));
        assert!(at_or_under("/proc/1", "/proc"));
        assert!(!at_or_under("/procfs", "/proc"));
        assert!(!at_or_under("/pro", "/proc"));
        assert!(at_or_under("/anything", "/"));
        assert!(!at_or_under("relative", "/"));
    }

    fn sorted(dests: &[&str]) -> Vec<String> {
        let mut v: Vec<String> = dests.iter().map(|d| d.to_string()).collect();
        sort_mounts(&mut v, |d| d);
        v
    }

    #[test]
    fn depth_counts_the_components_of_the_clean_path() {
        assert_eq!(depth("/"), 0);
        assert_eq!(depth("/proc"), 1);
        assert_eq!(depth("/data//a/"), 2);
        assert_eq!(depth("/a/./b/../c/d"), 3);
    }

    #[test]
    fn a_parent_is_before_what_is_under_it_and_equals_keep_their_order() {
        assert_eq!(
            sorted(&["/data/a", "/z", "/data", "/dev/pts", "/dev", "/proc", "/"]),
            ["/", "/z", "/data", "/dev", "/proc", "/data/a", "/dev/pts"]
        );
    }

    #[test]
    fn the_image_volume_and_a_nested_bind_of_the_user() {
        // -v cfg:/var/lib/mysql/my.cnf, then the image's VOLUME
        assert_eq!(
            sorted(&["/var/lib/mysql/my.cnf", "/var/lib/mysql"]),
            ["/var/lib/mysql", "/var/lib/mysql/my.cnf"]
        );
    }

    #[test]
    fn secrets_under_a_directory_that_is_mounted_later() {
        assert_eq!(sorted(&["/srv/secrets", "/srv"]), ["/srv", "/srv/secrets"]);
    }

    #[test]
    fn mounts_given_in_reverse_order_by_a_frontend() {
        assert_eq!(sorted(&["/a/b/c", "/a/b", "/a"]), ["/a", "/a/b", "/a/b/c"]);
    }
}
