// SPDX-License-Identifier: Apache-2.0
//! Paths of a container, compared as text: no file system is looked at.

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
        ] {
            assert_eq!(clean(path), want, "{path:?}");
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
}
