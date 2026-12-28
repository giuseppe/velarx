// SPDX-License-Identifier: Apache-2.0
//! The paths of a COPY: the mark of `--parents` in its source, and which
//! path a destination is.

use super::{find, is_dot, Span};

/// `COPY --parents`: the number of components of the source before its
/// first `/./` (the path is kept from there); 0 when it has no mark.  The
/// components are those between `/`, but the empty ones and a `.` at the
/// start.
pub fn pivot(s: &[u8]) -> usize {
    let mut n = 0;
    let mut found = false;
    let mut i = 0;
    while i <= s.len() && !found {
        let end = find(s, i, s.len(), b'/');
        let part = Span { start: i, end };
        if part.start >= part.end {
        } else if is_dot(s, part) {
            found = i > 0;
        } else {
            n += 1;
        }
        i = end + 1;
    }
    if found {
        n
    } else {
        0
    }
}

/// What the last component of a destination is in the image.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub enum Last {
    /// No entry.
    Missing,
    /// A directory.
    Dir,
    /// A link.
    Link,
    /// Any other file.
    Other,
}

/// Where a COPY writes a destination, from what its last component is.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub enum Dest {
    /// The path with its parents resolved and the last component as it
    /// is, `dir` when it is a directory.
    Literal { dir: bool },
    /// The path the link of the last component resolves to, a directory.
    Target,
}

/// A link in the last component is followed only to a directory (a link to
/// a file, or to nothing, is replaced as a file is); `target_dir` is whether
/// what the link resolves to is a directory.
pub fn dest(last: Last, target_dir: bool) -> Dest {
    match last {
        Last::Missing | Last::Other => Dest::Literal { dir: false },
        Last::Dir => Dest::Literal { dir: true },
        Last::Link => {
            if target_dir {
                Dest::Target
            } else {
                Dest::Literal { dir: false }
            }
        }
    }
}
