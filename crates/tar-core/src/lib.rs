// SPDX-License-Identifier: Apache-2.0
//! The decisions of the streaming tar reader (`velarx-tarsplit`, `tar.rs`),
//! on the bytes of a header block that comes from an archive nobody vouched
//! for yet: which type of entry a block is, how many bytes of data follow it,
//! which source each field is read from, where the fields of the block lie,
//! and the limits on names and on extension headers.  Reading the stream,
//! the number fields (`velarx-tarsplit-header`) and building the `Header`
//! stay in the shell.
//!
//! Written to be translated (tools/verify): plain integers and slices,
//! index loops, no closure, no iterator adapter, no return inside a loop.
//! That every function returns for every input, and what it accepts and
//! refuses, is proved in Lean (tools/verify/tar-core).

/// The size of a tar block, and of a header.
pub const BLOCK: usize = 512;

/// Longest path or link target accepted.
pub const MAX_NAME_LEN: usize = 4096;

/// The most components of the name of an entry: deeper than any image
/// needs, and well below what a name of `MAX_NAME_LEN` bytes can hold.
pub const MAX_PATH_DEPTH: usize = 512;

/// The most entries of a layer, as many as a pull takes.
pub const MAX_ENTRIES: usize = 4 << 20;

/// Largest PAX extended header or GNU long name record accepted.
pub const MAX_EXTENSION_SIZE: u64 = 1024 * 1024;

/// Extension headers (PAX, GNU long name) before the header they belong to.
pub const MAX_EXTENSION_HEADERS: usize = 16;

/// The mask of the permission bits, with setuid, setgid and sticky.
pub const MODE_MASK: u64 = 0o7777;

/// The type of an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A regular file, with content.
    Regular,
    /// A directory.
    Directory,
    /// A symbolic link.
    Symlink,
    /// A hard link.
    Hardlink,
    /// A character device.
    Char,
    /// A block device.
    Block,
    /// A named pipe.
    Fifo,
}

/// What a type flag makes of a header block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// `x`: the PAX records of the next entry.
    Pax,
    /// `g`: global PAX records, which are not applied.
    Global,
    /// `L`: the GNU long name of the next entry.
    GnuName,
    /// `K`: the GNU long link target of the next entry.
    GnuLink,
    /// An entry of this type (`\0` is taken as a regular file for now:
    /// see [`settle_kind`]).
    Entry(Kind),
}

/// Why a header is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// A sparse file (type `S`).
    Sparse,
    /// A type this reader does not know, with its flag.
    Unsupported(u8),
    /// An extension header larger than [`MAX_EXTENSION_SIZE`].
    ExtensionTooLarge,
    /// More than [`MAX_EXTENSION_HEADERS`] extension headers in a row.
    TooManyExtensions,
    /// A name or a link target longer than [`MAX_NAME_LEN`].
    NameTooLong,
    /// A name with more than [`MAX_PATH_DEPTH`] components.
    NameTooDeep,
    /// A name with a NUL byte.
    NulInName,
}

/// What the type flag of a header block says.  The flags of the other
/// extension types are never an entry; `S` and every flag not listed are
/// refused.  `\0` and `7` are regular files, as for Go's `archive/tar`.
pub fn classify(flag: u8) -> Result<Class, Refusal> {
    match flag {
        b'x' => Ok(Class::Pax),
        b'g' => Ok(Class::Global),
        b'L' => Ok(Class::GnuName),
        b'K' => Ok(Class::GnuLink),
        0 | b'0' | b'7' => Ok(Class::Entry(Kind::Regular)),
        b'1' => Ok(Class::Entry(Kind::Hardlink)),
        b'2' => Ok(Class::Entry(Kind::Symlink)),
        b'3' => Ok(Class::Entry(Kind::Char)),
        b'4' => Ok(Class::Entry(Kind::Block)),
        b'5' => Ok(Class::Entry(Kind::Directory)),
        b'6' => Ok(Class::Entry(Kind::Fifo)),
        b'S' => Err(Refusal::Sparse),
        other => Err(Refusal::Unsupported(other)),
    }
}

/// The type of an entry once its name is known: an old-style regular file
/// (flag `\0`) whose name ends with `/` is a directory (Go's `reader.go`
/// 146-152 does the same), every other type stays.
pub fn settle_kind(kind: Kind, flag: u8, path: &[u8]) -> Kind {
    match kind {
        Kind::Regular if flag == 0 && !path.is_empty() && path[path.len() - 1] == b'/' => {
            Kind::Directory
        }
        _ => kind,
    }
}

/// The size of the data that follows the header: only a regular file has
/// any, whatever the size field or a PAX `size` record says (a header-only
/// entry must not swallow the headers after it).  For a regular file it is
/// the PAX `size` if there is one, else the size field.
pub fn entry_size(kind: Kind, size_field: u64, pax_size: Option<u64>) -> u64 {
    match kind {
        Kind::Regular => match pax_size {
            Some(size) => size,
            None => size_field,
        },
        _ => 0,
    }
}

/// Where a property of an entry is read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// A GNU long name or link record.
    Gnu,
    /// A PAX record.
    Pax,
    /// The field of the header block.
    Header,
}

/// The source of a property, given which of the extensions set it: a GNU
/// record wins over a PAX one, which replaces the field of the header.
/// (For a property GNU has no record of, `gnu` is `false`.)
pub fn source(gnu: bool, pax: bool) -> Source {
    if gnu {
        Source::Gnu
    } else if pax {
        Source::Pax
    } else {
        Source::Header
    }
}

/// The accounting of an extension header of `size` bytes: how many bytes
/// of padding follow its data, or a refusal when it is larger than
/// [`MAX_EXTENSION_SIZE`].  Nothing is allocated or read before this.
pub fn extension_padding(size: u64) -> Result<u64, Refusal> {
    if size > MAX_EXTENSION_SIZE {
        Err(Refusal::ExtensionTooLarge)
    } else {
        let rest = size % BLOCK as u64;
        if rest == 0 {
            Ok(0)
        } else {
            Ok(BLOCK as u64 - rest)
        }
    }
}

/// Whether an extension header may follow `before` of them: at most
/// [`MAX_EXTENSION_HEADERS`] come before the header of the entry.
pub fn may_extend(before: usize) -> Result<(), Refusal> {
    if before < MAX_EXTENSION_HEADERS {
        Ok(())
    } else {
        Err(Refusal::TooManyExtensions)
    }
}

/// The bytes to ask for when `left` bytes of data or padding are wanted
/// and the buffer holds `room`: the smaller of the two.
pub fn step(left: u64, room: usize) -> usize {
    if left < room as u64 {
        left as usize
    } else {
        room
    }
}

/// What is left of `left` bytes after `got` of them were read: 0 when a
/// reader says it gave more than were asked.
#[allow(clippy::implicit_saturating_sub)] // (`saturating_sub` is a library call the proofs would model)
pub fn consume(left: u64, got: usize) -> u64 {
    if got as u64 >= left {
        0
    } else {
        left - got as u64
    }
}

/// The permission bits of a mode field.
pub fn mode_bits(mode: u64) -> u32 {
    (mode & MODE_MASK) as u32
}

/// An id or a device number that has to fit 32 bits.
pub fn fits_u32(n: u64) -> Option<u32> {
    if n > u32::MAX as u64 {
        None
    } else {
        Some(n as u32)
    }
}

/// The modification time of the field of a header, in seconds: 0 for a
/// number that does not fit an `i64`.
pub fn mtime_secs(n: u64) -> i64 {
    if n > i64::MAX as u64 {
        0
    } else {
        n as i64
    }
}

/// A POSIX (ustar) header: the magic `ustar\0`.
pub fn is_posix(block: &[u8; BLOCK]) -> bool {
    block[257] == b'u'
        && block[258] == b's'
        && block[259] == b't'
        && block[260] == b'a'
        && block[261] == b'r'
        && block[262] == 0
}

/// The GNU magic `ustar  \0`: the rest of the header is as for POSIX, with
/// device numbers but no prefix.
fn is_gnu(block: &[u8; BLOCK]) -> bool {
    block[257] == b'u'
        && block[258] == b's'
        && block[259] == b't'
        && block[260] == b'a'
        && block[261] == b'r'
        && block[262] == b' '
        && block[263] == b' '
        && block[264] == 0
}

/// A star header: the magic `tar\0` at 508, which holds the times where
/// the end of the prefix would be.
fn is_star(block: &[u8; BLOCK]) -> bool {
    block[508] == b't' && block[509] == b'a' && block[510] == b'r' && block[511] == 0
}

/// An old (V7) header: neither the POSIX magic nor the GNU one.  It has no
/// device numbers.
pub fn is_v7(block: &[u8; BLOCK]) -> bool {
    !is_posix(block) && !is_gnu(block)
}

/// Whether a header of this type has device numbers to read: a character
/// or block device, with a header that has them.
pub fn has_devices(kind: Kind, block: &[u8; BLOCK]) -> bool {
    match kind {
        Kind::Char | Kind::Block => !is_v7(block),
        _ => false,
    }
}

/// The bytes of the block that hold the prefix of the name, `start..end`:
/// empty (`345..345`) unless the header is POSIX; a star header (its magic
/// `tar\0` at 508) has a shorter prefix, then its times.
pub fn prefix_field(block: &[u8; BLOCK]) -> (usize, usize) {
    if !is_posix(block) {
        (345, 345)
    } else if is_star(block) {
        (345, 476)
    } else {
        (345, 500)
    }
}

/// The number of components of a path: the pieces between `/` that are not
/// empty and not `.`.
pub fn depth(path: &[u8]) -> usize {
    let mut count = 0;
    // the piece being read: its length, and whether it is exactly `.`
    let mut len: usize = 0;
    let mut dot = false;
    let mut i = 0;
    while i < path.len() {
        if path[i] == b'/' {
            if len > 0 && !dot {
                count += 1;
            }
            len = 0;
            dot = false;
        } else {
            dot = len == 0 && path[i] == b'.';
            len += 1;
        }
        i += 1;
    }
    if len > 0 && !dot {
        count + 1
    } else {
        count
    }
}

/// The components of a name below the root, as ranges of `path`: the first
/// `n` of the ranges, for the `n` returned.  The name is cleaned as that of
/// an absolute path is (as containers/storage does in the root it unpacks
/// into): an empty component and `.` change nothing, and `..` takes the one
/// before it off, nothing at the root.  So no name leaves the root.
pub fn confine(path: &[u8]) -> (Vec<(usize, usize)>, usize) {
    let mut kept: Vec<(usize, usize)> = Vec::new();
    let mut count: usize = 0;
    let mut start = 0;
    let mut i = 0;
    while i < path.len() {
        if path[i] == b'/' {
            count = confine_one(path, start, i, &mut kept, count);
            start = i + 1;
        }
        i += 1;
    }
    count = confine_one(path, start, path.len(), &mut kept, count);
    (kept, count)
}

/// What the piece `start..end` of `path` does to the `count` components of
/// [`confine`] before it: the number of them after it.
fn confine_one(
    path: &[u8],
    start: usize,
    end: usize,
    kept: &mut Vec<(usize, usize)>,
    count: usize,
) -> usize {
    let len = end - start;
    if len == 0 || (len == 1 && path[start] == b'.') {
        count
    } else if len == 2 && path[start] == b'.' && path[start + 1] == b'.' {
        count.saturating_sub(1)
    } else {
        keep(kept, count, (start, end))
    }
}

/// `range` as the component after the `count` first of `kept`: the number of
/// them with it.
fn keep(kept: &mut Vec<(usize, usize)>, count: usize, range: (usize, usize)) -> usize {
    if count < kept.len() {
        kept[count] = range;
    } else {
        kept.push(range);
    }
    count + 1
}

/// Whether a path has more than [`MAX_PATH_DEPTH`] components.
pub fn too_deep(path: &[u8]) -> bool {
    depth(path) > MAX_PATH_DEPTH
}

/// Whether the path has a NUL.
fn has_nul(path: &[u8]) -> bool {
    let mut found = false;
    let mut i = 0;
    while i < path.len() {
        found |= path[i] == 0;
        i += 1;
    }
    found
}

/// The checks of the names of an entry: the path and the link target
/// (empty when there is none) are at most [`MAX_NAME_LEN`] bytes, the path
/// has at most [`MAX_PATH_DEPTH`] components and no NUL.
pub fn check_names(path: &[u8], link: &[u8]) -> Result<(), Refusal> {
    if path.len() > MAX_NAME_LEN || link.len() > MAX_NAME_LEN {
        Err(Refusal::NameTooLong)
    } else if too_deep(path) {
        Err(Refusal::NameTooDeep)
    } else if has_nul(path) {
        Err(Refusal::NulInName)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block_with(at: usize, bytes: &[u8]) -> [u8; BLOCK] {
        let mut b = [0u8; BLOCK];
        b[at..at + bytes.len()].copy_from_slice(bytes);
        b
    }

    #[test]
    fn test_every_flag() {
        for flag in 0..=255u8 {
            let c = classify(flag);
            match flag {
                b'x' => assert_eq!(c, Ok(Class::Pax)),
                b'g' => assert_eq!(c, Ok(Class::Global)),
                b'L' => assert_eq!(c, Ok(Class::GnuName)),
                b'K' => assert_eq!(c, Ok(Class::GnuLink)),
                0 | b'0' | b'7' => assert_eq!(c, Ok(Class::Entry(Kind::Regular))),
                b'1' => assert_eq!(c, Ok(Class::Entry(Kind::Hardlink))),
                b'2' => assert_eq!(c, Ok(Class::Entry(Kind::Symlink))),
                b'3' => assert_eq!(c, Ok(Class::Entry(Kind::Char))),
                b'4' => assert_eq!(c, Ok(Class::Entry(Kind::Block))),
                b'5' => assert_eq!(c, Ok(Class::Entry(Kind::Directory))),
                b'6' => assert_eq!(c, Ok(Class::Entry(Kind::Fifo))),
                b'S' => assert_eq!(c, Err(Refusal::Sparse)),
                f => assert_eq!(c, Err(Refusal::Unsupported(f))),
            }
        }
    }

    #[test]
    fn test_old_style_directory() {
        assert_eq!(settle_kind(Kind::Regular, 0, b"d/"), Kind::Directory);
        assert_eq!(settle_kind(Kind::Regular, 0, b"d"), Kind::Regular);
        assert_eq!(settle_kind(Kind::Regular, 0, b""), Kind::Regular);
        assert_eq!(settle_kind(Kind::Regular, b'0', b"d/"), Kind::Regular);
        assert_eq!(settle_kind(Kind::Symlink, b'2', b"d/"), Kind::Symlink);
    }

    #[test]
    fn test_only_a_regular_file_has_data() {
        assert_eq!(entry_size(Kind::Regular, 7, None), 7);
        assert_eq!(entry_size(Kind::Regular, 7, Some(9)), 9);
        for kind in [
            Kind::Directory,
            Kind::Symlink,
            Kind::Hardlink,
            Kind::Char,
            Kind::Block,
            Kind::Fifo,
        ] {
            assert_eq!(entry_size(kind, u64::MAX, Some(u64::MAX)), 0);
        }
    }

    #[test]
    fn test_sources() {
        assert_eq!(source(true, true), Source::Gnu);
        assert_eq!(source(true, false), Source::Gnu);
        assert_eq!(source(false, true), Source::Pax);
        assert_eq!(source(false, false), Source::Header);
    }

    #[test]
    fn test_extensions() {
        assert_eq!(extension_padding(0), Ok(0));
        assert_eq!(extension_padding(1), Ok(511));
        assert_eq!(extension_padding(512), Ok(0));
        assert_eq!(extension_padding(MAX_EXTENSION_SIZE), Ok(0));
        assert_eq!(
            extension_padding(MAX_EXTENSION_SIZE + 1),
            Err(Refusal::ExtensionTooLarge)
        );
        assert_eq!(extension_padding(u64::MAX), Err(Refusal::ExtensionTooLarge));
        assert!(may_extend(MAX_EXTENSION_HEADERS - 1).is_ok());
        assert_eq!(
            may_extend(MAX_EXTENSION_HEADERS),
            Err(Refusal::TooManyExtensions)
        );
    }

    #[test]
    fn test_steps() {
        assert_eq!(step(5, 8192), 5);
        assert_eq!(step(u64::MAX, 8192), 8192);
        assert_eq!(step(0, 8), 0);
        assert_eq!(consume(10, 4), 6);
        assert_eq!(consume(10, 10), 0);
        assert_eq!(consume(10, 11), 0);
    }

    #[test]
    fn test_numbers() {
        assert_eq!(mode_bits(0o104755), 0o4755);
        assert_eq!(fits_u32(u64::from(u32::MAX)), Some(u32::MAX));
        assert_eq!(fits_u32(u64::from(u32::MAX) + 1), None);
        assert_eq!(mtime_secs(i64::MAX as u64), i64::MAX);
        assert_eq!(mtime_secs(i64::MAX as u64 + 1), 0);
    }

    #[test]
    fn test_confine() {
        let cleaned = |path: &'static [u8]| {
            let (ranges, count) = confine(path);
            let parts: Vec<&[u8]> = ranges[..count].iter().map(|&(a, b)| &path[a..b]).collect();
            parts.join(&b'/')
        };
        assert_eq!(cleaned(b"/../a/./b//c/../d/"), b"a/b/d");
        assert_eq!(cleaned(b"a/../../.."), b"");
        assert_eq!(cleaned(b"../..a/.../..b"), b"..a/.../..b");
    }

    #[test]
    fn test_magics_and_prefix() {
        let ustar = block_with(257, b"ustar\0");
        assert!(is_posix(&ustar) && !is_v7(&ustar));
        assert_eq!(prefix_field(&ustar), (345, 500));
        let star = block_with(508, b"tar\0");
        assert_eq!(prefix_field(&star), (345, 345));
        let mut both = ustar;
        both[508..512].copy_from_slice(b"tar\0");
        assert_eq!(prefix_field(&both), (345, 476));
        let gnu = block_with(257, b"ustar  \0");
        assert!(!is_posix(&gnu) && !is_v7(&gnu));
        assert_eq!(prefix_field(&gnu), (345, 345));
        let old = [0u8; BLOCK];
        assert!(is_v7(&old));
        assert!(has_devices(Kind::Char, &gnu));
        assert!(!has_devices(Kind::Char, &old));
        assert!(!has_devices(Kind::Fifo, &ustar));
    }

    #[test]
    fn test_depth() {
        assert_eq!(depth(b""), 0);
        assert_eq!(depth(b"/"), 0);
        assert_eq!(depth(b"./a//b/./c/"), 3);
        assert_eq!(depth(b".."), 1);
        assert_eq!(depth(b"..a/.b"), 2);
        let deep = |n: usize| vec!["d"; n].join("/");
        assert!(!too_deep(deep(MAX_PATH_DEPTH).as_bytes()));
        assert!(too_deep(deep(MAX_PATH_DEPTH + 1).as_bytes()));
    }

    #[test]
    fn test_depth_is_the_split_of_the_path() {
        // every path of up to 8 bytes of `/`, `.` and `a`
        for n in 0..=8u32 {
            for k in 0..3usize.pow(n) {
                let path: Vec<u8> = (0..n).map(|j| b"/.a"[k / 3usize.pow(j) % 3]).collect();
                let text = std::str::from_utf8(&path).unwrap();
                let count = text
                    .split('/')
                    .filter(|p| !p.is_empty() && *p != ".")
                    .count();
                assert_eq!(depth(&path), count, "{text:?}");
            }
        }
    }

    #[test]
    fn test_names() {
        assert_eq!(check_names(b"a/b", b""), Ok(()));
        let long = vec![b'a'; MAX_NAME_LEN];
        assert_eq!(check_names(&long, &long), Ok(()));
        let longer = vec![b'a'; MAX_NAME_LEN + 1];
        assert_eq!(check_names(&longer, b""), Err(Refusal::NameTooLong));
        assert_eq!(check_names(b"a", &longer), Err(Refusal::NameTooLong));
        assert_eq!(check_names(b"a\0b", b""), Err(Refusal::NulInName));
        let deep = vec!["d"; MAX_PATH_DEPTH + 1].join("/");
        assert_eq!(check_names(deep.as_bytes(), b""), Err(Refusal::NameTooDeep));
    }
}
