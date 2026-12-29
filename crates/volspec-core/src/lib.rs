// SPDX-License-Identifier: Apache-2.0
//! What a mount is, as the text of `-v`, `--mount` and `--tmpfs` says it
//! (podman's grammar: `pkg/specgen/volumes.go`, `pkg/specgenutil`), and the
//! rules a mount must keep before the engine makes it.  The text comes from
//! a user, from the REST API (which rebuilds the text of the command line
//! from JSON) or from a file of kube play, so what each part may hold is
//! decided here, once, on bytes.
//!
//! The rules, for every byte string:
//!
//! 1. Every parser returns, whatever the bytes.
//! 2. The target of an accepted mount is absolute, clean (no `.`, `..` or
//!    `//`), is not `/` and has no NUL byte.
//! 3. The sub path of an accepted mount is not empty and has no NUL byte
//!    and no `..` component; a bind source is absolute; a volume name is
//!    `[a-zA-Z0-9][a-zA-Z0-9_.-]*` of at most 255 bytes.
//! 4. `upperdir` and `workdir` come together, only with `O`, and are
//!    absolute; `O` takes none of `z`, `Z`, `U` and `idmap`; `U` and `idmap`
//!    are never together; `rro` needs a read-only recursive bind mount; a
//!    devpts mount takes its own keys only, a ramfs no size and no mode.
//! 5. What a parser accepts, `validate` accepts.
//! 6. `parse_mount` refuses a `\n` or a `\r` anywhere in its argument.  Go's CSV
//!    reader (`encoding/csv`, which podman and Docker read `--mount` with) ends a
//!    record only at an unquoted `\n` and folds `\r\n` to `\n`; it keeps a `\n` inside
//!    quotes, keeps a lone `\r` in a field (`a\rb,c` reads as `["a\rb", "c"]`) and
//!    drops a `\r` at the end of the input.  Reading each case as Go does would be
//!    more rules; refusing both bytes is the conservative way to make the two
//!    readers agree, so the CSV that `fields` reads has them as no byte of a field.
//! 7. `push_field` writes a field that `parse_mount` reads back as that one
//!    field, whatever bytes it has but a line break (refused, rule 6): a `,` in a path never makes an option.
//!
//! The shell hands in a buffer `text` that holds the argument, and the
//! parser appends what it makes (a cleaned target): every `Span` of a
//! `Spec` or a `Fault` is a range of that buffer.  The words of an error
//! and the strings of the engine's own types are for the shell.
//!
//! The code is plain loops over bytes and spans, so that Aeneas can
//! translate it (tools/verify): `while i < n && ok` over a flag, no `loop`,
//! no return or `?` in a loop, no closure, no iterator, no method of `str`
//! or `String`.

/// A range of the buffer `text`: `text[start..end]`.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

/// The empty place, for a fault that has no text to show.
const NONE: Span = Span { start: 0, end: 0 };

/// The type of a mount.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub enum Kind {
    Bind,
    Volume,
    Tmpfs,
    Ramfs,
    Devpts,
    Image,
}

/// How a bind mount propagates mounts below it.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub enum Propagation {
    Private,
    Rprivate,
    Shared,
    Rshared,
    Slave,
    Rslave,
    Unbindable,
    Runbindable,
}

/// SELinux relabeling of the source: `z` shared, `Z` private.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub enum Relabel {
    Shared,
    Private,
}

/// An option of the OCI mount that is given as it is: the id of its word
/// (`word`), and the text after `=` when it has one (`uid=1`).
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub struct Extra {
    pub id: u8,
    pub value: Option<Span>,
}

/// What a datum of the file system options is: `size=` and `mode=` are
/// given as the value only, the rest of a `--tmpfs` is text of its own.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub enum DataKey {
    Size,
    Mode,
    Raw,
}

/// An option of the file system of a tmpfs or a devpts mount.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub struct Datum {
    pub key: DataKey,
    pub value: Span,
}

/// A mount as the text says it, before the engine adds what it knows.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub struct Spec {
    pub kind: Kind,
    /// The host path, the volume name or the image.
    pub source: Option<Span>,
    /// The target, cleaned (appended to the buffer by the parser).
    pub target: Span,
    pub subpath: Option<Span>,
    /// `idmap` or `idmap=...`, as written.
    pub idmap: Option<Span>,
    pub upperdir: Option<Span>,
    pub workdir: Option<Span>,
    pub read_only: bool,
    /// An image mount is read-write.
    pub image_rw: bool,
    pub non_recursive: bool,
    pub nocopy: bool,
    pub chown: bool,
    pub overlay: bool,
    pub propagation: Propagation,
    pub relabel: Option<Relabel>,
    pub extra: Vec<Extra>,
    pub data: Vec<Datum>,
}

/// What is wrong with a mount.  The shell has the words.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub enum Why {
    /// `value` is the target: it is not an absolute path or has a NUL.
    TargetNotAbsolute,
    TargetRoot,
    /// `key` and `value` of a boolean option that is not one.
    BadBool,
    /// `value` is the argument of `-v`.
    BadVolumeSpec,
    /// `value` is a source that begins with `.` or `~`.
    RelativeSource,
    /// `value` is a source that is no volume name.
    InvalidName,
    UnknownType,
    BadPropagation,
    BadRelabel,
    NoSwapRootless,
    NoSwapNotTmpfs,
    SizeNeedsValue,
    ModeNeedsValue,
    /// `key` is the option.
    InvalidOption,
    InvalidDevptsOption,
    /// `key` is the option a ramfs does not take.
    RamfsOption,
    SubpathKind,
    NoTarget,
    BindNeedsSource,
    ImageNeedsSource,
    RroKind,
    RroNeedsRo,
    OverlayKind,
    OverlayNeedsSource,
    OverlaySubpath,
    ChownSubpathBind,
    ChownIdmap,
    IdmapKind,
    TmpfsRelabel,
    ImageRelabelShared,
    ImageRelabelPrivate,
    RamfsRelabel,
    /// `value` is the sub path.
    InvalidSubpath,
    BindAndRbind,
    OverlayDirsWithoutO,
    OverlayDirsTogether,
    /// `value` is the directory.
    OverlayDirAbsolute,
    OverlayWithOthers,
    /// `value` is a field that has a `"` and does not begin with one.
    BareQuote,
    /// A line break (`\n` or `\r`) in the argument of `--mount`: Go's CSV reader
    /// that podman and Docker use treats them in four different ways (see the
    /// rules at the top), so both are refused and no reader can differ.
    LineBreak,
    /// A quoted field that does not end, or text after its closing quote.
    BadQuotedField,
    /// `value` has a `,`: the options of a mount are joined with commas for
    /// the runtime, so no value of one can hold it.
    CommaInValue,
    /// `no-dereference` (`copy-symlink`) with `src-nofollow` or
    /// `dest-nofollow`: one copies the link, the others mount it.
    CopySymlinkNofollow,
    /// `src-nofollow` or `no-dereference` with `O` or a sub path: they follow
    /// the source.
    NofollowFollows,
    /// `src-nofollow` or `no-dereference` with a source that ends in `/`,
    /// `/.` or `/..`: it names what the link leads to.
    NofollowDirectory,
}

/// A refusal: what, and the text it is about (`NONE` when it is not about
/// a text).
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub struct Fault {
    pub why: Why,
    pub key: Span,
    pub value: Span,
}

fn fault(why: Why, key: Span, value: Span) -> Fault {
    Fault { why, key, value }
}

fn plain(why: Why) -> Fault {
    Fault {
        why,
        key: NONE,
        value: NONE,
    }
}

// The words of the options that go to the runtime as they are.  The first
// `PASSTHROUGH` ids are the words of OCI mount options of the engine's
// list; the rest are options of one kind of mount.
const PASSTHROUGH: u8 = 22;
pub const SRC_NOFOLLOW: u8 = 20;
pub const DEST_NOFOLLOW: u8 = 21;
pub const NOSWAP: u8 = 22;
pub const COPY_SYMLINK: u8 = 23;
pub const UID: u8 = 24;
pub const GID: u8 = 25;
pub const PTMXMODE: u8 = 26;
pub const NEWINSTANCE: u8 = 27;
pub const MAX: u8 = 28;
/// `rro`: every mount below a read-only bind mount is read-only too.
pub const RRO: u8 = 19;

const W_SUID: &[u8] = b"suid";
const W_NOSUID: &[u8] = b"nosuid";
const W_DEV: &[u8] = b"dev";
const W_NODEV: &[u8] = b"nodev";
const W_EXEC: &[u8] = b"exec";
const W_NOEXEC: &[u8] = b"noexec";
const W_SYNC: &[u8] = b"sync";
const W_DIRSYNC: &[u8] = b"dirsync";
const W_ASYNC: &[u8] = b"async";
const W_ATIME: &[u8] = b"atime";
const W_NOATIME: &[u8] = b"noatime";
const W_DIRATIME: &[u8] = b"diratime";
const W_NODIRATIME: &[u8] = b"nodiratime";
const W_RELATIME: &[u8] = b"relatime";
const W_NORELATIME: &[u8] = b"norelatime";
const W_STRICTATIME: &[u8] = b"strictatime";
const W_NOSTRICTATIME: &[u8] = b"nostrictatime";
const W_SYMFOLLOW: &[u8] = b"symfollow";
const W_NOSYMFOLLOW: &[u8] = b"nosymfollow";
const W_RRO: &[u8] = b"rro";
const W_SRC_NOFOLLOW: &[u8] = b"src-nofollow";
const W_DEST_NOFOLLOW: &[u8] = b"dest-nofollow";
const W_NOSWAP: &[u8] = b"noswap";
const W_COPY_SYMLINK: &[u8] = b"copy-symlink";
const W_UID: &[u8] = b"uid";
const W_GID: &[u8] = b"gid";
const W_PTMXMODE: &[u8] = b"ptmxmode";
const W_NEWINSTANCE: &[u8] = b"newinstance";
const W_MAX: &[u8] = b"max";

/// The word of an option id.
pub fn word(id: u8) -> &'static [u8] {
    match id {
        0 => W_SUID,
        1 => W_NOSUID,
        2 => W_DEV,
        3 => W_NODEV,
        4 => W_EXEC,
        5 => W_NOEXEC,
        6 => W_SYNC,
        7 => W_DIRSYNC,
        8 => W_ASYNC,
        9 => W_ATIME,
        10 => W_NOATIME,
        11 => W_DIRATIME,
        12 => W_NODIRATIME,
        13 => W_RELATIME,
        14 => W_NORELATIME,
        15 => W_STRICTATIME,
        16 => W_NOSTRICTATIME,
        17 => W_SYMFOLLOW,
        18 => W_NOSYMFOLLOW,
        19 => W_RRO,
        20 => W_SRC_NOFOLLOW,
        21 => W_DEST_NOFOLLOW,
        22 => W_NOSWAP,
        23 => W_COPY_SYMLINK,
        24 => W_UID,
        25 => W_GID,
        26 => W_PTMXMODE,
        27 => W_NEWINSTANCE,
        _ => W_MAX,
    }
}

/// Options of other tools that mean nothing here.
const IGNORED: u8 = 4;

const I_DELEGATED: &[u8] = b"delegated";
const I_CACHED: &[u8] = b"cached";
const I_CONSISTENT: &[u8] = b"consistent";
const I_DEFAULT: &[u8] = b"default";

/// The word of an ignored option.
fn ignored(id: u8) -> &'static [u8] {
    match id {
        0 => I_DELEGATED,
        1 => I_CACHED,
        2 => I_CONSISTENT,
        _ => I_DEFAULT,
    }
}

fn lower(b: u8) -> u8 {
    if b.wrapping_sub(b'A') < 26 {
        b + 32
    } else {
        b
    }
}

/// `text[s]` is `lit`.
fn is_lit(text: &[u8], s: Span, lit: &[u8]) -> bool {
    let mut ok = s.end - s.start == lit.len();
    let mut i = 0;
    while ok && i < lit.len() {
        ok = text[s.start + i] == lit[i];
        i += 1;
    }
    ok
}

/// `text[s]` is `lit` in lower case, whatever the case of `text[s]`.
fn is_lit_fold(text: &[u8], s: Span, lit: &[u8]) -> bool {
    let mut ok = s.end - s.start == lit.len();
    let mut i = 0;
    while ok && i < lit.len() {
        ok = lower(text[s.start + i]) == lit[i];
        i += 1;
    }
    ok
}

/// The first `b` of `text[from..to]`, or `to`.
fn find(text: &[u8], from: usize, to: usize, b: u8) -> usize {
    let mut i = from;
    while i < to && text[i] != b {
        i += 1;
    }
    i
}

/// `text[s]` is `..` (not spelled as a literal: Aeneas has no constant
/// for a byte string of one byte repeated).
fn is_dotdot(text: &[u8], s: Span) -> bool {
    s.end - s.start == 2 && text[s.start] == b'.' && text[s.start + 1] == b'.'
}

fn has(text: &[u8], s: Span, b: u8) -> bool {
    find(text, s.start, s.end, b) < s.end
}

/// The value of an option that the engine joins into the comma-separated
/// options of the mount: it has no `,`.
fn no_comma(text: &[u8], v: Span) -> Result<(), Fault> {
    if has(text, v, b',') {
        Err(fault(Why::CommaInValue, NONE, v))
    } else {
        Ok(())
    }
}

fn is_empty(s: Span) -> bool {
    s.start >= s.end
}

/// `text[s]` begins with `/`.
fn is_abs(text: &[u8], s: Span) -> bool {
    if is_empty(s) {
        false
    } else {
        text[s.start] == b'/'
    }
}

/// The id of a word of the passthrough list, if `text[s]` is one.
fn passthrough(text: &[u8], s: Span, fold: bool) -> Option<u8> {
    let mut found = None;
    let mut id = 0;
    while found.is_none() && id < PASSTHROUGH {
        let hit = if fold {
            is_lit_fold(text, s, word(id))
        } else {
            is_lit(text, s, word(id))
        };
        if hit {
            found = Some(id);
        }
        id += 1;
    }
    found
}

fn is_ignored(text: &[u8], s: Span, fold: bool) -> bool {
    let mut hit = false;
    let mut i = 0;
    while !hit && i < IGNORED {
        hit = if fold {
            is_lit_fold(text, s, ignored(i))
        } else {
            is_lit(text, s, ignored(i))
        };
        i += 1;
    }
    hit
}

/// The propagation of the place `i` of the table, in the order of the words.
fn propagation_at(i: u8) -> Propagation {
    match i {
        0 => Propagation::Private,
        1 => Propagation::Rprivate,
        2 => Propagation::Shared,
        3 => Propagation::Rshared,
        4 => Propagation::Slave,
        5 => Propagation::Rslave,
        6 => Propagation::Unbindable,
        _ => Propagation::Runbindable,
    }
}

/// The propagation a word names.
pub fn propagation(word: &[u8]) -> Option<Propagation> {
    let at = Span {
        start: 0,
        end: word.len(),
    };
    let mut found = None;
    let mut i = 0;
    while found.is_none() && i < 8 {
        let p = propagation_at(i);
        if is_lit(word, at, propagation_word(p)) {
            found = Some(p);
        }
        i += 1;
    }
    found
}

const P_PRIVATE: &[u8] = b"private";
const P_RPRIVATE: &[u8] = b"rprivate";
const P_SHARED: &[u8] = b"shared";
const P_RSHARED: &[u8] = b"rshared";
const P_SLAVE: &[u8] = b"slave";
const P_RSLAVE: &[u8] = b"rslave";
const P_UNBINDABLE: &[u8] = b"unbindable";
const P_RUNBINDABLE: &[u8] = b"runbindable";

/// The word of a propagation.
pub fn propagation_word(p: Propagation) -> &'static [u8] {
    match p {
        Propagation::Private => P_PRIVATE,
        Propagation::Rprivate => P_RPRIVATE,
        Propagation::Shared => P_SHARED,
        Propagation::Rshared => P_RSHARED,
        Propagation::Slave => P_SLAVE,
        Propagation::Rslave => P_RSLAVE,
        Propagation::Unbindable => P_UNBINDABLE,
        Propagation::Runbindable => P_RUNBINDABLE,
    }
}

/// A propagation word of any case (the options of `-v`).
fn propagation_fold(text: &[u8], s: Span) -> Option<Propagation> {
    let mut low = Vec::new();
    let mut i = s.start;
    while i < s.end {
        low.push(lower(text[i]));
        i += 1;
    }
    propagation(&low)
}

/// A volume name: what podman allows, `[a-zA-Z0-9][a-zA-Z0-9_.-]*` of at
/// most 255 bytes.
pub fn valid_volume_name(name: &[u8]) -> bool {
    let n = name.len();
    let mut ok = n > 0 && n <= 255;
    let mut i = 0;
    while ok && i < n {
        ok = is_name_byte(name[i], i > 0);
        i += 1;
    }
    ok
}

/// A byte of a volume name: a letter or a digit, and after the first one
/// `_`, `.` or `-`.
fn is_name_byte(b: u8, after_first: bool) -> bool {
    if matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9') {
        true
    } else {
        after_first && matches!(b, b'_' | b'.' | b'-')
    }
}

/// The sub path is relative to the source and stays inside: it is not
/// empty, has no NUL byte and no `..` component.
#[allow(
    clippy::needless_bool,
    reason = "Aeneas turns `!b` of a flag into a proposition, which a loop cannot take"
)]
pub fn valid_subpath(text: &[u8], s: Span) -> bool {
    let mut ok = if is_empty(s) || has(text, s, 0) {
        false
    } else {
        true
    };
    let mut i = s.start;
    while ok && i <= s.end {
        let end = find(text, i, s.end, b'/');
        ok = if is_dotdot(text, Span { start: i, end }) {
            false
        } else {
            true
        };
        i = end + 1;
    }
    ok
}

/// The target `text[s]`: absolute, without a NUL byte; the cleaned path (as
/// Go's `filepath.Clean` makes it) is appended to `text` and its span is
/// the answer.  `/` is refused.
pub fn clean_target(text: &mut Vec<u8>, s: Span) -> Result<Span, Fault> {
    if !is_abs(text, s) || has(text, s, 0) {
        return Err(fault(Why::TargetNotAbsolute, NONE, s));
    }
    // (the components that are left, `depth` of the `stack`)
    let mut stack: Vec<Span> = Vec::new();
    let mut depth: usize = 0;
    let mut i = s.start;
    while i < s.end {
        let end = find(text, i, s.end, b'/');
        let part = Span { start: i, end };
        if is_empty(part) || is_lit(text, part, b".") {
        } else if is_dotdot(text, part) {
            depth = depth.saturating_sub(1);
        } else {
            if depth < stack.len() {
                stack[depth] = part;
            } else {
                stack.push(part);
            }
            depth += 1;
        }
        i = end + 1;
    }
    let start = text.len();
    let mut d = 0;
    while d < depth {
        let part = stack[d];
        text.push(b'/');
        let mut k = part.start;
        while k < part.end {
            let b = text[k];
            text.push(b);
            k += 1;
        }
        d += 1;
    }
    if text.len() == start {
        Err(plain(Why::TargetRoot))
    } else {
        Ok(Span {
            start,
            end: text.len(),
        })
    }
}

/// A boolean value: `ro`, `ro=true`, `ro=1`, `ro=false`, `ro=0`.
fn bool_value(text: &[u8], key: Span, value: Option<Span>) -> Result<bool, Fault> {
    match value {
        None => Ok(true),
        Some(v) => {
            if is_lit(text, v, b"true") || is_lit(text, v, b"1") {
                Ok(true)
            } else if is_lit(text, v, b"false") || is_lit(text, v, b"0") {
                Ok(false)
            } else {
                Err(fault(Why::BadBool, key, v))
            }
        }
    }
}

/// The parts of `text[s]` between `sep`, but the empty ones.
fn parts(text: &[u8], s: Span, sep: u8) -> Vec<Span> {
    let mut out = Vec::new();
    let mut i = s.start;
    while i <= s.end {
        let end = find(text, i, s.end, sep);
        if i < end {
            out.push(Span { start: i, end });
        }
        i = end + 1;
    }
    out
}

/// The fields of a `--mount`, as podman reads them (CSV, `,` between
/// fields): a field that begins with `"` is quoted, it ends at a `"` that
/// is followed by a `,` or the end, and a `""` in it is one `"`; a `"` in a
/// field that is not quoted is refused.  The empty fields are skipped.  The
/// text of a quoted field is appended to `text` (without the quotes), the
/// other fields are ranges of the argument.
pub fn fields(text: &mut Vec<u8>, arg: Span) -> Result<Vec<Span>, Fault> {
    let mut out = Vec::new();
    let mut err = None;
    let mut i = arg.start;
    while i <= arg.end && clean(&err) {
        if starts_quote(text, arg.end, i) {
            let start = text.len();
            let mut j = i + 1;
            let mut closed = false;
            while j < arg.end && !closed {
                let b = text[j];
                if b != b'"' {
                    text.push(b);
                    j += 1;
                } else if j + 1 < arg.end && text[j + 1] == b'"' {
                    text.push(b'"');
                    j += 2;
                } else {
                    closed = true;
                    j += 1;
                }
            }
            // (after the closing quote: the end or a comma)
            if !closed || (j < arg.end && text[j] != b',') {
                err = Some(plain(Why::BadQuotedField));
            }
            let field = Span {
                start,
                end: text.len(),
            };
            if clean(&err) && !is_empty(field) {
                out.push(field);
            }
            i = j + 1;
        } else {
            let end = find(text, i, arg.end, b',');
            let field = Span { start: i, end };
            if has(text, field, b'"') {
                err = Some(fault(Why::BareQuote, NONE, field));
            } else if !is_empty(field) {
                out.push(field);
            }
            i = end + 1;
        }
    }
    match err {
        Some(f) => Err(f),
        None => Ok(out),
    }
}

/// No fault so far.
#[allow(
    clippy::redundant_pattern_matching,
    reason = "`is_none` of the standard library is a call Lean does not read inside an `if`"
)]
fn clean(err: &Option<Fault>) -> bool {
    match err {
        None => true,
        Some(_) => false,
    }
}

/// A field begins at `i`, before the end `end`, with a `"`.
fn starts_quote(text: &[u8], end: usize, i: usize) -> bool {
    if i < end {
        text[i] == b'"'
    } else {
        false
    }
}

/// Appends `field` to the argument `out` of a `--mount`, after the
/// fields it has: quoted when it holds a `,` or a `"`, so that
/// `parse_mount` reads it back as the one field it is.  The way to build
/// the argument from text that is not one's own (a path of a JSON body, of a
/// file name): a `,` in it makes no other option.
pub fn push_field(out: &mut Vec<u8>, field: &[u8]) {
    if !out.is_empty() {
        out.push(b',');
    }
    if needs_quotes(field) {
        out.push(b'"');
        push_escaped(out, field);
        out.push(b'"');
    } else {
        push_all(out, field);
    }
}

/// The field has a `,` or a `"`: it is written quoted.
fn needs_quotes(field: &[u8]) -> bool {
    let at = Span {
        start: 0,
        end: field.len(),
    };
    if has(field, at, b',') {
        true
    } else {
        has(field, at, b'"')
    }
}

/// The bytes of `field`, a `"` doubled.
fn push_escaped(out: &mut Vec<u8>, field: &[u8]) {
    let mut i = 0;
    while i < field.len() {
        if field[i] == b'"' {
            out.push(b'"');
        }
        out.push(field[i]);
        i += 1;
    }
}

/// The bytes of `field`.
fn push_all(out: &mut Vec<u8>, field: &[u8]) {
    let mut i = 0;
    while i < field.len() {
        out.push(field[i]);
        i += 1;
    }
}

/// `key=value` or `key`.
fn split_pair(text: &[u8], part: Span) -> (Span, Option<Span>) {
    let eq = find(text, part.start, part.end, b'=');
    if eq < part.end {
        (
            Span {
                start: part.start,
                end: eq,
            },
            Some(Span {
                start: eq + 1,
                end: part.end,
            }),
        )
    } else {
        (part, None)
    }
}

fn blank(kind: Kind) -> Spec {
    Spec {
        kind,
        source: None,
        target: NONE,
        subpath: None,
        idmap: None,
        upperdir: None,
        workdir: None,
        read_only: false,
        image_rw: false,
        non_recursive: false,
        nocopy: false,
        chown: false,
        overlay: false,
        propagation: Propagation::Rprivate,
        relabel: None,
        extra: Vec::new(),
        data: Vec::new(),
    }
}

fn has_extra(s: &Spec, id: u8) -> bool {
    let mut found = false;
    let mut i = 0;
    while !found && i < s.extra.len() {
        found = s.extra[i].id == id;
        i += 1;
    }
    found
}

fn is_bind_or_volume(k: Kind) -> bool {
    matches!(k, Kind::Bind | Kind::Volume)
}

/// The source of the kind of mount: a bind mount has an absolute path, a
/// volume a name, an image its name.
fn check_source(text: &[u8], s: &Spec) -> Result<(), Fault> {
    match s.kind {
        Kind::Bind => match s.source {
            Some(src) if is_abs(text, src) => Ok(()),
            _ => Err(plain(Why::BindNeedsSource)),
        },
        Kind::Volume => match s.source {
            Some(src) if !valid_volume_name(&text[src.start..src.end]) => {
                Err(fault(Why::InvalidName, NONE, src))
            }
            _ => Ok(()),
        },
        Kind::Image => match s.source {
            Some(src) if !is_empty(src) => Ok(()),
            _ => Err(plain(Why::ImageNeedsSource)),
        },
        _ => Ok(()),
    }
}

/// `rro` and `O`: what they need.
fn check_rro_overlay(s: &Spec) -> Result<(), Fault> {
    check_rro(s)?;
    check_overlay(s)
}

/// `rro` needs a read-only recursive bind or volume mount.
fn check_rro(s: &Spec) -> Result<(), Fault> {
    if has_extra(s, RRO) {
        if !is_bind_or_volume(s.kind) {
            return Err(plain(Why::RroKind));
        }
        if !s.read_only || s.non_recursive {
            return Err(plain(Why::RroNeedsRo));
        }
    }
    Ok(())
}

/// `O` needs a bind or volume mount with a source and no sub path.
fn check_overlay(s: &Spec) -> Result<(), Fault> {
    if s.overlay {
        if !is_bind_or_volume(s.kind) {
            return Err(plain(Why::OverlayKind));
        }
        if s.source.is_none() {
            return Err(plain(Why::OverlayNeedsSource));
        }
        if s.subpath.is_some() {
            return Err(plain(Why::OverlaySubpath));
        }
    }
    Ok(())
}

/// A tmpfs, a ramfs and a devpts mount are in memory.
fn is_memory(k: Kind) -> bool {
    matches!(k, Kind::Tmpfs | Kind::Ramfs | Kind::Devpts)
}

/// `U`, `idmap` and the sub path: what they cannot go with.
fn check_owner(s: &Spec) -> Result<(), Fault> {
    check_subpath_kind(s)?;
    check_chown_idmap(s)?;
    check_chown_subpath(s)?;
    check_idmap_kind(s)
}

/// A sub path is of a file system, not of memory.
fn check_subpath_kind(s: &Spec) -> Result<(), Fault> {
    if s.subpath.is_some() && is_memory(s.kind) {
        return Err(plain(Why::SubpathKind));
    }
    Ok(())
}

/// `U` and `idmap` do not go together.
fn check_chown_idmap(s: &Spec) -> Result<(), Fault> {
    if s.chown && s.idmap.is_some() {
        return Err(plain(Why::ChownIdmap));
    }
    Ok(())
}

/// `U` and a sub path do not go together on a bind mount.
fn check_chown_subpath(s: &Spec) -> Result<(), Fault> {
    if s.subpath.is_some() && s.chown && matches!(s.kind, Kind::Bind) {
        return Err(plain(Why::ChownSubpathBind));
    }
    Ok(())
}

/// `idmap` is of a file system, not of memory.
fn check_idmap_kind(s: &Spec) -> Result<(), Fault> {
    if s.idmap.is_some() && is_memory(s.kind) {
        return Err(plain(Why::IdmapKind));
    }
    Ok(())
}

/// SELinux relabeling: not for a tmpfs, an image or a ramfs.
fn check_relabel(s: &Spec) -> Result<(), Fault> {
    match (s.kind, s.relabel) {
        (Kind::Tmpfs, Some(_)) => Err(plain(Why::TmpfsRelabel)),
        (Kind::Image, Some(Relabel::Shared)) => Err(plain(Why::ImageRelabelShared)),
        (Kind::Image, Some(Relabel::Private)) => Err(plain(Why::ImageRelabelPrivate)),
        (Kind::Ramfs, Some(_)) => Err(plain(Why::RamfsRelabel)),
        _ => Ok(()),
    }
}

/// `no-dereference` copies the link: it takes neither `src-nofollow` nor
/// `dest-nofollow`, which mount it and mount on it.
fn check_copy_symlink(s: &Spec) -> Result<(), Fault> {
    if has_extra(s, COPY_SYMLINK) && has_nofollow(s) {
        return Err(plain(Why::CopySymlinkNofollow));
    }
    Ok(())
}

/// Whether the path ends as one that names a directory, and so follows a
/// link: in `/`, `/.` or `/..` (the root itself is no link).
fn ends_as_directory(text: &[u8], path: Span) -> bool {
    let n = path.end - path.start;
    if n < 2 {
        return false;
    }
    let last = text[path.end - 1];
    if last == b'/' {
        return true;
    }
    if last != b'.' {
        return false;
    }
    let before = text[path.end - 2];
    before == b'/' || (before == b'.' && n >= 3 && text[path.end - 3] == b'/')
}

/// `src-nofollow` mounts the link itself and `no-dereference` copies it: the
/// lower directory of an overlay, a sub path and a source that names a
/// directory are what the link leads to.
fn check_keeps_link(text: &[u8], s: &Spec) -> Result<(), Fault> {
    if !has_extra(s, SRC_NOFOLLOW) && !has_extra(s, COPY_SYMLINK) {
        return Ok(());
    }
    if s.overlay || s.subpath.is_some() {
        return Err(plain(Why::NofollowFollows));
    }
    match s.source {
        Some(source) if ends_as_directory(text, source) => Err(plain(Why::NofollowDirectory)),
        _ => Ok(()),
    }
}

/// `src-nofollow` or `dest-nofollow` was given.
fn has_nofollow(s: &Spec) -> bool {
    has_extra(s, SRC_NOFOLLOW) || has_extra(s, DEST_NOFOLLOW)
}

/// The checks of the options against each other and the type of the mount.
pub fn validate(text: &[u8], s: &Spec) -> Result<(), Fault> {
    check_source(text, s)?;
    check_rro_overlay(s)?;
    check_owner(s)?;
    check_relabel(s)?;
    check_copy_symlink(s)?;
    check_keeps_link(text, s)?;
    match s.subpath {
        Some(sub) if !valid_subpath(text, sub) => Err(fault(Why::InvalidSubpath, NONE, sub)),
        _ => Ok(()),
    }
}

// The words of the options of `-v` that have a meaning of their own, in the
// order they are tried: the first six are the whole option (and the case
// matters), the next three the beginning of one, the last seven the whole
// option in any case.
const O_WORDS: u8 = 16;
const O_WHOLE: u8 = 6;
const O_PREFIX: u8 = 9;
const OW_Z: &[u8] = b"z";
const OW_BIG_Z: &[u8] = b"Z";
const OW_OVERLAY: &[u8] = b"O";
const OW_CHOWN: &[u8] = b"U";
const OW_IDMAP: &[u8] = b"idmap";
const OW_NO_DEREFERENCE: &[u8] = b"no-dereference";
const OW_UPPERDIR: &[u8] = b"upperdir=";
const OW_WORKDIR: &[u8] = b"workdir=";
const OW_IDMAP_EQ: &[u8] = b"idmap=";
const OW_RO: &[u8] = b"ro";
const OW_READONLY: &[u8] = b"readonly";
const OW_RW: &[u8] = b"rw";
const OW_NOCOPY: &[u8] = b"nocopy";
const OW_COPY: &[u8] = b"copy";
const OW_BIND: &[u8] = b"bind";
const OW_RBIND: &[u8] = b"rbind";

fn option_word(i: u8) -> &'static [u8] {
    match i {
        0 => OW_Z,
        1 => OW_BIG_Z,
        2 => OW_OVERLAY,
        3 => OW_CHOWN,
        4 => OW_IDMAP,
        5 => OW_NO_DEREFERENCE,
        6 => OW_UPPERDIR,
        7 => OW_WORKDIR,
        8 => OW_IDMAP_EQ,
        9 => OW_RO,
        10 => OW_READONLY,
        11 => OW_RW,
        12 => OW_NOCOPY,
        13 => OW_COPY,
        14 => OW_BIND,
        _ => OW_RBIND,
    }
}

/// `text[s]` begins with `lit`.
fn has_prefix(text: &[u8], s: Span, lit: &[u8]) -> bool {
    s.end - s.start >= lit.len()
        && is_lit(
            text,
            Span {
                start: s.start,
                end: s.start + lit.len(),
            },
            lit,
        )
}

/// The place in the table of the first word that the option is, or
/// `O_WORDS`.
fn option_index(text: &[u8], o: Span) -> u8 {
    let mut i = 0;
    let mut found = O_WORDS;
    while found == O_WORDS && i < O_WORDS {
        let hit = if i < O_WHOLE {
            is_lit(text, o, option_word(i))
        } else if i < O_PREFIX {
            has_prefix(text, o, option_word(i))
        } else {
            is_lit_fold(text, o, option_word(i))
        };
        if hit {
            found = i;
        }
        i += 1;
    }
    found
}

/// The option of `-v` that is no word of the table: a propagation, an
/// option of the runtime, one that means nothing here, or none.
fn other_option(text: &[u8], o: Span, s: &mut Spec) -> Result<(), Fault> {
    if let Some(p) = propagation_fold(text, o) {
        s.propagation = p;
        Ok(())
    } else if let Some(id) = passthrough(text, o, true) {
        s.extra.push(Extra { id, value: None });
        Ok(())
    } else if is_ignored(text, o, true) {
        Ok(())
    } else {
        Err(fault(Why::InvalidOption, o, NONE))
    }
}

/// `upperdir=` or `workdir=` and what follows.
fn overlay_dir(text: &[u8], o: Span, prefix: usize) -> Result<Span, Fault> {
    let d = Span {
        start: o.start + prefix,
        end: o.end,
    };
    no_comma(text, d)?;
    Ok(d)
}

/// One option of `-v` (not empty).
fn option_item(
    text: &[u8],
    o: Span,
    s: &mut Spec,
    recursion_given: &mut bool,
) -> Result<(), Fault> {
    let index = option_index(text, o);
    match index {
        0 => s.relabel = Some(Relabel::Shared),
        1 => s.relabel = Some(Relabel::Private),
        2 => s.overlay = true,
        3 => s.chown = true,
        4 => s.idmap = Some(o),
        5 => s.extra.push(Extra {
            id: COPY_SYMLINK,
            value: None,
        }),
        6 => s.upperdir = Some(overlay_dir(text, o, 9)?),
        7 => s.workdir = Some(overlay_dir(text, o, 8)?),
        8 => {
            no_comma(text, o)?;
            s.idmap = Some(o);
        }
        9 | 10 => s.read_only = true,
        11 => s.read_only = false,
        12 => s.nocopy = true,
        13 => s.nocopy = false,
        // (as podman: a bind mount is recursive unless `bind` says it is
        // not, and only one of the two is given)
        14 | 15 => {
            if *recursion_given {
                return Err(plain(Why::BindAndRbind));
            }
            *recursion_given = true;
            s.non_recursive = index == 14;
        }
        _ => other_option(text, o, s)?,
    }
    Ok(())
}

/// The directory of an overlay volume: an absolute path, with no `:` (the
/// text of `-v` could not say it).
fn is_absolute_dir(text: &[u8], d: Span) -> bool {
    is_abs(text, d) && !has(text, d, b':')
}

/// The options of `-v`, one each: the empty ones are skipped.
pub fn parse_options(text: &[u8], items: &[Span], s: &mut Spec) -> Result<(), Fault> {
    let mut recursion_given = false;
    let mut err = None;
    let mut i = 0;
    while i < items.len() && err.is_none() {
        let o = items[i];
        if !is_empty(o) {
            if let Err(f) = option_item(text, o, s, &mut recursion_given) {
                err = Some(f);
            }
        }
        i += 1;
    }
    if let Some(f) = err {
        return Err(f);
    }
    check_overlay_dirs(text, s)?;
    check_overlay_alone(s)
}

/// `upperdir` and `workdir`: only with `O`, both or none, each absolute.
fn check_overlay_dirs(text: &[u8], s: &Spec) -> Result<(), Fault> {
    check_dirs_need_o(s)?;
    check_dirs_together(s)?;
    check_dir(text, s.upperdir)?;
    check_dir(text, s.workdir)
}

/// `upperdir` and `workdir` need `O`.
fn check_dirs_need_o(s: &Spec) -> Result<(), Fault> {
    if !s.overlay && has_dirs(s) {
        return Err(plain(Why::OverlayDirsWithoutO));
    }
    Ok(())
}

/// `upperdir` and `workdir` come together.
fn check_dirs_together(s: &Spec) -> Result<(), Fault> {
    if s.upperdir.is_some() != s.workdir.is_some() {
        return Err(plain(Why::OverlayDirsTogether));
    }
    Ok(())
}

/// `upperdir` or `workdir` was given.
fn has_dirs(s: &Spec) -> bool {
    s.upperdir.is_some() || s.workdir.is_some()
}

/// The directory, if there is one, is absolute.
fn check_dir(text: &[u8], dir: Option<Span>) -> Result<(), Fault> {
    match dir {
        Some(d) if !is_absolute_dir(text, d) => Err(fault(Why::OverlayDirAbsolute, NONE, d)),
        _ => Ok(()),
    }
}

/// `z`, `Z`, `U` or `idmap` was given.
fn has_owner_option(s: &Spec) -> bool {
    s.relabel.is_some() || s.chown || s.idmap.is_some()
}

/// `O` takes none of `z`, `Z`, `U` and `idmap`: the files of an overlay
/// show the container's label, and its lower layer is not changed.
fn check_overlay_alone(s: &Spec) -> Result<(), Fault> {
    if s.overlay && has_owner_option(s) {
        return Err(plain(Why::OverlayWithOthers));
    }
    Ok(())
}

/// A mount given as values (the REST API, kube play, `Mounts` of a build):
/// the source, the target and the options of `-v`, one each, are the
/// strings they are, nothing is split.
pub fn from_values(
    text: &mut Vec<u8>,
    kind: Kind,
    source: Option<Span>,
    target: Span,
    options: &[Span],
    subpath: Option<Span>,
) -> Result<Spec, Fault> {
    let mut s = blank(kind);
    s.target = clean_target(text, target)?;
    s.source = source;
    parse_options(text, options, &mut s)?;
    s.subpath = subpath;
    validate(text, &s)?;
    Ok(s)
}

/// The kind of mount that the source of `-v` says: a path is a bind mount,
/// a name is a volume's, and what begins with `.` or `~` is refused.
fn source_kind(text: &[u8], src: Span) -> Result<Kind, Fault> {
    if !is_empty(src) {
        let first = text[src.start];
        if first == b'/' {
            return Ok(Kind::Bind);
        }
        if first == b'.' || first == b'~' {
            // The daemon does not know where the client was.
            return Err(fault(Why::RelativeSource, NONE, src));
        }
    }
    if valid_volume_name(&text[src.start..src.end]) {
        Ok(Kind::Volume)
    } else {
        Err(fault(Why::InvalidName, NONE, src))
    }
}

/// An argument of `-v`: `/container/path` (an anonymous volume),
/// `SOURCE:/container/path` or `SOURCE:/container/path:OPTIONS`, with
/// `arg`, a range of `text`.
pub fn parse_volume(text: &mut Vec<u8>, arg: Span) -> Result<Spec, Fault> {
    let c1 = find(text, arg.start, arg.end, b':');
    if c1 == arg.end {
        let mut s = blank(Kind::Volume);
        s.target = clean_target(text, arg)?;
        return Ok(s);
    }
    let c2 = find(text, c1 + 1, arg.end, b':');
    let c3 = if c2 == arg.end {
        arg.end
    } else {
        find(text, c2 + 1, arg.end, b':')
    };
    if c3 != arg.end {
        return Err(fault(Why::BadVolumeSpec, NONE, arg));
    }
    let src = Span {
        start: arg.start,
        end: c1,
    };
    let dst = Span {
        start: c1 + 1,
        end: c2,
    };
    let opts = Span {
        start: if c2 == arg.end { arg.end } else { c2 + 1 },
        end: arg.end,
    };
    let target = clean_target(text, dst)?;
    let kind = source_kind(text, src)?;
    let mut s = blank(kind);
    s.target = target;
    s.source = Some(src);
    let items = parts(text, opts, b',');
    parse_options(text, &items, &mut s)?;
    validate(text, &s)?;
    Ok(s)
}

/// An argument of `--tmpfs`: `/path` or `/path:OPTIONS`.
pub fn parse_tmpfs(text: &mut Vec<u8>, arg: Span) -> Result<Spec, Fault> {
    let colon = find(text, arg.start, arg.end, b':');
    let dst = Span {
        start: arg.start,
        end: colon,
    };
    let opts = Span {
        start: if colon == arg.end { arg.end } else { colon + 1 },
        end: arg.end,
    };
    let mut s = blank(Kind::Tmpfs);
    let items = parts(text, opts, b',');
    let mut i = 0;
    while i < items.len() {
        tmpfs_option(text, items[i], &mut s);
        i += 1;
    }
    s.target = clean_target(text, dst)?;
    Ok(s)
}

/// One option of `--tmpfs`: `ro`, `rw`, `U`, a runtime option, or the text of
/// a datum of the file system.
fn tmpfs_option(text: &[u8], o: Span, s: &mut Spec) {
    if is_lit(text, o, b"ro") {
        s.read_only = true;
        return;
    }
    if is_lit(text, o, b"rw") {
        s.read_only = false;
        return;
    }
    if is_lit(text, o, b"U") {
        s.chown = true;
        return;
    }
    match passthrough(text, o, false) {
        Some(id) => s.extra.push(Extra { id, value: None }),
        None => s.data.push(Datum {
            key: DataKey::Raw,
            value: o,
        }),
    }
}

/// The keys of a `--mount`.
enum Key {
    Type,
    Source,
    Target,
    ReadOnly,
    ReadWrite,
    Propagation,
    NonRecursive,
    Relabel,
    NoSwap,
    Z,
    BigZ,
    NoCopy,
    Copy,
    Chown,
    Idmap,
    Subpath,
    Size,
    Mode,
    Devpts(u8),
    NoDereference,
    Pass(u8),
    Ignored,
    Unknown,
}

/// The words of the keys of a `--mount`, by their place in the table.
const KEY_WORDS: u8 = 33;
const K_TYPE: &[u8] = b"type";
const K_SOURCE: &[u8] = b"source";
const K_SRC: &[u8] = b"src";
const K_TARGET: &[u8] = b"target";
const K_DST: &[u8] = b"dst";
const K_DESTINATION: &[u8] = b"destination";
const K_READONLY: &[u8] = b"readonly";
const K_RO: &[u8] = b"ro";
const K_RW: &[u8] = b"rw";
const K_READWRITE: &[u8] = b"readwrite";
const K_BIND_PROPAGATION: &[u8] = b"bind-propagation";
const K_BIND_NONRECURSIVE: &[u8] = b"bind-nonrecursive";
const K_RELABEL: &[u8] = b"relabel";
const K_NOSWAP: &[u8] = b"noswap";
const K_Z: &[u8] = b"z";
const K_Z_BIG: &[u8] = b"Z";
const K_NOCOPY: &[u8] = b"nocopy";
const K_VOLUME_NOCOPY: &[u8] = b"volume-nocopy";
const K_COPY: &[u8] = b"copy";
const K_U: &[u8] = b"U";
const K_CHOWN: &[u8] = b"chown";
const K_IDMAP: &[u8] = b"idmap";
const K_SUBPATH: &[u8] = b"subpath";
const K_TMPFS_SIZE: &[u8] = b"tmpfs-size";
const K_SIZE: &[u8] = b"size";
const K_TMPFS_MODE: &[u8] = b"tmpfs-mode";
const K_MODE: &[u8] = b"mode";
const K_UID: &[u8] = b"uid";
const K_GID: &[u8] = b"gid";
const K_PTMXMODE: &[u8] = b"ptmxmode";
const K_NEWINSTANCE: &[u8] = b"newinstance";
const K_MAX: &[u8] = b"max";
const K_NO_DEREFERENCE: &[u8] = b"no-dereference";

fn key_word(i: u8) -> &'static [u8] {
    match i {
        0 => K_TYPE,
        1 => K_SOURCE,
        2 => K_SRC,
        3 => K_TARGET,
        4 => K_DST,
        5 => K_DESTINATION,
        6 => K_READONLY,
        7 => K_RO,
        8 => K_RW,
        9 => K_READWRITE,
        10 => K_BIND_PROPAGATION,
        11 => K_BIND_NONRECURSIVE,
        12 => K_RELABEL,
        13 => K_NOSWAP,
        14 => K_Z,
        15 => K_Z_BIG,
        16 => K_NOCOPY,
        17 => K_VOLUME_NOCOPY,
        18 => K_COPY,
        19 => K_U,
        20 => K_CHOWN,
        21 => K_IDMAP,
        22 => K_SUBPATH,
        23 => K_TMPFS_SIZE,
        24 => K_SIZE,
        25 => K_TMPFS_MODE,
        26 => K_MODE,
        27 => K_UID,
        28 => K_GID,
        29 => K_PTMXMODE,
        30 => K_NEWINSTANCE,
        31 => K_MAX,
        _ => K_NO_DEREFERENCE,
    }
}

/// The key that the word at the place `i` of the table is.
fn key_at(i: u8) -> Key {
    match i {
        0 => Key::Type,
        1 => Key::Source,
        2 => Key::Source,
        3 => Key::Target,
        4 => Key::Target,
        5 => Key::Target,
        6 => Key::ReadOnly,
        7 => Key::ReadOnly,
        8 => Key::ReadWrite,
        9 => Key::ReadWrite,
        10 => Key::Propagation,
        11 => Key::NonRecursive,
        12 => Key::Relabel,
        13 => Key::NoSwap,
        14 => Key::Z,
        15 => Key::BigZ,
        16 => Key::NoCopy,
        17 => Key::NoCopy,
        18 => Key::Copy,
        19 => Key::Chown,
        20 => Key::Chown,
        21 => Key::Idmap,
        22 => Key::Subpath,
        23 => Key::Size,
        24 => Key::Size,
        25 => Key::Mode,
        26 => Key::Mode,
        27 => Key::Devpts(UID),
        28 => Key::Devpts(GID),
        29 => Key::Devpts(PTMXMODE),
        30 => Key::Devpts(NEWINSTANCE),
        31 => Key::Devpts(MAX),
        _ => Key::NoDereference,
    }
}

/// The keys a devpts mount takes (by their place in the table): `type`, the
/// three words of the target, `mode`, `uid`, `gid`, `ptmxmode`,
/// `newinstance` and `max`.
fn is_devpts_index(i: u8) -> bool {
    matches!(i, 0 | 3 | 4 | 5 | 26 | 27 | 28 | 29 | 30 | 31)
}

/// The place in the table of the word that `k` is, or `KEY_WORDS`.
fn key_index(text: &[u8], k: Span) -> u8 {
    let mut i = 0;
    let mut found = KEY_WORDS;
    while found == KEY_WORDS && i < KEY_WORDS {
        if is_lit(text, k, key_word(i)) {
            found = i;
        }
        i += 1;
    }
    found
}

/// The key of a `--mount` that the word at the place `index` of the table is,
/// or an option of the runtime, or one that means nothing, or none.
fn mount_key(text: &[u8], k: Span, index: u8) -> Key {
    if index < KEY_WORDS {
        key_at(index)
    } else if let Some(id) = passthrough(text, k, false) {
        Key::Pass(id)
    } else if is_ignored(text, k, false) {
        Key::Ignored
    } else {
        Key::Unknown
    }
}

/// What the keys seen so far ask of the whole mount.
struct Seen {
    kind: Kind,
    target: Option<Span>,
    /// The first key of a tmpfs that a ramfs does not take.
    memory: Option<Span>,
    /// The first key of a devpts mount.
    devpts: Option<Span>,
    /// The first key that a devpts mount does not take.
    not_devpts: Option<Span>,
}

/// `size=` or `mode=` of a tmpfs, which a ramfs does not take.
fn push_data(
    text: &[u8],
    s: &mut Spec,
    seen: &mut Seen,
    k: Span,
    value: Option<Span>,
    key: DataKey,
) -> Result<(), Fault> {
    match value {
        None if matches!(key, DataKey::Size) => Err(plain(Why::SizeNeedsValue)),
        None => Err(plain(Why::ModeNeedsValue)),
        Some(v) => {
            no_comma(text, v)?;
            s.data.push(Datum { key, value: v });
            if seen.memory.is_none() {
                seen.memory = Some(k);
            }
            Ok(())
        }
    }
}

const T_BIND: &[u8] = b"bind";
const T_VOLUME: &[u8] = b"volume";
const T_TMPFS: &[u8] = b"tmpfs";
const T_RAMFS: &[u8] = b"ramfs";
const T_DEVPTS: &[u8] = b"devpts";
const T_IMAGE: &[u8] = b"image";

/// The type that a word names.
fn kind_named(text: &[u8], v: Span) -> Option<Kind> {
    if is_lit(text, v, T_BIND) {
        Some(Kind::Bind)
    } else if is_lit(text, v, T_VOLUME) {
        Some(Kind::Volume)
    } else if is_lit(text, v, T_TMPFS) {
        Some(Kind::Tmpfs)
    } else if is_lit(text, v, T_RAMFS) {
        Some(Kind::Ramfs)
    } else if is_lit(text, v, T_DEVPTS) {
        Some(Kind::Devpts)
    } else if is_lit(text, v, T_IMAGE) {
        Some(Kind::Image)
    } else {
        None
    }
}

/// The relabeling that a word names: `shared` or `z`, `private` or `Z`.
fn relabel_named(text: &[u8], v: Span) -> Option<Relabel> {
    if is_lit(text, v, b"shared") || is_lit(text, v, b"z") {
        Some(Relabel::Shared)
    } else if is_lit(text, v, b"private") || is_lit(text, v, b"Z") {
        Some(Relabel::Private)
    } else {
        None
    }
}

/// One `key` or `key=value` of a `--mount`.
fn mount_item(
    text: &[u8],
    part: Span,
    rootless: bool,
    s: &mut Spec,
    seen: &mut Seen,
) -> Result<(), Fault> {
    let (k, value) = split_pair(text, part);
    let index = key_index(text, k);
    if seen.not_devpts.is_none() && !is_devpts_index(index) {
        seen.not_devpts = Some(k);
    }
    match mount_key(text, k, index) {
        Key::Type => match value {
            None => seen.kind = Kind::Bind,
            Some(v) => match kind_named(text, v) {
                Some(kind) => seen.kind = kind,
                None => return Err(fault(Why::UnknownType, NONE, v)),
            },
        },
        Key::Source => s.source = value,
        Key::Target => seen.target = value,
        Key::ReadOnly => s.read_only = bool_value(text, k, value)?,
        Key::ReadWrite => {
            let rw = bool_value(text, k, value)?;
            s.read_only = !rw;
            s.image_rw = rw;
        }
        Key::Propagation => match value {
            Some(v) => match propagation(&text[v.start..v.end]) {
                Some(p) => s.propagation = p,
                None => return Err(fault(Why::BadPropagation, NONE, v)),
            },
            None => return Err(plain(Why::BadPropagation)),
        },
        Key::NonRecursive => s.non_recursive = bool_value(text, k, value)?,
        Key::Relabel => match value {
            Some(v) => match relabel_named(text, v) {
                Some(r) => s.relabel = Some(r),
                None => return Err(fault(Why::BadRelabel, NONE, v)),
            },
            None => return Err(plain(Why::BadRelabel)),
        },
        Key::NoSwap => {
            if rootless {
                return Err(plain(Why::NoSwapRootless));
            }
            s.extra.push(Extra {
                id: NOSWAP,
                value: None,
            });
        }
        Key::Z => s.relabel = Some(Relabel::Shared),
        Key::BigZ => s.relabel = Some(Relabel::Private),
        Key::NoCopy => s.nocopy = bool_value(text, k, value)?,
        Key::Copy => s.nocopy = !bool_value(text, k, value)?,
        Key::Chown => s.chown = bool_value(text, k, value)?,
        Key::Idmap => {
            no_comma(text, part)?;
            s.idmap = Some(part);
        }
        Key::Subpath => s.subpath = value,
        Key::Size => push_data(text, s, seen, k, value, DataKey::Size)?,
        Key::Mode => push_data(text, s, seen, k, value, DataKey::Mode)?,
        Key::Devpts(id) => {
            if seen.devpts.is_none() {
                seen.devpts = Some(k);
            }
            if let Some(v) = value {
                no_comma(text, v)?;
            }
            s.extra.push(Extra { id, value });
        }
        Key::NoDereference => {
            if bool_value(text, k, value)? {
                s.extra.push(Extra {
                    id: COPY_SYMLINK,
                    value: None,
                });
            }
        }
        Key::Pass(id) => s.extra.push(Extra { id, value: None }),
        Key::Ignored => {}
        Key::Unknown => return Err(fault(Why::InvalidOption, k, NONE)),
    }
    Ok(())
}

/// An argument of `--mount`: `type=bind,source=/src,target=/dst,ro`, with
/// `arg`, a range of `text`.  `rootless` is whether the engine runs
/// without the root of the host (the one thing of the system that the
/// grammar asks: `noswap`).
pub fn parse_mount(text: &mut Vec<u8>, arg: Span, rootless: bool) -> Result<Spec, Fault> {
    if has(text, arg, b'\n') || has(text, arg, b'\r') {
        return Err(plain(Why::LineBreak));
    }
    let items = fields(text, arg)?;
    let mut s = blank(Kind::Bind);
    let mut seen = Seen {
        kind: Kind::Bind,
        target: None,
        memory: None,
        devpts: None,
        not_devpts: None,
    };
    let mut err = None;
    let mut i = 0;
    while i < items.len() && err.is_none() {
        if let Err(f) = mount_item(text, items[i], rootless, &mut s, &mut seen) {
            err = Some(f);
        }
        i += 1;
    }
    if let Some(f) = err {
        return Err(f);
    }
    s.kind = seen.kind;
    check_keys_of_kind(&s, &seen)?;
    check_noswap_and_subpath(&s)?;
    let target = match seen.target {
        Some(t) => t,
        None => return Err(plain(Why::NoTarget)),
    };
    s.target = clean_target(text, target)?;
    validate(text, &s)?;
    Ok(s)
}

/// The keys that were seen go with the type of the mount: a devpts key
/// only of a devpts mount, a devpts mount takes its own keys only (as
/// podman's getDevptsMount: `ro`, a source... are refused), a ramfs takes
/// no size and no mode.
fn check_keys_of_kind(s: &Spec, seen: &Seen) -> Result<(), Fault> {
    if let Some(k) = seen.devpts {
        if !matches!(s.kind, Kind::Devpts) {
            return Err(fault(Why::InvalidOption, k, NONE));
        }
    }
    if let Some(k) = seen.not_devpts {
        if matches!(s.kind, Kind::Devpts) {
            return Err(fault(Why::InvalidDevptsOption, k, NONE));
        }
    }
    if let Some(k) = seen.memory {
        if matches!(s.kind, Kind::Ramfs) {
            return Err(fault(Why::RamfsOption, k, NONE));
        }
    }
    Ok(())
}

/// `noswap` is of a tmpfs, and the sub path of a bind mount is kube play's,
/// not an option.
fn check_noswap_and_subpath(s: &Spec) -> Result<(), Fault> {
    if !matches!(s.kind, Kind::Tmpfs) && has_extra(s, NOSWAP) {
        return Err(plain(Why::NoSwapNotTmpfs));
    }
    if matches!(s.kind, Kind::Bind) && s.subpath.is_some() {
        return Err(plain(Why::SubpathKind));
    }
    Ok(())
}

#[cfg(test)]
mod rules;
#[cfg(test)]
mod walk;
