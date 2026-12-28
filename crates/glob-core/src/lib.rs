// SPDX-License-Identifier: Apache-2.0
//! The patterns of a build: the match of a name by a pattern as Go's
//! `filepath.Match` (also of `${NAME#pat}` and the like, without classes),
//! and the patterns of a `.containerignore`.  They decide which files of a
//! context are sent to a build, so what they answer is decided here, once,
//! on code points, and is proved in Lean (tools/verify/glob-core).
//!
//! A text is a list of code points (`char` as `u32`): a `?` and a class
//! take one character, whatever its bytes.  A pattern of a
//! `.containerignore` and a path are lists of components, each a text.
//!
//! The code is plain loops over slices, so that Aeneas can translate it: no
//! return or `?` in a loop, no closure, no iterator, no method of `str`.

#[cfg(test)]
mod tests;

const SLASH: u32 = b'/' as u32;
const STAR: u32 = b'*' as u32;
const QUERY: u32 = b'?' as u32;
const OPEN: u32 = b'[' as u32;
const CLOSE: u32 = b']' as u32;
const CARET: u32 = b'^' as u32;
const DASH: u32 = b'-' as u32;
const ESCAPE: u32 = b'\\' as u32;
const DOT: u32 = b'.' as u32;

/// The item of a class at `p[i]`, a character or a range `a-z`: whether it
/// holds `c`, and where the next one starts.
fn item(p: &[u32], i: usize, c: u32) -> (bool, usize) {
    let lo = p[i];
    if p.len() - i > 2 && p[i + 1] == DASH && p[i + 2] != CLOSE {
        (lo <= c && c <= p[i + 2], i + 3)
    } else {
        (lo == c, i + 1)
    }
}

/// Match `c` against the class at the start of `p` (`p[0]` is taken to be
/// its `[`): whether it matches and the length of the class.  `None` if it
/// is not a class.
pub fn class(p: &[u32], c: u32) -> Option<(bool, usize)> {
    let negate = p.len() > 1 && p[1] == CARET;
    let mut i = if negate { 2 } else { 1 };
    let mut matched = false;
    let mut first = true;
    // A `]` ends the class, but the first character of it.
    while i < p.len() && (first || p[i] != CLOSE) {
        let (holds, next) = item(p, i, c);
        matched = matched || holds;
        first = false;
        i = next;
    }
    if i < p.len() {
        Some((matched != negate, i + 1))
    } else {
        None
    }
}

/// How much of the pattern `p` at `pi` (not a `*`) matches the character
/// `c`: 0 if it does not.
fn step(p: &[u32], pi: usize, c: u32, classes: bool) -> usize {
    if pi >= p.len() {
        0
    } else if p[pi] == QUERY {
        1
    } else if p[pi] == OPEN && classes {
        match class(&p[pi..], c) {
            Some((true, len)) => len,
            _ => 0,
        }
    } else if p[pi] == ESCAPE && p.len() - pi > 1 {
        if p[pi + 1] == c {
            2
        } else {
            0
        }
    } else if p[pi] == c {
        1
    } else {
        0
    }
}

/// Where the match of a name by a pattern is.
struct State {
    /// The places in the pattern and in the name.
    pi: usize,
    ni: usize,
    /// Whether there was a `*`, and the places to go back to after it.
    starred: bool,
    star_p: usize,
    star_n: usize,
    ok: bool,
}

/// One turn of [`glob`], the name not yet at its end.
fn turn(p: &[u32], n: &[u32], classes: bool, at: State) -> State {
    let pi = at.pi;
    if pi < p.len() && p[pi] == STAR {
        State {
            pi: pi + 1,
            starred: true,
            star_p: pi,
            star_n: at.ni,
            ..at
        }
    } else {
        let len = step(p, pi, n[at.ni], classes);
        if len > 0 {
            State {
                pi: pi + len,
                ni: at.ni + 1,
                ..at
            }
        } else if at.starred {
            State {
                pi: at.star_p + 1,
                ni: at.star_n + 1,
                star_n: at.star_n + 1,
                ..at
            }
        } else {
            State { ok: false, ..at }
        }
    }
}

/// Whether the pattern `p` matches all of `n`: `*` any run of characters,
/// `?` one, `\x` the character `x`, and with `classes` `[a-z]` and `[^a]`
/// (else a `[` is itself).  On a mismatch only the last `*` takes one
/// character more.
pub fn glob(p: &[u32], n: &[u32], classes: bool) -> bool {
    let mut at = State {
        pi: 0,
        ni: 0,
        starred: false,
        star_p: 0,
        star_n: 0,
        ok: true,
    };
    while at.ok && at.ni < n.len() {
        at = turn(p, n, classes, at);
    }
    let mut pi = at.pi;
    while pi < p.len() && p[pi] == STAR {
        pi += 1;
    }
    at.ok && pi >= p.len()
}

/// Whether the component is `**`.
pub fn is_any(c: &[u32]) -> bool {
    c.len() == 2 && c[0] == STAR && c[1] == STAR
}

/// Whether the component is `*`.
fn is_star(c: &[u32]) -> bool {
    c.len() == 1 && c[0] == STAR
}

/// The answers for one component `comp` of a pattern, from those of the
/// rest of it: `next[j]` says whether the rest matches `s[j..]`, the result
/// whether `comp` and the rest do.
fn row(comp: &[u32], s: &[Vec<u32>], next: &[bool]) -> Vec<bool> {
    let ns = s.len();
    let any = is_any(comp);
    let mut cur = vec![false; ns + 1];
    let mut j = ns + 1;
    while j > 0 {
        j -= 1;
        cur[j] = if any {
            next[j] || (j < ns && cur[j + 1])
        } else {
            j < ns && next[j + 1] && glob(comp, &s[j], true)
        };
    }
    cur
}

/// Whether the pattern components `p` match all of `s`; `**` matches any
/// number of components.  Bottom-up, so in O(|p| |s|): no backtracking.
pub fn match_parts(p: &[Vec<u32>], s: &[Vec<u32>]) -> bool {
    let ns = s.len();
    let mut next = vec![false; ns + 1];
    next[ns] = true;
    let mut i = p.len();
    while i > 0 {
        i -= 1;
        next = row(&p[i], s, &next);
    }
    next[0]
}

/// Whether the pattern components `p` match `path` or one of its parents.
fn matches_prefix(p: &[Vec<u32>], path: &[Vec<u32>]) -> bool {
    let mut k = 0;
    let mut found = false;
    while !found && k < path.len() {
        k += 1;
        found = match_parts(p, &path[..k]);
    }
    found
}

/// What the pattern makes of `path`, left out by those before it if `out`.
fn decide(pattern: &(Vec<Vec<u32>>, bool), path: &[Vec<u32>], out: bool) -> bool {
    if matches_prefix(&pattern.0, path) {
        !pattern.1
    } else {
        out
    }
}

/// Whether the patterns (the components, and whether it is negated with
/// `!`) leave `path` out: the last pattern that matches it or one of its
/// parents decides.
pub fn ignored(patterns: &[(Vec<Vec<u32>>, bool)], path: &[Vec<u32>]) -> bool {
    let mut out = false;
    let mut i = 0;
    while i < patterns.len() {
        out = decide(&patterns[i], path, out);
        i += 1;
    }
    out
}

/// Whether the character is not itself everywhere in a pattern.
fn is_meta(x: u32) -> bool {
    x == STAR || x == QUERY || x == OPEN || x == CLOSE || x == CARET || x == ESCAPE
}

/// Whether the component has a character of [`is_meta`].
fn has_meta(c: &[u32]) -> bool {
    let mut i = 0;
    let mut found = false;
    while !found && i < c.len() {
        found = is_meta(c[i]);
        i += 1;
    }
    found
}

/// Whether two texts are the same.
fn same(a: &[u32], b: &[u32]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut equal = true;
    let mut i = 0;
    while equal && i < a.len() {
        equal = a[i] == b[i];
        i += 1;
    }
    equal
}

/// Whether the components of `dir`, which is not the root, are the first of
/// the first `len` of `pat`.
fn begins(pat: &[Vec<u32>], len: usize, dir: &[Vec<u32>]) -> bool {
    if dir.is_empty() || dir.len() > len {
        return false;
    }
    let mut within = true;
    let mut k = 0;
    while within && k < dir.len() {
        within = same(&dir[k], &pat[k]);
        k += 1;
    }
    within
}

/// Whether the `!` pattern `pat` can name something below the directory
/// `dir`: see [`may_take_back`].
fn takes_back(pat: &[Vec<u32>], dir: &[Vec<u32>]) -> bool {
    // (without a trailing `/*` or `/**`)
    let mut len = pat.len();
    if len > 1 && is_any(&pat[len - 1]) {
        len -= 1;
    }
    if len > 1 && is_star(&pat[len - 1]) {
        len -= 1;
    }
    let mut wild = false;
    let mut i = 0;
    while !wild && i < len {
        wild = has_meta(&pat[i]);
        i += 1;
    }
    wild || begins(pat, len, dir)
}

/// Whether a `!` pattern can take back something the ignored directory
/// `dir` holds, as BuildKit decides what to look into: one that names a
/// path in it (`!dir/keep`), or any with a wildcard before a trailing `/*`
/// or `/**`, which makes it look into every one.
pub fn may_take_back(patterns: &[(Vec<Vec<u32>>, bool)], dir: &[Vec<u32>]) -> bool {
    let mut may = false;
    let mut i = 0;
    while !may && i < patterns.len() {
        may = patterns[i].1 && takes_back(&patterns[i].0, dir);
        i += 1;
    }
    may
}

/// The components of the path or pattern `s`: what is between the `/`,
/// without the empty ones and `.`.
pub fn components(s: &[u32]) -> Vec<Vec<u32>> {
    let mut out = Vec::new();
    let mut cur = Vec::new();
    let mut i = 0;
    while i < s.len() {
        if s[i] == SLASH {
            push_component(&mut out, cur);
            cur = Vec::new();
        } else {
            cur.push(s[i]);
        }
        i += 1;
    }
    push_component(&mut out, cur);
    out
}

/// `c` at the end of `out`, unless it is empty or `.`.
fn push_component(out: &mut Vec<Vec<u32>>, c: Vec<u32>) {
    if !c.is_empty() && !(c.len() == 1 && c[0] == DOT) {
        out.push(c);
    }
}

/// Whether the component is `..`.
fn is_dotdot(c: &[u32]) -> bool {
    c.len() == 2 && c[0] == DOT && c[1] == DOT
}

/// Whether the pattern is from the root.
fn is_rooted(pat: &[u32]) -> bool {
    !pat.is_empty() && pat[0] == SLASH
}

/// Whether a `..` takes away the component before it, `out[depth - 1]`.
fn takes_away(out: &[Vec<u32>], depth: usize) -> bool {
    depth > 0 && !is_dotdot(&out[depth - 1])
}

/// Whether a `..` is nothing: it is at the root.
fn at_root(depth: usize, rooted: bool) -> bool {
    depth == 0 && rooted
}

/// A copy of `c`.
fn copy(c: &[u32]) -> Vec<u32> {
    let mut own = Vec::new();
    let mut i = 0;
    while i < c.len() {
        own.push(c[i]);
        i += 1;
    }
    own
}

/// `c` at `out[depth]`, the end of `out` or before it.
fn put(out: &mut Vec<Vec<u32>>, depth: usize, c: &[u32]) {
    if depth < out.len() {
        out[depth] = copy(c);
    } else {
        out.push(copy(c));
    }
}

/// The components of an ignore pattern cleaned as Go's `filepath.Clean`
/// does, which Docker applies to each: a `..` takes the component before it
/// away, stays at the start of a relative pattern and is nothing at the root.
pub fn pattern_components(pat: &[u32]) -> Vec<Vec<u32>> {
    let comps = components(pat);
    let rooted = is_rooted(pat);
    // The result so far is `out[..depth]`.
    let mut out: Vec<Vec<u32>> = Vec::new();
    let mut depth = 0;
    let mut i = 0;
    while i < comps.len() {
        let up = is_dotdot(&comps[i]);
        if up && takes_away(&out, depth) {
            depth -= 1;
        } else if !(up && at_root(depth, rooted)) {
            put(&mut out, depth, &comps[i]);
            depth += 1;
        }
        i += 1;
    }
    let mut kept = Vec::new();
    let mut k = 0;
    while k < depth {
        kept.push(copy(&out[k]));
        k += 1;
    }
    kept
}
