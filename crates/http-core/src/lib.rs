// SPDX-License-Identifier: Apache-2.0
//! What the registry HTTP client decides of bytes it got from a stranger: the
//! header of a frame of a pull worker, the `WWW-Authenticate` challenge of a
//! registry, the `Link` header that names the next page of a listing, the
//! limit of the size of a body and the class of a status.  A registry (or
//! whatever answers in its place) must not be able to make the client panic,
//! overflow a number, read a body longer than the limit or take a host it was
//! not asked for.
//!
//! Each function here is one decision of the client, on slices and numbers:
//! the shell (`velarx_registry::client`, `velarx_registry::target`,
//! `velarx_registry_lib::net::proto`) holds the strings and the buffers,
//! calls these, and does what they say.  What stays in the shell: the I/O, the
//! error messages, the `HashMap` of challenges, the redirects (`velarx-send-core`).
//!
//! Written to be translated (tools/verify): plain integers and slices,
//! index loops, no closure, no iterator adapter, no return inside a loop.
//! That each function returns for every input, and what it accepts, is
//! proved in Lean (tools/verify/http-core).  White space is the ASCII one
//! (space, tab, line feed, vertical tab, form feed, carriage return); a
//! header value that `reqwest` gives as text is visible ASCII only.

// ---- the frame header of a pull worker ----

/// Bytes of the header of a frame.
pub const FRAME_HEADER: usize = 24;

/// Largest JSON of a frame.
pub const MAX_JSON: usize = 4 * 1024 * 1024;

/// The kinds of frame, as the first byte of the header.
/// A request of the front to the worker.
pub const KIND_REQUEST: u8 = 1;
/// A piece of the data of a body.
pub const KIND_DATA: u8 = 2;
/// The reply of the worker to a request.
pub const KIND_REPLY: u8 = 3;
/// A failure of the worker.
pub const KIND_ERROR: u8 = 4;
/// A request of the worker for the credentials of a registry.
pub const KIND_AUTH_REQUEST: u8 = 5;
/// The credentials the front gives to the worker.
pub const KIND_AUTH_REPLY: u8 = 6;

/// What a header says: the kind (one of the `KIND_` numbers), the length of
/// the JSON and of the payload that follow, the tag and the offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame {
    /// One of the `KIND_` numbers.
    pub kind: u8,
    /// The bytes of JSON after the header.
    pub json_len: usize,
    /// The bytes of payload after the JSON.
    pub payload_len: usize,
    /// The request the frame is about.
    pub tag: usize,
    /// Where the payload is in the body (for a piece of data).
    pub offset: u64,
}

/// What reading a header gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Parsed {
    /// A header that is well formed and within the limits.
    Frame(Frame),
    /// Not 24 bytes.
    Short,
    /// The first byte is not a kind.
    UnknownKind,
    /// The three bytes after the kind are not zero.
    Reserved,
    /// The JSON is longer than `MAX_JSON` or the payload than the limit.
    TooLarge,
}

/// The number the four bytes at `at` write, least significant first.
fn word(b: &[u8], at: usize) -> u64 {
    u64::from(b[at])
        + u64::from(b[at + 1]) * 256
        + u64::from(b[at + 2]) * 65536
        + u64::from(b[at + 3]) * 16_777_216
}

/// Reads the header `b` of a frame whose payload may be at most
/// `max_payload` bytes.
///
/// The layout: the kind, three zero bytes, the length of the JSON and that
/// of the payload and the tag (four bytes each) and the offset (eight), all
/// least significant byte first.  The checks come in this order: the length
/// of `b`, the kind, the zero bytes, the lengths.
pub fn parse_header(b: &[u8], max_payload: usize) -> Parsed {
    if b.len() != FRAME_HEADER {
        return Parsed::Short;
    }
    if b[0] < KIND_REQUEST || b[0] > KIND_AUTH_REPLY {
        return Parsed::UnknownKind;
    }
    if b[1] != 0 || b[2] != 0 || b[3] != 0 {
        return Parsed::Reserved;
    }
    let json_len = word(b, 4) as usize;
    let payload_len = word(b, 8) as usize;
    if json_len > MAX_JSON || payload_len > max_payload {
        return Parsed::TooLarge;
    }
    let offset = word(b, 16) + word(b, 20) * 4_294_967_296;
    Parsed::Frame(Frame {
        kind: b[0],
        json_len,
        payload_len,
        tag: word(b, 12) as usize,
        offset,
    })
}

// ---- the size of a body ----

/// Whether a body of `have` bytes that gets `chunk` more would be longer than
/// `limit`, for every number (the sum is not computed).
pub fn would_exceed(have: u64, chunk: u64, limit: u64) -> bool {
    chunk > limit || have > limit - chunk
}

// ---- the class of a status ----

/// What the client makes of the status a registry answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// 401: the registry refused the credentials.
    Unauthorized,
    /// 403: the registry refused what the credentials allow.
    Forbidden,
    /// 404: the registry does not have it.
    NotFound,
    /// Any other status.
    Failed,
}

/// The class of the status `code`.
pub fn answer_of(code: u16) -> Answer {
    if code == 401 {
        Answer::Unauthorized
    } else if code == 403 {
        Answer::Forbidden
    } else if code == 404 {
        Answer::NotFound
    } else {
        Answer::Failed
    }
}

// ---- scans ----

fn is_space(b: u8) -> bool {
    b == b' ' || b == b'\t' || b == b'\n' || b == 11 || b == 12 || b == b'\r'
}

/// An ASCII capital as the small letter, every other byte as it is.
#[allow(
    clippy::manual_range_contains,
    reason = "`contains` is a library call the proofs would model"
)]
fn lower(b: u8) -> u8 {
    if b >= b'A' && b <= b'Z' {
        b + 32
    } else {
        b
    }
}

/// The first place of `from..to` that is not white space, or `to`.
fn skip_space(v: &[u8], from: usize, to: usize) -> usize {
    let mut i = from;
    while i < to && is_space(v[i]) {
        i += 1;
    }
    i
}

/// The place after the last byte of `from..to` that is not white space, or
/// `from` when there is none.
fn trim_end(v: &[u8], from: usize, to: usize) -> usize {
    let mut i = to;
    while i > from && is_space(v[i - 1]) {
        i -= 1;
    }
    i
}

/// The first place of `from..to` that holds `byte`, or `to`.
fn find_byte(v: &[u8], from: usize, to: usize, byte: u8) -> usize {
    let mut i = from;
    while i < to && v[i] != byte {
        i += 1;
    }
    i
}

/// Whether the bytes of `at..to` begin with `pat`; with `fold`, capitals
/// of the bytes are small letters first (`pat` is written in small ones).
fn begins(v: &[u8], at: usize, to: usize, pat: &[u8], fold: bool) -> bool {
    let n = pat.len();
    if to > v.len() || at > to || to - at < n {
        return false;
    }
    let mut j = 0;
    let mut equal = true;
    while j < n && equal {
        let b = if fold { lower(v[at + j]) } else { v[at + j] };
        if b != pat[j] {
            equal = false;
        } else {
            j += 1;
        }
    }
    equal
}

/// Whether the bytes of `at..to` are exactly `pat`, as `begins` reads them.
fn same(v: &[u8], at: usize, to: usize, pat: &[u8], fold: bool) -> bool {
    to <= v.len() && at <= to && to - at == pat.len() && begins(v, at, to, pat, fold)
}

// ---- the WWW-Authenticate challenge ----

/// The scheme of a challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    /// `Basic`, in any case.
    Basic,
    /// `Bearer`, in any case.
    Bearer,
    /// Any other: `start..end` of the head tells which.
    Other,
}

/// The head of a challenge: its scheme and where it is, and where the
/// parameters begin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Head {
    /// The scheme the first word of the challenge is.
    pub scheme: Scheme,
    /// The first word is `start..end` of the header.
    pub start: usize,
    /// The place after the first word.
    pub end: usize,
    /// The parameters are `rest..` of the header.
    pub rest: usize,
}

/// The head of the challenge `h`: after its white space, the scheme is what
/// comes up to the first space (or the end of the text, with the white
/// space at its end dropped), and is `Basic` or `Bearer` in any case.
pub fn challenge_head(h: &[u8]) -> Head {
    let n = h.len();
    let start = skip_space(h, 0, n);
    let stop = trim_end(h, start, n);
    let end = find_byte(h, start, stop, b' ');
    let scheme = if same(h, start, end, b"basic", true) {
        Scheme::Basic
    } else if same(h, start, end, b"bearer", true) {
        Scheme::Bearer
    } else {
        Scheme::Other
    };
    let rest = if end < stop { end + 1 } else { end };
    Head {
        scheme,
        start,
        end,
        rest,
    }
}

/// The first place of `from..to` that is not a `,` or white space, or `to`.
fn skip_gaps(v: &[u8], from: usize, to: usize) -> usize {
    let mut i = from;
    while i < to && (v[i] == b',' || is_space(v[i])) {
        i += 1;
    }
    i
}

/// The first place of `from..to` that holds `=` or `,`, or `to`.
fn name_stop(v: &[u8], from: usize, to: usize) -> usize {
    let mut i = from;
    while i < to && v[i] != b'=' && v[i] != b',' {
        i += 1;
    }
    i
}

/// The place of `from..to` where a quoted value ends: the first `"` that
/// no backslash goes before (a backslash and the byte after it are one
/// unit), or `to` when the quote is left open.
fn quote_end(v: &[u8], from: usize, to: usize) -> usize {
    let mut i = from;
    while i < to && v[i] != b'"' {
        if v[i] == b'\\' && i + 1 < to {
            i += 1;
        }
        i += 1;
    }
    i
}

/// A parameter of a challenge as `entry_at` reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    /// The name is `name_start..name_end`, with the white space at its end
    /// dropped.
    pub name_start: usize,
    /// The place after the last byte of the name.
    pub name_end: usize,
    /// There is an `=` after the name, and so a value.
    pub has_value: bool,
    /// The value was in double quotes: `value_start..value_end` is what is
    /// between them.
    pub quoted: bool,
    /// The first byte of the value.
    pub value_start: usize,
    /// The place after the last byte of the value.
    pub value_end: usize,
    /// Where the next parameter is looked for: after this one, and at
    /// least one place on from where it was looked for, when there is
    /// something left to read.
    pub next: usize,
}

/// The parameter that begins at `from` or after the commas and white
/// space there: a name (up to the first `=` or `,`), and when an `=`
/// follows, a value: right after the `=`, between double quotes (up to the
/// next one that no backslash goes before; a quote left open runs to the
/// end), or else up to the next `,` with the white space around it
/// dropped.
fn entry_at(h: &[u8], from: usize) -> Entry {
    let n = h.len();
    let name_start = skip_gaps(h, from, n);
    let eq = name_stop(h, name_start, n);
    let mut e = Entry {
        name_start,
        name_end: trim_end(h, name_start, eq),
        has_value: false,
        quoted: false,
        value_start: eq,
        value_end: eq,
        next: eq,
    };
    if eq < n && h[eq] == b'=' {
        let v = eq + 1;
        e.has_value = true;
        if v < n && h[v] == b'"' {
            let close = quote_end(h, v + 1, n);
            e.quoted = true;
            e.value_start = v + 1;
            e.value_end = close;
            e.next = close + 1;
        } else {
            let stop = find_byte(h, v, n, b',');
            e.value_start = skip_space(h, v, stop);
            e.value_end = trim_end(h, e.value_start, stop);
            e.next = stop;
        }
    }
    e
}

/// Where the value of a parameter is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Param {
    /// There is a parameter of that name.
    pub found: bool,
    /// The value was in double quotes: `start..end` is what is between
    /// them, to be read by `unquote`.
    pub quoted: bool,
    /// The first byte of the value.
    pub start: usize,
    /// The place after the last byte of the value.
    pub end: usize,
}

/// The value of the last parameter named `key` (written in small letters)
/// in `h[from..]`, a list `k=v, k="v"` of parameters (`entry_at` reads
/// each one).  The name is compared in any case.  A text with no `=` is
/// no parameter and is skipped.
pub fn find_param(h: &[u8], from: usize, key: &[u8]) -> Param {
    let n = h.len();
    let mut got = Param {
        found: false,
        quoted: false,
        start: 0,
        end: 0,
    };
    let mut i = from;
    while i < n {
        let e = entry_at(h, i);
        if e.has_value && same(h, e.name_start, e.name_end, key, true) {
            got = Param {
                found: true,
                quoted: e.quoted,
                start: e.value_start,
                end: e.value_end,
            };
        }
        i = e.next;
    }
    got
}

/// Appends to `out` the text of the quoted value `h[from..to]`: its bytes,
/// where a backslash before another byte is dropped and that byte kept.
pub fn unquote(h: &[u8], from: usize, to: usize, out: &mut Vec<u8>) {
    let mut i = from;
    while i < to && i < h.len() {
        if h[i] == b'\\' && i + 1 < to {
            i += 1;
        }
        out.push(h[i]);
        i += 1;
    }
}

// ---- the Link of the next page ----

/// Whether the `;` separated parameters of `from..to` have one that is
/// `rel="next"` or `rel=next` (white space around it dropped).
fn has_rel_next(v: &[u8], from: usize, to: usize) -> bool {
    let mut s = from;
    let mut yes = false;
    while s <= to && !yes {
        let e = find_byte(v, s, to, b';');
        let a = skip_space(v, s, e);
        let z = trim_end(v, a, e);
        yes = same(v, a, z, b"rel=\"next\"", false) || same(v, a, z, b"rel=next", false);
        s = e + 1;
    }
    yes
}

/// Where the path begins in the target `from..to` of a link: after the
/// scheme and the host of an `http://` or `https://` one (any case of the
/// scheme), at `from` for another.
fn path_start(v: &[u8], from: usize, to: usize) -> usize {
    let after = if begins(v, from, to, b"https://", true) {
        from + 8
    } else if begins(v, from, to, b"http://", true) {
        from + 7
    } else {
        return from;
    };
    let mut i = after;
    while i < to && v[i] != b'/' && v[i] != b'?' && v[i] != b'#' {
        i += 1;
    }
    i
}

/// What the `Link` header of an answer says of the next page of a list.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub enum Next {
    /// No link of the header is a next page: the list ends here.
    End,
    /// The next page is the path and query at these places of the header.
    Page(usize, usize),
    /// A link says it is the next page, and it is not a path of the list that
    /// can be asked (another list, no query, a `#` or a space in it, no
    /// `<...>` around it): the list must not be taken as ended.
    Unusable,
}

/// What the link `from..to` (one of the parts of a `Link` header between
/// commas) says: `End` when it is not a next page (no parameter `rel="next"`
/// or `rel=next`), the path and query when it is the next page of `list`,
/// `Unusable` for a next page that is not.
fn link_path(v: &[u8], from: usize, to: usize, list: &[u8]) -> Next {
    let a = skip_space(v, from, to);
    let semi = find_byte(v, a, to, b';');
    if semi == to || !has_rel_next(v, semi + 1, to) {
        return Next::End;
    }
    let z = trim_end(v, a, semi);
    if z - a < 2 || v[a] != b'<' || v[z - 1] != b'>' {
        return Next::Unusable;
    }
    let start = path_start(v, a + 1, z - 1);
    let end = z - 1;
    if !begins(v, start, end, list, false)
        || start + list.len() >= end
        || v[start + list.len()] != b'?'
    {
        return Next::Unusable;
    }
    let mut i = start;
    while i < end && v[i] != b'#' && v[i] != b' ' {
        i += 1;
    }
    if i < end {
        return Next::Unusable;
    }
    Next::Page(start, end)
}

/// The next page of the list `list` (a path such as `/v2/_catalog`) from a
/// `Link` header: its path and query as the places `(start, end)` in the
/// header, `End` when no link of it is a next page, `Unusable` when the first
/// that is names none that can be asked.
///
/// The header is cut at its commas; the first part that is `<target>; ...`
/// with a parameter `rel="next"` (or `rel=next`) decides: its target must be
/// a path that begins with `list` and `?`, with no `#` or space in it.  A
/// target with `http://` or `https://` and a host gives what comes after the
/// host only: the page is asked of the registry, never of the host a link
/// names.  A link that says it is the next page and cannot be used is not an
/// end of the list: the caller must refuse it, or the list would be cut short
/// without a word.
pub fn next_page(link: &[u8], list: &[u8]) -> Next {
    let n = link.len();
    let mut s = 0;
    let mut found = Next::End;
    while s <= n && matches!(found, Next::End) {
        let e = find_byte(link, s, n, b',');
        found = link_path(link, s, e, list);
        s = e + 1;
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(kind: u8, json: u32, payload: u32, tag: u32, offset: u64) -> Vec<u8> {
        let mut b = vec![kind, 0, 0, 0];
        b.extend_from_slice(&json.to_le_bytes());
        b.extend_from_slice(&payload.to_le_bytes());
        b.extend_from_slice(&tag.to_le_bytes());
        b.extend_from_slice(&offset.to_le_bytes());
        b
    }

    #[test]
    fn a_header_is_read_as_its_fields() {
        let b = header(2, 2, 7, 7, 1 << 40);
        assert_eq!(
            parse_header(&b, 100),
            Parsed::Frame(Frame {
                kind: 2,
                json_len: 2,
                payload_len: 7,
                tag: 7,
                offset: 1 << 40
            })
        );
        let b = header(6, 0, 0, u32::MAX, u64::MAX);
        let Parsed::Frame(f) = parse_header(&b, 0) else {
            panic!()
        };
        assert_eq!((f.tag, f.offset), (u32::MAX as usize, u64::MAX));
    }

    #[test]
    fn a_hostile_header_is_refused() {
        assert_eq!(
            parse_header(&header(9, 0, 0, 0, 0), 100),
            Parsed::UnknownKind
        );
        assert_eq!(
            parse_header(&header(0, 0, 0, 0, 0), 100),
            Parsed::UnknownKind
        );
        let mut b = header(2, 0, 0, 0, 0);
        b[1] = 1;
        assert_eq!(parse_header(&b, 100), Parsed::Reserved);
        assert_eq!(
            parse_header(&header(2, u32::MAX, 0, 0, 0), 100),
            Parsed::TooLarge
        );
        assert_eq!(
            parse_header(&header(2, 0, 101, 0, 0), 100),
            Parsed::TooLarge
        );
        let m = MAX_JSON as u32;
        assert!(matches!(
            parse_header(&header(2, m, 0, 0, 0), 0),
            Parsed::Frame(_)
        ));
        assert_eq!(
            parse_header(&header(2, m + 1, 0, 0, 0), 0),
            Parsed::TooLarge
        );
        assert_eq!(parse_header(&[2, 0, 0], 100), Parsed::Short);
        assert_eq!(parse_header(&[0; 25], 100), Parsed::Short);
    }

    #[test]
    fn a_body_is_cut_at_the_limit() {
        assert!(!would_exceed(0, 0, 0));
        assert!(!would_exceed(4, 6, 10));
        assert!(would_exceed(5, 6, 10));
        assert!(would_exceed(0, 11, 10));
        assert!(would_exceed(u64::MAX, u64::MAX, u64::MAX));
        assert!(!would_exceed(0, u64::MAX, u64::MAX));
        assert!(would_exceed(1, u64::MAX, u64::MAX));
    }

    #[test]
    fn a_status_is_classed() {
        assert_eq!(answer_of(401), Answer::Unauthorized);
        assert_eq!(answer_of(403), Answer::Forbidden);
        assert_eq!(answer_of(404), Answer::NotFound);
        for c in [0, 200, 400, 402, 429, 500, 502, 65535] {
            assert_eq!(answer_of(c), Answer::Failed);
        }
    }

    fn param(h: &str, key: &str) -> Option<String> {
        let head = challenge_head(h.as_bytes());
        let p = find_param(h.as_bytes(), head.rest, key.as_bytes());
        p.found.then(|| {
            let mut v = Vec::new();
            if p.quoted {
                unquote(h.as_bytes(), p.start, p.end, &mut v);
            } else {
                v.extend_from_slice(&h.as_bytes()[p.start..p.end]);
            }
            String::from_utf8(v).unwrap()
        })
    }

    #[test]
    fn a_challenge_is_read_as_its_parameters() {
        let h = r#"Bearer realm="https://a/token",service="r.example",scope="repository:a/b:pull,push""#;
        assert_eq!(challenge_head(h.as_bytes()).scheme, Scheme::Bearer);
        assert_eq!(param(h, "realm").as_deref(), Some("https://a/token"));
        assert_eq!(param(h, "service").as_deref(), Some("r.example"));
        assert_eq!(
            param(h, "scope").as_deref(),
            Some("repository:a/b:pull,push")
        );
        assert_eq!(param(h, "nope"), None);
        let h = r#"bEaReR a="x\"y", b=z , c="1,2", REALM = "q""#;
        assert_eq!(param(h, "a").as_deref(), Some("x\"y"));
        assert_eq!(param(h, "b").as_deref(), Some("z"));
        assert_eq!(param(h, "c").as_deref(), Some("1,2"));
        // (a space before the value keeps its quotes; the last one wins)
        assert_eq!(param(h, "realm").as_deref(), Some("\"q\""));
        assert_eq!(param("Bearer a=1, a=2", "a").as_deref(), Some("2"));
        assert_eq!(param("Bearer a=\"open", "a").as_deref(), Some("open"));
        assert_eq!(param("Bearer a=\"x\\", "a").as_deref(), Some("x\\"));
        assert_eq!(param("Bearer junk, a=1", "a").as_deref(), Some("1"));
        assert_eq!(param("Bearer =1", "").as_deref(), Some("1"));
    }

    #[test]
    fn a_challenge_has_a_scheme() {
        let head = |h: &str| {
            let r = challenge_head(h.as_bytes());
            (r.scheme, h[r.start..r.end].to_string(), r.rest)
        };
        assert_eq!(head(" Basic realm=x ").0, Scheme::Basic);
        assert_eq!(head("BASIC").0, Scheme::Basic);
        assert_eq!(head("Bearer").0, Scheme::Bearer);
        assert_eq!(head("Negotiate"), (Scheme::Other, "Negotiate".into(), 9));
        assert_eq!(head("Bearer\trealm=x").0, Scheme::Other);
        assert_eq!(head("").0, Scheme::Other);
        assert_eq!(head("   ").2, 3);
    }

    /// The path of the next page, `Err` for a link that is the next page and
    /// is not usable, `None` for a header with no next page.
    fn next(link: &str, list: &str) -> Result<Option<String>, ()> {
        match next_page(link.as_bytes(), list.as_bytes()) {
            Next::End => Ok(None),
            Next::Page(a, b) => Ok(Some(link[a..b].to_string())),
            Next::Unusable => Err(()),
        }
    }

    #[test]
    fn the_next_page_is_one_of_the_same_registry() {
        let c = "/v2/_catalog";
        let page = |l: &str| next(l, c).unwrap().unwrap();
        assert_eq!(
            page(r#"</v2/_catalog?last=e2e%2Fx&n=100>; rel="next""#),
            "/v2/_catalog?last=e2e%2Fx&n=100"
        );
        assert_eq!(
            page(r#"<https://elsewhere/v2/_catalog?last=a>; rel="next""#),
            "/v2/_catalog?last=a"
        );
        assert_eq!(
            page(r#"<HTTP://u@h:5000/v2/_catalog?n=1>;rel=next"#),
            "/v2/_catalog?n=1"
        );
        // (the first part that is a next page, after one that is not)
        assert_eq!(
            page(r#"</v2/_catalog?last=a>; rel="prev", </v2/_catalog?last=b>; x=y; rel=next"#),
            "/v2/_catalog?last=b"
        );
    }

    #[test]
    fn a_header_with_no_next_page_ends_the_list() {
        let c = "/v2/_catalog";
        for end in [
            r#"</v2/_catalog?last=a>; rel="prev""#,
            r#"</v2/_catalog?last=a>"#,
            r#"</v2/_catalog?last=a>; rel="next-not""#,
            r#"</v2/_catalog?last=a>; rel="Next""#,
            "<",
            ";",
            "",
        ] {
            assert_eq!(next(end, c), Ok(None), "{end}");
        }
    }

    /// A link that says it is the next page and cannot be used is an error,
    /// not the end of the list.
    #[test]
    fn a_next_page_that_cannot_be_asked_is_refused() {
        let c = "/v2/_catalog";
        for other in [
            r#"<https://elsewhere/v2/x/tags/list?last=a>; rel="next""#,
            r#"</v2/x/tags/list?last=a>; rel="next""#,
            r#"</v2/_catalog>; rel="next""#,
            r#"</v2/_catalog?last=a#x>; rel="next""#,
            r#"</v2/_catalog?last=a b>; rel="next""#,
            r#"</v2/x/../_catalog?last=a>; rel="next""#,
            r#"https://h/v2/_catalog?last=a; rel="next""#,
            r#"<https://h>; rel="next""#,
            r#"<ftp://h/v2/_catalog?a>; rel="next""#,
            r#"<>; rel="next""#,
            r#"<; rel="next""#,
            // (the first next page decides: a later good one is not looked at)
            r#"</v2/x?a>; rel="next", </v2/_catalog?a>; rel="next""#,
        ] {
            assert_eq!(next(other, c), Err(()), "{other}");
        }
    }

    /// Every text of a small alphabet, up to a length: nothing panics and
    /// every place an answer gives is inside the text.
    #[test]
    fn no_text_makes_a_scan_panic() {
        let alphabet = b" ,;=\"\\<>?#/ahtprel:";
        let mut texts: Vec<Vec<u8>> = vec![vec![]];
        let mut from = 0;
        for _ in 0..4 {
            let to = texts.len();
            for t in from..to {
                for &c in alphabet {
                    let mut x = texts[t].clone();
                    x.push(c);
                    texts.push(x);
                }
            }
            from = to;
        }
        for t in &texts {
            let n = t.len();
            let h = challenge_head(t);
            assert!(h.start <= h.end && h.end <= h.rest.max(h.end) && h.rest <= n);
            for key in [&b"a"[..], b"", b"realm"] {
                let p = find_param(t, h.rest, key);
                if p.found {
                    assert!(p.start <= p.end && p.end <= n);
                    let mut out = Vec::new();
                    unquote(t, p.start, p.end, &mut out);
                    assert!(out.len() <= p.end - p.start);
                }
            }
            for list in [&b"/a"[..], b"a", b"", b"?"] {
                if let Next::Page(a, b) = next_page(t, list) {
                    assert!(a <= b && b <= n && t[a..b].starts_with(list));
                    assert!(!t[a..b].contains(&b'#') && !t[a..b].contains(&b' '));
                }
            }
        }
    }
}
