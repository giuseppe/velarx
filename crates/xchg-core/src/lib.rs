// SPDX-License-Identifier: Apache-2.0
//! The frames a confined pull worker may send in one exchange, as the daemon
//! judges them.
//!
//! The worker parses what a registry sends and is confined for that reason:
//! its frames are what a compromised worker controls.  This crate holds the
//! decisions on them, as functions of integers and slices: how many bytes a
//! request may bring ([`admit`]), what the frames of each kind of request
//! must look like ([`stream_next`], [`range_place`], [`chunk_frame`],
//! [`one_frame`], [`push_piece`]), when a worker may serve the next request
//! (the `clean` flag of `State`) and what it may ask the daemon for ([`is_pull`],
//! [`auth_verdict`]) and which port it may be given on its word
//! ([`port_verdict`], not proved: five comparisons, tested for every case).
//!
//! Written to be translated (tools/verify): no iterator, no hash table.
//! What the functions answer, for every input, is proved in Lean
//! (tools/verify/xchg-core).

/// The kind of a frame, as the daemon reads it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Daemon to worker.
    Request,
    /// Worker to daemon: bytes.
    Data,
    /// Worker to daemon: the request is done.
    Reply,
    /// Worker to daemon: the request failed.
    Error,
    /// Worker to daemon: the question about an `Authorization`.
    AuthRequest,
    /// Daemon to worker: the answer to that question.
    AuthReply,
}

/// What the daemon knows of an exchange.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct State {
    /// How many bytes of data the worker may still send.
    pub budget: u64,
    /// A data frame was accepted and its payload is not read yet.
    pub pending: bool,
    /// The worker ended its request with a reply or an error and the daemon
    /// read all of every frame it accepted: the worker may serve another
    /// request.
    pub clean: bool,
}

impl State {
    /// The start of an exchange in which the worker may send `budget` bytes.
    pub fn new(budget: u64) -> State {
        State {
            budget,
            pending: false,
            clean: false,
        }
    }
}

/// What the daemon does with a frame.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// A data frame: its payload follows.
    Data,
    /// The request is done.
    Reply,
    /// The request failed.
    Error,
    /// The worker asks for an `Authorization`; it waits for the answer.
    Auth,
    /// Refused: the payload of the last data frame was not read.
    NotRead,
    /// Refused: the exchange is over.
    Over,
    /// Refused: an authorization request with a payload.
    AuthWithData,
    /// Refused: more data than was asked.
    TooMuch,
    /// Refused: a reply with a payload.
    ReplyWithData,
    /// Refused: an error with a payload.
    ErrorWithData,
    /// Refused: a frame only the daemon sends.
    Request,
}

impl Verdict {
    /// Whether the frame is refused (the exchange fails).
    pub fn refused(self) -> bool {
        !matches!(
            self,
            Verdict::Data | Verdict::Reply | Verdict::Error | Verdict::Auth
        )
    }
}

/// Why a header may not be read, if it may not: the payload of the last
/// data frame was not read (the next bytes are its payload, not a header),
/// or the exchange is over (the worker waits for its next request).
pub fn unreadable(s: State) -> Option<Verdict> {
    if s.pending {
        Some(Verdict::NotRead)
    } else if s.clean {
        Some(Verdict::Over)
    } else {
        None
    }
}

/// What the daemon does with a frame of `kind` that has `payload_len` bytes
/// of payload, and the state after it.  A refused frame changes nothing.
pub fn admit(s: State, kind: Kind, payload_len: usize) -> (State, Verdict) {
    if let Some(why) = unreadable(s) {
        return (s, why);
    }
    match kind {
        Kind::Data => {
            let len = payload_len as u64;
            if len > s.budget {
                return (s, Verdict::TooMuch);
            }
            let next = State {
                budget: s.budget - len,
                pending: true,
                clean: false,
            };
            (next, Verdict::Data)
        }
        Kind::Reply => {
            if payload_len != 0 {
                return (s, Verdict::ReplyWithData);
            }
            let next = State {
                budget: s.budget,
                pending: false,
                clean: true,
            };
            (next, Verdict::Reply)
        }
        Kind::Error => {
            if payload_len != 0 {
                return (s, Verdict::ErrorWithData);
            }
            let next = State {
                budget: s.budget,
                pending: false,
                clean: true,
            };
            (next, Verdict::Error)
        }
        Kind::AuthRequest => {
            if payload_len != 0 {
                return (s, Verdict::AuthWithData);
            }
            (s, Verdict::Auth)
        }
        Kind::Request | Kind::AuthReply => (s, Verdict::Request),
    }
}

/// The payload of the data frame announced is being read: whether there was
/// one, and the state after it (one payload for each data frame).
pub fn read_payload(s: State) -> (State, bool) {
    let next = State {
        budget: s.budget,
        pending: false,
        clean: s.clean,
    };
    (next, s.pending)
}

/// The data frame of a stream in order (a blob, a url, a layer) that comes
/// after `at` bytes: where `at` is after it, or `None` when it is not the
/// next piece (tag 0, at the offset `at`) or the count would wrap.
pub fn stream_next(at: u64, tag: usize, offset: u64, len: usize) -> Option<u64> {
    if tag != 0 || offset != at {
        return None;
    }
    at.checked_add(len as u64)
}

/// Whether a stream of `size` bytes is whole after `at` bytes.
pub fn stream_done(at: u64, size: u64) -> bool {
    at == size
}

/// Whether the answer that has no tag or offset of its own (a manifest, a
/// listing, a search) comes in one frame: `have` says one was accepted.
pub fn one_frame(have: bool, tag: usize, offset: u64) -> bool {
    !have && tag == 0 && offset == 0
}

/// How many bytes the ranges ask for: the sum of their lengths (a range
/// that ends before it starts is empty), at most `u64::MAX`.
pub fn ranges_budget(ranges: &[(u64, u64)]) -> u64 {
    let mut total = 0u64;
    let mut i = 0;
    while i < ranges.len() {
        total = total.saturating_add(ranges[i].1.saturating_sub(ranges[i].0));
        i += 1;
    }
    total
}

/// Where a data frame of a request of ranges is.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// Inside the range its tag names.
    Inside,
    /// The tag names no range.
    NotAsked,
    /// The tag names a range, and the frame is not inside it.
    Outside,
}

/// Whether the data frame with this `tag`, `offset` and `len` lies inside
/// the range of `ranges` (start, end) the tag names.
pub fn range_place(ranges: &[(u64, u64)], tag: usize, offset: u64, len: usize) -> Place {
    if tag >= ranges.len() {
        return Place::NotAsked;
    }
    let (start, end) = ranges[tag];
    match offset.checked_add(len as u64) {
        Some(last) if offset >= start && last <= end => Place::Inside,
        _ => Place::Outside,
    }
}

/// A chunk a request asks for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Chunk {
    /// The tag of its frame.
    pub idx: usize,
    /// How many bytes it has.
    pub size: u64,
    /// Its frame came.
    pub seen: bool,
}

/// How many bytes the chunks have together, at most `u64::MAX`.
pub fn chunks_budget(chunks: &[Chunk]) -> u64 {
    let mut total = 0u64;
    let mut i = 0;
    while i < chunks.len() {
        total = total.saturating_add(chunks[i].size);
        i += 1;
    }
    total
}

/// The place of the chunk `idx` in `chunks`, which are in increasing order
/// of `idx` with no two alike (the caller sorts them).
pub fn chunk_slot(chunks: &[Chunk], idx: usize) -> Option<usize> {
    let mut low = 0;
    let mut high = chunks.len();
    while low < high {
        let mid = low + (high - low) / 2;
        let at = chunks[mid].idx;
        if at == idx {
            return Some(mid);
        }
        if at < idx {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    None
}

/// What a data frame of a request of chunks is.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Got {
    /// The chunk asked for, once, at its size.
    Chunk,
    /// The tag is no chunk asked for.
    NotAsked,
    /// A chunk asked for, of another size or for the second time.
    Wrong,
}

/// Judges a data frame with this `tag` and `len` of a request of `chunks`
/// (as for [`chunk_slot`]); the chunk it is for is marked seen.
pub fn chunk_frame(chunks: &mut [Chunk], tag: usize, len: usize) -> Got {
    let Some(slot) = chunk_slot(chunks, tag) else {
        return Got::NotAsked;
    };
    if len as u64 != chunks[slot].size || chunks[slot].seen {
        return Got::Wrong;
    }
    chunks[slot].seen = true;
    Got::Chunk
}

/// The next piece of `len` bytes of the data a push sends, after `at` of
/// `size` bytes: where `at` is after it, or `None` when it is empty, longer
/// than `max_piece`, or goes past `size`.
pub fn push_piece(at: u64, size: u64, len: usize, max_piece: usize) -> Option<u64> {
    if len == 0 || len > max_piece {
        return None;
    }
    match at.checked_add(len as u64) {
        Some(next) if next <= size => Some(next),
        _ => None,
    }
}

/// Whether the `actions` of an authorization request are exactly `pull`.
pub fn is_pull(actions: &[u8]) -> bool {
    actions.len() == 4
        && actions[0] == b'p'
        && actions[1] == b'u'
        && actions[2] == b'l'
        && actions[3] == b'l'
}

/// The answer to an authorization request of a worker.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Auth {
    /// Ask the worker that has the credentials.
    Ask,
    /// Only pulls are brokered.
    OnlyPulls,
    /// The endpoint is not one whose credentials the daemon brokers.
    NotBrokered,
}

/// Whether the authorization a worker asks for is answered: `pull` is
/// whether its actions are exactly `pull`, `brokered` whether the endpoint
/// it names is one that has a worker with credentials.
pub fn auth_verdict(pull: bool, brokered: bool) -> Auth {
    if !pull {
        Auth::OnlyPulls
    } else if !brokered {
        Auth::NotBrokered
    } else {
        Auth::Ask
    }
}

/// The lowest port a registry may send a worker to, besides those the
/// worker was started for.
pub const FIRST_PORT_ON_REQUEST: u16 = 1024;

/// Whether a registry may send a worker to `port`.
pub fn port_on_request(port: u16) -> bool {
    port >= FIRST_PORT_ON_REQUEST
}

/// What is done with a port a worker was refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Port {
    /// A new worker is started that may connect to it.
    Open,
    /// The pool has it by now (another worker asked first): the request is
    /// sent to a new worker, nothing is opened.
    Again,
    /// The refusal stands.
    Refused,
}

/// The answer to a worker that was refused `port` (its own confinement).
/// `had`: the worker was started with it, so something else refused;
/// `open`: the pool has it by now; `opened`: how many ports the pool opened
/// on request; `endpoints`: how many endpoints the pool has.  Two ports for
/// each endpoint (a token service and a blob store): that ends a registry
/// that sends the client to a new port each time.
pub fn port_verdict(port: u16, had: bool, open: bool, opened: usize, endpoints: usize) -> Port {
    // (`opened >= 2 * endpoints`, without a product that could overflow)
    let endpoints = if endpoints == 0 { 1 } else { endpoints };
    if had {
        Port::Refused
    } else if open {
        Port::Again
    } else if !port_on_request(port) || opened / 2 >= endpoints {
        Port::Refused
    } else {
        Port::Open
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunks(of: &[(usize, u64)]) -> Vec<Chunk> {
        of.iter()
            .map(|&(idx, size)| Chunk {
                idx,
                size,
                seen: false,
            })
            .collect()
    }

    #[test]
    fn data_is_taken_from_the_budget_and_its_payload_is_read_once() {
        let (s, v) = admit(State::new(10), Kind::Data, 4);
        assert!(v == Verdict::Data && s.budget == 6 && s.pending && !s.clean);
        // the payload is not read: nothing else is accepted
        for kind in [Kind::Data, Kind::Reply, Kind::Error, Kind::AuthRequest] {
            let (t, v) = admit(s, kind, 0);
            assert!(v == Verdict::NotRead && t == s);
        }
        let (s, read) = read_payload(s);
        assert!(read && !s.pending);
        assert!(!read_payload(s).1);
        let (_, v) = admit(s, Kind::Data, 7);
        assert!(v == Verdict::TooMuch);
        let (s, v) = admit(s, Kind::Data, 6);
        assert!(v == Verdict::Data && s.budget == 0);
    }

    #[test]
    fn a_worker_is_clean_only_after_a_reply_or_an_error_without_payload() {
        for kind in [Kind::Reply, Kind::Error] {
            let (s, v) = admit(State::new(0), kind, 0);
            assert!(!v.refused() && s.clean);
            // nothing is read after it
            let (t, v) = admit(s, Kind::Data, 0);
            assert!(v == Verdict::Over && t == s);
            let (_, v) = admit(State::new(0), kind, 1);
            assert!(v.refused());
        }
        let (s, v) = admit(State::new(5), Kind::AuthRequest, 0);
        assert!(v == Verdict::Auth && s == State::new(5));
        let (_, v) = admit(State::new(5), Kind::AuthRequest, 1);
        assert!(v == Verdict::AuthWithData);
        for kind in [Kind::Request, Kind::AuthReply] {
            assert!(admit(State::new(5), kind, 0).1 == Verdict::Request);
        }
    }

    #[test]
    fn a_stream_is_in_order_and_does_not_wrap() {
        assert_eq!(stream_next(0, 0, 0, 5), Some(5));
        assert_eq!(stream_next(5, 0, 5, 5), Some(10));
        assert_eq!(stream_next(5, 0, 0, 5), None);
        assert_eq!(stream_next(5, 1, 5, 5), None);
        assert_eq!(stream_next(u64::MAX, 0, u64::MAX, 1), None);
        assert!(stream_done(7, 7) && !stream_done(6, 7));
    }

    #[test]
    fn the_ranges_asked_are_the_only_places() {
        let r = [(100, 110), (200, 200), (50, 40)];
        assert_eq!(ranges_budget(&r), 10);
        assert_eq!(ranges_budget(&[(0, u64::MAX), (0, 5)]), u64::MAX);
        assert!(range_place(&r, 0, 100, 10) == Place::Inside);
        assert!(range_place(&r, 0, 105, 5) == Place::Inside);
        assert!(range_place(&r, 0, 99, 2) == Place::Outside);
        assert!(range_place(&r, 0, 105, 6) == Place::Outside);
        assert!(range_place(&r, 0, u64::MAX, 2) == Place::Outside);
        assert!(range_place(&r, 1, 200, 0) == Place::Inside);
        assert!(range_place(&r, 2, 45, 0) == Place::Outside);
        assert!(range_place(&r, 3, 0, 0) == Place::NotAsked);
    }

    #[test]
    fn a_chunk_comes_once_at_its_size() {
        let mut c = chunks(&[(1, 4), (3, 6), (8, 2), (20, 9)]);
        assert_eq!(chunks_budget(&c), 21);
        for idx in 0..30 {
            assert_eq!(chunk_slot(&c, idx).is_some(), [1, 3, 8, 20].contains(&idx));
        }
        assert!(chunk_frame(&mut c, 3, 5) == Got::Wrong);
        assert!(chunk_frame(&mut c, 3, 6) == Got::Chunk);
        assert!(chunk_frame(&mut c, 3, 6) == Got::Wrong);
        assert!(chunk_frame(&mut c, 4, 6) == Got::NotAsked);
        assert!(c[1].seen && !c[0].seen && !c[2].seen && !c[3].seen);
        assert!(chunk_frame(&mut [], 0, 0) == Got::NotAsked);
    }

    #[test]
    fn a_push_ends_at_its_size() {
        assert_eq!(push_piece(0, 10, 4, 8), Some(4));
        assert_eq!(push_piece(4, 10, 6, 8), Some(10));
        assert_eq!(push_piece(4, 10, 7, 8), None);
        assert_eq!(push_piece(0, 10, 9, 8), None);
        assert_eq!(push_piece(0, 10, 0, 8), None);
        assert_eq!(push_piece(u64::MAX, u64::MAX, 1, 8), None);
    }

    #[test]
    fn only_pulls_of_a_brokered_endpoint_are_answered() {
        assert!(is_pull(b"pull"));
        for other in [&b""[..], b"push", b"pull,push", b"pul", b"Pull", b"pull\0"] {
            assert!(!is_pull(other));
        }
        assert!(auth_verdict(true, true) == Auth::Ask);
        assert!(auth_verdict(false, true) == Auth::OnlyPulls);
        assert!(auth_verdict(false, false) == Auth::OnlyPulls);
        assert!(auth_verdict(true, false) == Auth::NotBrokered);
    }

    #[test]
    fn a_port_is_opened_on_request_from_1024_on_two_for_each_endpoint() {
        for port in [0u16, 22, 80, 443, 1023] {
            assert!(!port_on_request(port));
        }
        for port in [1024u16, 5001, 9000, 65535] {
            assert!(port_on_request(port));
        }
        for port in [0u16, 22, 80, 443, 1023, 1024, 9000, 65535] {
            for (had, open) in [(false, false), (true, false), (false, true), (true, true)] {
                for (opened, endpoints) in [(0, 0), (1, 0), (2, 0), (1, 1), (2, 1), (3, 2), (4, 2)]
                {
                    let want = if had {
                        Port::Refused
                    } else if open {
                        Port::Again
                    } else if port < 1024 || opened >= 2 * endpoints.max(1) {
                        Port::Refused
                    } else {
                        Port::Open
                    };
                    assert_eq!(port_verdict(port, had, open, opened, endpoints), want);
                }
            }
        }
        // (a count that cannot overflow)
        let big = usize::MAX;
        assert_eq!(port_verdict(9000, false, false, big - 1, big), Port::Open);
        assert_eq!(port_verdict(9000, false, false, big, big), Port::Open);
        assert_eq!(port_verdict(9000, false, false, big, 1), Port::Refused);
    }

    #[test]
    fn an_answer_has_one_frame_at_the_start() {
        assert!(one_frame(false, 0, 0));
        assert!(!one_frame(true, 0, 0) && !one_frame(false, 1, 0) && !one_frame(false, 0, 1));
    }
}
