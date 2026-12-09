-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of crates/xchg-core, the judgement of the frames a confined
-- pull worker sends in one exchange, in words and in statements, with no proof.  The shell is
-- crates/registry-lib/src/net/pool (`Exchange::next`, `payload` and `Drop` in exchange.rs, the
-- operations in ops.rs, `answer_auth` in auth.rs): it reads the bytes of a frame, calls the
-- functions of the core with the numbers of its header and does what they say.  This file is what a
-- reviewer reads; Lean checks the rest (the proofs are in the other files of XchgCore/, and
-- Theorems.lean ties each claim below to its proof).
--
-- Why it is needed: the worker parses what a registry sends and is confined for that reason, so
-- the frames it sends are what a compromised worker controls.  The daemon trusts none of them: it
-- bounds the bytes a request may bring by what was asked, takes data only in the places asked,
-- and puts a worker back in the pool only when the request ended cleanly, because a frame left
-- in its socket would be taken for the answer to the NEXT request, from another registry or
-- another user of the daemon.  The tests of the crate and of the pool look at some frames; each
-- claim below is for EVERY input.
--
-- The claims about one frame say what its verdict is, in numbers (`len ≤ budget`, `at + len`)
-- and not as the code writes it.  The claims about a whole exchange are over `Reach`: every
-- exchange that the functions of the core let go on, whatever frames the worker sent, in the
-- list of the things the daemon accepted (`Event`), with nothing but the results of the Rust
-- functions in it.  What that list is, is said by definitions that are no code (`Orderly`,
-- `totalData`, `Tiles`, `Increasing`, `sumOf`).  A frame that is refused ends the exchange in the
-- shell (the worker is killed, not reused), so it adds no event; that a refusal changes nothing
-- is a claim of its own (`ARefusalChangesNothing`).
--
-- Total correctness: each claim about a function says that it RETURNS (no panic, no overflow, no
-- index out of a slice, every loop ends) and what its answer is.  There is no assumption except
-- where a claim has a premise (`Increasing chunks` for the chunks, which the shell sorts).
--
-- Index.  What each claim is about:
--
--   Claimed (each for every input; the function returns, and):
--
--   One frame (`admit`, `read_payload`)
--     DataIsTakenFromTheBudget      a data frame is accepted exactly when its payload is not
--                                   longer than the budget and the exchange is not waiting for a
--                                   payload or over; then the budget goes down by that length
--     OnlyAnEmptyReplyOrErrorEnds   a reply or an error is accepted exactly when it has no payload
--                                   and the exchange is not waiting for a payload or over; then
--                                   the exchange is clean
--     AuthRequestsChangeNothing     a question for an `Authorization` is accepted exactly with no
--                                   payload and in the same cases, and changes nothing
--     OnlyTheDaemonSendsRequests    a `Request` or an `AuthReply` of a worker is never accepted
--     NothingIsReadAfterTheEnd      once a payload waits (`NotRead`) or the exchange is over
--                                   (`Over`) every frame is refused, whatever it is
--     ARefusalChangesNothing        a refused frame leaves the state as it was
--     APayloadIsReadOnce            `read_payload` says whether one waited, and then none waits
--
--   A whole exchange (over `Reach`)
--     NoMoreIsAcceptedThanAsked     the bytes of the data frames accepted and the budget left
--                                   are the budget it began with: never more than was asked
--     TheFramesOfAnExchange         the accepted frames and payloads are in the order of
--                                   `Orderly`: a payload read at once after each data frame,
--                                   nothing after a reply or an error; the exchange is clean
--                                   exactly after a reply or an error, and waits for a payload
--                                   exactly after a data frame
--     EveryPayloadIsReadBeforeTheEnd (a corollary) a worker that is clean has all its payloads read
--
--   The stream of a blob, a layer or a url (`stream_next`, `stream_done`)
--     TheNextPieceOfAStream         a piece is the next exactly at tag 0 and at the offset after
--                                   the bytes so far, and the count does not wrap
--     AStreamIsWholeOrNotDone       the frames accepted tile 0 up to the bytes so far, in order,
--                                   whatever the worker sent; when the stream is done, they tile
--                                   the whole size
--
--   The answer of one frame (`one_frame`)
--     TheOneFrameAnswer             the first frame is at tag 0 and offset 0, never a second
--
--   Ranges (`ranges_budget`, `range_place`)
--     TheBudgetOfRanges             the bytes asked for are the sum of the lengths of the ranges
--                                   (at most `u64::MAX`; a range that ends before it starts is
--                                   empty)
--     TheRangesAreTheOnlyPlaces     a frame is inside exactly when its tag names a range and
--                                   the bytes lie between its start and its end, with no wrap
--     NoMoreThanTheRangesIsAccepted (a corollary) with that budget, no exchange accepts more
--                                   data than the sum of the lengths of the ranges
--
--   Chunks (`chunks_budget`, `chunk_slot`, `chunk_frame`)
--     TheBudgetOfChunks             the sum of the sizes of the chunks, at most `u64::MAX`
--     ASlotIsTheChunk               the binary search finds a chunk exactly when there is one
--                                   with that index (the chunks in increasing order of index)
--     AChunkIsTakenOnceAtItsSize    a frame is a chunk exactly when its tag is the index of a
--                                   chunk asked for, of that size, not seen; the chunk is then
--                                   seen, nothing else changes; a seen mark is never taken away
--     AChunkComesOnce               after a chunk, a frame of the same tag is never one again
--     NoMoreThanTheChunksIsAccepted (a corollary) as for the ranges
--
--   A push (`push_piece`)
--     ThePiecesOfAPush              a piece goes on exactly when it is not empty, at most the
--                                   largest piece, and ends at or before the size, with no wrap
--
--   What a worker may ask for (`is_pull`, `auth_verdict`)
--     OnlyPull                      the actions are `pull` exactly when the bytes are those four
--     TheAuthorizationAnswer        a question is answered exactly when its actions are `pull` and
--                                   its endpoint has a worker with credentials
--
--   Trusted (not checked here): Charon and Aeneas (the versions in ../../pins) and the models
--   Aeneas has of the library; Lean itself.
--
--   Not claimed (the biggest gap first):
--   - that the shell calls the core on every frame and does what it says: that it asks
--     `unreadable` before it reads a header, that it takes `tag`, `offset` and `len` from the
--     header, that its state changes only through `admit` and `read_payload` (a push too, which
--     calls `admit` on the answer it reads), that the `Drop` of `Exchange` puts a worker back in
--     the pool only when `clean` is true, that it answers an `AuthRequest` and reads on, and what
--     it does with the kind and the message of an error; these are read and tested, not proved;
--   - what a worker leaves in its socket after a clean end: the daemon read every byte of every
--     frame it accepted, but a worker that writes more after its reply gives the next request a
--     frame that request did not ask for; that next exchange judges it as any frame (it is
--     refused unless it is one that exchange accepts), nothing here says it cannot be one;
--   - that a payload is at most `max_frame` bytes (the header reader of http-core, which the
--     crate does not use); here a payload is only bounded by the budget;
--   - that a range is covered, or that a byte of it comes once: a worker may send part of a range
--     twice or in any order inside the range, the budget bounds the sum; the pieces are put
--     together by the `Assembler` of the content crate;
--   - that the shell sorts the chunks and drops those with the same index (`ASlotIsTheChunk` and
--     `AChunkIsTakenOnceAtItsSize` hold for `Increasing` chunks); the pool test
--     `test_chunks_of_any_order_and_an_inverted_range` checks it for one case;
--   - that the bytes of a worker are what the registry has (the callers check every digest);
--   - time, memory and the order of different exchanges.
--
-- Notation (the logic symbols and `f x ⦃ r => P r ⦄` are in tools/verify/README.md), here the rest:
--   `x.val` is the number a machine integer holds; `l[i]?` is the element `i` of the list `l` if
--   there is one; `l.map f` is the list of the `f` of the elements of `l`, `l.sum` their sum;
--   `l ++ m` is `l` and then `m`; `Kind.Data`, `Verdict.Reply`... are the choices of the Rust
--   enums of the same name; `{ s with pending := false }` is `s` with that one field changed;
--   `ok x` is the answer of a function that returned `x`; `(a, b)` is a pair, `p.1` and `p.2` its
--   parts.
import Proved
import Extracted.Funs
open Aeneas Aeneas.Std Result velarx_xchg_core
namespace XchgCore

/-! ### What the daemon accepted -/

/-- A thing of an exchange the daemon accepted: a data frame of `n` bytes of payload, the reading
of that payload, an empty reply, an empty error, a question for an `Authorization`. -/
inductive Event where
  | data (n : Nat)
  | payload
  | reply
  | error
  | auth

/-- The event of a frame of the worker of this kind and payload length, if it is a frame a worker
may send. -/
def eventOf : Kind → Std.Usize → Option Event
  | Kind.Data, n => some (Event.data n.val)
  | Kind.Reply, _ => some Event.reply
  | Kind.Error, _ => some Event.error
  | Kind.AuthRequest, _ => some Event.auth
  | _, _ => none

/-- The verdicts that let the exchange go on. -/
def Accepted (v : Verdict) : Prop :=
  v = Verdict.Data ∨ v = Verdict.Reply ∨ v = Verdict.Error ∨ v = Verdict.Auth

/-- `Reach b0 s evs`: an exchange with the budget `b0` can be in the state `s`, having accepted the
events `evs` in this order.  It begins with `State.new b0`; a frame the worker sends goes on when
`admit` accepts it; the payload of a data frame is read with `read_payload` (and a payload is
read only if one waits). -/
inductive Reach (b0 : Std.U64) : State → List Event → Prop
  | start {s : State} : State.new b0 = ok s → Reach b0 s []
  | frame {s s' : State} {evs : List Event} {k : Kind} {len : Std.Usize} {v : Verdict}
      {e : Event} :
      Reach b0 s evs → admit s k len = ok (s', v) → Accepted v → eventOf k len = some e →
      Reach b0 s' (evs ++ [e])
  | payload {s s' : State} {evs : List Event} :
      Reach b0 s evs → read_payload s = ok (s', true) → Reach b0 s' (evs ++ [Event.payload])

/-- The bytes of the data frames of `evs`. -/
def totalData : List Event → Nat
  | [] => 0
  | Event.data n :: rest => n + totalData rest
  | _ :: rest => totalData rest

/-- `Follows prev e`: `e` may come after the event `prev` (`none`: at the start).  A payload comes
only after a data frame and at once; a data frame, a reply, an error or a question come at the start,
after a question or after a payload, and never after a data frame (its payload is not read) or
after a reply or an error (the exchange is over). -/
def Follows (prev : Option Event) : Event → Prop
  | Event.payload => ∃ n, prev = some (Event.data n)
  | _ => prev = none ∨ prev = some Event.auth ∨ prev = some Event.payload

/-- `Orderly prev evs`: each event of `evs` may follow the one before it, the first one `prev`. -/
def Orderly : Option Event → List Event → Prop
  | _, [] => True
  | prev, e :: rest => Follows prev e ∧ Orderly (some e) rest

/-- An exchange is over after a reply or an error. -/
def Ends : Option Event → Prop
  | some Event.reply => True
  | some Event.error => True
  | _ => False

/-! ### The tiling of a stream -/

/-- `Tiles a frames b`: the frames, each a pair (offset, length), follow one another without a gap
or an overlap from the place `a` to the place `b`. -/
def Tiles : Nat → List (Nat × Nat) → Nat → Prop
  | a, [], b => a = b
  | a, (offset, len) :: rest, b => offset = a ∧ Tiles (a + len) rest b

/-- `Streams b0 s at frames`: a stream with the budget `b0` can be in the state `s`, after `at`
bytes, having taken the frames `frames` (offset and length each): every frame was accepted by `admit`
as data, was the next piece for `stream_next`, and its payload was read. -/
inductive Streams (b0 : Std.U64) : State → Std.U64 → List (Nat × Nat) → Prop
  | start {s : State} : State.new b0 = ok s → Streams b0 s 0#u64 []
  | piece {s s' s'' : State} {at' next : Std.U64} {frames : List (Nat × Nat)} {tag : Std.Usize}
      {offset : Std.U64} {len : Std.Usize} :
      Streams b0 s at' frames → admit s Kind.Data len = ok (s', Verdict.Data) →
      stream_next at' tag offset len = ok (some next) → read_payload s' = ok (s'', true) →
      Streams b0 s'' next (frames ++ [(offset.val, len.val)])

/-! ### Chunks and ranges -/

/-- The chunks are in increasing order of `idx`, no two with the same. -/
def Increasing (chunks : List Chunk) : Prop :=
  ∀ (i j : Nat) (ci cj : Chunk), i < j → chunks[i]? = some ci → chunks[j]? = some cj → ci.idx.val < cj.idx.val

/-- The sum of the lengths of the ranges (end minus start, 0 for a range that ends before it
starts). -/
def sumOfRanges (ranges : List (Std.U64 × Std.U64)) : Nat :=
  (ranges.map (fun r => r.2.val - r.1.val)).sum

/-- The sum of the sizes of the chunks. -/
def sumOfChunks (chunks : List Chunk) : Nat :=
  (chunks.map (fun c => c.size.val)).sum

/-! ### The claims -/

/-- **A data frame is taken from the budget.**  For a data frame of `len` bytes of payload,
`admit` returns, and it is accepted (`Verdict.Data`) exactly when no payload waits, the exchange
is not over, and `len ≤ budget`; then the state after has `len` less budget (`budget' + len =
budget`) and a payload waiting, and is not clean.

NOT said: that the shell reads `len` bytes after it (that is `payload`, tested). -/
def DataIsTakenFromTheBudget : Prop :=
  ∀ (s : State) (len : Std.Usize),
    admit s Kind.Data len ⦃ r =>
      (r.2 = Verdict.Data ↔ s.pending = false ∧ s.clean = false ∧ len.val ≤ s.budget.val) ∧
      (r.2 = Verdict.Data →
        r.1.budget.val + len.val = s.budget.val ∧ r.1.pending = true ∧ r.1.clean = false) ⦄

/-- **Only an empty reply or error ends a request.**  For a frame of kind reply (error), `admit`
returns, and it is accepted exactly when its payload is empty, no payload waits and the exchange is
not over; then the verdict is `Reply` (`Error`), the state after is clean, with the budget as it
was and no payload waiting.

This is the only way a state becomes clean (`TheFramesOfAnExchange`). -/
def OnlyAnEmptyReplyOrErrorEnds : Prop :=
  (∀ (s : State) (len : Std.Usize),
    admit s Kind.Reply len ⦃ r =>
      (r.2 = Verdict.Reply ↔ s.pending = false ∧ s.clean = false ∧ len.val = 0) ∧
      (r.2 = Verdict.Reply → r.1 = { s with pending := false, clean := true }) ⦄) ∧
  (∀ (s : State) (len : Std.Usize),
    admit s Kind.Error len ⦃ r =>
      (r.2 = Verdict.Error ↔ s.pending = false ∧ s.clean = false ∧ len.val = 0) ∧
      (r.2 = Verdict.Error → r.1 = { s with pending := false, clean := true }) ⦄)

/-- **A question for an `Authorization` changes nothing.**  `admit` of an `AuthRequest` returns, it
is accepted (`Verdict.Auth`) exactly when its payload is empty, no payload waits and the exchange
is not over, and the state after is the state before. -/
def AuthRequestsChangeNothing : Prop :=
  ∀ (s : State) (len : Std.Usize),
    admit s Kind.AuthRequest len ⦃ r =>
      (r.2 = Verdict.Auth ↔ s.pending = false ∧ s.clean = false ∧ len.val = 0) ∧ r.1 = s ⦄

/-- **Only the daemon sends requests.**  A frame of kind `Request` or `AuthReply` is never
accepted, in any state, with any payload. -/
def OnlyTheDaemonSendsRequests : Prop :=
  ∀ (s : State) (len : Std.Usize) (k : Kind), (k = Kind.Request ∨ k = Kind.AuthReply) →
    admit s k len ⦃ r => ¬ Accepted r.2 ⦄

/-- **Nothing is read after the end.**  In a state where a payload waits, every frame, of any kind
and payload, is refused with `NotRead`; in a state that is clean and has no payload waiting, with
`Over`; and `unreadable` (what the shell asks before it reads a header) says so: it answers one of
the two exactly in these states and nothing otherwise. -/
def NothingIsReadAfterTheEnd : Prop :=
  (∀ (s : State) (k : Kind) (len : Std.Usize), s.pending = true →
    admit s k len ⦃ r => r.2 = Verdict.NotRead ⦄) ∧
  (∀ (s : State) (k : Kind) (len : Std.Usize), s.pending = false → s.clean = true →
    admit s k len ⦃ r => r.2 = Verdict.Over ⦄) ∧
  (∀ (s : State), unreadable s ⦃ r =>
    (r = some Verdict.NotRead ↔ s.pending = true) ∧
    (r = some Verdict.Over ↔ s.pending = false ∧ s.clean = true) ∧
    (r = none ↔ s.pending = false ∧ s.clean = false) ⦄)

/-- **A refusal changes nothing.**  When `admit` does not accept a frame, the state it gives back
is the state it was given (so that a worker that sent a bad frame is not made clean by it). -/
def ARefusalChangesNothing : Prop :=
  ∀ (s : State) (k : Kind) (len : Std.Usize),
    admit s k len ⦃ r => ¬ Accepted r.2 → r.1 = s ⦄

/-- **A payload is read once.**  `read_payload` returns whether a payload waited, and no payload
waits after it; nothing else changes. -/
def APayloadIsReadOnce : Prop :=
  ∀ (s : State), read_payload s ⦃ r =>
    r.2 = s.pending ∧ r.1 = { s with pending := false } ⦄

/-- **No more is accepted than was asked.**  In every exchange that began with the budget `b0`,
the bytes of the data frames accepted and the budget that is left are `b0` together (so the bytes
accepted are at most `b0`, and the budget never goes below 0). -/
def NoMoreIsAcceptedThanAsked : Prop :=
  ∀ (b0 : Std.U64) (s : State) (evs : List Event),
    Reach b0 s evs → totalData evs + s.budget.val = b0.val

/-- **The frames of an exchange.**  In every exchange: the accepted events are `Orderly` (a payload
read at once after each data frame and only then; nothing after a reply or an error); the state is
clean exactly when the last event is a reply or an error, and a payload waits exactly when the last
event is a data frame.  So a worker is clean only after it ended its request with an empty reply or
error, and the daemon read every byte of every frame it accepted before.

NOT said: what the worker may still have written (`Not claimed`). -/
def TheFramesOfAnExchange : Prop :=
  ∀ (b0 : Std.U64) (s : State) (evs : List Event),
    Reach b0 s evs →
      Orderly none evs ∧
      (s.clean = true ↔ Ends evs.getLast?) ∧
      (s.pending = true ↔ ∃ n, evs.getLast? = some (Event.data n))

/-- **A worker that is clean has all its payloads read.**  In every exchange whose state is clean,
the events are some frames each followed by its payload, then one reply or error with nothing
after: no data frame is last or just before the end. -/
def EveryPayloadIsReadBeforeTheEnd : Prop :=
  ∀ (b0 : Std.U64) (s : State) (evs : List Event),
    Reach b0 s evs → s.clean = true →
      ∃ (before : List Event) (e : Event), evs = before ++ [e] ∧ (e = Event.reply ∨ e = Event.error) ∧
        ∀ n, before.getLast? ≠ some (Event.data n)

/-- **The next piece of a stream.**  `stream_next at tag offset len` returns; the answer is a place
`next` exactly when `tag = 0`, `offset = at` and `at + len ≤ u64::MAX`, and then `next = at + len`.

NOT said: that the worker's bytes are the blob's. -/
def TheNextPieceOfAStream : Prop :=
  (∀ (at' : Std.U64) (tag : Std.Usize) (offset : Std.U64) (len : Std.Usize),
    stream_next at' tag offset len ⦃ r =>
      (∀ next, r = some next → next.val = at'.val + len.val) ∧
      (r ≠ none ↔ tag.val = 0 ∧ offset = at' ∧ at'.val + len.val ≤ Std.U64.max) ⦄) ∧
  (∀ (at' size : Std.U64), stream_done at' size ⦃ r => r = true ↔ at'.val = size.val ⦄)

/-- **A stream is whole or not done.**  In every stream that began with the budget `b0`: the frames
accepted tile the places from 0 to the bytes so far (each starts where the one before ended), the
bytes so far and the budget left are `b0` together, and no payload waits.  So when `stream_done` is
true for a size, the frames tile exactly the places from 0 to that size, once each.

NOT said: that the size is what was asked (the shell asks with the size it passes). -/
def AStreamIsWholeOrNotDone : Prop :=
  ∀ (b0 : Std.U64) (s : State) (at' : Std.U64) (frames : List (Nat × Nat)),
    Streams b0 s at' frames →
      Tiles 0 frames at'.val ∧ at'.val + s.budget.val = b0.val ∧ s.pending = false ∧
      (∀ size : Std.U64, stream_done at' size = ok true → Tiles 0 frames size.val)

/-- **The one-frame answer.**  `one_frame have tag offset` is true exactly when no frame came yet
(`have = false`) and the frame is at tag 0, offset 0. -/
def TheOneFrameAnswer : Prop :=
  ∀ (have' : Bool) (tag : Std.Usize) (offset : Std.U64),
    one_frame have' tag offset ⦃ r => r = true ↔ have' = false ∧ tag.val = 0 ∧ offset.val = 0 ⦄

/-- **The budget of ranges.**  `ranges_budget` returns the sum of the lengths of the ranges, or
`u64::MAX` if that is more. -/
def TheBudgetOfRanges : Prop :=
  ∀ (ranges : Slice (Std.U64 × Std.U64)),
    ranges_budget ranges ⦃ r => r.val = min Std.U64.max (sumOfRanges ranges.val) ⦄

/-- **The ranges are the only places.**  `range_place ranges tag offset len` returns; it is `Inside`
exactly when the tag names a range (a place of the list) and `start ≤ offset` and
`offset + len ≤ end` for it, as numbers (no wrap); it is `NotAsked` exactly when the tag names no
range. -/
def TheRangesAreTheOnlyPlaces : Prop :=
  ∀ (ranges : Slice (Std.U64 × Std.U64)) (tag : Std.Usize) (offset : Std.U64) (len : Std.Usize),
    range_place ranges tag offset len ⦃ r =>
      (r = Place.Inside ↔ ∃ range, ranges.val[tag.val]? = some range ∧
        range.1.val ≤ offset.val ∧ offset.val + len.val ≤ range.2.val) ∧
      (r = Place.NotAsked ↔ ranges.val.length ≤ tag.val) ⦄

/-- **No more than the ranges is accepted.**  An exchange whose budget is that of the ranges
accepts at most the sum of their lengths. -/
def NoMoreThanTheRangesIsAccepted : Prop :=
  ∀ (ranges : Slice (Std.U64 × Std.U64)) (b0 : Std.U64) (s : State) (evs : List Event),
    ranges_budget ranges = ok b0 → Reach b0 s evs → totalData evs ≤ sumOfRanges ranges.val

/-- **The budget of chunks.**  `chunks_budget` returns the sum of the sizes of the chunks, or
`u64::MAX` if that is more. -/
def TheBudgetOfChunks : Prop :=
  ∀ (chunks : Slice Chunk),
    chunks_budget chunks ⦃ r => r.val = min Std.U64.max (sumOfChunks chunks.val) ⦄

/-- **A slot is the chunk.**  For chunks `Increasing`, `chunk_slot chunks idx` returns a place `p`
of the list with the chunk `idx` exactly when there is a chunk with that index, and `None`
otherwise. -/
def ASlotIsTheChunk : Prop :=
  ∀ (chunks : Slice Chunk) (idx : Std.Usize), Increasing chunks.val →
    chunk_slot chunks idx ⦃ r =>
      (∀ p, r = some p → ∃ (c : Chunk), chunks.val[p.val]? = some c ∧ c.idx = idx) ∧
      (r = none → ∀ (p : Nat) (c : Chunk), chunks.val[p]? = some c → c.idx ≠ idx) ⦄

/-- **A chunk is taken once at its size.**  For chunks `Increasing`, `chunk_frame chunks tag len`
returns the verdict and the chunks after it: `Got.Chunk` exactly when there is a chunk with the
index `tag`, of the size `len`, not seen yet; `Got.NotAsked` exactly when there is no chunk with
that index; `Got.Wrong` otherwise.  After a chunk, that chunk is marked seen and the rest is as it
was; after anything else nothing changed.  A `seen` is never taken away, and the indexes and sizes
are never changed. -/
def AChunkIsTakenOnceAtItsSize : Prop :=
  ∀ (chunks : Slice Chunk) (tag len : Std.Usize), Increasing chunks.val →
    chunk_frame chunks tag len ⦃ r =>
      (r.1 = Got.Chunk ↔ ∃ (p : Nat) (c : Chunk), chunks.val[p]? = some c ∧ c.idx = tag ∧ c.size.val = len.val ∧
        c.seen = false) ∧
      (r.1 = Got.NotAsked ↔ ∀ (p : Nat) (c : Chunk), chunks.val[p]? = some c → c.idx ≠ tag) ∧
      (r.1 = Got.Chunk → ∃ (p : Nat) (c : Chunk), chunks.val[p]? = some c ∧ c.idx = tag ∧
        r.2.val = chunks.val.set p { c with seen := true }) ∧
      (r.1 ≠ Got.Chunk → r.2.val = chunks.val) ⦄

/-- **A chunk comes once.**  After `chunk_frame` accepted a chunk (`Got.Chunk`), a frame of the same
tag, of any length, is never accepted as a chunk again. -/
def AChunkComesOnce : Prop :=
  ∀ (chunks : Slice Chunk) (tag len len' : Std.Usize), Increasing chunks.val →
    chunk_frame chunks tag len ⦃ r =>
      r.1 = Got.Chunk → chunk_frame r.2 tag len' ⦃ r' => r'.1 ≠ Got.Chunk ⦄ ⦄

/-- **No more than the chunks is accepted.**  An exchange whose budget is that of the chunks
accepts at most the sum of their sizes. -/
def NoMoreThanTheChunksIsAccepted : Prop :=
  ∀ (chunks : Slice Chunk) (b0 : Std.U64) (s : State) (evs : List Event),
    chunks_budget chunks = ok b0 → Reach b0 s evs → totalData evs ≤ sumOfChunks chunks.val

/-- **The pieces of a push.**  `push_piece at size len max_piece` returns a place `next` exactly
when `0 < len ≤ max_piece` and `at + len ≤ size` (as numbers, no wrap), and then
`next = at + len`, so more than `at` and at most `size`: the loop of the shell, which goes on while
`at < size`, ends, and ends at `size`. -/
def ThePiecesOfAPush : Prop :=
  ∀ (at' size : Std.U64) (len max_piece : Std.Usize),
    push_piece at' size len max_piece ⦃ r =>
      (∀ next, r = some next → next.val = at'.val + len.val ∧ at'.val < next.val ∧
        next.val ≤ size.val) ∧
      (r ≠ none ↔ 0 < len.val ∧ len.val ≤ max_piece.val ∧ at'.val + len.val ≤ size.val) ⦄

/-- **Only `pull`.**  `is_pull actions` is true exactly when the bytes of `actions` are `p u l l`. -/
def OnlyPull : Prop :=
  ∀ (actions : Slice Std.U8),
    is_pull actions ⦃ r => r = true ↔ actions.val.map (fun b => b.val) = [112, 117, 108, 108] ⦄

/-- **The authorization answer.**  `auth_verdict pull brokered` is `Ask` exactly when both are true,
`OnlyPulls` exactly when `pull` is false (whatever the endpoint is), `NotBrokered` exactly when
`pull` is true and `brokered` false. -/
def TheAuthorizationAnswer : Prop :=
  ∀ (pull brokered : Bool),
    auth_verdict pull brokered ⦃ r =>
      (r = Auth.Ask ↔ pull = true ∧ brokered = true) ∧
      (r = Auth.OnlyPulls ↔ pull = false) ∧
      (r = Auth.NotBrokered ↔ pull = true ∧ brokered = false) ⦄

end XchgCore
