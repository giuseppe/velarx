-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of crates/broadcast-core, the arithmetic of the broadcasts
-- a p2p node takes, in words and in statements, with no proof.  This file is what a reviewer
-- reads; Lean checks the rest (the proofs are in the other files of BroadcastCore/, and
-- Theorems.lean ties each claim below to its proof).
--
-- Why it is needed: a node takes messages that members sign and that other peers relay, and
-- three numbers decide which it takes.  (1) A message is TIMELY when the time it says is not
-- more than `max_age` from the clock of the node.  (2) A message taken is REMEMBERED for as long
-- as it can still be timely, or it is taken twice.  (3) The RATE of an origin: a hostile member
-- must not be able to send more messages than its rate says, by any choice of the times of its
-- messages.  A proof is worth what its statement says, so each claim has a comment of what it
-- claims and of what it does NOT.
--
-- Words.  Times of the clock of a node that is real (wall) are whole milliseconds; times of the
-- clock that does not step (the one `Instant` reads) are whole nanoseconds.  A BUCKET holds what
-- an origin may still send, in units: a message is `MESSAGE` = 10^9 units and the bucket holds at
-- most `Cap rate` = `rate` messages; it fills by `rate` units for each nanosecond (so by `rate`
-- messages in a second) but by one second's worth at most for one call, which is as much as the
-- bucket holds.  `Holds` is what the bucket holds after some nanoseconds without a message.
--
-- Totality: each claim about a function says that it RETURNS (no panic, no overflow) and what its
-- answer is.  The one thing assumed is that a bucket was made by the crate: it holds no more
-- than `Cap rate` (`WellFormed`); `Bucket.new` and `spend` give only such buckets (claims below).
--
-- Both directions: "it never sends more than the rate" alone is satisfied by a bucket that
-- refuses everything.  So the claims say exactly when a message passes (`SpendIsExact`), that a
-- bucket idle for a second lets `rate` messages pass at once, and that forgetting a full bucket
-- changes no answer.
--
-- Index.  What each claim is about:
--
--   Claimed (each for every rate and every bucket made by the crate):
--
--   The rate of an origin
--     NewBucketIsFull                  a new bucket holds `rate` messages
--     SpendIsExact                     a message passes exactly when the bucket holds a message by
--                                      then; what is left is what it held, less one message
--     AfterASecondIdleTheRatePasses    a second without a message fills the bucket, so that `rate`
--                                      messages (no more) pass at once
--     ForgettingAFullBucketChangesNothing
--                                      a bucket that is full is dropped; a bucket made again
--                                      answers as the one that was dropped
--     NoMoreThanTheRateWhateverTheTimes
--                                      of the messages of one origin at any times (the shell
--                                      keeps the time of the last message that passed), those
--                                      that pass in a time T are at most `rate` + `rate` x T
--
--   When a message is taken and how long it is remembered
--     ATimelyMessageIsRememberedWhileItIsTimely
--                                      a message timely when it is taken and timely again is
--                                      still remembered, the memory not being over its size.
--                                      (`timely` is true exactly when the time is within `age`
--                                      of the clock, either side; `kept` exactly when the time
--                                      since the message was taken is at most twice `age` and one
--                                      second and the memory is not over its size: two lemmas,
--                                      in ClaimsOfRate.lean, that the claim is proved from)
--
--   Trusted: Charon and Aeneas (../../pins) and Lean; nothing else.  The functions of the
--   standard library the crate calls (`saturating_add`, `min`) are those Aeneas models.
--
--   Not claimed:
--   - the set and the queue of the messages remembered, and which of them go when the memory is
--     over its size (the shell keeps them: a scan of 65,536 identifiers per message is not a
--     thing to put in a core).  What the shell remembers is `MAX_SEEN` messages at most, the
--     oldest forgotten first, and a message that is forgotten while it is still timely can be
--     taken twice: a flood of more than `MAX_SEEN` messages within what is remembered does it
--     (see the comment of `MAX_SEEN` for how many origins that takes);
--   - a restart (the memory is empty after it), a clock that steps back, the signature of a
--     message and who is a member;
--   - the total rate of all the origins: each is held to its rate, and the origins are followed
--     up to `MAX_ORIGINS`; with a swarm key and no authority anybody makes new keys, so the
--     rate of an origin bounds nothing there;
--   - that the shell calls these functions with the times it reads (the nanoseconds since the
--     bucket was last written, the milliseconds of the clock) and keeps the bucket of a message
--     that was refused as it was.
--
-- Notation (the logic symbols and `f x ⦃ r => P r ⦄` are in tools/verify/README.md), here the rest:
--   - `x.val` is the number a machine integer `x` holds; `min a b` the lower of two numbers.
import Extracted.Funs

open Aeneas Aeneas.Std Result velarx_broadcast_core

namespace BroadcastCore

open Classical

noncomputable section

/-! ### The bucket -/

/-- The units of a message. -/
def Message : Nat := 1000000000

/-- What a bucket holds at most with `rate` messages a second: `rate` messages. -/
def Cap (rate : Std.U32) : Nat := rate.val * Message

/-- What a bucket that holds `level` units holds `elapsed` nanoseconds later, with no message
sent: it fills by `rate` units for each nanosecond, one second's worth at most, up to the cap. -/
def Holds (level : Nat) (rate : Std.U32) (elapsed : Nat) : Nat :=
  min (Cap rate) (level + min elapsed Message * rate.val)

/-- A bucket the crate made: it holds no more than the cap. -/
def WellFormed (b : Bucket) (rate : Std.U32) : Prop := b.level.val ≤ Cap rate

/-- The times of the messages of one origin (nanoseconds, not decreasing) are run through a
bucket as the shell does: the first time is when the bucket is made, and a message that passes
writes the bucket and its time; one that is refused changes nothing.  The answer is how many
passed.  `at` is the time of the last write. -/
def Passed (rate : Std.U32) : Bucket → Std.U64 → List Std.U64 → Nat → Result Nat
  | _, _, [], n => ok n
  | b, last, t :: ts, n => do
    let elapsed ← t - last
    let r ← spend b rate elapsed
    match r with
    | some b' => Passed rate b' t ts (n + 1)
    | none => Passed rate b last ts n

/-! ### The claims -/

/-- **A new bucket is full.**  An origin met for the first time may send `rate` messages at
once.  Rules out: a bucket that starts empty (the first messages of every origin refused) or
above the cap (more than `rate` at once).

Not said: when the shell makes a bucket (for an origin it does not follow yet). -/
def NewBucketIsFull : Prop :=
  ∀ (rate : Std.U32), Bucket.new rate ⦃ b => b.level.val = Cap rate ⦄

/-- **`spend` says exactly when a message passes.**  For a bucket that holds no more than the
cap, `spend` returns, and it answers nothing exactly when the bucket holds less than a message by
then (`Holds`); otherwise the bucket it answers holds what it held, less one message, which is
no more than the cap.  Rules out: a message refused that the rate allows (an honest origin
cut off), a message passed that it does not allow, and a bucket that grows past the cap.  The
sum cannot overflow: a `u64` holds twice the greatest cap.

Not said: what the shell does with the answer. -/
def SpendIsExact : Prop :=
  ∀ (b : Bucket) (rate : Std.U32) (elapsed : Std.U64), WellFormed b rate →
    spend b rate elapsed ⦃ r =>
      (r = none ↔ Holds b.level.val rate elapsed.val < Message) ∧
      ∀ b', r = some b' → b'.level.val + Message = Holds b.level.val rate elapsed.val ∧
        WellFormed b' rate ⦄

/-- **A second without a message fills the bucket.**  After a second or more, whatever the
bucket held, the message that passes leaves `rate` messages less one, so `rate` messages pass at
once and no more (the cap is `rate` messages).  Rules out: a bucket that fills too slowly (an
honest origin that was idle is still limited) or too fast (more than `rate` after a pause).

Not said: the messages that follow (the claim `SpendIsExact` gives each). -/
def AfterASecondIdleTheRatePasses : Prop :=
  ∀ (b : Bucket) (rate : Std.U32) (elapsed : Std.U64), WellFormed b rate →
    1 ≤ rate.val → Message ≤ elapsed.val →
    spend b rate elapsed ⦃ r => ∃ b', r = some b' ∧ b'.level.val = Cap rate - Message ⦄

/-- **Forgetting a full bucket changes no answer.**  When a bucket is full after `gap`
nanoseconds, `full` says so, and a message `more` nanoseconds after that is answered by the
bucket as it is answered by a bucket made new at that time.  Rules out: dropping a bucket that
is not full (an origin that is sending would get its allowance back by being forgotten).

Not said: when the shell drops buckets (to make room, for the origins it follows at most). -/
def ForgettingAFullBucketChangesNothing : Prop :=
  (∀ (b : Bucket) (rate : Std.U32) (gap : Std.U64), WellFormed b rate →
    full b rate gap ⦃ r => r = true ↔ Holds b.level.val rate gap.val = Cap rate ⦄) ∧
  (∀ (b : Bucket) (rate : Std.U32) (gap more total : Std.U64), WellFormed b rate →
    full b rate gap = ok true → gap + more = ok total →
    ∃ r, spend b rate total = ok r ∧ (do let n ← Bucket.new rate; spend n rate more) = ok r)

/-- **An origin sends no more than its rate, at any times.**  Of the messages of one origin at
any times that do not decrease, the first being when its bucket is made, those that pass are at
most `rate` and `rate` for each second that went by from the first to the last (the passed ones
times a message are at most the cap plus what filled).  Rules out: a pattern of times (bursts
across the edge of a second, many small gaps, a pause then a burst) that gets more through than
the rate.  A refused message is not written, so it does not give the origin any more.

Not said: that these are all the messages of the origin (another origin has its own bucket), and
the total of all the origins. -/
def NoMoreThanTheRateWhateverTheTimes : Prop :=
  ∀ (rate : Std.U32) (t0 : Std.U64) (ts : List Std.U64),
    (t0 :: ts).Pairwise (· ≤ ·) →
    (do let b ← Bucket.new rate; Passed rate b t0 ts 0) ⦃ n =>
      n * Message + rate.val * t0.val ≤
        Cap rate + rate.val * ((t0 :: ts).getLast (List.cons_ne_nil _ _)).val ⦄

/-! ### Timely, and remembered -/

/-- **A message that is timely when it is taken, and timely again, is still remembered.**  If
`timely` holds for the time a message says at the moment `t0` it is taken and at a later moment
`t1`, and the clock that does not step counted at most the milliseconds of the wall clock and one
more (it counts finer, and the wall clock drops the fraction), then `kept` holds, the memory
being of the size.  This is the bug of a message dated `age` ahead, taken at 0.0 ms and sent
again at twice `age` and 0.9 ms: accepted as exactly `age` old, and already forgotten.

Not said: that the clock that does not step runs no faster than the wall clock plus a
millisecond; a wall clock that steps forward or back makes `timely` mean something else. -/
def ATimelyMessageIsRememberedWhileItIsTimely : Prop :=
  ∀ (sent t0 t1 age elapsed : Std.U64) (len max : Std.Usize),
    timely sent t0 age = ok true → timely sent t1 age = ok true → t0.val ≤ t1.val →
    elapsed.val ≤ t1.val - t0.val + 1 → len.val ≤ max.val →
    kept elapsed age len max = ok true

end

end BroadcastCore
