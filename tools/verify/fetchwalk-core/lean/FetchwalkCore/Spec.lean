-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of crates/fetchwalk-core, the decisions of the walk of a
-- staged fetch: which fetchers are asked, which file named by a fetcher is taken in (once), the
-- bytes counted for a file, what the end of a call to a fetcher means for the walk, how the walk of
-- a batch ends, which fetchers are told of a layer, and how the answers of the fetchers to a probe
-- are merged.  This file is what a reviewer reads, in words and in statements, with no proof; Lean
-- checks the rest (the other files of FetchwalkCore/; Theorems.lean ties each claim below to its
-- proof).
--
-- Why it is needed: the fetchers are processes of the engine's own list (the registry fetcher, the
-- peers, external sockets); they are not adversaries, but they fail, repeat themselves and report
-- what they moved as they go.  A file given twice to the pull, a file asked of a fetcher that
-- already failed, bytes counted twice, a pull that ends well with a file missing, or a layer that
-- gets two answers to a probe are bugs of the walk, which no test of a few fetchers rules out.  The
-- tests of the crate walk every small input; each claim below is for EVERY input.  A claim is worth
-- what its statement says, so each has a comment of what it does NOT say.
--
-- Words.  A batch is a list of files, each a place from 0; `handed` has a flag for each place: the
-- file was given to the pull.  `wanted` (`wanted handed`) is the places not handed, in order: a
-- call to a fetcher asks for those files, and what it says about an OBJECT is a place in that list.
-- `taking` has a flag for each place of the batch: the file is being taken in by the call.  `seen`
-- has, for each object of a call, the highest total of bytes the fetcher told of it.  A layer of a
-- probe is a number; `call` is the layers a call asks, and a reply names its layer by a place in `call`.
-- The shell is `crates/content/src/pull/staged_fetch` (`batch.rs`, `probe.rs`, `tell.rs`,
-- `fetcher.rs`): it makes the calls, hands the files over and keeps the counts in atomics; it asks
-- these functions what to do.
--
-- Total correctness: each claim says that the function RETURNS (no panic, no overflow, no endless
-- loop) and what its answer is.  What a function needs of its arguments (the lists agree in length,
-- each place of `wanted` is a place of `handed`) is a hypothesis of the claim, and the shell gives
-- it: `wanted` answers only places of `handed`.
--
-- Read before this file: the header of crates/fetchwalk-core/src/lib.rs and `fetch_batch` of
-- crates/content/src/pull/staged_fetch/batch.rs.
--
-- Index.  What each claim is about:
--
--   Claimed (for every input):
--     TheFetchersAsked        `asks`: a fetcher that did not fail, and the origin only if the walk
--                             asks it
--     TheFilesWanted          `wanted`: exactly the places not handed, in order
--     TheOffer                `offer`: an object outside the call, a file that is handed or taken
--                             already, a file to take in (and marked as taken)
--     AFileIsTakenOnce        after `offer` says `Take`, the same object is a `Skip`
--     TheCountOfAnObject      `count`: the bytes above the highest total told, none for an object
--                             outside the call; the highest total is kept
--     TheHighestIsCounted     for every sequence of totals told for an object (also falling
--                             ones), the bytes counted add up to the highest total
--     TheBytesLost            `lost`: the highest totals of the objects whose file is not handed
--                             (the sum does not wrap: it stops at the largest `u64`)
--     TheTripping             `tripped`: a busy fetcher is not tripped; every other fault trips it;
--                             a lost connection loses it; a refusal tells the layer again
--     TheEndOfACall           `after_call`: a fatal event ends the pull first, a lie ends it, a
--                             refusal of the origin ends it, any other fault goes on with the next
--     TheEndOfABatch          `finish`: whole exactly when every file is handed; else the first
--                             file not handed, with the cause the walk knows
--     TheFetchersTold         `tells`: missed, asked, and a binary table only to a fetcher that
--                             reads it
--     ThePlaceOfALayer        `place`: the first place of a layer in a list, none if it is not there
--     APutLayerIsThereOnce    `put`: the layer is in the list after it, once if it was once
--                             (the list of a probe has no layer twice)
--     TheReplyOfAProbe        `reply_place`: a reply outside the call is dropped, a second reply for
--                             a layer is dropped, the first names its layer
--     TheLayersWithout        `without`: the layers but that one, in order
--     TheLayersAsked          `asked`: all, but a layer with a binary table only to a fetcher that
--                             reads it
--     TheMergeOfAReply        `merge`: a table of contents is taken, a reason replaces what was
--                             heard unless the origin gave its own, which stays
--
--   Trusted (not checked here): Charon and Aeneas (the versions in ../../pins) and the models Aeneas
--   has of the library; Lean itself.
--
--   Not claimed (the biggest gap first):
--   - that the shell calls these functions as the claims need: that it asks `offer` for every
--     object of every event before it takes a file in, calls `wanted` before each call and `lost`
--     after it, hands a file over only when `offer` says `Take`, and keeps `handed`, `taking` and
--     `seen` in step with what it did (read and tested, not proved: the loop, the `JoinSet`, the
--     atomics and the awaits are the shell's);
--   - that a fetcher that is `tripped` is not asked again: that is the shell's flag (`Breaker`),
--     which `asks` reads; the claim is that `asks` says no to it;
--   - that the counters of bytes in the shell (atomics, saturating) hold the sums of the claims;
--   - how a `CallError` is read as a `Fault`, and an error as a `Said`, and which error text the
--     pull ends with (the fetcher is named by the shell);
--   - that the file a fetcher says it staged is the file (the shell checks it: `check_staged`),
--     and that taking in a file is idempotent in the sink;
--   - that a descriptor of a reply to a probe is used once (`take` of the shell, an `Option`), and
--     the reading of the table files;
--   - that the list of layers `call` has none twice (a layer twice in it is answered once, as the
--     claims say, whatever its reply) and that the order of the answers is any order in particular
--     (it is the order in which layers were first heard, a replacing reply stays in its place).
--
-- Notation (the logic symbols and `f x ⦃ r => P r ⦄` are in tools/verify/README.md), here the rest:
--   `l.val` is the list inside a slice or a `Vec`, `l.length` its length, `l[i]?` the element `i`
--   of a list if there is one; `x.val` is the number a machine integer holds; `Option.some x` is
--   Rust's `Some(x)`; `l.set i x` is the list `l` with the element `i` replaced by `x`;
--   `l.filter p` is the elements of `l` that satisfy `p`; `l.map f` applies `f` to each; `l ++ m` is
--   `l` and then `m`; `List.range n` is 0, 1, ..., n-1; `l.Nodup` says no element is twice;
--   `ok x` is the answer of a call that returned `x`; `(a, b)` is a pair, `p.1` and `p.2` its parts;
--   `Offer.Take i`, `Merge.Reason b`... are the choices of the Rust enums of the same name.
import Proved
import Extracted.Funs
open Aeneas Aeneas.Std Result velarx_fetchwalk_core
namespace FetchwalkCore

/-! ### Words -/

/-- The flag `i` of a list is set. -/
abbrev On (l : List Bool) (i : Nat) : Prop := l[i]? = some true

/-- The flag `i` of a list is there and not set. -/
abbrev Off (l : List Bool) (i : Nat) : Prop := l[i]? = some false

/-- The places of a batch whose file is not handed, in order: what the next fetcher is asked for. -/
def NotHanded (handed : List Bool) : List Nat :=
  (List.range handed.length).filter (fun i => decide (Off handed i))

/-- The highest of a total and the totals that follow. -/
def Highest (start : Nat) (told : List Std.U64) : Nat :=
  told.foldl (fun acc t => max acc t.val) start

/-- The count of a sequence of totals told for the object `j` of a call, the state `seen` being the
one the call is in: each total is given to `count`, which answers the bytes to count and the state
after; `Counting j seen told added seen'` says the sequence adds `added` bytes in all and leaves
`seen'`. -/
inductive Counting (j : Std.Usize) : Slice Std.U64 → List Std.U64 → Nat → Slice Std.U64 → Prop
  | nil {s : Slice Std.U64} : Counting j s [] 0 s
  | step {s s' s'' : Slice Std.U64} {t : Std.U64} {ts : List Std.U64} {n : Std.U64} {m : Nat} :
      count s j t = ok (n, s') → Counting j s' ts m s'' → Counting j s (t :: ts) (n.val + m) s''

/-- The bytes counted for the objects below `n` of a call whose file is not handed: the highest
total of each (`seen`), `wanted[j]` being the place of the file of the object `j`. -/
def LostBelow (seen : List Std.U64) (wanted : List Std.Usize) (handed : List Bool) : Nat → Nat
  | 0 => 0
  | n + 1 =>
    LostBelow seen wanted handed n +
      (match wanted[n]?, seen[n]? with
        | some i, some s => if handed[i.val]? = some true then 0 else s.val
        | _, _ => 0)

/-! ### The claims -/

/-- **Which fetchers are asked.**  `asks usable with_origin is_origin` returns; it says yes exactly
when the fetcher is usable (it did not fail in this walk) and it is not the origin that the walk is
told not to ask (`with_origin` false).

NOT said: that the shell gives `usable` false to a fetcher that tripped (`Breaker`). -/
def TheFetchersAsked : Prop :=
  ∀ (usable with_origin is_origin : Bool),
    asks usable with_origin is_origin ⦃ r =>
      (r = true ↔ usable = true ∧ ¬ (is_origin = true ∧ with_origin = false)) ⦄

/-- **Which files a call asks.**  `wanted handed` returns the places whose flag is not set, in
order (`NotHanded`): a file given is not asked of the next fetcher, every other is.

NOT said: that the shell stops when the list is empty (it does: `fetch_batch`). -/
def TheFilesWanted : Prop :=
  ∀ (handed : Slice Bool),
    wanted handed ⦃ r => r.val.map (fun i => i.val) = NotHanded handed.val ⦄

/-- **A file named by a fetcher.**  For `wanted` of places of `handed` and `taking`, and the object
`object` of an event, `offer` returns the offer and the new `taking`:
- an object that is not one of the call (`object ≥ wanted.length`) is `Outside`: the fetcher says
  what is not so; `taking` is as it was;
- the file of the object (`wanted[object] = i`) that is handed, or is being taken in already, is a
  `Skip`, and `taking` is as it was;
- any other is `Take i`, and `taking` has the flag `i` set, and no other change.

NOT said: what the shell does with `Take`. -/
def TheOffer : Prop :=
  ∀ (wanted : Slice Std.Usize) (handed taking : Slice Bool) (object : Std.Usize),
    (∀ i ∈ wanted.val, i.val < handed.length ∧ i.val < taking.length) →
    offer wanted handed taking object ⦃ r =>
      (wanted.length ≤ object.val → r.1 = Offer.Outside ∧ r.2 = taking) ∧
      (∀ i : Std.Usize, wanted.val[object.val]? = some i →
        (On handed.val i.val ∨ On taking.val i.val) → r.1 = Offer.Skip ∧ r.2 = taking) ∧
      (∀ i : Std.Usize, wanted.val[object.val]? = some i →
        ¬ On handed.val i.val → ¬ On taking.val i.val →
        r.1 = Offer.Take i ∧ r.2.val = taking.val.set i.val true) ⦄

/-- **A file is taken once.**  When `offer` says `Take i` for an object, the next `offer` of the
same object, with the `taking` it answered, is a `Skip` that changes nothing: a file named twice
(by two objects of one event, or by two events) is taken in once.

NOT said: that the file is taken in by the shell, only that it is not offered again. -/
def AFileIsTakenOnce : Prop :=
  ∀ (wanted : Slice Std.Usize) (handed taking taking' : Slice Bool) (object : Std.Usize)
    (i : Std.Usize),
    (∀ i ∈ wanted.val, i.val < handed.length ∧ i.val < taking.length) →
    offer wanted handed taking object = ok (Offer.Take i, taking') →
    offer wanted handed taking' object ⦃ r => r = (Offer.Skip, taking') ⦄

/-- **The bytes of an object.**  For `seen` and an object of the call (`object < seen.length`),
`count seen object so_far` returns the bytes to count and the new `seen`: the highest total told
is `max (seen[object]) so_far`, it is kept for the object, the bytes to count are what that is
above the highest total told before, and no other object changes.  For an object that is not one
of the call it counts none and changes nothing.

NOT said: that the shell adds the bytes to its counter, and that it is a total (the fetchers send
totals); the next claim says what follows for any sequence. -/
def TheCountOfAnObject : Prop :=
  ∀ (seen : Slice Std.U64) (object : Std.Usize) (so_far : Std.U64),
    count seen object so_far ⦃ r =>
      (seen.length ≤ object.val → r.1.val = 0 ∧ r.2 = seen) ∧
      (∀ before : Std.U64, seen.val[object.val]? = some before →
        r.2.val.map (fun x => x.val) =
          (seen.val.map (fun x => x.val)).set object.val (max before.val so_far.val) ∧
        r.1.val = max before.val so_far.val - before.val) ⦄

/-- **The highest total is counted.**  A fetcher tells totals of the bytes of an object as it goes;
a total may be lower than an earlier one (a range sent again).  For every sequence of totals
`told` given to `count` for an object of the call, in order (`Counting`), the bytes counted add up
to the highest of them above the total the object started with, and the highest is what is kept:
no byte is counted twice, whatever the order.  For an object that starts at 0 the bytes counted
are the highest total told.

NOT said: that a fetcher is right about what it moved. -/
def TheHighestIsCounted : Prop :=
  ∀ (seen seen' : Slice Std.U64) (j : Std.Usize) (told : List Std.U64) (added : Nat)
    (before : Std.U64),
    seen.val[j.val]? = some before → Counting j seen told added seen' →
    added = Highest before.val told - before.val ∧
    (∃ after : Std.U64, seen'.val[j.val]? = some after ∧ after.val = Highest before.val told) ∧
    seen'.length = seen.length

/-- **The bytes thrown away.**  When the file of an object is not handed (`LostBelow`), the bytes
counted for it are taken back from the fetcher that did not bring it: `lost seen wanted handed`
returns the highest totals (`seen`) of the objects whose file (`wanted[object]`) is not handed,
added, and stopping at the largest `u64` rather than wrapping.  For an object whose file is
handed nothing is taken back.

NOT said: that the counters of the shell are in step with `seen`. -/
def TheBytesLost : Prop :=
  ∀ (seen : Slice Std.U64) (wanted : Slice Std.Usize) (handed : Slice Bool),
    seen.length = wanted.length → (∀ i ∈ wanted.val, i.val < handed.length) →
    lost seen wanted handed ⦃ r =>
      r.val = min Std.U64.max (LostBelow seen.val wanted.val handed.val seen.length) ⦄

/-- **What a fault does to a fetcher.**  `tripped fault` returns: the fetcher is not asked again by
the walk (`trips`) for every fault but `Busy` (no connection for now is not a fetcher that failed);
its connection is lost (`loses`) exactly for `Io`; the layer is told to it again (`untells`)
exactly for `Refused`.

NOT said: how an error of a call is read as a fault. -/
def TheTripping : Prop :=
  ∀ (fault : Fault),
    tripped fault ⦃ t =>
      (t.trips = true ↔ fault ≠ Fault.Busy) ∧ (t.loses = true ↔ fault = Fault.Io) ∧
      (t.untells = true ↔ fault = Fault.Refused) ⦄

/-- **The end of a call.**  `after_call fatal ended is_origin` returns:
- when an event said the pull is to fail (`fatal`), `Fatal`, whatever else happened;
- else a call that ended `Failed` (the engine could not take in what was said) is `Failed`, and one
  that ended `Lied` (what the fetcher said is not so) is `Lied`: the pull fails, and no other
  fetcher is asked;
- else a refusal (`Fault.Refused`) of the origin is `Refused`: the walk ends with its error;
- every other fault, and a call that ended well, goes on with the next fetcher (`Next t`), with `t`
  what `tripped` says of the fault (a call that ended well trips and loses nothing).

NOT said: that the error says which fetcher lied (the shell names it). -/
def TheEndOfACall : Prop :=
  ∀ (fatal : Bool) (ended : Ended) (is_origin : Bool),
    after_call fatal ended is_origin ⦃ r =>
      (fatal = true → r = Outcome.Fatal) ∧
      (fatal = false → ended = Ended.Failed → r = Outcome.Failed) ∧
      (fatal = false → ended = Ended.Lied → r = Outcome.Lied) ∧
      (fatal = false → ended = Ended.Fine →
        ∃ t, r = Outcome.Next t ∧ t.trips = false ∧ t.loses = false ∧ t.untells = false) ∧
      (∀ f : Fault, fatal = false → ended = Ended.Fault f → f = Fault.Refused →
        is_origin = true → r = Outcome.Refused) ∧
      (∀ f : Fault, fatal = false → ended = Ended.Fault f → ¬ (f = Fault.Refused ∧ is_origin = true) →
        ∃ t, r = Outcome.Next t ∧ (t.trips = true ↔ f ≠ Fault.Busy) ∧
          (t.loses = true ↔ f = Fault.Io) ∧ (t.untells = true ↔ f = Fault.Refused)) ⦄

/-- The place `i` is the first one not handed. -/
def FirstNotHanded (handed : List Bool) (i : Nat) : Prop :=
  Off handed i ∧ ∀ k, k < i → On handed k

/-- **How a batch ends.**  `finish handed failed tripped` returns `Whole` exactly when every flag of
`handed` is set: the walk succeeds exactly when every file is given.  Otherwise it names the first
file not handed, as `Cause i` when a fetcher failed with a cause to report (`failed`), else as
`Unasked i` when some fetcher was not asked again (`tripped`), else as `Nobody i`: every fetcher
answered and none has the file.

NOT said: the text of those errors. -/
def TheEndOfABatch : Prop :=
  ∀ (handed : Slice Bool) (failed tripped : Bool),
    finish handed failed tripped ⦃ r =>
      (r = Finish.Whole ↔ ∀ i, i < handed.length → On handed.val i) ∧
      (∀ i : Std.Usize, r = Finish.Cause i ↔ FirstNotHanded handed.val i.val ∧ failed = true) ∧
      (∀ i : Std.Usize, r = Finish.Unasked i ↔
        FirstNotHanded handed.val i.val ∧ failed = false ∧ tripped = true) ∧
      (∀ i : Std.Usize, r = Finish.Nobody i ↔
        FirstNotHanded handed.val i.val ∧ failed = false ∧ tripped = false) ⦄

/-- **Which fetchers are told of a layer.**  `tells missed asked has_table reads_table` returns yes
exactly when the fetcher has not been told (`missed`), it is asked in the walk (`asked`), and, if the
layer has a binary table (`has_table`), it is a fetcher that reads one (`reads_table`).

NOT said: that the shell tells it (that is a call to the fetcher). -/
def TheFetchersTold : Prop :=
  ∀ (missed asked has_table reads_table : Bool),
    tells missed asked has_table reads_table ⦃ r =>
      (r = true ↔ missed = true ∧ asked = true ∧ (has_table = false ∨ reads_table = true)) ⦄

/-- **Where a layer is in a list.**  `place layers layer` returns `some p` exactly when `p` is the
first place of `layer` in `layers`, and none exactly when it is not in the list. -/
def ThePlaceOfALayer : Prop :=
  ∀ (layers : Slice Std.U32) (layer : Std.U32),
    place layers layer ⦃ r =>
      (∀ p : Std.Usize, r = some p ↔
        layers.val[p.val]? = some layer ∧ ∀ k, k < p.val → layers.val[k]? ≠ some layer) ∧
      (r = none ↔ layer ∉ layers.val) ⦄

/-- **A layer put in a list.**  `put layers layer` returns the place of the layer when it is in the
list (the list is as it was), and none when it is not (the layer is added at the end).  So the list
of a probe has each layer once: if it has no layer twice before, it has none after, and the layer
is in it.

A list of fewer than `usize::MAX` layers is a hypothesis (there is no such list in a process).

NOT said: that the shell keeps its answers in step with the list (an entry for each layer). -/
def APutLayerIsThereOnce : Prop :=
  ∀ (layers : alloc.vec.Vec Std.U32) (layer : Std.U32), layers.val.length < Std.Usize.max →
    put layers layer ⦃ r =>
      (∀ p : Std.Usize, r.1 = some p ↔
        layers.val[p.val]? = some layer ∧ ∀ k, k < p.val → layers.val[k]? ≠ some layer) ∧
      (r.1 = none ↔ layer ∉ layers.val) ∧
      (r.1 = none → r.2.val = layers.val ++ [layer]) ∧ (r.1 ≠ none → r.2 = layers) ∧
      (layers.val.Nodup → r.2.val.Nodup ∧ layer ∈ r.2.val) ⦄

/-- **A reply of a probe.**  A reply names its layer by a place in `call`, the layers the call asked
for.  `reply_place call seen reply` returns the layer of the reply, or none: none (and `seen` as it
was) for a place outside the call, and for a layer replied to already (`seen`); otherwise the layer
`call[reply]`, added to `seen`.  So a reply for a position outside the call is dropped and a layer is
answered once.

NOT said: the descriptors of the reply. -/
def TheReplyOfAProbe : Prop :=
  ∀ (call : Slice Std.U32) (seen : alloc.vec.Vec Std.U32) (reply : Std.U32),
    seen.val.length < Std.Usize.max →
    reply_place call seen reply ⦃ r =>
      (call.length ≤ reply.val → r.1 = none ∧ r.2 = seen) ∧
      (∀ layer : Std.U32, call.val[reply.val]? = some layer → layer ∈ seen.val →
        r.1 = none ∧ r.2 = seen) ∧
      (∀ layer : Std.U32, call.val[reply.val]? = some layer → layer ∉ seen.val →
        r.1 = some layer ∧ r.2.val = seen.val ++ [layer]) ⦄

/-- **The layers but one.**  `without layers layer` returns the layers of the list that are not
`layer`, in order. -/
def TheLayersWithout : Prop :=
  ∀ (layers : Slice Std.U32) (layer : Std.U32),
    without layers layer ⦃ r => r.val = layers.val.filter (fun l => decide (l ≠ layer)) ⦄

/-- The layer has a binary table. -/
abbrev Binary (has_table : List Bool) (layer : Std.U32) : Prop := On has_table layer.val

/-- **The layers a fetcher is asked in a probe.**  `asked layers has_table reads_table` returns the
layers, in order, that the fetcher is asked: every layer, but one with a binary table (`has_table`,
by layer number; a layer it has no flag for has none) only if the fetcher reads it.

NOT said: which layers have a binary table (the shell reads it from the blobs). -/
def TheLayersAsked : Prop :=
  ∀ (layers : Slice Std.U32) (has_table : Slice Bool) (reads_table : Bool),
    asked layers has_table reads_table ⦃ r =>
      r.val = layers.val.filter
        (fun l => decide (reads_table = true ∨ ¬ Binary has_table.val l)) ⦄

/-- **Merging a reply.**  `merge has_table told_by_origin is_origin` returns, for a reply for a
layer: a reply with a table of contents is `Table` (it is taken, and the layer is not asked of the
next fetcher); one with none is `Ignore` when the origin said earlier that it has none (its reason
stays), else `Reason is_origin` (it replaces what was heard, and `is_origin` says whether it is the
origin's, whose word then stays).

NOT said: that the shell replaces the entry as the answer says. -/
def TheMergeOfAReply : Prop :=
  ∀ (has_table told_by_origin is_origin : Bool),
    merge has_table told_by_origin is_origin ⦃ r =>
      (has_table = true → r = Merge.Table) ∧
      (has_table = false → told_by_origin = true → r = Merge.Ignore) ∧
      (has_table = false → told_by_origin = false → r = Merge.Reason is_origin) ⦄

end FetchwalkCore
