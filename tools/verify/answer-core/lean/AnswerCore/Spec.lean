-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of crates/answer-core, how the engine accepts the mount a
-- storage driver answers and how the monitor takes the descriptors the engine passes it, in words
-- and in statements, with no proof.  This file is what a reviewer reads; Lean checks the rest (the
-- proofs are in the other files of AnswerCore/, and Theorems.lean ties each claim below to its
-- proof).
--
-- Why it is needed: a storage driver, which may be a program of its own, hands the engine a
-- detached mount and SAYS what enforces the fs-verity digests of its layers (and the digest it
-- measured on each), who put the container's ids on it, and whether it labelled it.  The engine
-- cannot see inside the mount, so these are the only things between a signed image and a mount
-- that runs unchecked: if the engine took a digest the manifest does not list, or "enforced" for
-- a mount with no server to check the files, or a number of measured layers other than the
-- number of layers, the guarantee would be empty.  The same goes for the descriptors: a plan
-- names its descriptors by a number, the mount's own, then its server's pidfd, then its lease,
-- and if two mounts shared one the monitor could attach a pidfd as a mount.  The unit tests of
-- the crate (src/walk.rs) check the rules on every small input; each claim below is the same
-- rule for EVERY input.  A proof is worth what its statement says, so each claim has a comment
-- of what it claims and of what it does NOT.
--
-- Words.  A DIGEST is a list of bytes.  A layer ACCEPTS a digest when it is in the layer's list
-- (the digests the manifest, checked, gives for it); the answer's MEASURED digests have one
-- entry for each layer, in the order of the layers, and are accepted POSITION BY POSITION when
-- there are as many as layers and the digest at each place is accepted by the layer at that
-- place (not by another).  A MOUNT has a width of descriptors: 1, plus 1 for a server's pidfd,
-- plus 1 for a lease; they are at the places INDEX, INDEX+1, ... in that order (the mount, the
-- server, the lease).  At most MAX places exist (a monitor gets that many descriptors).
--
-- Total correctness: each claim says that the function RETURNS (no panic, no overflow), and what
-- its answer is, for every input; in particular the places are numbers of 32 bits that may be
-- near the top of the range, and no sum wraps.
--
-- Both directions: "an answer with a wrong digest is refused" alone is satisfied by a function
-- that refuses everything, so the claims say when an answer is accepted EXACTLY.
--
-- Read before this file: the header of crates/answer-core/src/lib.rs, and root_fd.rs of
-- crates/core (what the engine asks of it) and monitor/image.rs of crates/runtime (what the
-- monitor asks).
--
-- Index.  What each claim is about, what is trusted and what is not claimed:
--
--   Claimed (each for every input):
--     VerityIsAcceptedExactly     an answer's digests are accepted exactly when the rules say
--     TheUnacceptedLayerIsTheFirst  a refusal for a digest names the first layer that has a wrong one
--     TheMappingIsAcceptedExactly the answer's id mapping and label are accepted exactly when the rules say
--     ThePlanMapsExactlyForMount  the plan the monitor reads has it map the ids exactly for `Mount`
--     ALabelIsMissingExactly      an image mount lacks its label exactly when one was asked and none is there
--     TheWayFollowsTheEnforcement the monitor's flags are `kernel_verity` for any enforcement and `on_open` for a server's
--     AMountWithNoServerIsRefused the monitor refuses exactly a server-checked mount with no server
--     FitsMeansBelowMax           a mount's descriptors are among the first MAX places exactly when the end is, with no wrap
--     PlacesAreExactlyThoseOfTheAnswer  the places `places` gives are the consecutive ones, each range below MAX; the refusal names the first that does not fit
--     PlacedRangesNeverOverlap    mounts that were placed one after the other share no descriptor
--     OverlapIsASharedDescriptor  two ranges `overlap` exactly when they have a place in common
--     NoClashMeansDisjoint        `first_clash` finds none exactly when no two mounts share a descriptor
--     AClashIsTheFirstOne         a clash names two mounts that share one, the later being the first that does
--     FollowersAreWhereTheEngineWritesThem  the pidfd and the lease are found after the mount's, in that order
--
--   Trusted: Charon and Aeneas (../../pins) and the models of the standard library Aeneas itself
--   has (the integer operations, `Vec` and slices); no model is written by hand.
--
--   Not claimed (the claims are about the decision as data): that the mount is what the driver
--   says (the monitor looks at the attached mount: `verity=require` is in its options); that a
--   digest the manifest accepts is the right one (the signature chain, policy-core); that the
--   engine passes the descriptors in the order mount, server, lease (a unit test of crates/core,
--   `the_pidfd_of_a_server_follows_the_mount`: the claims only fix the PLACES); that the number
--   `MAX` is the number the engine really passes (`MAX_ROOTFS_FDS`); the wording of the errors
--   (the engine and the monitor write them from the refusal); that a descriptor is open (the
--   monitor's `Held` says when it is not).
--
-- Notation:
--   - `f x ⦃ r => P r ⦄` reads: the Rust function `f`, given `x`, returns (it does not panic) and
--     its answer `r` satisfies `P r`.
--   - `l.val` is the list of a slice or of a `Vec`; `l[i]?` is "the element at the place i, if
--     there is one"; `.val` of a number is the natural number it holds.
--   - `∀ x, P` is "for every x, P"; `∃ x, P` is "there is an x such that P"; `∧` is "and", `∨` is
--     "or", `→` is "if ... then", `↔` is "exactly when", `¬` is "not", `x ∈ l` is "x is in the
--     list l".
import Extracted.Funs

open Aeneas Aeneas.Std Result velarx_answer_core

namespace AnswerCore

/-- A layer ACCEPTS a measured digest: it is one of the digests in its list. -/
def Accepts (accepted : List (alloc.vec.Vec Std.U8)) (digest : alloc.vec.Vec Std.U8) : Prop :=
  ∃ d ∈ accepted, d.val = digest.val

/-- The measured digests are accepted POSITION BY POSITION: there are as many as layers, and the
digest at each place is accepted by the layer at that place. -/
def Positions (accepted : List (alloc.vec.Vec (alloc.vec.Vec Std.U8)))
    (measured : List (alloc.vec.Vec Std.U8)) : Prop :=
  measured.length = accepted.length ∧
  ∀ (i : Nat) (a : alloc.vec.Vec (alloc.vec.Vec Std.U8)) (m : alloc.vec.Vec Std.U8),
    accepted[i]? = some a → measured[i]? = some m → Accepts a.val m

/-- **The digests of an answer are accepted exactly when the rules say.**  `check_verity` returns,
and its answer is `Ok` exactly when (1) a server or a lease comes with a mount descriptor, and
(2) if the digests were not asked to be enforced, the driver says nothing enforces them and
measured none, and (3) if they were, the driver says something does (`done` is not `None`), a
server serves the mount when that is what enforces them (`OnOpen`), and the measured digests are
accepted position by position (`Positions`).

Not said: that what the driver says is true (the monitor looks at the mount it attaches), or the
reason of a refusal (the next claim says which layer). -/
def VerityIsAcceptedExactly : Prop :=
  ∀ (enforce : Bool) (accepted : Slice (alloc.vec.Vec (alloc.vec.Vec Std.U8))) (done : Verity)
    (measured : Slice (alloc.vec.Vec Std.U8)) (fd server lease : Bool),
    check_verity enforce accepted done measured (fd, server, lease) ⦃ r =>
      r = core.result.Result.Ok () ↔
        (¬ ((server = true ∨ lease = true) ∧ fd = false)) ∧
        (enforce = false → done = Verity.None ∧ measured.val = []) ∧
        (enforce = true → done ≠ Verity.None ∧ (done = Verity.OnOpen → server = true) ∧
          Positions accepted.val measured.val) ⦄

/-- **A refusal for a digest names the first layer with a wrong one.**  `check_verity` returns, and
when its answer is `Unaccepted n`, there are a layer and a digest at the place `n`, the layer does
not accept the digest, and every place before `n` is accepted.

Not said: that a refusal for a digest is the one given when several things are wrong (the first
test that fails is the answer). -/
def TheUnacceptedLayerIsTheFirst : Prop :=
  ∀ (enforce : Bool) (accepted : Slice (alloc.vec.Vec (alloc.vec.Vec Std.U8))) (done : Verity)
    (measured : Slice (alloc.vec.Vec Std.U8)) (fd server lease : Bool),
    check_verity enforce accepted done measured (fd, server, lease) ⦃ r =>
      ∀ n, r = core.result.Result.Err (VerityRefused.Unaccepted n) →
        (∃ (a : alloc.vec.Vec (alloc.vec.Vec Std.U8)) (m : alloc.vec.Vec Std.U8),
          accepted.val[n.val]? = some a ∧ measured.val[n.val]? = some m ∧
          ¬ Accepts a.val m) ∧
        ∀ (k : Nat) (a : alloc.vec.Vec (alloc.vec.Vec Std.U8)) (m : alloc.vec.Vec Std.U8),
          k < n.val → accepted.val[k]? = some a → measured.val[k]? = some m → Accepts a.val m ⦄

/-- **The id mapping and the label of an answer are accepted exactly when the rules say.**
`check_idmap` returns, and its answer is `Ok` exactly when (1) a label that the driver says it put
was asked for, and (2) when the mapping is left to the monitor (`Mount`), the monitor was allowed to
put one and the plan says it does; when the driver did nothing (`None`), no mapping was asked and
the plan does not ask the monitor to map; when the driver mapped (`Applied`), a mapping was asked
and the plan does not ask the monitor to map as well.

Not said: that the driver did what it says (the files are the driver's). -/
def TheMappingIsAcceptedExactly : Prop :=
  ∀ (ask : AskedIds) (plan_maps : Bool) (idmap : Idmap) (labelled : Bool),
    check_idmap ask plan_maps idmap labelled ⦃ r =>
      r = core.result.Result.Ok () ↔
        (labelled = true → ask.label = true) ∧
        (idmap = Idmap.Mount → ask.idmap_mount = true ∧ plan_maps = true) ∧
        (idmap = Idmap.None → ask.mapped = false ∧ plan_maps = false) ∧
        (idmap = Idmap.Applied → ask.mapped = true ∧ plan_maps = false) ⦄

/-- **The plan the monitor reads has it map the ids exactly when the answer leaves it to it.**
`plan_idmap` returns, and answers true exactly for `Mount`, whatever flag the driver's own plan had. -/
def ThePlanMapsExactlyForMount : Prop :=
  ∀ idmap : Idmap, plan_idmap idmap ⦃ r => r = true ↔ idmap = Idmap.Mount ⦄

/-- **An image mount lacks its label exactly when one was asked and none is on it.**
`label_missing` returns, and answers true exactly then (the engine cannot label an image mount
itself, so a mount that lacks the label is refused). -/
def ALabelIsMissingExactly : Prop :=
  ∀ asked labelled : Bool,
    label_missing asked labelled ⦃ r => r = true ↔ asked = true ∧ labelled = false ⦄

/-- **The monitor's flags follow what enforces the digests.**  `way_of` returns, and `kernel_verity`
(the attached mount must carry `verity=require`) is true exactly when something enforces the
digests, and `on_open` (a server checks the files) exactly for `OnOpen`. -/
def TheWayFollowsTheEnforcement : Prop :=
  ∀ v : Verity,
    way_of v ⦃ w => (w.kernel_verity = true ↔ v ≠ Verity.None) ∧ (w.on_open = true ↔ v = Verity.OnOpen) ⦄

/-- **The monitor refuses exactly a mount checked by a server when there is no server.**
`server_missing` returns, and answers true exactly when the digests are checked on open and the
engine passed no server.  (This is the guard of `attach_held`: `on_open ⇒ server`.) -/
def AMountWithNoServerIsRefused : Prop :=
  ∀ on_open server : Bool,
    server_missing on_open server ⦃ r => r = true ↔ on_open = true ∧ server = false ⦄

/-- The width of a mount: its own descriptor, and one for a server and one for a lease. -/
def widthOf (server lease : Bool) : Nat :=
  1 + (if server then 1 else 0) + (if lease then 1 else 0)

/-- **A mount's descriptors are among the first MAX places exactly when the end is.**  `fits`
returns, whatever the index (also one near the top of 32 bits), and answers true exactly when
`index + width ≤ max`, the sum made without a wrap.

Not said: which of the descriptors is open. -/
def FitsMeansBelowMax : Prop :=
  ∀ (index : Std.U32) (server lease : Bool) (max : Std.U32),
    fits index server lease max ⦃ r => r = true ↔ index.val + widthOf server lease ≤ max.val ⦄

/-- The descriptors the first `j` mounts of `shapes` have together. -/
def before (shapes : List Shape) (j : Nat) : Nat :=
  ((shapes.take j).map (fun s => widthOf s.server s.lease)).sum

/-- A list of PLACES is what the mounts of an answer get: one place for each mount, and the mount
at the place `j` of the list is at `first` plus the descriptors of the `j` mounts before it, and its
range ends at or below `max`.  (`shapes` have what each mount has after its own descriptor.) -/
def Placed (max first : Nat) (shapes : List Shape) (v : List Std.U32) : Prop :=
  v.length = shapes.length ∧
  ∀ (j : Nat) (p : Std.U32), v[j]? = some p →
    p.val = first + before shapes j ∧ first + before shapes (j + 1) ≤ max

/-- The mount at the place `i` is the first that does not fit: the ones before it end at or below
`max` and the range of the mount `i` would end above it. -/
def Refused (max first : Nat) (shapes : List Shape) (i : Nat) : Prop :=
  i < shapes.length ∧ (∀ j, j < i → first + before shapes (j + 1) ≤ max) ∧
    ¬ first + before shapes (i + 1) ≤ max

/-- **The places of the mounts of an answer are the consecutive ones, and the refusal names the
first mount that does not fit.**  `places` returns, and its answer is either the list of places
(`Placed`: the first at `first`, each right after the one before, each range ending at or below
`max`), or the place `i` in the list of the first mount whose range would end above `max`
(`Refused`).

Not said: that two mounts share no descriptor (the next claim). -/
def PlacesAreExactlyThoseOfTheAnswer : Prop :=
  ∀ (first : Std.U32) (shapes : Slice Shape) (max : Std.U32),
    places first shapes max ⦃ r =>
      (∀ v, r = core.result.Result.Ok v → Placed max.val first.val shapes.val v.val) ∧
      (∀ i, r = core.result.Result.Err i → Refused max.val first.val shapes.val i.val) ⦄

/-- **Mounts placed one after the other share no descriptor.**  For every list of places that is
`Placed`, the range of the mount at a place ends at or before the start of every mount after it, and
every range is below `max`: no two ranges overlap, whatever the shapes.

Not said: anything about plans that were not placed by `places` (the monitor checks those:
`NoClashMeansDisjoint`). -/
def PlacedRangesNeverOverlap : Prop :=
  ∀ (max first : Nat) (shapes : List Shape) (ps : List Std.U32),
    Placed max first shapes ps →
      ∀ (i j : Nat) (s : Shape) (p q : Std.U32), i < j → shapes[i]? = some s →
        ps[i]? = some p → ps[j]? = some q →
        p.val + widthOf s.server s.lease ≤ q.val ∧ q.val < max

/-- Two mounts share a descriptor: there is a place in the ranges of both. -/
def Shares (a b : Range) : Prop :=
  ∃ p, a.index.val ≤ p ∧ p < a.index.val + widthOf a.server a.lease ∧
       b.index.val ≤ p ∧ p < b.index.val + widthOf b.server b.lease

/-- **`overlap` answers true exactly when two mounts share a descriptor.**  It returns, whatever the
indexes (the sums are made in 64 bits, with no wrap). -/
def OverlapIsASharedDescriptor : Prop :=
  ∀ a b : Range, overlap a b ⦃ r => r = true ↔ Shares a b ⦄

/-- **No clash means no two mounts share a descriptor.**  `first_clash` returns, and its answer is
`none` exactly when no mount of the list (the root's first) shares a descriptor with another.

Not said: which one it names (the next claim). -/
def NoClashMeansDisjoint : Prop :=
  ∀ ranges : Slice Range,
    first_clash ranges ⦃ r =>
      r = none ↔ ∀ (i j : Nat) (a b : Range), i < j → ranges.val[i]? = some a → ranges.val[j]? = some b →
        ¬ Shares a b ⦄

/-- **A clash names the first mount that shares a descriptor, and the first it shares one with.**
`first_clash` returns, and when its answer is a clash `c`, the mounts at `c.earlier` and `c.later`
(the first below the second, the second in the list) share a descriptor, no mount before `c.later`
shares one with any before it, and `c.earlier` is the first place that shares one with `c.later`. -/
def AClashIsTheFirstOne : Prop :=
  ∀ ranges : Slice Range,
    first_clash ranges ⦃ r =>
      ∀ c, r = some c →
        c.earlier.val < c.later.val ∧
        (∃ (a b : Range), ranges.val[c.earlier.val]? = some a ∧ ranges.val[c.later.val]? = some b ∧
          Shares a b) ∧
        (∀ (i j : Nat) (a b : Range), i < j → j < c.later.val → ranges.val[i]? = some a → ranges.val[j]? = some b →
          ¬ Shares a b) ∧
        (∀ (i : Nat) (a b : Range), i < c.earlier.val → ranges.val[i]? = some a → ranges.val[c.later.val]? = some b →
          ¬ Shares a b) ⦄

/-- **The monitor finds the server's pidfd and the lease where the engine puts them.**  `followers`
returns, whatever the index, and its answer is `none` exactly when the mount's descriptors do not
all fit (`FitsMeansBelowMax`); otherwise the server's pidfd is at `index + 1` if there is a server
(and nowhere if not), and the lease is right after the mount and the server, at `index + 1` or
`index + 2` (and nowhere if there is none): the order is the mount, the server, the lease, each
inside the mount's range.

Not said: that the engine passes the descriptors in that order (a unit test of crates/core). -/
def FollowersAreWhereTheEngineWritesThem : Prop :=
  ∀ (index : Std.U32) (server lease : Bool) (max : Std.U32),
    followers index server lease max ⦃ r =>
      (r = none ↔ ¬ index.val + widthOf server lease ≤ max.val) ∧
      ∀ f, r = some f →
        (f.server = none ∧ server = false ∨ ∃ p, f.server = some p ∧ server = true ∧ p.val = index.val + 1) ∧
        (f.lease = none ∧ lease = false ∨
          ∃ p, f.lease = some p ∧ lease = true ∧
            p.val = index.val + 1 + (if server then 1 else 0)) ⦄

end AnswerCore
