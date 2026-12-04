-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of crates/mount-core, the decisions of the engine when it
-- stacks the layers a storage driver answers into the overlay of a container's root file system
-- or of an image mount (`decide`), in words and in statements, with no proof.  This file is what a
-- reviewer reads; Lean checks the rest (the proofs are in the other files of MountCore/, and
-- Theorems.lean ties each claim below to its proof).
--
-- Why it is needed: a storage driver, which may be a program of its own that the engine talks to
-- over a socket, hands the engine detached mounts and says, for each layer, in which directory of
-- its mount the layer is, whether the files show the container's ids, and whether it measured the
-- fs-verity digests.  The engine builds the overlay from that.  If the engine took a directory
-- like `../../etc` as it is, a directory of the host would be a layer of the container's root; if
-- it put the id mapping on the overlay as well as on the layers the ids would be mapped twice; if
-- it said the digests are enforced without the overlay requiring them, the signed image would
-- run unchecked.  The unit tests of the crate (src/walk.rs) check the rules on every directory of
-- a small alphabet and every small stack; each claim below is the same rule for EVERY directory
-- (any length, any bytes) and every list of layers.  A proof is worth what its statement says, so
-- each claim has a comment of what it claims and of what it does NOT.
--
-- Words.  A LAYER has a flag `mapped` and a directory, `sub`, which is a list of bytes: the path of
-- the layer inside its mount, with `/` between components.  A NAME is a component that is
-- not empty, has no `/` and is not `..`.  A path is BENEATH its mount when it is empty (the mount
-- itself) or is names joined by single slashes: so it is not absolute, has no `..`, no `//` and no
-- slash at the end.  The LOWERS are the layers of the image, the top one first; the DATAS are its
-- data-only layers.
--
-- Total correctness: each claim says that `decide` RETURNS (no panic, no overflow), and what its
-- answer is, for every list of layers.
--
-- Both directions: "no layer leaves its mount" alone is satisfied by a `decide` that refuses
-- everything, and "the digests are enforced when measured" by one that always enforces.  So the
-- claims say when the answer is a refusal exactly, and what each part of the decision is exactly.
--
-- Read before this file: the header of crates/mount-core/src/lib.rs and storage_driver/overlay.rs
-- of crates/core, which calls it.
--
-- Index.  What each claim is about, what is trusted and what is not claimed:
--
--   Claimed (each for every list of layers):
--     DecideNeverPanics                    `decide` returns, always (no condition)
--     BeneathIsWhatItSays                  `beneath` answers true exactly for a path beneath its mount
--     NoLayerLeavesItsMount                an answer that is not a refusal has every directory beneath
--     ARefusalIsExactlyAnEscape            `decide` refuses exactly when a layer leaves its mount
--     TheRefusalNamesALayerThatLeaves      the refusal says a place and the layer there leaves
--     MappedExactlyWhenEveryLowerIs        the lowers are idmapped exactly when there is a lower and
--                                          each says its ids are the container's (the datas do not count)
--     DigestsAreEnforcedExactlyWhenMeasured  something enforces the digests exactly when the driver measured
--     ServerEnforcesExactlyWhenMeasuredStubsLowestAndTwoLowers
--                                          the server enforces the layers above the lowest exactly
--                                          when digests are measured, only the lowest layer's stubs
--                                          are followed, and there are several lowers
--     TheOverlayRequiresWhatIsEnforced     the overlay is mounted with `verity=require` exactly when
--                                          something enforces the digests
--
--   Trusted: Charon and Aeneas (../../pins) and the models of the standard library Aeneas itself
--   has (the integer operations, `Vec` and slices); no model is written by hand.
--
--   Not claimed (the claims are about the decision as data): that the driver's directory is the
--   right one (only that it stays beneath its mount: the mount is the driver's); symbolic links
--   and mount points INSIDE a layer (the engine names a directory of an attached mount, and the
--   kernel follows what is in it); that `measured` is true exactly when the digests were measured
--   (the driver says so, and the monitor checks the attached mount's options); that the overlay is
--   made with these options (storage_driver/overlay.rs passes `require` to the mount call); that
--   the plan of the overlay (`Planned::overlay`) does not ask the monitor for an id mapping: no
--   input of it does (a unit test of crates/core), so the mapping is only ever on the lowers, and
--   `idmapped` says when; the `verity` option string of a driver that did not enforce digests; the
--   order in which the layers are stacked.
--
-- Notation:
--   - `f x ⦃ r => P r ⦄` reads: the Rust function `f`, given `x`, returns (it does not panic) and
--     its answer `r` satisfies `P r`.
--   - `l.val` is the list of a slice or of a `Vec`; `l.sub.val` the bytes of the directory of the layer `l`.
--   - `∀ x, P` is "for every x, P"; `∃ x, P` is "there is an x such that P"; `∧` is "and", `∨` is
--     "or", `→` is "if ... then", `↔` is "exactly when", `¬` is "not", `x ∈ l` is "x is in the list
--     l", `a ++ b` is the list `a` followed by `b`, `l[i]?` is "the element at the place i, if
--     there is one".
import Extracted.Funs

open Aeneas Aeneas.Std Result velarx_mount_core

namespace MountCore

/-- The byte `/`. -/
abbrev slash : Std.U8 := 47#u8

/-- A NAME of a path: not empty, with no `/`, and not `..`. -/
def Name (component : List Std.U8) : Prop :=
  component ≠ [] ∧ slash ∉ component ∧ component ≠ [46#u8, 46#u8]

/-- A PATH is names joined by single slashes: one name, or a name, a slash and a path. -/
inductive Path : List Std.U8 → Prop
  | one {c : List Std.U8} : Name c → Path c
  | more {c rest : List Std.U8} : Name c → Path rest → Path (c ++ slash :: rest)

/-- A directory is BENEATH its mount: it is empty (the mount itself) or a path. -/
def Beneath (sub : List Std.U8) : Prop :=
  sub = [] ∨ Path sub

/-- **`beneath` says what it means.**  For every list of bytes, `beneath` returns, and its answer is
true exactly when the bytes are beneath their mount (`Beneath`): empty, or names joined by single
slashes.

Not said: anything of what the bytes name on disk (a link inside the mount may go anywhere). -/
def BeneathIsWhatItSays : Prop :=
  ∀ sub : Slice Std.U8, beneath sub ⦃ r => r = true ↔ Beneath sub.val ⦄

/-- **`decide` always returns.**  For every lowers, datas and flags: no panic, no overflow, however
long the directories and the lists are.

Not said: what it returns (the claims below). -/
def DecideNeverPanics : Prop :=
  ∀ (lowers datas : Slice Layer) (measured lowest_stubs : Bool),
    decide lowers datas measured lowest_stubs ⦃ _ => True ⦄

/-- **No layer of an answer leaves its mount.**  `decide` returns, and when its answer is not a
refusal, the directory of every lower and of every data-only layer is beneath its mount: a store
that names `../../etc`, `/etc` or `a//b` makes no overlay.

Not said: that a refusal happens (the next claim says when); that the layers have any directory
(the empty one, the mount itself, is allowed). -/
def NoLayerLeavesItsMount : Prop :=
  ∀ (lowers datas : Slice Layer) (measured lowest_stubs : Bool),
    decide lowers datas measured lowest_stubs ⦃ r =>
      ∀ d, r = core.result.Result.Ok d →
        (∀ l ∈ lowers.val, Beneath l.sub.val) ∧ (∀ l ∈ datas.val, Beneath l.sub.val) ⦄

/-- **A refusal happens exactly when a layer leaves its mount.**  `decide` returns, and its answer is
a refusal exactly when some lower or some data-only layer has a directory that is not beneath its
mount.

Not said: which layer the refusal names (the next claim). -/
def ARefusalIsExactlyAnEscape : Prop :=
  ∀ (lowers datas : Slice Layer) (measured lowest_stubs : Bool),
    decide lowers datas measured lowest_stubs ⦃ r =>
      (∃ e, r = core.result.Result.Err e) ↔
        ((∃ l ∈ lowers.val, ¬ Beneath l.sub.val) ∨ (∃ l ∈ datas.val, ¬ Beneath l.sub.val)) ⦄

/-- **A refusal names a layer that leaves its mount.**  `decide` returns, and when its answer is a
refusal `e`, `e.data` says in which list (the data-only layers or the lowers) and `e.index` at which
place there is a layer, and its directory is not beneath its mount: the engine can say which layer
is wrong.

Not said: that it is the first of them. -/
def TheRefusalNamesALayerThatLeaves : Prop :=
  ∀ (lowers datas : Slice Layer) (measured lowest_stubs : Bool),
    decide lowers datas measured lowest_stubs ⦃ r =>
      ∀ e, r = core.result.Result.Err e →
        ∃ l, (if e.data then datas.val else lowers.val)[e.index.val]? = some l ∧
          ¬ Beneath l.sub.val ⦄

/-- **The container's ids are on the lowers when each lower says so.**  `decide` returns, and when its
answer is not a refusal, `idmapped` is true exactly when there is at least one lower and every lower
has `mapped` true.  The data-only layers' flags do not count (the ownership of a file comes from the
layers of metadata), and with no lower there is nothing the mapping is on.

Not said: whether the lowers are mapped as they say (the driver says it, and the kernel refuses a
second mapping). -/
def MappedExactlyWhenEveryLowerIs : Prop :=
  ∀ (lowers datas : Slice Layer) (measured lowest_stubs : Bool),
    decide lowers datas measured lowest_stubs ⦃ r =>
      ∀ d, r = core.result.Result.Ok d →
        (d.idmapped = true ↔ lowers.val ≠ [] ∧ ∀ l ∈ lowers.val, l.mapped = true) ⦄

/-- **Digests are enforced exactly when the driver measured them.**  `decide` returns, and when its
answer is not a refusal, something enforces the digests (the kernel, or the kernel and a server:
`verity` is not `Verity.None`) exactly when `measured` is true.

Not said: that `measured` is true exactly when the digests were measured (the driver says so; the
monitor checks the mount it attaches). -/
def DigestsAreEnforcedExactlyWhenMeasured : Prop :=
  ∀ (lowers datas : Slice Layer) (measured lowest_stubs : Bool),
    decide lowers datas measured lowest_stubs ⦃ r =>
      ∀ d, r = core.result.Result.Ok d → (d.verity ≠ Verity.None ↔ measured = true) ⦄

/-- **A server enforces the upper layers' digests exactly beside the stubs of the lowest layer.**
`decide` returns, and when its answer is not a refusal, `verity` is `Verity.OnOpen` exactly when the
digests are measured, only the stubs of the lowest layer are followed into the data-only layers, and
there are at least two lowers; otherwise it is `Verity.Kernel` (measured) or `Verity.None`.

Not said: that a server is there (the monitor refuses an `OnOpen` mount without one). -/
def ServerEnforcesExactlyWhenMeasuredStubsLowestAndTwoLowers : Prop :=
  ∀ (lowers datas : Slice Layer) (measured lowest_stubs : Bool),
    decide lowers datas measured lowest_stubs ⦃ r =>
      ∀ d, r = core.result.Result.Ok d →
        (d.verity = Verity.OnOpen ↔ measured = true ∧ lowest_stubs = true ∧ 1 < lowers.length) ⦄

/-- **The overlay requires the digests whenever something enforces them.**  `decide` returns, and
when its answer is not a refusal, `require` (the overlay is mounted with `verity=require`, whatever
option the driver gave) is true exactly when `verity` is not `Verity.None`.  The monitor refuses an
attached mount that lacks it.

Not said: that the overlay is mounted with it (the engine passes `require` to the mount call). -/
def TheOverlayRequiresWhatIsEnforced : Prop :=
  ∀ (lowers datas : Slice Layer) (measured lowest_stubs : Bool),
    decide lowers datas measured lowest_stubs ⦃ r =>
      ∀ d, r = core.result.Result.Ok d → (d.require = true ↔ d.verity ≠ Verity.None) ⦄

end MountCore
