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
-- The plan before the answer: the same decisions are made once more on the way IN.  The composefs
-- driver (crates/core, storage_driver/composefs) decides, from what it found about a request,
-- whether it refuses, whether the kernel mounts the layers or the image server serves them,
-- whether the layers are idmapped, the `verity=` of the overlay, and which digests the images are
-- held to (`driver::plan`, `held`, `strict` of crates/mount-core/src/driver.rs).  If an enforced
-- mount were planned with `verity=off`, or against no list of the manifest, a signed image would
-- run unchecked; if the kernel mounted an image that is only partly in the store, the files it lacks
-- would be read as holes.  The unit tests of the crate run `plan` on every combination of its
-- flags; each claim below is the same rule written in the logic, and the facts the driver gathers
-- are the inputs (`Ask`).  ENFORCED is that the start asked for it or the store requires it.
--
-- Read before this file: the header of crates/mount-core/src/lib.rs and of src/driver.rs, and
-- storage_driver/overlay.rs and storage_driver/composefs/{plan,mount}.rs of crates/core, which
-- call them.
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
--     (the plan of the driver, crates/mount-core/src/driver.rs)
--     EnforcedIsAskedOrRequired            `enforced`: the start asked, or the store requires it
--     ThePlanReturns                       `plan` returns, always
--     TheFirstReasonThatHoldsIsTheRefusal  `plan` names exactly the first of four reasons that holds
--     AMountIsRefusedExactlyWhenAReasonHolds  and refuses exactly when one holds
--     ALazyImageIsNeverStartedEnforced     an enforced start of an image not all in the store is refused
--     TheKernelMountsExactlyAWholeImageThatKeepsItsOwners  `kernel` exactly as the rules say
--     TheLayersAreIdmappedExactlyForTheKernelAndAMapping  `idmapped` exactly as the rules say
--     AnEnforcedPlanRequiresVerity         an enforced plan is a refusal or has `verity=require`
--     TheOverlayVerityIsWhatTheStoreAndTheStartSay  `require` and `on` exactly as the rules say
--     TheProbesAreReadOnlyWhereThePlanLooks  `reads_store`, `reads_unmeasurable` and what `plan` ignores
--     TheListsAreOnePerLayerWhenTheStartEnforces  `held`: one list per layer, or a refusal
--     AnImageIsMeasuredStrictlyUnderListsOrARequiredStore  `strict`
--     AnEnforcedMountIsRefusedOrRequiredAndStrict  the three above, together, for an enforced mount
--     TheOverlayRequiresExactlyWhenTheListsAreHeld  `held`, `measures`, then `decide`: require exactly when held
--
--   Trusted: Charon and Aeneas (../../pins) and the models of the standard library Aeneas itself
--   has (the integer operations, `Vec` and slices); no model is written by hand.
--
--   Not claimed (the claims are about the decisions as data): that the driver fills `Ask` with the
--   truth (the plan is exactly right for the facts it is given; the shell reads the options, the
--   files and the mapping, and writes the words of a refusal and the option string `verity_word`:
--   tested, not proved); that the driver's directory is the
--   right one (only that it stays beneath its mount: the mount is the driver's); symbolic links
--   and mount points INSIDE a layer (the engine names a directory of an attached mount, and the
--   kernel follows what is in it); that `measured` is true exactly when the digests were measured
--   (the driver says so, and the monitor checks the attached mount's options); that the overlay is
--   made with these options (storage_driver/overlay.rs passes `require` to the mount call); that
--   the kernel mount the plan chooses succeeds (a failed one is served by the image server, which
--   enforces its own way: `overlay_verity` of crates/composefs); the arithmetic of the layer limit
--   (`max_image_layers`: `limit` is an input); that the lists a start gave are the manifest's (only
--   their number is compared); that the plan of the overlay (`Planned::overlay`) does not ask the
--   monitor for an id mapping: no input of it does (a unit test of crates/core), so the mapping is
--   only ever on the lowers, and `idmapped` says when; the `verity` option string of a driver that
--   did not enforce digests; the
--   order in which the layers are stacked.
--
-- Notation (the logic symbols and `f x ⦃ r => P r ⦄` are in tools/verify/README.md), here the rest:
--   - `l.val` is the list of a slice or of a `Vec`; `l.sub.val` the bytes of the directory of the layer `l`;
--     `l[i]?` is "the element at the place i, if there is one".
--   - `a.asked`, `a.layers`, ... are the facts of a request `a` (`Ask`), `{ a with f := v }` is `a`
--     with its fact `f` changed to `v`; `core.result.Result.Ok x` and `.Err e` are Rust's `Ok(x)` and
--     `Err(e)`; `supplied = layers` is the equality of two machine numbers, `a.limit < a.layers` their order.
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

-- ===================================================================================================
-- The plan of the driver (crates/mount-core/src/driver.rs)
-- ===================================================================================================

/-- ENFORCED: the start asked for the digests to be enforced, or the store requires it
(`[storage] composefs_digests` is `require`). -/
def IsEnforced (a : driver.Ask) : Prop :=
  a.asked = true ∨ a.digests_require = true

/-- A lazy image at a start: the digests are enforced, the image is not all in the store. -/
def LazyAtStart (a : driver.Ask) : Prop :=
  a.at_start = true ∧ IsEnforced a ∧ a.complete = false

/-- More layers than the overlay takes. -/
def OverTheLimit (a : driver.Ask) : Prop :=
  a.limit < a.layers

/-- An owner of the image is not among the ids shown. -/
def OwnersNotShown (a : driver.Ask) : Prop :=
  a.owners_unmapped = true

/-- Enforced digests, the first image has no fs-verity, and this is not a start at which the
measure of the image will say what is wrong (a start of a file system that takes fs-verity). -/
def NoVerityToEnforceWith (a : driver.Ask) : Prop :=
  IsEnforced a ∧ a.has_verity = false ∧ ¬ (a.at_start = true ∧ a.unmeasurable = false)

/-- **`enforced` is the start's ask or the store's rule.**  `enforced asked required` returns true
exactly when `asked` or `required` is.

Not said: that `asked` and `require` are what the request and the options say. -/
def EnforcedIsAskedOrRequired : Prop :=
  ∀ asked required : Bool,
    driver.enforced asked required ⦃ r => r = true ↔ (asked = true ∨ required = true) ⦄

/-- **`plan` always returns.**  For every request: no panic, no overflow, no loop.

Not said: what it answers (the claims below). -/
def ThePlanReturns : Prop :=
  ∀ a : driver.Ask, driver.plan a ⦃ _ => True ⦄

/-- **A refusal is the first reason that holds.**  `plan` returns, and it answers the refusal
`Lazy` exactly when a lazy image is started enforced, `TooManyLayers` exactly when that does not
hold and the layers are over the limit, `OwnersUnmapped` exactly when neither does and an owner is
not shown, and `NoVerity` exactly when none does and the enforced digests have no fs-verity to
rest on: the order of the words is the order of the tests.

Not said: that the reasons are the right ones (the rules are the driver's), or what the words say
(the shell writes them). -/
def TheFirstReasonThatHoldsIsTheRefusal : Prop :=
  ∀ a : driver.Ask,
    driver.plan a ⦃ r =>
      (r = core.result.Result.Err driver.Refusal.Lazy ↔ LazyAtStart a) ∧
      (r = core.result.Result.Err driver.Refusal.TooManyLayers ↔
        (¬ LazyAtStart a ∧ OverTheLimit a)) ∧
      (r = core.result.Result.Err driver.Refusal.OwnersUnmapped ↔
        (¬ LazyAtStart a ∧ ¬ OverTheLimit a ∧ OwnersNotShown a)) ∧
      (r = core.result.Result.Err driver.Refusal.NoVerity ↔
        (¬ LazyAtStart a ∧ ¬ OverTheLimit a ∧ ¬ OwnersNotShown a ∧ NoVerityToEnforceWith a)) ⦄

/-- **A mount is refused exactly when a reason holds.**  `plan` returns, and its answer is a plan
exactly when none of the four reasons holds: no mount is refused for another reason, and none that
has a reason is planned.

Not said: which reason is named (the claim above). -/
def AMountIsRefusedExactlyWhenAReasonHolds : Prop :=
  ∀ a : driver.Ask,
    driver.plan a ⦃ r =>
      (∃ p, r = core.result.Result.Ok p) ↔
        (¬ LazyAtStart a ∧ ¬ OverTheLimit a ∧ ¬ OwnersNotShown a ∧ ¬ NoVerityToEnforceWith a) ⦄

/-- **A lazy image is never started enforced.**  When the digests are enforced at a start and the
image is not all in the store, `plan` answers the refusal `Lazy`, whatever the other facts are.

Not said: that the create of a container refuses it too (it is the engine's, before the driver). -/
def ALazyImageIsNeverStartedEnforced : Prop :=
  ∀ a : driver.Ask, LazyAtStart a →
    driver.plan a ⦃ r => r = core.result.Result.Err driver.Refusal.Lazy ⦄

/-- **The kernel mounts a whole image whose owners are kept.**  `plan` returns, and when it
answers a plan, `kernel` is true exactly when this process can mount an EROFS image from a file,
every file of the image is in the store, and the container's mapping does not squash the owners it
does not map.

Not said: that the kernel mount succeeds (the driver falls back to the image server if it fails). -/
def TheKernelMountsExactlyAWholeImageThatKeepsItsOwners : Prop :=
  ∀ a : driver.Ask,
    driver.plan a ⦃ r =>
      ∀ p, r = core.result.Result.Ok p →
        (p.kernel = true ↔
          (a.native_ok = true ∧ a.complete = true ∧ ¬ (a.mapping = true ∧ a.squash = true))) ⦄

/-- **The layers are idmapped for the kernel and a mapping.**  `plan` returns, and when it answers
a plan, `idmapped` is true exactly when the kernel mounts the layers and the container has a user
namespace mapping.  So the image server's layers are never idmapped by the driver (its FUSE file
system translates the ids), and a container with no mapping has none on its layers.

Not said: that the mapping covers every owner (`OwnersNotShown` refuses a mapping that does not). -/
def TheLayersAreIdmappedExactlyForTheKernelAndAMapping : Prop :=
  ∀ a : driver.Ask,
    driver.plan a ⦃ r =>
      ∀ p, r = core.result.Result.Ok p →
        (p.idmapped = true ↔ (p.kernel = true ∧ a.mapping = true)) ⦄

/-- **An enforced plan has `verity=require`.**  When the digests are enforced, `plan` returns, and
when it answers a plan, the overlay's `verity` is `Require`: the kernel then checks the digest of
every file it opens.

Not said: that the images are measured (`held` and `strict`), or that the overlay is mounted with
the option (the driver passes the word). -/
def AnEnforcedPlanRequiresVerity : Prop :=
  ∀ a : driver.Ask, IsEnforced a →
    driver.plan a ⦃ r =>
      ∀ p, r = core.result.Result.Ok p → p.verity = driver.OverlayVerity.Require ⦄

/-- **The `verity=` of the overlay is what the store and the start say.**  `plan` returns, and when
it answers a plan, `Require` is the answer exactly when the digests are enforced or the store
requires fs-verity, and `On` exactly when they are not enforced, the store asks for fs-verity where
the file system has it, and its file system has it (else `Off`): never what an image of a layer
happens to have.

Not said: that the file system has fs-verity when `store_has_verity` says so (the driver probes
it). -/
def TheOverlayVerityIsWhatTheStoreAndTheStartSay : Prop :=
  ∀ a : driver.Ask,
    driver.plan a ⦃ r =>
      ∀ p, r = core.result.Result.Ok p →
        (p.verity = driver.OverlayVerity.Require ↔
          (IsEnforced a ∨ a.fsverity = driver.Fsverity.Require)) ∧
        (p.verity = driver.OverlayVerity.On ↔
          (¬ IsEnforced a ∧ a.fsverity = driver.Fsverity.On ∧ a.store_has_verity = true)) ⦄

/-- **The probes are read only where the plan looks.**  `reads_store` is true exactly when the
digests are not enforced and the store asks for fs-verity where the file system has it, and
`reads_unmeasurable` exactly at a start of an enforced mount whose first image has no fs-verity;
and `plan` answers the same whatever `store_has_verity` is when it is not read, and whatever
`unmeasurable` is when it is not read.  So the driver, which makes a probe (it probes the store, it
opens an image) only where these say, gives the plan the same answer as if it had made them all.

Not said: that a probe is truthful. -/
def TheProbesAreReadOnlyWhereThePlanLooks : Prop :=
  (∀ asked required : Bool, ∀ fsverity : driver.Fsverity,
    driver.reads_store asked required fsverity ⦃ r =>
      r = true ↔ (¬ (asked = true ∨ required = true) ∧ fsverity = driver.Fsverity.On) ⦄) ∧
  (∀ at_start asked required has_verity : Bool,
    driver.reads_unmeasurable at_start asked required has_verity ⦃ r =>
      r = true ↔
        (at_start = true ∧ (asked = true ∨ required = true) ∧ has_verity = false) ⦄) ∧
  (∀ (a : driver.Ask) (b : Bool),
    ¬ (¬ IsEnforced a ∧ a.fsverity = driver.Fsverity.On) →
      driver.plan a = driver.plan { a with store_has_verity := b }) ∧
  (∀ (a : driver.Ask) (b : Bool),
    ¬ (a.at_start = true ∧ IsEnforced a ∧ a.has_verity = false) →
      driver.plan a = driver.plan { a with unmeasurable := b })

/-- **The images are held to one list per layer when the start enforces.**  `held asked required
supplied layers` returns, and answers `OnePerLayer` exactly when the start asks and gave as many lists
as there are layers; `Count` exactly when it asks and gave another number; `NotGiven` exactly when
it does not ask and the store requires the digests; and `Recorded` (the digest the engine recorded
for the image) exactly when neither asks.

Not said: that the lists are the manifest's, or that the nth list is the nth layer's (the driver
indexes them by the place of the layer). -/
def TheListsAreOnePerLayerWhenTheStartEnforces : Prop :=
  ∀ (asked required : Bool) (supplied layers : Std.Usize),
    driver.held asked required supplied layers ⦃ r =>
      (r = core.result.Result.Ok driver.Held.OnePerLayer ↔ (asked = true ∧ supplied = layers)) ∧
      (r = core.result.Result.Err driver.HeldRefusal.Count ↔ (asked = true ∧ supplied ≠ layers)) ∧
      (r = core.result.Result.Err driver.HeldRefusal.NotGiven ↔
        (asked = false ∧ required = true)) ∧
      (r = core.result.Result.Ok driver.Held.Recorded ↔ (asked = false ∧ required = false)) ⦄

/-- **An image is measured strictly under lists or a required store.**  `strict held fsverity`
returns true exactly when the images are held to the lists of the manifest (`OnePerLayer`) or the
store requires fs-verity: an image without fs-verity is then refused.

Not said: what measuring an image does (`velarx-fuse`). -/
def AnImageIsMeasuredStrictlyUnderListsOrARequiredStore : Prop :=
  ∀ (h : driver.Held) (f : driver.Fsverity),
    driver.strict h f ⦃ r =>
      r = true ↔ (h = driver.Held.OnePerLayer ∨ f = driver.Fsverity.Require) ⦄

/-- **An enforced mount is refused, or required and strict.**  When the digests are enforced,
`plan` returns and answers a refusal or a plan with `verity=require`, and `held` (for any number of
lists supplied) returns and answers a refusal or `OnePerLayer`, which is exactly as many lists as
layers, and for which `strict` is true: every layer image is measured against exactly one list of
the manifest and an image without fs-verity is refused.

Not said: that the driver calls them in this order, or measures each image against the list of its
own layer (`measured_image`, tested). -/
def AnEnforcedMountIsRefusedOrRequiredAndStrict : Prop :=
  ∀ (a : driver.Ask) (supplied : Std.Usize), IsEnforced a →
    (driver.plan a ⦃ r =>
      ∀ p, r = core.result.Result.Ok p → p.verity = driver.OverlayVerity.Require ⦄) ∧
    (driver.held a.asked a.digests_require supplied a.layers ⦃ h =>
      ∀ k, h = core.result.Result.Ok k →
        k = driver.Held.OnePerLayer ∧ supplied = a.layers ∧
          (driver.strict k a.fsverity ⦃ s => s = true ⦄) ⦄)

/-- **The overlay requires the digests exactly when the lists are held.**  For what `held` answers
(`k`), and `measures k`, which the driver uses as the `measured` it gives `decide` (the
`Lowers::measured` it sets), `decide` of any answer returns, and when it is not a refusal its
decision has `require` true, and a `verity` that is not `Verity.None`, exactly when `k` is
`OnePerLayer`: an enforced mount is mounted with `verity=require` and something enforces the
digests, and a mount held to nothing of the manifest is not.

Not said: that the driver gives `decide` the answer of `measures` (the shell does:
`lowers.measured = measures(kind).then(...)`, tested, not proved). -/
def TheOverlayRequiresExactlyWhenTheListsAreHeld : Prop :=
  ∀ (asked required : Bool) (supplied layers : Std.Usize) (lowers datas : Slice Layer)
    (lowest_stubs : Bool),
    driver.held asked required supplied layers ⦃ h =>
      ∀ k, h = core.result.Result.Ok k →
        driver.measures k ⦃ m =>
          decide lowers datas m lowest_stubs ⦃ r =>
            ∀ d, r = core.result.Result.Ok d →
              (d.require = true ↔ k = driver.Held.OnePerLayer) ∧
              (d.verity ≠ Verity.None ↔ k = driver.Held.OnePerLayer) ⦄ ⦄ ⦄

end MountCore
