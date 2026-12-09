-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the claims of MountCore/Spec.lean about the plan of the
-- driver (`plan`, `held`, `strict`, `enforced`, `reads_store`, `reads_unmeasurable` of
-- crates/mount-core/src/driver.rs).  They are chains of tests over flags, so the proof follows the
-- tests: `plan_proof` writes `plan` as the function `refPlan` and goes through its four tests one way
-- or the other, and asks Lean to settle what is left.
--
-- Why it is needed: Theorems.lean ties each claim to its proof.
--
-- Read before this file: MountCore/Spec.lean and MountCore/Claims.lean.
--
-- Notation: `f x ⦃ r => P r ⦄` reads: the Rust function `f`, supplied `x`, returns and its answer `r`
-- satisfies `P r`.  `split` goes through the two cases of a test, `simp_all` simplifies the goal with
-- every fact known, `tauto` proves what only follows from the logic, and `cases b` goes through
-- the cases of a flag or of a word.
import Steps
import MountCore.Claims

open Aeneas Aeneas.Std Result velarx_mount_core

namespace MountCore

/-- What each helper of `plan` answers: the Boolean it is written as. -/
theorem enforced_eq (x y : Bool) : driver.enforced x y = ok (x || y) := by
  unfold driver.enforced
  cases x <;> simp

theorem is_lazy_at_start_eq (x y z : Bool) :
    driver.is_lazy_at_start x y z = ok (x && y && !z) := by
  unfold driver.is_lazy_at_start
  cases x <;> cases y <;> cases z <;> simp

theorem lacks_verity_eq (e h s u : Bool) :
    driver.lacks_verity e h s u = ok (e && !h && !(s && !u)) := by
  unfold driver.lacks_verity
  cases e <;> cases h <;> cases s <;> cases u <;> simp

theorem mounts_by_kernel_eq (n c m q : Bool) :
    driver.mounts_by_kernel n c m q = ok (n && c && !(m && q)) := by
  unfold driver.mounts_by_kernel
  cases n <;> cases c <;> cases m <;> cases q <;> simp

theorem is_idmapped_eq (k m : Bool) : driver.is_idmapped k m = ok (k && m) := by
  unfold driver.is_idmapped
  cases k <;> cases m <;> simp

/-- The `verity=` of the overlay as a function. -/
def ovv (e : Bool) (f : driver.Fsverity) (s : Bool) : driver.OverlayVerity :=
  if e = true then driver.OverlayVerity.Require
  else match f with
    | driver.Fsverity.Off => driver.OverlayVerity.Off
    | driver.Fsverity.On => if s = true then driver.OverlayVerity.On else driver.OverlayVerity.Off
    | driver.Fsverity.Require => driver.OverlayVerity.Require

theorem overlay_verity_eq (e : Bool) (f : driver.Fsverity) (s : Bool) :
    driver.overlay_verity e f s = ok (ovv e f s) := by
  unfold driver.overlay_verity ovv
  cases e <;> cases f <;> cases s <;> simp

/-- The tests of `plan`, as Booleans of the request. -/
def lz (a : driver.Ask) : Bool := a.at_start && (a.asked || a.digests_require) && !a.complete
def nv (a : driver.Ask) : Bool :=
  (a.asked || a.digests_require) && !a.has_verity && !(a.at_start && !a.unmeasurable)
def kn (a : driver.Ask) : Bool := a.native_ok && a.complete && !(a.mapping && a.squash)

/-- What `plan` answers, as a function of the request (the proofs go through this). -/
def refPlan (a : driver.Ask) : Result (core.result.Result driver.Plan driver.Refusal) :=
  if lz a = true then ok (core.result.Result.Err driver.Refusal.Lazy)
  else if a.limit < a.layers then ok (core.result.Result.Err driver.Refusal.TooManyLayers)
  else if a.owners_unmapped = true then ok (core.result.Result.Err driver.Refusal.OwnersUnmapped)
  else if nv a = true then ok (core.result.Result.Err driver.Refusal.NoVerity)
  else ok (core.result.Result.Ok
    { kernel := kn a, idmapped := kn a && a.mapping,
      verity := ovv (a.asked || a.digests_require) a.fsverity a.store_has_verity })

theorem plan_eq (a : driver.Ask) : driver.plan a = refPlan a := by
  unfold driver.plan
  simp only [enforced_eq, is_lazy_at_start_eq, lacks_verity_eq, mounts_by_kernel_eq,
    is_idmapped_eq, overlay_verity_eq, Std.bind_ok]
  unfold refPlan lz nv kn
  rfl

set_option hygiene false in
/-- The four tests of `plan` one way or the other, and what is left settled. -/
macro "plan_proof" : tactic => `(tactic| (
  rw [plan_eq]
  unfold refPlan
  by_cases h1 : lz a = true <;> by_cases h2 : a.limit < a.layers <;>
    by_cases h3 : a.owners_unmapped = true <;> by_cases h4 : nv a = true <;>
    simp only [h1, h2, h3, h4, reduceIte] <;>
    simp_all [WP.spec_ok, lz, nv, kn, ovv, IsEnforced, LazyAtStart, OverTheLimit, OwnersNotShown,
      NoVerityToEnforceWith] <;>
    first | done | tauto | (cases hm : a.mapping <;> cases hq : a.squash <;> simp_all) |
      (cases h5 : a.at_start <;> cases h6 : a.unmeasurable <;> cases h7 : a.asked <;>
        cases h8 : a.digests_require <;>
        simp_all)))

set_option hygiene false in
/-- The same, with the `verity=` of the overlay gone through too. -/
macro "plan_proof_verity" : tactic => `(tactic| (
  rw [plan_eq]
  unfold refPlan
  by_cases h1 : lz a = true <;> by_cases h2 : a.limit < a.layers <;>
    by_cases h3 : a.owners_unmapped = true <;> by_cases h4 : nv a = true <;>
    cases hf : a.fsverity <;> by_cases he : (a.asked || a.digests_require) = true <;>
    by_cases hs : a.store_has_verity = true <;>
    simp only [h1, h2, h3, h4, reduceIte] <;>
    simp_all [WP.spec_ok, lz, nv, kn, ovv, IsEnforced, LazyAtStart, OverTheLimit, OwnersNotShown,
      NoVerityToEnforceWith] <;>
    first | done | tauto | (cases hm : a.mapping <;> cases hq : a.squash <;> simp_all) |
      (cases h5 : a.at_start <;> cases h6 : a.unmeasurable <;> cases h7 : a.asked <;>
        cases h8 : a.digests_require <;>
        simp_all)))

theorem enforced_is_asked_or_required : EnforcedIsAskedOrRequired := by
  intro asked required
  unfold driver.enforced
  cases asked <;> cases required <;> simp [WP.spec_ok]

theorem the_plan_returns : ThePlanReturns := by
  intro a
  plan_proof

theorem the_first_reason_that_holds_is_the_refusal : TheFirstReasonThatHoldsIsTheRefusal := by
  intro a
  plan_proof

theorem a_mount_is_refused_exactly_when_a_reason_holds : AMountIsRefusedExactlyWhenAReasonHolds := by
  intro a
  plan_proof

theorem a_lazy_image_is_never_started_enforced : ALazyImageIsNeverStartedEnforced := by
  intro a h
  plan_proof

theorem the_kernel_mounts_exactly_a_whole_image_that_keeps_its_owners :
    TheKernelMountsExactlyAWholeImageThatKeepsItsOwners := by
  intro a
  plan_proof

theorem the_layers_are_idmapped_exactly_for_the_kernel_and_a_mapping :
    TheLayersAreIdmappedExactlyForTheKernelAndAMapping := by
  intro a
  plan_proof

theorem an_enforced_plan_requires_verity : AnEnforcedPlanRequiresVerity := by
  intro a h
  plan_proof_verity

theorem the_overlay_verity_is_what_the_store_and_the_start_say :
    TheOverlayVerityIsWhatTheStoreAndTheStartSay := by
  intro a
  plan_proof_verity

theorem the_probes_are_read_only_where_the_plan_looks : TheProbesAreReadOnlyWhereThePlanLooks := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro asked required fsverity
    unfold driver.reads_store driver.enforced
    cases asked <;> cases required <;> cases fsverity <;> simp [Std.bind_ok, WP.spec_ok]
  · intro at_start asked required has_verity
    unfold driver.reads_unmeasurable driver.enforced
    cases at_start <;> cases asked <;> cases required <;> cases has_verity <;>
      simp [Std.bind_ok, WP.spec_ok]
  · intro a b h
    rw [plan_eq a, plan_eq { a with store_has_verity := b }]
    obtain ⟨at_start, asked, digests_require, complete, layers, limit, native_ok, mapping, squash,
      owners_unmapped, has_verity, unmeasurable, fsverity, store⟩ := a
    cases fsverity <;> cases asked <;> cases digests_require <;>
      simp_all [refPlan, lz, nv, kn, ovv, IsEnforced]
  · intro a b h
    rw [plan_eq a, plan_eq { a with unmeasurable := b }]
    obtain ⟨at_start, asked, digests_require, complete, layers, limit, native_ok, mapping, squash,
      owners_unmapped, has_verity, unmeasurable, fsverity, store⟩ := a
    cases at_start <;> cases asked <;> cases digests_require <;> cases has_verity <;>
      simp_all [refPlan, lz, nv, kn, ovv, IsEnforced]

theorem the_lists_are_one_per_layer_when_the_start_enforces :
    TheListsAreOnePerLayerWhenTheStartEnforces := by
  intro asked required supplied layers
  unfold driver.held
  cases asked <;> cases required <;> by_cases e : supplied = layers <;> simp [e, WP.spec_ok]

theorem an_image_is_measured_strictly_under_lists_or_a_required_store :
    AnImageIsMeasuredStrictlyUnderListsOrARequiredStore := by
  intro h f
  unfold driver.strict
  cases h <;> cases f <;> simp [WP.spec_ok]

theorem an_enforced_mount_is_refused_or_required_and_strict :
    AnEnforcedMountIsRefusedOrRequiredAndStrict := by
  intro a supplied h
  refine ⟨an_enforced_plan_requires_verity a h, ?_⟩
  obtain ⟨r, hr, p⟩ := spec_ok_eq
    (the_lists_are_one_per_layer_when_the_start_enforces a.asked a.digests_require supplied a.layers)
  rw [hr, WP.spec_ok]
  intro k hk
  subst hk
  obtain ⟨c1, _, _, c4⟩ := p
  have h' : a.asked = true ∨ a.digests_require = true := h
  cases k with
  | OnePerLayer =>
    have e := c1.mp rfl
    refine ⟨rfl, e.2, ?_⟩
    unfold driver.strict
    simp [WP.spec_ok]
  | Recorded =>
    exfalso
    have e := c4.mp rfl
    rcases h' with h' | h' <;> simp_all

theorem the_overlay_requires_exactly_when_the_lists_are_held :
    TheOverlayRequiresExactlyWhenTheListsAreHeld := by
  intro asked required supplied layers lowers datas lowest_stubs
  obtain ⟨h, hh, _⟩ := spec_ok_eq
    (the_lists_are_one_per_layer_when_the_start_enforces asked required supplied layers)
  rw [hh, WP.spec_ok]
  intro k hk
  subst hk
  cases k with
  | OnePerLayer =>
    have hm : driver.measures driver.Held.OnePerLayer = ok true := by
      unfold driver.measures; simp
    rw [hm, WP.spec_ok]
    obtain ⟨r, hr, post⟩ := spec_ok_eq (decide_answers lowers datas true lowest_stubs)
    rw [hr, WP.spec_ok]
    intro d hd
    obtain ⟨_, ok_part, _⟩ := post
    obtain ⟨_, _, hv, _, hq⟩ := ok_part d hd
    exact ⟨⟨fun _ => rfl, fun _ => hq.mpr (hv.mpr rfl)⟩, ⟨fun _ => rfl, fun _ => hv.mpr rfl⟩⟩
  | Recorded =>
    have hm : driver.measures driver.Held.Recorded = ok false := by
      unfold driver.measures; simp
    rw [hm, WP.spec_ok]
    obtain ⟨r, hr, post⟩ := spec_ok_eq (decide_answers lowers datas false lowest_stubs)
    rw [hr, WP.spec_ok]
    intro d hd
    obtain ⟨_, ok_part, _⟩ := post
    obtain ⟨_, _, hv, _, hq⟩ := ok_part d hd
    refine ⟨⟨fun hrq => ?_, fun e => by cases e⟩, ⟨fun hn => ?_, fun e => by cases e⟩⟩
    · have := hv.mp (hq.mp hrq)
      simp at this
    · have := hv.mp hn
      simp at this

end MountCore
