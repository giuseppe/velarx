-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof that what the functions of the crate build from sets is sets
-- (`SetsStaySets` of Spec.lean).
--
-- Why it is needed: the claims about `removable` and `forget` take the lists of the tenants to be
-- sets (strictly increasing), because a merge of two lists is one walk of both.  The lists the
-- shell reads are made sets as they are read (sorted, without repeats); after that every list the
-- tenants have is the answer of one of the functions below, so it is enough that each answers sets
-- when given sets.  `union`, `difference` and the copies of a list keep the order (Union.lean,
-- Difference.lean, Clones.lean); the rest is to see it of each function.
--
-- Read before this file: ReconcileCore/Spec.lean, ReconcileCore/Tenants.lean and
-- ReconcileCore/Retained.lean.
--
-- Notation: as in Tenants.lean.
import ReconcileCore.Tenants
import ReconcileCore.Retained
open Aeneas Aeneas.Std Result velarx_reconcile_core
namespace ReconcileCore

/-- A list of tenants that is the list of tenants with one put in place is of tenants whose lists
are sets, when the others and the one put are. -/
theorem replace_keeps_sets (tenants : Slice Tenant) («at» : Std.Usize) (t : Tenant)
    (others : ∀ u ∈ tenants.val, Sets u) (new : Sets t) :
    replace tenants «at» t ⦃ r => ∀ u ∈ r.val, Sets u ⦄ := by
  refine WP.spec_mono (a_declaration_touches_only_its_tenant.2.2 tenants «at» t) ?_
  intro r ⟨len, copied, replaced⟩ u hu
  obtain ⟨m, small, is_u⟩ := List.mem_iff_getElem.mp hu
  by_cases is_at : m = «at».val
  · have := replaced m (by omega) is_at
    rw [List.getElem?_eq_getElem small] at this
    cases this
    rw [← is_u]; exact new
  · have := copied m (by omega) is_at
    rw [List.getElem?_eq_getElem small] at this
    have in_tenants : u ∈ tenants.val := by
      rw [← is_u]
      have h2 : m < tenants.val.length := by
        by_contra no
        rw [List.getElem?_eq_none (by omega)] at this
        cases this
      rw [List.getElem?_eq_getElem h2] at this
      have := Option.some.inj this
      rw [this]
      exact List.getElem_mem h2
    exact others u in_tenants

/-- **What the functions build from sets is sets** (`SetsStaySets` of Spec.lean). -/
theorem sets_stay_sets : SetsStaySets := by
  unfold SetsStaySets
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro t keep ⟨_, sl, _⟩ sk
    refine WP.spec_mono (declare_keep_is_about_its_tenant t keep) ?_
    rintro r ⟨is_keep, is_live, is_journal⟩
    exact ⟨by rw [is_keep]; exact sk, by rw [is_live]; exact sl, by rw [is_journal]; simp [IsSet]⟩
  · intro t live ⟨sk, _, _⟩ sl
    refine WP.spec_mono (declare_live_is_about_its_tenant t live) ?_
    rintro r ⟨is_keep, is_live, is_journal⟩
    exact ⟨by rw [is_keep]; exact sk, by rw [is_live]; exact sl, by rw [is_journal]; simp [IsSet]⟩
  · intro t keys room ⟨sk, sl, sj⟩ skeys
    unfold put
    step as ⟨ v, is_v ⟩
    step as ⟨ v1, is_v1 ⟩
    have hj : (alloc.vec.Vec.deref t.journal).length = t.journal.val.length := by
      simp [alloc.vec.Vec.deref]
    have hj' : (alloc.vec.Vec.deref t.journal).val = t.journal.val := by simp [alloc.vec.Vec.deref]
    refine WP.spec_bind (union_has (alloc.vec.Vec.deref t.journal) keys (by omega)) ?_
    intro v2 ⟨_, _, ordered⟩
    refine (WP.spec_ok _).mpr ⟨by rw [is_v]; exact sk, by rw [is_v1]; exact sl, ?_⟩
    exact ordered (by rw [hj']; exact sj) skeys
  · intro t keys ⟨sk, sl, sj⟩ skeys
    refine WP.spec_mono (forget_answers t keys sl sj skeys) ?_
    rintro r ⟨is_keep, _, _, set_live, set_journal⟩
    exact ⟨by rw [is_keep]; exact sk, set_live, set_journal⟩
  · intro tenants «at» t others new
    exact replace_keeps_sets tenants «at» t others new
  · intro a b room sa sb
    exact WP.spec_mono (union_has a b room) (fun _ h => h.2.2 sa sb)
  · intro t room sets
    exact WP.spec_mono (retained_answers t room) (fun _ h => h.2.2 sets)
  · intro tenants room sets
    exact WP.spec_mono (retained_by_any_answers tenants room) (fun _ h => h.2 sets)

end ReconcileCore
