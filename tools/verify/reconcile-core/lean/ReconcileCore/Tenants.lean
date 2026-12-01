-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs that a declaration is about its tenant, that `replace` leaves
-- every other tenant as it is, and that a put adds its keys to the journal and a declaration ends
-- it (`ADeclarationTouchesOnlyItsTenant` and `APutIsKeptUntilItsTenantDeclares` of Spec.lean).
--
-- Why it is needed: the store holds the three lists of each tenant apart from the others; if a
-- declaration of one tenant changed a list of another, the engine that declared would take away
-- what the other retains.  The functions build a new tenant from the old one: `declare_keep` and
-- `declare_live` keep the list they are not given and start an empty journal, `put` adds to the
-- journal, and `replace` copies the list of tenants putting the new one at its place.
--
-- Read before this file: ReconcileCore/Spec.lean, ReconcileCore/Clones.lean and
-- ReconcileCore/Union.lean.
--
-- Notation: as in Difference.lean; `l[i]?` is the element of `l` at the place `i`, if there is one.
import ReconcileCore.Union
open Aeneas Aeneas.Std Result velarx_reconcile_core
namespace ReconcileCore

/-- A tenant cloned is the tenant. -/
@[step]
theorem clone_tenant (t : Tenant) : Tenant.Insts.CoreCloneClone.clone t ⦃ r => r = t ⦄ := by
  unfold Tenant.Insts.CoreCloneClone.clone
  step as ⟨ v, is_v ⟩
  step as ⟨ v1, is_v1 ⟩
  step as ⟨ v2, is_v2 ⟩
  cases t
  simp_all

/-- `declare_keep`: the tenant has the keys kept, its other list as it was, and no journal. -/
theorem declare_keep_is_about_its_tenant (t : Tenant) (keep : alloc.vec.Vec (alloc.vec.Vec Std.U8)) :
    declare_keep t keep ⦃ r => r.keep = keep ∧ r.live = t.live ∧ r.journal.val = [] ⦄ := by
  unfold declare_keep
  step as ⟨ v, is_v ⟩
  simp [is_v, alloc.vec.Vec.new]

/-- `declare_live`: the tenant has the keys named, its other list as it was, and no journal. -/
theorem declare_live_is_about_its_tenant (t : Tenant) (live : alloc.vec.Vec (alloc.vec.Vec Std.U8)) :
    declare_live t live ⦃ r => r.keep = t.keep ∧ r.live = live ∧ r.journal.val = [] ⦄ := by
  unfold declare_live
  step as ⟨ v, is_v ⟩
  simp [is_v, alloc.vec.Vec.new]

/-- The loop of `replace`: every tenant but the one at `at` is copied as it is. -/
theorem replace_loop_answers (tenants : Slice Tenant) («at» : Std.Usize) (t : Tenant)
    (out0 : alloc.vec.Vec Tenant) (t0 : Std.Usize) (inside : t0.val ≤ tenants.length)
    (made : out0.val.length = t0.val)
    (copied : ∀ u, u < t0.val → u ≠ «at».val → out0.val[u]? = tenants.val[u]?)
    (room : tenants.length ≤ Usize.max) :
    replace_loop tenants «at» t out0 t0 ⦃ r =>
      r.val.length = tenants.length ∧
      ∀ u, u < tenants.length → u ≠ «at».val → r.val[u]? = tenants.val[u]? ⦄ := by
  unfold replace_loop
  apply loop.spec_decr_nat (fun (q : alloc.vec.Vec Tenant × Std.Usize) => tenants.length - q.2.val)
    (fun (q : alloc.vec.Vec Tenant × Std.Usize) =>
      q.2.val ≤ tenants.length ∧ q.1.val.length = q.2.val ∧
      ∀ u, u < q.2.val → u ≠ «at».val → q.1.val[u]? = tenants.val[u]?)
  · rintro ⟨out, i⟩ ⟨inside, made, copied⟩
    simp only at inside made copied ⊢
    unfold replace_loop.body
    have lt : tenants.val.length = tenants.length := rfl
    by_cases below : i.val < tenants.length
    · have below' : i < Slice.len tenants := by scalar_tac
      simp only [below', ite_true]
      have here : i.val < tenants.val.length := by omega
      by_cases is_at : i = «at»
      · have cond : (i = «at») = True := eq_true is_at
        simp only [cond, ↓reduceIte]
        step as ⟨ t1, is_t1 ⟩
        step as ⟨ out1, is_out1 ⟩
        step as ⟨ next, is_next ⟩
        have len1 : out1.val.length = out.val.length + 1 := by rw [is_out1]; simp
        refine ⟨by omega, by omega, ?_, by omega⟩
        intro u small differ
        have not_i : u ≠ i.val := by
          intro eq; apply differ; rw [eq, is_at]
        rw [is_out1, List.getElem?_append_left (by omega)]
        exact copied u (by omega) differ
      · have cond : (i = «at») = False := eq_false is_at
        simp only [cond, ↓reduceIte]
        step as ⟨ t1, is_t1 ⟩
        step as ⟨ t2, is_t2 ⟩
        step as ⟨ out1, is_out1 ⟩
        step as ⟨ next, is_next ⟩
        have len1 : out1.val.length = out.val.length + 1 := by rw [is_out1]; simp
        refine ⟨by omega, by omega, ?_, by omega⟩
        intro u small differ
        by_cases same_u : u = i.val
        · rw [is_out1, same_u, List.getElem?_append_right (by omega), made]
          simp [is_t2, is_t1, List.getElem?_eq_getElem here]
        · rw [is_out1, List.getElem?_append_left (by omega)]
          exact copied u (by omega) differ
    · have below' : ¬ i < Slice.len tenants := by scalar_tac
      simp only [below', ite_false]
      refine (WP.spec_ok _).mpr ?_
      have at_end : i.val = tenants.length := by omega
      refine ⟨by omega, ?_⟩
      intro u small differ
      exact copied u (by omega) differ
  · exact ⟨inside, made, copied⟩

/-- **A declaration is about its tenant** (`ADeclarationTouchesOnlyItsTenant` of Spec.lean). -/
theorem a_declaration_touches_only_its_tenant : ADeclarationTouchesOnlyItsTenant := by
  refine ⟨declare_keep_is_about_its_tenant, declare_live_is_about_its_tenant, ?_⟩
  intro tenants «at» t
  unfold replace
  have room : tenants.length ≤ Usize.max := by scalar_tac
  exact replace_loop_answers tenants «at» t (alloc.vec.Vec.new Tenant) 0#usize (by simp)
    (by simp [alloc.vec.Vec.new]) (by intro u small; simp at small) room

/-- **A put is kept until its tenant declares** (`APutIsKeptUntilItsTenantDeclares` of
Spec.lean). -/
theorem a_put_is_kept_until_its_tenant_declares : APutIsKeptUntilItsTenantDeclares := by
  refine ⟨?_, ?_, ?_⟩
  · intro t keys room
    unfold put
    step as ⟨ v, is_v ⟩
    step as ⟨ v1, is_v1 ⟩
    have hj : (alloc.vec.Vec.deref t.journal).length = t.journal.val.length := by
      simp [alloc.vec.Vec.deref]
    refine WP.spec_bind (union_has (alloc.vec.Vec.deref t.journal) keys (by simpa [hj] using room)) ?_
    intro v2 answered
    refine (WP.spec_ok _).mpr ?_
    refine ⟨is_v, is_v1, ?_⟩
    intro k
    rw [answered k]
    simp [alloc.vec.Vec.deref]
  · intro t keep
    refine WP.spec_mono (declare_keep_is_about_its_tenant t keep) ?_
    rintro r ⟨is_keep, is_live, is_journal⟩ k
    simp [Retains, Has, is_keep, is_live, is_journal]
  · intro t live
    refine WP.spec_mono (declare_live_is_about_its_tenant t live) ?_
    rintro r ⟨is_keep, is_live, is_journal⟩ k
    simp [Retains, Has, is_keep, is_live, is_journal]

end ReconcileCore
