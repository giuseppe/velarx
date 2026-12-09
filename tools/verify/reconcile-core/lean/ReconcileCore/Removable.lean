-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof that `removable` answers exactly the keys held that no tenant
-- retains (`NothingRetainedIsRemoved` of Spec.lean).
--
-- Why it is needed: `removable` takes from the keys held the three sets of each tenant, one after
-- the other.  Each is a `difference` (ReconcileCore/Difference.lean), so what is left after the
-- tenants up to `t` is what is held and not retained by those tenants; and the answer of a
-- `difference` is a set again, which the next takes from.  The loop over the tenants keeps that
-- true at every round.
--
-- Read before this file: ReconcileCore/Spec.lean and ReconcileCore/Difference.lean.
--
-- Notation: as in Difference.lean; `tenants.take t` are the first `t` tenants.
import ReconcileCore.Difference
import ReconcileCore.Sorted
open Aeneas Aeneas.Std Result velarx_reconcile_core
namespace ReconcileCore

/-- A tenant of the first `t + 1` is one of the first `t`, or the tenant at `t`. -/
theorem mem_take_succ {α : Type} (l : List α) (t : Nat) (here : t < l.length) (u : α) :
    u ∈ l.take (t + 1) ↔ u ∈ l.take t ∨ u = l[t] := by
  rw [List.take_add_one, List.getElem?_eq_getElem here, Option.toList_some, List.mem_append,
    List.mem_singleton]

/-- The loop of `removable` from the tenant `t0`: it takes from `left` what each tenant retains. -/
theorem removable_loop_answers (held : Slice (alloc.vec.Vec Std.U8)) (tenants : Slice Tenant)
    (set_t : ∀ t ∈ tenants.val, Sets t) (left0 : alloc.vec.Vec (alloc.vec.Vec Std.U8))
    (t0 : Std.Usize)
    (start : t0.val ≤ tenants.length ∧ IsSet left0.val ∧
      ∀ k, Has left0.val k ↔ Has held.val k ∧ ∀ u ∈ tenants.val.take t0.val, ¬ Retains u k) :
    removable_loop tenants left0 t0 ⦃ r =>
      IsSet r.val ∧ ∀ k, Has r.val k ↔ Has held.val k ∧ ∀ u ∈ tenants.val, ¬ Retains u k ⦄ := by
  unfold removable_loop
  apply loop.spec_decr_nat
    (fun (q : alloc.vec.Vec (alloc.vec.Vec Std.U8) × Std.Usize) => tenants.length - q.2.val)
    (fun (q : alloc.vec.Vec (alloc.vec.Vec Std.U8) × Std.Usize) =>
      q.2.val ≤ tenants.length ∧ IsSet q.1.val ∧
      ∀ k, Has q.1.val k ↔ Has held.val k ∧ ∀ u ∈ tenants.val.take q.2.val, ¬ Retains u k)
  · rintro ⟨left, t⟩ ⟨inside, ordered, answered⟩
    simp only at inside ordered answered ⊢
    unfold removable_loop.body
    by_cases below : t.val < tenants.length
    · have below' : t < Slice.len tenants := by scalar_tac
      simp only [below', ite_true]
      have here : t.val < tenants.val.length := by omega
      step as ⟨ u, is_u ⟩
      have in_t : u ∈ tenants.val := by rw [is_u]; exact List.getElem_mem here
      obtain ⟨set_keep, set_live, set_journal⟩ := set_t u in_t
      have hl : (alloc.vec.Vec.deref left).val = left.val := by simp [alloc.vec.Vec.deref]
      have hk : (alloc.vec.Vec.deref u.keep).val = u.keep.val := by simp [alloc.vec.Vec.deref]
      have hv : (alloc.vec.Vec.deref u.live).val = u.live.val := by simp [alloc.vec.Vec.deref]
      have hj : (alloc.vec.Vec.deref u.journal).val = u.journal.val := by
        simp [alloc.vec.Vec.deref]
      have set_left : IsSet (alloc.vec.Vec.deref left).val := by rw [hl]; exact ordered
      have set_k : IsSet (alloc.vec.Vec.deref u.keep).val := by rw [hk]; exact set_keep
      step as ⟨ left1, ordered1, answered1 ⟩
      have set_left1 : IsSet (alloc.vec.Vec.deref left1).val := by
        simpa [alloc.vec.Vec.deref] using ordered1
      have set_v : IsSet (alloc.vec.Vec.deref u.live).val := by rw [hv]; exact set_live
      step as ⟨ left2, ordered2, answered2 ⟩
      have set_left2 : IsSet (alloc.vec.Vec.deref left2).val := by
        simpa [alloc.vec.Vec.deref] using ordered2
      have set_j : IsSet (alloc.vec.Vec.deref u.journal).val := by rw [hj]; exact set_journal
      step as ⟨ left3, ordered3, answered3 ⟩
      step as ⟨ next, is_next ⟩
      refine ⟨by scalar_tac, ordered3, ?_, by scalar_tac⟩
      intro k
      have hl1 : (alloc.vec.Vec.deref left1).val = left1.val := by simp [alloc.vec.Vec.deref]
      have hl2 : (alloc.vec.Vec.deref left2).val = left2.val := by simp [alloc.vec.Vec.deref]
      have a1 := answered1 k
      have a2 := answered2 k
      have a3 := answered3 k
      rw [hl, hk] at a1
      rw [hl1, hv] at a2
      rw [hl2, hj] at a3
      have all : (∀ w ∈ tenants.val.take next.val, ¬ Retains w k) ↔
          (∀ w ∈ tenants.val.take t.val, ¬ Retains w k) ∧ ¬ Retains u k := by
        rw [is_next]
        constructor
        · intro h
          exact ⟨fun w hw => h w ((mem_take_succ _ _ here w).mpr (Or.inl hw)),
            h u ((mem_take_succ _ _ here u).mpr (Or.inr is_u))⟩
        · rintro ⟨early, last⟩ w hw
          rcases (mem_take_succ _ _ here w).mp hw with e | l
          · exact early w e
          · rw [l, ← is_u]; exact last
      rw [a3, a2, a1, answered k, all]
      simp only [Retains, not_or]
      tauto
    · have below' : ¬ t < Slice.len tenants := by scalar_tac
      simp only [below', ite_false]
      refine (WP.spec_ok _).mpr ?_
      have at_end : t.val = tenants.length := by omega
      have len_t : tenants.val.length = tenants.length := rfl
      refine ⟨ordered, ?_⟩
      intro k
      rw [answered, at_end, List.take_of_length_le (by omega)]
  · exact start

/-- What `removable` answers, whatever lists it is given: every key it answers is held and
retained by no tenant; and, for sets, it answers all the keys that are. -/
theorem removable_answers (held : Slice (alloc.vec.Vec Std.U8)) (tenants : Slice Tenant) :
    removable held tenants ⦃ r =>
      (∀ k, Has r.val k → Has held.val k ∧ ∀ t ∈ tenants.val, ¬ Retains t k) ∧
      (IsSet held.val → (∀ t ∈ tenants.val, Sets t) →
        ∀ k, Has r.val k ↔ Has held.val k ∧ ∀ t ∈ tenants.val, ¬ Retains t k) ⦄ := by
  unfold removable
  step as ⟨ b, is_b ⟩
  split_ifs with hb
  · obtain ⟨set_held, set_t⟩ := is_b.mp hb
    step as ⟨ nothing, is_nothing ⟩
    have no_keys : nothing.val = [] := by simp [is_nothing, Array.to_slice, Std.Array.empty]
    step as ⟨ left, ordered, answered ⟩
    · rw [no_keys]; exact List.Pairwise.nil
    refine WP.spec_mono (removable_loop_answers held tenants set_t left 0#usize ?_) ?_
    · refine ⟨by simp, ordered, ?_⟩
      intro k
      rw [answered k, no_keys]
      simp [Has]
    · intro r answer
      exact ⟨fun k hk => (answer.2 k).mp hk, fun _ _ k => answer.2 k⟩
  · refine (WP.spec_ok _).mpr ⟨fun k hk => by simp [Has, alloc.vec.Vec.new] at hk, ?_⟩
    intro sh st
    exact absurd (is_b.mpr ⟨sh, st⟩) hb

/-- **`removable` answers no key a tenant retains, and for sets all the keys held that none does**
(`NothingRetainedIsRemoved` of Spec.lean). -/
theorem nothing_retained_is_removed : NothingRetainedIsRemoved := by
  refine ⟨fun held tenants => ?_, fun held tenants sh st => ?_⟩
  · exact WP.spec_mono (removable_answers held tenants) (fun _ h => h.1)
  · exact WP.spec_mono (removable_answers held tenants) (fun _ h => h.2 sh st)

end ReconcileCore
