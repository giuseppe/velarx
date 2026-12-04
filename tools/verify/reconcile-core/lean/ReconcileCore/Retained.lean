-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof that `retained` answers the keys of one tenant and
-- `retained_by_any` the keys of all the tenants (`RetainedByAnyIsExact` of Spec.lean), and that
-- both answer a set when the lists are sets.
--
-- Why it is needed: a collection and a sweep hand the driver of the store what `retained_by_any`
-- answers as what to keep, and the driver removes the rest.  A key of a tenant left out of the
-- answer, the first tenant's say, would be removed under its engine.  `retained` joins the three
-- lists of a tenant with two `union`s, and `retained_by_any` joins what each tenant retains into
-- what it has so far, one tenant after the other; the loop keeps true, at every round, that what it
-- has is the keys retained by the tenants before the place `t`.
--
-- Read before this file: ReconcileCore/Spec.lean and ReconcileCore/Union.lean.
--
-- Notation: as in Union.lean; `tenants.take t` are the first `t` tenants.
import ReconcileCore.Union
open Aeneas Aeneas.Std Result velarx_reconcile_core
namespace ReconcileCore

/-- `retained` answers the keys of the three lists of the tenant, in at most as many places as they
have, and a set when they are sets. -/
theorem retained_answers (t : Tenant) (room : Size t ≤ Usize.max) :
    retained t ⦃ r => (∀ k, Has r.val k ↔ Retains t k) ∧ r.val.length ≤ Size t ∧
      (Sets t → IsSet r.val) ⦄ := by
  unfold retained
  have hk : (alloc.vec.Vec.deref t.keep).val = t.keep.val := by simp [alloc.vec.Vec.deref]
  have hv : (alloc.vec.Vec.deref t.live).val = t.live.val := by simp [alloc.vec.Vec.deref]
  have hj : (alloc.vec.Vec.deref t.journal).val = t.journal.val := by simp [alloc.vec.Vec.deref]
  have lk : (alloc.vec.Vec.deref t.keep).length = t.keep.val.length := by
    simp [alloc.vec.Vec.deref]
  have lv : (alloc.vec.Vec.deref t.live).length = t.live.val.length := by
    simp [alloc.vec.Vec.deref]
  have lj : (alloc.vec.Vec.deref t.journal).length = t.journal.val.length := by
    simp [alloc.vec.Vec.deref]
  unfold Size at room
  refine WP.spec_bind (union_has (alloc.vec.Vec.deref t.keep) (alloc.vec.Vec.deref t.live)
    (by omega)) ?_
  intro v ⟨answered, small, ordered⟩
  have lv1 : (alloc.vec.Vec.deref v).length = v.val.length := by simp [alloc.vec.Vec.deref]
  have hv1 : (alloc.vec.Vec.deref v).val = v.val := by simp [alloc.vec.Vec.deref]
  refine WP.spec_mono (union_has (alloc.vec.Vec.deref v) (alloc.vec.Vec.deref t.journal)
    (by omega)) ?_
  intro r ⟨answered1, small1, ordered1⟩
  refine ⟨?_, by unfold Size; omega, ?_⟩
  · intro k
    rw [answered1 k, hv1, hj, answered k, hk, hv]
    simp only [Retains]
    tauto
  · rintro ⟨sk, sl, sj⟩
    refine ordered1 ?_ (by rw [hj]; exact sj)
    rw [hv1]
    exact ordered (by rw [hk]; exact sk) (by rw [hv]; exact sl)

/-- The keys of the tenants of the first `t` places have as many as the sum of their sizes. -/
theorem prefix_sum_succ (tenants : List Tenant) (t : Nat) (here : t < tenants.length) :
    ((tenants.take (t + 1)).map Size).sum = ((tenants.take t).map Size).sum + Size tenants[t] := by
  rw [List.take_add_one, List.getElem?_eq_getElem here, Option.toList_some, List.map_append,
    List.sum_append]
  simp

/-- The sizes of the tenants of the first `t` places are at most the sizes of all. -/
theorem prefix_sum_le (tenants : List Tenant) (t : Nat) :
    ((tenants.take t).map Size).sum ≤ (tenants.map Size).sum := by
  conv_rhs => rw [← List.take_append_drop t tenants]
  rw [List.map_append, List.sum_append]
  omega

/-- Some tenant of the first `t + 1` has the property exactly when one of the first `t` has it or
the tenant at `t` does. -/
theorem exists_take_succ (l : List Tenant) (t : Nat) (here : t < l.length) (P : Tenant → Prop) :
    (∃ w ∈ l.take (t + 1), P w) ↔ (∃ w ∈ l.take t, P w) ∨ P l[t] := by
  rw [List.take_add_one, List.getElem?_eq_getElem here, Option.toList_some]
  simp only [List.mem_append, List.mem_singleton]
  constructor
  · rintro ⟨w, early | last, p⟩
    · exact Or.inl ⟨w, early, p⟩
    · exact Or.inr (by rw [← last]; exact p)
  · rintro (⟨w, early, p⟩ | last)
    · exact ⟨w, Or.inl early, p⟩
    · exact ⟨l[t], Or.inr rfl, last⟩

/-- The loop of `retained_by_any` from the tenant `t0`: it joins what each tenant retains into
`all`. -/
theorem retained_by_any_loop_answers (tenants : Slice Tenant)
    (room : (tenants.val.map Size).sum ≤ Usize.max)
    (all0 : alloc.vec.Vec (alloc.vec.Vec Std.U8)) (t0 : Std.Usize)
    (start : t0.val ≤ tenants.length ∧
      all0.val.length ≤ ((tenants.val.take t0.val).map Size).sum ∧
      (∀ k, Has all0.val k ↔ ∃ u ∈ tenants.val.take t0.val, Retains u k) ∧
      ((∀ u ∈ tenants.val, Sets u) → IsSet all0.val)) :
    retained_by_any_loop tenants all0 t0 ⦃ r =>
      (∀ k, Has r.val k ↔ ∃ u ∈ tenants.val, Retains u k) ∧
      ((∀ u ∈ tenants.val, Sets u) → IsSet r.val) ⦄ := by
  unfold retained_by_any_loop
  apply loop.spec_decr_nat
    (fun (q : alloc.vec.Vec (alloc.vec.Vec Std.U8) × Std.Usize) => tenants.length - q.2.val)
    (fun (q : alloc.vec.Vec (alloc.vec.Vec Std.U8) × Std.Usize) =>
      q.2.val ≤ tenants.length ∧ q.1.val.length ≤ ((tenants.val.take q.2.val).map Size).sum ∧
      (∀ k, Has q.1.val k ↔ ∃ u ∈ tenants.val.take q.2.val, Retains u k) ∧
      ((∀ u ∈ tenants.val, Sets u) → IsSet q.1.val))
  · rintro ⟨all, t⟩ ⟨inside, small, answered, ordered⟩
    simp only at inside small answered ordered ⊢
    unfold retained_by_any_loop.body
    by_cases below : t.val < tenants.length
    · have below' : t < Slice.len tenants := by scalar_tac
      simp only [below', ite_true]
      have here : t.val < tenants.val.length := by omega
      step as ⟨ u, is_u ⟩
      have in_t : u ∈ tenants.val := by rw [is_u]; exact List.getElem_mem here
      have sum_succ := prefix_sum_succ tenants.val t.val here
      have sum_le := prefix_sum_le tenants.val (t.val + 1)
      rw [← is_u] at sum_succ
      refine WP.spec_bind (retained_answers u (by omega)) ?_
      intro v ⟨answered_v, small_v, ordered_v⟩
      have hl : (alloc.vec.Vec.deref all).length = all.val.length := by simp [alloc.vec.Vec.deref]
      have hv : (alloc.vec.Vec.deref v).length = v.val.length := by simp [alloc.vec.Vec.deref]
      have hl' : (alloc.vec.Vec.deref all).val = all.val := by simp [alloc.vec.Vec.deref]
      have hv' : (alloc.vec.Vec.deref v).val = v.val := by simp [alloc.vec.Vec.deref]
      refine WP.spec_bind (union_has (alloc.vec.Vec.deref all) (alloc.vec.Vec.deref v)
        (by omega)) ?_
      intro all1 ⟨answered1, small1, ordered1⟩
      step as ⟨ next, is_next ⟩
      refine ⟨by scalar_tac, by rw [is_next]; omega, ?_, ?_, by scalar_tac⟩
      · intro k
        rw [answered1 k, hl', hv', is_next, exists_take_succ _ _ here, answered k, answered_v k,
          ← is_u]
      · intro sets
        exact ordered1 (by rw [hl']; exact ordered sets)
          (by rw [hv']; exact ordered_v (sets u in_t))
    · have below' : ¬ t.val < tenants.length := below
      have below'' : ¬ t < Slice.len tenants := by scalar_tac
      simp only [below'', ite_false]
      refine (WP.spec_ok _).mpr ?_
      have at_end : t.val = tenants.length := by omega
      have len_t : tenants.val.length = tenants.length := rfl
      refine ⟨?_, ordered⟩
      intro k
      rw [answered k, at_end, List.take_of_length_le (by omega)]
  · exact start

/-- **`retained_by_any` answers exactly the keys some tenant retains**, in at most as many places
as the lists have, and a set when the lists are sets. -/
theorem retained_by_any_answers (tenants : Slice Tenant)
    (room : (tenants.val.map Size).sum ≤ Usize.max) :
    retained_by_any tenants ⦃ r =>
      (∀ k, Has r.val k ↔ ∃ u ∈ tenants.val, Retains u k) ∧
      ((∀ u ∈ tenants.val, Sets u) → IsSet r.val) ⦄ := by
  unfold retained_by_any
  refine retained_by_any_loop_answers tenants room (alloc.vec.Vec.new _) 0#usize ?_
  refine ⟨by simp, by simp [alloc.vec.Vec.new], ?_, fun _ => ?_⟩
  · intro k; simp [Has, alloc.vec.Vec.new]
  · simp [IsSet, alloc.vec.Vec.new]

/-- **`retained_by_any` answers exactly the keys some tenant retains** (`RetainedByAnyIsExact` of
Spec.lean). -/
theorem retained_by_any_is_exact : RetainedByAnyIsExact := by
  unfold RetainedByAnyIsExact
  exact ⟨fun t room => WP.spec_mono (retained_answers t room) (fun _ h => h.1),
    fun tenants room => WP.spec_mono (retained_by_any_answers tenants room) (fun _ h => h.1)⟩

end ReconcileCore
