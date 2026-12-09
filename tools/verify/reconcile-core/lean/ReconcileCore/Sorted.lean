-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof that `is_set` answers `true` exactly for a set, and that
-- `are_sets` answers `true` exactly when `held` and the three lists of every tenant are sets.
--
-- Why it is needed: a merge of two lists is right only for sets, so `removable` first asks
-- `are_sets` and answers nothing when it says no; with this, what `removable` answers is never a
-- key some tenant retains, whatever lists it is given (only that it answers ALL the keys it should
-- needs sets).  `is_set` walks the list once, comparing each key with the one before it; that
-- is enough because the order of keys is transitive (Order.lean).
--
-- Read before this file: ReconcileCore/Spec.lean, ReconcileCore/Compare.lean and
-- ReconcileCore/Order.lean.
--
-- Notation: as in Compare.lean; `l[i]` is the element of `l` at the place `i`.
import ReconcileCore.Compare
import ReconcileCore.Verdict
open Aeneas Aeneas.Std Result velarx_reconcile_core
namespace ReconcileCore

/-- `!=` against `Less` answers whether the order is not `Less`. -/
@[step]
theorem order_ne_less (o : Order) :
    core.cmp.PartialEq.ne.trait_default Order.Insts.CoreCmpPartialEqOrder o Order.Less ⦃ b =>
      b = true ↔ o ≠ Order.Less ⦄ := by
  cases o <;>
    simp [core.cmp.PartialEq.ne.trait_default, core.cmp.PartialEq.ne.default,
      Order.Insts.CoreCmpPartialEqOrder.eq] <;>
    simp [Order.read_discriminant]

/-- A list of keys is a set exactly when each key is before the next. -/
theorem isSet_iff_next (keys : Keys) :
    IsSet keys ↔ ∀ (i : Nat) (h : i + 1 < keys.length),
      Before keys[i].val keys[i + 1].val := by
  have trans : Trans (fun (x y : alloc.vec.Vec Std.U8) => Before x.val y.val)
      (fun (x y : alloc.vec.Vec Std.U8) => Before x.val y.val)
      (fun (x y : alloc.vec.Vec Std.U8) => Before x.val y.val) :=
    ⟨fun a b => before_trans a b⟩
  unfold IsSet
  rw [← List.isChain_iff_pairwise (R := fun (x y : alloc.vec.Vec Std.U8) => Before x.val y.val)]
  exact List.isChain_iff_getElem

/-- Two ways to write the place after `j` are the same key. -/
theorem next_eq {keys : Keys} {j i : Nat} (e : j + 1 = i) (h1 : j + 1 < keys.length)
    (h2 : i < keys.length) :
    Before keys[j].val keys[j + 1].val ↔ Before keys[j].val keys[i].val := by
  subst e
  exact Iff.rfl

/-- Two places that are the same number have the same key. -/
theorem get_eq {α : Type} {l : List α} {a b : Nat} (e : a = b) (ha : a < l.length)
    (hb : b < l.length) : l[a] = l[b] := by
  subst e
  rfl

/-- The loop of `is_set`: from the place `i0` it answers whether each key from `i0` is after the
one before it. -/
theorem is_set_loop_answers (keys : Slice (alloc.vec.Vec Std.U8)) (i0 : Std.Usize)
    (start : 1 ≤ i0.val ∧ ∀ (j : Nat) (h : j + 1 < keys.val.length), j + 1 < i0.val →
      Before keys.val[j].val keys.val[j + 1].val) :
    is_set_loop keys i0 ⦃ b => b = true ↔ ∀ (j : Nat) (h : j + 1 < keys.val.length),
      Before keys.val[j].val keys.val[j + 1].val ⦄ := by
  unfold is_set_loop
  apply loop.spec_decr_nat
    (fun (i : Std.Usize) => keys.length - i.val)
    (fun (i : Std.Usize) => 1 ≤ i.val ∧ ∀ (j : Nat) (h : j + 1 < keys.val.length),
      j + 1 < i.val → Before keys.val[j].val keys.val[j + 1].val)
  · intro i ⟨one, done⟩
    unfold is_set_loop.body
    have len_t : keys.val.length = keys.length := rfl
    by_cases below : i.val < keys.length
    · have below' : i < Slice.len keys := by scalar_tac
      simp only [below', ite_true]
      step as ⟨ i2, is_i2 ⟩
      step as ⟨ v, is_v ⟩
      step as ⟨ v1, is_v1 ⟩
      step as ⟨ o, said ⟩
      step as ⟨ b, is_b ⟩
      have in1 : i.val - 1 < keys.val.length := by omega
      have in2 : i.val < keys.val.length := by omega
      have hv : (alloc.vec.Vec.deref v).val = keys.val[i.val - 1].val := by
        have h0 : (alloc.vec.Vec.deref v).val = v.val := by simp [alloc.vec.Vec.deref]
        rw [h0, is_v, get_eq (l := keys.val) is_i2 (by omega) in1]
      have hv1 : (alloc.vec.Vec.deref v1).val = keys.val[i.val].val := by
        have h0 : (alloc.vec.Vec.deref v1).val = v1.val := by simp [alloc.vec.Vec.deref]
        rw [h0, is_v1]
      rw [hv, hv1] at said
      have e : i.val - 1 + 1 = i.val := by omega
      split_ifs with hb
      · refine (WP.spec_ok _).mpr ⟨fun h => (by cases h), fun all => ?_⟩
        have not_less : o ≠ Order.Less := is_b.mp hb
        have is_before := (next_eq e (by omega) in2).mp (all (i.val - 1) (by omega))
        exact False.elim (not_less (said.1.mpr is_before))
      · step as ⟨ next, is_next ⟩
        have is_less : Before keys.val[i.val - 1].val keys.val[i.val].val := by
          apply said.1.mp
          by_contra no
          exact hb (is_b.mpr no)
        refine ⟨by scalar_tac, fun j hj hnext => ?_, by scalar_tac⟩
        by_cases old : j + 1 < i.val
        · exact done j hj old
        · have e3 : j = i.val - 1 := by omega
          subst e3
          exact (next_eq e (by omega) in2).mpr is_less
    · have below' : ¬ i < Slice.len keys := by scalar_tac
      simp only [below', ite_false]
      refine (WP.spec_ok _).mpr ⟨fun _ j hj => done j hj (by omega), fun _ => rfl⟩
  · exact start

/-- **`is_set` answers `true` exactly for a set.** -/
@[step]
theorem is_set_says (keys : Slice (alloc.vec.Vec Std.U8)) :
    is_set keys ⦃ b => b = true ↔ IsSet keys.val ⦄ := by
  unfold is_set
  refine WP.spec_mono (is_set_loop_answers keys 1#usize ⟨by simp, fun j _ h => by simp at h⟩) ?_
  intro b h
  rw [h, isSet_iff_next]

/-- `tenant_is_sets` answers `true` exactly when the three lists of the tenant are sets. -/
@[step]
theorem tenant_is_sets_says (t : Tenant) : tenant_is_sets t ⦃ b => b = true ↔ Sets t ⦄ := by
  unfold tenant_is_sets
  step as ⟨ b, is_b ⟩
  have kb : b = true ↔ IsSet t.keep.val := is_b.trans (by simp [alloc.vec.Vec.deref])
  split_ifs with hb
  · step as ⟨ b1, is_b1 ⟩
    have lb : b1 = true ↔ IsSet t.live.val := is_b1.trans (by simp [alloc.vec.Vec.deref])
    split_ifs with hb1
    · step as ⟨ b2, is_b2 ⟩
      have jb : b2 = true ↔ IsSet t.journal.val := is_b2.trans (by simp [alloc.vec.Vec.deref])
      constructor
      · intro h
        exact ⟨kb.mp hb, lb.mp hb1, jb.mp h⟩
      · rintro ⟨_, _, j⟩
        exact jb.mpr j
    · refine (WP.spec_ok _).mpr ⟨fun h => (by cases h), ?_⟩
      rintro ⟨_, l, _⟩
      exact absurd (lb.mpr l) hb1
  · refine (WP.spec_ok _).mpr ⟨fun h => (by cases h), ?_⟩
    rintro ⟨k, _, _⟩
    exact absurd (kb.mpr k) hb

/-- The loop of `are_sets` from the tenant `t0`: whether the tenants from `t0` on have sets. -/
theorem are_sets_loop_answers (tenants : Slice Tenant) (t0 : Std.Usize)
    (start : ∀ (j : Nat) (h : j < tenants.val.length), t0.val ≤ j → j < t0.val →
      Sets tenants.val[j]) :
    are_sets_loop tenants t0 ⦃ b => b = true ↔
      ∀ (j : Nat) (h : j < tenants.val.length), t0.val ≤ j → Sets tenants.val[j] ⦄ := by
  unfold are_sets_loop
  apply loop.spec_decr_nat
    (fun (t : Std.Usize) => tenants.length - t.val)
    (fun (t : Std.Usize) => t0.val ≤ t.val ∧
      ∀ (j : Nat) (h : j < tenants.val.length), t0.val ≤ j → j < t.val → Sets tenants.val[j])
  · intro t ⟨from_t0, done⟩
    unfold are_sets_loop.body
    have len_t : tenants.val.length = tenants.length := rfl
    by_cases below : t.val < tenants.length
    · have below' : t < Slice.len tenants := by scalar_tac
      simp only [below', ite_true]
      step as ⟨ u, is_u ⟩
      step as ⟨ b, is_b ⟩
      have bt : t.val < tenants.val.length := by omega
      have is_u' : u = tenants.val[t.val]'bt := is_u
      split_ifs with hb
      · step as ⟨ next, is_next ⟩
        have sets_u : Sets (tenants.val[t.val]'bt) := by rw [← is_u']; exact is_b.mp hb
        refine ⟨by scalar_tac, fun j hj lo hnext => ?_, by scalar_tac⟩
        by_cases old : j < t.val
        · exact done j hj lo old
        · have e : j = t.val := by omega
          subst e
          exact sets_u
      · refine (WP.spec_ok _).mpr ⟨fun h => (by cases h), fun all => ?_⟩
        have := all t.val bt from_t0
        rw [← is_u'] at this
        exact False.elim (hb (is_b.mpr this))
    · have below' : ¬ t < Slice.len tenants := by scalar_tac
      simp only [below', ite_false]
      refine (WP.spec_ok _).mpr ⟨fun _ j hj lo => done j hj lo (by omega), fun _ => rfl⟩
  · exact ⟨le_refl _, start⟩

/-- **`are_sets` answers `true` exactly when `held` and the three lists of every tenant are
sets.** -/
@[step]
theorem are_sets_says (held : Slice (alloc.vec.Vec Std.U8)) (tenants : Slice Tenant) :
    are_sets held tenants ⦃ b =>
      b = true ↔ IsSet held.val ∧ ∀ t ∈ tenants.val, Sets t ⦄ := by
  unfold are_sets
  step as ⟨ b, is_b ⟩
  split_ifs with hb
  · refine WP.spec_mono (are_sets_loop_answers tenants 0#usize (fun j _ _ h => by simp at h)) ?_
    intro r h
    rw [h]
    constructor
    · intro all
      refine ⟨is_b.mp hb, fun t ht => ?_⟩
      obtain ⟨j, small, e⟩ := List.mem_iff_getElem.mp ht
      rw [← e]
      exact all j small (by simp)
    · rintro ⟨_, all⟩ j small _
      exact all _ (List.getElem_mem small)
  · refine (WP.spec_ok _).mpr ⟨fun h => (by cases h), fun ⟨s, _⟩ => ?_⟩
    exact False.elim (hb (is_b.mpr s))

end ReconcileCore
