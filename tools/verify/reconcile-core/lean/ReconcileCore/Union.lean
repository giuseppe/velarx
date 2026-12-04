-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof that `union` answers exactly the keys of the two lists, whatever
-- the lists are.
--
-- Why it is needed: `put` adds the keys it takes to the journal with `union`, and the store gives
-- its driver the union of what the tenants retain.  A key lost here would be a key a store removes
-- under an engine.  `union` walks both lists in order and copies the smaller key at each step; when
-- the two keys are the same it copies one and goes on in both.  So every key of either list is
-- copied or is the same as a key copied, which holds for any lists: the order only matters for the
-- answer to be in order, which no claim of Spec.lean needs.
--
-- Read before this file: ReconcileCore/Spec.lean and ReconcileCore/Compare.lean.
--
-- Notation: as in Compare.lean.
import ReconcileCore.Difference
open Aeneas Aeneas.Std Result velarx_reconcile_core
namespace ReconcileCore

/-- The keys of a list with one more key at the end. -/
theorem has_append_one (l : Keys) (x : alloc.vec.Vec Std.U8) (k : List Std.U8) :
    Has (l ++ [x]) k ↔ Has l k ∨ k = x.val := by
  simp only [Has, List.mem_append, List.mem_singleton]
  constructor
  · rintro ⟨y, early | last, is_k⟩
    · exact Or.inl ⟨y, early, is_k⟩
    · exact Or.inr (by rw [← is_k, last])
  · rintro (⟨y, early, is_k⟩ | last)
    · exact ⟨y, Or.inl early, is_k⟩
    · exact ⟨x, Or.inr rfl, last.symm⟩

/-- The keys of two lists put one after the other. -/
theorem has_append (l m : Keys) (k : List Std.U8) : Has (l ++ m) k ↔ Has l k ∨ Has m k := by
  simp only [Has, List.mem_append]
  constructor
  · rintro ⟨y, early | late, is_k⟩
    · exact Or.inl ⟨y, early, is_k⟩
    · exact Or.inr ⟨y, late, is_k⟩
  · rintro (⟨y, early, is_k⟩ | ⟨y, late, is_k⟩)
    · exact ⟨y, Or.inl early, is_k⟩
    · exact ⟨y, Or.inr late, is_k⟩

/-- Keys in order, with one more key after all of them, are in order. -/
theorem isSet_append_one {l : Keys} (ordered : IsSet l) (x : alloc.vec.Vec Std.U8)
    (after : ∀ z ∈ l, Before z.val x.val) : IsSet (l ++ [x]) := by
  unfold IsSet at *
  rw [List.pairwise_append]
  exact ⟨ordered, List.pairwise_singleton _ _, by simpa using after⟩

/-- In a set, the key at `i + 1` is after the key at `i`. -/
theorem set_next_opt {keys : Keys} (ordered : IsSet keys) (i : Nat) (x x' : alloc.vec.Vec Std.U8)
    (hx : keys[i]? = some x) (hx' : keys[i + 1]? = some x') : Before x.val x'.val := by
  have h1 : i < keys.length := by
    by_contra no; rw [List.getElem?_eq_none (by omega)] at hx; cases hx
  have h2 : i + 1 < keys.length := by
    by_contra no; rw [List.getElem?_eq_none (by omega)] at hx'; cases hx'
  rw [List.getElem?_eq_getElem h1] at hx
  rw [List.getElem?_eq_getElem h2] at hx'
  cases hx; cases hx'
  exact set_next ordered i h1 h2

/-- What is after the key at `i` of a set, and what is after what is before it, is after what
is before the key at `i`. -/
theorem before_drop {keys : Keys} (ordered : IsSet keys) (i : Nat) (z : List Std.U8)
    (h : ∀ x, keys[i]? = some x → Before z x.val) : ∀ x ∈ keys.drop i, Before z x.val := by
  intro x hx
  by_cases here : i < keys.length
  · rw [List.drop_eq_getElem_cons here, List.mem_cons] at hx
    have first := h keys[i] (List.getElem?_eq_getElem here)
    rcases hx with is_x | later
    · rw [is_x]; exact first
    · exact before_trans first (set_after ordered i here x later)
  · rw [List.drop_of_length_le (by omega)] at hx
    cases hx

/-- What is in the list from a later place is in the list from an earlier one. -/
theorem mem_drop_of_le {α : Type} (l : List α) {i i0 : Nat} (le : i0 ≤ i) {x : α}
    (h : x ∈ l.drop i) : x ∈ l.drop i0 := by
  have : l.drop i = (l.drop i0).drop (i - i0) := by rw [List.drop_drop]; congr 1; omega
  rw [this] at h
  exact List.mem_of_mem_drop h

/-- What the first loop of `union` keeps in order when both lists are sets: what it has copied is
a set, and every key of it is before the key at the place `i` of the first list and the key at the
place `j` of the second. -/
def Ahead (a b : Slice (alloc.vec.Vec Std.U8)) (out : alloc.vec.Vec (alloc.vec.Vec Std.U8))
    (i j : Nat) : Prop :=
  IsSet a.val → IsSet b.val → IsSet out.val ∧
    (∀ x, a.val[i]? = some x → ∀ z ∈ out.val, Before z.val x.val) ∧
    (∀ y, b.val[j]? = some y → ∀ z ∈ out.val, Before z.val y.val)

/-- The first loop of `union` (both lists in play): the keys it has copied are the keys of the
two lists before the places `i` and `j`, and it ends when one list is used up; for two sets, what
it has copied is a set that is before what is left. -/
theorem union_loop0_answers (a b : Slice (alloc.vec.Vec Std.U8))
    (out0 : alloc.vec.Vec (alloc.vec.Vec Std.U8)) (i0 j0 : Std.Usize)
    (inside_a : i0.val ≤ a.length) (inside_b : j0.val ≤ b.length)
    (small : out0.val.length ≤ i0.val + j0.val) (room : a.length + b.length ≤ Usize.max)
    (answered : ∀ k, Has out0.val k ↔ Has (a.val.take i0.val) k ∨ Has (b.val.take j0.val) k)
    (ahead : Ahead a b out0 i0.val j0.val) :
    union_loop0 a b out0 i0 j0 ⦃ r =>
      r.2.1.val ≤ a.length ∧ r.2.2.val ≤ b.length ∧
      (r.2.1.val = a.length ∨ r.2.2.val = b.length) ∧
      r.1.val.length ≤ r.2.1.val + r.2.2.val ∧
      (∀ k, Has r.1.val k ↔ Has (a.val.take r.2.1.val) k ∨ Has (b.val.take r.2.2.val) k) ∧
      Ahead a b r.1 r.2.1.val r.2.2.val ⦄ := by
  unfold union_loop0
  apply loop.spec_decr_nat
    (fun (q : alloc.vec.Vec (alloc.vec.Vec Std.U8) × Std.Usize × Std.Usize) =>
      (a.length - q.2.1.val) + (b.length - q.2.2.val))
    (fun (q : alloc.vec.Vec (alloc.vec.Vec Std.U8) × Std.Usize × Std.Usize) =>
      q.2.1.val ≤ a.length ∧ q.2.2.val ≤ b.length ∧ q.1.val.length ≤ q.2.1.val + q.2.2.val ∧
      (∀ k, Has q.1.val k ↔ Has (a.val.take q.2.1.val) k ∨ Has (b.val.take q.2.2.val) k) ∧
      Ahead a b q.1 q.2.1.val q.2.2.val)
  · rintro ⟨out, i, j⟩ ⟨inside_a, inside_b, small, answered, ahead⟩
    simp only at inside_a inside_b small answered ahead ⊢
    unfold union_loop0.body
    have la : a.val.length = a.length := rfl
    have lb : b.val.length = b.length := rfl
    by_cases below_a : i.val < a.length
    · have below_a' : i < Slice.len a := by scalar_tac
      simp only [below_a', ite_true]
      by_cases below_b : j.val < b.length
      · have below_b' : j < Slice.len b := by scalar_tac
        simp only [below_b', ite_true]
        step as ⟨ x, is_x ⟩
        step as ⟨ y, is_y ⟩
        step as ⟨ o, is_o ⟩
        obtain ⟨less, equal, greater⟩ := is_o
        have hx : (alloc.vec.Vec.deref x).val = x.val := by simp [alloc.vec.Vec.deref]
        have hy : (alloc.vec.Vec.deref y).val = y.val := by simp [alloc.vec.Vec.deref]
        rw [hx, hy] at less equal greater
        have here_a : i.val < a.val.length := by omega
        have here_b : j.val < b.val.length := by omega
        have at_x : a.val[i.val]? = some x := by rw [is_x]; exact List.getElem?_eq_getElem here_a
        have at_y : b.val[j.val]? = some y := by rw [is_y]; exact List.getElem?_eq_getElem here_b
        cases o with
        | Less =>
          simp only
          step as ⟨ v2, is_v2 ⟩
          step as ⟨ out1, is_out1 ⟩
          step as ⟨ next, is_next ⟩
          rw [is_v2] at is_out1
          have len1 : out1.val.length = out.val.length + 1 := by rw [is_out1]; simp
          refine ⟨by omega, by omega, by omega, ?_, ?_, by omega⟩
          · intro k
            rw [is_out1, has_append_one, answered k, is_next, has_take_succ a.val i.val here_a k,
              is_x]
            tauto
          · intro sa sb
            obtain ⟨sout, oa, ob⟩ := ahead sa sb
            rw [is_out1]
            refine ⟨isSet_append_one sout x (oa x at_x), ?_, ?_⟩
            · intro x' hx' z hz
              rw [is_next] at hx'
              have step_a := set_next_opt sa i.val x x' at_x hx'
              rcases List.mem_append.mp hz with early | last
              · exact before_trans (oa x at_x z early) step_a
              · rw [List.mem_singleton.mp last]; exact step_a
            · intro y' hy' z hz
              have same : y' = y := by rw [at_y] at hy'; exact (Option.some.inj hy').symm
              rw [same]
              rcases List.mem_append.mp hz with early | last
              · exact ob y at_y z early
              · rw [List.mem_singleton.mp last]; exact less.mp rfl
        | Equal =>
          have same : x.val = y.val := equal.mp rfl
          simp only
          step as ⟨ v2, is_v2 ⟩
          step as ⟨ out1, is_out1 ⟩
          step as ⟨ next_i, is_next_i ⟩
          step as ⟨ next_j, is_next_j ⟩
          rw [is_v2] at is_out1
          have len1 : out1.val.length = out.val.length + 1 := by rw [is_out1]; simp
          refine ⟨by omega, by omega, by omega, ?_, ?_, by omega⟩
          · intro k
            rw [is_out1, has_append_one, answered k, is_next_i, is_next_j,
              has_take_succ a.val i.val here_a k, has_take_succ b.val j.val here_b k, is_x]
            have eq : (a.val[i.val]).val = (b.val[j.val]).val := by
              rw [← is_x, ← is_y]; exact same
            rw [eq]
            tauto
          · intro sa sb
            obtain ⟨sout, oa, ob⟩ := ahead sa sb
            rw [is_out1]
            refine ⟨isSet_append_one sout x (oa x at_x), ?_, ?_⟩
            · intro x' hx' z hz
              rw [is_next_i] at hx'
              have step_a := set_next_opt sa i.val x x' at_x hx'
              rcases List.mem_append.mp hz with early | last
              · exact before_trans (oa x at_x z early) step_a
              · rw [List.mem_singleton.mp last]; exact step_a
            · intro y' hy' z hz
              rw [is_next_j] at hy'
              have step_b := set_next_opt sb j.val y y' at_y hy'
              rcases List.mem_append.mp hz with early | last
              · exact before_trans (ob y at_y z early) step_b
              · rw [List.mem_singleton.mp last, same]; exact step_b
        | Greater =>
          simp only
          step as ⟨ v2, is_v2 ⟩
          step as ⟨ out1, is_out1 ⟩
          step as ⟨ next, is_next ⟩
          rw [is_v2] at is_out1
          have len1 : out1.val.length = out.val.length + 1 := by rw [is_out1]; simp
          refine ⟨by omega, by omega, by omega, ?_, ?_, by omega⟩
          · intro k
            rw [is_out1, has_append_one, answered k, is_next, has_take_succ b.val j.val here_b k,
              is_y]
            tauto
          · intro sa sb
            obtain ⟨sout, oa, ob⟩ := ahead sa sb
            rw [is_out1]
            refine ⟨isSet_append_one sout y (ob y at_y), ?_, ?_⟩
            · intro x' hx' z hz
              have same : x' = x := by rw [at_x] at hx'; exact (Option.some.inj hx').symm
              rw [same]
              rcases List.mem_append.mp hz with early | last
              · exact oa x at_x z early
              · rw [List.mem_singleton.mp last]; exact greater.mp rfl
            · intro y' hy' z hz
              rw [is_next] at hy'
              have step_b := set_next_opt sb j.val y y' at_y hy'
              rcases List.mem_append.mp hz with early | last
              · exact before_trans (ob y at_y z early) step_b
              · rw [List.mem_singleton.mp last]; exact step_b
      · have below_b' : ¬ j < Slice.len b := by scalar_tac
        simp only [below_b', ite_false]
        refine (WP.spec_ok _).mpr ?_
        refine ⟨inside_a, inside_b, Or.inr ?_, small, answered, ahead⟩
        simp only
        omega
    · have below_a' : ¬ i < Slice.len a := by scalar_tac
      simp only [below_a', ite_false]
      refine (WP.spec_ok _).mpr ?_
      refine ⟨inside_a, inside_b, Or.inl ?_, small, answered, ahead⟩
      simp only
      omega
  · exact ⟨inside_a, inside_b, small, answered, ahead⟩

/-- A key of what is left from `i` is the key at `i`, or one of what is left from `i + 1`. -/
theorem has_drop_succ (keys : Keys) (i : Nat) (here : i < keys.length) (k : List Std.U8) :
    Has (keys.drop i) k ↔ k = keys[i].val ∨ Has (keys.drop (i + 1)) k := by
  rw [List.drop_eq_getElem_cons here]
  simp only [Has, List.mem_cons]
  constructor
  · rintro ⟨x, first | rest, is_k⟩
    · exact Or.inl (by rw [← is_k, first])
    · exact Or.inr ⟨x, rest, is_k⟩
  · rintro (first | ⟨x, rest, is_k⟩)
    · exact ⟨keys[i], Or.inl rfl, first.symm⟩
    · exact ⟨x, Or.inr rest, is_k⟩

/-- The second loop of `union`, which copies what is left of the first list from the place `i0`:
the answer has the keys it had and those; and when the first list and what is copied so far are
sets, with what is copied before what is left, the answer is a set, and it is before every key
that what was copied and what was left are before. -/
theorem union_loop1_answers (a : Slice (alloc.vec.Vec Std.U8))
    (out0 : alloc.vec.Vec (alloc.vec.Vec Std.U8)) (i0 : Std.Usize)
    (inside : i0.val ≤ a.length) (room : out0.val.length + (a.length - i0.val) ≤ Usize.max) :
    union_loop1 a out0 i0 ⦃ r =>
      r.val.length ≤ out0.val.length + (a.length - i0.val) ∧
      (∀ k, Has r.val k ↔ Has out0.val k ∨ Has (a.val.drop i0.val) k) ∧
      (IsSet a.val → IsSet out0.val →
        (∀ x ∈ a.val.drop i0.val, ∀ z ∈ out0.val, Before z.val x.val) →
        IsSet r.val ∧ ∀ y, (∀ z ∈ out0.val, Before z.val y) →
          (∀ x ∈ a.val.drop i0.val, Before x.val y) → ∀ z ∈ r.val, Before z.val y) ⦄ := by
  unfold union_loop1
  apply loop.spec_decr_nat
    (fun (q : alloc.vec.Vec (alloc.vec.Vec Std.U8) × Std.Usize) => a.length - q.2.val)
    (fun (q : alloc.vec.Vec (alloc.vec.Vec Std.U8) × Std.Usize) =>
      i0.val ≤ q.2.val ∧ q.2.val ≤ a.length ∧
      q.1.val.length + (a.length - q.2.val) ≤ out0.val.length + (a.length - i0.val) ∧
      (∀ k, Has q.1.val k ∨ Has (a.val.drop q.2.val) k ↔
        Has out0.val k ∨ Has (a.val.drop i0.val) k) ∧
      (IsSet a.val → IsSet out0.val →
        (∀ x ∈ a.val.drop i0.val, ∀ z ∈ out0.val, Before z.val x.val) →
        IsSet q.1.val ∧ (∀ x ∈ a.val.drop q.2.val, ∀ z ∈ q.1.val, Before z.val x.val) ∧
        ∀ y, (∀ z ∈ out0.val, Before z.val y) →
          (∀ x ∈ a.val.drop i0.val, Before x.val y) → ∀ z ∈ q.1.val, Before z.val y))
  · rintro ⟨out, i⟩ ⟨from_i0, inside, room_i, same, ordered⟩
    simp only at from_i0 inside room_i same ordered ⊢
    unfold union_loop1.body
    have la : a.val.length = a.length := rfl
    by_cases below : i.val < a.length
    · have below' : i < Slice.len a := by scalar_tac
      simp only [below', ite_true]
      have here : i.val < a.val.length := by omega
      step as ⟨ x, is_x ⟩
      step as ⟨ v1, is_v1 ⟩
      step as ⟨ out1, is_out1 ⟩
      step as ⟨ next, is_next ⟩
      rw [is_v1] at is_out1
      have len1 : out1.val.length = out.val.length + 1 := by rw [is_out1]; simp
      refine ⟨by omega, by omega, by omega, ?_, ?_, by omega⟩
      · intro k
        rw [← same k, is_out1, has_append_one, is_next, has_drop_succ a.val i.val here k, is_x]
        tauto
      · intro sa so hyp
        obtain ⟨sout, ahead, below_y⟩ := ordered sa so hyp
        have x_in : x ∈ a.val.drop i.val := by
          rw [is_x, List.drop_eq_getElem_cons here]; exact List.mem_cons_self
        rw [is_out1]
        refine ⟨isSet_append_one sout x (ahead x x_in), ?_, ?_⟩
        · intro x' hx' z hz
          rw [is_next] at hx'
          rcases List.mem_append.mp hz with early | last
          · exact ahead x' (mem_drop_of_le _ (by omega) hx') z early
          · rw [List.mem_singleton.mp last, is_x]; exact set_after sa i.val here x' hx'
        · intro y before_out before_a z hz
          rcases List.mem_append.mp hz with early | last
          · exact below_y y before_out before_a z early
          · rw [List.mem_singleton.mp last]
            exact before_a x (mem_drop_of_le _ from_i0 x_in)
    · have below' : ¬ i < Slice.len a := by scalar_tac
      simp only [below', ite_false]
      refine (WP.spec_ok _).mpr ?_
      have at_end : i.val = a.length := by omega
      refine ⟨by omega, ?_, ?_⟩
      · intro k
        rw [← same k]
        rw [at_end, List.drop_of_length_le (by omega)]
        simp [Has]
      · intro sa so hyp
        obtain ⟨sout, _, below_y⟩ := ordered sa so hyp
        exact ⟨sout, below_y⟩
  · refine ⟨le_refl _, inside, le_refl _, fun k => Iff.rfl, ?_⟩
    intro sa so hyp
    exact ⟨so, hyp, fun y before_out _ z hz => before_out z hz⟩

/-- The third loop of `union`, which copies what is left of the second list from the place `i0`:
the answer has the keys it had and those, and is a set when the second list and what was copied
are, with what was copied before what is left. -/
theorem union_loop2_answers (b : Slice (alloc.vec.Vec Std.U8))
    (out0 : alloc.vec.Vec (alloc.vec.Vec Std.U8)) (i0 : Std.Usize)
    (inside : i0.val ≤ b.length) (room : out0.val.length + (b.length - i0.val) ≤ Usize.max) :
    union_loop2 b out0 i0 ⦃ r =>
      r.val.length ≤ out0.val.length + (b.length - i0.val) ∧
      (∀ k, Has r.val k ↔ Has out0.val k ∨ Has (b.val.drop i0.val) k) ∧
      (IsSet b.val → IsSet out0.val →
        (∀ x ∈ b.val.drop i0.val, ∀ z ∈ out0.val, Before z.val x.val) → IsSet r.val) ⦄ := by
  unfold union_loop2
  apply loop.spec_decr_nat
    (fun (q : alloc.vec.Vec (alloc.vec.Vec Std.U8) × Std.Usize) => b.length - q.2.val)
    (fun (q : alloc.vec.Vec (alloc.vec.Vec Std.U8) × Std.Usize) =>
      q.2.val ≤ b.length ∧
      q.1.val.length + (b.length - q.2.val) ≤ out0.val.length + (b.length - i0.val) ∧
      (∀ k, Has q.1.val k ∨ Has (b.val.drop q.2.val) k ↔
        Has out0.val k ∨ Has (b.val.drop i0.val) k) ∧
      (IsSet b.val → IsSet out0.val →
        (∀ x ∈ b.val.drop i0.val, ∀ z ∈ out0.val, Before z.val x.val) →
        IsSet q.1.val ∧ ∀ x ∈ b.val.drop q.2.val, ∀ z ∈ q.1.val, Before z.val x.val))
  · rintro ⟨out, i⟩ ⟨inside, room_i, same, ordered⟩
    simp only at inside room_i same ordered ⊢
    unfold union_loop2.body
    have lb : b.val.length = b.length := rfl
    by_cases below : i.val < b.length
    · have below' : i < Slice.len b := by scalar_tac
      simp only [below', ite_true]
      have here : i.val < b.val.length := by omega
      step as ⟨ x, is_x ⟩
      step as ⟨ v1, is_v1 ⟩
      step as ⟨ out1, is_out1 ⟩
      step as ⟨ next, is_next ⟩
      rw [is_v1] at is_out1
      have len1 : out1.val.length = out.val.length + 1 := by rw [is_out1]; simp
      refine ⟨by omega, by omega, ?_, ?_, by omega⟩
      · intro k
        rw [← same k, is_out1, has_append_one, is_next, has_drop_succ b.val i.val here k, is_x]
        tauto
      · intro sb so hyp
        obtain ⟨sout, ahead⟩ := ordered sb so hyp
        have x_in : x ∈ b.val.drop i.val := by
          rw [is_x, List.drop_eq_getElem_cons here]; exact List.mem_cons_self
        rw [is_out1]
        refine ⟨isSet_append_one sout x (ahead x x_in), ?_⟩
        intro x' hx' z hz
        rw [is_next] at hx'
        rcases List.mem_append.mp hz with early | last
        · exact ahead x' (mem_drop_of_le _ (by omega) hx') z early
        · rw [List.mem_singleton.mp last, is_x]; exact set_after sb i.val here x' hx'
    · have below' : ¬ i < Slice.len b := by scalar_tac
      simp only [below', ite_false]
      refine (WP.spec_ok _).mpr ?_
      have at_end : i.val = b.length := by omega
      refine ⟨by omega, ?_, ?_⟩
      · intro k
        rw [← same k]
        rw [at_end, List.drop_of_length_le (by omega)]
        simp [Has]
      · intro sb so hyp
        exact (ordered sb so hyp).1
  · refine ⟨inside, le_refl _, fun k => Iff.rfl, ?_⟩
    intro sb so hyp
    exact ⟨so, hyp⟩

/-- **`union` answers exactly the keys of the two lists** (and returns, for two lists that fit in
the places of memory together), in at most as many places as the two lists have; and it answers a
set when the two lists are sets. -/
theorem union_has (a b : Slice (alloc.vec.Vec Std.U8)) (room : a.length + b.length ≤ Usize.max) :
    union a b ⦃ r => (∀ k, Has r.val k ↔ Has a.val k ∨ Has b.val k) ∧
      r.val.length ≤ a.length + b.length ∧ (IsSet a.val → IsSet b.val → IsSet r.val) ⦄ := by
  unfold union
  refine WP.spec_bind (union_loop0_answers a b (alloc.vec.Vec.new _) 0#usize 0#usize (by simp)
    (by simp) (by simp [alloc.vec.Vec.new]) room (by intro k; simp [Has, alloc.vec.Vec.new])
    (by
      intro _ _
      refine ⟨List.Pairwise.nil, ?_, ?_⟩ <;> simp [alloc.vec.Vec.new])) ?_
  rintro ⟨out, i, j⟩ ⟨inside_a, inside_b, ended, small, answered, ahead⟩
  simp only at inside_a inside_b ended small answered ahead ⊢
  refine WP.spec_bind (union_loop1_answers a out i inside_a (by omega)) ?_
  intro out1 ⟨small1, answered1, ordered1⟩
  refine WP.spec_mono (union_loop2_answers b out1 j inside_b (by omega)) ?_
  intro r ⟨small2, answered2, ordered2⟩
  refine ⟨?_, by omega, ?_⟩
  · intro k
    rw [answered2 k, answered1 k, answered k]
    have ka : Has a.val k ↔ Has (a.val.take i.val) k ∨ Has (a.val.drop i.val) k := by
      rw [← has_append, List.take_append_drop]
    have kb : Has b.val k ↔ Has (b.val.take j.val) k ∨ Has (b.val.drop j.val) k := by
      rw [← has_append, List.take_append_drop]
    rw [ka, kb]
    clear ahead ordered1 ordered2
    tauto
  · intro sa sb
    obtain ⟨sout, oa, ob⟩ := ahead sa sb
    have after_a : ∀ x ∈ a.val.drop i.val, ∀ z ∈ out.val, Before z.val x.val := fun x hx z hz =>
      before_drop sa i.val z.val (fun x' hx' => oa x' hx' z hz) x hx
    obtain ⟨sout1, below1⟩ := ordered1 sa sout after_a
    refine ordered2 sb sout1 ?_
    intro y hy z hz
    have from_out : ∀ z ∈ out.val, Before z.val y.val := fun z hz =>
      before_drop sb j.val z.val (fun y' hy' => ob y' hy' z hz) y hy
    refine below1 y.val from_out ?_ z hz
    intro x hx
    have la : a.val.length = a.length := rfl
    have lb : b.val.length = b.length := rfl
    rcases ended with at_a | at_b
    · rw [at_a, List.drop_of_length_le (by omega)] at hx
      cases hx
    · rw [at_b, List.drop_of_length_le (by omega)] at hy
      cases hy

end ReconcileCore
