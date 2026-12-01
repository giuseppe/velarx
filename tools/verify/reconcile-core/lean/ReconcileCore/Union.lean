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

/-- The first loop of `union` (both lists in play): the keys it has copied are the keys of the
two lists before the places `i` and `j`, and it ends when one list is used up. -/
theorem union_loop0_answers (a b : Slice (alloc.vec.Vec Std.U8))
    (out0 : alloc.vec.Vec (alloc.vec.Vec Std.U8)) (i0 j0 : Std.Usize)
    (inside_a : i0.val ≤ a.length) (inside_b : j0.val ≤ b.length)
    (small : out0.val.length ≤ i0.val + j0.val) (room : a.length + b.length ≤ Usize.max)
    (answered : ∀ k, Has out0.val k ↔ Has (a.val.take i0.val) k ∨ Has (b.val.take j0.val) k) :
    union_loop0 a b out0 i0 j0 ⦃ r =>
      r.2.1.val ≤ a.length ∧ r.2.2.val ≤ b.length ∧
      (r.2.1.val = a.length ∨ r.2.2.val = b.length) ∧
      r.1.val.length ≤ r.2.1.val + r.2.2.val ∧
      ∀ k, Has r.1.val k ↔ Has (a.val.take r.2.1.val) k ∨ Has (b.val.take r.2.2.val) k ⦄ := by
  unfold union_loop0
  apply loop.spec_decr_nat
    (fun (q : alloc.vec.Vec (alloc.vec.Vec Std.U8) × Std.Usize × Std.Usize) =>
      (a.length - q.2.1.val) + (b.length - q.2.2.val))
    (fun (q : alloc.vec.Vec (alloc.vec.Vec Std.U8) × Std.Usize × Std.Usize) =>
      q.2.1.val ≤ a.length ∧ q.2.2.val ≤ b.length ∧ q.1.val.length ≤ q.2.1.val + q.2.2.val ∧
      ∀ k, Has q.1.val k ↔ Has (a.val.take q.2.1.val) k ∨ Has (b.val.take q.2.2.val) k)
  · rintro ⟨out, i, j⟩ ⟨inside_a, inside_b, small, answered⟩
    simp only at inside_a inside_b small answered ⊢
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
        cases o with
        | Less =>
          simp only
          step as ⟨ v2, is_v2 ⟩
          step as ⟨ out1, is_out1 ⟩
          step as ⟨ next, is_next ⟩
          rw [is_v2] at is_out1
          have len1 : out1.val.length = out.val.length + 1 := by rw [is_out1]; simp
          refine ⟨by omega, by omega, by omega, ?_, by omega⟩
          intro k
          rw [is_out1, has_append_one, answered k, is_next, has_take_succ a.val i.val here_a k,
            is_x]
          tauto
        | Equal =>
          have same : x.val = y.val := equal.mp rfl
          simp only
          step as ⟨ v2, is_v2 ⟩
          step as ⟨ out1, is_out1 ⟩
          step as ⟨ next_i, is_next_i ⟩
          step as ⟨ next_j, is_next_j ⟩
          rw [is_v2] at is_out1
          have len1 : out1.val.length = out.val.length + 1 := by rw [is_out1]; simp
          refine ⟨by omega, by omega, by omega, ?_, by omega⟩
          intro k
          rw [is_out1, has_append_one, answered k, is_next_i, is_next_j,
            has_take_succ a.val i.val here_a k, has_take_succ b.val j.val here_b k, is_x]
          have eq : (a.val[i.val]).val = (b.val[j.val]).val := by rw [← is_x, ← is_y]; exact same
          rw [eq]
          tauto
        | Greater =>
          simp only
          step as ⟨ v2, is_v2 ⟩
          step as ⟨ out1, is_out1 ⟩
          step as ⟨ next, is_next ⟩
          rw [is_v2] at is_out1
          have len1 : out1.val.length = out.val.length + 1 := by rw [is_out1]; simp
          refine ⟨by omega, by omega, by omega, ?_, by omega⟩
          intro k
          rw [is_out1, has_append_one, answered k, is_next, has_take_succ b.val j.val here_b k,
            is_y]
          tauto
      · have below_b' : ¬ j < Slice.len b := by scalar_tac
        simp only [below_b', ite_false]
        refine (WP.spec_ok _).mpr ?_
        refine ⟨inside_a, inside_b, Or.inr ?_, small, answered⟩
        simp only
        omega
    · have below_a' : ¬ i < Slice.len a := by scalar_tac
      simp only [below_a', ite_false]
      refine (WP.spec_ok _).mpr ?_
      refine ⟨inside_a, inside_b, Or.inl ?_, small, answered⟩
      simp only
      omega
  · exact ⟨inside_a, inside_b, small, answered⟩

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
the answer has the keys it had and those. -/
theorem union_loop1_answers (a : Slice (alloc.vec.Vec Std.U8))
    (out0 : alloc.vec.Vec (alloc.vec.Vec Std.U8)) (i0 : Std.Usize)
    (inside : i0.val ≤ a.length) (room : out0.val.length + (a.length - i0.val) ≤ Usize.max) :
    union_loop1 a out0 i0 ⦃ r =>
      r.val.length ≤ out0.val.length + (a.length - i0.val) ∧
      ∀ k, Has r.val k ↔ Has out0.val k ∨ Has (a.val.drop i0.val) k ⦄ := by
  unfold union_loop1
  apply loop.spec_decr_nat
    (fun (q : alloc.vec.Vec (alloc.vec.Vec Std.U8) × Std.Usize) => a.length - q.2.val)
    (fun (q : alloc.vec.Vec (alloc.vec.Vec Std.U8) × Std.Usize) =>
      q.2.val ≤ a.length ∧
      q.1.val.length + (a.length - q.2.val) ≤ out0.val.length + (a.length - i0.val) ∧
      ∀ k, Has q.1.val k ∨ Has (a.val.drop q.2.val) k ↔
        Has out0.val k ∨ Has (a.val.drop i0.val) k)
  · rintro ⟨out, i⟩ ⟨inside, room_i, same⟩
    simp only at inside room_i same ⊢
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
      refine ⟨by omega, by omega, ?_, by omega⟩
      intro k
      rw [← same k, is_out1, has_append_one, is_next, has_drop_succ a.val i.val here k, is_x]
      tauto
    · have below' : ¬ i < Slice.len a := by scalar_tac
      simp only [below', ite_false]
      refine (WP.spec_ok _).mpr ?_
      have at_end : i.val = a.length := by omega
      refine ⟨by omega, ?_⟩
      intro k
      rw [← same k]
      rw [at_end, List.drop_of_length_le (by omega)]
      simp [Has]
  · exact ⟨inside, le_refl _, fun k => Iff.rfl⟩


/-- The third loop of `union`, which copies what is left of the second list from the place `i0`:
the answer has the keys it had and those. -/
theorem union_loop2_answers (b : Slice (alloc.vec.Vec Std.U8))
    (out0 : alloc.vec.Vec (alloc.vec.Vec Std.U8)) (i0 : Std.Usize)
    (inside : i0.val ≤ b.length) (room : out0.val.length + (b.length - i0.val) ≤ Usize.max) :
    union_loop2 b out0 i0 ⦃ r =>
      r.val.length ≤ out0.val.length + (b.length - i0.val) ∧
      ∀ k, Has r.val k ↔ Has out0.val k ∨ Has (b.val.drop i0.val) k ⦄ := by
  unfold union_loop2
  apply loop.spec_decr_nat
    (fun (q : alloc.vec.Vec (alloc.vec.Vec Std.U8) × Std.Usize) => b.length - q.2.val)
    (fun (q : alloc.vec.Vec (alloc.vec.Vec Std.U8) × Std.Usize) =>
      q.2.val ≤ b.length ∧
      q.1.val.length + (b.length - q.2.val) ≤ out0.val.length + (b.length - i0.val) ∧
      ∀ k, Has q.1.val k ∨ Has (b.val.drop q.2.val) k ↔
        Has out0.val k ∨ Has (b.val.drop i0.val) k)
  · rintro ⟨out, i⟩ ⟨inside, room_i, same⟩
    simp only at inside room_i same ⊢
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
      refine ⟨by omega, by omega, ?_, by omega⟩
      intro k
      rw [← same k, is_out1, has_append_one, is_next, has_drop_succ b.val i.val here k, is_x]
      tauto
    · have below' : ¬ i < Slice.len b := by scalar_tac
      simp only [below', ite_false]
      refine (WP.spec_ok _).mpr ?_
      have at_end : i.val = b.length := by omega
      refine ⟨by omega, ?_⟩
      intro k
      rw [← same k]
      rw [at_end, List.drop_of_length_le (by omega)]
      simp [Has]
  · exact ⟨inside, le_refl _, fun k => Iff.rfl⟩

/-- **`union` answers exactly the keys of the two lists** (and returns, for two lists that fit in
the places of memory together). -/
theorem union_has (a b : Slice (alloc.vec.Vec Std.U8)) (room : a.length + b.length ≤ Usize.max) :
    union a b ⦃ r => ∀ k, Has r.val k ↔ Has a.val k ∨ Has b.val k ⦄ := by
  unfold union
  refine WP.spec_bind (union_loop0_answers a b (alloc.vec.Vec.new _) 0#usize 0#usize (by simp)
    (by simp) (by simp [alloc.vec.Vec.new]) room (by intro k; simp [Has, alloc.vec.Vec.new])) ?_
  rintro ⟨out, i, j⟩ ⟨inside_a, inside_b, ended, small, answered⟩
  simp only at inside_a inside_b ended small answered ⊢
  refine WP.spec_bind (union_loop1_answers a out i inside_a (by omega)) ?_
  intro out1 ⟨small1, answered1⟩
  refine WP.spec_mono (union_loop2_answers b out1 j inside_b (by omega)) ?_
  · intro r ⟨_, answered2⟩ k
    rw [answered2 k, answered1 k, answered k]
    have ka : Has a.val k ↔ Has (a.val.take i.val) k ∨ Has (a.val.drop i.val) k := by
      rw [← has_append, List.take_append_drop]
    have kb : Has b.val k ↔ Has (b.val.take j.val) k ∨ Has (b.val.drop j.val) k := by
      rw [← has_append, List.take_append_drop]
    rw [ka, kb]
    tauto

end ReconcileCore
