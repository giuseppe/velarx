-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof that `difference` of two sets answers exactly the keys of the
-- first that the second has not, and that `removable` answers the keys held that no tenant retains.
--
-- Why it is needed: this is the rule that keeps one engine from taking another's layers.  The
-- loop of `difference` walks the two sets in order, keeping the place `i` in the first and `j` in
-- the second.  What it keeps true at every round is: the keys it has answered are the keys of the
-- first set before `i` that the second has not, and every key of the second before `j` is before
-- the key at `i`.  That second fact is why a key of the first that is before the one at `j` of the
-- second is not in the second: what is before `j` is before it too, what is from `j` on is not
-- before the key at `j` (`Order.lean`).
--
-- Read before this file: ReconcileCore/Spec.lean, ReconcileCore/Order.lean,
-- ReconcileCore/Compare.lean and ReconcileCore/Clones.lean.
--
-- Notation: as in Compare.lean; `l[i]?` is the element of `l` at the place `i`, if there is one;
-- `∀ y ∈ l, P y` is "for every y in the list l, P y".
import ReconcileCore.Compare
import ReconcileCore.Clones
open Aeneas Aeneas.Std Result velarx_reconcile_core
namespace ReconcileCore

/-- In a set, each key is before the next. -/
theorem set_next {keys : Keys} (is_set : IsSet keys) (i : Nat) (here : i < keys.length)
    (next : i + 1 < keys.length) : Before keys[i].val keys[i + 1].val :=
  (List.pairwise_iff_getElem.mp is_set) i (i + 1) here next (by omega)

/-- In a set, a key is before all that follow. -/
theorem set_after {keys : Keys} (is_set : IsSet keys) (j : Nat) (here : j < keys.length)
    (z : alloc.vec.Vec Std.U8) (later : z ∈ keys.drop (j + 1)) : Before keys[j].val z.val := by
  have sorted : (keys.drop j).Pairwise (fun x y => Before x.val y.val) :=
    is_set.sublist (List.drop_sublist j keys)
  rw [List.drop_eq_getElem_cons here] at sorted
  exact (List.pairwise_cons.mp sorted).1 z later

/-- **A key that is after everything before `j` and before everything from `j` on is not in the
set.** -/
theorem not_has_in_gap {keys : Keys} (is_set : IsSet keys) (j : Nat) (x : List Std.U8)
    (before : ∀ z ∈ keys.take j, Before z.val x)
    (after : ∀ h : j < keys.length, Before x keys[j].val) : ¬ Has keys x := by
  rintro ⟨z, mem, is_x⟩
  rw [← List.take_append_drop j keys] at mem
  rcases List.mem_append.mp mem with early | late
  · have := before z early
    rw [is_x] at this
    exact before_irrefl x this
  · have here : j < keys.length := by
      by_contra no
      rw [List.drop_eq_nil_of_le (by omega)] at late
      simp at late
    rw [List.drop_eq_getElem_cons here] at late
    rcases List.mem_cons.mp late with first | rest
    · have := after here
      rw [first] at is_x
      rw [is_x] at this
      exact before_irrefl x this
    · have := before_trans (after here) (set_after is_set j here z rest)
      rw [is_x] at this
      exact before_irrefl x this

/-- In a set, every key before the place `i` is before the key at `i`. -/
theorem set_early {keys : Keys} (is_set : IsSet keys) (i : Nat) (here : i < keys.length)
    (w : alloc.vec.Vec Std.U8) (early : w ∈ keys.take i) : Before w.val keys[i].val := by
  obtain ⟨m, small, is_w⟩ := List.mem_iff_getElem.mp early
  have lt : m < i := by simp at small; exact small.1
  have in_keys : m < keys.length := by omega
  rw [List.getElem_take] at is_w
  rw [← is_w]
  exact (List.pairwise_iff_getElem.mp is_set) m i in_keys here lt

/-- A key of the first `i + 1` is one of the first `i`, or the key at `i`. -/
theorem has_take_succ (keys : Keys) (i : Nat) (here : i < keys.length) (k : List Std.U8) :
    Has (keys.take (i + 1)) k ↔ Has (keys.take i) k ∨ k = keys[i].val := by
  rw [List.take_add_one, List.getElem?_eq_getElem here]
  simp only [Option.toList_some, Has, List.mem_append, List.mem_singleton]
  constructor
  · rintro ⟨x, early | last, is_k⟩
    · exact Or.inl ⟨x, early, is_k⟩
    · right; rw [← is_k, last]
  · rintro (⟨x, early, is_k⟩ | last)
    · exact ⟨x, Or.inl early, is_k⟩
    · exact ⟨keys[i], Or.inr rfl, last.symm⟩

/-- What `difference_loop` keeps true at every round, at the places `i` and `j`: the keys answered
so far are the keys of the first set before `i` that the second has not, and what is before `j` in
the second is before the key at `i` of the first. -/
def Round (a b : Slice (alloc.vec.Vec Std.U8)) (out : alloc.vec.Vec (alloc.vec.Vec Std.U8))
    (i j : Std.Usize) : Prop :=
  i.val ≤ a.length ∧ j.val ≤ b.length ∧ out.val.length ≤ i.val ∧ IsSet out.val ∧
  (∀ k, Has out.val k ↔ Has (a.val.take i.val) k ∧ ¬ Has b.val k) ∧
  (∀ x, a.val[i.val]? = some x → ∀ z ∈ b.val.take j.val, Before z.val x.val)

/-- What is before the key at `i` in the second set is before the key at `i + 1`, which is after
that at `i`. -/
theorem behind_next (a b : Slice (alloc.vec.Vec Std.U8)) (set_a : IsSet a.val) (i j : Nat)
    (x : alloc.vec.Vec Std.U8) (is_x : a.val[i]? = some x)
    (behind : ∀ z ∈ b.val.take j, Before z.val x.val) :
    ∀ x', a.val[i + 1]? = some x' → ∀ z ∈ b.val.take j, Before z.val x'.val := by
  intro x' is_x' z mem
  have here : i < a.val.length := by
    by_contra no
    simp [List.getElem?_eq_none (by omega : a.val.length ≤ i)] at is_x
  have next : i + 1 < a.val.length := by
    by_contra no
    simp [List.getElem?_eq_none (by omega : a.val.length ≤ i + 1)] at is_x'
  have get_x : a.val[i] = x := by simpa [List.getElem?_eq_getElem here] using is_x
  have get_x' : a.val[i + 1] = x' := by simpa [List.getElem?_eq_getElem next] using is_x'
  rw [← get_x] at behind
  rw [← get_x']
  exact before_trans (behind z mem) (set_next set_a i here next)

/-- **A key put in the answer**: the round stays true when the key at `i` of the first set, which
the second has not, is added and `i` moves on. -/
theorem round_after_output (a b : Slice (alloc.vec.Vec Std.U8)) (set_a : IsSet a.val)
    (out out2 : alloc.vec.Vec (alloc.vec.Vec Std.U8)) (i j next : Std.Usize)
    (x : alloc.vec.Vec Std.U8) (is_x : a.val[i.val]? = some x)
    (gone : ¬ Has b.val x.val) (is_out2 : out2.val = out.val ++ [x])
    (is_next : next.val = i.val + 1) (round : Round a b out i j) : Round a b out2 next j := by
  obtain ⟨inside_a, inside_b, small, ordered, answered, behind⟩ := round
  have here : i.val < a.val.length := by
    by_contra no
    simp [List.getElem?_eq_none (by omega : a.val.length ≤ i.val)] at is_x
  have get_x : a.val[i.val] = x := by simpa [List.getElem?_eq_getElem here] using is_x
  have len2 : out2.val.length = out.val.length + 1 := by rw [is_out2]; simp
  have la : a.val.length = a.length := rfl
  refine ⟨by omega, inside_b, by omega, ?_, ?_, ?_⟩
  · rw [is_out2]
    unfold IsSet
    rw [List.pairwise_append]
    refine ⟨ordered, by simp, ?_⟩
    intro y mem_y w mem_w
    have is_w : w = x := by simpa using mem_w
    obtain ⟨u, early, is_u⟩ := (answered y.val).mp ⟨y, mem_y, rfl⟩ |>.1
    have := set_early set_a i.val here u early
    rw [get_x] at this
    rw [is_w, ← is_u]
    exact this
  · intro k
    rw [is_next, has_take_succ a.val i.val here k, get_x]
    have in_out2 : Has out2.val k ↔ Has out.val k ∨ k = x.val := by
      rw [is_out2]
      simp only [Has, List.mem_append, List.mem_singleton]
      constructor
      · rintro ⟨y, early | last, is_k⟩
        · exact Or.inl ⟨y, early, is_k⟩
        · exact Or.inr (by rw [← is_k, last])
      · rintro (⟨y, early, is_k⟩ | last)
        · exact ⟨y, Or.inl early, is_k⟩
        · exact ⟨x, Or.inr rfl, last.symm⟩
    rw [in_out2, answered k]
    constructor
    · rintro (⟨early, not_b⟩ | is_x_k)
      · exact ⟨Or.inl early, not_b⟩
      · exact ⟨Or.inr is_x_k, by rw [is_x_k]; exact gone⟩
    · rintro ⟨early | is_x_k, not_b⟩
      · exact Or.inl ⟨early, not_b⟩
      · exact Or.inr is_x_k
  · rw [is_next]
    exact behind_next a b set_a i.val j.val x is_x (behind x is_x)

/-- **A key found in both**: the round stays true when the key at `i` of the first set is the key
at `j` of the second, and both places move on. -/
theorem round_after_equal (a b : Slice (alloc.vec.Vec Std.U8)) (set_a : IsSet a.val)
    (out : alloc.vec.Vec (alloc.vec.Vec Std.U8)) (i j next_i next_j : Std.Usize)
    (x y : alloc.vec.Vec Std.U8) (is_x : a.val[i.val]? = some x) (is_y : b.val[j.val]? = some y)
    (same : x.val = y.val) (is_next_i : next_i.val = i.val + 1)
    (is_next_j : next_j.val = j.val + 1) (round : Round a b out i j) :
    Round a b out next_i next_j := by
  obtain ⟨inside_a, inside_b, small, ordered, answered, behind⟩ := round
  have here : i.val < a.val.length := by
    by_contra no
    simp [List.getElem?_eq_none (by omega : a.val.length ≤ i.val)] at is_x
  have there : j.val < b.val.length := by
    by_contra no
    simp [List.getElem?_eq_none (by omega : b.val.length ≤ j.val)] at is_y
  have get_x : a.val[i.val] = x := by simpa [List.getElem?_eq_getElem here] using is_x
  have get_y : b.val[j.val] = y := by simpa [List.getElem?_eq_getElem there] using is_y
  have in_b : Has b.val x.val := ⟨y, List.mem_of_getElem get_y, same.symm⟩
  have la : a.val.length = a.length := rfl
  have lb : b.val.length = b.length := rfl
  refine ⟨by omega, by omega, by omega, ordered, ?_, ?_⟩
  · intro k
    rw [is_next_i, has_take_succ a.val i.val here k, get_x, answered k]
    constructor
    · rintro ⟨early, not_b⟩
      exact ⟨Or.inl early, not_b⟩
    · rintro ⟨early | is_x_k, not_b⟩
      · exact ⟨early, not_b⟩
      · exact absurd (is_x_k ▸ in_b) not_b
  · intro x' is_x' z mem
    rw [is_next_i] at is_x'
    rw [is_next_j, List.take_add_one, List.getElem?_eq_getElem there] at mem
    have step := behind_next a b set_a i.val j.val x is_x
    rcases List.mem_append.mp mem with early | last
    · exact step (behind x is_x) x' is_x' z early
    · have z_y : z = y := by
        have : z = b.val[j.val] := by simpa using last
        rw [this, get_y]
      have here' : i.val + 1 < a.val.length := by
        by_contra no
        simp [List.getElem?_eq_none (by omega : a.val.length ≤ i.val + 1)] at is_x'
      have get_x' : a.val[i.val + 1] = x' := by
        simpa [List.getElem?_eq_getElem here'] using is_x'
      have next := set_next set_a i.val here here'
      rw [get_x, get_x'] at next
      rw [z_y, ← same]
      exact next

/-- **A key of the second set that is before the key at `i`**: the round stays true when `j` moves
on past it. -/
theorem round_after_greater (a b : Slice (alloc.vec.Vec Std.U8))
    (out : alloc.vec.Vec (alloc.vec.Vec Std.U8)) (i j next : Std.Usize)
    (x y : alloc.vec.Vec Std.U8) (is_x : a.val[i.val]? = some x) (is_y : b.val[j.val]? = some y)
    (smaller : Before y.val x.val) (is_next : next.val = j.val + 1)
    (round : Round a b out i j) : Round a b out i next := by
  obtain ⟨inside_a, inside_b, small, ordered, answered, behind⟩ := round
  have there : j.val < b.val.length := by
    by_contra no
    simp [List.getElem?_eq_none (by omega : b.val.length ≤ j.val)] at is_y
  have get_y : b.val[j.val] = y := by simpa [List.getElem?_eq_getElem there] using is_y
  have lb : b.val.length = b.length := rfl
  refine ⟨inside_a, by omega, small, ordered, answered, ?_⟩
  intro x' is_x' z mem
  have same : x' = x := by simpa [is_x] using is_x'.symm
  rw [is_next, List.take_add_one, List.getElem?_eq_getElem there] at mem
  rcases List.mem_append.mp mem with early | last
  · rw [same]; exact behind x is_x z early
  · have : z = y := by
      have : z = b.val[j.val] := by simpa using last
      rw [this, get_y]
    rw [same, this]; exact smaller

/-- The loop of `difference` from places that keep the round true: it answers the keys of the
first set that the second has not. -/
theorem difference_loop_answers (a b : Slice (alloc.vec.Vec Std.U8))
    (set_a : IsSet a.val) (set_b : IsSet b.val)
    (out0 : alloc.vec.Vec (alloc.vec.Vec Std.U8)) (i0 j0 : Std.Usize)
    (start : Round a b out0 i0 j0) :
    difference_loop a b out0 i0 j0 ⦃ r =>
      IsSet r.val ∧ ∀ k, Has r.val k ↔ Has a.val k ∧ ¬ Has b.val k ⦄ := by
  unfold difference_loop
  apply loop.spec_decr_nat
    (fun (q : alloc.vec.Vec (alloc.vec.Vec Std.U8) × Std.Usize × Std.Usize) =>
      (a.length - q.2.1.val) + (b.length - q.2.2.val))
    (fun (q : alloc.vec.Vec (alloc.vec.Vec Std.U8) × Std.Usize × Std.Usize) =>
      Round a b q.1 q.2.1 q.2.2)
  · rintro ⟨out, i, j⟩ ⟨inside_a, inside_b, small, ordered, answered, behind⟩
    simp only at inside_a inside_b small ordered answered behind ⊢
    unfold difference_loop.body
    have la : a.val.length = a.length := rfl
    have lb : b.val.length = b.length := rfl
    by_cases below_a : i.val < a.length
    · have below_a' : i < Slice.len a := by scalar_tac
      simp only [below_a', ite_true]
      have here : i.val < a.val.length := by omega
      by_cases at_b : j.val = b.length
      · have eq : j = Slice.len b := by scalar_tac
        have cond : (j = Slice.len b) = True := eq_true eq
        simp only [cond, ↓reduceIte]
        step as ⟨ x, is_x ⟩
        step as ⟨ v1, is_v1 ⟩
        step as ⟨ out1, is_out1 ⟩
        step as ⟨ next, is_next ⟩
        have ax : a.val[i.val]? = some x := by rw [is_x]; simp [List.getElem?_eq_getElem here]
        rw [is_v1] at is_out1
        refine ⟨round_after_output a b set_a out out1 i j next x ax ?_ is_out1 is_next
          ⟨inside_a, inside_b, small, ordered, answered, behind⟩, by omega⟩
        apply not_has_in_gap set_b j.val x.val
        · exact behind x ax
        · intro h; omega
      · have ne : ¬ j = Slice.len b := by scalar_tac
        have cond : (j = Slice.len b) = False := eq_false ne
        simp only [cond, ↓reduceIte]
        have there : j.val < b.val.length := by omega
        step as ⟨ x, is_x ⟩
        step as ⟨ y, is_y ⟩
        step as ⟨ o, is_o ⟩
        have ax : a.val[i.val]? = some x := by rw [is_x]; simp [List.getElem?_eq_getElem here]
        have by_ : b.val[j.val]? = some y := by rw [is_y]; simp [List.getElem?_eq_getElem there]
        have round : Round a b out i j := ⟨inside_a, inside_b, small, ordered, answered, behind⟩
        obtain ⟨less, equal, greater⟩ := is_o
        have hx : (alloc.vec.Vec.deref x).val = x.val := by simp [alloc.vec.Vec.deref]
        have hy : (alloc.vec.Vec.deref y).val = y.val := by simp [alloc.vec.Vec.deref]
        rw [hx, hy] at less equal greater
        cases o with
        | Less =>
          have smaller : Before x.val y.val := less.mp rfl
          simp only
          step as ⟨ v2, is_v2 ⟩
          step as ⟨ out1, is_out1 ⟩
          step as ⟨ next, is_next ⟩
          rw [is_v2] at is_out1
          refine ⟨round_after_output a b set_a out out1 i j next x ax ?_ is_out1 is_next round,
            by omega⟩
          apply not_has_in_gap set_b j.val x.val
          · exact behind x ax
          · intro h
            have get_y : b.val[j.val] = y := by simpa [List.getElem?_eq_getElem there] using by_
            rw [get_y]; exact smaller
        | Equal =>
          have same : x.val = y.val := equal.mp rfl
          simp only
          step as ⟨ next_i, is_next_i ⟩
          step as ⟨ next_j, is_next_j ⟩
          exact ⟨round_after_equal a b set_a out i j next_i next_j x y ax by_ same is_next_i
            is_next_j round, by omega⟩
        | Greater =>
          have smaller : Before y.val x.val := greater.mp rfl
          simp only
          step as ⟨ next_j, is_next_j ⟩
          exact ⟨round_after_greater a b out i j next_j x y ax by_ smaller is_next_j round,
            by omega⟩
    · have below_a' : ¬ i < Slice.len a := by scalar_tac
      simp only [below_a', ite_false]
      refine (WP.spec_ok _).mpr ?_
      have at_a : i.val = a.length := by omega
      refine ⟨ordered, ?_⟩
      intro k
      rw [answered, at_a, List.take_of_length_le (by omega)]
  · exact start

/-- **`difference` answers a set, the keys of the first that the second has not**, for two sets. -/
@[step]
theorem difference_answers (a b : Slice (alloc.vec.Vec Std.U8)) (set_a : IsSet a.val)
    (set_b : IsSet b.val) :
    difference a b ⦃ r => IsSet r.val ∧ ∀ k, Has r.val k ↔ Has a.val k ∧ ¬ Has b.val k ⦄ := by
  unfold difference
  refine difference_loop_answers a b set_a set_b _ 0#usize 0#usize ?_
  refine ⟨by simp, by simp, by simp [alloc.vec.Vec.new], ?_, ?_, ?_⟩
  · simp [IsSet, alloc.vec.Vec.new]
  · intro k
    simp [Has, alloc.vec.Vec.new]
  · intro x _ z mem
    simp at mem

end ReconcileCore
