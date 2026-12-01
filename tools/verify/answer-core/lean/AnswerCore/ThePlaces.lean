-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `places` answers: the loop that gives each mount its place after the one before, with the
-- sums of the widths of the mounts before.
--
-- Why it is needed: the claims say what the places are for every list of mounts, so the loop is proved with an
-- invariant: what it has placed so far is placed as the claim says, or the first mount that does
-- not fit is named.
--
-- Read before this file: AnswerCore/Spec.lean and AnswerCore/TheRanges.lean.
--
-- Notation: `f x ⦃ r => P r ⦄` reads: the Rust function `f`, given `x`, returns (it does not panic)
-- and its answer `r` satisfies `P r`.  `step as ⟨ a, h ⟩` goes through one line of the Rust function
-- that calls a function proved before, and names what it says; `scalar_tac` and `omega` prove facts
-- about numbers by arithmetic.  A loop is proved with an INVARIANT, a statement true at every round,
-- and a MEASURE, a number that falls at every round, which is why the loop ends.
import AnswerCore.TheRanges
open Aeneas Aeneas.Std Result velarx_answer_core
namespace AnswerCore

theorem before_succ (shapes : List Shape) (i : Nat) (s : Shape) (is_s : shapes[i]? = some s) :
    before shapes (i + 1) = before shapes i + widthOf s.server s.lease := by
  unfold before
  simp [List.take_add_one, is_s]

theorem before_zero (shapes : List Shape) : before shapes 0 = 0 := by simp [before]

/-- The state of `places_loop` after `i` mounts have been looked at. -/
def PlacesState (shapes : Slice Shape) (max first : Std.U32) (out : alloc.vec.Vec Std.U32)
    (at_ : Std.U32) (i bad : Std.Usize) : Prop :=
  i.val ≤ shapes.length ∧
  ((bad = Slice.len shapes ∧ out.val.length = i.val ∧ at_.val = first.val + before shapes.val i.val ∧
      (∀ (j : Nat) (p : Std.U32), out.val[j]? = some p →
        p.val = first.val + before shapes.val j ∧ first.val + before shapes.val (j + 1) ≤ max.val)) ∨
    (bad.val < shapes.length ∧ Refused max.val first.val shapes.val bad.val))

theorem places_loop_answers (shapes : Slice Shape) (max first : Std.U32)
    (out0 : alloc.vec.Vec Std.U32) (at0 : Std.U32) (i0 bad0 : Std.Usize)
    (start : PlacesState shapes max first out0 at0 i0 bad0) :
    places_loop shapes max out0 at0 i0 bad0 ⦃ r =>
      (r.2 = Slice.len shapes ∧ r.1.val.length = shapes.length ∧
        ∀ (j : Nat) (p : Std.U32), r.1.val[j]? = some p →
          p.val = first.val + before shapes.val j ∧ first.val + before shapes.val (j + 1) ≤ max.val) ∨
      (r.2.val < shapes.length ∧ Refused max.val first.val shapes.val r.2.val) ⦄ := by
  unfold places_loop
  apply loop.spec_decr_nat
    (fun (q : alloc.vec.Vec Std.U32 × Std.U32 × Std.Usize × Std.Usize) => shapes.length - q.2.2.1.val)
    (fun (q : alloc.vec.Vec Std.U32 × Std.U32 × Std.Usize × Std.Usize) =>
      PlacesState shapes max first q.1 q.2.1 q.2.2.1 q.2.2.2)
  · rintro ⟨out, at_, i, bad⟩ state
    simp only at state ⊢
    unfold places_loop.body
    obtain ⟨inside, here⟩ := state
    by_cases still : bad = Slice.len shapes
    · -- the mounts so far were placed
      obtain ⟨_, placed_len, is_at, placed⟩ : bad = Slice.len shapes ∧ out.val.length = i.val ∧
          at_.val = first.val + before shapes.val i.val ∧
          ∀ (j : Nat) (p : Std.U32), out.val[j]? = some p →
            p.val = first.val + before shapes.val j ∧
              first.val + before shapes.val (j + 1) ≤ max.val := by
        rcases here with h | ⟨below, _⟩
        · exact h
        · exact absurd still (by scalar_tac)
      simp only [still, ite_true]
      by_cases below : i.val < shapes.length
      · have below' : i < Slice.len shapes := by scalar_tac
        simp only [below', ite_true]
        step as ⟨ s, is_s ⟩
        have at_i : shapes.val[i.val]? = some s := by rw [is_s]; simp [below]
        have grow := before_succ shapes.val i.val s at_i
        step as ⟨ b, is_b ⟩
        by_cases fit : b = true
        · simp only [fit, ite_true]
          have fits_here := is_b.mp fit
          step as ⟨ out2, is_out2 ⟩
          step as ⟨ w, is_w ⟩
          step as ⟨ at2, is_at2 ⟩
          step as ⟨ next, is_next ⟩
          refine ⟨?_, by scalar_tac⟩
          refine ⟨by scalar_tac, Or.inl ⟨rfl, ?_, ?_, ?_⟩⟩
          · rw [is_out2]; simp [placed_len]; omega
          · rw [is_at2, is_next]; omega
          · intro j p is_p
            rw [is_out2] at is_p
            by_cases old : j < out.val.length
            · rw [List.getElem?_append_left old] at is_p
              exact placed j p is_p
            · have same : j = out.val.length := by
                have := (List.getElem?_eq_some_iff.mp is_p).1
                simp at this; omega
              rw [same, List.getElem?_append_right (by omega)] at is_p
              simp at is_p
              subst is_p
              rw [same, placed_len, grow]
              constructor <;> omega
        · obtain rfl : b = false := by simpa using fit
          simp only [Bool.false_eq_true, ↓reduceIte]
          have not_fit : ¬ at_.val + widthOf s.server s.lease ≤ max.val := fun h => by simpa using is_b.mpr h
          step as ⟨ next, is_next ⟩
          refine ⟨?_, by scalar_tac⟩
          refine ⟨by scalar_tac, Or.inr ⟨below, below, ?_, ?_⟩⟩
          · intro j lt
            have in_out : j < out.val.length := by omega
            obtain ⟨p, is_p⟩ : ∃ p, out.val[j]? = some p := ⟨_, List.getElem?_eq_getElem in_out⟩
            exact (placed j p is_p).2
          · rw [grow]; omega
      · -- no mount is left: the loop ends with them all placed
        have below' : ¬ i < Slice.len shapes := by scalar_tac
        simp only [below', ite_false]
        refine (WP.spec_ok _).mpr ?_
        refine Or.inl ⟨rfl, by show out.val.length = shapes.length; omega, placed⟩
    · simp only [still, ite_false]
      refine (WP.spec_ok _).mpr ?_
      rcases here with ⟨h, _⟩ | h
      · exact absurd h still
      · exact Or.inr h
  · exact start

theorem before_le_succ (shapes : List Shape) (j : Nat) : before shapes j ≤ before shapes (j + 1) := by
  cases is_s : shapes[j]? with
  | none => simp [before, List.take_add_one, is_s]
  | some s => rw [before_succ shapes j s is_s]; omega

theorem before_mono (shapes : List Shape) {a b : Nat} (h : a ≤ b) : before shapes a ≤ before shapes b := by
  induction b, h using Nat.le_induction with
  | base => exact le_refl _
  | succ b _ ih => exact le_trans ih (before_le_succ shapes b)

@[step]
theorem places_answers (first : Std.U32) (shapes : Slice Shape) (max : Std.U32) :
    places first shapes max ⦃ r =>
      (∀ v, r = core.result.Result.Ok v → Placed max.val first.val shapes.val v.val) ∧
      (∀ i, r = core.result.Result.Err i → Refused max.val first.val shapes.val i.val) ⦄ := by
  unfold places
  refine WP.spec_bind (places_loop_answers shapes max first (alloc.vec.Vec.new Std.U32) first
    0#usize (Slice.len shapes) ⟨by simp, Or.inl ⟨rfl, by simp, by simp [before_zero], ?_⟩⟩) ?_
  · intro j p is_p; simp at is_p
  rintro ⟨out, bad⟩ answer
  change (if bad < Slice.len shapes then ok (core.result.Result.Err bad)
    else ok (core.result.Result.Ok out) : Result (core.result.Result (alloc.vec.Vec Std.U32) Std.Usize)) ⦃ r =>
      (∀ v, r = core.result.Result.Ok v → Placed max.val first.val shapes.val v.val) ∧
      (∀ i, r = core.result.Result.Err i → Refused max.val first.val shapes.val i.val) ⦄
  simp only at answer
  by_cases found : bad.val < shapes.length
  · have found' : bad < Slice.len shapes := by scalar_tac
    simp only [found', ↓reduceIte]
    refine (WP.spec_ok _).mpr ⟨fun v is_v => (by cases is_v), fun i is_i => ?_⟩
    cases is_i
    rcases answer with ⟨is_len, _⟩ | ⟨_, refused⟩
    · exact absurd is_len (by scalar_tac)
    · exact refused
  · have found' : ¬ bad < Slice.len shapes := by scalar_tac
    simp only [found', ↓reduceIte]
    refine (WP.spec_ok _).mpr ⟨fun v is_v => ?_, fun i is_i => (by cases is_i)⟩
    cases is_v
    rcases answer with ⟨_, placed_len, placed⟩ | ⟨below, _⟩
    · exact ⟨placed_len, placed⟩
    · exact absurd below found

theorem placed_ranges_are_disjoint (max first : Nat) (shapes : List Shape) (ps : List Std.U32)
    (placed : Placed max first shapes ps) :
    ∀ (i j : Nat) (s : Shape) (p q : Std.U32), i < j → shapes[i]? = some s →
      ps[i]? = some p → ps[j]? = some q →
      p.val + widthOf s.server s.lease ≤ q.val ∧ q.val < max := by
  intro i j s p q lt is_s is_p is_q
  obtain ⟨len_eq, at_place⟩ := placed
  obtain ⟨p_val, _⟩ := at_place i p is_p
  obtain ⟨q_val, q_fits⟩ := at_place j q is_q
  have j_in : j < shapes.length := by
    have := (List.getElem?_eq_some_iff.mp is_q).1; omega
  obtain ⟨t, is_t⟩ : ∃ t, shapes[j]? = some t := ⟨_, List.getElem?_eq_getElem j_in⟩
  have grow := before_succ shapes i s is_s
  have grow_j := before_succ shapes j t is_t
  have mono := before_mono shapes (show i + 1 ≤ j by omega)
  have wt := widthOf_pos t.server t.lease
  omega

end AnswerCore
