-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof that `missing` answers the places of the `false` of the store's
-- answers (`MissingIsExact` of Spec.lean).
--
-- Why it is needed: the engine marks incomplete the layers at these places; if one were left out
-- the engine would believe the store has a layer it lacks, and if one were added it would pull a
-- layer again for nothing.  The loop looks at the answers one by one; the proof keeps, at every
-- round, what was found so far followed by what is left to find, which is the whole answer.
--
-- Read before this file: ReconcileCore/Spec.lean.
--
-- Notation: `f x ⦃ r => P r ⦄` reads: the Rust function `f`, given `x`, returns and its answer `r`
-- satisfies `P r`.  `l.drop i` is the list `l` without its first `i` elements.  `step` goes
-- through one line of the Rust function; `scalar_tac` and `omega` prove facts about numbers by
-- arithmetic.  A loop is proved with an INVARIANT, a statement true at every round, and a MEASURE,
-- a number that falls at every round (the places left), which is why the loop ends.
import ReconcileCore.Spec
open Aeneas Aeneas.Std Result velarx_reconcile_core
namespace ReconcileCore

/-- The loop of `missing` from the place `i0`: what it finds is added after what `out` has, the
places from `i0` where the answer is `false`.  The answer has no more places than the slice has
answers: it never fills the `Vec`. -/
theorem missing_loop_answers (has : Slice Bool) (out : alloc.vec.Vec Std.Usize) (i0 : Std.Usize)
    (inside : i0.val ≤ has.length)
    (room : out.val.length + (has.length - i0.val) ≤ has.length) :
    missing_loop has out i0 ⦃ r =>
      r.val.map (fun i => i.val) = out.val.map (fun i => i.val) ++
        ((List.range has.length).drop i0.val).filter (fun i => has.val[i]? = some false) ⦄ := by
  unfold missing_loop
  apply loop.spec_decr_nat (fun (q : alloc.vec.Vec Std.Usize × Std.Usize) => has.length - q.2.val)
    (fun (q : alloc.vec.Vec Std.Usize × Std.Usize) =>
      q.2.val ≤ has.length ∧ q.1.val.length + (has.length - q.2.val) ≤ has.length ∧
      q.1.val.map (fun i => i.val) ++
        ((List.range has.length).drop q.2.val).filter (fun i => has.val[i]? = some false) =
      out.val.map (fun i => i.val) ++
        ((List.range has.length).drop i0.val).filter (fun i => has.val[i]? = some false))
  · rintro ⟨out1, i⟩ ⟨inside_i, room_i, same⟩
    simp only at inside_i room_i same ⊢
    unfold missing_loop.body
    by_cases below : i.val < has.length
    · have below' : i < Slice.len has := by scalar_tac
      simp only [below', ite_true]
      have hmax : has.length ≤ Usize.max := by scalar_tac
      step as ⟨ b, is_b ⟩
      have more : ((List.range has.length).drop i.val) =
          i.val :: (List.range has.length).drop (i.val + 1) := by
        rw [List.drop_eq_getElem_cons (by simpa using below)]
        simp
      have here : has.val[i.val]? = some b := by
        rw [is_b]; simp [List.getElem?_eq_getElem (by simpa using below)]
      by_cases found : b = true
      · simp only [found, ite_true]
        step as ⟨ next, is_next ⟩
        refine ⟨by scalar_tac, by omega, ?_, by scalar_tac⟩
        rw [← same, more]
        simp [here, found, is_next]
      · have not_found : b = false := by simpa using found
        simp only [not_found, Bool.false_eq_true, ite_false]
        step as ⟨ out2, is_out2 ⟩
        step as ⟨ next, is_next ⟩
        have len2 : out2.val.length = out1.val.length + 1 := by rw [is_out2]; simp
        refine ⟨by omega, by omega, ?_, by omega⟩
        rw [← same, more]
        have pred : decide (has.val[i.val]? = some false) = true := by simp [here, not_found]
        simp only [List.filter_cons, pred, ↓reduceIte, is_out2, List.map_append, List.map_cons,
          List.map_nil, List.append_assoc, List.cons_append, List.nil_append, is_next]
    · have below' : ¬ i < Slice.len has := by scalar_tac
      simp only [below', ite_false]
      refine (WP.spec_ok _).mpr ?_
      simp only
      rw [← same]
      have : i.val = has.length := by omega
      simp [this]
  · exact ⟨inside, room, rfl⟩

/-- **`missing` answers the places of the `false` of the answers of the store** (`MissingIsExact`
of Spec.lean). -/
theorem missing_is_exact : MissingIsExact := by
  intro has
  unfold missing
  refine WP.spec_mono (missing_loop_answers has (alloc.vec.Vec.new Std.Usize) 0#usize (by simp)
    (by simp [alloc.vec.Vec.new])) ?_
  intro r answer
  simpa [alloc.vec.Vec.new] using answer

end ReconcileCore
