-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what the loop of `head` that reads the four bytes of the masking key
-- answers: the four bytes of the buffer after the length.
--
-- Why it is needed: the claim about the key of Spec.lean is proved from it.
--
-- Read before this file: WsCore/Spec.lean.
--
-- Notation: `f x ⦃ r => P r ⦄` reads: the Rust function `f`, given `x`, returns and its answer `r`
-- satisfies `P r`.  `s.drop i` and `s.take i` are the list `s` without its first `i` elements and its
-- first `i` elements.  `step` goes through one line of the Rust function; `scalar_tac` and `omega`
-- prove facts about numbers by arithmetic.  A loop is proved with an INVARIANT, a statement true at
-- every round, and a MEASURE, a number that falls at every round (the places left), which is why the
-- loop ends.
import WsCore.Heads
open Aeneas Aeneas.Std Result velarx_ws_core
namespace WsCore

/-- Putting the next byte in the key: the list of the first `i` bytes of `x` and the zeros after
them becomes the list of the first `i + 1`. -/
theorem key_step (x z : List Std.U8) (i : Nat) (below : i < x.length) (zs : i < z.length) :
    (x.take i ++ z.drop i).set i x[i] = x.take (i + 1) ++ z.drop (i + 1) := by
  apply List.ext_getElem?
  intro k
  simp only [List.getElem?_set, List.getElem?_append, List.getElem?_take, List.getElem?_drop,
    List.length_take]
  have lt : i < (List.take i x ++ List.drop i z).length := by
    simp only [List.length_append, List.length_take, List.length_drop]; omega
  by_cases ki : i = k
  · subst ki
    simp [below]
    omega
  · simp only [ki, ite_false]
    split_ifs <;> first | omega | (congr 1; omega) | simp_all

/-- The loop of `head` that reads the key: from the place `i`, the first `i` bytes of the key are
the bytes of the buffer from `at` and the others are zeros; it ends with the four bytes. -/
theorem key_loop_answers (buf : Slice Std.U8) (at_ : Std.Usize) (mask : Array Std.U8 4#usize)
    (i0 : Std.Usize) (there : at_.val + 4 ≤ buf.length) (from_start : i0.val ≤ 4)
    (so_far : mask.val = ((buf.val.drop at_.val).take i0.val) ++ [0#u8, 0#u8, 0#u8, 0#u8].drop i0.val) :
    head_loop buf at_ mask i0 ⦃ r => r.val = (buf.val.drop at_.val).take 4 ⦄ := by
  unfold head_loop
  apply loop.spec_decr_nat (fun (q : Array Std.U8 4#usize × Std.Usize) => 4 - q.2.val)
    (fun (q : Array Std.U8 4#usize × Std.Usize) =>
      q.2.val ≤ 4 ∧
      q.1.val = ((buf.val.drop at_.val).take q.2.val) ++ [0#u8, 0#u8, 0#u8, 0#u8].drop q.2.val)
  · rintro ⟨m, i⟩ ⟨from_i, is_m⟩
    simp only at from_i is_m ⊢
    unfold head_loop.body
    by_cases below : i.val < 4
    · have below' : i < 4#usize := by scalar_tac
      simp only [below', ite_true]
      step as ⟨ i1, is_i1 ⟩
      step as ⟨ b, is_b ⟩
      step as ⟨ a, is_a ⟩
      step as ⟨ next, is_next ⟩
      refine ⟨by scalar_tac, ?_, by scalar_tac⟩
      have in_buf : i.val < (buf.val.drop at_.val).length := by
        simp [Slice.length] at there ⊢; omega
      have b_eq : b = (buf.val.drop at_.val)[i.val] := by
        rw [is_b]; simp [List.getElem_drop, is_i1]
      rw [is_a, Array.set_val_eq, is_m, b_eq, is_next]
      exact key_step _ _ i.val in_buf (by simp; omega)
    · have below' : ¬ i < 4#usize := by scalar_tac
      simp only [below', ite_false]
      refine (WP.spec_ok _).mpr ?_
      have i4 : i.val = 4 := by omega
      show m.val = _
      rw [is_m, i4]
      simp
  · refine ⟨from_start, so_far⟩

end WsCore
