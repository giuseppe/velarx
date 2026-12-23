-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `ask` answers, from what its loop counts: the parts of the issuer
-- among those asked already.  `ask` is true exactly when the number is newer than what is held
-- and fewer than two of the issuer were asked.
-- Why it is needed: the claims of Spec.lean about which parts of a text are checked read `ask`
-- as that statement.
-- Read before this file: Spec.lean, NewerLoop.lean.
-- Notation: `l.drop i` is `l` without its first `i` elements; `l.filter p` keeps the elements
-- for which `p` holds; `loop.spec_decr_nat` proves a loop from an invariant and a measure that
-- falls.
import RevokeCore.NewerLoop

open Aeneas Aeneas.Std Result velarx_revoke_core

open Classical

namespace RevokeCore

theorem count_from_the_end (asked : List Held) (issuer : Std.U64) (i : Nat)
    (h : asked.length ≤ i) : CountFrom asked issuer i = 0 := by
  simp [CountFrom, List.drop_eq_nil_of_le h]

theorem count_from_the_next (asked : List Held) (issuer : Std.U64) (i : Nat) (entry : Held)
    (at_i : asked[i]? = some entry) :
    CountFrom asked issuer i =
      (if entry.issuer = issuer then 1 else 0) + CountFrom asked issuer (i + 1) := by
  have hi : i < asked.length := (List.getElem?_eq_some_iff.mp at_i).1
  have he : asked[i] = entry := by
    have := (List.getElem?_eq_some_iff.mp at_i).2; exact this
  unfold CountFrom
  rw [List.drop_eq_getElem_cons hi, List.filter_cons, he]
  by_cases c : entry.issuer = issuer <;> simp [c] <;> omega

/-- **The loop of `ask`** adds to `count` the entries from the place `i` on that name `issuer`.
It always returns. -/
theorem ask_loop_counts (asked : Slice Held) (issuer : Std.U64) (count i : Std.Usize)
    (inside : i.val ≤ asked.val.length) (small : count.val + CountFrom asked.val issuer i.val ≤
      Std.Usize.max) :
    ask_loop asked issuer count i ⦃ r =>
      r.val = count.val + CountFrom asked.val issuer i.val ⦄ := by
  unfold ask_loop
  apply loop.spec_decr_nat (fun (q : Std.Usize × Std.Usize) => asked.length - q.2.val)
    (fun (q : Std.Usize × Std.Usize) =>
      q.2.val ≤ asked.val.length ∧
      q.1.val + CountFrom asked.val issuer q.2.val = count.val + CountFrom asked.val issuer i.val)
  · rintro ⟨count', i'⟩ ⟨inside', same⟩
    simp only at inside' same ⊢
    unfold ask_loop.body
    by_cases below : i'.val < asked.val.length
    · have below' : i' < Slice.len asked := by scalar_tac
      simp only [below', ite_true]
      step as ⟨ h, is_h ⟩
      have at_i' : asked.val[i'.val]? = some h := by
        rw [is_h]; exact List.getElem?_eq_getElem below
      have next := count_from_the_next asked.val issuer i'.val h at_i'
      have hlen : asked.val.length ≤ Std.Usize.max := by scalar_tac
      by_cases same_issuer : h.issuer = issuer
      · simp only [same_issuer, ite_true]
        have : (count'.val + 1) ≤ Std.Usize.max := by
          simp only [same_issuer, ite_true] at next
          scalar_tac
        step as ⟨ c2, is_c2 ⟩
        step as ⟨ i2, is_i2 ⟩
        simp only [same_issuer, ite_true] at next
        refine ⟨by scalar_tac, ?_, by scalar_tac⟩
        rw [is_c2, is_i2]; omega
      · simp only [same_issuer, ite_false]
        step as ⟨ i2, is_i2 ⟩
        simp only [same_issuer, ite_false] at next
        refine ⟨by scalar_tac, ?_, by scalar_tac⟩
        rw [is_i2]; omega
    · have below' : ¬ i' < asked.len := by scalar_tac
      simp only [below', ite_false]
      refine (WP.spec_ok _).mpr ?_
      have : CountFrom asked.val issuer i'.val = 0 := count_from_the_end _ _ _ (by omega)
      omega
  · exact ⟨inside, rfl⟩

/-- **`ask` answers true exactly when the number is newer than what is held and fewer than two
of the entries asked name the issuer.** -/
theorem ask_is_newer_and_few (held asked : Slice Held) (issuer number : Std.U64) :
    ask held asked issuer number ⦃ r =>
      r = true ↔ NewerThanHeld held.val issuer number ∧ CountFrom asked.val issuer 0 < 2 ⦄ := by
  unfold ask
  have hlen : asked.val.length ≤ Std.Usize.max := by scalar_tac
  have cnt : CountFrom asked.val issuer 0 ≤ asked.val.length := by
    unfold CountFrom; simpa using List.length_filter_le _ _
  step with ask_loop_counts asked issuer 0#usize 0#usize (by simp) (by scalar_tac) as ⟨ c, hc ⟩
  have hM : MOST.val = 2 := by unfold MOST; rfl
  split
  · rename_i less
    have hc2 : c.val < 2 := by scalar_tac
    step with newer_is_newer_than_held held issuer number as ⟨ b, hb ⟩
    simp only [hb]
    have : CountFrom asked.val issuer 0 < 2 := by omega
    simp [this]
  · rename_i more
    have hc2 : ¬ c.val < 2 := by scalar_tac
    refine (WP.spec_ok _).mpr ?_
    have : ¬ CountFrom asked.val issuer 0 < 2 := by omega
    simp [this]

end RevokeCore
