-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof of `TheInlineThreshold` (Spec.lean): `holds_inline` returns, and
-- answers as the rule says.
-- Why it is needed: Theorems.lean ties the claim to this proof.
-- Read before this file: Spec.lean.
-- Notation: `f x ⦃ r => P r ⦄` is "the Rust `f` returns on `x`, with no panic and no endless loop,
--    and its answer `r` satisfies `P`"; `scalar_tac` proves a fact about machine numbers by
--    arithmetic; `↑x` (or `x.val`) is the number a machine integer is.
import InlineCore.Spec
open Aeneas Aeneas.Std Result velarx_inline_core
namespace InlineCore

/-- Proof of `TheInlineThreshold`. -/
theorem inline_threshold : TheInlineThreshold := by
  intro threshold size
  unfold holds_inline
  split
  · rename_i pos
    have h2 : 0 < size.val := by scalar_tac
    split
    · rename_i m1
      simp only [WP.spec_ok]
      have h1 : threshold.val = -1 := by scalar_tac
      exact ⟨fun _ => ⟨h2, Or.inl h1⟩, fun _ => trivial⟩
    · rename_i not_m1
      split
      · rename_i gt
        simp only [lift, bind_ok, WP.spec_ok, decide_eq_true_eq]
        have hpos : 0 < threshold.val := by scalar_tac
        have hv : (IScalar.hcast UScalarTy.U64 threshold).val = threshold.val := by
          rw [IScalar.hcast_val_eq]
          have : threshold.val < 2 ^ 63 := by scalar_tac
          simp only [UScalarTy.numBits]
          rw [Int.emod_eq_of_lt (by omega) (by omega)]
          exact Int.toNat_of_nonneg (by omega)
        have hn : threshold.val ≠ -1 := by omega
        constructor
        · intro h; exact ⟨h2, Or.inr ⟨hpos, by scalar_tac⟩⟩
        · rintro ⟨_, h | ⟨_, h⟩⟩
          · exact absurd h hn
          · scalar_tac
      · simp only [WP.spec_ok]
        have hn : threshold.val ≤ 0 := by scalar_tac
        have h1 : threshold.val ≠ -1 := by scalar_tac
        simp only [Bool.false_eq_true, false_iff]
        rintro ⟨_, h | ⟨h, _⟩⟩ <;> omega
  · simp only [WP.spec_ok, Bool.false_eq_true, false_iff]
    rintro ⟨h, _⟩
    scalar_tac

end InlineCore
