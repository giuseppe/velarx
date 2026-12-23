-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `cap`, `Bucket.later`, `spend` and `full` answer, as the plain
-- numbers of Spec.lean (`Cap`, `Holds`).
-- Why it is needed: the claims about the rate read the functions as these numbers.
-- Read before this file: Spec.lean.
-- Notation: `step` goes through one line of the Rust function; `scalar_tac` and `omega` prove a
-- fact about numbers by arithmetic.
import BroadcastCore.Spec

open Aeneas Aeneas.Std Result velarx_broadcast_core

namespace BroadcastCore

theorem message_val : (MESSAGE).val = Message := by
  unfold MESSAGE Message; rfl

/-- The `u64` of a `u32` has the same value. -/
theorem from_val (x : Std.U32) : (core.convert.num.FromU64U32.from x).val = x.val := by
  have : (UScalar.cast UScalarTy.U64 x).val = x.val := by
    rw [UScalar.cast_val_mod_pow_greater_numBits_eq]
    · simp [UScalarTy.numBits]
  exact this

/-- The cap, and every sum of two numbers of a bucket, fit in a `u64`: a `u32` rate times a
billion is under 4.3 x 10^18, and twice that is under 1.8 x 10^19. -/
theorem cap_small (rate : Std.U32) : Cap rate ≤ 4294967295 * Message := by
  unfold Cap
  have := rate.hBounds
  have : rate.val ≤ 4294967295 := by scalar_tac
  exact Nat.mul_le_mul_right _ this

theorem two_caps_fit (rate : Std.U32) : 2 * Cap rate < 18446744073709551616 := by
  have := cap_small rate
  have hM : Message = 1000000000 := rfl
  rw [hM] at this
  omega

/-- `cap` answers the cap: `rate` messages. -/
theorem cap_is_cap (rate : Std.U32) : cap rate ⦃ r => r.val = Cap rate ⦄ := by
  unfold cap
  simp only [lift, bind_ok]
  have h := cap_small rate
  have hm := message_val
  have hf := from_val rate
  have : (core.convert.num.FromU64U32.from rate).val * (MESSAGE).val < 18446744073709551616 := by
    rw [hf, hm]; unfold Cap Message at *; omega
  refine WP.spec_mono (UScalar.mul_spec (x := core.convert.num.FromU64U32.from rate) (y := MESSAGE) (by scalar_tac)) ?_
  intro r hr
  rw [hr, hf, hm]; unfold Cap Message; rfl

/-- `Bucket.later` answers what the bucket holds by then (`Holds`), for a bucket that holds no
more than the cap. -/
theorem later_is_holds (b : Bucket) (rate : Std.U32) (elapsed : Std.U64) (wf : WellFormed b rate) :
    Bucket.later b rate elapsed ⦃ r => r.val = Holds b.level.val rate elapsed.val ⦄ := by
  unfold Bucket.later
  simp only [lift, bind_ok]
  have hm := message_val
  have hf := from_val rate
  have hcap := cap_small rate
  have h2 := two_caps_fit rate
  unfold WellFormed at wf
  have hU : (U64.max : Nat) = 18446744073709551615 := by scalar_tac
  have hmin : (core.cmp.impls.OrdU64.min elapsed MESSAGE).val = min elapsed.val Message := by
    unfold core.cmp.impls.OrdU64.min
    split <;> simp_all [hm] <;> omega
  step as ⟨ refill, hrefill ⟩
  · rw [hmin, hf]
    have : min elapsed.val Message ≤ Message := Nat.min_le_right _ _
    have : rate.val ≤ 4294967295 := by scalar_tac
    have hM : Message = 1000000000 := rfl
    calc min elapsed.val Message * rate.val ≤ Message * 4294967295 := Nat.mul_le_mul (by omega) this
      _ ≤ U64.max := by rw [hM, hU]; omega
  step as ⟨ sum, hsum ⟩
  · rw [hrefill, hmin, hf]
    have : min elapsed.val Message ≤ Message := Nat.min_le_right _ _
    have : rate.val ≤ 4294967295 := by scalar_tac
    have hM : Message = 1000000000 := rfl
    have : min elapsed.val Message * rate.val ≤ Message * 4294967295 := Nat.mul_le_mul (by omega) this
    unfold Cap at *
    rw [hU]
    omega
  have hc := cap_is_cap rate
  step with cap_is_cap rate as ⟨ c, hc ⟩
  simp only [Holds]
  have : (core.cmp.impls.OrdU64.min sum c).val = min sum.val c.val := by
    unfold core.cmp.impls.OrdU64.min
    split <;> simp_all <;> omega
  rw [this, hsum, hc, hrefill, hmin, hf]
  exact Nat.min_comm _ _

/-- A function that returns, with an answer that satisfies `P`, has an answer `r` with `P r`. -/
theorem spec_ok_exists {α : Type} {m : Result α} {P : α → Prop} (h : m ⦃ r => P r ⦄) :
    ∃ r, m = ok r ∧ P r := by
  cases m with
  | ret x => exact ⟨x, rfl, (WP.spec_ok x).mp h⟩
  | vis e k => exact ((WP.spec_vis e k).mp h).elim
  | div => exact (WP.spec_div.mp h).elim

theorem holds_le_cap (level : Nat) (rate : Std.U32) (elapsed : Nat) : Holds level rate elapsed ≤ Cap rate :=
  Nat.min_le_left _ _

/-- **`spend` answers exactly** (the claim `SpendIsExact` of Spec.lean). -/
theorem spend_is_exact : SpendIsExact := by
  intro b rate elapsed wf
  unfold spend
  step with later_is_holds b rate elapsed wf as ⟨ level, hl ⟩
  have hm := message_val
  split
  · rename_i less
    refine (WP.spec_ok _).mpr ?_
    have : level.val < Message := by rw [← hm]; scalar_tac
    refine ⟨?_, by simp⟩
    simp only [true_iff]
    omega
  · rename_i more
    have : Message ≤ level.val := by rw [← hm]; scalar_tac
    step as ⟨ rest, hr ⟩
    refine ⟨?_, ?_⟩
    · simp only [reduceCtorEq, false_iff, not_lt]
      omega
    · intro b' hb'
      cases hb'
      have := holds_le_cap b.level.val rate elapsed.val
      refine ⟨by simp only; omega, ?_⟩
      unfold WellFormed
      simp only
      omega

theorem full_is_holds (b : Bucket) (rate : Std.U32) (gap : Std.U64) (wf : WellFormed b rate) :
    full b rate gap ⦃ r => r = true ↔ Holds b.level.val rate gap.val = Cap rate ⦄ := by
  unfold full
  step with later_is_holds b rate gap wf as ⟨ level, hl ⟩
  step with cap_is_cap rate as ⟨ c, hc ⟩
  simp only [decide_eq_true_eq, ← hl, ← hc]
  simp [UScalar.eq_equiv]

end BroadcastCore
