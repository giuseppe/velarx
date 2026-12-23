-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof of `NoMoreThanTheRateWhateverTheTimes` of Spec.lean, from
-- `passed_bound` (Passed.lean), and of `ATimelyMessageIsRememberedWhileItIsTimely`, from two
-- lemmas that say exactly what `timely` and `kept` answer.
-- Why it is needed: Theorems.lean ties each claim of Spec.lean to a proof.
-- Read before this file: Spec.lean, Passed.lean.
-- Notation: `l.getLast h` is the last element of the list `l` (`h`: it is not empty).
import BroadcastCore.Passed

open Aeneas Aeneas.Std Result velarx_broadcast_core

namespace BroadcastCore

theorem u64_lt (x : Std.U64) : x.val < 18446744073709551616 := by scalar_tac

theorem le_get_last (t0 : Std.U64) (ts : List Std.U64) (sorted : (t0 :: ts).Pairwise (· ≤ ·)) :
    ∀ x ∈ t0 :: ts, x.val ≤ ((t0 :: ts).getLast (List.cons_ne_nil _ _)).val := by
  induction ts generalizing t0 with
  | nil => intro x hx; simp at hx; simp [hx]
  | cons t ts ih =>
    intro x hx
    have sorted' := (List.pairwise_cons.mp sorted).2
    have hl : (t0 :: t :: ts).getLast (List.cons_ne_nil _ _) = (t :: ts).getLast (List.cons_ne_nil _ _) := by
      simp [List.getLast_cons]
    rw [hl]
    rcases List.mem_cons.mp hx with rfl | hx
    · exact (List.pairwise_cons.mp sorted).1 _ (List.getLast_mem _) |> fun h => h
    · exact ih t sorted' x hx

theorem no_more_than_the_rate_whatever_the_times : NoMoreThanTheRateWhateverTheTimes := by
  intro rate t0 ts sorted
  unfold Bucket.new
  step with cap_is_cap rate as ⟨ c, hc ⟩
  refine passed_bound rate _ ts { level := c } t0 t0 0 ?_ sorted (le_get_last t0 ts sorted) ?_
  · unfold WellFormed; show c.val ≤ Cap rate; omega
  · show c.val + Message * 0 + rate.val * t0.val ≤ Cap rate + rate.val * t0.val
    omega

theorem sat_add_val (a b : Std.U64) :
    (core.num.U64.saturating_add a b).val = min (a.val + b.val) 18446744073709551615 := by
  show (UScalar.saturating_add a b).val = _
  unfold UScalar.saturating_add
  have hmax : UScalar.max UScalarTy.U64 = 18446744073709551615 := by
    have : (U64.max : Nat) = 18446744073709551615 := by scalar_tac
    simpa [UScalar.max, UScalarTy.numBits] using this
  have : (UScalar.val (⟨BitVec.ofNat _ (Min.min (UScalar.max UScalarTy.U64) (a.val + b.val))⟩ : Std.U64))
      = (Min.min (UScalar.max UScalarTy.U64) (a.val + b.val)) % 2 ^ 64 := by
    show (BitVec.ofNat 64 _).toNat = _
    rw [BitVec.toNat_ofNat]
  rw [this, hmax]
  rw [Nat.mod_eq_of_lt (by omega)]
  omega
theorem le_val (a b : Std.U64) : a ≤ b ↔ a.val ≤ b.val := UScalar.le_equiv a b

/-- Lemma: `timely` says the time is within `age` of the clock of the node, either side. -/
theorem timely_is_within_max_age (sent now age : Std.U64) :
    timely sent now age ⦃ r =>
      r = true ↔ sent.val ≤ now.val + age.val ∧ now.val ≤ sent.val + age.val ⦄ := by
  unfold timely
  simp only [lift, bind_ok]
  have := u64_lt sent
  have := u64_lt now
  have := u64_lt age
  split
  · rename_i first
    refine (WP.spec_ok _).mpr ?_
    rw [le_val, sat_add_val] at first
    simp only [decide_eq_true_eq, le_val, sat_add_val]
    have := u64_lt sent
    have := u64_lt now
    omega
  · rename_i first
    refine (WP.spec_ok _).mpr ?_
    rw [le_val, sat_add_val] at first
    simp only [Bool.false_eq_true, false_iff, not_and]
    omega

/-- Lemma: `kept` says a message taken is remembered for twice `age` and a second, if the memory
is not over its size. -/
theorem kept_is_within_twice_max_age (elapsed age : Std.U64) (len max : Std.Usize) :
    kept elapsed age len max ⦃ r =>
      r = true ↔ elapsed.val ≤ 2 * age.val + 1000 ∧ len.val ≤ max.val ⦄ := by
  unfold kept
  simp only [lift, bind_ok]
  have hS : (SLACK_MS).val = 1000 := by unfold SLACK_MS; rfl
  have hlm : (len ≤ max) ↔ len.val ≤ max.val := UScalar.le_equiv len max
  have := u64_lt elapsed
  have := u64_lt age
  split
  · rename_i first
    refine (WP.spec_ok _).mpr ?_
    rw [le_val, sat_add_val, sat_add_val, hS] at first
    simp only [decide_eq_true_eq, hlm]
    omega
  · rename_i first
    refine (WP.spec_ok _).mpr ?_
    rw [le_val, sat_add_val, sat_add_val, hS] at first
    simp only [Bool.false_eq_true, false_iff, not_and]
    have := u64_lt elapsed
    have := u64_lt age
    omega

theorem a_timely_message_is_remembered_while_it_is_timely :
    ATimelyMessageIsRememberedWhileItIsTimely := by
  intro sent t0 t1 age elapsed len max ht0 ht1 order close fits
  obtain ⟨r0, e0, p0⟩ := spec_ok_exists (timely_is_within_max_age sent t0 age)
  obtain ⟨r1, e1, p1⟩ := spec_ok_exists (timely_is_within_max_age sent t1 age)
  rw [ht0] at e0
  rw [ht1] at e1
  have a0 := p0.mp (by simpa using e0.symm)
  have a1 := p1.mp (by simpa using e1.symm)
  obtain ⟨r2, e2, p2⟩ := spec_ok_exists (kept_is_within_twice_max_age elapsed age len max)
  rw [e2]
  have : r2 = true := p2.mpr ⟨by omega, fits⟩
  rw [this]

end BroadcastCore
