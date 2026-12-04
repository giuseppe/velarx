-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof that `shares_of_weight`, a binary search, ends and answers as the claim says.
-- Why it is needed: a loop must be shown to end (the measure is the size of the interval) and to keep its bounds.
-- Read before this file: Sandbox.lean.
-- Notation: `f x ⦃ r => P r ⦄` is "the Rust `f` returns on `x`, with no panic and no endless loop,
--    and its answer `r` satisfies `P`"; `step` goes through one line of the Rust function and
--    `scalar_tac` proves a fact about machine numbers by arithmetic; `↑x` (or `x.val`) is the number
--    a machine integer is.
import LimitCore.Sandbox
open Aeneas Aeneas.Std Aeneas.Data.Coinductive Result velarx_limit_core
namespace LimitCore

/-- A call of `weight_of_shares` that returns is `ok` of what it answers. -/
theorem weight_of_shares_eq (n : Std.U64) : weight_of_shares n ⦃ w => weight_of_shares n = ok w ⦄ := by
  obtain ⟨w, hw, _⟩ := spec_ok_eq (weight_of_shares_returns n)
  rw [hw]; simp only [WP.spec_ok]

/-- The weight of `n` shares reaches `weight`, as a statement that the call returns it. -/
def Reaches (weight : Std.U64) (n : Std.U64) : Prop :=
  weight_of_shares n ⦃ w => weight.val ≤ w.val ⦄

/-- The weight of `n` shares is below `weight`. -/
def Falls (weight : Std.U64) (n : Std.U64) : Prop :=
  weight_of_shares n ⦃ w => w.val < weight.val ⦄

/-- The binary search of `shares_of_weight`: it ends (the interval gets smaller), keeps 2 to 262144,
and the end it stops on reaches the weight asked (or the weight is above 10000, and the end is
262144).  If the weight grows with the shares, every count below `low` falls short of the weight, so
the answer is the first one that reaches it. -/
theorem shares_of_weight_loop_spec (weight low high : Std.U64)
    (h : 2 ≤ low.val ∧ low.val ≤ high.val ∧ high.val ≤ 262144 ∧
      (Reaches weight high ∨ (10000 < weight.val ∧ high.val = 262144)) ∧
      (WeightGrowsWithShares → ∀ n : Std.U64, 2 ≤ n.val → n.val < low.val → Falls weight n)) :
    shares_of_weight_loop weight low high ⦃ r =>
      2 ≤ r.val ∧ r.val ≤ 262144 ∧ (Reaches weight r ∨ (10000 < weight.val ∧ r.val = 262144)) ∧
      (WeightGrowsWithShares → ∀ n : Std.U64, 2 ≤ n.val → n.val < r.val → Falls weight n) ⦄ := by
  unfold shares_of_weight_loop
  apply loop.spec_decr_nat (fun (q : Std.U64 × Std.U64) => q.2.val - q.1.val)
    (fun (q : Std.U64 × Std.U64) => 2 ≤ q.1.val ∧ q.1.val ≤ q.2.val ∧ q.2.val ≤ 262144 ∧
      (Reaches weight q.2 ∨ (10000 < weight.val ∧ q.2.val = 262144)) ∧
      (WeightGrowsWithShares → ∀ n : Std.U64, 2 ≤ n.val → n.val < q.1.val → Falls weight n))
    (fun r => 2 ≤ r.val ∧ r.val ≤ 262144 ∧
      (Reaches weight r ∨ (10000 < weight.val ∧ r.val = 262144)) ∧
      (WeightGrowsWithShares → ∀ n : Std.U64, 2 ≤ n.val → n.val < r.val → Falls weight n))
  · rintro ⟨low1, high1⟩ ⟨h1, h2, h3, h4, h5⟩
    simp only at h1 h2 h3 h4 h5 ⊢
    unfold shares_of_weight_loop.body
    split
    · step as ⟨d, hd⟩
      step as ⟨d2, hd2⟩
      step as ⟨mid, hmid⟩
      step with weight_of_shares_eq as ⟨w, hw⟩
      split
      · simp only [WP.spec_ok]
        refine ⟨by scalar_tac, by scalar_tac, by scalar_tac, Or.inl ?_, h5, by scalar_tac⟩
        unfold Reaches; rw [hw]; simp only [WP.spec_ok]; scalar_tac
      · step as ⟨low2, hlow2⟩
        refine ⟨by scalar_tac, by scalar_tac, by scalar_tac, h4, fun mono n hn2 hn => ?_,
          by scalar_tac⟩
        by_cases below : n.val < low1.val
        · exact h5 mono n hn2 below
        · have le : n.val ≤ mid.val := by scalar_tac
          obtain ⟨x, hx, hxy⟩ := spec_ok_eq (mono n mid (by scalar_tac))
          obtain ⟨y, hy, hyw⟩ := spec_ok_eq hxy
          rw [hw] at hy; have hyw' := Result.ok_injective hy; subst hyw'
          unfold Falls; rw [hx]; simp only [WP.spec_ok]; scalar_tac
    · simp only [WP.spec_ok]
      have e : low1 = high1 := by scalar_tac
      subst e
      exact ⟨h1, h3, h4, h5⟩
  · exact h

/-- Proof of `TheSharesOfWeight`: 0 is 0, any other weight is searched in 2 to 262144, and what is
found reaches every weight that some count reaches (up to 10000). -/
theorem shares_of_weight_post (weight : Std.U64) : shares_of_weight weight ⦃ r =>
    (weight.val = 0 → r.val = 0) ∧
    (0 < weight.val → 2 ≤ r.val ∧ r.val ≤ 262144) ∧
    (weight.val ≤ 10000 → weight_of_shares r ⦃ w => weight.val ≤ w.val ⦄) ∧
    (10000 < weight.val → r.val = 262144) ∧
    (WeightGrowsWithShares → ∀ n : Std.U64, 2 ≤ n.val → n.val < r.val →
      weight_of_shares n ⦃ w => w.val < weight.val ⦄) ⦄ := by
  unfold shares_of_weight
  split
  · simp only [WP.spec_ok]
    refine ⟨fun _ => by scalar_tac, fun h => by scalar_tac, fun _ => ?_, fun h => by scalar_tac,
      fun _ n _ h => by scalar_tac⟩
    refine WP.spec_mono (weight_of_shares_spec 0#u64) (fun w hw => ?_)
    have := hw.1 (by scalar_tac)
    scalar_tac
  · simp only [MIN_SHARES, MAX_SHARES]
    refine WP.spec_mono (shares_of_weight_loop_spec weight 2#u64 262144#u64 ?_) ?_
    · refine ⟨by scalar_tac, by scalar_tac, by scalar_tac, ?_, fun _ n h1 h2 => by scalar_tac⟩
      by_cases small : weight.val ≤ 10000
      · left
        refine WP.spec_mono (weight_of_shares_spec 262144#u64) (fun w hw => ?_)
        have := hw.2.2.2 (by scalar_tac)
        scalar_tac
      · right
        exact ⟨by scalar_tac, by scalar_tac⟩
    · rintro r ⟨low, high, found, first⟩
      refine ⟨fun h => by scalar_tac, fun _ => ⟨low, high⟩, fun small => ?_, fun big => ?_,
        first⟩
      · rcases found with reached | ⟨gt, _⟩
        · exact reached
        · exfalso; scalar_tac
      · rcases found with reached | ⟨_, e⟩
        · exfalso
          obtain ⟨w, hw, hr⟩ := spec_ok_eq reached
          obtain ⟨w', hw', hr'⟩ := spec_ok_eq (weight_of_shares_spec r)
          rw [hw] at hw'; have hww := Result.ok_injective hw'; subst hww
          have := hr'.2.1 (by scalar_tac)
          scalar_tac
        · exact e

end LimitCore
