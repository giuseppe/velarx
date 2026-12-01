-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the claims about the pools of subnets of Spec.lean: `pick_subnet`
-- answers the first subnet of the pool, in order, that overlaps none in use, and the subnets it looks at
-- are inside the pool.
--
-- Why it is needed: `pick_subnet` is a loop over the subnets of the pool, with a loop over the subnets
-- in use inside it (`overlaps_one`).  The proof says what the inner loop answers (some subnet in use
-- shares an address with the candidate: `overlaps` of Blocks.lean), and what the outer loop has seen
-- at its turn `i` (every candidate before it overlapped one in use).
--
-- Read before this file: NetAddrCore/Spec.lean, NetAddrCore/Blocks.lean and NetAddrCore/Picks.lean.
--
-- Notation: as in Picks.lean; `Clear used a size` is "the subnet `a/size` overlaps none of `used`".
import NetAddrCore.Picks

open Aeneas Aeneas.Std Result velarx_net_addr_core

namespace NetAddrCore

/-- The loop of `overlaps_one` from the subnet `i` in use, when none before it shares an address with the candidate: it returns true exactly when some subnet in use does. -/
theorem overlaps_one_loop_is (cand : Std.U128) (size : Std.U8) (used : Slice (Std.U128 × Std.U8))
    (i : Std.Usize) (inside : i.val ≤ used.val.length)
    (apart : ∀ u ∈ used.val.take i.val, ¬ Shares 32 cand.val size.val u.1.val u.2.val) :
    overlaps_one_loop cand size used i ⦃ r =>
      r = true ↔ ¬ Clear used cand.val size.val ⦄ := by
  unfold overlaps_one_loop
  apply loop.spec_decr_nat (fun j => used.val.length - j.val)
    (fun j => j.val ≤ used.val.length ∧
      ∀ u ∈ used.val.take j.val, ¬ Shares 32 cand.val size.val u.1.val u.2.val)
  · intro j ⟨inside_j, apart_j⟩
    unfold overlaps_one_loop.body
    by_cases below : j < Slice.len used
    · simp only [below, ite_true]
      have below' : j.val < used.val.length := by scalar_tac
      step as ⟨ u1, u2, hu ⟩
      step as ⟨ shares, h_shares ⟩
      by_cases found : shares = true
      · simp only [found, ite_true]
        refine (WP.spec_ok _).mpr ?_
        simp only [true_iff, Clear, not_forall, not_not]
        refine ⟨(u1, u2), by rw [hu]; exact List.getElem_mem _, ?_⟩
        exact h_shares.mp found
      · simp only [found, ite_false, Bool.false_eq_true]
        step as ⟨ j1, hj1 ⟩
        refine ⟨by scalar_tac, ?_, by scalar_tac⟩
        intro w hw
        rw [hj1, List.take_succ_eq_append_getElem below'] at hw
        rcases List.mem_append.mp hw with hw | hw
        · exact apart_j w hw
        · rw [List.mem_singleton] at hw
          rw [hw, ← hu]
          exact fun e => found (h_shares.mpr e)
    · simp only [below, ite_false]
      refine (WP.spec_ok _).mpr ?_
      have at_end : j.val = used.val.length := by scalar_tac
      rw [at_end, List.take_length] at apart_j
      simp only [Bool.false_eq_true, false_iff, Clear, not_not]
      exact apart_j
  · exact ⟨inside, apart⟩

/-- `overlaps_one` returns true exactly when the candidate overlaps a subnet in use. -/
@[step]
theorem overlaps_one_is (cand : Std.U128) (size : Std.U8) (used : Slice (Std.U128 × Std.U8)) :
    overlaps_one cand size used ⦃ r => r = true ↔ ¬ Clear used cand.val size.val ⦄ := by
  unfold overlaps_one
  exact overlaps_one_loop_is cand size used 0#usize (by scalar_tac) (by simp)

/-- `POOL_SCAN` is `2 ^ 16`. -/
@[step]
theorem pool_scan_is : POOL_SCAN ⦃ r => r.val = 2 ^ 16 ⦄ := by
  unfold POOL_SCAN
  step*

/-- The loop of `pick_subnet` from the subnet `i` of the pool, when every one before it overlaps one
in use. -/
theorem pick_subnet_loop_is (size : Std.U8) (used : Slice (Std.U128 × Std.U8))
    (step limit «from» i : Std.U128)
    (room : «from».val + limit.val * step.val < 2 ^ 128) (inside : i.val ≤ limit.val)
    (blocked : ∀ j, j < i.val → ¬ Clear used («from».val + j * step.val) size.val) :
    pick_subnet_loop size used step limit «from» i ⦃ r =>
      match r with
      | none => ∀ j, j < limit.val → ¬ Clear used («from».val + j * step.val) size.val
      | some a => ∃ j, j < limit.val ∧ a.val = «from».val + j * step.val ∧ Clear used a.val size.val ∧
          ∀ k, k < j → ¬ Clear used («from».val + k * step.val) size.val ⦄ := by
  unfold pick_subnet_loop
  apply loop.spec_decr_nat (fun j => limit.val - j.val)
    (fun j => j.val ≤ limit.val ∧
      ∀ k, k < j.val → ¬ Clear used («from».val + k * step.val) size.val)
  · intro j ⟨inside_j, blocked_j⟩
    unfold pick_subnet_loop.body
    by_cases below : j < limit
    · simp only [below, ite_true]
      have below' : j.val < limit.val := by scalar_tac
      have product : j.val * step.val ≤ limit.val * step.val := Nat.mul_le_mul_right _ (by omega)
      step as ⟨ offset, hoffset ⟩
      step as ⟨ cand, hcand ⟩
      step as ⟨ shares, h_shares ⟩
      by_cases found : shares = true
      · simp only [found, ite_true]
        step as ⟨ j1, hj1 ⟩
        refine ⟨by scalar_tac, ?_, by scalar_tac⟩
        intro k hk
        by_cases same : k = j.val
        · subst same
          have := h_shares.mp found
          rwa [hcand, hoffset] at this
        · exact blocked_j k (by scalar_tac)
      · simp only [found, ite_false, Bool.false_eq_true]
        refine (WP.spec_ok _).mpr ?_
        refine ⟨j.val, below', by rw [hcand, hoffset], ?_, blocked_j⟩
        rw [hcand, hoffset] at *
        exact not_not.mp (fun h => found (h_shares.mpr h))
    · simp only [below, ite_false]
      refine (WP.spec_ok _).mpr ?_
      intro k hk
      exact blocked_j k (by scalar_tac)
  · exact ⟨inside, blocked⟩
/-- `pick_subnet` answers what `ThePoolGivesTheFirstFreeSubnet` says. -/
theorem pick_subnet_is (base : Std.U128) (base_prefix size : Std.U8)
    (used : Slice (Std.U128 × Std.U8)) (ipv4 : base.val < 2 ^ 32) :
    pick_subnet base base_prefix size used ⦃ r =>
      match r with
      | none => ¬ (base_prefix.val ≤ size.val ∧ size.val ≤ 30) ∨
          ∀ i, i < PoolLimit base_prefix.val size.val →
            ¬ Clear used (Candidate base.val base_prefix.val size.val i) size.val
      | some a => base_prefix.val ≤ size.val ∧ size.val ≤ 30 ∧
          ∃ i, i < PoolLimit base_prefix.val size.val ∧
            a.val = Candidate base.val base_prefix.val size.val i ∧
            Clear used a.val size.val ∧
            ∀ j, j < i → ¬ Clear used (Candidate base.val base_prefix.val size.val j) size.val ⦄ := by
  unfold pick_subnet
  by_cases short : size < base_prefix
  · simp only [short, ite_true]
    refine (WP.spec_ok _).mpr ?_
    left
    have : size.val < base_prefix.val := by scalar_tac
    omega
  · simp only [short, ite_false]
    by_cases long : size > 30#u8
    · simp only [long, ite_true]
      refine (WP.spec_ok _).mpr ?_
      left
      have : 30 < size.val := by scalar_tac
      omega
    · simp only [long, ite_false]
      have hs : base_prefix.val ≤ size.val := by scalar_tac
      have hl : size.val ≤ 30 := by scalar_tac
      step as ⟨ host_bits, h_host_bits ⟩
      step as ⟨ step_size, h_step ⟩
      step as ⟨ pool_bits, h_pool_bits ⟩
      step as ⟨ count, h_count ⟩
      step as ⟨ scan, h_scan ⟩
      have step_is : step_size.val = 2 ^ (32 - size.val) := by
        rw [h_step, h_host_bits, Nat.shiftLeft_eq, one_mul]
        exact Nat.mod_eq_of_lt (by simp [U128.size, U128.numBits]; exact lt_of_le_of_lt (Nat.pow_le_pow_right (by omega) (by omega : 32 - size.val ≤ 32)) (by norm_num))
      have count_is : count.val = 2 ^ (size.val - base_prefix.val) := by
        rw [h_count, h_pool_bits, Nat.shiftLeft_eq, one_mul]
        exact Nat.mod_eq_of_lt (by simp [U128.size, U128.numBits]; exact lt_of_le_of_lt (Nat.pow_le_pow_right (by omega) (by omega : size.val - base_prefix.val ≤ 30)) (by norm_num))
      apply WP.spec_bind (Pₘ := fun limit : Std.U128 =>
        limit.val = PoolLimit base_prefix.val size.val)
      · unfold PoolLimit
        by_cases small : count < scan
        · simp only [small, ite_true]
          refine (WP.spec_ok _).mpr ?_
          have : count.val < scan.val := by scalar_tac
          omega
        · simp only [small, ite_false]
          refine (WP.spec_ok _).mpr ?_
          have : scan.val ≤ count.val := by scalar_tac
          omega
      · intro limit limit_is
        step as ⟨ from0, hfrom0 ⟩
        have product : limit.val * step_size.val ≤ 2 ^ 32 := by
          have : limit.val ≤ 2 ^ (size.val - base_prefix.val) := by
            rw [limit_is, ← count_is]; unfold PoolLimit; omega
          calc limit.val * step_size.val ≤ 2 ^ (size.val - base_prefix.val) * 2 ^ (32 - size.val) :=
                Nat.mul_le_mul this (by rw [step_is])
            _ = 2 ^ (32 - base_prefix.val) := by rw [← pow_add]; congr 1; omega
            _ ≤ 2 ^ 32 := Nat.pow_le_pow_right (by omega) (by omega)
        have from_le : from0.val ≤ base.val := by
          rw [hfrom0]; exact Nat.div_mul_le_self _ _
        have loop := pick_subnet_loop_is size used step_size limit from0 0#u128
          (by have : (2 : Nat) ^ 32 + 2 ^ 32 ≤ 2 ^ 128 := by norm_num
              omega) (by scalar_tac) (fun j hj => absurd hj (by scalar_tac))
        refine WP.spec_mono loop ?_
        intro r post
        have cand : ∀ j, from0.val + j * step_size.val =
            Candidate base.val base_prefix.val size.val j := by
          intro j; rw [hfrom0, step_is]; rfl
        simp only [cand] at post
        cases r with
        | none =>
          right
          rw [limit_is] at post
          exact post
        | some a =>
          obtain ⟨j, below, is_a, clear, earlier⟩ := post
          rw [limit_is] at below
          exact ⟨hs, hl, j, below, is_a, clear, earlier⟩
/-- A subnet of the pool begins on a multiple of its size: its first number is the number `Candidate`
gives (the pool begins on a multiple of the size of a subnet because it is larger). -/
theorem candidate_is_aligned (base base_prefix size i : Nat) (hs : base_prefix ≤ size)
    (hl : size ≤ 32) :
    First 32 (Candidate base base_prefix size i) size = Candidate base base_prefix size i := by
  have e : 2 ^ (32 - base_prefix) = 2 ^ (size - base_prefix) * 2 ^ (32 - size) := by
    rw [← pow_add]; congr 1; omega
  have c : Candidate base base_prefix size i =
      (base / 2 ^ (32 - base_prefix) * 2 ^ (size - base_prefix) + i) * 2 ^ (32 - size) := by
    unfold Candidate First
    rw [add_mul, mul_assoc, ← e]
  unfold First
  rw [c, Nat.mul_div_cancel _ (by positivity)]

/-- **`TheSubnetsOfAPoolAreInIt`** -/
theorem the_subnets_of_a_pool_are_in_it : TheSubnetsOfAPoolAreInIt := by
  intro base base_prefix size i hs hl below x inside
  have aligned := candidate_is_aligned base base_prefix size i hs (by omega)
  have e : 2 ^ (32 - base_prefix) = 2 ^ (size - base_prefix) * 2 ^ (32 - size) := by
    rw [← pow_add]; congr 1; omega
  have count : i + 1 ≤ 2 ^ (size - base_prefix) := by
    unfold PoolLimit at below; omega
  have room : (i + 1) * 2 ^ (32 - size) ≤ 2 ^ (32 - base_prefix) := by
    rw [e]; exact Nat.mul_le_mul_right _ count
  obtain ⟨above, within⟩ := inside
  rw [aligned] at above
  unfold Last at within
  rw [aligned] at within
  unfold InBlock Last
  unfold Candidate at above within
  have : 0 < 2 ^ (32 - size) := by positivity
  rw [add_mul, one_mul] at room
  constructor <;> omega
end NetAddrCore
