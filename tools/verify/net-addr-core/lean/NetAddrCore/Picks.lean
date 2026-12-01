-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the claims about the IPAM of Spec.lean: `pick` gives a free address
-- of the span, finds one whenever there is one, and goes round.
--
-- Why it is needed: `pick` is two loops: `has` looks for a number in a slice, `pick_loop` looks at the
-- addresses of the span from the one after the last given, round, until one is in neither list.  The
-- proof says what each loop has seen when it is at its turn `k` (`Cand` is the address looked at in
-- turn `k`), and then that the address the first turn it finds is the one the claims name.
--
-- Read before this file: NetAddrCore/Spec.lean and NetAddrCore/Blocks.lean.
--
-- Notation: `loop.spec_decr_nat` proves a loop's answer from a fact (the invariant) each turn keeps and
-- a number that goes down; `step as ⟨ x, hx ⟩` runs one Rust line and names its result `x` and what is
-- known of it `hx`; `l.take i` is the first `i` of the list `l`; `a % b` is the remainder of `a` by `b`;
-- `omega` and `scalar_tac` solve goals of whole-number arithmetic.
import NetAddrCore.Blocks

open Aeneas Aeneas.Std Result velarx_net_addr_core

namespace NetAddrCore

/-- The loop of `has`, from the place `i`, when no number before it is `x`: it returns true exactly when `x` is in the slice. -/
theorem has_loop_is (list : Slice Std.U128) (x : Std.U128) (i : Std.Usize)
    (inside : i.val ≤ list.val.length) (seen : ∀ y ∈ list.val.take i.val, y.val ≠ x.val) :
    has_loop list x i ⦃ r => r = true ↔ Listed x.val list ⦄ := by
  unfold has_loop
  apply loop.spec_decr_nat (fun j => list.val.length - j.val)
    (fun j => j.val ≤ list.val.length ∧ ∀ y ∈ list.val.take j.val, y.val ≠ x.val)
  · intro j ⟨inside_j, seen_j⟩
    unfold has_loop.body
    by_cases below : j < Slice.len list
    · simp only [below, ite_true]
      have below' : j.val < list.val.length := by scalar_tac
      step as ⟨ y, hy ⟩
      by_cases found : y = x
      · simp only [found, ite_true]
        refine (WP.spec_ok _).mpr ?_
        refine ⟨fun _ => ⟨y, by rw [hy]; exact List.getElem_mem _, by rw [found]⟩, fun _ => rfl⟩
      · simp only [found, ite_false]
        step as ⟨ j1, hj1 ⟩
        refine ⟨by scalar_tac, ?_, by scalar_tac⟩
        intro z hz
        rw [hj1, List.take_succ_eq_append_getElem below'] at hz
        rcases List.mem_append.mp hz with hz | hz
        · exact seen_j z hz
        · rw [List.mem_singleton] at hz
          rw [hz, ← hy]
          exact fun e => found (UScalar.eq_of_val_eq e)
    · simp only [below, ite_false]
      refine (WP.spec_ok _).mpr ?_
      have at_end : j.val = list.val.length := by scalar_tac
      rw [at_end, List.take_length] at seen_j
      refine ⟨fun h => Bool.noConfusion h, fun ⟨y, mem, eq⟩ => absurd eq (seen_j y mem)⟩
  · exact ⟨inside, seen⟩

/-- `has` returns true exactly when the number is in the slice. -/
@[step]
theorem has_is (list : Slice Std.U128) (x : Std.U128) :
    has list x ⦃ r => r = true ↔ Listed x.val list ⦄ := by
  unfold has
  exact has_loop_is list x 0#usize (by scalar_tac) (by simp)

/-- The address `pick` looks at in its turn `k`: the span has `count` addresses from `first`, and the turns begin at its place `start`, round the end. -/
def Cand (first count start k : Nat) : Nat := first + (start + k) % count

theorem pick_loop_is (first : Std.U128) (used excluded : Slice Std.U128) (count start k : Std.U128)
    (big : count.val ≤ 2 ^ 64) (pos : 0 < count.val) (fits : first.val + count.val ≤ 2 ^ 128)
    (from_start : start.val < count.val) (inside : k.val ≤ count.val)
    (blocked : ∀ j, j < k.val → ¬ Free used excluded (Cand first.val count.val start.val j)) :
    pick_loop first used excluded count start k ⦃ r =>
      match r with
      | none => ∀ j, j < count.val → ¬ Free used excluded (Cand first.val count.val start.val j)
      | some c => ∃ j, j < count.val ∧ c.val = Cand first.val count.val start.val j ∧
          Free used excluded c.val ∧
          ∀ i, i < j → ¬ Free used excluded (Cand first.val count.val start.val i) ⦄ := by
  unfold pick_loop
  apply loop.spec_decr_nat (fun j => count.val - j.val)
    (fun j => j.val ≤ count.val ∧
      ∀ i, i < j.val → ¬ Free used excluded (Cand first.val count.val start.val i))
  · intro j ⟨inside_j, blocked_j⟩
    unfold pick_loop.body
    by_cases below : j < count
    · simp only [below, ite_true]
      have below' : j.val < count.val := by scalar_tac
      step as ⟨ at0, hat0 ⟩
      apply WP.spec_bind (Pₘ := fun at1 : Std.U128 => at1.val = (start.val + j.val) % count.val)
      -- the place of the address in the span: the sum, taken round by the subtraction
      · by_cases wrap : at0 ≥ count
        · simp only [wrap, ite_true]
          step as ⟨ at1, hat1 ⟩
          have : (start.val + j.val) % count.val = (start.val + j.val - count.val) % count.val :=
            Nat.mod_eq_sub_mod (by scalar_tac)
          rw [this, Nat.mod_eq_of_lt (by scalar_tac)]
          scalar_tac
        · simp only [wrap, ite_false]
          refine (WP.spec_ok _).mpr ?_
          rw [hat0, Nat.mod_eq_of_lt (by scalar_tac)]
      intro at1 hat1
      have place : at1.val < count.val := by rw [hat1]; exact Nat.mod_lt _ pos
      step as ⟨ ip, hip ⟩
      have is_cand : ip.val = Cand first.val count.val start.val j.val := by
        rw [hip, hat1]; rfl
      step as ⟨ in_used, h_used ⟩
      by_cases hu : in_used = true
      · simp only [hu, ite_true]
        step as ⟨ k1, hk1 ⟩
        refine ⟨by scalar_tac, ?_, by scalar_tac⟩
        intro i hi
        by_cases same : i = j.val
        · subst same
          rw [← is_cand]
          exact fun ⟨not_used, _⟩ => not_used (h_used.mp hu)
        · exact blocked_j i (by scalar_tac)
      · simp only [hu, ite_false, Bool.false_eq_true]
        step as ⟨ in_excluded, h_excluded ⟩
        by_cases he : in_excluded = true
        · simp only [he, ite_true]
          step as ⟨ k1, hk1 ⟩
          refine ⟨by scalar_tac, ?_, by scalar_tac⟩
          intro i hi
          by_cases same : i = j.val
          · subst same
            rw [← is_cand]
            exact fun ⟨_, not_excluded⟩ => not_excluded (h_excluded.mp he)
          · exact blocked_j i (by scalar_tac)
        · simp only [he, ite_false, Bool.false_eq_true]
          refine (WP.spec_ok _).mpr ?_
          refine ⟨j.val, below', is_cand, ⟨fun l => hu (h_used.mpr l), fun l => he (h_excluded.mpr l)⟩,
            blocked_j⟩
    · simp only [below, ite_false]
      refine (WP.spec_ok _).mpr ?_
      have at_end : j.val = count.val := by scalar_tac
      intro i hi
      exact blocked_j i (by scalar_tac)
  · exact ⟨inside, blocked⟩

/-- When the turn `j` does not go round the end of the span, it looks at the address `j` after the
start. -/
theorem cand_before (first count start j : Nat) (h : start + j < count) :
    Cand first count start j = first + start + j := by
  unfold Cand
  rw [Nat.mod_eq_of_lt h]
  omega

/-- When the turn `j` goes round the end of the span (and `j` is a turn of the span), it looks at the
address `start + j - count` after the first. -/
theorem cand_round (first count start j : Nat) (hs : start < count) (hj : j < count)
    (h : count ≤ start + j) : Cand first count start j = first + (start + j - count) := by
  unfold Cand
  rw [Nat.mod_eq_sub_mod h, Nat.mod_eq_of_lt (by omega)]

/-- Every address of the span is the address of some turn. -/
theorem cand_onto (first count start x : Nat) (hs : start < count) (above : first ≤ x)
    (below : x < first + count) : ∃ j, j < count ∧ Cand first count start j = x := by
  by_cases ahead : start ≤ x - first
  · refine ⟨x - first - start, by omega, ?_⟩
    rw [cand_before _ _ _ _ (by omega)]
    omega
  · refine ⟨x - first + count - start, by omega, ?_⟩
    rw [cand_round _ _ _ _ hs (by omega) (by omega)]
    omega

/-- The place of the address `after` in the span, as `pick` computes it: the number of addresses
between the first one and `Start`. -/
theorem start_is (first last : Std.U128) (after : Option Std.U128) (count : Std.U128)
    (hf : first.val ≤ last.val) (hc : count.val = last.val - first.val + 1) :
    (match after with
      | none => ok 0#u128
      | some a =>
        if first ≤ a
        then
          if a < last
          then do
               let i1 ← a + 1#u128
               i1 - first
          else ok 0#u128
        else ok 0#u128) ⦃ s =>
      first.val + s.val = Start first.val last.val (after.map (·.val)) ∧ s.val < count.val ⦄ := by
  rcases after with _ | a
  · refine (WP.spec_ok _).mpr ?_
    simp [Start]
    omega
  · simp only
    by_cases ge : first ≤ a
    · by_cases lt : a < last
      · simp only [ge, lt, ite_true]
        step as ⟨ a1, ha1 ⟩
        step as ⟨ s, hs ⟩
        simp only [Start, Option.map_some, UScalar.le_equiv, UScalar.lt_equiv] at *
        simp [ge, lt]
        omega
      · simp only [lt, ge, ite_true, ite_false]
        refine (WP.spec_ok _).mpr ?_
        simp only [Start, Option.map_some, UScalar.le_equiv, UScalar.lt_equiv, not_lt] at *
        simp [lt]
        omega
    · simp only [ge, ite_false]
      refine (WP.spec_ok _).mpr ?_
      simp only [Start, Option.map_some, UScalar.le_equiv] at *
      simp [ge]
      omega
/-- What `pick` answers, in one statement: the three claims about it, which are the three parts of
this one. -/
theorem pick_is (first last : Std.U128) (after : Option Std.U128) (used excluded : Slice Std.U128)
    (small : last.val - first.val < 2 ^ 64) :
    pick first last after used excluded ⦃ r =>
      (∀ c, r = some c →
        first.val ≤ c.val ∧ c.val ≤ last.val ∧ Free used excluded c.val ∧
        (let start := Start first.val last.val (after.map (·.val))
         (start ≤ c.val → ∀ x, start ≤ x → x < c.val → ¬ Free used excluded x) ∧
         (c.val < start →
           (∀ x, start ≤ x → x ≤ last.val → ¬ Free used excluded x) ∧
           ∀ x, first.val ≤ x → x < c.val → ¬ Free used excluded x))) ∧
      (r = none → ∀ x, first.val ≤ x → x ≤ last.val → ¬ Free used excluded x) ⦄ := by
  unfold pick
  by_cases empty : first > last
  · simp only [empty, ite_true]
    refine (WP.spec_ok _).mpr ?_
    simp only [gt_iff_lt, UScalar.lt_equiv] at empty
    exact ⟨fun c h => (by cases h), fun _ x h1 h2 => absurd (le_trans h1 h2) (by omega)⟩
  · simp only [empty, ite_false]
    simp only [gt_iff_lt, UScalar.lt_equiv, not_lt] at empty
    have two : 2 ^ 64 + 1 ≤ 2 ^ 128 := by norm_num
    step as ⟨ gap, hgap ⟩
    step as ⟨ count, hcount ⟩
    apply WP.spec_bind (Pₘ := fun s : Std.U128 =>
      first.val + s.val = Start first.val last.val (after.map (·.val)) ∧ s.val < count.val)
    · exact start_is first last after count empty (by omega)
    · rintro start ⟨start_is, from_start⟩
      have loop := pick_loop_is first used excluded count start 0#u128 (by omega) (by omega)
        (by have := last.hBounds; scalar_tac) from_start (by scalar_tac)
        (fun j hj => absurd hj (by scalar_tac))
      refine WP.spec_mono loop ?_
      intro r post
      -- the span is `first ..` of `count` addresses, the last of them `last`
      have span : first.val + count.val = last.val + 1 := by omega
      cases r with
      | none =>
        refine ⟨fun c h => (by cases h), fun _ x above below => ?_⟩
        obtain ⟨j, hj, is_x⟩ := cand_onto first.val count.val start.val x from_start above (by omega)
        rw [← is_x]
        exact post j hj
      | some c =>
        obtain ⟨j, hj, is_c, free, earlier⟩ := post
        refine ⟨fun c' h => ?_, fun h => (by cases h)⟩
        cases h
        refine ⟨?_, ?_, free, ?_⟩
        · rw [is_c]; unfold Cand; omega
        · rw [is_c]; unfold Cand
          have := Nat.mod_lt (start.val + j) (show 0 < count.val by omega)
          omega
        · -- where the turns begin
          have begins : Start first.val last.val (after.map (·.val)) = first.val + start.val :=
            start_is.symm
          simp only [begins]
          by_cases ahead : start.val + j < count.val
          · -- the turn `j` is after the start, and before the end of the span
            rw [cand_before _ _ _ _ ahead] at is_c
            refine ⟨fun _ x ge lt => ?_, fun h => absurd h (by omega)⟩
            have := earlier (x - first.val - start.val) (by omega)
            rwa [cand_before _ _ _ _ (by omega), show first.val + start.val + (x - first.val - start.val) = x by omega] at this
          · -- the turn `j` went round the end of the span
            rw [cand_round _ _ _ _ from_start hj (by omega)] at is_c
            refine ⟨fun h => absurd h (by omega), fun _ => ⟨fun x ge le => ?_, fun x ge lt => ?_⟩⟩
            · have := earlier (x - first.val - start.val) (by omega)
              rwa [cand_before _ _ _ _ (by omega), show first.val + start.val + (x - first.val - start.val) = x by omega] at this
            · have := earlier (x - first.val + count.val - start.val) (by omega)
              rwa [cand_round _ _ _ _ from_start (by omega) (by omega),
                show first.val + (start.val + (x - first.val + count.val - start.val) - count.val) = x by omega] at this
end NetAddrCore
