-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `ranges_budget` and `chunks_budget` answer: the sum of the lengths or sizes, at most `u64::MAX`.
-- Why it is needed: the budget of an exchange is the sum of what was asked for; a wrapped sum would let a worker send more.
-- Read before this file: Spec.lean, Basics.lean.
-- Notation: `f x ⦃ r => P r ⦄` is "the Rust `f` returns on `x`, with no panic and no endless loop, and its answer `r` satisfies `P`"; `step as ⟨ x, hx ⟩` runs one line of a Rust function and names its result `x` and what is known of it `hx`; `scalar_tac` and `omega` prove facts about machine numbers by arithmetic; `x.val` is the number a machine integer holds. `loop.spec_decr_nat` proves what a loop answers from a fact each turn keeps and a number that goes down; `l.take i` is the first `i` elements of `l`.
import Steps
import Lists
import XchgCore.Spec
import XchgCore.Basics
open Aeneas Aeneas.Std Result velarx_xchg_core
namespace XchgCore

theorem sumOfRanges_take_succ (l : List (Std.U64 × Std.U64)) (i : Nat) (h : i < l.length) :
    sumOfRanges (l.take (i + 1)) = sumOfRanges (l.take i) + (l[i].2.val - l[i].1.val) := by
  unfold sumOfRanges
  rw [take_one_more l i h, List.map_append, List.sum_append]
  simp

theorem ranges_budget_loop_sums (ranges : Slice (Std.U64 × Std.U64)) (total : Std.U64)
    (i : Std.Usize) (inside : i.val ≤ ranges.length)
    (is_total : total.val = min Std.U64.max (sumOfRanges (ranges.val.take i.val))) :
    ranges_budget_loop ranges total i ⦃ r => r.val = min Std.U64.max (sumOfRanges ranges.val) ⦄ := by
  unfold ranges_budget_loop
  apply loop.spec_decr_nat (fun (q : Std.U64 × Std.Usize) => ranges.length - q.2.val)
    (fun (q : Std.U64 × Std.Usize) => q.2.val ≤ ranges.length ∧
      q.1.val = min Std.U64.max (sumOfRanges (ranges.val.take q.2.val)))
  · rintro ⟨total, i⟩ ⟨inside, is_total⟩
    simp only at inside is_total ⊢
    unfold ranges_budget_loop.body
    have s_len : ranges.val.length = ranges.length := rfl
    by_cases below : i.val < ranges.length
    · have below' : i < Slice.len ranges := by scalar_tac
      simp only [below', ite_true]
      step as ⟨ p, hp ⟩
      rename_i hpair
      simp only [lift, Std.bind_ok]
      step as ⟨ j, hj ⟩
      have hfst := congrArg Prod.fst hpair
      have hsnd := congrArg Prod.snd hpair
      simp only at hfst hsnd
      rw [saturating_add_val, saturating_sub_val, is_total]
      refine ⟨by omega, ?_, by omega⟩
      rw [hj, sumOfRanges_take_succ ranges.val i.val (by omega)]
      simp only [hfst, hsnd]
      omega
    · have : i.val = ranges.length := by omega
      have below' : ¬ i < Slice.len ranges := by scalar_tac
      simp only [below', ite_false]
      refine (WP.spec_ok _).mpr ?_
      simp only
      rw [is_total, this, ← s_len, List.take_length]
  · exact ⟨inside, is_total⟩

theorem the_budget_of_ranges : TheBudgetOfRanges := by
  intro ranges
  unfold ranges_budget
  have := ranges_budget_loop_sums ranges 0#u64 0#usize (by simp)
    (by simp [sumOfRanges])
  exact this

theorem sumOfChunks_take_succ (l : List Chunk) (i : Nat) (h : i < l.length) :
    sumOfChunks (l.take (i + 1)) = sumOfChunks (l.take i) + l[i].size.val := by
  unfold sumOfChunks
  rw [take_one_more l i h, List.map_append, List.sum_append]
  simp

theorem chunks_budget_loop_sums (chunks : Slice Chunk) (total : Std.U64)
    (i : Std.Usize) (inside : i.val ≤ chunks.length)
    (is_total : total.val = min Std.U64.max (sumOfChunks (chunks.val.take i.val))) :
    chunks_budget_loop chunks total i ⦃ r => r.val = min Std.U64.max (sumOfChunks chunks.val) ⦄ := by
  unfold chunks_budget_loop
  apply loop.spec_decr_nat (fun (q : Std.U64 × Std.Usize) => chunks.length - q.2.val)
    (fun (q : Std.U64 × Std.Usize) => q.2.val ≤ chunks.length ∧
      q.1.val = min Std.U64.max (sumOfChunks (chunks.val.take q.2.val)))
  · rintro ⟨total, i⟩ ⟨inside, is_total⟩
    simp only at inside is_total ⊢
    unfold chunks_budget_loop.body
    have s_len : chunks.val.length = chunks.length := rfl
    by_cases below : i.val < chunks.length
    · have below' : i < Slice.len chunks := by scalar_tac
      simp only [below', ite_true]
      step as ⟨ c ⟩
      rename_i hc
      simp only [lift, Std.bind_ok]
      step as ⟨ j, hj ⟩
      rw [saturating_add_val, is_total]
      refine ⟨by omega, ?_, by omega⟩
      rw [hj, sumOfChunks_take_succ chunks.val i.val (by omega), ← hc]
      omega
    · have : i.val = chunks.length := by omega
      have below' : ¬ i < Slice.len chunks := by scalar_tac
      simp only [below', ite_false]
      refine (WP.spec_ok _).mpr ?_
      simp only
      rw [is_total, this, ← s_len, List.take_length]
  · exact ⟨inside, is_total⟩

theorem the_budget_of_chunks : TheBudgetOfChunks := by
  intro chunks
  unfold chunks_budget
  exact chunks_budget_loop_sums chunks 0#u64 0#usize (by simp) (by simp [sumOfChunks])
end XchgCore
