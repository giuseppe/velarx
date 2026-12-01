-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `be` answers, the number that the first bytes of a list make, the
-- first the most significant, for at most eight bytes that are there.
--
-- Why it is needed: the head says the length of the payload in two or eight bytes.  The claim of
-- `head` (Spec.lean) says what that number is (`Number`); this is the proof that the loop of `be`
-- computes it, without overflow, in a 64 bit number.
--
-- Read before this file: WsCore/Spec.lean.
--
-- Notation: `f x ⦃ r => P r ⦄` reads: the Rust function `f`, given `x`, returns and its answer `r`
-- satisfies `P r`.  `s.drop i` and `s.take i` are the list `s` without its first `i` elements and its
-- first `i` elements.  `step` goes through one line of the Rust function; `scalar_tac` and `omega`
-- prove facts about numbers by arithmetic.  A loop is proved with an INVARIANT, a statement true at
-- every round, and a MEASURE, a number that falls at every round (the places left), which is why the
-- loop ends.
import WsCore.Spec
open Aeneas Aeneas.Std Result velarx_ws_core
namespace WsCore

/-- Number a list adds to `n`. -/
def NumberFrom (n : Nat) (bytes : List Std.U8) : Nat := bytes.foldl (fun n b => 256 * n + b.val) n

/-- The loop of `be` from the place `i`. -/
theorem be_loop_answers (buf : Slice Std.U8) (at_ count : Std.Usize) (n0 : Std.U64) (i0 : Std.Usize)
    (count_small : count.val ≤ 8) (there : at_.val + count.val ≤ buf.length)
    (from_start : i0.val ≤ count.val) (small : n0.val < 256 ^ i0.val) :
    be_loop buf at_ count n0 i0 ⦃ r =>
      r.val = NumberFrom n0.val (((buf.val.drop at_.val).take count.val).drop i0.val) ∧
      r.val < 256 ^ count.val ⦄ := by
  unfold be_loop
  apply loop.spec_decr_nat (fun (q : Std.U64 × Std.Usize) => count.val - q.2.val)
    (fun (q : Std.U64 × Std.Usize) =>
      q.2.val ≤ count.val ∧ q.1.val < 256 ^ q.2.val ∧
      NumberFrom q.1.val (((buf.val.drop at_.val).take count.val).drop q.2.val) =
        NumberFrom n0.val (((buf.val.drop at_.val).take count.val).drop i0.val))
  · rintro ⟨n, i⟩ ⟨from_i, small_n, same⟩
    simp only at from_i small_n same ⊢
    unfold be_loop.body
    by_cases below : i.val < count.val
    · have below' : i < count := by scalar_tac
      simp only [below', ite_true]
      have pow : 256 ^ (i.val + 1) = 256 ^ i.val * 256 := pow_succ _ _
      have pow_le : 256 ^ (i.val + 1) ≤ 256 ^ 8 := Nat.pow_le_pow_right (by omega) (by omega)
      have mul_ok : n.val * 256 ≤ Std.U64.max := by
        have : n.val * 256 < 256 ^ (i.val + 1) := by rw [pow]; omega
        have : (256:Nat) ^ 8 = 2 ^ 64 := by norm_num
        scalar_tac
      step as ⟨ i1, is_i1 ⟩
      step as ⟨ i2, is_i2 ⟩
      step as ⟨ b, is_b ⟩
      simp only [lift, Std.bind_ok]
      have b_val := core.convert.num.FromU64U8.from_val_eq b
      have b_small : b.val < 256 := by scalar_tac
      have add_ok : i1.val + (core.convert.num.FromU64U8.from b).val ≤ Std.U64.max := by
        have : n.val * 256 + b.val < 256 ^ (i.val + 1) := by
          rw [pow]
          have : n.val + 1 ≤ 256 ^ i.val := small_n
          calc n.val * 256 + b.val < n.val * 256 + 256 := by omega
            _ = (n.val + 1) * 256 := by ring
            _ ≤ 256 ^ i.val * 256 := Nat.mul_le_mul_right 256 this
        have : (256:Nat) ^ 8 = 2 ^ 64 := by norm_num
        scalar_tac
      step as ⟨ n1, is_n1 ⟩
      step as ⟨ next, is_next ⟩
      have left : ((buf.val.drop at_.val).take count.val).drop i.val =
          b :: ((buf.val.drop at_.val).take count.val).drop (i.val + 1) := by
        have in_range : i.val < (((buf.val.drop at_.val).take count.val)).length := by
          simp [Slice.length] at there ⊢; omega
        rw [List.drop_eq_getElem_cons in_range, is_b]
        simp [List.getElem_take, List.getElem_drop, is_i2]
      refine ⟨by scalar_tac, ?_, ?_, by scalar_tac⟩
      · scalar_tac
      · have n1_val : n1.val = 256 * n.val + b.val := by scalar_tac
        rw [← same, left, is_next]
        simp only [NumberFrom, List.foldl_cons, n1_val]
    · have below' : ¬ i < count := by scalar_tac
      simp only [below', ite_false]
      refine (WP.spec_ok _).mpr ?_
      have eq_count : i.val = count.val := by omega
      refine ⟨?_, by rw [← eq_count]; exact small_n⟩
      rw [← same, eq_count]
      simp [NumberFrom]
  · exact ⟨from_start, small, rfl⟩

/-- `be` answers the number of the `count` bytes of `buf` from `at` (at most eight, all there). -/
@[step]
theorem be_answers (buf : Slice Std.U8) (at_ count : Std.Usize) (count_small : count.val ≤ 8)
    (there : at_.val + count.val ≤ buf.length) :
    be buf at_ count ⦃ r =>
      r.val = Number ((buf.val.drop at_.val).take count.val) ∧ r.val < 256 ^ count.val ⦄ := by
  unfold be
  refine WP.spec_mono (be_loop_answers buf at_ count 0#u64 0#usize count_small there (by simp) (by simp)) ?_
  rintro r ⟨is_r, small⟩
  exact ⟨by simpa [Number, NumberFrom] using is_r, small⟩

end WsCore
