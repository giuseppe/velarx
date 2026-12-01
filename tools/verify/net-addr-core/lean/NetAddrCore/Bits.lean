-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the facts about numbers that the proofs of the blocks need, stated of
-- whole numbers and not of the code: what clearing, setting and comparing the last `h` bits of a
-- 128-bit number is in terms of dividing by `2 ^ h`.
--
-- Why it is needed: the code works on bits (`&`, `|`, `^`, `!`, shifts); Spec.lean speaks of
-- `First` and `Last`, numbers.  `and_not_mask` and `or_mask` say what the two masks do; `xor_clear`
-- says that two numbers have the same upper bits when their `^` has none.
--
-- Read before this file: NetAddrCore/Spec.lean.
--
-- Notation: `Nat.testBit x i` is bit `i` of `x` (bit 0 the last); `x &&& y`, `x ||| y`, `x ^^^ y` are
-- the bit-wise and, or and xor; `Nat.eq_of_testBit_eq` shows two numbers equal by their bits;
-- `simp` simplifies with the facts it is given; `omega` solves goals of whole-number arithmetic.
import NetAddrCore.Spec

namespace NetAddrCore

/-- The 128-bit numbers with the last `h` bits clear, as the product the code builds: `~~~` of the
mask of `h` bits is `2 ^ 128 - 1` minus it. -/
theorem not_mask (h : Nat) (hh : h ≤ 128) :
    2 ^ 128 - 1 - (2 ^ h - 1) = (2 ^ (128 - h) - 1) * 2 ^ h := by
  have e : 2 ^ 128 = 2 ^ (128 - h) * 2 ^ h := by rw [← pow_add]; congr 1; omega
  have hp : 1 ≤ 2 ^ h := Nat.one_le_two_pow
  have hq : 2 ^ h ≤ 2 ^ (128 - h) * 2 ^ h := Nat.le_mul_of_pos_left _ (by positivity)
  rw [Nat.sub_mul, one_mul, ← e]
  omega

/-- Clearing the last `h` bits of a 128-bit number is rounding it down to a multiple of `2 ^ h`. -/
theorem and_not_mask (x h : Nat) (hh : h ≤ 128) (hx : x < 2 ^ 128) :
    x &&& (2 ^ 128 - 1 - (2 ^ h - 1)) = x / 2 ^ h * 2 ^ h := by
  rw [not_mask h hh]
  apply Nat.eq_of_testBit_eq
  intro i
  rw [Nat.testBit_and, Nat.testBit_mul_two_pow, Nat.testBit_mul_two_pow,
    Nat.testBit_two_pow_sub_one, Nat.testBit_div_two_pow]
  by_cases hi : h ≤ i
  · by_cases hj : i < 128
    · have : i - h < 128 - h := by omega
      simp [hi, this, show i - h + h = i by omega]
    · have big : x.testBit i = false :=
        Nat.testBit_eq_false_of_lt
          (lt_of_lt_of_le hx (Nat.pow_le_pow_right (by omega) (by omega)))
      have : ¬ i - h < 128 - h := by omega
      simp [hi, this, show i - h + h = i by omega, big]
  · simp [hi]

/-- Setting the last `h` bits of a number is rounding it down to a multiple of `2 ^ h` and adding
`2 ^ h - 1`. -/
theorem or_mask (x h : Nat) : x ||| (2 ^ h - 1) = x / 2 ^ h * 2 ^ h + (2 ^ h - 1) := by
  have small : 2 ^ h - 1 < 2 ^ h := Nat.sub_lt (by positivity) (by omega)
  have := Nat.shiftLeft_add_eq_or_of_lt (a := x / 2 ^ h) small
  rw [Nat.shiftLeft_eq] at this
  rw [this]
  apply Nat.eq_of_testBit_eq
  intro i
  rw [Nat.testBit_or, Nat.testBit_or, Nat.testBit_mul_two_pow, Nat.testBit_two_pow_sub_one,
    Nat.testBit_div_two_pow]
  by_cases hi : h ≤ i
  · have : ¬ i < h := by omega
    simp [hi, this, show i - h + h = i by omega]
  · have : i < h := by omega
    simp [hi, this]

/-- Two 128-bit numbers have the same bits from the `h`-th on exactly when the `^` of the two has
none after clearing the last `h` bits. -/
theorem xor_clear (x y h : Nat) (hh : h ≤ 128) (hx : x < 2 ^ 128) (hy : y < 2 ^ 128) :
    (x ^^^ y) &&& (2 ^ 128 - 1 - (2 ^ h - 1)) = 0 ↔ x / 2 ^ h = y / 2 ^ h := by
  have hxy : x ^^^ y < 2 ^ 128 := Nat.xor_lt_two_pow hx hy
  rw [and_not_mask _ _ hh hxy, Nat.xor_div_two_pow]
  have p : 0 < 2 ^ h := by positivity
  rw [Nat.mul_eq_zero, Nat.xor_eq_zero_iff]
  simp

/-- The numbers of the block of the subnet `net/prefix` are those that divide to the same number by
`2 ^ (bits - prefix)` as `net` (that is, begin with the same bits). -/
theorem in_block_iff_div (bits net «prefix» x : Nat) :
    InBlock bits net «prefix» x ↔ x / 2 ^ (bits - «prefix») = net / 2 ^ (bits - «prefix») := by
  have p : 0 < 2 ^ (bits - «prefix») := by positivity
  rw [Nat.div_eq_iff p]
  unfold InBlock Last First
  rfl

/-- The last number of a block is below `2 ^ 128` when `net` is. -/
theorem last_lt (net h : Nat) (hh : h ≤ 128) (hn : net < 2 ^ 128) :
    net / 2 ^ h * 2 ^ h + 2 ^ h - 1 < 2 ^ 128 := by
  have p : 0 < 2 ^ h := by positivity
  have e : 2 ^ 128 = 2 ^ (128 - h) * 2 ^ h := by rw [← pow_add]; congr 1; omega
  have q : net / 2 ^ h < 2 ^ (128 - h) := by
    rw [Nat.div_lt_iff_lt_mul p, ← e]; exact hn
  have : (net / 2 ^ h + 1) * 2 ^ h ≤ 2 ^ (128 - h) * 2 ^ h := Nat.mul_le_mul_right _ q
  rw [add_mul, one_mul] at this
  omega

end NetAddrCore
