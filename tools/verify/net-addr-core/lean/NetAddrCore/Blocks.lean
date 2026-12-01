-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the claims about blocks of Spec.lean: `first`, `last`, `in_block`,
-- `overlaps`, the host addresses and the spans of the IPAM.
--
-- Why it is needed: the code builds a mask of the last `bits - prefix` bits (`host_mask`) and works
-- with it; the proof says what the mask is (`host_mask_is`), what each function makes of it, and that
-- no line overflows.
--
-- Read before this file: NetAddrCore/Spec.lean and NetAddrCore/Bits.lean.
--
-- Notation: `step as ⟨ x, hx ⟩` runs one Rust line and names its result `x` and what is known of it
-- `hx`; `@[step]` marks a theorem `step` may use for the call of that function; `scalar_tac` and
-- `omega` solve goals of whole-number arithmetic; `x.val` is the number inside a machine integer.
import NetAddrCore.Bits

open Aeneas Aeneas.Std Result velarx_net_addr_core

namespace NetAddrCore

/-- The bits that `~~~` leaves of a 128-bit number are those the number has not. -/
theorem val_not (x : Std.U128) : (~~~x).val = 2 ^ 128 - 1 - x.val := by
  rw [← UScalar.bv_toNat, UScalar.bv_not, BitVec.toNat_not, UScalar.bv_toNat]
  simp

/-- `host_mask` returns the mask of the last `bits - prefix` bits: `2 ^ (bits - prefix) - 1`, and `0`
for a prefix as long as the address or longer. -/
@[step]
theorem host_mask_is (bits «prefix» : Std.U8) (hb : bits.val ≤ 128) :
    host_mask bits «prefix» ⦃ r => r.val = 2 ^ (bits.val - «prefix».val) - 1 ⦄ := by
  unfold host_mask
  split
  · rename_i ge
    refine (WP.spec_ok _).mpr ?_
    have : bits.val - «prefix».val = 0 := by scalar_tac
    simp [this]
  · rename_i lt
    step as ⟨ i, hi ⟩
    step as ⟨ j, hj ⟩
    have := Std.U128.ShiftRight_spec core.num.U128.MAX j (by scalar_tac)
    refine WP.spec_mono this ?_
    intro r ⟨h1, h2⟩
    -- (a shift right of all the ones by `128 - i` bits leaves `i` ones)
    have key : ∀ i < 129, (2 ^ 128 - 1) >>> (128 - i) = 2 ^ i - 1 := by decide +kernel
    have e := key i.val (by scalar_tac)
    have mx : (core.num.U128.MAX).val = 2 ^ 128 - 1 := by simp [core.num.U128.MAX, U128.rMax]
    rw [h1, mx, show j.val = 128 - i.val by scalar_tac, e, hi]

/-- The block of a subnet is below `2 ^ 128` when its number is. -/
theorem block_in_range (bits net h : Nat) (hb : bits ≤ 128) (hn : net < 2 ^ 128) (hh : h ≤ bits) :
    net / 2 ^ h * 2 ^ h ≤ net ∧ net / 2 ^ h * 2 ^ h + 2 ^ h - 1 < 2 ^ 128 :=
  ⟨Nat.div_mul_le_self _ _, last_lt net h (by omega) hn⟩

/-- `first` returns the first number of the block. -/
@[step]
theorem first_is (bits : Std.U8) (net : Std.U128) («prefix» : Std.U8) (hb : bits.val ≤ 128) :
    first bits net «prefix» ⦃ r => r.val = First bits.val net.val «prefix».val ⦄ := by
  unfold first
  step as ⟨ m, hm ⟩
  simp only [lift, bind_ok]
  refine (WP.spec_ok _).mpr ?_
  rw [UScalar.val_and, val_not, hm, and_not_mask _ _ (by scalar_tac) (by scalar_tac)]
  rfl

/-- `last` returns the last number of the block. -/
@[step]
theorem last_is (bits : Std.U8) (net : Std.U128) («prefix» : Std.U8) (hb : bits.val ≤ 128) :
    last bits net «prefix» ⦃ r => r.val = Last bits.val net.val «prefix».val ⦄ := by
  unfold last
  step as ⟨ m, hm ⟩
  rw [UScalar.val_or, hm, or_mask]
  unfold Last First
  have : 0 < 2 ^ (bits.val - «prefix».val) := by positivity
  omega

/-- `in_block` returns true exactly for the numbers of the block. -/
@[step]
theorem in_block_is (bits : Std.U8) (net : Std.U128) («prefix» : Std.U8) (ip : Std.U128)
    (hb : bits.val ≤ 128) :
    in_block bits net «prefix» ip ⦃ r =>
      r = true ↔ InBlock bits.val net.val «prefix».val ip.val ⦄ := by
  unfold in_block
  simp only [lift, bind_ok]
  step as ⟨ m, hm ⟩
  rw [in_block_iff_div, decide_eq_true_iff, UScalar.eq_equiv, UScalar.val_and, val_not,
    UScalar.val_xor, hm]
  exact (xor_clear ip.val net.val (bits.val - «prefix».val) (by omega) (by scalar_tac)
    (by scalar_tac))
/-- Dividing by `2 ^ hb` and then by `2 ^ (ha - hb)` is dividing by `2 ^ ha` (when `hb ≤ ha`). -/
theorem div_div_pow (y ha hb : Nat) (h : hb ≤ ha) : y / 2 ^ ha = y / 2 ^ hb / 2 ^ (ha - hb) := by
  rw [Nat.div_div_eq_div_mul, ← pow_add]
  congr 2
  omega

/-- Two blocks have an address in common exactly when one of them has the first address of the
other: blocks are nested or apart. -/
theorem shares_iff (bits a ap b bp : Nat) :
    Shares bits a ap b bp ↔ InBlock bits a ap b ∨ InBlock bits b bp a := by
  constructor
  · rintro ⟨x, hxa, hxb⟩
    rw [in_block_iff_div] at hxa hxb
    rw [in_block_iff_div, in_block_iff_div]
    rcases le_total (bits - bp) (bits - ap) with h | h
    -- the block of `b` is the smaller: `b` is in the block of `a`
    · left
      rw [div_div_pow b _ _ h, ← hxb, ← div_div_pow x _ _ h, hxa]
    -- the block of `a` is the smaller: `a` is in the block of `b`
    · right
      rw [div_div_pow a _ _ h, ← hxa, ← div_div_pow x _ _ h, hxb]
  · rintro (h | h)
    · exact ⟨b, h, (in_block_iff_div ..).2 rfl⟩
    · exact ⟨a, (in_block_iff_div ..).2 rfl, h⟩

/-- `overlaps` returns true exactly when some address is in both subnets. -/
@[step]
theorem overlaps_is (bits : Std.U8) (a : Std.U128) (a_prefix : Std.U8) (b : Std.U128)
    (b_prefix : Std.U8) (hb : bits.val ≤ 128) :
    overlaps bits a a_prefix b b_prefix ⦃ r =>
      r = true ↔ Shares bits.val a.val a_prefix.val b.val b_prefix.val ⦄ := by
  unfold overlaps
  step as ⟨ in_a, h_a ⟩
  rw [shares_iff]
  split
  · simp_all
  · rename_i no
    step as ⟨ in_b, h_b ⟩
    simp_all
/-- `is_host_v4` returns true exactly for the host addresses of an IPv4 subnet. -/
@[step]
theorem is_host_v4_is (net : Std.U128) («prefix» : Std.U8) (ip : Std.U128) :
    is_host_v4 net «prefix» ip ⦃ r => r = true ↔ IsHost4 net.val «prefix».val ip.val ⦄ := by
  unfold is_host_v4
  step as ⟨ inside, h_in ⟩
  split
  · step as ⟨ f, h_f ⟩
    split
    · step as ⟨ l, h_l ⟩
      simp_all [IsHost4, InBlock, UScalar.eq_equiv]
      omega
    · simp_all [IsHost4, InBlock]
  · simp_all [IsHost4, InBlock]
    omega

/-- `is_host_v6` returns true exactly for the host addresses of an IPv6 subnet. -/
@[step]
theorem is_host_v6_is (net : Std.U128) («prefix» : Std.U8) (ip : Std.U128) :
    is_host_v6 net «prefix» ip ⦃ r => r = true ↔ IsHost6 net.val «prefix».val ip.val ⦄ := by
  unfold is_host_v6
  step as ⟨ inside, h_in ⟩
  split
  · step as ⟨ f, h_f ⟩
    simp_all [IsHost6, InBlock, UScalar.eq_equiv]
  · simp_all [IsHost6, InBlock]
    omega
/-- `span_v4` returns the host addresses of the subnet that are within `lo..hi`. -/
@[step]
theorem span_v4_is (net : Std.U128) («prefix» : Std.U8) (lo hi : Std.U128) :
    span_v4 net «prefix» lo hi ⦃ s => ∀ x,
      (s.1.val ≤ x ∧ x ≤ s.2.val) ↔
        (IsHost4 net.val «prefix».val x ∧ lo.val ≤ x ∧ x ≤ hi.val) ⦄ := by
  unfold span_v4
  split
  · rename_i big
    refine (WP.spec_ok _).mpr ?_
    intro x
    have h2 : 2 ^ (32 - «prefix».val) ≤ 2 := by
      calc 2 ^ (32 - «prefix».val) ≤ 2 ^ 1 := Nat.pow_le_pow_right (by omega) (by scalar_tac)
        _ = 2 := by norm_num
    simp only [IsHost4, Last]
    simp
    omega
  · rename_i small
    have h4 : 4 ≤ 2 ^ (32 - «prefix».val) := by
      calc 4 = 2 ^ 2 := by norm_num
        _ ≤ 2 ^ (32 - «prefix».val) := Nat.pow_le_pow_right (by omega) (by scalar_tac)
    have hl : First 32 net.val «prefix».val + 2 ^ (32 - «prefix».val) - 1 < 2 ^ 128 :=
      last_lt net.val (32 - «prefix».val) (by omega) (by scalar_tac)
    step as ⟨ f, hf ⟩
    have room : f.val + 1 ≤ U128.max := by
      have : 2 ^ 128 = U128.max + 1 := by simp [U128.max, U128.numBits]
      omega
    step as ⟨ from0, hfrom0 ⟩
    by_cases c1 : from0 < lo
    · simp only [c1, ite_true, bind_ok]
      step as ⟨ l, hl' ⟩
      have one_le : 1 ≤ l.val := by unfold Last First at hl'; omega
      step as ⟨ to0, hto0 ⟩
      by_cases c2 : to0 > hi
      · simp only [c2, ite_true]
        refine (WP.spec_ok _).mpr ?_
        intro x
        simp only [IsHost4, Last, gt_iff_lt, UScalar.lt_equiv, not_lt] at *
        omega
      · simp only [c2, ite_false]
        refine (WP.spec_ok _).mpr ?_
        intro x
        simp only [IsHost4, Last, gt_iff_lt, UScalar.lt_equiv, not_lt] at *
        omega
    · simp only [c1, ite_false, bind_ok]
      step as ⟨ l, hl' ⟩
      have one_le : 1 ≤ l.val := by unfold Last First at hl'; omega
      step as ⟨ to0, hto0 ⟩
      by_cases c2 : to0 > hi
      · simp only [c2, ite_true]
        refine (WP.spec_ok _).mpr ?_
        intro x
        simp only [IsHost4, Last, gt_iff_lt, UScalar.lt_equiv, not_lt] at *
        omega
      · simp only [c2, ite_false]
        refine (WP.spec_ok _).mpr ?_
        intro x
        simp only [IsHost4, Last, gt_iff_lt, UScalar.lt_equiv, not_lt] at *
        omega
/-- The last number of a block is its first, with the `2 ^ (bits - prefix) - 1` numbers after it. -/
theorem last_eq (bits net «prefix» : Nat) :
    Last bits net «prefix» = First bits net «prefix» + 2 ^ (bits - «prefix») - 1 := rfl

/-- `IP6_SCAN` is `2 ^ 20`. -/
@[step]
theorem ip6_scan_is : IP6_SCAN ⦃ r => r.val = 2 ^ 20 ⦄ := by
  unfold IP6_SCAN
  step*

/-- `span_v6` returns the host addresses of the subnet, the first 2^20 of them. -/
@[step]
theorem span_v6_is (net : Std.U128) («prefix» : Std.U8) :
    span_v6 net «prefix» ⦃ s => ∀ x,
      (s.1.val ≤ x ∧ x ≤ s.2.val) ↔
        (IsHost6 net.val «prefix».val x ∧ x ≤ First 128 net.val «prefix».val + 2 ^ 20) ⦄ := by
  unfold span_v6
  split
  · refine (WP.spec_ok _).mpr ?_
    intro x
    have h1 : 2 ^ (128 - «prefix».val) ≤ 1 := by
      calc 2 ^ (128 - «prefix».val) ≤ 2 ^ 0 := Nat.pow_le_pow_right (by omega) (by scalar_tac)
        _ = 1 := by norm_num
    simp only [IsHost6, Last]
    simp
    omega
  · rename_i small
    have h2 : 2 ≤ 2 ^ (128 - «prefix».val) := by
      calc 2 = 2 ^ 1 := by norm_num
        _ ≤ 2 ^ (128 - «prefix».val) := Nat.pow_le_pow_right (by omega) (by scalar_tac)
    have hl : First 128 net.val «prefix».val + 2 ^ (128 - «prefix».val) - 1 < 2 ^ 128 :=
      last_lt net.val (128 - «prefix».val) (by omega) (by scalar_tac)
    step as ⟨ f, hf ⟩
    have room : f.val + 1 ≤ U128.max := by
      have : 2 ^ 128 = U128.max + 1 := by simp [U128.max, U128.numBits]
      omega
    step as ⟨ from0, hfrom0 ⟩
    step as ⟨ to0, hto0 ⟩
    have above : from0.val ≤ to0.val := by rw [last_eq] at hto0; omega
    step as ⟨ gap, hgap ⟩
    step as ⟨ scan, hscan ⟩
    by_cases big : gap ≥ scan
    · simp only [big, ite_true]
      have room2 : from0.val + scan.val ≤ U128.max := by
        have : 2 ^ 128 = U128.max + 1 := by simp [U128.max, U128.numBits]
        have : scan.val ≤ gap.val := big
        rw [last_eq] at hto0
        omega
      step as ⟨ top, htop ⟩
      step as ⟨ stop, hstop ⟩
      intro x
      simp only [IsHost6, Last, ge_iff_le, UScalar.le_equiv] at *
      omega
    · simp only [big, ite_false]
      refine (WP.spec_ok _).mpr ?_
      intro x
      simp only [IsHost6, Last, ge_iff_le, UScalar.le_equiv, not_le] at *
      omega
end NetAddrCore
