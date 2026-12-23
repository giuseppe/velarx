-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what the three small functions under the checks answer: `size` is the
-- number of addresses of a block (`2 ^ (32 - bits)`, a /0 included), `first` is `FirstOf` of
-- Spec.lean, and `holds` says that an address is in the block.
-- Why it is needed: the claims of Claims.lean read the checks as statements about blocks (the
-- numbers from `FirstOf` to `LastOf`); the code divides by the size of the block.
-- Read before this file: Spec.lean.
-- Notation: `f x ⦃ r => P r ⦄` is "the Rust `f` returns on `x`, with no panic, and its answer `r`
-- satisfies `P`"; `step as ⟨ r, h ⟩` goes through one line of the Rust function and names its
-- result `r` and what is known of it `h`; `scalar_tac` proves a fact about machine numbers.
import OverlayHelperCore.Spec

open Aeneas Aeneas.Std Result velarx_overlay_helper_core

namespace OverlayHelperCore

/-- A block holds at least one address, and at most `2 ^ 32`. -/
theorem block_size_bounds (bits : Nat) : 0 < BlockSize bits ∧ BlockSize bits ≤ 2 ^ 32 := by
  unfold BlockSize
  exact ⟨Nat.two_pow_pos _, Nat.pow_le_pow_right (by omega) (by omega)⟩

/-- **`size`** returns the number of addresses of a block of `bits` bits, for every `bits`
(a prefix of 32 or more has one address: the shift by 32 of the first case is never done). -/
theorem size_is_the_block_size (bits : Std.U32) :
    size bits ⦃ r => r.val = BlockSize bits.val ⦄ := by
  unfold size
  by_cases big : bits ≥ 32#u32
  · simp only [big, ite_true, WP.spec_ok]
    have : bits.val ≥ 32 := by scalar_tac
    simp [BlockSize, show 32 - bits.val = 0 by omega]
  · simp only [big, ite_false]
    step as ⟨ i, hi ⟩
    step as ⟨ r, hr ⟩
    have h32 : bits.val < 32 := by scalar_tac
    have hi' : i.val = 32 - bits.val := by scalar_tac
    rw [hr, Nat.shiftLeft_eq, one_mul, hi']
    have : 2 ^ (32 - bits.val) < 2 ^ 64 := Nat.pow_lt_pow_right (by omega) (by omega)
    simp only [BlockSize]
    rw [Nat.mod_eq_of_lt (by scalar_tac)]

/-- **`first`** returns `FirstOf`, the network address of the net, for every net. -/
theorem first_is_first_of (net : Net) : first net ⦃ r => r.val = FirstOf net ⦄ := by
  unfold first
  refine WP.spec_bind (size_is_the_block_size net.bits) ?_
  intro s hs
  have ⟨pos, le⟩ := block_size_bounds net.bits.val
  step as ⟨ i, hi ⟩
  step as ⟨ i1, hi1 ⟩
  have hi' : i.val = net.address.val := by scalar_tac
  have : i1.val * s.val ≤ i.val := by rw [hi1]; exact Nat.div_mul_le_self _ _
  step as ⟨ r, hr ⟩
  rw [hr, hi1, hi', hs]; rfl

/-- An address is in the block of the net exactly when it has the quotient of the address of the
net: the blocks are the classes of the division by the size. -/
theorem same_quotient_iff_in_block (a ip B : Nat) (pos : 0 < B) :
    ip / B = a / B ↔ a / B * B ≤ ip ∧ ip ≤ a / B * B + B - 1 := by
  constructor
  · intro h
    have h1 := Nat.div_add_mod' ip B
    have h2 := Nat.mod_lt ip pos
    rw [h] at h1
    constructor
    · omega
    · omega
  · rintro ⟨lo, hi⟩
    apply le_antisymm
    · have : ip < (a / B + 1) * B := by rw [Nat.add_mul]; omega
      exact Nat.lt_succ_iff.mp ((Nat.div_lt_iff_lt_mul pos).mpr this)
    · exact (Nat.le_div_iff_mul_le pos).mpr lo

/-- **`holds`** returns, and says yes exactly when `ip` is in the block of the net. -/
theorem holds_is_in_net (net : Net) (ip : Std.U64) :
    holds net ip ⦃ r => (r = true ↔ InNet net ip.val) ⦄ := by
  unfold holds
  refine WP.spec_bind (size_is_the_block_size net.bits) ?_
  intro s hs
  have ⟨pos, le⟩ := block_size_bounds net.bits.val
  step as ⟨ i1, hi1 ⟩
  step as ⟨ i2, hi2 ⟩
  step as ⟨ i3, hi3 ⟩
  simp only [decide_eq_true_eq, UScalar.eq_equiv]
  have hi2' : i2.val = net.address.val := by scalar_tac
  rw [hi1, hi3, hi2', hs]
  unfold InNet LastOf FirstOf
  exact same_quotient_iff_in_block _ _ _ pos

end OverlayHelperCore
