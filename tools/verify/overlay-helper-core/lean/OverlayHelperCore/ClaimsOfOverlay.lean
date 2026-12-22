-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof of `AnAcceptedAddressIsInTheOverlay` (Spec.lean): a block that
-- begins in a larger block lies in it, and so every address of the node's subnet is in the
-- overlay.
-- Why it is needed: the claim joins what `node_address` and `container_address` answer.
-- Read before this file: Spec.lean, ClaimsOfChecks.lean.
-- Notation: `f x ⦃ r => P r ⦄` is "the Rust `f` returns on `x`, with no panic, and its answer `r`
-- satisfies `P`"; `omega` proves a fact about whole numbers, with a product it cannot split as
-- one unknown.
import OverlayHelperCore.ClaimsOfChecks

open Aeneas Aeneas.Std Result velarx_overlay_helper_core

namespace OverlayHelperCore

/-- A block is a whole number of the blocks of a longer prefix: the size of the larger is the
size of the smaller times a number. -/
theorem larger_block_is_a_multiple (a b : Nat) (h : a ≤ b) (hb : b ≤ 32) :
    BlockSize a = BlockSize b * 2 ^ (b - a) := by
  unfold BlockSize
  rw [← pow_add]
  congr 1
  omega

/-- The arithmetic of that: a block of `Bn` addresses that begins in a block of `Bn * D` has all
its addresses in it (the first block is `qn * Bn`, the larger `qa * (Bn * D)`). -/
theorem blocks_nest (Bn D qa qn ip : Nat) (pos : 0 < Bn) (posD : 0 < D)
    (lo : qa * (Bn * D) ≤ qn * Bn) (hi : qn * Bn ≤ qa * (Bn * D) + Bn * D - 1)
    (lo_ip : qn * Bn ≤ ip) (hi_ip : ip ≤ qn * Bn + Bn - 1) :
    qa * (Bn * D) ≤ ip ∧ ip ≤ qa * (Bn * D) + Bn * D - 1 := by
  have shape : qa * (Bn * D) = qa * D * Bn := by ac_rfl
  have posBD : 0 < Bn * D := Nat.mul_pos pos posD
  have before : qn < qa * D + D := by
    by_contra late
    have : (qa * D + D) * Bn ≤ qn * Bn := Nat.mul_le_mul_right _ (by omega)
    have e : (qa * D + D) * Bn = qa * (Bn * D) + Bn * D := by ring
    omega
  have ends : (qn + 1) * Bn ≤ (qa * D + D) * Bn := Nat.mul_le_mul_right _ (by omega)
  have e1 : (qa * D + D) * Bn = qa * (Bn * D) + Bn * D := by ring
  have e2 : (qn + 1) * Bn = qn * Bn + Bn := by ring
  omega

/-- A net whose first address is in a net that is no longer lies in it: every address of the
smaller block is in the larger. -/
theorem a_block_that_begins_in_a_larger_block_is_in_it (all node : Net) (ip : Nat)
    (h : all.bits.val ≤ node.bits.val) (hn : node.bits.val ≤ 32)
    (begins : InNet all (FirstOf node)) (inside : InNet node ip) : InNet all ip := by
  have size_all := larger_block_is_a_multiple all.bits.val node.bits.val h hn
  have pos := (block_size_bounds node.bits.val).1
  have posD : 0 < 2 ^ (node.bits.val - all.bits.val) := Nat.two_pow_pos _
  unfold InNet LastOf FirstOf at *
  rw [size_all] at begins ⊢
  exact blocks_nest _ _ _ _ _ pos posD begins.1 begins.2 inside.1 inside.2

/-- Proof of `AnAcceptedAddressIsInTheOverlay`. -/
theorem accepted_address_is_in_the_overlay : AnAcceptedAddressIsInTheOverlay := by
  intro all node ha hn
  refine WP.spec_mono (node_address_answers all node ha hn) ?_
  rintro r ⟨yes, no⟩ a hr ip
  have subnet : IsNodeSubnet all node := by
    by_contra not_subnet
    rw [no not_subnet] at hr
    cases hr
  obtain ⟨a', hr', is_a'⟩ := yes subnet
  have same : a = a' := Option.some.inj (hr.symm.trans hr')
  refine WP.spec_mono (container_address_answers node ip hn) ?_
  intro accepted answer yes_accepted
  obtain ⟨inside, _, not_node, _⟩ := answer.mp yes_accepted
  refine ⟨a_block_that_begins_in_a_larger_block_is_in_it all node ip.val subnet.1 hn subnet.2.2
    inside, ?_⟩
  rw [same, is_a']
  exact not_node

end OverlayHelperCore
