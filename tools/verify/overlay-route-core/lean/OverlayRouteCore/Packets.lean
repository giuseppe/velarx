-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the claims of Spec.lean about the packet checks and the
-- subnet of a peer id: `outbound`, `inbound`, `arp_reply`, `subnet_network`, and the functions they
-- read numbers with (`word`, `half`, `subnet_of`).  None has a loop; each is followed line by line.
-- Why it is needed: these are the checks that keep a container from sending as another, and a peer
-- from sending as the containers of another peer.
-- Read before this file: Spec.lean, HolderLoop.lean.
-- Notation: `step as ⟨ x, is_x ⟩` goes through one line of the Rust function and names its answer;
-- `@[step]` makes a theorem one that `step` uses for the call of that function; `split` takes
-- the two sides of an `if`; `omega` and `scalar_tac` prove facts about numbers by arithmetic.
import Mathlib.Tactic.IntervalCases
import OverlayRouteCore.Spec
import OverlayRouteCore.ReturnedAnswers
import OverlayRouteCore.HolderLoop

open Aeneas Aeneas.Std Result velarx_overlay_route_core

namespace OverlayRouteCore

noncomputable section

/-- The byte at a place inside `bytes` is the byte `Byte` reads. -/
theorem byte_inside (bytes : List Std.U8) (i : Nat) (inside : i < bytes.length) :
    Byte bytes i = bytes[i].val := by
  simp [Byte, List.getElem?_eq_getElem inside]

/-- **`word`** reads four bytes as the number they make, for every place with four bytes after
it. -/
@[step]
theorem word_answers (bytes : Slice Std.U8) (at_ : Std.Usize) (inside : at_.val + 3 < bytes.length) :
    word bytes at_ ⦃ r => r.val = Word bytes.val at_.val ⦄ := by
  unfold word
  step*
  have b0 := byte_inside bytes.val at_.val (by scalar_tac)
  have b1 := byte_inside bytes.val (at_.val + 1) (by scalar_tac)
  have b2 := byte_inside bytes.val (at_.val + 2) (by scalar_tac)
  have b3 := byte_inside bytes.val (at_.val + 3) (by scalar_tac)
  have c1 : i1.val = i.val := by simp [i1_post, UScalar.cast_val_eq]; scalar_tac
  have c5 : i5.val = i4.val := by simp [i5_post, UScalar.cast_val_eq]; scalar_tac
  have c10 : i10.val = i9.val := by simp [i10_post, UScalar.cast_val_eq]; scalar_tac
  have c15 : i15.val = i14.val := by simp [i15_post, UScalar.cast_val_eq]; scalar_tac
  unfold Word
  rw [b0, b1, b2, b3]
  simp only [i_post, i4_post, i9_post, i14_post, i3_post, i8_post, i13_post] at *
  scalar_tac

/-- **`subnet_of`** is the /24 of an address: the number of its first address. -/
@[step]
theorem subnet_of_answers (address : Std.U32) :
    subnet_of address ⦃ r => r.val = address.val / 256 * 256 ⦄ := by
  unfold subnet_of
  step*

/-- **`outbound`** sends a frame on only from the container's own address (`AContainerSendsOnlyFromItsOwnAddress`).  It follows the Rust function line by line: the length, the source, the destination, the node. -/
theorem a_container_sends_only_from_its_own_address : AContainerSendsOnlyFromItsOwnAddress := by
  intro frame own node
  unfold outbound
  step as ⟨ i1, i1_is ⟩
  split
  · -- less than a header: not sent on
    rename_i short
    refine (WP.spec_ok _).mpr ?_
    intro d
    have : frame.length < 34 := by scalar_tac
    simp only [reduceCtorEq, false_iff]
    omega
  · rename_i long
    have long' : 34 ≤ frame.length := by scalar_tac
    step as ⟨ i2, i2_is ⟩
    step as ⟨ source, source_is ⟩
    have w26 : source.val = Word frame.val 26 := by simpa [i2_is] using source_is
    split
    · -- another source address: not sent on
      rename_i other
      refine (WP.spec_ok _).mpr ?_
      intro d
      simp only [reduceCtorEq, false_iff]
      have differ : source.val ≠ own.val := by
        intro same
        exact (by simpa using other : source ≠ own) (UScalar.eq_of_val_eq same)
      rintro ⟨_, same, _⟩
      exact differ (by rw [w26, same])
    · rename_i own_is
      have same_source : Word frame.val 26 = own.val := by
        rw [← w26]; simpa using own_is
      step as ⟨ i3, i3_is ⟩
      step as ⟨ dest, dest_is ⟩
      have w30 : dest.val = Word frame.val 30 := by simpa [i3_is] using dest_is
      split
      · -- for the node itself: not sent on
        rename_i for_node
        refine (WP.spec_ok _).mpr ?_
        intro d
        simp only [reduceCtorEq, false_iff]
        rintro ⟨_, _, is_dest, other⟩
        exact other (by rw [is_dest, ← w30, for_node])
      · rename_i not_node
        refine (WP.spec_ok _).mpr ?_
        intro d
        constructor
        · intro is_d
          cases is_d
          exact ⟨long', same_source, w30, fun h => not_node (UScalar.eq_of_val_eq h)⟩
        · rintro ⟨_, _, is_dest, _⟩
          rw [UScalar.eq_of_val_eq (show d.val = dest.val by rw [is_dest, w30])]

/-- **`inbound`** delivers a packet only when the subnet of its source is routed to the peer that sent it (`APeerSendsOnlyFromItsOwnSubnet`): the length and the version, then the claims through `holder`. -/
theorem a_peer_sends_only_from_its_own_subnet : APeerSendsOnlyFromItsOwnSubnet := by
  intro claims node peer packet
  unfold inbound
  dsimp only
  split
  · -- less than a header
    rename_i short
    refine (WP.spec_ok _).mpr ?_
    intro d
    have : packet.length < 20 := by scalar_tac
    simp only [reduceCtorEq, false_iff]
    omega
  · rename_i long
    have long' : 20 ≤ packet.length := by scalar_tac
    step as ⟨ first, first_is ⟩
    step as ⟨ version, version_is ⟩
    have byte0 : Byte packet.val 0 = first.val := by
      rw [byte_inside packet.val 0 (by scalar_tac), first_is]
    split
    · -- not IPv4
      rename_i not_four
      refine (WP.spec_ok _).mpr ?_
      intro d
      simp only [reduceCtorEq, false_iff]
      rintro ⟨_, four, _⟩
      have is_four : version = 4#u8 :=
        UScalar.eq_of_val_eq (by rw [version_is, ← byte0]; simpa using four)
      simp [is_four] at not_four
    · rename_i is_four
      have four : Byte packet.val 0 / 16 = 4 := by
        have : version = 4#u8 := UScalar.eq_of_val_eq (by simpa using is_four)
        rw [byte0, ← version_is, this]
        rfl
      step as ⟨ source, source_is ⟩
      step as ⟨ subnet, subnet_is ⟩
      obtain ⟨holding, is_holding, holding_is⟩ := returned_answer (a_subnet_is_routed_to_its_only_claimant claims node subnet)
      rw [is_holding]
      simp only [bind_ok]
      have subnet_of_source : subnet.val = Word packet.val 12 / 256 * 256 := by
        rw [subnet_is, source_is]
      cases holding with
      | none =>
        refine (WP.spec_ok _).mpr ?_
        intro d
        simp only [reduceCtorEq, false_iff]
        rintro ⟨_, _, routed, _⟩
        have := (holding_is peer).mpr (by rw [← subnet_of_source] at routed; exact routed)
        simp at this
      | some holder1 =>
        by_cases is_peer : holder1 = peer
        · subst is_peer
          simp only [ite_true]
          step as ⟨ dest, dest_is ⟩
          intro d
          constructor
          · intro is_d
            cases is_d
            refine ⟨long', four, ?_, by rw [dest_is]⟩
            rw [← subnet_of_source]
            exact (holding_is holder1).mp rfl
          · rintro ⟨_, _, _, is_dest⟩
            rw [UScalar.eq_of_val_eq (show d.val = dest.val by rw [is_dest, dest_is])]
        · simp only [is_peer, ite_false]
          refine (WP.spec_ok _).mpr ?_
          intro d
          simp only [reduceCtorEq, false_iff]
          rintro ⟨_, _, routed, _⟩
          have : some holder1 = some peer :=
            (holding_is peer).mpr (by rw [← subnet_of_source] at routed; exact routed)
          exact is_peer (by simpa using this)

/-- **`subnet_network`** gives a /24 inside the range (`ASubnetIsAWholeTwentyFourInsideTheRange`): the index is the high bits of the hash, less than the number of subnets of the range, so adding it under the aligned base neither overflows nor changes the bits of the range. -/
theorem a_subnet_is_a_whole_twenty_four_inside_the_range : ASubnetIsAWholeTwentyFourInsideTheRange := by
  intro base bits hash low high aligned
  unfold subnet_network
  have below : bits < 24#u32 := by scalar_tac
  simp only [below, ite_true]
  step as ⟨ free, free_is ⟩
  have not_zero : ¬ free = 0#u32 := by scalar_tac
  simp only [not_zero, ite_false]
  step as ⟨ shift, shift_is ⟩
  step as ⟨ index, index_is ⟩
  step as ⟨ moved, moved_is ⟩
  have hash_small : hash.val < 2 ^ 32 := by scalar_tac
  have base_small : base.val < 2 ^ 32 := by scalar_tac
  have shift_v : shift.val = 8 + bits.val := by omega
  have numbits : U32.numBits = 32 := by simp [U32.numBits]
  have size : U32.size = 4294967296 := by simp [U32.size, numbits]
  simp only [Nat.shiftRight_eq_div_pow, Nat.shiftLeft_eq, size, shift_v] at index_is moved_is
  -- the index is less than the number of subnets of the range, so the sum does not overflow
  have no_overflow : base.val + moved.val < 2 ^ 32 := by
    clear free_is shift_is
    generalize hb : bits.val = b at *
    interval_cases b
    all_goals simp only [Nat.reducePow, Nat.reduceAdd, Nat.reduceSub] at *
    all_goals omega
  step as ⟨ r, r_is ⟩
  clear free_is shift_is
  generalize hb : bits.val = b at *
  interval_cases b
  all_goals simp only [Nat.reducePow, Nat.reduceAdd, Nat.reduceSub] at *
  all_goals omega

/-- **`half`** reads two bytes as the number they make. -/
@[step]
theorem half_answers (bytes : Slice Std.U8) (at_ : Std.Usize) (inside : at_.val + 1 < bytes.length) :
    half bytes at_ ⦃ r => r.val = Byte bytes.val at_.val * 256 + Byte bytes.val (at_.val + 1) ⦄ := by
  unfold half
  step*
  have b0 := byte_inside bytes.val at_.val (by scalar_tac)
  have b1 := byte_inside bytes.val (at_.val + 1) (by scalar_tac)
  have c1 : i1.val = i.val := by simp [i1_post, UScalar.cast_val_eq]; scalar_tac
  have c5 : i5.val = i4.val := by simp [i5_post, UScalar.cast_val_eq]; scalar_tac
  simp only [i_post, i4_post, i2_post, i3_post] at *
  scalar_tac

/-- A number that is not equal to another as a `u16` or `u32` is not equal as a number. -/
theorem val_ne_of_bne {ty : UScalarTy} (x y : UScalar ty) (differ : (x != y) = true) :
    x.val ≠ y.val := fun same => (by simpa using differ : x ≠ y) (UScalar.eq_of_val_eq same)

/-- **`arp_reply`** answers an ARP request for the address of the node and no frame else (`ArpAnswersOnlyForTheNode`): the conditions are tried in order, and the answer is the 42 bytes of the layout. -/
theorem arp_answers_only_for_the_node : ArpAnswersOnlyForTheNode := by
  intro frame node mac
  unfold arp_reply
  dsimp only
  step*
  intro reply
  -- a request for `node`: the conditions hold, and the 42 bytes are the layout
  have c2 : i2.val = 1 := by simpa using ‹¬(i2 != 1#u16) = true›
  have c3 : i3.val = 2048 := by simpa using ‹¬(i3 != 2048#u16) = true›
  have c4 : i4.val = 1540 := by simpa using ‹¬(i4 != 1540#u16) = true›
  have c5 : i5.val = 1 := by simpa using ‹¬(i5 != 1#u16) = true›
  have c7 : i7.val = node.val := by simpa using ‹¬(i7 != node) = true›
  have long : 42 ≤ frame.length := by
    have := ‹¬frame.len < i1›
    scalar_tac
  have byte22 := byte_inside frame.val 22 (by scalar_tac)
  have byte23 := byte_inside frame.val 23 (by scalar_tac)
  have byte24 := byte_inside frame.val 24 (by scalar_tac)
  have byte25 := byte_inside frame.val 25 (by scalar_tac)
  have byte26 := byte_inside frame.val 26 (by scalar_tac)
  have byte27 := byte_inside frame.val 27 (by scalar_tac)
  have byte28 := byte_inside frame.val 28 (by scalar_tac)
  have byte29 := byte_inside frame.val 29 (by scalar_tac)
  have byte30 := byte_inside frame.val 30 (by scalar_tac)
  have byte31 := byte_inside frame.val 31 (by scalar_tac)
  have mac_is : mac.val = [i14, i15, i16, i17, i18, i19] := by
    apply List.ext_getElem
    · simp
    · intro n h1 h2
      have : n < 6 := by simpa using h2
      interval_cases n <;> simp [i14_post, i15_post, i16_post, i17_post, i18_post, i19_post]
  have cast21 : i21.val = node.val / 2 ^ 24 % 256 := by
    simp [i21_post, UScalar.cast_val_eq, i20_post]
  have cast23 : i23.val = node.val / 2 ^ 16 % 256 := by
    simp [i23_post, UScalar.cast_val_eq, i22_post]
  have cast25 : i25.val = node.val / 2 ^ 8 % 256 := by
    simp [i25_post, UScalar.cast_val_eq, i24_post]
  have cast26 : i26.val = node.val % 256 := by
    simp [i26_post, UScalar.cast_val_eq]
  have word38 : Word frame.val 38 = node.val := by
    have : i6.val = 38 := by omega
    rw [this] at i7_post
    omega
  simp only [Nat.reduceAdd] at i2_post i3_post i4_post i5_post
  have conditions : Byte frame.val 14 * 256 + Byte frame.val 15 = 1 ∧
      Byte frame.val 16 * 256 + Byte frame.val 17 = 2048 ∧
      Byte frame.val 18 * 256 + Byte frame.val 19 = 1540 ∧
      Byte frame.val 20 * 256 + Byte frame.val 21 = 1 := by omega
  have fields : Bytes frame.val 22 6 =
      [i8.val, i9.val, i10.val, i11.val, i12.val, i13.val] ∧
      Bytes frame.val 28 4 = [i27.val, i28.val, i29.val, i30.val] := by
    simp [Bytes, List.range_succ, byte22, byte23, byte24, byte25, byte26, byte27, byte28,
      byte29, byte30, byte31, i8_post, i9_post, i10_post, i11_post, i12_post, i13_post,
      i27_post, i28_post, i29_post, i30_post]
  have layout : ∀ reply : Std.Array U8 42#usize,
      reply = Array.make 42#usize [i8, i9, i10, i11, i12, i13, i14, i15, i16, i17, i18, i19,
        8#u8, 6#u8, 0#u8, 1#u8, 8#u8, 0#u8, 6#u8, 4#u8, 0#u8, 2#u8, i14, i15, i16, i17, i18,
        i19, i21, i23, i25, i26, i8, i9, i10, i11, i12, i13, i27, i28, i29, i30] (by simp) ↔
      reply.val.map (fun b => b.val) =
        Bytes frame.val 22 6 ++ mac.val.map (fun b => b.val) ++ [8, 6, 0, 1, 8, 0, 6, 4, 0, 2] ++
          mac.val.map (fun b => b.val) ++
          [node.val / 2 ^ 24 % 256, node.val / 2 ^ 16 % 256, node.val / 2 ^ 8 % 256,
            node.val % 256] ++ Bytes frame.val 22 6 ++ Bytes frame.val 28 4 := by
    intro reply
    constructor
    · rintro rfl
      simp [mac_is, fields.1, fields.2, cast21, cast23, cast25, cast26]
    · intro listed
      apply Aeneas.Std.Array.ext
      rw [Aeneas.Std.Array.make_val]
      apply List.map_injective_iff.mpr (fun a b h => UScalar.eq_of_val_eq h)
      rw [listed]
      simp [mac_is, fields.1, fields.2, cast21, cast23, cast25, cast26]
  simp only [Option.some.injEq]
  constructor
  · intro same
    exact ⟨long, conditions.1, conditions.2.1, conditions.2.2.1, conditions.2.2.2, word38,
      (layout reply).mp same.symm⟩
  · rintro ⟨_, _, _, _, _, _, listed⟩
    exact ((layout reply).mpr listed).symm

end

end OverlayRouteCore
