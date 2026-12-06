-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs about the small functions on numbers of crates/erofs-core:
-- `align_up`, `blocks_of`, `fits_in_block`, `first_data_block`, `give_blocks`, `image_size`,
-- `nid_of`, `root_nid`, `xattr_entry_len` and `xattr_icount`, and the facts about the machine
-- they need (the largest `usize`, the casts).  Each is a statement of Spec.lean.
--
-- Why it is needed: the Rust would stop (panic) on an overflow, so "the function returns" is also
-- "nothing overflowed", and the proofs say why: each sum is a checked one or is of numbers far
-- below the largest `usize`, a cast is made only of a number that fits.  The machine is any with
-- a `usize` of 32 or 64 bits: the facts proved first (`usize_max_cases`, `cast_keeps`) are all
-- that is assumed of it.
--
-- Read before this file: the statements in Spec.lean.
--
-- Notation: `step` is Aeneas's tactic that runs one line of the Rust and gives what is known of
-- its result; `@[step]` makes a theorem one it uses; `scalar_tac` and `omega` decide facts about
-- whole numbers and machine integers; `x.val` is the number a machine integer is;
-- `UScalar.cast t x` is `x as t`.
import ErofsCore.Spec

open Aeneas Aeneas.Std Result velarx_erofs_core

namespace ErofsCore

/-- The largest `usize` is 2^32 - 1 or 2^64 - 1: the machine is a 32 or a 64 bit one. -/
theorem usize_max_cases : Std.Usize.max = 4294967295 ∨ Std.Usize.max = 18446744073709551615 := by
  rcases Std.Usize.bounds_eq with h | h <;> simp [h, Std.U32.max, Std.U64.max, Std.U32.numBits, Std.U64.numBits]

/-- The largest `u64` is 2^64 - 1. -/
theorem u64_max_val : Std.U64.max = 18446744073709551615 := by
  simp [Std.U64.max, Std.U64.numBits]

/-- The constant `BLOCK` of lib.rs is 4096. -/
theorem blocks_const : BLOCK.val = 4096 := by unfold BLOCK; rfl
/-- The constant `SLOT` of lib.rs is 32. -/
theorem slot_const : SLOT.val = 32 := by unfold SLOT; rfl

/-- The next multiple of `unit` above a number that is not one: `x + (unit - x % unit)`. -/
theorem next_multiple (x unit : Nat) (hu : 0 < unit) (hr : x % unit ≠ 0) :
    (x + (unit - x % unit)) % unit = 0 ∧
    ∀ y, x ≤ y → y % unit = 0 → x + (unit - x % unit) ≤ y := by
  have hdm := Nat.div_add_mod x unit
  have hlt : x % unit < unit := Nat.mod_lt _ hu
  have heq : x + (unit - x % unit) = unit * (x / unit + 1) := by
    rw [Nat.mul_add, Nat.mul_one]; omega
  constructor
  · rw [heq]; exact Nat.mul_mod_right _ _
  · intro y hxy hy
    obtain ⟨k, hk⟩ := Nat.dvd_of_mod_eq_zero hy
    rw [heq, hk]
    apply Nat.mul_le_mul_left
    by_contra hcon
    have hk' : k ≤ x / unit := by omega
    have : unit * k ≤ unit * (x / unit) := Nat.mul_le_mul_left _ hk'
    omega

/-- `align_up` is the least multiple (the statement of `AlignUpIsTheLeastMultiple`): a rest of 0 keeps the number, else the unit less the rest is added with a checked sum. -/
@[step]
theorem align_up_spec (x unit : Std.Usize) : align_up x unit ⦃ r =>
    (unit.val = 0 → r = none) ∧
    (∀ y, r = some y → 0 < unit.val ∧ x.val ≤ y.val ∧ y.val % unit.val = 0 ∧
      y.val < x.val + unit.val) ∧
    (0 < unit.val → (r = none ↔ ∀ y : Nat, x.val ≤ y → y % unit.val = 0 → Std.Usize.max < y)) ⦄ := by
  unfold align_up
  split
  · rename_i zero
    simp only [Std.WP.spec_ok]
    have : unit.val = 0 := by scalar_tac
    simp [this]
  · rename_i nonzero
    have hu : 0 < unit.val := by scalar_tac
    step as ⟨ rest, hrest ⟩
    split
    · rename_i z
      simp only [Std.WP.spec_ok]
      have : x.val % unit.val = 0 := by scalar_tac
      refine ⟨by omega, fun y hy => ?_, fun _ => ?_⟩
      · cases hy; exact ⟨hu, le_refl _, this, by omega⟩
      · simp only [reduceCtorEq, false_iff, not_forall]
        exact ⟨x.val, le_refl _, this, by scalar_tac⟩
    · rename_i nz
      step as ⟨ d, hd ⟩
      have hr : x.val % unit.val ≠ 0 := by scalar_tac
      have hlt : x.val % unit.val < unit.val := Nat.mod_lt _ hu
      have hd' : d.val = unit.val - x.val % unit.val := by scalar_tac
      obtain ⟨hmod, hleast⟩ := next_multiple x.val unit.val hu hr
      have key := Usize.checked_add_bv_spec x d
      cases hc : Usize.checked_add x d with
      | none =>
        rw [hc] at key
        refine ⟨by omega, by simp, fun _ => ⟨fun _ y hxy hym => ?_, fun _ => rfl⟩⟩
        have := hleast y hxy hym
        omega
      | some z =>
        rw [hc] at key
        obtain ⟨hle, hz, -⟩ := key
        refine ⟨by omega, fun y hy => ?_, fun _ => ?_⟩
        · cases hy
          refine ⟨hu, by omega, by rw [hz, hd']; exact hmod, by omega⟩
        · simp only [reduceCtorEq, false_iff, not_forall]
          exact ⟨x.val + d.val, by omega, by rw [hd']; exact hmod, by omega⟩
/-- A cast keeps a number that fits the target. -/
theorem cast_keeps {src tgt : UScalarTy} (x : UScalar src) (h : x.val < 2 ^ tgt.numBits) :
    (UScalar.cast tgt x).val = x.val := by
  rw [UScalar.cast_val_eq]; exact Nat.mod_eq_of_lt h

/-- The largest `usize` is below 2^64, so a `usize` is a `u64` too. -/
theorem usize_max_lt : Std.Usize.max < 2 ^ 64 := by
  rcases usize_max_cases with h | h <;> rw [h] <;> norm_num

/-- A `usize` read as a `u64` keeps its value. -/
theorem usize_as_u64 (x : Std.Usize) : (UScalar.cast .U64 x).val = x.val := by
  apply cast_keeps
  have := usize_max_lt
  simp only [UScalarTy.U64_numBits_eq]
  scalar_tac

/-- `u32::MAX` is 2^32 - 1. -/
theorem u32_max_val : (core.num.U32.MAX).val = 4294967295 := by
  simp [core.num.U32.MAX, Std.U32.rMax]

/-- `u16::MAX` is 2^16 - 1. -/
theorem u16_max_val : (core.num.U16.MAX).val = 65535 := by
  simp [core.num.U16.MAX, Std.U16.rMax]

/-- `usize::MAX` is the largest `usize`. -/
theorem usize_const_max_val : (core.num.Usize.MAX).val = Std.Usize.max := by
  simp [core.num.Usize.MAX]

/-- `u32::MAX as usize` is 2^32 - 1 (it fits a `usize` on every machine). -/
theorem u32_as_usize : (UScalar.cast .Usize core.num.U32.MAX).val = 4294967295 := by
  rw [cast_keeps _ ?_, u32_max_val]
  rw [u32_max_val]
  simp only [UScalarTy.Usize_numBits_eq]
  rcases System.Platform.numBits_eq with h | h <;> rw [h] <;> norm_num

/-- `u16::MAX as usize` is 2^16 - 1. -/
theorem u16_as_usize : (UScalar.cast .Usize core.num.U16.MAX).val = 65535 := by
  rw [cast_keeps _ ?_, u16_max_val]
  rw [u16_max_val]
  simp only [UScalarTy.Usize_numBits_eq]
  rcases System.Platform.numBits_eq with h | h <;> rw [h] <;> norm_num

/-- `usize::MAX as u64` is the largest `usize`. -/
theorem usize_max_as_u64 : (UScalar.cast .U64 core.num.Usize.MAX).val = Std.Usize.max := by
  rw [cast_keeps _ ?_, usize_const_max_val]
  rw [usize_const_max_val]
  have := usize_max_lt
  simp only [UScalarTy.U64_numBits_eq]; exact this

/-- `BLOCK as u64` is 4096. -/
theorem block_as_u64 : (UScalar.cast .U64 BLOCK).val = 4096 := by
  rw [usize_as_u64, blocks_const]

/-- The end of `blocks_of`: a `u64` that is a `usize` is cast, else nothing. -/
theorem blocks_tail (n : Std.U64) :
    (if n > UScalar.cast UScalarTy.U64 core.num.Usize.MAX then ok none
      else ok (some (UScalar.cast UScalarTy.Usize n))) ⦃ r =>
    (∀ m, r = some m → m.val = n.val) ∧ (r = none ↔ Std.Usize.max < n.val) ⦄ := by
  have hM := usize_max_as_u64
  split
  · rename_i big
    simp only [Std.WP.spec_ok]
    refine ⟨by simp, by simp; scalar_tac⟩
  · rename_i small
    simp only [Std.WP.spec_ok]
    have hn : n.val ≤ Std.Usize.max := by scalar_tac
    refine ⟨fun m hm => ?_, by simp; scalar_tac⟩
    cases hm
    apply cast_keeps
    simp only [UScalarTy.Usize_numBits_eq]
    have : Std.Usize.max < 2 ^ System.Platform.numBits := by
      simp [Std.Usize.max, Std.Usize.numBits]
    omega

/-- `blocks_of` divides by 4096, adds one for a rest, and casts to `usize` only a number that fits (the statement of `BlocksOfIsTheCeiling`). -/
@[step]
theorem blocks_of_spec (bytes : Std.U64) : blocks_of bytes ⦃ r =>
    (∀ n, r = some n → n.val = (bytes.val + 4095) / 4096) ∧
    (r = none ↔ Std.Usize.max < (bytes.val + 4095) / 4096) ⦄ := by
  unfold blocks_of
  simp only [lift, bind_ok]
  have hB := block_as_u64
  step as ⟨ whole, hwhole ⟩
  step as ⟨ i2, hi2 ⟩
  have hbytes := bytes.hmax
  have hw : whole.val = bytes.val / 4096 := by rw [hwhole, hB]
  have hrest : i2.val = bytes.val % 4096 := by rw [hi2, hB]
  split
  · rename_i z
    have hz : bytes.val % 4096 = 0 := by scalar_tac
    simp only [bind_ok]
    apply Std.WP.spec_mono (blocks_tail whole)
    intro r ⟨h1, h2⟩
    constructor
    · intro n hn; rw [h1 n hn, hw]; omega
    · rw [h2, hw]; omega
  · rename_i nz
    have hz : bytes.val % 4096 ≠ 0 := by scalar_tac
    step as ⟨ n, hn ⟩
    apply Std.WP.spec_mono (blocks_tail n)
    intro r ⟨h1, h2⟩
    constructor
    · intro m hm; rw [h1 m hm, hn, hw]; omega
    · rw [h2, hn, hw]; omega
/-- The constant `INODE_SIZE` of lib.rs is 64. -/
theorem inode_const : INODE_SIZE.val = 64 := by unfold INODE_SIZE; rfl

/-- `ROOM`, what an inode record may have besides its 64 bytes, is 4032. -/
@[step]
theorem room_spec : ROOM ⦃ r => r.val = 4032 ⦄ := by
  unfold ROOM
  have hb := blocks_const
  have hi := inode_const
  step as ⟨ r, hr ⟩
  scalar_tac

/-- `fits_in_block` compares the attributes and the tail with what a block has after the inode, with no sum that can wrap (the statement of `FitsInBlockIsTheSum`). -/
@[step]
theorem fits_in_block_spec (xattrs tail : Std.Usize) : fits_in_block xattrs tail ⦃ r =>
    (r = true ↔ 64 + xattrs.val + tail.val ≤ 4096) ⦄ := by
  unfold fits_in_block
  step as ⟨ room, hroom ⟩
  split
  · rename_i le
    step as ⟨ i1, hi1 ⟩
    simp only [decide_eq_true_eq]
    scalar_tac
  · rename_i gt
    simp only [Std.WP.spec_ok]
    simp only [Bool.false_eq_true, false_iff]
    scalar_tac

/-- `first_data_block` divides by 4096 and adds one for a rest (the statement of `FirstDataBlockIsTheCeiling`); the sum cannot wrap, the quotient is far below the largest `usize`. -/
@[step]
theorem first_data_block_spec (cursor : Std.Usize) : first_data_block cursor ⦃ r =>
    cursor.val ≤ r.val * 4096 ∧ r.val * 4096 < cursor.val + 4096 ⦄ := by
  unfold first_data_block
  have hb := blocks_const
  step as ⟨ i, hi ⟩
  split
  · rename_i z
    step as ⟨ q, hq ⟩
    scalar_tac
  · rename_i nz
    step as ⟨ q, hq ⟩
    step as ⟨ r, hr ⟩
    scalar_tac

/-- `give_blocks` gives address 0 for no blocks; else it needs the first block below 2^32 and a checked sum for the next (the statement of `GiveBlocksIsASum`). -/
@[step]
theorem give_blocks_spec (block blocks : Std.Usize) : give_blocks block blocks ⦃ r =>
    (blocks.val = 0 → ∃ run, r = some run ∧ run.blkaddr.val = 0 ∧ run.next = block) ∧
    (0 < blocks.val →
      (∀ run, r = some run → run.blkaddr.val = block.val ∧ run.next.val = block.val + blocks.val) ∧
      (r = none ↔ 4294967295 < block.val ∨ Std.Usize.max < block.val + blocks.val)) ⦄ := by
  unfold give_blocks
  simp only [lift, bind_ok]
  split
  · rename_i z
    simp only [Std.WP.spec_ok]
    have : blocks.val = 0 := by scalar_tac
    refine ⟨fun _ => ⟨_, rfl, by simp, rfl⟩, fun h => by omega⟩
  · rename_i nz
    have hnz : 0 < blocks.val := by scalar_tac
    have hmax := u32_as_usize
    split
    · rename_i big
      simp only [Std.WP.spec_ok]
      refine ⟨fun h => by omega, fun _ => ⟨by simp, by simp; left; scalar_tac⟩⟩
    · rename_i small
      have key := Usize.checked_add_bv_spec block blocks
      cases hc : Usize.checked_add block blocks with
      | none =>
        rw [hc] at key
        simp only [Std.WP.spec_ok]
        refine ⟨fun h => by omega, fun _ => ⟨by simp, by simp; right; exact key⟩⟩
      | some z =>
        rw [hc] at key
        obtain ⟨hle, hz, -⟩ := key
        simp only [Std.WP.spec_ok]
        have hb : block.val ≤ 4294967295 := by scalar_tac
        have hcast : (UScalar.cast .U32 block).val = block.val := by
          apply cast_keeps; simp only [UScalarTy.U32_numBits_eq]; omega
        refine ⟨fun h => by omega, fun _ => ⟨fun run hr => ?_, by simp; omega⟩⟩
        cases hr
        exact ⟨hcast, hz⟩
/-- `image_size` takes at least one block, and a checked product for the bytes (the statement of `ImageSizeIsTheBlocksTimes4096`). -/
@[step]
theorem image_size_spec (e : Std.Usize) : image_size e ⦃ r =>
    (∀ size, r = some size →
      size.blocks.val = max e.val 1 ∧ size.bytes.val = size.blocks.val * 4096) ∧
    (r = none ↔ 4294967295 < max e.val 1 ∨ Std.Usize.max < max e.val 1 * 4096) ⦄ := by
  unfold image_size
  simp only [lift, bind_ok]
  have hmax := u32_as_usize
  have hb := blocks_const
  obtain ⟨total, htot, hv⟩ : ∃ total : Std.Usize,
      (if e = 0#usize then ok 1#usize else ok e) = ok total ∧ total.val = max e.val 1 := by
    by_cases he : e = 0#usize
    · refine ⟨1#usize, by simp [he], ?_⟩
      have : e.val = 0 := by rw [he]; rfl
      simp [this]
    · refine ⟨e, by simp [he], ?_⟩
      have : e.val ≠ 0 := fun h => he (by scalar_tac)
      omega
  rw [htot]
  simp only [bind_ok]
  split
  · rename_i big
    simp only [Std.WP.spec_ok]
    refine ⟨by simp, by simp; left; scalar_tac⟩
  · rename_i small
    have key := Usize.checked_mul_bv_spec total BLOCK
    cases hc : Usize.checked_mul total BLOCK with
    | none =>
      rw [hc] at key
      simp only [Std.WP.spec_ok]
      refine ⟨by simp, by simp; right; rw [← hv]; scalar_tac⟩
    | some z =>
      rw [hc] at key
      obtain ⟨hle, hz, -⟩ := key
      simp only [Std.WP.spec_ok]
      have hcast : (UScalar.cast .U32 total).val = total.val := by
        apply cast_keeps; simp only [UScalarTy.U32_numBits_eq]; scalar_tac
      refine ⟨fun size hs => ?_, by simp; constructor <;> scalar_tac⟩
      cases hs
      simp only [hcast]
      refine ⟨hv, by scalar_tac⟩
/-- `nid_of` divides by 32; the number fits a `u64` (the first half of `NidsAreSlots`). -/
@[step]
theorem nid_of_spec (offset : Std.Usize) : nid_of offset ⦃ r =>
    r.val = offset.val / 32 ∧ (offset.val % 32 = 0 → r.val * 32 = offset.val) ⦄ := by
  unfold nid_of
  have hs := slot_const
  step as ⟨ i, hi ⟩
  have : (UScalar.cast .U64 i).val = i.val := by
    apply cast_keeps; simp only [UScalarTy.U64_numBits_eq]
    have := usize_max_lt; scalar_tac
  rw [this, hi, hs]
  exact ⟨rfl, fun h => by omega⟩

/-- `root_nid` divides by 32 and casts to 16 bits only a number that fits (the second half of `NidsAreSlots`). -/
@[step]
theorem root_nid_spec (offset : Std.Usize) : root_nid offset ⦃ r =>
    (∀ n, r = some n → n.val = offset.val / 32) ∧ (r = none ↔ 65535 < offset.val / 32) ⦄ := by
  unfold root_nid
  simp only [lift, bind_ok]
  have hs := slot_const
  have hmax := u16_as_usize
  step as ⟨ nid, hnid ⟩
  split
  · rename_i big
    simp only [Std.WP.spec_ok]
    refine ⟨by simp, by simp; rw [← hs, ← hnid]; scalar_tac⟩
  · rename_i small
    simp only [Std.WP.spec_ok]
    have hcast : (UScalar.cast .U16 nid).val = nid.val := by
      apply cast_keeps; simp only [UScalarTy.U16_numBits_eq]; scalar_tac
    refine ⟨fun n hn => ?_, by simp; scalar_tac⟩
    cases hn
    rw [hcast, hnid, hs]

/-- `xattr_entry_len` refuses a name above 255 or a value above 65535, and pads the sum to 4 with `align_up` (the statement of `XattrEntryLenIsPadded`). -/
@[step]
theorem xattr_entry_len_spec (name_len value_len : Std.Usize) : xattr_entry_len name_len value_len ⦃ r =>
    (r = none ↔ 255 < name_len.val ∨ 65535 < value_len.val) ∧
    (∀ len, r = some len → len.val % 4 = 0 ∧ 4 + name_len.val + value_len.val ≤ len.val ∧
      len.val < 4 + name_len.val + value_len.val + 4) ⦄ := by
  unfold xattr_entry_len
  have hn : MAX_NAME.val = 255 := by unfold MAX_NAME; rfl
  have hv : MAX_VALUE.val = 65535 := by unfold MAX_VALUE; rfl
  have hh : XATTR_ENTRY_HEADER.val = 4 := by unfold XATTR_ENTRY_HEADER; rfl
  split
  · rename_i long
    simp only [Std.WP.spec_ok]
    refine ⟨by simp; left; scalar_tac, by simp⟩
  · rename_i short
    split
    · rename_i big
      simp only [Std.WP.spec_ok]
      refine ⟨by simp; right; scalar_tac, by simp⟩
    · rename_i small
      step as ⟨ i, hi ⟩
      step as ⟨ i1, hi1 ⟩
      apply Std.WP.spec_mono (align_up_spec i1 4#usize)
      intro r ⟨h0, h1, h2⟩
      have hc : (4#usize).val = 4 := rfl
      rw [hc] at h1 h2
      have hnl : name_len.val ≤ 255 := by scalar_tac
      have hvl : value_len.val ≤ 65535 := by scalar_tac
      have hbig : 65800 < Std.Usize.max := by rcases usize_max_cases with h | h <;> rw [h] <;> norm_num
      have hi1v : i1.val ≤ 65794 := by scalar_tac
      have hsome : r ≠ none := by
        intro hnone
        have := (h2 (by omega)).mp hnone ((i1.val + 3) / 4 * 4) (by omega) (by omega)
        omega
      refine ⟨⟨fun h => absurd h hsome, fun h => by omega⟩, fun len hl => ?_⟩
      have := h1 len hl
      refine ⟨by omega, by omega, by omega⟩
/-- `xattr_icount` subtracts the header only from an area that has it, divides by 4, adds one, and casts to 16 bits only a number that fits (the statement of `XattrIcountCountsTheArea`). -/
@[step]
theorem xattr_icount_spec (area : Std.Usize) : xattr_icount area ⦃ r =>
    (∀ count, r = some count → 1 ≤ count.val ∧ 12 + 4 * (count.val - 1) ≤ area.val ∧
      (area.val % 4 = 0 → 12 + 4 * (count.val - 1) = area.val)) ∧
    (r = none ↔ area.val < 12 ∨ 65535 < (area.val - 12) / 4 + 1) ⦄ := by
  unfold xattr_icount
  simp only [lift, bind_ok]
  have hh : XATTR_HEADER.val = 12 := by unfold XATTR_HEADER; rfl
  have hmax := u16_as_usize
  split
  · rename_i short
    simp only [Std.WP.spec_ok]
    refine ⟨by simp, by simp; left; scalar_tac⟩
  · rename_i long
    step as ⟨ i, hi ⟩
    step as ⟨ i1, hi1 ⟩
    step as ⟨ count, hcount ⟩
    split
    · rename_i big
      simp only [Std.WP.spec_ok]
      refine ⟨by simp, by simp; right; scalar_tac⟩
    · rename_i small
      simp only [Std.WP.spec_ok]
      have hcast : (UScalar.cast .U16 count).val = count.val := by
        apply cast_keeps; simp only [UScalarTy.U16_numBits_eq]; scalar_tac
      refine ⟨fun c hc => ?_, by simp; constructor <;> scalar_tac⟩
      cases hc
      rw [hcast]
      refine ⟨by omega, by scalar_tac, fun h4 => by scalar_tac⟩
end ErofsCore
