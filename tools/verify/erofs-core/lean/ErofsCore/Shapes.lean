-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs about how the data of an inode is stored: `dir_shape`,
-- `symlink_shape` and `file_shape` (statements of Spec.lean).
--
-- Why it is needed: the size an inode states and the room its data takes must agree, or the
-- reader of the image reads past its data or under it.  The proofs say, for each of the three
-- functions, that the size stated is the size of what is stored (the sum of the full blocks and
-- the last, for a directory), that the tail is inline exactly when it fits after the inode in its
-- block, that else the blocks are the fewest that hold the size, and that every sum on the way
-- is checked or small.
--
-- Read before this file: the statements in Spec.lean and Sums.lean.
--
-- Notation: as in Sums.lean; `split` follows the `if` of the Rust, `cases` the `match`.
import ErofsCore.Sums

open Aeneas Aeneas.Std Result velarx_erofs_core

namespace ErofsCore

/-- `dir_shape` takes the blocks of entries, one less when the last goes after the inode, and checks the size with two checked operations (the statement of `DirShapeCoversTheBytes`). -/
@[step]
theorem dir_shape_spec (count last xattrs : Std.Usize) : dir_shape count last xattrs ⦃ r =>
    (r = none ↔ count.val = 0 ∨ U64Limit ≤ (count.val - 1) * 4096 + last.val) ∧
    (∀ s, r = some s →
      s.size.val = (count.val - 1) * 4096 + last.val ∧
      (s.inline = true ↔ 64 + xattrs.val + last.val ≤ 4096) ∧
      (s.inline = true → s.tail = last ∧ s.blocks.val = count.val - 1) ∧
      (s.inline = false → s.tail.val = 0 ∧ s.blocks = count) ∧
      (last.val ≤ 4096 → s.size.val ≤ s.tail.val + s.blocks.val * 4096)) ⦄ := by
  unfold dir_shape
  simp only [lift, bind_ok]
  split
  · rename_i z
    simp only [Std.WP.spec_ok]
    have : count.val = 0 := by scalar_tac
    refine ⟨by simp [this], by simp⟩
  · rename_i nz
    have hc : count.val ≠ 0 := by scalar_tac
    step as ⟨ full, hfull ⟩
    have h1 : (UScalar.cast .U64 full).val = full.val := by
      apply cast_keeps; simp only [UScalarTy.U64_numBits_eq]
      have := usize_max_lt; scalar_tac
    have h2 : (UScalar.cast .U64 BLOCK).val = 4096 := block_as_u64
    have key := U64.checked_mul_bv_spec (UScalar.cast .U64 full) (UScalar.cast .U64 BLOCK)
    cases hm : U64.checked_mul (UScalar.cast .U64 full) (UScalar.cast .U64 BLOCK) with
    | none =>
      rw [hm] at key
      dsimp only
      simp only [Std.WP.spec_ok]
      rw [h1, h2, u64_max_val] at key
      refine ⟨by simp; right; unfold U64Limit; omega, by simp⟩
    | some bytes =>
      dsimp only
      rw [hm] at key
      obtain ⟨hle, hbytes, -⟩ := key
      rw [h1, h2] at hbytes
      have hl : (UScalar.cast .U64 last).val = last.val := by
        apply cast_keeps; simp only [UScalarTy.U64_numBits_eq]
        have := usize_max_lt; scalar_tac
      have key2 := U64.checked_add_bv_spec bytes (UScalar.cast .U64 last)
      cases ha : U64.checked_add bytes (UScalar.cast .U64 last) with
      | none =>
        dsimp only
        rw [ha] at key2
        simp only [Std.WP.spec_ok]
        rw [hl, u64_max_val] at key2
        refine ⟨by simp; right; unfold U64Limit; omega, by simp⟩
      | some size =>
        dsimp only
        rw [ha] at key2
        obtain ⟨hle2, hsize, -⟩ := key2
        rw [hl] at hsize
        rw [u64_max_val] at hle2
        have hs : size.val = (count.val - 1) * 4096 + last.val := by rw [hsize, hbytes, hfull]
        step as ⟨ b, hb ⟩
        split
        · rename_i fits
          simp only [Std.WP.spec_ok]
          have hfit := hb.mp fits
          refine ⟨by simp only [reduceCtorEq, false_iff]; unfold U64Limit; scalar_tac, fun s hs' => ?_⟩
          cases hs'
          refine ⟨hs, ⟨fun _ => hfit, fun _ => rfl⟩, fun _ => ⟨rfl, by omega⟩, fun h => by simp at h, fun _ => ?_⟩
          simp only
          omega
        · rename_i nofit
          simp only [Std.WP.spec_ok]
          have hnofit : ¬ 64 + xattrs.val + last.val ≤ 4096 := fun h => nofit (hb.mpr h)
          refine ⟨by simp only [reduceCtorEq, false_iff]; unfold U64Limit; scalar_tac, fun s hs' => ?_⟩
          cases hs'
          refine ⟨hs, ⟨fun h => by simp at h, fun h => absurd h hnofit⟩, fun h => by simp at h, fun _ => ⟨rfl, rfl⟩, fun hl => ?_⟩
          simp only
          omega
/-- `symlink_shape` refuses a target above a block, and is inline when it fits or one block (the statement of `SymlinkShapeCoversTheBytes`). -/
theorem symlink_shape_spec (len xattrs : Std.Usize) : symlink_shape len xattrs ⦃ r =>
    (r = none ↔ 4096 < len.val) ∧
    (∀ s, r = some s →
      s.size.val = len.val ∧
      (s.inline = true ↔ 64 + xattrs.val + len.val ≤ 4096) ∧
      (s.inline = true → s.tail = len ∧ s.blocks.val = 0) ∧
      (s.inline = false → s.tail.val = 0 ∧ s.blocks.val = 1) ∧
      s.size.val ≤ s.tail.val + s.blocks.val * 4096) ⦄ := by
  unfold symlink_shape
  simp only [lift, bind_ok]
  have hb := blocks_const
  have hl : ∀ len : Std.Usize, (UScalar.cast .U64 len).val = len.val := fun len => by
    apply cast_keeps; simp only [UScalarTy.U64_numBits_eq]
    have := usize_max_lt; scalar_tac
  split
  · rename_i big
    simp only [Std.WP.spec_ok]
    refine ⟨by simp; scalar_tac, by simp⟩
  · rename_i small
    step as ⟨ b, hbb ⟩
    split
    · rename_i fits
      simp only [Std.WP.spec_ok]
      have hfit := hbb.mp fits
      refine ⟨by simp; scalar_tac, fun s hs => ?_⟩
      cases hs
      simp only [hl]
      simp [hfit]
    · rename_i nofit
      simp only [Std.WP.spec_ok]
      have hnofit : ¬ 64 + xattrs.val + len.val ≤ 4096 := fun h => nofit (hbb.mpr h)
      refine ⟨by simp; scalar_tac, fun s hs => ?_⟩
      cases hs
      simp only [hl]
      simp [hnofit]
      scalar_tac

/-- What `file_shape` does for a file that is not inline: as many blocks as it takes, or
nothing when that is not a `usize`. -/
theorem file_shape_blocks (size : Std.U64) (xattrs : Std.Usize)
    (nofit : 4096 < 64 + xattrs.val + size.val) :
    (do
      let o ← blocks_of size
      match o with
      | none => ok none
      | some blocks => ok (some ({ inline := false, size, tail := 0#usize, blocks } : Shape)) :
        Result (Option Shape)) ⦃ r =>
    (r = none ↔ Std.Usize.max < (size.val + 4095) / 4096) ∧
    (∀ s, r = some s →
      s.size = size ∧ s.inline = false ∧ s.tail.val = 0 ∧
      s.blocks.val = (size.val + 4095) / 4096) ⦄ := by
  step as ⟨ o, ho1, ho2 ⟩
  cases o with
  | none =>
    simp only [Std.WP.spec_ok]
    refine ⟨by simp; exact ho2.mp rfl, by simp⟩
  | some blocks =>
    simp only [Std.WP.spec_ok]
    refine ⟨by simp; have := ho2; simp at this; omega, fun s hs => ?_⟩
    cases hs
    exact ⟨rfl, rfl, rfl, ho1 blocks rfl⟩

/-- `file_shape` is inline when the size fits after the inode (a size above 4032 is not cast), else `blocks_of` (the statement of `FileShapeCoversTheBytes`). -/
@[step]
theorem file_shape_spec (size : Std.U64) (xattrs : Std.Usize) : file_shape size xattrs ⦃ r =>
    (r = none ↔ (4096 < 64 + xattrs.val + size.val ∧ Std.Usize.max < (size.val + 4095) / 4096)) ∧
    (∀ s, r = some s →
      s.size = size ∧
      (s.inline = true ↔ 64 + xattrs.val + size.val ≤ 4096) ∧
      (s.inline = true → s.tail.val = size.val ∧ s.blocks.val = 0) ∧
      (s.inline = false → s.tail.val = 0 ∧ s.blocks.val = (size.val + 4095) / 4096) ∧
      s.size.val ≤ s.tail.val + s.blocks.val * 4096) ⦄ := by
  unfold file_shape
  simp only [lift, bind_ok]
  step as ⟨ room, hroom ⟩
  have hroom' : (UScalar.cast .U64 room).val = 4032 := by
    rw [cast_keeps _ (by simp only [UScalarTy.U64_numBits_eq]; omega)]; exact hroom
  split
  · rename_i small
    have hsize : size.val ≤ 4032 := by scalar_tac
    have hc : (UScalar.cast .Usize size).val = size.val := by
      apply cast_keeps; simp only [UScalarTy.Usize_numBits_eq]
      rcases System.Platform.numBits_eq with h | h <;> rw [h] <;> omega
    step as ⟨ b, hb ⟩
    split
    · rename_i fits
      simp only [Std.WP.spec_ok]
      have hfit : 64 + xattrs.val + (UScalar.cast .Usize size).val ≤ 4096 := hb.mp fits
      rw [hc] at hfit
      refine ⟨by simp; omega, fun s hs => ?_⟩
      cases hs
      simp only [hc]
      simp [hfit]
    · rename_i nofit
      have hnofit : ¬ 64 + xattrs.val + (UScalar.cast .Usize size).val ≤ 4096 := fun h => nofit (hb.mpr h)
      rw [hc] at hnofit
      apply Std.WP.spec_mono (file_shape_blocks size xattrs (by omega))
      intro r ⟨h1, h2⟩
      refine ⟨by rw [h1]; omega, fun s hs => ?_⟩
      obtain ⟨e1, e2, e3, e4⟩ := h2 s hs
      refine ⟨e1, ⟨fun h => by simp [e2] at h, fun h => absurd h hnofit⟩, fun h => by simp [e2] at h, fun _ => ⟨e3, e4⟩, ?_⟩
      rw [e1]; omega
  · rename_i big
    have hbig : 4032 < size.val := by scalar_tac
    apply Std.WP.spec_mono (file_shape_blocks size xattrs (by omega))
    intro r ⟨h1, h2⟩
    refine ⟨by rw [h1]; omega, fun s hs => ?_⟩
    obtain ⟨e1, e2, e3, e4⟩ := h2 s hs
    refine ⟨e1, ⟨fun h => by simp [e2] at h, fun h => by omega⟩, fun h => by simp [e2] at h, fun _ => ⟨e3, e4⟩, ?_⟩
    rw [e1]; omega
end ErofsCore
