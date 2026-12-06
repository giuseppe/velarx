-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: each claim of Spec.lean as a theorem of its own name, proved by the
-- theorem of the file that does the work (Sums.lean, Shapes.lean, Places.lean, Entries.lean).
-- Theorems.lean lists them.
--
-- Why it is needed: the statements of the claims are the `Prop`s of Spec.lean, and the proofs
-- have the statements of the functions with their arguments; this file says, in Lean, that they
-- are the same.
--
-- Read before this file: Spec.lean.
import ErofsCore.Sums
import ErofsCore.Shapes
import ErofsCore.Places
import ErofsCore.Entries

open Aeneas Aeneas.Std Result velarx_erofs_core

namespace ErofsCore

/-- Proof of `AlignUpIsTheLeastMultiple`. -/
theorem align_up_is_the_least_multiple : AlignUpIsTheLeastMultiple := align_up_spec

/-- Proof of `BlocksOfIsTheCeiling`. -/
theorem blocks_of_is_the_ceiling : BlocksOfIsTheCeiling := blocks_of_spec

/-- Proof of `FitsInBlockIsTheSum`. -/
theorem fits_in_block_is_the_sum : FitsInBlockIsTheSum := fits_in_block_spec

/-- Proof of `DirShapeCoversTheBytes`. -/
theorem dir_shape_covers_the_bytes : DirShapeCoversTheBytes := dir_shape_spec

/-- Proof of `SymlinkShapeCoversTheBytes`. -/
theorem symlink_shape_covers_the_bytes : SymlinkShapeCoversTheBytes := symlink_shape_spec

/-- Proof of `FileShapeCoversTheBytes`. -/
theorem file_shape_covers_the_bytes : FileShapeCoversTheBytes := file_shape_spec

/-- Proof of `PlaceIsTheFirstSlotWhereTheRecordFits`. -/
theorem place_is_the_first_slot_where_the_record_fits :
    PlaceIsTheFirstSlotWhereTheRecordFits := place_spec

/-- Proof of `FirstDataBlockIsTheCeiling`. -/
theorem first_data_block_is_the_ceiling : FirstDataBlockIsTheCeiling := first_data_block_spec

/-- Proof of `GiveBlocksIsASum`. -/
theorem give_blocks_is_a_sum : GiveBlocksIsASum := give_blocks_spec

/-- Proof of `ImageSizeIsTheBlocksTimes4096`. -/
theorem image_size_is_the_blocks_times_4096 : ImageSizeIsTheBlocksTimes4096 := image_size_spec

/-- Proof of `NidsAreSlots`. -/
theorem nids_are_slots : NidsAreSlots := ⟨nid_of_spec, root_nid_spec⟩

/-- Proof of `XattrEntryLenIsPadded`. -/
theorem xattr_entry_len_is_padded : XattrEntryLenIsPadded := xattr_entry_len_spec

/-- Proof of `XattrIcountCountsTheArea`. -/
theorem xattr_icount_counts_the_area : XattrIcountCountsTheArea := xattr_icount_spec

/-- Proof of `DirBlockIsTheLongestRunThatFits`. -/
theorem dir_block_is_the_longest_run_that_fits : DirBlockIsTheLongestRunThatFits :=
  dir_block_spec

end ErofsCore
