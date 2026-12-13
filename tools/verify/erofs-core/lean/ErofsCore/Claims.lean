-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: each claim of Spec.lean as a theorem of its own name, proved by the
-- theorem of the file that does the work (Sums.lean, Shapes.lean, Places.lean, Entries.lean,
-- Reading.lean).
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
import ErofsCore.Reading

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

/-- Proof of `SuperblockIsOneTheWriterMakes`. -/
theorem superblock_is_one_the_writer_makes : SuperblockIsOneTheWriterMakes := superblock_spec

/-- Proof of `InodeLiesInTheImage`. -/
theorem inode_lies_in_the_image : InodeLiesInTheImage := inode_spec

/-- Proof of `DataBlocksAreInTheImage`. -/
theorem data_blocks_are_in_the_image : DataBlocksAreInTheImage := data_blocks_spec

/-- Proof of `DirBlockCountReturns`. -/
theorem dir_block_count_returns : DirBlockCountReturns := dir_block_count_spec

/-- Proof of `DirBlockLiesInTheImage`. -/
theorem dir_block_lies_in_the_image : DirBlockLiesInTheImage := dir_block_at_spec

/-- Proof of `EntryCountIsSmall`. -/
theorem entry_count_is_small : EntryCountIsSmall := entry_count_spec

/-- Proof of `EntryLiesInItsBlock`. -/
theorem entry_lies_in_its_block : EntryLiesInItsBlock := entry_spec

/-- Proof of `XattrLiesInItsArea`. -/
theorem xattr_lies_in_its_area : XattrLiesInItsArea := xattr_at_spec

/-- Proof of `HeldLiesInTheImage`. -/
theorem held_lies_in_the_image : HeldLiesInTheImage := held_spec

/-- Proof of `ClipStaysInTheSpan`. -/
theorem clip_stays_in_the_span : ClipStaysInTheSpan := clip_spec

/-- Proof of `LinkTargetLiesInTheImage`. -/
theorem link_target_lies_in_the_image : LinkTargetLiesInTheImage := link_target_spec

/-- Proof of `FindReturns`. -/
theorem find_returns : FindReturns := find_spec

end ErofsCore
