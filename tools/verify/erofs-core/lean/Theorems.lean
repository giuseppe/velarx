-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the list of what is proved of crates/erofs-core.  The statements are in
-- ErofsCore/Spec.lean, the proofs in ErofsCore/Claims.lean (which uses Sums.lean, Shapes.lean,
-- Places.lean, Entries.lean and Reading.lean).
-- ../../run ends on this file: it fails unless every line `#proved T` below
-- prints "proved: T".
--
-- Why it is needed: Lean checks a proof when it is read, but nothing
-- says that the theorem is the one of the statement or that no `sorry`
-- or new axiom is behind it.  `#proved T` (../../Proved.lean) prints the
-- axioms `T` rests on and fails unless they are the three of Lean and the
-- library functions the crate has no model of (the run prints none for this crate).
--
-- Read before this file: ErofsCore/Spec.lean.
import Proved
import ErofsCore.Claims

-- Each theorem is a proof of the statement of that name in Spec.lean: Lean
-- checks the type of each line below, so Theorems.lean and Spec.lean suffice.
example : ErofsCore.AlignUpIsTheLeastMultiple :=
  ErofsCore.align_up_is_the_least_multiple
example : ErofsCore.BlocksOfIsTheCeiling :=
  ErofsCore.blocks_of_is_the_ceiling
example : ErofsCore.FitsInBlockIsTheSum :=
  ErofsCore.fits_in_block_is_the_sum
example : ErofsCore.DirShapeCoversTheBytes :=
  ErofsCore.dir_shape_covers_the_bytes
example : ErofsCore.SymlinkShapeCoversTheBytes :=
  ErofsCore.symlink_shape_covers_the_bytes
example : ErofsCore.FileShapeCoversTheBytes :=
  ErofsCore.file_shape_covers_the_bytes
example : ErofsCore.PlaceIsTheFirstSlotWhereTheRecordFits :=
  ErofsCore.place_is_the_first_slot_where_the_record_fits
example : ErofsCore.FirstDataBlockIsTheCeiling :=
  ErofsCore.first_data_block_is_the_ceiling
example : ErofsCore.GiveBlocksIsASum :=
  ErofsCore.give_blocks_is_a_sum
example : ErofsCore.ImageSizeIsTheBlocksTimes4096 :=
  ErofsCore.image_size_is_the_blocks_times_4096
example : ErofsCore.NidsAreSlots :=
  ErofsCore.nids_are_slots
example : ErofsCore.XattrEntryLenIsPadded :=
  ErofsCore.xattr_entry_len_is_padded
example : ErofsCore.XattrIcountCountsTheArea :=
  ErofsCore.xattr_icount_counts_the_area
example : ErofsCore.DirBlockIsTheLongestRunThatFits :=
  ErofsCore.dir_block_is_the_longest_run_that_fits
example : ErofsCore.SuperblockIsOneTheWriterMakes :=
  ErofsCore.superblock_is_one_the_writer_makes
example : ErofsCore.InodeLiesInTheImage :=
  ErofsCore.inode_lies_in_the_image
example : ErofsCore.DataBlocksAreInTheImage :=
  ErofsCore.data_blocks_are_in_the_image
example : ErofsCore.DirBlockCountReturns :=
  ErofsCore.dir_block_count_returns
example : ErofsCore.DirBlockLiesInTheImage :=
  ErofsCore.dir_block_lies_in_the_image
example : ErofsCore.EntryCountIsSmall :=
  ErofsCore.entry_count_is_small
example : ErofsCore.EntryLiesInItsBlock :=
  ErofsCore.entry_lies_in_its_block
example : ErofsCore.XattrLiesInItsArea :=
  ErofsCore.xattr_lies_in_its_area
example : ErofsCore.HeldLiesInTheImage :=
  ErofsCore.held_lies_in_the_image
example : ErofsCore.ClipStaysInTheSpan :=
  ErofsCore.clip_stays_in_the_span
example : ErofsCore.LinkTargetLiesInTheImage :=
  ErofsCore.link_target_lies_in_the_image
example : ErofsCore.FindReturns :=
  ErofsCore.find_returns

#proved ErofsCore.align_up_is_the_least_multiple
#proved ErofsCore.blocks_of_is_the_ceiling
#proved ErofsCore.fits_in_block_is_the_sum
#proved ErofsCore.dir_shape_covers_the_bytes
#proved ErofsCore.symlink_shape_covers_the_bytes
#proved ErofsCore.file_shape_covers_the_bytes
#proved ErofsCore.place_is_the_first_slot_where_the_record_fits
#proved ErofsCore.first_data_block_is_the_ceiling
#proved ErofsCore.give_blocks_is_a_sum
#proved ErofsCore.image_size_is_the_blocks_times_4096
#proved ErofsCore.nids_are_slots
#proved ErofsCore.xattr_entry_len_is_padded
#proved ErofsCore.xattr_icount_counts_the_area
#proved ErofsCore.dir_block_is_the_longest_run_that_fits
#proved ErofsCore.superblock_is_one_the_writer_makes
#proved ErofsCore.inode_lies_in_the_image
#proved ErofsCore.data_blocks_are_in_the_image
#proved ErofsCore.dir_block_count_returns
#proved ErofsCore.dir_block_lies_in_the_image
#proved ErofsCore.entry_count_is_small
#proved ErofsCore.entry_lies_in_its_block
#proved ErofsCore.xattr_lies_in_its_area
#proved ErofsCore.held_lies_in_the_image
#proved ErofsCore.clip_stays_in_the_span
#proved ErofsCore.link_target_lies_in_the_image
#proved ErofsCore.find_returns
