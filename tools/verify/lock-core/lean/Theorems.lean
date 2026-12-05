-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the list of what is proved of crates/lock-core.  The statements are in
-- LockCore/Spec.lean, the proofs in LockCore/Claims.lean (which rests on LockCore/VolumeInv.lean,
-- StartInv.lean, ClaimInv.lean, LeaseInv.lean and VolumeTable.lean).
-- ../../run ends on this file: it fails unless every line `#proved T` below prints "proved: T".
--
-- Why it is needed: Lean checks a proof when it is read, but nothing says that the theorem is the
-- one of the statement or that no `sorry` or new axiom is behind it.  `#proved T`
-- (../../Proved.lean) prints the axioms `T` rests on and fails unless they are the three of Lean
-- and the library functions the crate has no model of (the run prints none for this crate).
--
-- Read before this file: LockCore/Spec.lean.
import Proved
import LockCore.Claims

example : LockCore.TheModeOfAVolumeOperation := LockCore.the_mode_of_a_volume_operation
example : LockCore.TheModeOfACollection := LockCore.the_mode_of_a_collection
example : LockCore.TheVerdictOfAVolumeToTakeAway := LockCore.the_verdict_of_a_volume_to_take_away
example : LockCore.TheEnsureOfAVolumeName := LockCore.the_ensure_of_a_volume_name
example : LockCore.TheVerdictOfAnAdoption := LockCore.the_verdict_of_an_adoption
example : LockCore.TheVerdictOfAnInsert := LockCore.the_verdict_of_an_insert
example : LockCore.TheCheckOfALease := LockCore.the_check_of_a_lease
example : LockCore.TheSweepRemovesOnlyWhatItLeases := LockCore.the_sweep_removes_only_what_it_leases
example : LockCore.TheLocksHeldAreTheLocksTaken := LockCore.the_locks_held_are_the_locks_taken
example : LockCore.TheLocksAreTakenInOrder := LockCore.the_locks_are_taken_in_order
example : LockCore.AVolumeChangesOnlyUnderItsLock := LockCore.a_volume_changes_only_under_its_lock
example : LockCore.ATreeIsDeletedWithNoLock := LockCore.a_tree_is_deleted_with_no_lock
example : LockCore.ExclusiveExcludes := LockCore.exclusive_excludes
example : LockCore.ACollectionExcludesEveryone := LockCore.a_collection_excludes_everyone
example : LockCore.ADirectoryIsMadeOnlyWhereNoneIs := LockCore.a_directory_is_made_only_where_none_is
example : LockCore.ACreateKeepsItsMountSource := LockCore.a_create_keeps_its_mount_source
example : LockCore.AContainerRowKeepsItsVolume := LockCore.a_container_row_keeps_its_volume
example : LockCore.NoDirectoryWithoutARowAtRest := LockCore.no_directory_without_a_row_at_rest
example : LockCore.NoDeadlock := LockCore.no_deadlock
example : LockCore.TheStartLockIsExclusive := LockCore.the_start_lock_is_exclusive
example : LockCore.TheStartLockIsHeldFromLockToUnlock := LockCore.the_start_lock_is_held_from_lock_to_unlock
example : LockCore.AnAdopterEndsOnlyAloneOnACreatedRow := LockCore.an_adopter_ends_only_alone_on_a_created_row
example : LockCore.AStarterKeepsItsMonitor := LockCore.a_starter_keeps_its_monitor
example : LockCore.ARemovedRowStaysRemoved := LockCore.a_removed_row_stays_removed
example : LockCore.OnlyOneCreateWinsAName := LockCore.only_one_create_wins_a_name
example : LockCore.OnlyOneCreateWinsAnId := LockCore.only_one_create_wins_an_id
example : LockCore.ABundleIsMadeOnlyWhereNoneIs := LockCore.a_bundle_is_made_only_where_none_is
example : LockCore.ACreateThatFindsABundleIsRefused := LockCore.a_create_that_finds_a_bundle_is_refused
example : LockCore.AFileIsTouchedOnlyByItsOwner := LockCore.a_file_is_touched_only_by_its_owner
example : LockCore.ACreateOwnsTheBundleItTouches := LockCore.a_create_owns_the_bundle_it_touches
example : LockCore.ALoserLeavesNothing := LockCore.a_loser_leaves_nothing
example : LockCore.TheWinnerKeepsItsFiles := LockCore.the_winner_keeps_its_files
example : LockCore.SomeCreateWins := LockCore.some_create_wins
example : LockCore.ExactlyOneCreateWinsAName := LockCore.exactly_one_create_wins_a_name
example : LockCore.AFileHasOneLockHolder := LockCore.a_file_has_one_lock_holder
example : LockCore.ALeasedStagingStays := LockCore.a_leased_staging_stays
example : LockCore.TheSweepNeverRemovesALeasedStaging := LockCore.the_sweep_never_removes_a_leased_staging
example : LockCore.OnlyOnePullerLeases := LockCore.only_one_puller_leases
example : LockCore.TheLeaseIsHeldFromLockToUnlock := LockCore.the_lease_is_held_from_lock_to_unlock
example : LockCore.TheSweepRemovesOnlyWhatStaysFree := LockCore.the_sweep_removes_only_what_stays_free

#proved LockCore.the_mode_of_a_volume_operation
#proved LockCore.the_mode_of_a_collection
#proved LockCore.the_verdict_of_a_volume_to_take_away
#proved LockCore.the_ensure_of_a_volume_name
#proved LockCore.the_verdict_of_an_adoption
#proved LockCore.the_verdict_of_an_insert
#proved LockCore.the_check_of_a_lease
#proved LockCore.the_sweep_removes_only_what_it_leases
#proved LockCore.the_locks_held_are_the_locks_taken
#proved LockCore.the_locks_are_taken_in_order
#proved LockCore.a_volume_changes_only_under_its_lock
#proved LockCore.a_tree_is_deleted_with_no_lock
#proved LockCore.exclusive_excludes
#proved LockCore.a_collection_excludes_everyone
#proved LockCore.a_directory_is_made_only_where_none_is
#proved LockCore.a_create_keeps_its_mount_source
#proved LockCore.a_container_row_keeps_its_volume
#proved LockCore.no_directory_without_a_row_at_rest
#proved LockCore.no_deadlock
#proved LockCore.the_start_lock_is_exclusive
#proved LockCore.the_start_lock_is_held_from_lock_to_unlock
#proved LockCore.an_adopter_ends_only_alone_on_a_created_row
#proved LockCore.a_starter_keeps_its_monitor
#proved LockCore.a_removed_row_stays_removed
#proved LockCore.only_one_create_wins_a_name
#proved LockCore.only_one_create_wins_an_id
#proved LockCore.a_bundle_is_made_only_where_none_is
#proved LockCore.a_create_that_finds_a_bundle_is_refused
#proved LockCore.a_file_is_touched_only_by_its_owner
#proved LockCore.a_create_owns_the_bundle_it_touches
#proved LockCore.a_loser_leaves_nothing
#proved LockCore.the_winner_keeps_its_files
#proved LockCore.some_create_wins
#proved LockCore.exactly_one_create_wins_a_name
#proved LockCore.a_file_has_one_lock_holder
#proved LockCore.a_leased_staging_stays
#proved LockCore.the_sweep_never_removes_a_leased_staging
#proved LockCore.only_one_puller_leases
#proved LockCore.the_lease_is_held_from_lock_to_unlock
#proved LockCore.the_sweep_removes_only_what_stays_free
