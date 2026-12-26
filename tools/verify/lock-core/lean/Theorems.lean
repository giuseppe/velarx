-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the list of what is proved of crates/lock-core.  The statements are in
-- LockCore/Spec.lean, the proofs in LockCore/Claims.lean (which rests on LockCore/VolumeInv.lean,
-- StartInv.lean, ClaimInv.lean, LeaseInv.lean, StoreInv.lean, VolumeTable.lean and
-- StoreTable.lean).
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
example : LockCore.TheVerdictOfAVolumeToTakeAway := LockCore.the_verdict_of_a_volume_to_take_away
example : LockCore.TheEnsureOfAVolumeName := LockCore.the_ensure_of_a_volume_name
example : LockCore.TheVerdictOfARename := LockCore.the_verdict_of_a_rename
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
example : LockCore.TheRepairOfTheCheck := LockCore.the_repair_of_the_check
example : LockCore.TheCheckEndsAtRest := LockCore.the_check_ends_at_rest
example : LockCore.TheCheckRemovesNoDirectory := LockCore.the_check_removes_no_directory
example : LockCore.TheCheckHoldsTheVolumesExclusive := LockCore.the_check_holds_the_volumes_exclusive
example : LockCore.TheCheckRunsAlone := LockCore.the_check_runs_alone
example : LockCore.ADeathChangesNothingButItsLocks := LockCore.a_death_changes_nothing_but_its_locks
example : LockCore.TheDeadHoldNoLock := LockCore.the_dead_hold_no_lock
example : LockCore.ExclusiveExcludesAfterDeaths := LockCore.exclusive_excludes_after_deaths
example : LockCore.NoDeadlockWithTheDead := LockCore.no_deadlock_with_the_dead
example : LockCore.ACreateKeepsItsMountSourceAfterDeaths := LockCore.a_create_keeps_its_mount_source_after_deaths
example : LockCore.AContainerRowKeepsItsVolumeAfterDeaths := LockCore.a_container_row_keeps_its_volume_after_deaths
example : LockCore.WhatDeathsLeave := LockCore.what_deaths_leave
example : LockCore.NoDirectoryWithoutARowAtRestOnEveryName := LockCore.no_directory_without_a_row_at_rest_on_every_name
example : LockCore.TheOtherNamesStayAsTheyWere := LockCore.the_other_names_stay_as_they_were
example : LockCore.TheLocksStayToTheNextName := LockCore.the_locks_stay_to_the_next_name
example : LockCore.TheStartLockIsExclusive := LockCore.the_start_lock_is_exclusive
example : LockCore.TheStartLockIsHeldFromLockToUnlock := LockCore.the_start_lock_is_held_from_lock_to_unlock
example : LockCore.AnAdopterEndsOnlyAloneOnACreatedRow := LockCore.an_adopter_ends_only_alone_on_a_created_row
example : LockCore.AStarterKeepsItsMonitor := LockCore.a_starter_keeps_its_monitor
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
example : LockCore.TheModeOfTheStore := LockCore.the_mode_of_the_store
example : LockCore.ThePullFindsOnlyAWholeImage := LockCore.the_pull_finds_only_a_whole_image
example : LockCore.TheVerdictOfALayer := LockCore.the_verdict_of_a_layer
example : LockCore.TheVerdictOfAnImage := LockCore.the_verdict_of_an_image
example : LockCore.TheVerdictOfACreate := LockCore.the_verdict_of_a_create
example : LockCore.TheSweepRemovesOnlyWhatNoRowNames := LockCore.the_sweep_removes_only_what_no_row_names
example : LockCore.TheStoreLocksHeldAreTheLocksTaken := LockCore.the_store_locks_held_are_the_locks_taken
example : LockCore.TheStoreLocksAreTakenInOrder := LockCore.the_store_locks_are_taken_in_order
example : LockCore.TheStoreChangesOnlyUnderItsLock := LockCore.the_store_changes_only_under_its_lock
example : LockCore.TheStoreNoActorEndsHolding := LockCore.the_store_no_actor_ends_holding
example : LockCore.TheStoreExcludes := LockCore.the_store_excludes
example : LockCore.ACollectionExcludesWhatRelies := LockCore.a_collection_excludes_what_relies
example : LockCore.ACollectionRemovesOnlyAFreeLayer := LockCore.a_collection_removes_only_a_free_layer
example : LockCore.OnlyACollectionRemovesALayer := LockCore.only_a_collection_removes_a_layer
example : LockCore.AnImageGoesOnlyWhenNoContainerUsesIt := LockCore.an_image_goes_only_when_no_container_uses_it
example : LockCore.AnImageKeepsItsLayer := LockCore.an_image_keeps_its_layer
example : LockCore.AContainerRowKeepsItsImage := LockCore.a_container_row_keeps_its_image
example : LockCore.ACreateKeepsItsImage := LockCore.a_create_keeps_its_image
example : LockCore.TheSweepTakesNoBundleOfACreate := LockCore.the_sweep_takes_no_bundle_of_a_create
example : LockCore.APullFindingIsKeptWhileItAddsNames := LockCore.a_pull_finding_is_kept_while_it_adds_names
example : LockCore.APinKeepsALayerThePullFound := LockCore.a_pin_keeps_a_layer_the_pull_found
example : LockCore.APullKeepsItsImageUntilItLetsGo := LockCore.a_pull_keeps_its_image_until_it_lets_go
example : LockCore.AFinishedActorHasNoPin := LockCore.a_finished_actor_has_no_pin
example : LockCore.AStagingIsRemovedOnlyUnderItsLease := LockCore.a_staging_is_removed_only_under_its_lease
example : LockCore.TheStoreHasNoDeadlock := LockCore.the_store_has_no_deadlock
example : LockCore.ABuildPinsOnlyAnImageThatIsThere := LockCore.a_build_pins_only_an_image_that_is_there
example : LockCore.ABuildHoldsItsPin := LockCore.a_build_holds_its_pin
example : LockCore.OnlyAForcedRemovalTakesTheImageOfABuild := LockCore.only_a_forced_removal_takes_the_image_of_a_build

#proved LockCore.the_mode_of_a_volume_operation
#proved LockCore.the_verdict_of_a_volume_to_take_away
#proved LockCore.the_ensure_of_a_volume_name
#proved LockCore.the_verdict_of_a_rename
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
#proved LockCore.the_repair_of_the_check
#proved LockCore.the_check_ends_at_rest
#proved LockCore.the_check_removes_no_directory
#proved LockCore.the_check_holds_the_volumes_exclusive
#proved LockCore.the_check_runs_alone
#proved LockCore.a_death_changes_nothing_but_its_locks
#proved LockCore.the_dead_hold_no_lock
#proved LockCore.exclusive_excludes_after_deaths
#proved LockCore.no_deadlock_with_the_dead
#proved LockCore.a_create_keeps_its_mount_source_after_deaths
#proved LockCore.a_container_row_keeps_its_volume_after_deaths
#proved LockCore.what_deaths_leave
#proved LockCore.no_directory_without_a_row_at_rest_on_every_name
#proved LockCore.the_other_names_stay_as_they_were
#proved LockCore.the_locks_stay_to_the_next_name
#proved LockCore.the_lock_of_a_rename_is_exclusive
#proved LockCore.the_lock_of_a_rename_is_held_from_take_to_release
#proved LockCore.a_rename_moves_a_volume_exactly_when_it_goes
#proved LockCore.a_rename_finds_what_it_moved
#proved LockCore.no_name_is_half_outside_a_rename
#proved LockCore.a_container_row_keeps_its_volume_through_a_rename
#proved LockCore.the_start_lock_is_exclusive
#proved LockCore.the_start_lock_is_held_from_lock_to_unlock
#proved LockCore.an_adopter_ends_only_alone_on_a_created_row
#proved LockCore.a_starter_keeps_its_monitor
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
#proved LockCore.the_mode_of_the_store
#proved LockCore.the_pull_finds_only_a_whole_image
#proved LockCore.the_verdict_of_a_layer
#proved LockCore.the_verdict_of_an_image
#proved LockCore.the_verdict_of_a_create
#proved LockCore.the_sweep_removes_only_what_no_row_names
#proved LockCore.the_store_locks_held_are_the_locks_taken
#proved LockCore.the_store_locks_are_taken_in_order
#proved LockCore.the_store_changes_only_under_its_lock
#proved LockCore.the_store_no_actor_ends_holding
#proved LockCore.the_store_excludes
#proved LockCore.a_collection_excludes_what_relies
#proved LockCore.a_collection_removes_only_a_free_layer
#proved LockCore.only_a_collection_removes_a_layer
#proved LockCore.an_image_goes_only_when_no_container_uses_it
#proved LockCore.an_image_keeps_its_layer
#proved LockCore.a_container_row_keeps_its_image
#proved LockCore.a_create_keeps_its_image
#proved LockCore.the_sweep_takes_no_bundle_of_a_create
#proved LockCore.a_pull_finding_is_kept_while_it_adds_names
#proved LockCore.a_pin_keeps_a_layer_the_pull_found
#proved LockCore.a_pull_keeps_its_image_until_it_lets_go
#proved LockCore.a_finished_actor_has_no_pin
#proved LockCore.a_staging_is_removed_only_under_its_lease
#proved LockCore.the_store_has_no_deadlock
#proved LockCore.a_build_pins_only_an_image_that_is_there
#proved LockCore.a_build_holds_its_pin
#proved LockCore.only_a_forced_removal_takes_the_image_of_a_build
