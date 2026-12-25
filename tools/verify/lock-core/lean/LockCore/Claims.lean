-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof of each claim of Spec.lean, from the invariants of the protocols
-- (VolumeInv.lean, StartInv.lean, ClaimInv.lean, LeaseInv.lean, StoreInv.lean) and the facts about
-- one step (VolumeTable.lean, StoreTable.lean).
-- Why it is needed: Theorems.lean ties each claim to its proof.
-- Read before this file: Spec.lean.
import LockCore.Spec
import LockCore.VolumeInv
import LockCore.RenameInv
import LockCore.StartInv
import LockCore.ClaimInv
import LockCore.LeaseInv
import LockCore.StoreInv
open Aeneas Aeneas.Std Result velarx_lock_core
namespace LockCore

theorem the_mode_of_a_volume_operation : TheModeOfAVolumeOperation := by
  simp [TheModeOfAVolumeOperation, volume.volumes_mode]

theorem the_ensure_of_a_volume_name : TheEnsureOfAVolumeName := by
  intro row dir
  cases row <;> cases dir <;> simp [volume.ensure]

theorem the_verdict_of_a_rename : TheVerdictOfARename := by
  intro row users free
  cases row <;> cases users <;> cases free <;> simp [volume.rename_verdict]

theorem the_verdict_of_a_volume_to_take_away : TheVerdictOfAVolumeToTakeAway := by
  intro row users
  cases row <;> cases users <;> simp [volume.verdict]

theorem the_verdict_of_an_adoption : TheVerdictOfAnAdoption := by
  intro row
  cases row <;> simp [start.adopt_verdict]

theorem the_verdict_of_an_insert : TheVerdictOfAnInsert := by
  intro nf idf
  cases nf <;> cases idf <;> simp [claim.insert_verdict]

theorem the_check_of_a_lease : TheCheckOfALease := by
  intro same
  cases same <;> simp [lease.check]

theorem the_sweep_removes_only_what_it_leases : TheSweepRemovesOnlyWhatItLeases := by
  intro a b c
  cases a <;> cases b <;> cases c <;> simp [lease.sweep_may_remove]

theorem the_locks_held_are_the_locks_taken : TheLocksHeldAreTheLocksTaken :=
  fun pc obs r h => Volume.held_is_taken pc obs r h

theorem the_locks_are_taken_in_order : TheLocksAreTakenInOrder :=
  fun _ _ _ _ _ h hl => Volume.lock_order _ _ _ h _ _ hl

theorem a_volume_changes_only_under_its_lock : AVolumeChangesOnlyUnderItsLock :=
  fun pc obs r h => Volume.changes_need_the_lock pc obs r h

theorem a_tree_is_deleted_with_no_lock : ATreeIsDeletedWithNoLock :=
  fun _ _ _ h hop => Volume.tree_without_lock _ _ _ h hop

theorem exclusive_excludes : ExclusiveExcludes :=
  fun _ _ h i j hij l hl => (Volume.reach_inv h).excl i j hij l hl

theorem a_collection_excludes_everyone : ACollectionExcludesEveryone := by
  intro n g h i hi j hij
  have hx : Volume.holds (g.pc i) volume.Lock.Storage = Hold.Exclusive := by
    rw [hi]; simp [Volume.holds, volume.held]
  exact (Volume.reach_inv h).excl i j (Ne.symm hij) _ hx

theorem a_directory_is_made_only_where_none_is : ADirectoryIsMadeOnlyWhereNoneIs := by
  intro pc obs r h hop
  have := (Volume.shape pc obs.row obs.dir obs.users r h).make_dir hop
  exact ⟨this.1, this.2.1⟩

theorem a_create_keeps_its_mount_source : ACreateKeepsItsMountSource :=
  fun _ _ h i hi => (Volume.reach_inv h).holding i hi

theorem a_container_row_keeps_its_volume : AContainerRowKeepsItsVolume :=
  fun _ _ h hu => (Volume.reach_inv h).mounted hu

theorem no_directory_without_a_row_at_rest : NoDirectoryWithoutARowAtRest := by
  intro n g h hrest
  have hI := Volume.reach_inv h
  cases hr : g.w.row <;> cases hd : g.w.dir
  · rfl
  · obtain ⟨i, hi⟩ := hI.dir_only hd hr
    have := (Volume.holds_of_pc (g.pc i)).1 hi
    rw [hrest i] at this
    exact absurd this (by simp)
  · obtain ⟨i, hi⟩ := hI.row_only hr hd
    have := (Volume.holds_of_pc (g.pc i)).2.2.1 hi
    rw [hrest i] at this
    exact absurd this (by simp)
  · rfl

theorem no_deadlock : NoDeadlock :=
  fun _ g _ => Volume.no_deadlock g

theorem the_repair_of_the_check : TheRepairOfTheCheck := by
  constructor
  · intro row dir
    cases row <;> cases dir <;> simp [volume.repair]
  · intro row dir
    simp [volume.repair]

theorem the_check_ends_at_rest : TheCheckEndsAtRest := by
  intro w
  obtain ⟨hr, hd, _, hdead⟩ := Volume.check_rests w
  exact ⟨by rw [hr, hd], hdead⟩

theorem the_check_removes_no_directory : TheCheckRemovesNoDirectory := by
  intro w
  obtain ⟨hr, hd, hu, _⟩ := Volume.check_rests w
  exact ⟨hd, hu, fun h => by rw [hr, h]⟩

theorem the_check_holds_the_volumes_exclusive : TheCheckHoldsTheVolumesExclusive := by
  intro pc obs r h hop
  rw [(Volume.shape pc obs.row obs.dir obs.users r h).check_pc hop]
  simp [Volume.holds, volume.held]

theorem the_check_runs_alone : TheCheckRunsAlone := by
  intro n g h i hi hpc j hij
  have hx : g.holds i volume.Lock.Volumes = Hold.Exclusive := by
    simp [Crash.F.holds, hi, hpc, Volume.holds, volume.held]
  exact (Crash.reach_inv h).excl i j (Ne.symm hij) _ hx

theorem a_death_changes_nothing_but_its_locks : ADeathChangesNothingButItsLocks := by
  intro n g i
  refine ⟨rfl, rfl, rfl, fun l => ?_, fun j hj l => ?_⟩
  · simp [Crash.F.holds, Crash.F.kill]
  · simp [Crash.F.holds, Crash.F.kill, hj]

theorem the_dead_hold_no_lock : TheDeadHoldNoLock := by
  intro n g _ i hd l
  simp [Crash.F.holds, hd]

theorem exclusive_excludes_after_deaths : ExclusiveExcludesAfterDeaths :=
  fun _ _ h i j hij l hl => (Crash.reach_inv h).excl i j hij l hl

theorem no_deadlock_with_the_dead : NoDeadlockWithTheDead :=
  fun _ g _ => Crash.no_deadlock g

theorem a_create_keeps_its_mount_source_after_deaths : ACreateKeepsItsMountSourceAfterDeaths :=
  fun _ _ h i hi hh => (Crash.reach_inv h).holding i hi hh

theorem a_container_row_keeps_its_volume_after_deaths : AContainerRowKeepsItsVolumeAfterDeaths :=
  fun _ _ h a hu => (Crash.reach_inv h).mounted a hu

theorem what_deaths_leave : WhatDeathsLeave := by
  intro n g h hall a
  have hI := Crash.reach_inv h
  cases hr : (g.ws a).row <;> cases hd : (g.ws a).dir
  · left; rfl
  · right; left
    obtain ⟨i, hi, hin⟩ := hI.dir_only a hd hr
    refine ⟨rfl, rfl, i, ?_, hi, hin⟩
    rcases hall i with h' | h'
    · exact h'
    · rw [h'] at hi; simp [Volume.Made] at hi
  · right; right
    obtain ⟨i, hi, hin⟩ := hI.row_only a hr hd
    refine ⟨rfl, rfl, i, ?_, hi, hin⟩
    rcases hall i with h' | h'
    · exact h'
    · rw [h'] at hi; simp [Volume.Moved] at hi
  · left; rfl

theorem no_directory_without_a_row_at_rest_on_every_name : NoDirectoryWithoutARowAtRestOnEveryName := by
  intro n g h _ hrest a
  have hI := Crash.reach_inv h
  cases hr : (g.ws a).row <;> cases hd : (g.ws a).dir
  · rfl
  · obtain ⟨i, hi, _⟩ := hI.dir_only a hd hr
    have := (Volume.holds_of_pc (g.pc i)).1 hi
    rw [hrest i] at this
    exact absurd this (by simp)
  · obtain ⟨i, hi, _⟩ := hI.row_only a hr hd
    have := (Volume.holds_of_pc (g.pc i)).2.2.1 hi
    rw [hrest i] at this
    exact absurd this (by simp)
  · rfl

theorem the_other_names_stay_as_they_were : TheOtherNamesStayAsTheyWere := by
  intro n g i r _ hop a ha
  show g.apply i r.op a = g.ws a
  cases hop' : r.op <;> simp_all [Crash.F.apply]

theorem the_locks_stay_to_the_next_name : TheLocksStayToTheNextName := by
  intro n g i s b hal hpc
  refine ⟨fun l => ?_, rfl, by simp [Crash.F.goNext], by simp [Crash.F.goNext]⟩
  simp only [Crash.F.holds, Crash.F.goNext, hal]
  simp only [ite_true, ite_false, Bool.false_eq_true]
  rcases hpc with h | h <;> rw [h] <;> cases l <;> simp [Volume.holds, volume.held]

theorem the_lock_of_a_rename_is_exclusive : TheLockOfARenameIsExclusive :=
  fun _ _ h i j hij hi => (Rename.reach_inv h).excl i j hij hi

theorem the_lock_of_a_rename_is_held_from_take_to_release :
    TheLockOfARenameIsHeldFromTakeToRelease :=
  fun _ _ _ h => Rename.lock_shape _ _ _ h

theorem a_rename_moves_a_volume_exactly_when_it_goes : ARenameMovesAVolumeExactlyWhenItGoes :=
  fun _ _ _ h => ⟨(Rename.world_shape _ _ _ h).1, (Rename.world_shape _ _ _ h).2.1⟩

theorem a_rename_finds_what_it_moved : ARenameFindsWhatItMoved :=
  fun _ _ h i hi => (Rename.reach_inv h).moved i hi

theorem no_name_is_half_outside_a_rename : NoNameIsHalfOutsideARename :=
  fun _ _ h hno a => ((Rename.reach_inv h).rest a (fun i hi => absurd hi (hno i))).1

theorem a_container_row_keeps_its_volume_through_a_rename :
    AContainerRowKeepsItsVolumeThroughARename :=
  fun _ _ h a hu => (Rename.reach_inv h).mounted a hu

theorem the_start_lock_is_exclusive : TheStartLockIsExclusive :=
  fun _ _ h i j hij hi => (Start.reach_inv h).excl i j hij hi

theorem the_start_lock_is_held_from_lock_to_unlock : TheStartLockIsHeldFromLockToUnlock := by
  intro pc obs r h
  have s := Start.shape pc obs.row obs.fails r h
  exact ⟨s.lock, s.unlock, s.same⟩

theorem an_adopter_ends_only_alone_on_a_created_row : AnAdopterEndsOnlyAloneOnACreatedRow := by
  intro n g h i hi
  have hI := Start.reach_inv h
  refine ⟨hI.ending i hi, fun j hj => ?_⟩
  have hheld : ∀ p, (Start.Mid p ∨ Start.Ending p) → Start.heldB p = true := by
    intro p; cases p <;> simp [Start.Mid, Start.Ending, Start.heldB, start.held]
  by_cases hij : i = j
  · subst hij
    revert hi hj; cases g.pc i <;> simp [Start.Mid, Start.Ending]
  · have := hI.excl i j hij (hheld _ (Or.inr hi))
    rw [hheld _ (Or.inl hj)] at this
    exact absurd this (by simp)

theorem a_starter_keeps_its_monitor : AStarterKeepsItsMonitor :=
  fun _ _ h i hi => (Start.reach_inv h).mid i hi

theorem only_one_create_wins_a_name : OnlyOneCreateWinsAName := by
  intro n a g h i j hi hj hn
  have hI := Claim.reach_inv h
  have h1 := (hI.committed i hi).1
  have h2 := (hI.committed j hj).1
  rw [hn] at h1
  rw [h1] at h2
  exact Option.some.inj h2

theorem only_one_create_wins_an_id : OnlyOneCreateWinsAnId := by
  intro n a g h i j hi hj hn
  have hI := Claim.reach_inv h
  have h1 := (hI.committed i hi).2
  have h2 := (hI.committed j hj).2
  rw [hn] at h1
  rw [h1] at h2
  exact Option.some.inj h2

theorem a_bundle_is_made_only_where_none_is : ABundleIsMadeOnlyWhereNoneIs := by
  intro n a g i r h hop
  have := ((Claim.shape _ _ _ h).claim_ hop).1
  simpa [Claim.W.obs] using this

theorem a_create_that_finds_a_bundle_is_refused : ACreateThatFindsABundleIsRefused := by
  rintro ⟨b, nf, idf⟩ hb
  simp only at hb
  subst hb
  cases nf <;> cases idf <;> simp [claim.step, claim.go]

theorem a_file_is_touched_only_by_its_owner : AFileIsTouchedOnlyByItsOwner := by
  intro pc obs r h hop
  obtain ⟨_, sFiles, sInsert, sRemove, _⟩ := Claim.shape _ _ _ h
  rcases hop with hop | hop | hop
  · exact (sFiles hop).1
  · exact (sRemove hop).1
  · exact (sInsert hop).2.2.1

theorem a_create_owns_the_bundle_it_touches : ACreateOwnsTheBundleItTouches :=
  fun _ _ _ h i hi => (Claim.reach_inv h).own i hi

theorem a_loser_leaves_nothing : ALoserLeavesNothing := by
  intro n a g h i hi
  have hI := Claim.reach_inv h
  have hno : Claim.ownsB (g.pc i) = false := by
    rcases hi with hi | hi <;> simp [hi, Claim.ownsB, claim.owns]
  have hnc : g.pc i ≠ claim.Pc.Committed := by
    rcases hi with hi | hi <;> simp [hi]
  refine ⟨fun hb => ?_, fun hb => ?_, fun hb => ?_⟩
  · have := (hI.bundle _ _ hb).1
    rw [hno] at this; exact absurd this (by simp)
  · exact hnc (hI.name_row _ _ hb).1
  · exact hnc (hI.id_row _ _ hb).1

theorem the_winner_keeps_its_files : TheWinnerKeepsItsFiles := by
  intro n a g h i hi
  have hI := Claim.reach_inv h
  refine ⟨hI.own i ?_, (hI.committed i hi).1, (hI.committed i hi).2⟩
  simp [hi, Claim.ownsB, claim.owns]

theorem some_create_wins : SomeCreateWins := by
  intro n a g h hn hfin
  have hI := Claim.reach_inv h
  have hwin : ∀ i, (g.pc i = claim.Pc.Failed) → ∃ k, g.pc k = claim.Pc.Committed := by
    intro i hi
    obtain ⟨k, hk, _⟩ := hI.failed i (Or.inr hi)
    exact ⟨k, hk⟩
  obtain ⟨j, hj⟩ : ∃ j : Fin n, True := ⟨⟨0, hn⟩, trivial⟩
  have hf := hfin j
  generalize hp : g.pc j = p at hf
  cases p <;> simp [Claim.Final] at hf
  · exact ⟨j, hp⟩
  · obtain ⟨k, hk, hk1⟩ := hI.refused j hp
    have hfk := hfin k
    rcases hk1 with hk1 | hk1
    · generalize hq : g.pc k = q at hfk hk1
      cases q <;> simp [Claim.Final, Claim.ownsB, claim.owns] at hfk hk1
      exact ⟨k, hq⟩
    · exact hwin k hk1
  · exact hwin j hp

theorem exactly_one_create_wins_a_name : ExactlyOneCreateWinsAName := by
  intro n a g h hn hsame hfin
  obtain ⟨i, hi⟩ := some_create_wins n a g h hn hfin
  exact ⟨i, hi, fun j hj => only_one_create_wins_a_name n a g h j i hj hi (hsame j i)⟩

theorem the_lease_is_held_from_lock_to_unlock : TheLeaseIsHeldFromLockToUnlock := by
  intro pc obs r h
  have s := Lease.shape pc obs r h
  exact ⟨s.lock, s.unlock, s.same⟩

theorem the_sweep_removes_only_what_stays_free : TheSweepRemovesOnlyWhatStaysFree := by
  intro pc obs r h hn
  have hr : Lease.Removing r.next := by rw [hn]; trivial
  exact (Lease.shape pc obs r h).removing_next hr

theorem a_file_has_one_lock_holder : AFileHasOneLockHolder :=
  fun _ _ h i j hij hi hj => (Lease.reach_inv h).excl i j hij hi hj

theorem a_leased_staging_stays : ALeasedStagingStays :=
  fun _ _ h i hi => (Lease.reach_inv h).leased i hi

theorem only_one_puller_leases : OnlyOnePullerLeases := by
  intro n g h i j hi hj
  by_contra hij
  have hI := Lease.reach_inv h
  have h1 := (hI.leased i hi).2
  have h2 := (hI.leased j hj).2
  rw [h1] at h2
  exact hI.excl i j hij ((Lease.locked_of _).1 hi) ((Lease.locked_of _).1 hj) (Option.some.inj h2)

theorem the_sweep_never_removes_a_leased_staging : TheSweepNeverRemovesALeasedStaging := by
  intro n g h i hi j hj
  have hI := Lease.reach_inv h
  have hij : i ≠ j := by
    rintro rfl
    revert hi hj; cases g.pc i <;> simp [Lease.Leased, Lease.Removing]
  have h1 := (hI.removing i hi).2
  have h2 := (hI.leased j hj).2
  rw [h1] at h2
  exact hI.excl i j hij ((Lease.locked_of _).2 hi) ((Lease.locked_of _).1 hj) (Option.some.inj h2)

/-! ## The store -/

theorem the_mode_of_the_store : TheModeOfTheStore := by
  simp [TheModeOfTheStore, store.store_mode]

theorem the_pull_finds_only_a_whole_image : ThePullFindsOnlyAWholeImage := by
  intro image layers
  cases image <;> cases layers <;> simp [store.pull_finds]

theorem the_verdict_of_a_layer : TheVerdictOfALayer := by
  intro a b c d
  cases a <;> cases b <;> cases c <;> cases d <;> simp [store.layer_verdict]

theorem the_verdict_of_an_image : TheVerdictOfAnImage := by
  intro present used pinned force
  cases present <;> cases used <;> cases pinned <;> cases force <;> simp [store.image_verdict]

theorem the_verdict_of_a_create : TheVerdictOfACreate := by
  intro image
  cases image <;> simp [store.create_verdict]

theorem the_sweep_removes_only_what_no_row_names : TheSweepRemovesOnlyWhatNoRowNames := by
  intro row
  cases row <;> simp [store.orphan_goes]

theorem the_store_locks_held_are_the_locks_taken : TheStoreLocksHeldAreTheLocksTaken :=
  fun pc obs r h =>
    let ⟨a, b, c, d⟩ := Store.held_is_taken pc obs r h
    ⟨a, b, c, d⟩

theorem the_store_locks_are_taken_in_order : TheStoreLocksAreTakenInOrder :=
  fun _ _ _ _ _ h hl => Store.lock_order _ _ _ h _ _ hl

theorem the_store_changes_only_under_its_lock : TheStoreChangesOnlyUnderItsLock :=
  fun pc obs r h => Store.changes_need_the_lock pc obs r h

theorem the_store_no_actor_ends_holding : TheStoreNoActorEndsHolding :=
  fun l => Store.holds_done l

theorem the_store_excludes : TheStoreExcludes :=
  fun _ _ h i j hij l hl => (Store.reach_inv h).excl i j hij l hl

theorem a_collection_excludes_what_relies : ACollectionExcludesWhatRelies := by
  intro n g h i hi j hij
  have hx := (Store.holds_of_pc (g.pc i)).2.2.2.2.2 hi
  exact (Store.reach_inv h).excl i j (Ne.symm hij) _ hx

theorem a_collection_removes_only_a_free_layer : ACollectionRemovesOnlyAFreeLayer :=
  fun _ _ h i hi => (Store.reach_inv h).removing i hi

theorem only_a_collection_removes_a_layer : OnlyACollectionRemovesALayer :=
  fun pc obs r h hop => (Store.shape pc obs r h).remove_layer hop

theorem an_image_goes_only_when_no_container_uses_it : AnImageGoesOnlyWhenNoContainerUsesIt := by
  intro n g h i r hs hop
  have hsh := (Store.shape _ _ _ hs).delete_image hop
  refine ⟨hsh.1, ?_⟩
  exact (Store.rows_false g.w).1 hsh.2.1

theorem an_image_keeps_its_layer : AnImageKeepsItsLayer :=
  fun _ _ h => (Store.reach_inv h).layer_of_image

theorem a_container_row_keeps_its_image : AContainerRowKeepsItsImage := by
  intro n g h j hj
  have hI := Store.reach_inv h
  exact ⟨hI.image_of_row j hj, hI.layer_of_image (hI.image_of_row j hj)⟩

theorem a_create_keeps_its_image : ACreateKeepsItsImage := by
  intro n g h i
  have hI := Store.reach_inv h
  refine ⟨fun hb => ?_, hI.rowed i⟩
  have := hI.bundled i hb
  exact ⟨this.1, hI.layer_of_image this.1, this.2⟩

theorem the_sweep_takes_no_bundle_of_a_create : TheSweepTakesNoBundleOfACreate := by
  intro n g h i r hs hop j hij
  have hC := (Store.changes_need_the_lock _ _ _ hs).2 (Or.inr (Or.inr hop))
  exact (Store.reach_inv h).excl i j (Ne.symm hij) _ hC

theorem a_pull_finding_is_kept_while_it_adds_names : APullFindingIsKeptWhileItAddsNames :=
  fun _ _ h j hj => (Store.reach_inv h).naming j hj

theorem a_pin_keeps_a_layer_the_pull_found : APinKeepsALayerThePullFound :=
  fun _ _ h j hj => (Store.reach_inv h).found_keeps j hj

theorem a_pull_keeps_its_image_until_it_lets_go : APullKeepsItsImageUntilItLetsGo := by
  intro n g h j hj
  have hI := Store.reach_inv h
  exact ⟨hI.recorded j hj, hI.layer_of_image (hI.recorded j hj)⟩

theorem a_finished_actor_has_no_pin : AFinishedActorHasNoPin := by
  intro n g h j hj
  have hI := Store.reach_inv h
  have := hI.pin_is_pinning j
  cases hp : g.w.pin j
  · rfl
  · rw [hp] at this
    have := this.1 rfl
    rw [hj] at this
    simp [Store.Pinning] at this

theorem a_staging_is_removed_only_under_its_lease : AStagingIsRemovedOnlyUnderItsLease := by
  intro n g h i hi
  have hx : Store.holds (g.pc i) store.Lock.Lease = Hold.Exclusive := by
    rw [hi]; simp [Store.holds, store.held]
  exact ⟨hx, fun j hij => (Store.reach_inv h).excl i j (Ne.symm hij) _ hx⟩

theorem the_store_has_no_deadlock : TheStoreHasNoDeadlock :=
  fun _ g _ => Store.no_deadlock g

theorem a_build_pins_only_an_image_that_is_there : ABuildPinsOnlyAnImageThatIsThere := by
  intro pc obs r h hop
  obtain ⟨hpc, himg, _⟩ := (Store.shape pc obs r h).pin_image hop
  subst hpc
  exact ⟨rfl, himg, by simp [Store.holds, store.held]⟩

theorem a_build_holds_its_pin : ABuildHoldsItsPin :=
  fun _ _ h j => (Store.reach_inv h).hold_is_building j

theorem only_a_forced_removal_takes_the_image_of_a_build :
    OnlyAForcedRemovalTakesTheImageOfABuild := by
  intro n g h i r j hs hop hj
  have hsh := ((Store.shape _ _ _ hs).delete_image hop).2.2
  have hheld : g.w.hold j = true := ((Store.reach_inv h).hold_is_building j).2 hj
  rcases hsh with hfree | hforced
  · have : (g.obs i).image_pinned = g.w.held := rfl
    rw [this] at hfree
    exact absurd hheld ((Store.held_false g.w).1 hfree j)
  · exact hforced

end LockCore
