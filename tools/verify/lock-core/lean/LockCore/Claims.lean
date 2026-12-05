-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof of each claim of Spec.lean, from the invariants of the protocols
-- (VolumeInv.lean, StartInv.lean, ClaimInv.lean, LeaseInv.lean) and the facts about one step
-- (VolumeTable.lean).
-- Why it is needed: Theorems.lean ties each claim to its proof.
-- Read before this file: Spec.lean.
import LockCore.Spec
import LockCore.VolumeInv
import LockCore.StartInv
import LockCore.ClaimInv
import LockCore.LeaseInv
open Aeneas Aeneas.Std Result velarx_lock_core
namespace LockCore

theorem the_mode_of_a_volume_operation : TheModeOfAVolumeOperation := by
  simp [TheModeOfAVolumeOperation, volume.volumes_mode]

theorem the_mode_of_a_collection : TheModeOfACollection := by
  simp [TheModeOfACollection, volume.collection_mode]

theorem the_ensure_of_a_volume_name : TheEnsureOfAVolumeName := by
  intro row dir
  cases row <;> cases dir <;> simp [volume.ensure]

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

theorem a_removed_row_stays_removed : ARemovedRowStaysRemoved := by
  intro n g g' h hm habs
  have hI := Start.reach_inv h
  obtain ⟨i, fails, r, hne, hs, hgr⟩ := hm
  obtain ⟨_, _, _, _, _, sStart, sRemove, sEnd, _⟩ := Start.shape _ _ _ _ hs
  have hw : (g.after i r).w = g.w.apply r.op := rfl
  rw [hw]
  cases hop : r.op
  · exact habs
  · exact habs
  · exact habs
  · exact habs
  · have := (hI.mid i (sStart hop)).2
    rw [habs] at this
    exact absurd this (by simp)
  · rfl
  · have := hI.ending i (sEnd hop)
    rw [habs] at this
    exact absurd this (by simp)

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

end LockCore
