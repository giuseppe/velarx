-- SPDX-License-Identifier: Apache-2.0
import Steps
import StageCore.Spec
import StageCore.Text
import StageCore.Number
import StageCore.Names
import StageCore.Order
import StageCore.Sched
import StageCore.Reach
open Aeneas Aeneas.Std Result velarx_stage_core
namespace StageCore
theorem the_case_rule : TheCaseRule := eq_ignore_ascii_case_says
theorem the_number_rule : TheNumberRule := parse_index_says
theorem the_name_rule : TheNameRule := stage_before_says
theorem the_dependencies : TheDependencies := dependencies_says
theorem the_stages_up_to_the_target : TheStagesUpToTheTarget := stages_up_to_the_target_proved
theorem the_stages_the_target_uses : TheStagesTheTargetUses := stages_the_target_uses_proved
theorem the_needed_are_closed : TheNeededAreClosed := needed_are_closed_proved
theorem the_new_schedule : TheNewSchedule := sched_says
theorem the_running_count : TheRunningCount := running_says
theorem the_next_start : TheNextStart := next_start_says
theorem nothing_starts_after_a_failure : NothingStartsAfterAFailure :=
  nothing_starts_after_a_failure_says
theorem the_moves : TheMoves := moves_say
theorem the_speaker : TheSpeaker := speaker_says
theorem the_next_flush : TheNextFlush := next_flush_says
theorem at_most_jobs_run : AtMostJobsRun :=
  fun needed deps jobs wf _ h => (reach_inv needed deps jobs wf h).at_most
theorem only_needed_stages_start : OnlyNeededStagesStart :=
  fun needed deps jobs wf _ h i => (reach_inv needed deps jobs wf h).started_needed i
theorem dependencies_come_first : DependenciesComeFirst :=
  fun needed deps jobs wf _ h i hi d hd u mem =>
    (reach_inv needed deps jobs wf h).deps_first i hi d hd u mem
theorem the_flush_order : TheFlushOrder := fun needed deps jobs wf _ h i hi =>
  ⟨(reach_inv needed deps jobs wf h).flushed_done i hi,
    (reach_inv needed deps jobs wf h).flush_order i hi⟩
theorem no_deadlock : NoDeadlock := by
  intro needed deps jobs wf hjobs s h not_failed none_running ns
  have inv := reach_inv needed deps jobs wf h
  obtain ⟨hdl, wfd⟩ := wf
  have spec := of_ok ns (next_start_says needed.length s needed deps jobs inv.shape rfl hdl wfd)
  have none_may : ∀ j, j < needed.length → ¬ MayStart s needed deps j := by
    rcases spec.2.mp rfl with closed | all
    · exact absurd ⟨not_failed, by rw [none_running]; exact hjobs⟩ closed
    · exact all
  have idle : ∀ k, On s.started.val k → On s.done.val k := by
    intro k hk
    by_contra not_done
    have : 0 < NumRunning s := by
      unfold NumRunning
      apply List.countP_pos_iff.mpr
      refine ⟨k, List.mem_range.mpr ?_, decide_eq_true ⟨hk, not_done⟩⟩
      exact (List.getElem?_eq_some_iff.mp hk).1
    omega
  have all_started : ∀ k, On needed.val k → On s.started.val k := by
    intro k
    induction k using Nat.strong_induction_on with
    | _ k ih =>
      intro nk
      by_contra not_started
      have k_lt : k < needed.length := (List.getElem?_eq_some_iff.mp nk).1
      apply none_may k k_lt
      refine ⟨nk, not_started, fun d hd u mem => ?_⟩
      have u_lt : u.val < k := wfd k d hd u mem
      by_cases nu : On needed.val u.val
      · exact Or.inr (idle _ (ih u.val u_lt nu))
      · exact Or.inl nu
  intro i ni
  exact idle i (all_started i ni)
theorem all_is_flushed : AllIsFlushed := by
  intro needed deps jobs wf s h all_done nf i ni
  have inv := reach_inv needed deps jobs wf h
  have spec := of_ok nf (next_flush_says needed.length s needed inv.shape rfl)
  have none_speaks := spec.2.mp rfl
  by_contra not_flushed
  have ex : ∃ j, On needed.val j ∧ ¬ On s.flushed.val j := ⟨i, ni, not_flushed⟩
  have hj := Nat.find_spec ex
  have j_lt : Nat.find ex < needed.length := (List.getElem?_eq_some_iff.mp hj.1).1
  refine none_speaks _ j_lt ⟨⟨hj.1, hj.2, fun k hk nk => ?_⟩, all_done _ hj.1⟩
  by_contra not_flushed_k
  exact Nat.find_min ex hk ⟨nk, not_flushed_k⟩
end StageCore
