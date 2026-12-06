-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the claims of Spec.lean about crates/lazy-policy-core.  All
-- but one are a case split on the policy, the reason or the state followed by the unfolding of the
-- Rust functions, which are tables; `layer_window` has a loop, proved in
-- `layer_window_loop_looks_at_every_pull`.
-- Why it is needed: Theorems.lean ties each claim to its proof.
-- Read before this file: Spec.lean.
-- Notation: `cases x` splits `x` into its constructors (the variants of the Rust enum);
-- `simp [f, WP.spec_ok]` unfolds the Rust function `f` and the meaning of `⦃ r => P r ⦄`;
-- `step as ⟨ x, hx ⟩` runs one line of a Rust function and names its result `x` and what is known
-- of it `hx`; `loop.spec_decr_nat` proves that a loop returns because a number goes down at each
-- turn while a fact (the invariant) is kept by each turn; `↑i` and `i.val` are the number a machine
-- integer holds; `l.drop n` is the list `l` without its first `n` elements.
import LazyPolicyCore.Spec
open Aeneas Aeneas.Std Result velarx_lazy_policy_core
namespace LazyPolicyCore

/-- Proof of `OnDemandFetchesOnlyAMiss`: the six reasons, one by one. -/
theorem on_demand_fetches_only_a_miss : OnDemandFetchesOnlyAMiss := by
  intro reason
  cases reason <;> simp [may_fetch, WP.spec_ok]

/-- Proof of `ProgressiveFetchesForEveryReason`. -/
theorem progressive_fetches_for_every_reason : ProgressiveFetchesForEveryReason := by
  intro reason
  cases reason <;> simp [may_fetch, WP.spec_ok]

/-- Proof of `LazyPoliciesAreAllButFull`. -/
theorem lazy_policies_are_all_but_full : LazyPoliciesAreAllButFull := by
  intro policy
  cases policy <;> simp [is_lazy, WP.spec_ok]

/-- Proof of `NoFetchWithoutALazyPolicy`: the 18 pairs of a policy and a reason. -/
theorem no_fetch_without_a_lazy_policy : NoFetchWithoutALazyPolicy := by
  intro policy reason
  cases policy <;> cases reason <;> simp [may_fetch, is_lazy, WP.spec_ok]

/-- Proof of `AMissIsServedUnderEveryLazyPolicy`. -/
theorem a_miss_is_served_under_every_lazy_policy : AMissIsServedUnderEveryLazyPolicy := by
  intro policy
  cases policy <;> simp [may_fetch, is_lazy, WP.spec_ok]

/-- Proof of `TheStatesACompleterTakes`: the seven states. -/
theorem the_states_a_completer_takes : TheStatesACompleterTakes := by
  intro state
  cases state <;> simp [is_open, WP.spec_ok]

/-- Proof of `NoCompleterTakesAnOnDemandPull`: the seven states. -/
theorem no_completer_takes_an_on_demand_pull : NoCompleterTakesAnOnDemandPull := by
  intro state
  cases state <;> simp [is_open, pull_policy, WP.spec_ok]

/-- Proof of `ANewPullIsOpenUnlessOnDemand`. -/
theorem a_new_pull_is_open_unless_on_demand : ANewPullIsOpenUnlessOnDemand := by
  intro policy
  cases policy <;> simp [initial_state, is_open, Open.asState, WP.spec_ok]

/-- Proof of `ANewPullKeepsItsPolicy`. -/
theorem a_new_pull_keeps_its_policy : ANewPullKeepsItsPolicy := by
  intro policy
  cases policy <;> simp [initial_state, pull_policy, Open.asState, WP.spec_ok]

/-- Proof of `AJoinNeverChangesAPullInProgress`: the four states, `join` answers `none` for each. -/
theorem a_join_never_changes_a_pull_in_progress : AJoinNeverChangesAPullInProgress := by
  intro there policy in_progress
  rcases in_progress with h | h | h | h <;> subst h <;> simp [join, WP.spec_ok]

/-- Proof of `AJoinOpensAPullThatWaitsForCredentials`. -/
theorem a_join_opens_a_pull_that_waits_for_credentials : AJoinOpensAPullThatWaitsForCredentials := by
  intro policy
  simp [join, WP.spec_ok]

/-- Proof of `AJoinStartsOverWhatStopped`: failed and cancelled, for each policy. -/
theorem a_join_starts_over_what_stopped : AJoinStartsOverWhatStopped := by
  intro stopped policy gone
  rcases gone with h | h <;> subst h <;> cases policy <;> simp [join, initial_state, WP.spec_ok]

/-- Proof of `TheWholeImageIsAskedFor`: the seven states. -/
theorem the_whole_image_is_asked_for : TheWholeImageIsAskedFor := by
  intro state
  cases state <;> simp [whole_asked, is_open, WP.spec_ok]

/-- Proof of `ARunWithoutLazyCompletesFirst`. -/
theorem a_run_without_lazy_completes_first : ARunWithoutLazyCompletesFirst := by
  intro requested
  cases requested <;> simp [run_on, is_lazy, WP.spec_ok]

/-- Proof of `TheNoteOfAnotherPolicy`: the nine pairs. -/
theorem the_note_of_another_policy : TheNoteOfAnotherPolicy := by
  intro pull requested
  cases pull <;> cases requested <;> simp [run_differs, WP.spec_ok]

/-- Proof of `TheProgramIsFetchedAheadOnlyOfAPullThatIsNotOnDemand`: the seven states. -/
theorem the_program_is_fetched_ahead_only_of_a_pull_that_is_not_on_demand :
    TheProgramIsFetchedAheadOnlyOfAPullThatIsNotOnDemand := by
  intro state
  cases state <;> simp [pull_policy, may_fetch, WP.spec_ok]

/-- Proof of `AnOnDemandPullGivesNoWindow`. -/
theorem an_on_demand_pull_gives_no_window : AnOnDemandPullGivesNoWindow := by
  intro kept
  simp [window_after, may_fetch, WP.spec_ok]

/-- Proof of `AProgressivePullGivesTheWindow`. -/
theorem a_progressive_pull_gives_the_window : AProgressivePullGivesTheWindow := by
  intro kept
  simp [window_after, may_fetch, WP.spec_ok]

/-- `window_with seen pull` answers `true` exactly when the window was seen before or this pull is
not on-demand (an unreadable one is not): the one line of `layer_window`'s loop. -/
theorem window_with_is_or (seen : Bool) (pull : Option State) :
    window_with seen pull ⦃ w => w = true ↔ (seen = true ∨ ¬ pull = some State.OnDemand) ⦄ := by
  cases seen <;> rcases pull with _ | pull <;> try cases pull
  all_goals simp [window_with, known_policy, pull_policy, may_fetch, WP.spec_ok]

/-- The loop of `layer_window`: from the place `i`, with `window` the answer so far, it ends with
a window exactly when some pull of the whole list is not on-demand.  What the loop keeps true is
that `window`, or a pull from the place `i` on, gives that answer ("so far"). -/
theorem layer_window_loop_looks_at_every_pull (pulls : Slice (Option State)) (window : Bool)
    (i : Std.Usize) (inside : i.val ≤ pulls.length)
    (so_far : (window = true ∨ ∃ pull ∈ pulls.val.drop i.val, ¬ pull = some State.OnDemand) ↔
      ∃ pull ∈ pulls.val, ¬ pull = some State.OnDemand) :
    layer_window_loop pulls window i ⦃ r => r = true ↔ ∃ pull ∈ pulls.val, ¬ pull = some State.OnDemand ⦄ := by
  unfold layer_window_loop
  apply loop.spec_decr_nat (fun (q : Bool × Std.Usize) => pulls.length - q.2.val)
    (fun (q : Bool × Std.Usize) => q.2.val ≤ pulls.length ∧
      ((q.1 = true ∨ ∃ pull ∈ pulls.val.drop q.2.val, ¬ pull = some State.OnDemand) ↔
        ∃ pull ∈ pulls.val, ¬ pull = some State.OnDemand))
  · rintro ⟨window, i⟩ ⟨inside, so_far⟩
    simp only at inside so_far ⊢
    unfold layer_window_loop.body
    by_cases below : i.val < pulls.length
    · have below' : i < Slice.len pulls := by scalar_tac
      simp only [below', ite_true]
      step as ⟨ pull, is_pull ⟩
      step with window_with_is_or as ⟨ seen, is_seen ⟩
      step as ⟨ next, is_next ⟩
      refine ⟨by scalar_tac, ?_, by scalar_tac⟩
      rw [← so_far, is_next]
      have here : pulls.val.drop i.val = pulls.val[i.val] :: pulls.val.drop (i.val + 1) := by
        exact List.drop_eq_getElem_cons below
      have pull_is : pull = pulls.val[i.val] := is_pull
      rw [here, is_seen, pull_is]
      simp
      tauto
    · have below' : ¬ i < Slice.len pulls := by scalar_tac
      simp only [below', ite_false]
      refine (WP.spec_ok _).mpr ?_
      have at_end : i.val = pulls.length := by scalar_tac
      rw [at_end] at so_far
      have none_left : pulls.val.drop pulls.length = [] := List.drop_of_length_le (by simp [Slice.length])
      rw [none_left] at so_far
      simpa using so_far
  · exact ⟨inside, so_far⟩

/-- Proof of `AnUnreadableStateIsProgressive`. -/
theorem an_unreadable_state_is_progressive : AnUnreadableStateIsProgressive := by
  refine ⟨by simp [known_policy, WP.spec_ok], ?_⟩
  intro state
  cases state <;> simp [known_policy, pull_policy, WP.spec_ok]

/-- Proof of `TheWindowOfALayer`: the loop starts at the place 0 with no window. -/
theorem the_window_of_a_layer : TheWindowOfALayer := by
  intro pulls
  unfold layer_window
  have looked := layer_window_loop_looks_at_every_pull pulls false 0#usize (by scalar_tac) (by simp)
  refine WP.spec_mono looked ?_
  intro r answers
  rw [Bool.eq_false_iff, ne_eq, answers]
  simp

end LazyPolicyCore
