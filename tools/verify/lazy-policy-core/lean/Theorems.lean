-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the list of what is proved of crates/lazy-policy-core.  The statements are
-- in LazyPolicyCore/Spec.lean, the proofs in LazyPolicyCore/Claims.lean.
-- ../../run ends on this file: it fails unless every line `#proved T` below prints "proved: T".
--
-- Why it is needed: Lean checks a proof when it is read, but nothing says that the theorem is the
-- one of the statement or that no `sorry` or new axiom is behind it.  `#proved T`
-- (../../Proved.lean) prints the axioms `T` rests on and fails unless they are the three of Lean
-- and the library functions the crate has no model of (the run prints none for this crate).
--
-- Read before this file: LazyPolicyCore/Spec.lean.
import Proved
import LazyPolicyCore.Claims

example : LazyPolicyCore.OnDemandFetchesOnlyAMiss := LazyPolicyCore.on_demand_fetches_only_a_miss

#proved LazyPolicyCore.on_demand_fetches_only_a_miss
#proved LazyPolicyCore.progressive_fetches_for_every_reason
#proved LazyPolicyCore.no_fetch_without_a_lazy_policy
#proved LazyPolicyCore.a_miss_is_served_under_every_lazy_policy
#proved LazyPolicyCore.lazy_policies_are_all_but_full
#proved LazyPolicyCore.the_states_a_completer_takes
#proved LazyPolicyCore.no_completer_takes_an_on_demand_pull
#proved LazyPolicyCore.a_new_pull_is_open_unless_on_demand
#proved LazyPolicyCore.a_new_pull_keeps_its_policy
#proved LazyPolicyCore.a_join_never_changes_a_pull_in_progress
#proved LazyPolicyCore.a_join_opens_a_pull_that_waits_for_credentials
#proved LazyPolicyCore.a_join_starts_over_what_stopped
#proved LazyPolicyCore.the_whole_image_is_asked_for
#proved LazyPolicyCore.a_run_without_lazy_completes_first
#proved LazyPolicyCore.the_note_of_another_policy
#proved LazyPolicyCore.the_program_is_fetched_ahead_only_of_a_pull_that_is_not_on_demand
#proved LazyPolicyCore.an_unreadable_state_is_progressive
#proved LazyPolicyCore.the_window_of_a_layer
#proved LazyPolicyCore.an_on_demand_pull_gives_no_window
#proved LazyPolicyCore.a_progressive_pull_gives_the_window
