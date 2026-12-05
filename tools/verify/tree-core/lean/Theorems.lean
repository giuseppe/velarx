-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the list of what is proved of crates/tree-core.  The statements are in
-- TreeCore/Spec.lean, the proofs in TreeCore/Claims.lean (which rests on TreeCore/Preserve.lean,
-- Inv.lean and Plan.lean).
-- ../../run ends on this file: it fails unless every line `#proved T` below prints "proved: T".
--
-- Why it is needed: Lean checks a proof when it is read, but nothing says that the theorem is the
-- one of the statement or that no `sorry` or new axiom is behind it.  `#proved T`
-- (../../Proved.lean) prints the axioms `T` rests on and fails unless they are the three of Lean
-- and the library functions the crate has no model of (the run prints none for this crate).
--
-- Read before this file: TreeCore/Spec.lean.
import Proved
import TreeCore.Claims
example : TreeCore.ThePlanOfAProcess := TreeCore.the_plan_of_a_process
example : TreeCore.TheNeedToWrite := TreeCore.the_need_to_write
example : TreeCore.TheWriteOfAPlan := TreeCore.the_write_of_a_plan
example : TreeCore.TheRecordOfAProcess := TreeCore.the_record_of_a_process
example : TreeCore.TheLockIsHeldFromBeginToCommit := TreeCore.the_lock_is_held_from_begin_to_commit
example : TreeCore.TheLockIsAskedOnlyToRecord := TreeCore.the_lock_is_asked_only_to_record
example : TreeCore.ABlockedPlanIsRefusedAtOnce := TreeCore.a_blocked_plan_is_refused_at_once
example : TreeCore.TheWriteLockIsExclusive := TreeCore.the_write_lock_is_exclusive
example : TreeCore.TheDatabaseIsWrittenOnlyUnderTheLock := TreeCore.the_database_is_written_only_under_the_lock
example : TreeCore.NoDeadlock := TreeCore.no_deadlock
example : TreeCore.AtMostOnePairHasHolders := TreeCore.at_most_one_pair_has_holders
example : TreeCore.AHolderIsNeverWithoutAPairToJoin := TreeCore.a_holder_is_never_without_a_pair_to_join
example : TreeCore.ThePairIsReplacedOnlyWhereNoHolderLives := TreeCore.the_pair_is_replaced_only_where_no_holder_lives
example : TreeCore.WhenNobodyDiesOnePairIsMade := TreeCore.when_nobody_dies_one_pair_is_made
example : TreeCore.ANamespaceIsRecordedOrJoinedOnlyWhenMade := TreeCore.a_namespace_is_recorded_or_joined_only_when_made
example : TreeCore.AJoinTakesTheNamespaceItOpened := TreeCore.a_join_takes_the_namespace_it_opened
example : TreeCore.ALookOpensOnlyTheNamespaceOfALiveHolder := TreeCore.a_look_opens_only_the_namespace_of_a_live_holder

#proved TreeCore.the_plan_of_a_process
#proved TreeCore.the_need_to_write
#proved TreeCore.the_write_of_a_plan
#proved TreeCore.the_record_of_a_process
#proved TreeCore.the_lock_is_held_from_begin_to_commit
#proved TreeCore.the_lock_is_asked_only_to_record
#proved TreeCore.a_blocked_plan_is_refused_at_once
#proved TreeCore.the_write_lock_is_exclusive
#proved TreeCore.the_database_is_written_only_under_the_lock
#proved TreeCore.no_deadlock
#proved TreeCore.at_most_one_pair_has_holders
#proved TreeCore.a_holder_is_never_without_a_pair_to_join
#proved TreeCore.the_pair_is_replaced_only_where_no_holder_lives
#proved TreeCore.when_nobody_dies_one_pair_is_made
#proved TreeCore.a_namespace_is_recorded_or_joined_only_when_made
#proved TreeCore.a_join_takes_the_namespace_it_opened
#proved TreeCore.a_look_opens_only_the_namespace_of_a_live_holder
