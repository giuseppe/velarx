-- SPDX-License-Identifier: Apache-2.0
import Proved
import StageCore.Claims
example : StageCore.TheCaseRule := StageCore.the_case_rule
example : StageCore.TheNumberRule := StageCore.the_number_rule
example : StageCore.TheNameRule := StageCore.the_name_rule
example : StageCore.TheDependencies := StageCore.the_dependencies
example : StageCore.TheStagesUpToTheTarget := StageCore.the_stages_up_to_the_target
example : StageCore.TheStagesTheTargetUses := StageCore.the_stages_the_target_uses
example : StageCore.TheNeededAreClosed := StageCore.the_needed_are_closed
example : StageCore.TheNewSchedule := StageCore.the_new_schedule
example : StageCore.TheRunningCount := StageCore.the_running_count
example : StageCore.TheNextStart := StageCore.the_next_start
example : StageCore.NothingStartsAfterAFailure := StageCore.nothing_starts_after_a_failure
example : StageCore.TheMoves := StageCore.the_moves
example : StageCore.TheSpeaker := StageCore.the_speaker
example : StageCore.TheNextFlush := StageCore.the_next_flush
example : StageCore.AtMostJobsRun := StageCore.at_most_jobs_run
example : StageCore.OnlyNeededStagesStart := StageCore.only_needed_stages_start
example : StageCore.DependenciesComeFirst := StageCore.dependencies_come_first
example : StageCore.TheFlushOrder := StageCore.the_flush_order
example : StageCore.NoDeadlock := StageCore.no_deadlock
example : StageCore.AllIsFlushed := StageCore.all_is_flushed
#proved StageCore.the_case_rule
#proved StageCore.the_number_rule
#proved StageCore.the_name_rule
#proved StageCore.the_dependencies
#proved StageCore.the_stages_up_to_the_target
#proved StageCore.the_stages_the_target_uses
#proved StageCore.the_needed_are_closed
#proved StageCore.the_new_schedule
#proved StageCore.the_running_count
#proved StageCore.the_next_start
#proved StageCore.nothing_starts_after_a_failure
#proved StageCore.the_moves
#proved StageCore.the_speaker
#proved StageCore.the_next_flush
#proved StageCore.at_most_jobs_run
#proved StageCore.only_needed_stages_start
#proved StageCore.dependencies_come_first
#proved StageCore.the_flush_order
#proved StageCore.no_deadlock
#proved StageCore.all_is_flushed
