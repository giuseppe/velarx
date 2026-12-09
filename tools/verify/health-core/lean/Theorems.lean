-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the list of what is proved of crates/health-core.  The statements are in
-- HealthCore/Spec.lean, the proofs in HealthCore/Claims.lean.
-- ../../run ends on this file: it fails unless every line `#proved T` below prints "proved: T".
--
-- Why it is needed: Lean checks a proof when it is read, but nothing says that a theorem is the
-- one of the statement or that no `sorry` or new axiom is behind it.  `#proved T`
-- (../../Proved.lean) prints the axioms `T` rests on and fails unless they are the three of Lean
-- and the library functions the crate has no model of (the run prints none for this crate).
--
-- Read before this file: HealthCore/Spec.lean.
import Proved
import HealthCore.Claims

example : HealthCore.TheCounting := HealthCore.the_counting
example : HealthCore.TheJudgement := HealthCore.the_judgement
example : HealthCore.APassHeals := HealthCore.a_pass_heals
example : HealthCore.TheStartPeriod := HealthCore.the_start_period
example : HealthCore.UnhealthyAtTheRetries := HealthCore.unhealthy_at_the_retries
example : HealthCore.TheFailuresAllowed := HealthCore.the_failures_allowed
example : HealthCore.TheStartupRule := HealthCore.the_startup_rule
example : HealthCore.NoRestartWithoutRetries := HealthCore.no_restart_without_retries
example : HealthCore.TheKeptResults := HealthCore.the_kept_results
example : HealthCore.TheExcess := HealthCore.the_excess
example : HealthCore.TheStaleRule := HealthCore.the_stale_rule
example : HealthCore.ARunIsNotStaleToItself := HealthCore.a_run_is_not_stale_to_itself
example : HealthCore.AnUnknownRunIsNeverStale := HealthCore.an_unknown_run_is_never_stale

#proved HealthCore.the_counting
#proved HealthCore.the_judgement
#proved HealthCore.a_pass_heals
#proved HealthCore.the_start_period
#proved HealthCore.unhealthy_at_the_retries
#proved HealthCore.the_failures_allowed
#proved HealthCore.the_startup_rule
#proved HealthCore.no_restart_without_retries
#proved HealthCore.the_kept_results
#proved HealthCore.the_excess
#proved HealthCore.the_stale_rule
#proved HealthCore.a_run_is_not_stale_to_itself
#proved HealthCore.an_unknown_run_is_never_stale
