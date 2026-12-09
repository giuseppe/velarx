-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the list of what is proved of crates/restart-core.  The statements are in
-- RestartCore/Spec.lean, the proofs in RestartCore/Claims.lean.
-- ../../run ends on this file: it fails unless every line `#proved T` below prints "proved: T".
--
-- Why it is needed: Lean checks a proof when it is read, but nothing says that a theorem is the
-- one of the statement or that no `sorry` or new axiom is behind it.  `#proved T`
-- (../../Proved.lean) prints the axioms `T` rests on and fails unless they are the three of Lean
-- and the library functions the crate has no model of (the run prints none for this crate).
--
-- Read before this file: RestartCore/Spec.lean.
import Proved
import RestartCore.Claims

example : RestartCore.TheRestartRule := RestartCore.the_restart_rule
example : RestartCore.AStopIsNeverFollowed := RestartCore.a_stop_is_never_followed
example : RestartCore.OnFailureStopsAtTheLimit := RestartCore.on_failure_stops_at_the_limit
example : RestartCore.TheDelay := RestartCore.the_delay
example : RestartCore.TheDelayDoesNotFall := RestartCore.the_delay_does_not_fall

#proved RestartCore.the_restart_rule
#proved RestartCore.a_stop_is_never_followed
#proved RestartCore.on_failure_stops_at_the_limit
#proved RestartCore.the_delay
#proved RestartCore.the_delay_does_not_fall
