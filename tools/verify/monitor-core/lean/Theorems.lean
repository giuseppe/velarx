-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the list of what is proved of crates/monitor-core.  The statements are in
-- MonitorCore/Spec.lean, the proofs in MonitorCore/Claims.lean.
-- ../../run ends on this file: it fails unless every line `#proved T` below prints "proved: T".
--
-- Why it is needed: Lean checks a proof when it is read, but nothing says that a theorem is the
-- one of the statement or that no `sorry` or new axiom is behind it.  `#proved T`
-- (../../Proved.lean) prints the axioms `T` rests on and fails unless they are the three of Lean
-- and the library functions the crate has no model of (the run prints none for this crate).
--
-- Read before this file: MonitorCore/Spec.lean.
import Proved
import MonitorCore.Claims

example : MonitorCore.TheHoldRule := MonitorCore.the_hold_rule
example : MonitorCore.TheReadRule := MonitorCore.the_read_rule
example : MonitorCore.AHeldOutputWaits := MonitorCore.a_held_output_waits
example : MonitorCore.TheDrainIsAlwaysRead := MonitorCore.the_drain_is_always_read
example : MonitorCore.TheDropRule := MonitorCore.the_drop_rule
example : MonitorCore.TheClientLimit := MonitorCore.the_client_limit
example : MonitorCore.NeverMoreClientsThanTheMaximum := MonitorCore.never_more_clients_than_the_maximum
example : MonitorCore.TheIdleRule := MonitorCore.the_idle_rule
example : MonitorCore.ActivityKeepsAConnection := MonitorCore.activity_keeps_a_connection
example : MonitorCore.TheExpiryRule := MonitorCore.the_expiry_rule
example : MonitorCore.TheTimeLeft := MonitorCore.the_time_left
example : MonitorCore.TheTimeLeftEndsAtTheLimit := MonitorCore.the_time_left_ends_at_the_limit
example : MonitorCore.TheSoonest := MonitorCore.the_soonest
example : MonitorCore.ThePollMs := MonitorCore.the_poll_ms
example : MonitorCore.ThePollTimeout := MonitorCore.the_poll_timeout
example : MonitorCore.NoDeadlineWaitsWithoutEnd := MonitorCore.no_deadline_waits_without_end
example : MonitorCore.ThePollTimeoutDoesNotFall := MonitorCore.the_poll_timeout_does_not_fall
example : MonitorCore.TheStateClientsAreTold := MonitorCore.the_state_clients_are_told
example : MonitorCore.TheBootRule := MonitorCore.the_boot_rule
example : MonitorCore.TheStopRule := MonitorCore.the_stop_rule
example : MonitorCore.TheKillRule := MonitorCore.the_kill_rule
example : MonitorCore.TheQuitRule := MonitorCore.the_quit_rule
example : MonitorCore.AStopOrAQuit := MonitorCore.a_stop_or_a_quit
example : MonitorCore.ThePauseRule := MonitorCore.the_pause_rule
example : MonitorCore.TheHealthCheckRule := MonitorCore.the_health_check_rule
example : MonitorCore.TheRemoveRefusal := MonitorCore.the_remove_refusal
example : MonitorCore.TheRemoveTable := MonitorCore.the_remove_table
example : MonitorCore.ARunningContainerNeedsForce := MonitorCore.a_running_container_needs_force
example : MonitorCore.TheExitCode := MonitorCore.the_exit_code

#proved MonitorCore.the_hold_rule
#proved MonitorCore.the_read_rule
#proved MonitorCore.a_held_output_waits
#proved MonitorCore.the_drain_is_always_read
#proved MonitorCore.the_drop_rule
#proved MonitorCore.the_client_limit
#proved MonitorCore.never_more_clients_than_the_maximum
#proved MonitorCore.the_idle_rule
#proved MonitorCore.activity_keeps_a_connection
#proved MonitorCore.the_expiry_rule
#proved MonitorCore.the_time_left
#proved MonitorCore.the_time_left_ends_at_the_limit
#proved MonitorCore.the_soonest
#proved MonitorCore.the_poll_ms
#proved MonitorCore.the_poll_timeout
#proved MonitorCore.no_deadline_waits_without_end
#proved MonitorCore.the_poll_timeout_does_not_fall
#proved MonitorCore.the_state_clients_are_told
#proved MonitorCore.the_boot_rule
#proved MonitorCore.the_stop_rule
#proved MonitorCore.the_kill_rule
#proved MonitorCore.the_quit_rule
#proved MonitorCore.a_stop_or_a_quit
#proved MonitorCore.the_pause_rule
#proved MonitorCore.the_health_check_rule
#proved MonitorCore.the_remove_refusal
#proved MonitorCore.the_remove_table
#proved MonitorCore.a_running_container_needs_force
#proved MonitorCore.the_exit_code
