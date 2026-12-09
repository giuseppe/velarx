-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the claims of Spec.lean: each function of crates/monitor-core
-- returns and answers as the rules say.
-- Why it is needed: Theorems.lean ties each claim to its proof.
-- Read before this file: Spec.lean.
-- Notation: `f x ⦃ r => P r ⦄` is "the Rust `f` returns on `x`, with no panic and no endless loop,
--    and its answer `r` satisfies `P`"; `scalar_tac` and `omega` prove a fact about numbers by
--    arithmetic; `x.val` is the number a machine integer is; `step` runs one call of the function
--    being proved through the lemma that says what it answers.
import Steps
import MonitorCore.Spec
open Aeneas Aeneas.Std Result velarx_monitor_core
namespace MonitorCore

/-- Close what is left, goal by goal, by arithmetic. -/
local macro "monitor_close" : tactic =>
  `(tactic| all_goals first | done | rfl | scalar_tac | omega | (simp_all <;> omega))

theorem the_hold_rule : TheHoldRule := by
  intro reader queued high_water
  unfold holds_output
  cases reader <;> simp [WP.spec_ok]

theorem the_read_rule : TheReadRule := by
  intro held init_exited
  unfold reads_output
  cases held <;> cases init_exited <;> simp [WP.spec_ok]

theorem a_held_output_waits : AHeldOutputWaits := by
  intro queued high_water h
  obtain ⟨x, hx, hr⟩ := spec_ok_eq (the_hold_rule true queued high_water)
  rw [hx, WP.spec_ok]
  have hx' : x = true := hr.mpr ⟨rfl, h⟩
  subst hx'
  unfold reads_output
  simp [WP.spec_ok]

theorem the_drain_is_always_read : TheDrainIsAlwaysRead := by
  intro held
  unfold reads_output
  simp [WP.spec_ok]

theorem the_drop_rule : TheDropRule := by
  intro queued max_queue
  unfold over_limit
  simp [WP.spec_ok]

theorem the_client_limit : TheClientLimit := by
  intro clients max_clients trusted
  unfold accepts_client
  cases trusted <;> simp [WP.spec_ok]

theorem never_more_clients_than_the_maximum : NeverMoreClientsThanTheMaximum := by
  intro clients max_clients trusted h
  obtain ⟨x, hx, hr⟩ := spec_ok_eq (the_client_limit clients max_clients trusted)
  rw [hx, WP.spec_ok]
  intro hx'
  have := (hr.mp hx').2
  omega

theorem the_idle_rule : TheIdleRule := by
  intro fresh stream replies closing waiting
  unfold idle_limited
  cases fresh <;> cases stream <;> cases replies <;> cases closing <;> cases waiting <;>
    simp [WP.spec_ok]

theorem activity_keeps_a_connection : ActivityKeepsAConnection := by
  intro fresh stream replies closing waiting h
  unfold idle_limited
  cases fresh <;> cases stream <;> cases replies <;> cases closing <;> cases waiting <;>
    simp_all [WP.spec_ok]

theorem the_expiry_rule : TheExpiryRule := by
  intro elapsed limit
  unfold expired
  simp [WP.spec_ok]
  monitor_close

theorem the_time_left : TheTimeLeft := by
  intro e l h
  unfold time_left
  split
  · rw [WP.spec_ok]
    have hz : (0#i64).val = 0 := by scalar_tac
    have hc : l.val ≤ e.val := by scalar_tac
    omega
  · step as ⟨ z, hz ⟩
    have hc : e.val < l.val := by scalar_tac
    omega

theorem the_time_left_ends_at_the_limit : TheTimeLeftEndsAtTheLimit := by
  intro e l h
  obtain ⟨d, hd, h1⟩ := spec_ok_eq (the_time_left e l h)
  obtain ⟨x, hx, h2⟩ := spec_ok_eq (the_expiry_rule e l)
  rw [hd, WP.spec_ok, hx, WP.spec_ok, h2]
  omega

theorem the_soonest : TheSoonest := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · unfold soonest; simp [WP.spec_ok]
  · intro x; unfold soonest; simp [WP.spec_ok]
  · intro y; unfold soonest; simp [WP.spec_ok]
  · intro x y
    simp only [soonest]
    split
    · rw [WP.spec_ok]
      exact ⟨x, rfl, by scalar_tac⟩
    · rw [WP.spec_ok]
      exact ⟨y, rfl, by scalar_tac⟩

@[step]
theorem poll_ms_answers (ms : Std.I64) :
    poll_ms ms ⦃ r => r.val = max 0 (min ms.val 2147483647) ⦄ := by
  unfold poll_ms
  split
  · simp [WP.spec_ok]
    monitor_close
  · split
    · simp [WP.spec_ok]
      monitor_close
    · simp [WP.spec_ok]
      monitor_close

theorem the_poll_ms : ThePollMs := fun ms => poll_ms_answers ms

theorem no_deadline_waits_without_end : NoDeadlineWaitsWithoutEnd := by
  unfold NoDeadlineWaitsWithoutEnd
  simp [poll_timeout, WP.spec_ok]

theorem the_poll_timeout : ThePollTimeout := by
  intro l
  simp only [poll_timeout]
  step as ⟨ m, hm ⟩
  split
  · rename_i h
    rw [WP.spec_ok]
    have hl : (2147483647#i64).val = 2147483647 := by scalar_tac
    have hmv : m.val = 2147483647 := by rw [h]; exact hl
    refine ⟨?_, ?_, ?_⟩ <;> omega
  · rename_i h
    step as ⟨ z, hz ⟩
    monitor_close

theorem the_poll_timeout_does_not_fall : ThePollTimeoutDoesNotFall := by
  intro a b hab
  obtain ⟨x, hx, h1, _, _⟩ := spec_ok_eq (the_poll_timeout a)
  obtain ⟨y, hy, h2, _, _⟩ := spec_ok_eq (the_poll_timeout b)
  rw [hx, WP.spec_ok, hy, WP.spec_ok]
  omega

theorem the_state_clients_are_told : TheStateClientsAreTold := by
  intro s rc re running paused stopping
  unfold run_state
  cases s <;> cases rc <;> cases re <;> cases running <;> cases paused <;> cases stopping <;>
    simp [WP.spec_ok]

theorem the_boot_rule : TheBootRule := by
  intro waiting is_create
  unfold boot_admits
  cases waiting <;> cases is_create <;> simp [WP.spec_ok]

theorem the_stop_rule : TheStopRule := by
  intro s
  unfold stop_admits
  cases s <;> simp [WP.spec_ok]

theorem the_kill_rule : TheKillRule := by
  intro has_init init_exited s
  unfold kill_admits
  cases has_init <;> cases init_exited <;> cases s <;> simp [WP.spec_ok]

theorem the_quit_rule : TheQuitRule := by
  intro s
  unfold quit_admits
  cases s <;> simp [WP.spec_ok]

theorem a_stop_or_a_quit : AStopOrAQuit := by
  intro s
  obtain ⟨a, ha, h1⟩ := spec_ok_eq (the_stop_rule s)
  obtain ⟨b, hb, h2⟩ := spec_ok_eq (the_quit_rule s)
  rw [ha, WP.spec_ok, hb, WP.spec_ok]
  cases a <;> cases b <;> simp_all

theorem the_pause_rule : ThePauseRule := by
  intro pause paused running
  unfold pause_admits
  cases pause <;> cases paused <;> cases running <;> simp [WP.spec_ok]

theorem the_health_check_rule : TheHealthCheckRule := by
  intro has_tracker s init_exited
  unfold health_check_admits
  cases has_tracker <;> cases s <;> cases init_exited <;> simp [WP.spec_ok]

theorem the_remove_refusal : TheRemoveRefusal := by
  intro s force
  unfold remove_verdict
  simp [WP.spec_ok]

theorem the_remove_table : TheRemoveTable := by
  intro force
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · unfold remove_verdict; simp [WP.spec_ok]
  · unfold remove_verdict; simp [WP.spec_ok]
  · unfold remove_verdict; simp [WP.spec_ok]
  · unfold remove_verdict; simp [WP.spec_ok]
  · intro s hs
    unfold remove_verdict
    rcases hs with h | h | h <;> subst h <;> cases force <;> simp [WP.spec_ok]

theorem a_running_container_needs_force : ARunningContainerNeedsForce := by
  intro plan_absent s force
  unfold remove_verdict
  cases plan_absent <;> cases force <;> cases s <;> simp [WP.spec_ok]

theorem the_exit_code : TheExitCode := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro timed_out status
    unfold exit_code
    simp [WP.spec_ok]
  · intro status
    unfold exit_code
    simp [WP.spec_ok]
  · intro c
    unfold exit_code
    simp [WP.spec_ok]
  · unfold exit_code
    simp [WP.spec_ok]

end MonitorCore
