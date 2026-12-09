-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of crates/restart-core, the restart decisions of the
-- monitor: whether the exit of a container is followed by a restart, and the wait before it, in
-- words and in statements, with no proof.  This file is what a reviewer reads; Lean checks the
-- rest (the proofs are in Claims.lean).
--
-- Why it is needed: the monitor restarts a container by itself, whether the daemon runs or not.
-- A restart after a stop the user asked for, an `on-failure:3` that restarts a fourth time, or a
-- wait that shrinks as the failures pile up are the faults that make a container impossible to
-- stop or a host busy for ever.  The tests of the crate look at a few cases; each claim below is
-- for EVERY input.
--
-- Read before this file: `should_restart` and `delay_ms` of crates/restart-core/src/lib.rs.
--
-- Index.
--
--   Claimed (for every input; the function returns, and):
--     TheRestartRule        `should_restart`: a restart exactly when no stop was asked and either
--                           a health check asked for one or the policy says so (always and
--                           unless-stopped: yes; no: no; on-failure: a status other than 0 and
--                           fewer restarts than the limit, where a limit of 0 is no limit)
--     AStopIsNeverFollowed  after a stop on purpose there is no restart, whatever the policy, the
--                           health check and the count
--     OnFailureStopsAtTheLimit  with a limit above 0, on-failure restarts no more once the
--                           restarts made reach it (the limit does not block a restart a health
--                           check asked for; such a restart still counts toward it, in the shell)
--     TheDelay              `delay_ms`: 100 * 2^n milliseconds for n below 6, else 5000, so
--                           always between 100 and 5000 (no shift out of range, no wrap)
--     TheDelayDoesNotFall   the wait of a later restart is not shorter than that of an earlier one
--
--   Trusted (not checked here): Charon and Aeneas (the versions in ../../pins) and the models
--   Aeneas has of the library; Lean itself.
--
--   Not claimed:
--   - that the shell (crates/runtime/src/monitor/restart.rs) maps its policy, the status of the exit
--     and the counts to these arguments, and counts the restarts and the runs that last long enough
--     to start the wait again (`Restarts`);
--   - that the monitor or the daemon asks the shell after every exit.
--
-- Notation (the logic symbols and `f x ⦃ r => P r ⦄` are in tools/verify/README.md), here the rest:
--   `x.val` is the number a machine integer holds.
import Proved
import Extracted.Funs
open Aeneas Aeneas.Std Result velarx_restart_core
namespace RestartCore

/-- **The restart rule.**  `should_restart policy max_retries code stop health restarts` returns,
and answers yes exactly when `stop` is false and either `health` is true or the policy allows it:
`Always` and `UnlessStopped` always, `No` never, `OnFailure` when `code ≠ 0` and either
`max_retries = 0` or `restarts < max_retries`.

NOT said: how the shell fills the arguments. -/
def TheRestartRule : Prop :=
  ∀ (policy : Policy) (max_retries : Std.U32) (code : Std.I32) (stop health : Bool)
    (restarts : Std.U32),
    should_restart policy max_retries code stop health restarts ⦃ r =>
      (r = true ↔ stop = false ∧ (health = true ∨
        match policy with
        | Policy.No => False
        | Policy.OnFailure =>
            code.val ≠ 0 ∧ (max_retries.val = 0 ∨ restarts.val < max_retries.val)
        | Policy.Always => True
        | Policy.UnlessStopped => True)) ⦄

/-- **A stop on purpose is final.**  Whatever the policy, the limit, the status, the health check
and the restarts made, `should_restart` with `stop = true` returns false. -/
def AStopIsNeverFollowed : Prop :=
  ∀ (policy : Policy) (max_retries : Std.U32) (code : Std.I32) (health : Bool)
    (restarts : Std.U32),
    should_restart policy max_retries code true health restarts ⦃ r => r = false ⦄

/-- **On-failure has a limit.**  With a limit above 0 and as many restarts made as the limit,
`OnFailure` does not restart (when no health check asked for it).

NOT said: that a health restart is limited (it is not), or that the shell counts the restarts: it
counts every restart, a health one too, toward the limit. -/
def OnFailureStopsAtTheLimit : Prop :=
  ∀ (max_retries : Std.U32) (code : Std.I32) (stop : Bool) (restarts : Std.U32),
    0 < max_retries.val → max_retries.val ≤ restarts.val →
    should_restart Policy.OnFailure max_retries code stop false restarts ⦃ r => r = false ⦄

/-- **The wait.**  `delay_ms n` returns, is `100 * 2^n` for `n < 6` and 5000 from 6 on, so it is
never below 100 or above 5000. -/
def TheDelay : Prop :=
  ∀ (n : Std.U32),
    delay_ms n ⦃ r =>
      100 ≤ r.val ∧ r.val ≤ 5000 ∧
      (n.val < 6 → r.val = 100 * 2 ^ n.val) ∧ (6 ≤ n.val → r.val = 5000) ⦄

/-- **The wait does not fall.**  For `a ≤ b`, `delay_ms a` is at most `delay_ms b`. -/
def TheDelayDoesNotFall : Prop :=
  ∀ (a b : Std.U32), a.val ≤ b.val →
    delay_ms a ⦃ x => delay_ms b ⦃ y => x.val ≤ y.val ⦄ ⦄

end RestartCore
