-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of crates/health-core, the decisions of the monitor on the
-- results of health checks and of the database on the exit of a container, in words and in
-- statements, with no proof.  This file is what a reviewer reads; Lean checks the rest (the proofs
-- are in Claims.lean).
--
-- Why it is needed: a container that is called healthy when its checks fail, or unhealthy before
-- its start period is over, is restarted or killed for nothing (`--health-on-failure`); and an
-- exit of an old run that stops the new run of the same container is a service that dies after
-- every restart.  The tests of the crate look at a few cases; each claim below is for EVERY input.
--
-- Read before this file: the functions of crates/health-core/src/lib.rs.
--
-- Index.
--
--   Claimed (for every input; the function returns, and):
--     TheCounting           `counts`: a failure counts in the streak exactly when the container
--                           is healthy or the failure did not end in the start period
--     TheJudgement          `judge`: a pass makes it healthy with a streak of 0; a failure that
--                           counts adds 1 to the streak (it stops at the largest number), one that
--                           does not leaves it; the container is unhealthy once the streak
--                           reaches the failures allowed, and else the status does not change
--     APassHeals            `judge`: a pass makes the container healthy and the streak 0, whatever
--                           it was
--     TheStartPeriod        `judge`: a failure in the start period does not count unless the
--                           container is healthy already (then it does)
--     UnhealthyAtTheRetries `judge`: from a container not unhealthy, a failure makes it unhealthy
--                           exactly when the streak it ends at is as long as the failures allowed
--     TheFailuresAllowed    `failures_allowed`: the retries, but at least 1
--     TheStartupRule        `startup`: the startup check passes exactly when the passes reach the
--                           ones needed (0 is 1), else restarts the container exactly when there
--                           are retries (not 0) and the failures reach them, else goes on with the
--                           counts one more; when it is over the counts are 0
--     NoRestartWithoutRetries  `startup`: with no retries the startup check never restarts
--     TheKeptResults        `kept_results`: the log keeps the count that is asked, 10000 for no
--                           limit (0) and for more than 10000; never 0, never more than 10000
--     TheExcess             `excess_results`: what is left after the drop is the kept count or
--                           the whole log, whichever is less (the newest results stay)
--     TheStaleRule          `exit_is_stale`: an exit is stale exactly when the run it ends and the
--                           run of the database are both known and the first started earlier
--     ARunIsNotStaleToItself  `exit_is_stale`: an exit of a run that started as late as the
--                           database says, or later, is never stale
--     AnUnknownRunIsNeverStale  `exit_is_stale`: with the start of either run unknown, the exit
--                           is not stale
--
--   Trusted (not checked here): Charon and Aeneas (the versions in ../../pins) and the models
--   Aeneas has of the library; Lean itself.
--
--   Not claimed:
--   - that the shells give the right arguments: the status, the streak and the clock of the
--     tracker (crates/wire/src/monitor/health.rs: a time before the epoch is the epoch, a streak
--     beyond i64 is the largest i64, an exit status of 0 is a pass) and the times of the database
--     (crates/db/src/containers.rs: chrono reads them, a text it cannot read is "unknown", and so
--     is a time outside the years 1677 to 2262);
--   - what the monitor does with the answer (`--health-on-failure`, the restart of a run whose
--     startup check failed too often), and that a check that ends as the container stops is
--     reported with `record_stopped` and not as a failure;
--   - that a stale exit is recorded by nobody else (the shell ignores it; the running state of the
--     container stays), and that an exit that says no start time is the exit of the current run
--     (it is taken as one, the only fact it lacks);
--   - the cut of the output of a result (characters, not bytes) and the timing of the checks.
--
-- Notation (the logic symbols and `f x ⦃ r => P r ⦄` are in tools/verify/README.md), here the rest:
--   `x.val` is the number a machine integer holds; `min a b` and `max a b` the smaller and the
--   greater; `Std.U64.max` the greatest `u64` (and `Std.U32.max`); `some x` and `none` are Rust's
--   `Some(x)` and `None`; `r.status`, `r.streak` the fields of a result.
import Proved
import Extracted.Funs
open Aeneas Aeneas.Std Result velarx_health_core
namespace HealthCore

/-- The failures that make a container unhealthy for a check with `retries`: the retries, but at
least one. -/
def Allowed (retries : Nat) : Nat := max retries 1

/-- A time `end_` is in the start period of length `period` of a container that started at
`started` (as numbers: a period of 0 is no period, and the period ends at `started + period`). -/
def InStartPeriod (period started end_ : Nat) : Prop := 0 < period ∧ end_ < started + period

/-- A failure that ended at `end_` counts in the streak: the container is healthy, or the failure
was not in the start period. -/
def CountsFor (status : Status) (period started end_ : Nat) : Prop :=
  status = Status.Healthy ∨ ¬ InStartPeriod period started end_

/-- **`counts`.**  The answer is yes exactly when `CountsFor`. -/
def TheCounting : Prop :=
  ∀ (status : Status) (rules : Rules) (end_ : Std.U64),
    counts status rules end_ ⦃ r =>
      (r = true ↔ CountsFor status rules.start_period_ns.val rules.started_ns.val end_.val) ⦄

/-- **The judgement of a result.**  For a pass: healthy, streak 0.  For a failure: the new streak
is the old plus one (up to the greatest `u64`) if the failure counts and the old one if not; at
least the failures allowed makes the container unhealthy; below them the status is the old one.

NOT said: what the monitor does when the container becomes unhealthy. -/
def TheJudgement : Prop :=
  ∀ (state : State) (rules : Rules) (ok : Bool) (end_ : Std.U64),
    judge state rules ok end_ ⦃ r =>
      (ok = true → r.status = Status.Healthy ∧ r.streak.val = 0) ∧
      (ok = false →
        (CountsFor state.status rules.start_period_ns.val rules.started_ns.val end_.val →
          r.streak.val = min (state.streak.val + 1) Std.U64.max) ∧
        (¬ CountsFor state.status rules.start_period_ns.val rules.started_ns.val end_.val →
          r.streak.val = state.streak.val) ∧
        (Allowed rules.retries.val ≤ r.streak.val → r.status = Status.Unhealthy) ∧
        (r.streak.val < Allowed rules.retries.val → r.status = state.status)) ⦄

/-- **A pass heals.**  Whatever the status, the streak and the rules, a pass makes the container
healthy and the streak 0. -/
def APassHeals : Prop :=
  ∀ (state : State) (rules : Rules) (end_ : Std.U64),
    judge state rules true end_ ⦃ r => r.status = Status.Healthy ∧ r.streak.val = 0 ⦄

/-- **The start period.**  A failure that ended inside the start period leaves the streak as it was
when the container is not healthy, and counts (one more) when it is. -/
def TheStartPeriod : Prop :=
  ∀ (state : State) (rules : Rules) (end_ : Std.U64),
    InStartPeriod rules.start_period_ns.val rules.started_ns.val end_.val →
      (state.status ≠ Status.Healthy →
        judge state rules false end_ ⦃ r => r.streak.val = state.streak.val ⦄) ∧
      (state.status = Status.Healthy →
        judge state rules false end_ ⦃ r =>
          r.streak.val = min (state.streak.val + 1) Std.U64.max ⦄)

/-- **Unhealthy at the retries.**  From a status that is not unhealthy, a failure makes the
container unhealthy exactly when the streak it ends at reaches the failures allowed. -/
def UnhealthyAtTheRetries : Prop :=
  ∀ (state : State) (rules : Rules) (end_ : Std.U64), state.status ≠ Status.Unhealthy →
    judge state rules false end_ ⦃ r =>
      (r.status = Status.Unhealthy ↔ Allowed rules.retries.val ≤ r.streak.val) ⦄

/-- **`failures_allowed`** is the retries, but at least 1. -/
def TheFailuresAllowed : Prop :=
  ∀ (retries : Std.U32), failures_allowed retries ⦃ r => r.val = Allowed retries.val ⦄

/-- **The startup check.**  Let `ok'` and `failed'` be the passes and failures with this result
(one more of the kind of the result, up to the greatest `u32`).  The check passes when `ok'`
reaches the passes needed (`successes`, but at least 1) and its counts are then 0.  Else it
restarts the container when there are retries and `failed'` reaches them; the counts are 0, the
check begins again.  Else it goes on with `ok'` and `failed'`. -/
def TheStartupRule : Prop :=
  ∀ (ok failed successes retries : Std.U32) (passed : Bool),
    startup ok failed successes retries passed ⦃ r =>
      let ok' := min (ok.val + passed.toNat) Std.U32.max
      let failed' := min (failed.val + (!passed).toNat) Std.U32.max
      (max successes.val 1 ≤ ok' →
        r.next = Next.Passed ∧ r.passes.val = 0 ∧ r.failures.val = 0) ∧
      (ok' < max successes.val 1 → 0 < retries.val → retries.val ≤ failed' →
        r.next = Next.Restart ∧ r.passes.val = 0 ∧ r.failures.val = 0) ∧
      (ok' < max successes.val 1 → (retries.val = 0 ∨ failed' < retries.val) →
        r.next = Next.Again ∧ r.passes.val = ok' ∧ r.failures.val = failed') ⦄

/-- **No retries, no restart.**  With `retries = 0` the startup check never restarts the
container, whatever the counts. -/
def NoRestartWithoutRetries : Prop :=
  ∀ (ok failed successes : Std.U32) (passed : Bool),
    startup ok failed successes 0#u32 passed ⦃ r => r.next ≠ Next.Restart ⦄

/-- **The log.**  `kept_results` answers the count that is asked when it is above 0 and at most
10000, and 10000 else, so between 1 and 10000. -/
def TheKeptResults : Prop :=
  ∀ (asked : Std.U32),
    kept_results asked ⦃ r =>
      1 ≤ r.val ∧ r.val ≤ 10000 ∧
      (asked.val = 0 → r.val = 10000) ∧
      (0 < asked.val → r.val = min asked.val 10000) ⦄

/-- **What is dropped.**  After `excess_results len kept` of the oldest results are dropped from a
log of `len`, `min len kept` are left. -/
def TheExcess : Prop :=
  ∀ (len kept : Std.Usize),
    excess_results len kept ⦃ r => len.val - r.val = min len.val kept.val ∧ r.val ≤ len.val ⦄

/-- **A stale exit.**  `exit_is_stale` is true exactly when both starts are known and the exit's
run started before the run of the database. -/
def TheStaleRule : Prop :=
  ∀ (exit_run current_run : Option Std.I64),
    exit_is_stale exit_run current_run ⦃ r =>
      (r = true ↔ ∃ e c, exit_run = some e ∧ current_run = some c ∧ e.val < c.val) ⦄

/-- **A run is not stale to itself.**  An exit whose run started as late as the database's, or
later, is not stale. -/
def ARunIsNotStaleToItself : Prop :=
  ∀ (e c : Std.I64), c.val ≤ e.val →
    exit_is_stale (some e) (some c) ⦃ r => r = false ⦄

/-- **An unknown start is never stale.**  If the exit does not say when its run started, or the
database does not, the exit is not stale. -/
def AnUnknownRunIsNeverStale : Prop :=
  ∀ (exit_run current_run : Option Std.I64), (exit_run = none ∨ current_run = none) →
    exit_is_stale exit_run current_run ⦃ r => r = false ⦄

end HealthCore
