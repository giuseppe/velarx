-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the serve loop of a service as a small machine, step by step.
--
-- Why it is needed: whether the loop can leave while something still needs the service
-- depends on the ORDER of what the loop reads and what other tasks change, and on the
-- exact rules of tokio's `Notify`.  The machine writes both down, so that Spec.lean can
-- say what holds for every order.
--
-- It follows `serve_loop_refusing`, `Activity::keep`, `Keep::drop`, `Busy::drop` and
-- `IdleExit::deadline` of crates/content/src/activation.rs.  The model is not the code:
-- that it is the same is an assumption (see Spec.lean).
--
-- Read before this file: the doc comments of `Activity`, `Keep` and `IdleExit` in the code.
-- Notation: `{ s with f := v }` is the state `s` with the field `f` changed to `v`;
-- `s.kept` is the field `kept` of `s`; `a ∧ b` "and"; `a ∨ b` "or"; `¬ a` "not a";
-- `Option Nat` is "a number, or `none`".
namespace ActivationModel

/-- How a service is set up (`IdleExit`): `last` and `after`.  The start of the loop is
time 0. -/
structure Cfg where
  last : Bool
  after : Nat

/-- Where the loop is.  A pass of the `select!` is three polls in this order (`biased`):
the accepting, then `ended.notified()`, then the sleep until the deadline `d` that the loop
computed before the pass.  `sleep d` is "the poll of `ended` found no permit"; `check` is
the sleep branch after the sleep ended, about to compute the deadline again. -/
inductive Stage where
  | compute
  | pass (d : Option Nat)
  | ended (d : Option Nat)
  | sleep (d : Option Nat)
  | check
  | exited

/-- Everything the loop and the other tasks share.  `active` is the connections served
(`Activity::active`), `kept` the `Keep`s alive, `finishing` the `Keep`s that wrote `last` in their drop and
did not lower `kept` yet, `permit` the one permit of `Activity::ended`,
`served` the flag of the same name, `last` the time of `Activity::last`, `queued` the
connections waiting to be accepted.  `late` is not in the code: it says that a `Keep` was
taken after the loop decided to break (it is what the claims count). -/
structure S where
  stage : Stage
  active : Nat
  kept : Nat
  finishing : Nat
  queued : Nat
  now : Nat
  last : Nat
  permit : Bool
  served : Bool
  late : Bool

/-- The state when the loop starts. -/
def init : S :=
  { stage := .compute, active := 0, kept := 0, finishing := 0, queued := 0, now := 0,
    last := 0, permit := false, served := false, late := false }

/-- `IdleExit::deadline`, with `idle_since` inside: nothing is served if no connection is
and no `Keep` is alive; a `last` service that served nothing yet waits `after` from the
start whatever is kept; a `last` one leaves when idle; any other `after` after the idle. -/
def deadline (cfg : Cfg) (s : S) : Option Nat :=
  let idle : Option Nat := if s.active = 0 ∧ s.kept = 0 then some s.last else none
  if cfg.last ∧ s.served = false then some cfg.after
  else if cfg.last then idle
  else idle.map (· + cfg.after)

/-- The window of the loop in which a new `Keep` is not seen by it: after the last
computation of the deadline, which decided to break (the gap to the break has no await, so
the model does not tell it from after the break). -/
def Stage.window : Stage → Bool
  | .exited => true
  | _ => false

/-- One step: the loop's own (`compute` .. `wake`) and the other tasks'
(`arrive` .. `tick`).  Each is one thing the code does without being interrupted. -/
inductive Step (cfg : Cfg) : S → S → Prop where
  /-- `let deadline = ...` at the top of the loop. -/
  | compute (s) : s.stage = .compute →
      Step cfg s { s with stage := .pass (deadline cfg s) }
  /-- The poll of `connections.accept()`: a waiting connection is taken (`Busy::new`
  counts it, `served` is set) and the loop starts again. -/
  | accept (s d) : s.stage = .pass d → 0 < s.queued →
      Step cfg s { s with stage := .compute, queued := s.queued - 1,
                          active := s.active + 1, served := true }
  /-- The poll of `connections.accept()` finds none waiting. -/
  | noneWaiting (s d) : s.stage = .pass d → s.queued = 0 →
      Step cfg s { s with stage := .ended d }
  /-- `ended.notified()` finds the stored permit: it takes it, the loop starts again. -/
  | takePermit (s d) : s.stage = .ended d → s.permit = true →
      Step cfg s { s with stage := .compute, permit := false }
  /-- `ended.notified()` finds no permit. -/
  | noPermit (s d) : s.stage = .ended d → s.permit = false →
      Step cfg s { s with stage := .sleep d }
  /-- The poll of the sleep: the deadline is there and reached; the loop goes to look
  again. -/
  | due (s t) : s.stage = .sleep (some t) → t ≤ s.now →
      Step cfg s { s with stage := .check }
  /-- The new check of the sleep branch: the deadline, computed again from what the state
  is now, is a time that is reached: the loop breaks. -/
  | leave (s d) : s.stage = .check → deadline cfg s = some d → d ≤ s.now →
      Step cfg s { s with stage := .exited }
  /-- The deadline computed again is not due: the loop starts again. -/
  | recheck (s) : s.stage = .check → (∀ d, deadline cfg s = some d → s.now < d) →
      Step cfg s { s with stage := .compute }
  /-- Nothing was ready: the loop sleeps until something wakes it, then polls again. -/
  | wake (s d) : s.stage = .sleep d → Step cfg s { s with stage := .pass d }
  /-- A connection waits in the queue. -/
  | arrive (s) : Step cfg s { s with queued := s.queued + 1 }
  /-- `Busy::drop`: `last` is written, then the count lowered, then `notify_one`. -/
  | endConn (s) : 0 < s.active →
      Step cfg s { s with active := s.active - 1, last := s.now, permit := true }
  /-- `Activity::keep`: `fetch_add`, and `notify_one` if the count was 0.
  `notify_one` with nobody waiting stores one permit (the loop is not waiting while it
  runs, so the permit is stored; it is the same permit if it is stored already). -/
  | keepTake (s) :
      Step cfg s { s with kept := s.kept + 1,
                          permit := s.permit || s.kept == 0,
                          late := s.late || s.stage.window }
  /-- `Keep::drop`, first half: `last` is written (before the count is lowered). -/
  | keepWrite (s) : 0 < s.kept → s.finishing < s.kept →
      Step cfg s { s with finishing := s.finishing + 1, last := s.now }
  /-- `Keep::drop`, second half: `fetch_sub`, and `notify_one` if it was the last one. -/
  | keepDrop (s) : 0 < s.finishing → 0 < s.kept →
      Step cfg s { s with kept := s.kept - 1, finishing := s.finishing - 1,
                          permit := s.permit || s.kept == 1 }
  /-- Time passes. -/
  | tick (s) : Step cfg s { s with now := s.now + 1 }

/-- The states a run can reach, for every order of the steps. -/
inductive Reach (cfg : Cfg) : S → Prop where
  | init : Reach cfg init
  | step {s t} : Reach cfg s → Step cfg s t → Reach cfg t

end ActivationModel
