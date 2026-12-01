-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the claims of Spec.lean, one theorem for each, named
-- as the claim in snake case.  Theorems.lean lists them.
--
-- Why it is needed: Spec.lean has the statements only.  The two universal claims are read
-- off one fact about every reachable state (`Inv`); the two existence claims are
-- runs, written step by step.
--
-- Read before this file: Spec.lean, then the comments of Model.lean.
-- Notation: `cases h` takes apart the ways a fact `h` can hold; `obtain ⟨a, b⟩ := h` takes
-- apart "a and b"; `simp` rewrites with the definitions; `omega` proves a statement about
-- whole numbers with +, <, ≤, - by literals; `rfl` proves that two things are the same.
import ActivationModel.Spec

namespace ActivationModel

/-- What is true of every reachable state.  A connection counted means `served` is set
(`Busy::new`).  Once the loop broke, nothing is served, and a `Keep` alive is `late` or
the first wait of a `last` service. -/
def Inv (cfg : Cfg) (s : S) : Prop :=
  (0 < s.active → s.served = true) ∧
  (s.stage = .exited → s.active = 0 ∧
      (s.kept = 0 ∨ s.late = true ∨ (cfg.last = true ∧ s.served = false)))

/-- A deadline that is a time: the `last` first wait, or nothing is served and nothing
kept (the deadline looks at both). -/
theorem deadline_some {cfg s t} (h : deadline cfg s = some t) :
    (cfg.last = true ∧ s.served = false) ∨ (s.active = 0 ∧ s.kept = 0) := by
  unfold deadline at h
  by_cases a : cfg.last = true ∧ s.served = false
  · exact Or.inl a
  · right
    simp only [a, ite_false] at h
    split at h <;> simp_all <;> split at h <;> simp_all

/-- Every step keeps `Inv`: the loop breaks only from the new computation of the deadline,
which sees nothing served and nothing kept (or the first wait); a `Keep` taken after that
is `late`. -/
theorem inv_step {cfg s t} (hinv : Inv cfg s) (st : Step cfg s t) : Inv cfg t := by
  obtain ⟨i0, hx⟩ := hinv
  cases st with
  | leave d h dl _ =>
    refine ⟨i0, fun _ => ?_⟩
    rcases deadline_some dl with a | ⟨b, c⟩
    · exact ⟨Nat.eq_zero_of_not_pos fun p => by have := i0 p; simp_all, Or.inr (Or.inr a)⟩
    · exact ⟨b, Or.inl c⟩
  | accept d h q => exact ⟨by simp, by simp⟩
  | endConn g =>
    refine ⟨fun p => i0 (by simp at p; omega), fun e => ?_⟩
    have := (hx e).1
    omega
  | keepTake =>
    refine ⟨i0, fun e => ?_⟩
    obtain ⟨x, y⟩ := hx e
    have e' : s.stage = .exited := e
    exact ⟨x, Or.inr (Or.inl (by simp [e', Stage.window]))⟩
  | keepWrite g f =>
    refine ⟨i0, fun e => ?_⟩
    obtain ⟨x, y⟩ := hx e
    exact ⟨x, y⟩
  | keepDrop g k =>
    refine ⟨i0, fun e => ?_⟩
    obtain ⟨x, y⟩ := hx e
    exact ⟨x, match y with
      | .inl z => absurd z (by omega)
      | .inr w => Or.inr w⟩
  | compute h | noneWaiting d h q | takePermit d h q | noPermit d h q | due t h _
  | recheck h _ | wake d h | arrive | tick =>
    refine ⟨i0, fun e => ?_⟩
    first | simp_all | (obtain ⟨x, y⟩ := hx e; exact ⟨x, y⟩)

/-- `Inv` holds in every reachable state. -/
theorem reach_inv {cfg s} (r : Reach cfg s) : Inv cfg s := by
  induction r with
  | init => exact ⟨by simp [init], by simp [init]⟩
  | step _ st ih => exact inv_step ih st

/-! ## The claims -/

/-- No exit while a connection is served: `Inv` at the stage `exited`. -/
theorem no_exit_while_served : NoExitWhileServed :=
  fun _ _ r ex => ((reach_inv r).2 ex).1

/-- A `Keep` alive at the exit is `late` or the first wait of a `last` service. -/
theorem a_keep_is_only_lost_in_the_window : AKeepIsOnlyLostInTheWindow :=
  fun cfg s r ex alive => by
    rcases ((reach_inv r).2 ex).2 with k | l | f
    · omega
    · exact Or.inl l
    · exact Or.inr f

/-- The run: the loop sleeps, time reaches the deadline, the deadline computed again is due,
the loop breaks, and a `Keep` is taken after that. -/
theorem the_window_is_real : TheWindowIsReal :=
  ⟨_, (((((((Reach.init.step (Step.compute _ rfl)).step (Step.noneWaiting _ _ rfl rfl)).step
    (Step.noPermit _ _ rfl rfl)).step (Step.tick _)).step (Step.due _ 1 rfl (by decide))).step
    (Step.leave _ 1 rfl rfl (by decide))).step (Step.keepTake _)), rfl, by decide, rfl⟩

/-- The same run for a `last` service with the `Keep` taken at the start: the first wait
ends at `after` with the `Keep` alive, and `late` stays false. -/
theorem the_first_wait_ignores_keeps : TheFirstWaitIgnoresKeeps :=
  ⟨_, (((((((((Reach.init.step (Step.keepTake _)).step (Step.tick _)).step
    (Step.compute _ rfl)).step (Step.noneWaiting _ _ rfl rfl)).step
    (Step.takePermit _ _ rfl rfl)).step (Step.compute _ rfl)).step
    (Step.noneWaiting _ _ rfl rfl)).step (Step.noPermit _ _ rfl rfl)).step
    (Step.due _ 1 rfl (by decide))).step (Step.leave _ 1 rfl rfl (by decide)), rfl, by decide, rfl, rfl⟩

end ActivationModel
