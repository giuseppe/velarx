-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what each decision function of crates/tree-core/src/lib.rs answers, for
-- every argument, and what one step of the program does to the write lock.
-- Why it is needed: the claims about every order of the steps (Inv.lean) are proved from these facts
-- about one step, not from the text of the functions.
-- Read before this file: Spec.lean, Model.lean.
import TreeCore.Model
open Aeneas Aeneas.Std Result velarx_tree_core
namespace TreeCore

/-- What `plan` answers, in words: see Spec.lean `ThePlanOfAProcess`. -/
def PlanOk (a b : Bool) (c d : Seen) : Plan → Prop
  | Plan.Inside => a = true ∧ b = true
  | Plan.Fresh => a = false ∧ c = Seen.Absent
  | Plan.Blocked Kind.User => a = false ∧ c = Seen.Unknown
  | Plan.Blocked Kind.Mnt => b = false ∧ d = Seen.Unknown ∧ (a = true ∨ c = Seen.Found)
  | Plan.Join u way =>
      u = !a ∧ (a = false → c = Seen.Found) ∧
      (match way with
        | MntWay.Stay => b = true
        | MntWay.Join => b = false ∧ d = Seen.Found
        | MntWay.Make => b = false ∧ d = Seen.Absent)

/-- What a process that joined with `way` records (`written`). -/
def joinWrite : MntWay → Write
  | MntWay.Make => Write.NewMnt
  | MntWay.Stay => Write.Add
  | MntWay.Join => Write.Add

/-- `plan` returns, whatever it is given, and what it answers is a plan for what was seen (`PlanOk`). -/
theorem plan_spec (a b : Bool) (c d : Seen) : ∃ p, plan a b c d = ok p ∧ PlanOk a b c d p := by
  cases a <;> cases b <;> cases c <;> cases d <;> simp [plan, found, unknown, PlanOk]


section Steps
variable (obs : Obs) (r : Step)

/-- The first step of `enter`: it looks, and goes to the lock only when `needs_write` says so (so only for a process asked to record), else it carries out the plan it made. -/
theorem step_start (h : step Pc.Start obs = ok r) :
    ∃ p, PlanOk obs.in_user obs.in_mnt obs.user obs.mnt p ∧ r.op = Op.Look ∧
      (r.next = Pc.Want ∨ r.next = Pc.Run p false) ∧ (r.next = Pc.Want → obs.register = true) := by
  obtain ⟨p, hp, hok⟩ := plan_spec obs.in_user obs.in_mnt obs.user obs.mnt
  refine ⟨p, hok, ?_⟩
  obtain ⟨b, hb⟩ : ∃ b, needs_write p obs.register = ok b := by cases p <;> simp [needs_write]
  simp [step, hp, hb, go] at h
  cases b
  · simp at h; subst h; simp
  · have hreg : obs.register = true := by cases p <;> simp_all [needs_write]
    simp at h; subst h; simp [hreg]

/-- Under the lock the process looks again and makes its plan again; it carries it out holding the lock. -/
theorem step_locked (h : step Pc.Locked obs = ok r) :
    ∃ p, PlanOk obs.in_user obs.in_mnt obs.user obs.mnt p ∧ r.op = Op.Look ∧ r.next = Pc.Run p true := by
  obtain ⟨p, hp, hok⟩ := plan_spec obs.in_user obs.in_mnt obs.user obs.mnt
  refine ⟨p, hok, ?_⟩
  simp [step, hp, go] at h
  subst h; simp

/-- A process that wants the lock begins the transaction. -/
theorem step_want (h : step Pc.Want obs = ok r) : r = ⟨Op.Begin, Pc.Locked⟩ := by
  simp [step, go] at h; exact h.symm

/-- `register_holder` begins the transaction. -/
theorem step_regstart (h : step Pc.RegStart obs = ok r) : r = ⟨Op.Begin, Pc.RegLocked⟩ := by
  simp [step, go] at h; exact h.symm

/-- After `unshare` the id maps are written, and the pair is made. -/
theorem step_maps (l : Bool) (h : step (Pc.Maps l) obs = ok r) :
    r = ⟨Op.Maps, Pc.Executed Write.Fresh l⟩ := by
  simp [step, go] at h; exact h.symm

/-- What `register_holder` decided is written and committed. -/
theorem step_regwrite (w : Write) (h : step (Pc.RegWrite w) obs = ok r) :
    r = ⟨Op.Commit w, Pc.Done⟩ := by
  simp [step, go] at h; exact h.symm

/-- Under the lock the process commits what the plan records; without it it records nothing. -/
theorem step_executed (w : Write) (l : Bool) (h : step (Pc.Executed w l) obs = ok r) :
    (l = true ∧ r.op = Op.Commit w ∧ (r.next = Pc.Entered true ∨ (w = Write.Nothing ∧ r.next = Pc.Entered false))) ∨
    (l = false ∧ r = ⟨Op.Nop, Pc.Entered false⟩) := by
  cases l <;> cases w <;> simp [step, go, recorded] at h <;> subst h <;> simp

/-- `enter` is over: `register_holder` follows only for a process that is not recorded and starts what outlives it. -/
theorem step_entered (rec : Bool) (h : step (Pc.Entered rec) obs = ok r) :
    r.op = Op.Nop ∧ (r.next = Pc.Done ∨ (rec = false ∧ r.next = Pc.RegStart)) := by
  cases rec <;> cases hl : obs.later <;> simp [step, go, hl] at h <;> subst h <;> simp

/-- A process that is inside has nothing to do. -/
theorem step_run_inside (l : Bool) (h : step (Pc.Run Plan.Inside l) obs = ok r) :
    r = ⟨Op.Nop, Pc.Executed Write.Nothing l⟩ := by
  simp [step, run, go] at h; exact h.symm

/-- The plan to make a pair is `unshare`. -/
theorem step_run_fresh (l : Bool) (h : step (Pc.Run Plan.Fresh l) obs = ok r) :
    r = ⟨Op.Unshare, Pc.Maps l⟩ := by
  simp [step, run, go] at h; exact h.symm

/-- A refused plan ends in `Failed`, with an abort if the process holds the lock. -/
theorem step_run_blocked (k : Kind) (l : Bool) (h : step (Pc.Run (Plan.Blocked k) l) obs = ok r) :
    r = ⟨if l then Op.Abort else Op.Nop, Pc.Failed⟩ := by
  cases l <;> simp [step, run, go] at h <;> subst h <;> simp

/-- The plan to join is one step, and records `joinWrite`. -/
theorem step_run_join (u : Bool) (way : MntWay) (l : Bool)
    (h : step (Pc.Run (Plan.Join u way) l) obs = ok r) :
    r = ⟨Op.Join u way, Pc.Executed (joinWrite way) l⟩ := by
  cases way <;> simp [step, run, go, written] at h <;> subst h <;> simp [joinWrite]

/-- What `register_holder` decides under the lock. -/
theorem step_reglocked (h : step Pc.RegLocked obs = ok r) :
    (r = ⟨Op.Abort, Pc.Failed⟩) ∨
    (r = ⟨Op.Nop, Pc.RegWrite Write.Add⟩ ∧ obs.in_user = true ∧ obs.in_mnt = true) ∨
    (r = ⟨Op.Nop, Pc.RegWrite Write.Fresh⟩ ∧ obs.in_user = false ∧ obs.user = Seen.Absent) ∨
    (r = ⟨Op.Nop, Pc.RegWrite Write.NewMnt⟩ ∧ obs.in_user = true ∧ obs.in_mnt = false ∧
      obs.mnt = Seen.Absent) := by
  rcases obs with ⟨reg, lat, a, b, c, d⟩
  cases a <;> cases b <;> cases c <;> cases d <;>
    simp [step, go, replaced, record] at h ⊢ <;> subst h <;> simp

/-- Every step returns (the program has no panic and no loop). -/
theorem step_returns (pc : Pc) (obs : Obs) : ∃ r, step pc obs = ok r := by
  cases pc with
  | Start =>
    obtain ⟨p, hp, _⟩ := plan_spec obs.in_user obs.in_mnt obs.user obs.mnt
    obtain ⟨b, hb⟩ : ∃ b, needs_write p obs.register = ok b := by cases p <;> simp [needs_write]
    cases b <;> simp [step, hp, hb, go]
  | Locked =>
    obtain ⟨p, hp, _⟩ := plan_spec obs.in_user obs.in_mnt obs.user obs.mnt
    simp [step, hp, go]
  | Run p l =>
    cases p with
    | Join u way => cases way <;> simp [step, run, go, written]
    | _ => cases l <;> simp [step, run, go]
  | Maps l => simp [step, go]
  | Executed w l => cases l <;> cases w <;> simp [step, go, recorded]
  | Entered b => cases b <;> by_cases h : obs.later = true <;> simp [step, go, h]
  | RegLocked =>
    rcases obs with ⟨reg, lat, a, b, c, d⟩
    cases a <;> cases b <;> cases c <;> cases d <;> simp [step, go, replaced, record]
  | RegWrite w => simp [step, go]
  | _ => simp [step, go]

end Steps

end TreeCore
