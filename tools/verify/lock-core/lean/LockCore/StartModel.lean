-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: N actors, starters and adopters, that run the programs of
-- crates/lock-core/src/start.rs on one container, in every order.
--
-- Why it is needed: whether the service that starts can end the monitor of a container a starter
-- is starting depends on the ORDER of their steps.  The machine says what an order is; Spec.lean
-- says what holds in all of them.
--
-- It is not the code of the shells (adopt.rs, start.rs): that they take the steps of
-- `start::step` in that order is kept by hand.  What a step does to the world, and the rule of
-- the lock, are written here.
--
-- Read before this file: the comments of crates/lock-core/src/start.rs.
import Extracted.Funs
open Aeneas Aeneas.Std Result velarx_lock_core
namespace LockCore.Start

/-- The row of the container and whether its monitor lives. -/
structure W where
  row : start.Row
  monitor : Bool

/-- What a step does to the world. -/
def W.apply : start.Op → W → W
  | start.Op.Nop, w => w
  | start.Op.Lock, w => w
  | start.Op.Unlock, w => w
  | start.Op.MakeMonitor, w => { w with monitor := true }
  | start.Op.Start, w => { w with row := start.Row.Other }
  | start.Op.Remove, _ => { row := start.Row.Absent, monitor := false }
  | start.Op.EndMonitor, _ => { row := start.Row.Other, monitor := false }

/-- Whether an actor at `pc` holds the start lock, as `start::held` says. -/
def heldB (pc : start.Pc) : Bool :=
  match (start.held pc).match with
  | MatchResult.ok b => b
  | _ => false

structure G (n : Nat) where
  w : W
  pc : Fin n → start.Pc

def G.after {n} (g : G n) (i : Fin n) (r : start.Step) : G n :=
  { w := g.w.apply r.op, pc := fun j => if j = i then r.next else g.pc j }

/-- One step of one actor.  `fails` is what the world decides of a start (any answer, in
every order).  The lock is one `flock`, exclusive for both: it is given when no other holds
it (the actor waits otherwise: there is no step). -/
inductive Move {n : Nat} : G n → G n → Prop where
  | step (g : G n) (i : Fin n) (fails : Bool) (r : start.Step) :
      g.pc i ≠ start.Pc.Done →
      start.step (g.pc i) { row := g.w.row, fails := fails } = ok r →
      (r.op = start.Op.Lock → ∀ j, j ≠ i → heldB (g.pc j) = false) →
      Move g (g.after i r)

def AtStart : start.Pc → Prop
  | start.Pc.StarterStart | start.Pc.AdopterStart => True
  | _ => False

/-- A state a run can start in: the actors at their starts; the row says created, and the
monitor may live already (a starter that went away left it). -/
def Init {n : Nat} (g : G n) : Prop :=
  (∀ i, AtStart (g.pc i)) ∧ g.w.row = start.Row.Created

inductive Reach {n : Nat} : G n → Prop where
  | init (g : G n) : Init g → Reach g
  | step {g g' : G n} : Reach g → Move g g' → Reach g'

/-- A starter between its monitor and the end of its start. -/
def Mid : start.Pc → Prop
  | start.Pc.StarterMade | start.Pc.StarterFailing => True
  | _ => False

/-- An adopter about to end a monitor. -/
def Ending : start.Pc → Prop
  | start.Pc.AdopterEnding => True
  | _ => False

end LockCore.Start
