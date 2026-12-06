-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: N actors that run the programs of crates/lock-core/src/volume.rs on M
-- volume names, in every order, any of them dying at any step.
--
-- Why it is needed: VolumeModel.lean has one name and actors that never die.  A kill or an I/O
-- error in the middle of a program leaves what the program had done and lets go of its locks
-- (`flock` does that when the process ends), and the other actors go on in the world it left.
-- A prune or a settle that takes several names holds its lock from one to the next.  The claims
-- of Spec.lean (section "Deaths and names") are about every order of those steps.
--
-- It is not the code of the shells.  A death is not a step of `volume::step`: it is a move of
-- this model and no shell takes it.  "The next name" (`Move.next_name`) is a move of the model
-- that the shells take: `volume prune` and the settle of a container hold the lock once for
-- all their names, and their record has a line (`Next`) that the replay maps to this move.
-- What the other steps do to the locks and to the world is written in VolumeModel.lean.
--
-- Read before this file: VolumeModel.lean and the comments of crates/lock-core/src/volume.rs.
-- Notation: `{ g with f := v }` is `g` with the field `f` changed; `fun j => ...` is the
-- function that takes `j`; `Fin n` are the actors; `Nat` are the volume names.
import LockCore.VolumeModel
open Aeneas Aeneas.Std Result velarx_lock_core
namespace LockCore.Crash
open LockCore.Volume

/-- A state of a run: `ws a` is the world of the volume name `a` (what is on disk and in the
database under that name), `pc i` where the actor `i` is (or was, when it died), `nm i` the name
it works on, and `died i` whether it was killed.  Locks are not part of the state: they are what
the actors that are alive hold at their `pc`. -/
structure F (n : Nat) where
  ws : Nat → W
  pc : Fin n → volume.Pc
  nm : Fin n → Nat
  died : Fin n → Bool

/-- What the actor `i` holds of the lock `l`: what its program holds at its `pc`, or nothing once
it died (`flock` lets go of a lock when the process that holds it ends). -/
def F.holds {n} (g : F n) (i : Fin n) (l : volume.Lock) : Hold :=
  if g.died i then Hold.No else Volume.holds (g.pc i) l

/-- What the actor `i` sees of the world: the volume of its name. -/
def F.obs {n} (g : F n) (i : Fin n) : volume.Obs := (g.ws (g.nm i)).obs

/-- The worlds after the actor `i` does `op`: the step changes the volume of its name and no other
volume; only the check changes every name (it repairs every volume and every `.dead-`
directory). -/
def F.apply {n} (g : F n) (i : Fin n) : volume.Op → Nat → W
  | volume.Op.Check, a => (g.ws a).check
  | op, a => if a = g.nm i then (g.ws a).apply op else g.ws a

/-- The state after the actor `i` took the step `r`. -/
def F.after {n} (g : F n) (i : Fin n) (r : volume.Step) : F n :=
  { g with ws := g.apply i r.op, pc := fun j => if j = i then r.next else g.pc j }

/-- The state after the actor `i`, at the end of the removal of a volume (or its refusal), goes on
to the check of the volume name `b` with the lock it holds. -/
def F.goNext {n} (g : F n) (i : Fin n) (s : Bool) (b : Nat) : F n :=
  { g with pc := fun j => if j = i then volume.Pc.RemoveCheck s else g.pc j,
           nm := fun j => if j = i then b else g.nm j }

/-- The state after the actor `i` died: its `pc` stays where it was, and it holds nothing. -/
def F.kill {n} (g : F n) (i : Fin n) : F n :=
  { g with died := fun j => if j = i then true else g.died j }

/-- The actor `i` can take the step `r`: it is alive and not finished, `volume::step` gives the
step from what it sees, and a lock it asks for is given by the others (it waits otherwise: there
is no step). -/
def F.Enabled {n} (g : F n) (i : Fin n) (r : volume.Step) : Prop :=
  g.died i = false ∧ g.pc i ≠ volume.Pc.Done ∧ volume.step (g.pc i) (g.obs i) = ok r ∧
  ∀ l m, r.op = volume.Op.Lock l m → ∀ j, j ≠ i → Grants m (g.holds j l)

/-- One move of a run: a step of an actor that is alive, an actor that holds the volumes lock
exclusive at the end of the volume it took away (or refused) goes on to the check of another name
with the lock still held, or an actor dies. -/
inductive Move {n : Nat} : F n → F n → Prop where
  | step (g : F n) (i : Fin n) (r : volume.Step) : g.Enabled i r → Move g (g.after i r)
  | next_name (g : F n) (i : Fin n) (s : Bool) (b : Nat) :
      g.died i = false → (g.pc i = volume.Pc.RemoveRowGone s ∨ g.pc i = volume.Pc.RemoveRefused s) →
      Move g (g.goNext i s b)
  | die (g : F n) (i : Fin n) :
      g.died i = false → Move g (g.kill i)

/-- A state a run can start in: every actor alive at its start, every volume whole or not there
(its directory exactly when its row, a container row only on a volume that is there). -/
def Init {n : Nat} (g : F n) : Prop :=
  (∀ i, AtStart (g.pc i)) ∧ (∀ i, g.died i = false) ∧ ∀ a, Consistent (g.ws a)

/-- The states a run can reach, for every order of the moves. -/
inductive Reach {n : Nat} : F n → Prop where
  | init (g : F n) : Init g → Reach g
  | step {g g' : F n} : Reach g → Move g g' → Reach g'

end LockCore.Crash
