-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: N pullers and sweepers that run the programs of
-- crates/lock-core/src/lease.rs on the staging of one layer, in every order.
--
-- Why it is needed: whether the sweep can remove a staging a puller leases depends on the ORDER
-- of the `mkdir`, the `open`, the `flock`, the look at the inode and the removal.  The machine
-- says what an order is; Spec.lean says what holds in all of them.
--
-- It is not the code of the shells (staged.rs, staged_fetch.rs): that they take the steps of
-- `lease::step` in that order is kept by hand.  What a step does to the world, and the rule of
-- the lock of a file (one holder at a time, whoever has the file open), are written here.
--
-- Read before this file: the comments of crates/lock-core/src/lease.rs.
import Extracted.Funs
open Aeneas Aeneas.Std Result velarx_lock_core
namespace LockCore.Lease

/-- The directory of the staging, the inode the path `meta/<stem>/lease` names (none: no file) and
the next inode number a new file gets. -/
structure W where
  dir : Bool
  lease : Option Nat
  fresh : Nat

/-- Whether an actor at `pc` has the lock of its file, as `lease::locked` says. -/
def lockedB (pc : lease.Pc) : Bool :=
  match (lease.locked pc).match with
  | MatchResult.ok b => b
  | _ => false

/-- What a step does to the world: `open` makes a file with a new inode when the path names none;
the removal takes the directory and the file in it away. -/
def W.apply : lease.Op → W → W
  | lease.Op.MakeDir, w => { w with dir := true }
  | lease.Op.OpenLease, w =>
      match w.lease with
      | some _ => w
      | none => { w with lease := some w.fresh, fresh := w.fresh + 1 }
  | lease.Op.RemoveStaging, w => { w with dir := false, lease := none }
  | _, w => w

/-- The staging and what each actor has open: the inode of the lease file it opened last. -/
structure G (n : Nat) where
  w : W
  pc : Fin n → lease.Pc
  fd : Fin n → Nat

/-- Whether no other actor holds the lock of the file the actor `i` has open. -/
def LockFree {n} (g : G n) (i : Fin n) : Prop :=
  ∀ j, j ≠ i → lockedB (g.pc j) = true → g.fd j = g.fd i → False

/-- What the actor `i` sees: `free` is whether the lock of its file is free, `lazily` whether the
layer is staged lazily and `pinned` whether a pull pins it (the world decides, in every order). -/
def G.obs {n} (g : G n) (i : Fin n) (free lazily pinned : Bool) : lease.Obs :=
  { dir := g.w.dir, same_inode := g.w.lease == some (g.fd i), lock_free := free,
    lazily_staged := lazily, pinned := pinned }

/-- The state after the actor `i` took the step `r`: `open` gives it the inode the path names,
or the new one. -/
def G.after {n} (g : G n) (i : Fin n) (r : lease.Step) : G n :=
  { w := g.w.apply r.op, pc := fun j => if j = i then r.next else g.pc j,
    fd := fun j =>
      if j = i then
        (match r.op with
         | lease.Op.OpenLease => g.w.lease.getD g.w.fresh
         | _ => g.fd j)
      else g.fd j }

/-- One step of one actor.  `free` is whether the lock of its file is free (decided by the others, not
by the actor); `lazily` and `pinned` are what the sweep finds of the layer.  A waiting `Lock` is a step when it is free; a `TryLock` and a look at the lock
(`SweeperOpen`, which gives up when it is not free) are steps either way. -/
inductive Move {n : Nat} : G n → G n → Prop where
  | step (g : G n) (i : Fin n) (free lazily pinned : Bool) (r : lease.Step) :
      g.pc i ≠ lease.Pc.Done → (free = true ↔ LockFree g i) →
      lease.step (g.pc i) (g.obs i free lazily pinned) = ok r →
      (r.op = lease.Op.Lock → LockFree g i) →
      (r.op = lease.Op.TryLock → LockFree g i) →
      Move g (g.after i r)

def AtStart : lease.Pc → Prop
  | lease.Pc.PullerStart | lease.Pc.SweeperStart => True
  | _ => False

/-- A state a run can start in: the actors at their starts, with nothing in the world.  (`fd` is
whatever; it is not looked at before the actor opens a file.) -/
def Init {n : Nat} (g : G n) : Prop :=
  (∀ i, AtStart (g.pc i)) ∧ g.w.dir = false ∧ g.w.lease = none

inductive Reach {n : Nat} : G n → Prop where
  | init (g : G n) : Init g → Reach g
  | step {g g' : G n} : Reach g → Move g g' → Reach g'

/-- A puller that holds its lease: the staging is its. -/
def Leased : lease.Pc → Prop
  | lease.Pc.PullerLeased | lease.Pc.PullerRelease => True
  | _ => False

/-- A sweeper that removes the staging. -/
def Removing : lease.Pc → Prop
  | lease.Pc.SweeperRemoving => True
  | _ => False

end LockCore.Lease
