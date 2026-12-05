-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: N processes of one store and boot, each running the program of
-- crates/tree-core/src/lib.rs (`enter`, then `register_holder`), in every order, any of them
-- dying at any time, on one world: the namespaces that exist, the pair the database records, the
-- holders it records, and who lives where.
--
-- Why it is needed: whether two rootless commands end up in two trees depends on the ORDER of
-- their steps and on who dies when.  The machine says what an order is; Spec.lean says what
-- holds in all of them.
--
-- It is not the code of the shells (runtime/src/userns/tree.rs, nsid/src/tree.rs): that they take
-- the steps of `step` in that order is kept by hand and replayed in tests.  What a step does to
-- the world, what a process sees of it (`W.obs`), the rule of the write lock and of death are
-- written here: they are the kernel, SQLite and the file system, not Rust.
--
-- Read before this file: the comments of crates/tree-core/src/lib.rs.
-- Notation: `Fin n` are the numbers below `n` (the processes); a namespace is named by the
-- process that made it (`some a`; `none` is the namespaces of the host); `Function.update f k v`
-- is `f` with the value at `k` changed to `v`; `{ w with f := v }` is `w` with the field `f`
-- changed.
import Extracted.Funs
open Aeneas Aeneas.Std Result velarx_tree_core
namespace TreeCore

noncomputable section

/-- The world of one store and boot.  `recU`, `recM`: the user and mount namespace the database
records (the pair of the tree).  `row j`: the database records process `j` as a holder.
`alive j`: it lives.  `uns j`, `mns j`: its user and mount namespace.  `pinU j`, `pinM j`: the
namespaces of which it holds a descriptor (opened through a holder when it looked).
`complete a`: the namespaces `a` made are made (its id maps are written).  The last three are
the same in every state of a run: `hidden j` (another process cannot open the namespace files of
`j`), `reg j` (`enter` is asked to record `j`), `later j` (`j` starts what outlives it). -/
structure W (n : Nat) where
  recU : Option (Fin n)
  recM : Option (Fin n)
  row : Fin n → Bool
  alive : Fin n → Bool
  uns : Fin n → Option (Fin n)
  mns : Fin n → Option (Fin n)
  pinU : Fin n → Option (Fin n)
  pinM : Fin n → Option (Fin n)
  complete : Fin n → Bool
  hidden : Fin n → Bool
  reg : Fin n → Bool
  later : Fin n → Bool

/-- A holder that lives. -/
def W.live {n : Nat} (w : W n) (j : Fin n) : Prop := w.alive j = true ∧ w.row j = true

open Classical in
/-- What looking at the holders finds for one kind of namespace (`rec`: the recorded one,
`nsOf`: where each process is): a holder that lives is in it and can be opened (`Found`), none is
but one that lives cannot be opened (`Unknown`), or neither (`Absent`). -/
def W.seen {n : Nat} (w : W n) (rec : Option (Fin n)) (nsOf : Fin n → Option (Fin n)) : Seen :=
  if ∃ j, w.live j ∧ w.hidden j = false ∧ rec ≠ none ∧ nsOf j = rec then Seen.Found
  else if ∃ j, w.live j ∧ w.hidden j = true ∧ rec ≠ none then Seen.Unknown
  else Seen.Absent

/-- What process `i` sees when it is about to take its step. -/
def W.obs {n : Nat} (w : W n) (i : Fin n) : Obs :=
  { register := w.reg i, later := w.later i,
    in_user := decide (w.recU ≠ none ∧ w.uns i = w.recU),
    in_mnt := decide (w.recM ≠ none ∧ w.mns i = w.recM),
    user := w.seen w.recU w.uns, mnt := w.seen w.recM w.mns }

open Classical in
/-- What a step of process `i` does to the world (the lock is not part of it).  A write of the
transaction takes effect at its `Commit`: until then the others read what was there. -/
def W.apply {n : Nat} (i : Fin n) : Op → W n → W n
  | Op.Nop, w => w
  | Op.Begin, w => w
  | Op.Abort, w => w
  | Op.Look, w =>
      { w with
        pinU := Function.update w.pinU i
          (if w.seen w.recU w.uns = Seen.Found then w.recU else w.pinU i)
        pinM := Function.update w.pinM i
          (if w.seen w.recM w.mns = Seen.Found then w.recM else w.pinM i) }
  | Op.Unshare, w =>
      { w with uns := Function.update w.uns i (some i), mns := Function.update w.mns i (some i) }
  | Op.Maps, w => { w with complete := Function.update w.complete i true }
  | Op.Join u way, w =>
      { w with
        uns := Function.update w.uns i (if u then w.pinU i else w.uns i)
        mns := Function.update w.mns i
          (match way with | MntWay.Stay => w.mns i | MntWay.Join => w.pinM i | MntWay.Make => some i)
        complete := Function.update w.complete i
          (match way with | MntWay.Make => true | _ => w.complete i) }
  | Op.Commit Write.Nothing, w => w
  | Op.Commit Write.Add, w => { w with row := Function.update w.row i true }
  | Op.Commit Write.NewMnt, w =>
      { w with recM := w.mns i, row := Function.update w.row i true }
  | Op.Commit Write.Fresh, w =>
      { w with recU := w.uns i, recM := w.mns i, row := fun j => decide (j = i) }

/-- Whether a process at `pc` holds the write lock of the database, as `held` says. -/
def heldB (pc : Pc) : Bool :=
  match (held pc).match with
  | MatchResult.ok b => b
  | _ => false

/-- N processes (`pc i` is where `i` is) and the world. -/
structure G (n : Nat) where
  w : W n
  pc : Fin n → Pc

/-- The state after process `i` took the step `r`. -/
def G.after {n : Nat} (g : G n) (i : Fin n) (r : Step) : G n :=
  { w := g.w.apply i r.op, pc := Function.update g.pc i r.next }

/-- One step of a program: the process lives and has not ended, `step` gives the step from what it
sees, and the write lock it asks for is free (a process waits for it otherwise: there is no
step; one that died let it go). -/
inductive Run {n : Nat} : G n → G n → Prop where
  | step (g : G n) (i : Fin n) (r : Step) :
      g.w.alive i = true → g.pc i ≠ Pc.Done → g.pc i ≠ Pc.Failed →
      step (g.pc i) (g.w.obs i) = ok r →
      (r.op = Op.Begin → ∀ j, j ≠ i → g.w.alive j = true → heldB (g.pc j) = false) →
      Run g (g.after i r)

/-- The death of a process, at any time: it takes no step after it, and the lock it held is
free. -/
inductive Die {n : Nat} : G n → G n → Prop where
  | die (g : G n) (i : Fin n) :
      g.w.alive i = true →
      Die g { g with w := { g.w with alive := Function.update g.w.alive i false } }

/-- A step of one process, or the death of one. -/
inductive Move {n : Nat} : G n → G n → Prop where
  | run {g g' : G n} : Run g g' → Move g g'
  | die {g g' : G n} : Die g g' → Move g g'

/-- A state a run starts in: every process at the start of `enter`, nothing recorded, nothing
made, every process alive; the three constants of a process are anything. -/
def Init {n : Nat} (g : G n) : Prop :=
  (∀ i, g.pc i = Pc.Start) ∧ g.w.recU = none ∧ g.w.recM = none ∧ (∀ i, g.w.row i = false) ∧
  (∀ i, g.w.alive i = true) ∧ (∀ i, g.w.uns i = none) ∧ (∀ i, g.w.mns i = none) ∧
  (∀ i, g.w.pinU i = none) ∧ (∀ i, g.w.pinM i = none) ∧ (∀ i, g.w.complete i = false)

/-- The states a run can reach, for every order of the steps and of the deaths. -/
inductive Reach {n : Nat} : G n → Prop where
  | init (g : G n) : Init g → Reach g
  | step {g g' : G n} : Reach g → Move g g' → Reach g'

end

end TreeCore
