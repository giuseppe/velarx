-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the invariant of the namespace tree, kept by every step and every death of
-- every process, and the facts of Spec.lean about every order, proved from it.
-- Why it is needed: Theorems.lean ties each claim to its proof here.
-- Read before this file: Spec.lean, Model.lean, Plan.lean.
import TreeCore.Plan
open Aeneas Aeneas.Std Result velarx_tree_core
namespace TreeCore

/-- Nobody that holds a row lives. -/
def NoLive {n : Nat} (w : W n) : Prop := ∀ j, ¬ w.live j

/-- The program counters at which a process has no row yet (or never will). -/
def RowFalse : Pc → Prop
  | Pc.Start | Pc.Want | Pc.Locked | Pc.Run _ _ | Pc.Maps _ | Pc.Executed _ _
  | Pc.Entered false | Pc.RegStart | Pc.RegLocked | Pc.RegWrite _ | Pc.Failed => True
  | _ => False

/-- The program counters at which a process is not between `unshare` and its id maps. -/
def NotMaps : Pc → Prop
  | Pc.Maps _ => False
  | _ => True

/-- What a process knows at each program counter of what it saw and of what it holds: the targets
it joins are opened and made, and, under the lock, they are the recorded ones and nobody lives
who could be disturbed by a replacement. -/
def Phase {n : Nat} (w : W n) (i : Fin n) : Pc → Prop
  | Pc.Run (Plan.Join u way) l =>
      (u = true → ∃ a, w.pinU i = some a) ∧ (u = false → w.uns i ≠ none) ∧
      (way = MntWay.Stay → w.mns i ≠ none) ∧ (way = MntWay.Join → ∃ b, w.pinM i = some b) ∧
      (l = true → w.recU ≠ none ∧ (u = true → w.pinU i = w.recU) ∧ (u = false → w.uns i = w.recU) ∧
        (way = MntWay.Stay → w.recM ≠ none ∧ w.mns i = w.recM) ∧
        (way = MntWay.Join → w.recM ≠ none ∧ w.pinM i = w.recM) ∧
        (way = MntWay.Make → NoLive w))
  | Pc.Run Plan.Inside _ => w.uns i ≠ none ∧ w.mns i ≠ none
  | Pc.Run Plan.Fresh l => l = true → NoLive w
  | Pc.Maps l => w.uns i = some i ∧ w.mns i = some i ∧ (l = true → NoLive w)
  | Pc.Executed Write.Fresh l => w.uns i = some i ∧ w.mns i = some i ∧ (l = true → NoLive w)
  | Pc.Executed Write.Add l =>
      w.uns i ≠ none ∧ w.mns i ≠ none ∧
      (l = true → w.recU ≠ none ∧ w.uns i = w.recU ∧ w.recM ≠ none ∧ w.mns i = w.recM)
  | Pc.Executed Write.NewMnt l =>
      w.uns i ≠ none ∧ w.mns i ≠ none ∧
      (l = true → w.recU ≠ none ∧ w.uns i = w.recU ∧ NoLive w)
  | Pc.Executed Write.Nothing _ => w.uns i ≠ none ∧ w.mns i ≠ none
  | Pc.Entered false | Pc.RegStart | Pc.RegLocked => w.uns i ≠ none ∧ w.mns i ≠ none
  | Pc.RegWrite Write.Add =>
      w.recU ≠ none ∧ w.uns i = w.recU ∧ w.recM ≠ none ∧ w.mns i = w.recM
  | Pc.RegWrite Write.NewMnt => w.recU ≠ none ∧ w.uns i = w.recU ∧ w.mns i ≠ none ∧ NoLive w
  | Pc.RegWrite Write.Fresh => w.uns i ≠ none ∧ w.mns i ≠ none ∧ NoLive w
  | _ => True

/-- The invariant, true of every state a run can reach (`reach_inv`).  In words, field by field:
`excl` the write lock has one holder among the processes that live; `members` a holder that
lives is in the recorded pair; `recU_complete`, `recM_complete`, `pinU_complete`,
`pinM_complete` a namespace that is recorded, or of which a process holds a descriptor, is made
(its id maps are written); `uns_complete`, `mns_complete` so is the namespace a process is in,
unless it is between its `unshare` and its maps; `row_false` a process before its commit has no
row; `phase` what a process knows at each program counter (`Phase`); `rows_exist` once a pair is
recorded some row stays. -/
structure Inv {n : Nat} (g : G n) : Prop where
  excl : ∀ i j, i ≠ j → g.w.alive i = true → g.w.alive j = true →
    heldB (g.pc i) = true → heldB (g.pc j) = false
  members : ∀ j, g.w.live j →
    g.w.recU ≠ none ∧ g.w.uns j = g.w.recU ∧ g.w.recM ≠ none ∧ g.w.mns j = g.w.recM
  recU_complete : ∀ a, g.w.recU = some a → g.w.complete a = true
  recM_complete : ∀ a, g.w.recM = some a → g.w.complete a = true
  pinU_complete : ∀ j a, g.w.pinU j = some a → g.w.complete a = true
  pinM_complete : ∀ j a, g.w.pinM j = some a → g.w.complete a = true
  uns_complete : ∀ j a, NotMaps (g.pc j) → g.w.uns j = some a → g.w.complete a = true
  mns_complete : ∀ j a, NotMaps (g.pc j) → g.w.mns j = some a → g.w.complete a = true
  row_false : ∀ j, RowFalse (g.pc j) → g.w.row j = false
  phase : ∀ i, g.w.alive i = true → Phase g.w i (g.pc i)
  rows_exist : g.w.recU ≠ none → ∃ j, g.w.row j = true

/-- Which program counters hold the write lock, as a table. -/
theorem heldB_eq (pc : Pc) : heldB pc = (match pc with
    | Pc.Locked | Pc.RegLocked | Pc.RegWrite _ => true
    | Pc.Run _ l | Pc.Maps l | Pc.Executed _ l => l
    | _ => false) := by
  cases pc <;> simp [heldB, held]

/-- What a step does to the write lock, and which steps write. -/
structure LockShape (pc : Pc) (r : Step) : Prop where
  begin_ : r.op = Op.Begin → heldB pc = false ∧ heldB r.next = true
  release : (r.op = Op.Abort ∨ ∃ w, r.op = Op.Commit w) → heldB pc = true ∧ heldB r.next = false
  same : r.op ≠ Op.Begin → r.op ≠ Op.Abort → (∀ w, r.op ≠ Op.Commit w) → heldB r.next = heldB pc

/-- What one step does to the write lock (`LockShape`), for every step but the two that end. -/
theorem lock_shape (pc : Pc) (obs : Obs) (r : Step) (hne : pc ≠ Pc.Done ∧ pc ≠ Pc.Failed)
    (h : step pc obs = ok r) : LockShape pc r := by
  cases pc with
  | Start =>
    obtain ⟨p, _, hop, hn, _⟩ := step_start obs r h
    rcases hn with hn | hn <;> constructor <;> simp [hop, hn, heldB_eq]
  | Want => rw [step_want obs r h]; constructor <;> simp [heldB_eq]
  | Locked =>
    obtain ⟨p, _, hop, hn⟩ := step_locked obs r h
    constructor <;> simp [hop, hn, heldB_eq]
  | Run p l =>
    cases p with
    | Inside => rw [step_run_inside obs r l h]; constructor <;> simp [heldB_eq]
    | Fresh => rw [step_run_fresh obs r l h]; constructor <;> simp [heldB_eq]
    | Blocked k => rw [step_run_blocked obs r k l h]; cases l <;> constructor <;> simp [heldB_eq]
    | Join u way => rw [step_run_join obs r u way l h]; constructor <;> simp [heldB_eq]
  | Maps l => rw [step_maps obs r l h]; constructor <;> simp [heldB_eq]
  | Executed w l =>
    rcases step_executed obs r w l h with ⟨hl, hop, hn⟩ | ⟨hl, hr⟩
    · subst hl; rcases hn with hn | ⟨_, hn⟩ <;> constructor <;> simp [hop, hn, heldB_eq]
    · subst hl; subst hr; constructor <;> simp [heldB_eq]
  | Entered rec =>
    obtain ⟨hop, hn⟩ := step_entered obs r rec h
    rcases hn with hn | ⟨_, hn⟩ <;> constructor <;> simp [hop, hn, heldB_eq]
  | RegStart => rw [step_regstart obs r h]; constructor <;> simp [heldB_eq]
  | RegLocked =>
    rcases step_reglocked obs r h with hr | ⟨hr, _⟩ | ⟨hr, _⟩ | ⟨hr, _⟩ <;> subst hr <;>
      constructor <;> simp [heldB_eq]
  | RegWrite w => rw [step_regwrite obs r w h]; constructor <;> simp [heldB_eq]
  | Done => exact absurd rfl hne.1
  | Failed => exact absurd rfl hne.2


section Seen
variable {n : Nat} (w : W n) (rec : Option (Fin n)) (nsOf : Fin n → Option (Fin n))

/-- Nobody that holds a row is where the recorded namespace is, so nobody is seen. -/
theorem seen_absent (hA : ∀ j, w.live j → rec ≠ none ∧ nsOf j = rec)
    (h : w.seen rec nsOf = Seen.Absent) : NoLive w := by
  intro j hj
  obtain ⟨hr, hn⟩ := hA j hj
  unfold W.seen at h
  split at h
  · simp at h
  · split at h
    · simp at h
    · rename_i h1 h2
      cases hh : w.hidden j
      · exact h1 ⟨j, hj, hh, hr, hn⟩
      · exact h2 ⟨j, hj, hh, hr⟩

/-- A look that found a holder had a namespace recorded. -/
theorem seen_found (h : w.seen rec nsOf = Seen.Found) : rec ≠ none := by
  unfold W.seen at h
  split at h
  · rename_i h1; obtain ⟨_, _, _, hr, _⟩ := h1; exact hr
  · split at h <;> simp at h

end Seen

/-- `Phase` of a process stays when the recorded pair, the rows and who lives are as they were and its own namespaces and descriptors too. -/
theorem phase_frame {n : Nat} {w w' : W n} {k : Fin n} {pc : Pc}
    (hrecU : w'.recU = w.recU) (hrecM : w'.recM = w.recM) (hrow : w'.row = w.row)
    (halive : w'.alive = w.alive) (huns : w'.uns k = w.uns k) (hmns : w'.mns k = w.mns k)
    (hpinU : w'.pinU k = w.pinU k) (hpinM : w'.pinM k = w.pinM k)
    (h : Phase w k pc) : Phase w' k pc := by
  have hl : ∀ j, w'.live j ↔ w.live j := by intro j; simp [W.live, hrow, halive]
  have hn : NoLive w → NoLive w' := fun h j hj => h j ((hl j).1 hj)
  cases pc with
  | Run p l => cases p <;> simp_all [Phase]
  | Executed x l => cases x <;> simp_all [Phase]
  | RegWrite x => cases x <;> simp_all [Phase]
  | Entered b => cases b <;> simp_all [Phase]
  | Maps l => simp_all [Phase]
  | _ => simp_all [Phase]

/-- `Phase` of a process that does not hold the lock only speaks of its own namespaces and descriptors. -/
theorem phase_unheld {n : Nat} {w w' : W n} {k : Fin n} {pc : Pc} (hu : heldB pc = false)
    (huns : w'.uns k = w.uns k) (hmns : w'.mns k = w.mns k)
    (hpinU : w'.pinU k = w.pinU k) (hpinM : w'.pinM k = w.pinM k)
    (h : Phase w k pc) : Phase w' k pc := by
  cases pc with
  | Run p l => cases p <;> simp_all [Phase, heldB_eq]
  | Executed x l => cases x <;> simp_all [Phase, heldB_eq]
  | RegWrite x => simp [heldB_eq] at hu
  | Entered b => cases b <;> simp_all [Phase]
  | Maps l => simp_all [Phase, heldB_eq]
  | _ => simp_all [Phase, heldB_eq]

/-- `Phase` of a process stays when others die: fewer holders live, and `NoLive` still holds. -/
theorem phase_die {n : Nat} {w w' : W n} {k : Fin n} {pc : Pc}
    (hrecU : w'.recU = w.recU) (hrecM : w'.recM = w.recM) (hrow : w'.row = w.row)
    (halive : ∀ j, w'.alive j = true → w.alive j = true) (huns : w'.uns k = w.uns k)
    (hmns : w'.mns k = w.mns k) (hpinU : w'.pinU k = w.pinU k) (hpinM : w'.pinM k = w.pinM k)
    (h : Phase w k pc) : Phase w' k pc := by
  have hn : NoLive w → NoLive w' := fun h j hj => h j ⟨halive j hj.1, by simpa [hrow] using hj.2⟩
  cases pc with
  | Run p l => cases p <;> simp_all [Phase]
  | Executed x l => cases x <;> simp_all [Phase]
  | RegWrite x => cases x <;> simp_all [Phase]
  | Entered b => cases b <;> simp_all [Phase]
  | Maps l => simp_all [Phase]
  | _ => simp_all [Phase]


/-- The invariant holds at the start of a run. -/
theorem inv_init {n : Nat} (g : G n) (h : Init g) : Inv g := by
  obtain ⟨hpc, hU, hM, hrow, hal, huns, hmns, hpU, hpM, hc⟩ := h
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro i j _ _ _ hh; simp [hpc, heldB_eq] at hh
  · intro j hj; simp [W.live, hrow] at hj
  · intro a h; simp [hU] at h
  · intro a h; simp [hM] at h
  · intro j a h; simp [hpU] at h
  · intro j a h; simp [hpM] at h
  · intro j a _ h; simp [huns] at h
  · intro j a _ h; simp [hmns] at h
  · intro j _; exact hrow j
  · intro i _; simp [hpc, Phase]
  · intro h; simp [hU] at h

/-- The death of a process keeps the invariant. -/
theorem inv_die {n : Nat} {g g' : G n} (hI : Inv g) (hm : Die g g') : Inv g' := by
  cases hm with
  | die i hal =>
  obtain ⟨hex, hmem, hrU, hrM, hpU, hpM, hunsc, hmnsc, hrow, hph, hrx⟩ := hI
  have hsub : ∀ j, Function.update g.w.alive i false j = true → g.w.alive j = true := by
    intro j; simp only [Function.update_apply]; split <;> simp_all
  refine ⟨?_, ?_, hrU, hrM, hpU, hpM, hunsc, hmnsc, hrow, ?_, hrx⟩
  · intro a b hab ha hb hh
    exact hex a b hab (hsub a ha) (hsub b hb) hh
  · intro j hj
    exact hmem j ⟨hsub j hj.1, hj.2⟩
  · intro k hk
    have hk' := hsub k hk
    exact phase_die (w := g.w) rfl rfl rfl hsub rfl rfl rfl rfl (hph k hk')

end TreeCore
