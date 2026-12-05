-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the invariant of the lease protocol, kept by every step of every actor,
-- and the facts of Spec.lean about every order of the steps of N actors, proved from it.
-- Why it is needed: Theorems.lean ties each claim to its proof here.
-- Read before this file: Spec.lean, LeaseModel.lean, crates/lock-core/src/lease.rs.
import LockCore.LeaseModel
open Aeneas Aeneas.Std Result velarx_lock_core
namespace LockCore.Lease

/-- Every step returns. -/
theorem step_returns (pc : lease.Pc) (obs : lease.Obs) : ∃ r, lease.step pc obs = ok r := by
  rcases obs with ⟨d, s, f, l, p⟩
  cases pc <;> cases d <;> cases s <;> cases f <;> cases l <;> cases p <;>
    simp [lease.step, lease.go, lease.check, lease.sweep_may_remove]

/-- What a step is, from the program alone. -/
structure Shape (pc : lease.Pc) (obs : lease.Obs) (r : lease.Step) : Prop where
  lock : (r.op = lease.Op.Lock ∨ r.op = lease.Op.TryLock) →
    lockedB pc = false ∧ lockedB r.next = true
  unlock : r.op = lease.Op.Unlock → lockedB r.next = false
  same : r.op ≠ lease.Op.Lock → r.op ≠ lease.Op.TryLock → r.op ≠ lease.Op.Unlock →
    lockedB r.next = lockedB pc
  open_ : r.op = lease.Op.OpenLease → obs.dir = true ∧ lockedB pc = false ∧ lockedB r.next = false
  remove : r.op = lease.Op.RemoveStaging → Removing pc
  leased_next : Leased r.next → Leased pc ∨ (pc = lease.Pc.PullerLocked ∧ obs.same_inode = true)
  removing_next : Removing r.next → pc = lease.Pc.SweeperLocked ∧ obs.same_inode = true ∧
    obs.lazily_staged = false ∧ obs.pinned = false
  leased_pc : Leased pc → lockedB pc = true ∧ r.op ≠ lease.Op.OpenLease ∧
    r.op ≠ lease.Op.MakeDir ∧ r.op ≠ lease.Op.RemoveStaging
  removing_pc : Removing pc → lockedB pc = true ∧ r.op = lease.Op.RemoveStaging
  leased_locked : Leased pc → lockedB pc = true
  locks_only_lock : lockedB pc = false → lockedB r.next = true →
    (r.op = lease.Op.Lock ∨ r.op = lease.Op.TryLock)

theorem shape (pc : lease.Pc) (obs : lease.Obs) (r : lease.Step)
    (h : lease.step pc obs = ok r) : Shape pc obs r := by
  rcases obs with ⟨d, s, f, l, p⟩
  cases pc <;> cases d <;> cases s <;> cases f <;> cases l <;> cases p <;>
    simp [lease.step, lease.go, lease.check, lease.sweep_may_remove] at h <;> subst h <;>
    constructor <;> simp [Leased, Removing, lockedB, lease.locked]

theorem kinds_differ (pc : lease.Pc) :
    (Removing pc → ¬ Leased pc ∧ pc ≠ lease.Pc.PullerLocked ∧ pc ≠ lease.Pc.SweeperLocked) ∧
    (Leased pc → pc ≠ lease.Pc.PullerLocked ∧ pc ≠ lease.Pc.SweeperLocked) := by
  cases pc <;> simp [Leased, Removing]

theorem locked_of (pc : lease.Pc) :
    (Leased pc → lockedB pc = true) ∧ (Removing pc → lockedB pc = true) := by
  cases pc <;> simp [Leased, Removing, lockedB, lease.locked]

structure Inv {n : Nat} (g : G n) : Prop where
  excl : ∀ i j, i ≠ j → lockedB (g.pc i) = true → lockedB (g.pc j) = true → g.fd i ≠ g.fd j
  leased : ∀ i, Leased (g.pc i) → g.w.dir = true ∧ g.w.lease = some (g.fd i)
  removing : ∀ i, Removing (g.pc i) → g.w.dir = true ∧ g.w.lease = some (g.fd i)
  file_dir : ∀ k, g.w.lease = some k → g.w.dir = true

theorem inv_init {n : Nat} (g : G n) (h : Init g) : Inv g := by
  obtain ⟨hs, hd, hl⟩ := h
  have hr : ∀ i, lockedB (g.pc i) = false ∧ ¬ Leased (g.pc i) ∧ ¬ Removing (g.pc i) := by
    intro i
    have := hs i
    revert this
    cases g.pc i <;> simp [AtStart, lockedB, lease.locked, Leased, Removing]
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro i j _ h; simp [(hr i).1] at h
  · intro i h; exact absurd h (hr i).2.1
  · intro i h; exact absurd h (hr i).2.2
  · intro k h; simp [hl] at h

theorem inv_move {n : Nat} {g g' : G n} (hI : Inv g) (hm : Move g g') : Inv g' := by
  obtain ⟨i, free, lazily, pinned, r, hne, hfree, hs, hgl, hgt⟩ := hm
  obtain ⟨sLock, sUnlock, sSame, sOpen, sRemove, sLeasedNext, sRemovingNext, sLeasedPc,
    sRemovingPc, sLeasedLocked, sLocksOnlyLock⟩ := shape _ _ _ hs
  obtain ⟨hex, hleased, hremoving, hfile⟩ := hI
  have hpc : ∀ j, (g.after i r).pc j = if j = i then r.next else g.pc j := fun _ => rfl
  have hfd : ∀ j, (g.after i r).fd j = if j = i then
      (match r.op with | lease.Op.OpenLease => g.w.lease.getD g.w.fresh | _ => g.fd j)
      else g.fd j := fun _ => rfl
  have hw : (g.after i r).w = g.w.apply r.op := rfl
  have hfree' : (r.op = lease.Op.Lock ∨ r.op = lease.Op.TryLock) → LockFree g i := by
    rintro (h | h)
    · exact hgl h
    · exact hgt h
  have hdif := kinds_differ
  have hlk := locked_of
  have hsame : (g.obs i free lazily pinned).same_inode = true → g.w.lease = some (g.fd i) := by
    intro h; simpa [G.obs] using h
  have hdobs : (g.obs i free lazily pinned).dir = g.w.dir := rfl
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro a b hab ha hb
    simp only [hpc, hfd] at ha hb ⊢
    cases hop : r.op <;> simp only [W.apply, hop, Option.getD] at * <;> grind [LockFree]
  · intro j hj
    simp only [hpc, hfd] at hj ⊢
    rw [hw]
    cases hop : r.op <;> simp only [W.apply, hop, Option.getD] at * <;> grind [LockFree]
  · intro j hj
    simp only [hpc, hfd] at hj ⊢
    rw [hw]
    cases hop : r.op <;> simp only [W.apply, hop, Option.getD] at * <;> grind [LockFree]
  · intro k hk
    rw [hw] at hk ⊢
    cases hop : r.op <;> simp only [W.apply, hop, Option.getD] at * <;> grind [LockFree]

theorem reach_inv {n : Nat} {g : G n} (h : Reach g) : Inv g := by
  induction h with
  | init g h => exact inv_init g h
  | step _ hm ih => exact inv_move ih hm

end LockCore.Lease
