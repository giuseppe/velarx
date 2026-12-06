-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the invariant of the rename program, kept by every step of every actor,
-- and the facts of Spec.lean (section "A rename") about every order of N renames, proved from it.
-- Why it is needed: Theorems.lean ties each claim to its proof here.
-- Read before this file: Spec.lean, RenameModel.lean, crates/lock-core/src/rename.rs.
import LockCore.RenameModel
open Aeneas Aeneas.Std Result velarx_lock_core
namespace LockCore.Rename

/-- Every step returns. -/
theorem step_returns (pc : rename.Pc) (obs : rename.Obs) : ∃ r, rename.step pc obs = ok r := by
  rcases obs with ⟨row, users, free⟩
  cases pc <;> cases row <;> cases users <;> cases free <;>
    simp [rename.step, rename.go, volume.rename_verdict, volume.volumes_mode]

/-- What the program does with the lock, from the program alone: a lock is taken by an actor that
holds nothing and holds it exclusive after, what is let go is held, and every other step keeps it. -/
theorem lock_shape (pc : rename.Pc) (obs : rename.Obs) (r : rename.Step)
    (h : rename.step pc obs = ok r) :
    (∀ m, r.op = rename.Op.Lock m → m = Mode.Exclusive ∧ holdOf pc = Hold.No ∧
        holdOf r.next = Hold.Exclusive) ∧
    (r.op = rename.Op.Unlock → holdOf pc = Hold.Exclusive ∧ holdOf r.next = Hold.No) ∧
    ((∀ m, r.op ≠ rename.Op.Lock m) → r.op ≠ rename.Op.Unlock → holdOf r.next = holdOf pc) := by
  rcases obs with ⟨row, users, free⟩
  cases pc <;> cases row <;> cases users <;> cases free <;>
    simp [rename.step, rename.go, volume.rename_verdict, volume.volumes_mode] at h <;>
    subst h <;> simp [holdOf, rename.held]

/-- What a step does that matters to the world, from the program alone: the move of the directory
is taken from `Check` when the volume goes (a row, no container row, the new name free), the replace
of the row from `Moved`; nothing else touches a name. -/
theorem world_shape (pc : rename.Pc) (obs : rename.Obs) (r : rename.Step)
    (h : rename.step pc obs = ok r) :
    (r.op = rename.Op.MoveDir ↔
        (pc = rename.Pc.Check ∧ obs.row = true ∧ obs.users = false ∧ obs.free = true)) ∧
    (r.op = rename.Op.MoveRow ↔ pc = rename.Pc.Moved) ∧
    (r.next = rename.Pc.Moved ↔ r.op = rename.Op.MoveDir) := by
  rcases obs with ⟨row, users, free⟩
  cases pc <;> cases row <;> cases users <;> cases free <;>
    simp [rename.step, rename.go, volume.rename_verdict, volume.volumes_mode] at h <;>
    subst h <;> simp

/-- What holds of every state a run can reach: the lock excludes (`excl`); an actor between the move
of the directory and the replace of the row (`Moved`) finds the directory at the new name, the row
at the old one, no container row on the volume and no row at the new name (`moved`); a name is whole
unless an actor in `Moved` is working on it (`rest`); a container row is on a volume that is there
(`mounted`); no actor asks for its own name (`apart`). -/
structure Inv {n : Nat} (g : G n) : Prop where
  excl : ∀ i j, i ≠ j → holdOf (g.pc i) = Hold.Exclusive → holdOf (g.pc j) = Hold.No
  moved : ∀ i, g.pc i = rename.Pc.Moved →
    (g.ws (g.src i)).dir = false ∧ (g.ws (g.src i)).row = true ∧ (g.ws (g.src i)).users = false ∧
    (g.ws (g.dst i)).dir = true ∧ (g.ws (g.dst i)).row = false ∧ (g.ws (g.dst i)).users = false
  rest : ∀ a, (∀ i, g.pc i = rename.Pc.Moved → a ≠ g.src i ∧ a ≠ g.dst i) → Consistent (g.ws a)
  mounted : ∀ a, (g.ws a).users = true → (g.ws a).row = true ∧ (g.ws a).dir = true
  apart : ∀ i, g.src i ≠ g.dst i

theorem inv_init {n : Nat} (g : G n) (h : Init g) : Inv g := by
  obtain ⟨hs, hd, hc⟩ := h
  refine ⟨?_, ?_, fun a _ => hc a, ?_, hd⟩
  · intro i j _ h; simp [hs i, holdOf, rename.held] at h
  · intro i h; simp [hs i] at h
  · intro a hu; have := hc a; simp_all [Consistent]

/-- The names an actor asks for do not change in a step. -/
@[simp] theorem after_src {n} (g : G n) (i : Fin n) (r : rename.Step) (j : Fin n) :
    (g.after i r).src j = g.src j := rfl

@[simp] theorem after_dst {n} (g : G n) (i : Fin n) (r : rename.Step) (j : Fin n) :
    (g.after i r).dst j = g.dst j := rfl

/-- Every step is one of six: the lock is taken, the volume goes (the directory is moved), the
rename is refused, the row is replaced, the lock is let go, or the actor is done. -/
theorem step_cases (pc : rename.Pc) (obs : rename.Obs) (r : rename.Step)
    (h : rename.step pc obs = ok r) :
    (pc = rename.Pc.Start ∧ r.op = rename.Op.Lock Mode.Exclusive ∧ r.next = rename.Pc.Check) ∨
    (pc = rename.Pc.Check ∧ obs.row = true ∧ obs.users = false ∧ obs.free = true ∧
      r.op = rename.Op.MoveDir ∧ r.next = rename.Pc.Moved) ∨
    (pc = rename.Pc.Check ∧ ¬ (obs.row = true ∧ obs.users = false ∧ obs.free = true) ∧
      r.op = rename.Op.Nop ∧ r.next = rename.Pc.Refused) ∨
    (pc = rename.Pc.Moved ∧ r.op = rename.Op.MoveRow ∧ r.next = rename.Pc.Rowed) ∨
    ((pc = rename.Pc.Rowed ∨ pc = rename.Pc.Refused) ∧ r.op = rename.Op.Unlock ∧
      r.next = rename.Pc.Done) ∨
    (pc = rename.Pc.Done ∧ r.op = rename.Op.Nop ∧ r.next = rename.Pc.Done) := by
  rcases obs with ⟨row, users, free⟩
  cases pc <;> cases row <;> cases users <;> cases free <;>
    simp [rename.step, rename.go, volume.rename_verdict, volume.volumes_mode] at h <;>
    subst h <;> simp

/-- Every step of an actor that can take it keeps the invariant. -/
theorem inv_move {n : Nat} {g g' : G n} (hI : Inv g) (hm : Move g g') : Inv g' := by
  obtain ⟨i, r, hne, hs, hgr⟩ := hm
  have hcases := step_cases _ _ _ hs
  obtain ⟨hex, hmoved, hrest, hmounted, hapart⟩ := hI
  have hpc : ∀ j, (g.after i r).pc j = if j = i then r.next else g.pc j := fun _ => rfl
  have hws : ∀ a, (g.after i r).ws a = g.apply i r.op a := fun _ => rfl
  have hobs : g.obs i = ⟨(g.ws (g.src i)).row, (g.ws (g.src i)).users,
      !(g.ws (g.dst i)).row && !(g.ws (g.dst i)).dir⟩ := rfl
  have hHold : ∀ pc, (pc = rename.Pc.Moved ∨ pc = rename.Pc.Check ∨ pc = rename.Pc.Rowed ∨
      pc = rename.Pc.Refused) → holdOf pc = Hold.Exclusive := by
    intro pc h; rcases h with h | h | h | h <;> subst h <;> simp [holdOf, rename.held]
  have hNo : ∀ pc, (pc = rename.Pc.Start ∨ pc = rename.Pc.Done) → holdOf pc = Hold.No := by
    intro pc h; rcases h with h | h <;> subst h <;> simp [holdOf, rename.held]
  -- (a mover holds the lock exclusive: no other actor is a mover, a check or at the end of a rename)
  have hnomover : ∀ j, j ≠ i → holdOf (g.pc i) = Hold.Exclusive → g.pc j ≠ rename.Pc.Moved := by
    intro j hji hx hj
    have := hex i j (Ne.symm hji) hx
    rw [hHold _ (Or.inl hj)] at this
    exact absurd this (by simp)
  rcases hcases with ⟨hp, ho, hn⟩ | ⟨hp, hr, hu, hf, ho, hn⟩ | ⟨hp, hv, ho, hn⟩ | ⟨hp, ho, hn⟩ |
      ⟨hp, ho, hn⟩ | ⟨hp, ho, hn⟩
  · -- the lock is taken
    have hg := hgr _ ho
    have hg' : ∀ j, j ≠ i → holdOf (g.pc j) = Hold.No := by
      intro j hji; have := hg j hji
      cases h : holdOf (g.pc j) <;> simp_all [Volume.Grants]
    refine ⟨?_, ?_, ?_, ?_, ?_⟩
    · intro a b hab ha
      simp only [hpc] at ha ⊢
      by_cases hai : a = i <;> by_cases hbi : b = i <;> simp_all [hHold, hNo]
    · intro j hj
      simp only [hpc, hws, ho, G.apply, after_src, after_dst] at hj ⊢
      by_cases hji : j = i <;> simp_all
    · intro a ha
      simp only [hws, ho, G.apply, after_src, after_dst]
      apply hrest a
      intro j hj
      by_cases hji : j = i <;> simp_all
    · intro a hu; simp only [hws, ho, G.apply, after_src, after_dst] at hu ⊢; exact hmounted a hu
    · exact hapart
  · -- the directory is moved
    have hx : holdOf (g.pc i) = Hold.Exclusive := hHold _ (Or.inr (Or.inl hp))
    have hnm := hnomover
    simp only [hobs] at hr hu hf
    have hdst : (g.ws (g.dst i)).row = false ∧ (g.ws (g.dst i)).dir = false := by
      revert hf; cases (g.ws (g.dst i)).row <;> cases (g.ws (g.dst i)).dir <;> simp
    have hsrc : (g.ws (g.src i)).dir = true := by
      have := (hrest (g.src i) (fun j hj => by
        by_cases hji : j = i
        · subst hji; simp_all
        · exact absurd hj (hnm j hji hx))).1
      simp_all
    have hdu : (g.ws (g.dst i)).users = false := by
      by_contra hc
      have := (hmounted _ (by simpa using hc)).1
      simp_all
    refine ⟨?_, ?_, ?_, ?_, hapart⟩
    · intro a b hab ha
      simp only [hpc, hn] at ha ⊢
      by_cases hai : a = i <;> by_cases hbi : b = i
      · simp_all
      · simp only [hai, hbi, ite_true, ite_false] at ha ⊢
        subst hai
        exact hex a b hab hx
      · simp only [hai, hbi, ite_true, ite_false] at ha ⊢
        subst hbi
        have := hex a b hab ha
        simp_all
      · simp only [hai, hbi, ite_false] at ha ⊢
        exact hex a b hab ha
    · intro j hj
      simp only [hpc, hn] at hj
      by_cases hji : j = i
      · subst hji
        simp only [hws, ho, G.apply, after_src, after_dst]
        have ha1 := hapart j
        have ha2 : g.dst j ≠ g.src j := fun h => ha1 h.symm
        simp_all
      · simp only [hji, ite_false] at hj
        exact absurd hj (hnm j hji hx)
    · intro a ha
      simp only [hws, ho, G.apply, after_src, after_dst]
      have hnj : a ≠ g.src i ∧ a ≠ g.dst i := by
        have := ha i (by simp [hpc, hn])
        exact this
      simp only [hnj.1, hnj.2, ite_false]
      apply hrest a
      intro j hj
      by_cases hji : j = i
      · subst hji; simp_all
      · exact absurd hj (hnm j hji hx)
    · intro a hu'
      simp only [hws, ho, G.apply, after_src, after_dst] at hu' ⊢
      by_cases h1 : a = g.src i
      · simp_all
      · by_cases h2 : a = g.dst i
        · simp_all
        · simp_all
  · -- the rename is refused
    have hx : holdOf (g.pc i) = Hold.Exclusive := hHold _ (Or.inr (Or.inl hp))
    refine ⟨?_, ?_, ?_, ?_, hapart⟩
    · intro a b hab ha
      simp only [hpc, hn] at ha ⊢
      by_cases hai : a = i <;> by_cases hbi : b = i
      · simp_all
      · simp only [hai, hbi, ite_true, ite_false] at ha ⊢
        subst hai
        exact hex a b hab hx
      · simp only [hai, hbi, ite_true, ite_false] at ha ⊢
        subst hbi
        have := hex a b hab ha
        simp_all
      · simp only [hai, hbi, ite_false] at ha ⊢
        exact hex a b hab ha
    · intro j hj
      simp only [hpc, hn] at hj
      by_cases hji : j = i
      · subst hji; simp_all
      · simp only [hji, ite_false] at hj
        simpa [hws, ho, G.apply, after_src, after_dst] using hmoved j hj
    · intro a ha
      simp only [hws, ho, G.apply, after_src, after_dst]
      apply hrest a
      intro j hj
      by_cases hji : j = i
      · subst hji; simp_all
      · have := ha j (by simpa [hpc, hji] using hj)
        exact this
    · intro a hu; simp only [hws, ho, G.apply, after_src, after_dst] at hu ⊢; exact hmounted a hu
  · -- the row is replaced
    have hx : holdOf (g.pc i) = Hold.Exclusive := hHold _ (Or.inl hp)
    obtain ⟨m1, m2, m3, m4, m5, m6⟩ := hmoved i hp
    have hnm := hnomover
    refine ⟨?_, ?_, ?_, ?_, hapart⟩
    · intro a b hab ha
      simp only [hpc, hn] at ha ⊢
      by_cases hai : a = i <;> by_cases hbi : b = i
      · simp_all
      · simp only [hai, hbi, ite_true, ite_false] at ha ⊢
        subst hai
        exact hex a b hab hx
      · simp only [hai, hbi, ite_true, ite_false] at ha ⊢
        subst hbi
        have := hex a b hab ha
        simp_all
      · simp only [hai, hbi, ite_false] at ha ⊢
        exact hex a b hab ha
    · intro j hj
      simp only [hpc, hn] at hj
      by_cases hji : j = i
      · subst hji; simp_all
      · simp only [hji, ite_false] at hj
        exact absurd hj (hnm j hji hx)
    · intro a ha
      simp only [hws, ho, G.apply, after_src, after_dst]
      by_cases h1 : a = g.src i
      · simp [h1, Consistent, m1, m3]
      · by_cases h2 : a = g.dst i
        · simp [h2, hapart i |>.symm, Consistent, m4, m6]
        · simp only [h1, h2, ite_false]
          apply hrest a
          intro j hj
          by_cases hji : j = i
          · subst hji; exact ⟨h1, h2⟩
          · exact absurd hj (hnm j hji hx)
    · intro a hu
      simp only [hws, ho, G.apply, after_src, after_dst] at hu ⊢
      by_cases h1 : a = g.src i
      · simp_all
      · by_cases h2 : a = g.dst i
        · simp_all
        · simp_all
  · -- the lock is let go
    have hx : holdOf (g.pc i) = Hold.Exclusive := hHold _ (by rcases hp with h | h <;> simp [h])
    have hnm := hnomover
    have hnot : g.pc i ≠ rename.Pc.Moved := by rcases hp with h | h <;> simp [h]
    refine ⟨?_, ?_, ?_, ?_, hapart⟩
    · intro a b hab ha
      simp only [hpc, hn] at ha ⊢
      by_cases hai : a = i <;> by_cases hbi : b = i
      · simp_all
      · simp only [hai, hbi, ite_true, ite_false] at ha
        subst hai
        simp [holdOf, rename.held] at ha
      · simp only [hai, hbi, ite_true, ite_false] at ha ⊢
        subst hbi
        simp [holdOf, rename.held]
      · simp only [hai, hbi, ite_false] at ha ⊢
        exact hex a b hab ha
    · intro j hj
      simp only [hpc, hn] at hj
      by_cases hji : j = i
      · subst hji; simp_all
      · simp only [hji, ite_false] at hj
        simpa [hws, ho, G.apply, after_src, after_dst] using hmoved j hj
    · intro a ha
      simp only [hws, ho, G.apply, after_src, after_dst]
      apply hrest a
      intro j hj
      by_cases hji : j = i
      · subst hji; exact absurd hj hnot
      · exact ha j (by simpa [hpc, hji] using hj)
    · intro a hu; simp only [hws, ho, G.apply, after_src, after_dst] at hu ⊢; exact hmounted a hu
  · exact absurd hp hne

/-- Every state a run can reach has the invariant. -/
theorem reach_inv {n : Nat} {g : G n} (h : Reach g) : Inv g := by
  induction h with
  | init g h => exact inv_init g h
  | step _ hm ih => exact inv_move ih hm

end LockCore.Rename
