-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the invariant of the volume protocol for every order of N actors on M
-- volume names, any of them dying at any step, kept by every move; and, from it, the facts the
-- claims of Spec.lean (section "Deaths and names") and of VolumeInv.lean are made of.
-- Why it is needed: Theorems.lean ties each claim to its proof here.
-- Read before this file: Spec.lean, CrashModel.lean, VolumeShape.lean.
import LockCore.VolumeShape
import LockCore.CrashModel
open Aeneas Aeneas.Std Result velarx_lock_core
namespace LockCore.Crash
open LockCore.Volume

/-- What holds of every state a run can reach.  In the words of the Rust: the lock a live actor
holds excludes the others (`excl`); an actor between the directory and the row of a volume it
makes (`Made`), or between the move of the directory and the delete of the row (`Moved`), or
that deleted the row and not yet let go (`Gone`), finds the world as its step left it, and one
such actor at most is at a name (`made_one`); a directory with no row, or a row with no
directory, is there only because an actor, alive or dead, stopped between the two writes
(`dir_only`, `row_only`); a container row names a volume that has its directory and its row
(`mounted`); a container create that holds its volume finds it whole (`holding`).  An actor that
died is the one the `pc` of which says where it stopped: it holds no lock and is not asked of
what it finds, but what it left is accounted for. -/
structure Inv {n : Nat} (g : F n) : Prop where
  excl : ∀ i j, i ≠ j → ∀ l, g.holds i l = Hold.Exclusive → g.holds j l = Hold.No
  made : ∀ i, g.died i = false → Made (g.pc i) →
    (g.ws (g.nm i)).dir = true ∧ (g.ws (g.nm i)).row = false
  made_one : ∀ i j, g.died i = false → g.died j = false → Made (g.pc i) → Made (g.pc j) →
    g.nm i = g.nm j → i = j
  moved : ∀ i, g.died i = false → Moved (g.pc i) →
    (g.ws (g.nm i)).dir = false ∧ (g.ws (g.nm i)).row = true ∧ (g.ws (g.nm i)).users = false
  gone : ∀ i, g.died i = false → Gone (g.pc i) →
    (g.ws (g.nm i)).dir = false ∧ (g.ws (g.nm i)).row = false ∧ (g.ws (g.nm i)).users = false
  dir_only : ∀ a, (g.ws a).dir = true → (g.ws a).row = false → ∃ i, Made (g.pc i) ∧ g.nm i = a
  row_only : ∀ a, (g.ws a).row = true → (g.ws a).dir = false → ∃ i, Moved (g.pc i) ∧ g.nm i = a
  mounted : ∀ a, (g.ws a).users = true → (g.ws a).dir = true ∧ (g.ws a).row = true
  holding : ∀ i, g.died i = false → Holding (g.pc i) →
    (g.ws (g.nm i)).dir = true ∧ (g.ws (g.nm i)).row = true

/-- A run starts in a state that has the invariant. -/
theorem inv_init {n : Nat} (g : F n) (h : Init g) : Inv g := by
  obtain ⟨hs, hal, hc⟩ := h
  have hr : ∀ i, holds (g.pc i) volume.Lock.Storage = Hold.No ∧
      holds (g.pc i) volume.Lock.Volumes = Hold.No ∧ ¬ Made (g.pc i) ∧ ¬ Moved (g.pc i) ∧
      ¬ Gone (g.pc i) ∧ ¬ Holding (g.pc i) := by
    intro i
    have := hs i
    revert this
    cases g.pc i <;> simp [AtStart, holds, volume.held, Made, Moved, Gone, Holding]
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro i j _ l h
    simp only [F.holds, hal] at h ⊢
    cases l <;> simp_all
  · intro i _ h; exact absurd h (hr i).2.2.1
  · intro i j _ _ h; exact absurd h (hr i).2.2.1
  · intro i _ h; exact absurd h (hr i).2.2.2.1
  · intro i _ h; exact absurd h (hr i).2.2.2.2.1
  · intro a hd hrow; have := hc a; simp_all [Consistent]
  · intro a hrow hd; have := hc a; simp_all [Consistent]
  · intro a hu; have := hc a; simp_all [Consistent]
  · intro i _ h; exact absurd h (hr i).2.2.2.2.2

/-- A death keeps the invariant: the actor that died holds nothing from then on, what it left in
the world is accounted for by its `pc`, which stays. -/
theorem inv_die {n : Nat} {g : F n} (i : Fin n) (hI : Inv g) :
    Inv (g.kill i) := by
  simp only [F.kill]
  obtain ⟨hex, hmade, hone, hmoved, hgone, hdir, hrow, hmounted, hhold⟩ := hI
  refine ⟨?_, ?_, ?_, ?_, ?_, hdir, hrow, hmounted, ?_⟩
  · intro a b hab l ha
    simp only [F.holds] at ha ⊢
    by_cases hai : a = i
    · simp [hai] at ha
    · by_cases hbi : b = i
      · simp [hbi]
      · simp only [hai, hbi, ite_false] at ha ⊢
        exact hex a b hab l (by simpa [F.holds] using ha)
  · intro j hj; simp only at hj; by_cases hji : j = i <;> simp_all
  · intro a b ha hb hma hmb hnm
    by_cases hai : a = i
    · simp [hai] at ha
    · by_cases hbi : b = i
      · simp [hbi] at hb
      · exact hone a b (by simpa [hai] using ha) (by simpa [hbi] using hb) hma hmb hnm
  · intro j hj; by_cases hji : j = i <;> simp_all
  · intro j hj; by_cases hji : j = i <;> simp_all
  · intro j hj; by_cases hji : j = i <;> simp_all

/-- An actor that held the volumes lock exclusive at the end of the removal of a volume (or
that refused it) goes on to the check of another name with the lock still held: it holds what it
held, and it is not at any of the places the invariant speaks of. -/
theorem inv_next_name {n : Nat} {g : F n} (i : Fin n) (s : Bool) (b : Nat) (hI : Inv g)
    (hal : g.died i = false)
    (hpc : g.pc i = volume.Pc.RemoveRowGone s ∨ g.pc i = volume.Pc.RemoveRefused s) :
    Inv (g.goNext i s b) := by
  simp only [F.goNext]
  obtain ⟨hex, hmade, hone, hmoved, hgone, hdir, hrow, hmounted, hhold⟩ := hI
  have hh : ∀ l, holds (volume.Pc.RemoveCheck s) l = holds (g.pc i) l := by
    intro l; rcases hpc with h | h <;> rw [h] <;> cases l <;> simp [holds, volume.held]
  have hnot : ¬ Made (volume.Pc.RemoveCheck s) ∧ ¬ Moved (volume.Pc.RemoveCheck s) ∧
      ¬ Gone (volume.Pc.RemoveCheck s) ∧ ¬ Holding (volume.Pc.RemoveCheck s) := by
    simp [Made, Moved, Gone, Holding]
  have hold : ¬ Made (g.pc i) ∧ ¬ Moved (g.pc i) ∧ ¬ Holding (g.pc i) := by
    rcases hpc with h | h <;> rw [h] <;> simp [Made, Moved, Holding]
  have hF : ∀ j l, (g.goNext i s b).holds j l = g.holds j l := by
    intro j l; by_cases hji : j = i
    · subst hji; simp [F.goNext, F.holds, hal, hh]
    · simp [F.goNext, F.holds, hji]
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, hmounted, ?_⟩
  · intro a c hac l ha; simp only [F.goNext] at hF; rw [hF] at ha ⊢; exact hex a c hac l ha
  · intro j hj hm; by_cases hji : j = i
    · subst hji; simp_all
    · simp only [hji, ite_false] at hm ⊢; exact hmade j hj hm
  · intro j k hj hk hmj hmk hnm
    by_cases hji : j = i
    · subst hji; simp_all
    · by_cases hki : k = i
      · subst hki; simp_all
      · simp only [hji, hki, ite_false] at hmj hmk hnm
        exact hone j k hj hk hmj hmk hnm
  · intro j hj hm; by_cases hji : j = i
    · subst hji; simp_all
    · simp only [hji, ite_false] at hm ⊢; exact hmoved j hj hm
  · intro j hj hm; by_cases hji : j = i
    · subst hji; simp_all
    · simp only [hji, ite_false] at hm ⊢; exact hgone j hj hm
  · intro a hd hr
    obtain ⟨j, hj, hjn⟩ := hdir a hd hr
    refine ⟨j, ?_, ?_⟩ <;> by_cases hji : j = i <;> simp_all
  · intro a hr hd
    obtain ⟨j, hj, hjn⟩ := hrow a hr hd
    refine ⟨j, ?_, ?_⟩ <;> by_cases hji : j = i <;> simp_all
  · intro j hj hm; by_cases hji : j = i
    · subst hji; simp_all
    · simp only [hji, ite_false] at hm ⊢; exact hhold j hj hm

-- (nine fields of the invariant times the eleven steps of an actor: `grind` closes each, and
-- together they need more than the default budget of one declaration)
set_option maxHeartbeats 1600000 in
/-- A step of an actor that is alive keeps the invariant.  The proof follows the Rust step by step:
what the step does to the locks is `held_is_taken` (VolumeTable.lean), what it needs of the world
and leaves of it is `shape` (VolumeShape.lean); only the volume of the actor's name changes (but
for the check, which changes every name and runs alone), so the actors of the other names keep
what they found. -/
theorem inv_step {n : Nat} {g : F n} {i : Fin n} {r : volume.Step} (hI : Inv g)
    (hE : g.Enabled i r) : Inv (g.after i r) := by
  obtain ⟨hal, hne, hs, hgr⟩ := hE
  have hs' : volume.step (g.pc i) ⟨(g.ws (g.nm i)).row, (g.ws (g.nm i)).dir,
      (g.ws (g.nm i)).users⟩ = ok r := hs
  have ⟨hT, hU, hK⟩ := held_is_taken _ _ _ hs
  have hC := changes_need_the_lock _ _ _ hs
  obtain ⟨sMadeNext, sMakeDir, sStoreRow, sMovedNext, sMoveAway, sDeleteRow, sGoneNext, sInsert,
    sHoldingNext, sMadeEnds, sMovedEnds, sGoneEnds, sCheck⟩ := shape _ _ _ _ _ hs'
  obtain ⟨hex, hmade, hone, hmoved, hgone, hdir, hrow, hmounted, hhold⟩ := hI
  have hpc : ∀ j, (g.after i r).pc j = if j = i then r.next else g.pc j := fun _ => rfl
  have hws : ∀ a, (g.after i r).ws a = g.apply i r.op a := fun _ => rfl
  have hnm : ∀ j, (g.after i r).nm j = g.nm j := fun _ => rfl
  have hdied : ∀ j, (g.after i r).died j = g.died j := fun _ => rfl
  have hhi : ∀ l, g.holds i l = holds (g.pc i) l := by intro l; simp [F.holds, hal]
  have hof : ∀ j, g.died j = false →
      (Made (g.pc j) → holds (g.pc j) volume.Lock.Volumes = Hold.Shared) ∧
      (Holding (g.pc j) → holds (g.pc j) volume.Lock.Volumes = Hold.Shared) ∧
      (Moved (g.pc j) → holds (g.pc j) volume.Lock.Volumes = Hold.Exclusive) ∧
      (Gone (g.pc j) → holds (g.pc j) volume.Lock.Volumes = Hold.Exclusive) :=
    fun j _ => holds_of_pc (g.pc j)
  have hdif := kinds_differ
  -- (the others do not hold the volumes lock when the actor holds it exclusive)
  have halone : holds (g.pc i) volume.Lock.Volumes = Hold.Exclusive → ∀ j, j ≠ i →
      g.died j = false → ¬ Made (g.pc j) ∧ ¬ Moved (g.pc j) ∧ ¬ Gone (g.pc j) ∧ ¬ Holding (g.pc j) := by
    intro hx j hji hj
    have hno := hex i j (Ne.symm hji) volume.Lock.Volumes (by rw [hhi]; exact hx)
    simp only [F.holds, hj] at hno
    have := hof j hj
    refine ⟨fun h => ?_, fun h => ?_, fun h => ?_, fun h => ?_⟩ <;> simp_all
  have hvol1 : ∀ j, j ≠ i → g.died j = false → (Moved (g.pc j) ∨ Gone (g.pc j)) →
      holds (g.pc i) volume.Lock.Volumes = Hold.No := by
    intro j hji hj hmg
    have hx : g.holds j volume.Lock.Volumes = Hold.Exclusive := by
      simp only [F.holds, hj]
      rcases hmg with h | h
      · exact (holds_of_pc _).2.2.1 h
      · exact (holds_of_pc _).2.2.2 h
    have := hex j i hji volume.Lock.Volumes hx
    rwa [hhi] at this
  have hvol2 : ∀ j, j ≠ i → g.died j = false → (Made (g.pc j) ∨ Holding (g.pc j)) →
      holds (g.pc i) volume.Lock.Volumes ≠ Hold.Exclusive := by
    intro j hji hj hmh hx
    have := hex i j (Ne.symm hji) volume.Lock.Volumes (by rw [hhi]; exact hx)
    simp only [F.holds, hj] at this
    rcases hmh with h | h
    · rw [(holds_of_pc _).1 h] at this; exact absurd this (by simp)
    · rw [(holds_of_pc _).2.1 h] at this; exact absurd this (by simp)
  have hcheck : r.op = volume.Op.Check → holds (g.pc i) volume.Lock.Volumes = Hold.Exclusive := by
    intro h; rw [sCheck h]; simp [holds, volume.held]
  simp only [TakesWhatItAsks, LetsGoWhatItUnlocks, KeepsTheRest] at hT hU hK
  have hhold' : ∀ j l, (g.after i r).holds j l = if j = i then holds r.next l else g.holds j l := by
    intro j l; by_cases hji : j = i
    · subst hji; simp [F.holds, F.after, hal]
    · simp [F.holds, F.after, hji]
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · -- the locks: what an actor holds is what it took, and a lock is given by the rule of `flock`
    intro a b hab l ha
    rw [hhold'] at ha ⊢
    rcases hop : r.op with _ | ⟨l', m⟩ | l' | _ | _ | _ | _ | _ | _ | _
    · have hk := hK (by simp [hop]) (by simp [hop]); grind
    · obtain ⟨h0, h1, h2⟩ := hT l' m hop
      have hg := hgr l' m hop
      cases m <;> cases l' <;> cases l <;> simp only [Hold.ofMode, Grants] at * <;> grind
    · obtain ⟨h0, h1, h2⟩ := hU l' hop
      cases l' <;> cases l <;> grind
    all_goals (have hk := hK (by simp [hop]) (by simp [hop]); grind)
  · -- made
    intro j hj hm
    rw [hdied] at hj
    simp only [hpc, hnm, hws] at hm ⊢
    cases hop : r.op <;> simp only [F.apply, W.apply, hop, check_rests] at * <;> grind
  · -- made_one
    intro j k hj hk hmj hmk hnmj
    rw [hdied] at hj hk
    simp only [hpc, hnm] at hmj hmk hnmj
    cases hop : r.op <;> simp only [hop] at * <;> grind
  · -- moved
    intro j hj hm
    rw [hdied] at hj
    simp only [hpc, hnm, hws] at hm ⊢
    cases hop : r.op <;> simp only [F.apply, W.apply, hop, check_rests] at * <;> grind
  · -- gone
    intro j hj hm
    rw [hdied] at hj
    simp only [hpc, hnm, hws] at hm ⊢
    cases hop : r.op <;> simp only [F.apply, W.apply, hop, check_rests] at * <;> grind
  · -- dir_only
    intro a hd hr
    simp only [hws] at hd hr
    simp only [hpc, hnm]
    cases hop : r.op <;> simp only [F.apply, W.apply, hop, check_rests] at * <;> grind
  · -- row_only
    intro a hr hd
    simp only [hws] at hr hd
    simp only [hpc, hnm]
    cases hop : r.op <;> simp only [F.apply, W.apply, hop, check_rests] at * <;> grind
  · -- mounted
    intro a hu
    simp only [hws] at hu ⊢
    cases hop : r.op <;> simp only [F.apply, W.apply, hop, check_rests] at * <;> grind
  · -- holding
    intro j hj hm
    rw [hdied] at hj
    simp only [hpc, hnm, hws] at hm ⊢
    cases hop : r.op <;> simp only [F.apply, W.apply, hop, check_rests] at * <;> grind

/-- Every move keeps the invariant. -/
theorem inv_move {n : Nat} {g g' : F n} (hI : Inv g) (hm : Move g g') : Inv g' := by
  cases hm with
  | step i r hE => exact inv_step hI hE
  | next_name i s b hal hpc => exact inv_next_name i s b hI hal hpc
  | die i _ => exact inv_die i hI

/-- Every state a run can reach has the invariant. -/
theorem reach_inv {n : Nat} {g : F n} (h : Reach g) : Inv g := by
  induction h with
  | init g h => exact inv_init g h
  | step _ hm ih => exact inv_move ih hm

/-- No deadlock: in every state (the actors alive or dead, in any places), either every actor is
done or dead, or some actor can take a step: it is alive, not done, and the lock it asks for (if
it asks for one) is given by the actors that hold it. -/
theorem no_deadlock {n : Nat} (g : F n) :
    (∀ i, g.died i = true ∨ g.pc i = volume.Pc.Done) ∨ ∃ i r, g.Enabled i r := by
  by_cases hall : ∀ i, g.died i = true ∨ g.pc i = volume.Pc.Done
  · exact Or.inl hall
  right
  push Not at hall
  have hr' : ∀ i, ∃ r, volume.step (g.pc i) (g.obs i) = ok r := fun i => step_returns _ _
  choose R hR using hr'
  -- (an actor that is alive and not done, and does not wait for a lock, can step)
  suffices h : ∃ i, g.died i = false ∧ g.pc i ≠ volume.Pc.Done ∧
      ∀ l m, (R i).op = volume.Op.Lock l m → ∀ j, j ≠ i → Grants m (g.holds j l) by
    obtain ⟨i, hi, hd, hg⟩ := h
    exact ⟨i, R i, hi, hd, hR i, hg⟩
  have hdh : ∀ j l, g.died j = true → g.holds j l = Hold.No := by
    intro j l h; simp [F.holds, h]
  have hdone : ∀ j l, g.pc j = volume.Pc.Done → g.holds j l = Hold.No := by
    intro j l h; simp only [F.holds, h]; split <;> first | rfl | exact holds_done
  by_cases hV : ∃ i, g.died i = false ∧ g.pc i ≠ volume.Pc.Done ∧
      holds (g.pc i) volume.Lock.Volumes ≠ Hold.No
  · obtain ⟨i, hi, hd, hh⟩ := hV
    refine ⟨i, hi, hd, fun l m hop => ?_⟩
    exact absurd (lock_order _ _ _ (hR i) l m hop).2 hh
  push Not at hV
  have hVno : ∀ j, g.holds j volume.Lock.Volumes = Hold.No := by
    intro j
    by_cases hj : g.died j = true
    · exact hdh j _ hj
    · by_cases hd : g.pc j = volume.Pc.Done
      · exact hdone j _ hd
      · simpa [F.holds, hj] using hV j (by simpa using hj) hd
  by_cases hN : ∃ i, g.died i = false ∧ g.pc i ≠ volume.Pc.Done ∧ ∀ l m, (R i).op ≠ volume.Op.Lock l m
  · obtain ⟨i, hi, hd, hn⟩ := hN
    exact ⟨i, hi, hd, fun l m h => absurd h (hn l m)⟩
  push Not at hN
  by_cases hVol : ∃ i, g.died i = false ∧ g.pc i ≠ volume.Pc.Done ∧
      ∃ m, (R i).op = volume.Op.Lock volume.Lock.Volumes m
  · obtain ⟨i, hi, hd, m, hm⟩ := hVol
    refine ⟨i, hi, hd, fun l m' hop j _ => ?_⟩
    rw [hm] at hop
    obtain ⟨rfl, rfl⟩ := volume.Op.Lock.inj hop
    rw [hVno j]; trivial
  push Not at hVol
  obtain ⟨i0, hi0⟩ := hall
  obtain ⟨hi0a, hi0d⟩ := hi0
  refine ⟨i0, by simpa using hi0a, hi0d, fun l m hop j _ => ?_⟩
  have hl : l = volume.Lock.Storage := by
    cases l
    · rfl
    · exact absurd hop (hVol i0 (by simpa using hi0a) hi0d m)
  subst hl
  by_cases hj : g.died j = true
  · rw [hdh j _ hj]; trivial
  by_cases hjd : g.pc j = volume.Pc.Done
  · rw [hdone j _ hjd]; trivial
  · obtain ⟨l', m', hl'⟩ := hN j (by simpa using hj) hjd
    have hl'' : l' = volume.Lock.Storage := by
      cases l'
      · rfl
      · exact absurd hl' (hVol j (by simpa using hj) hjd m')
    subst hl''
    have := (lock_order _ _ _ (hR j) _ _ hl').1
    simp only [F.holds, show g.died j = false by simpa using hj]
    rw [this]; trivial

end LockCore.Crash
