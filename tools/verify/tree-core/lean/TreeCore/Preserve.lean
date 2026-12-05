-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: that one step of one process keeps the invariant of Inv.lean, one program
-- counter at a time.
-- Why it is needed: Spec.lean's claims about every order follow from the invariant of every
-- reachable state, so each step has to keep it.
-- Read before this file: Inv.lean.
import TreeCore.Inv
open Aeneas Aeneas.Std Result velarx_tree_core
namespace TreeCore

/-- What every step of process `i` rests on. -/
structure Ctx {n : Nat} (g : G n) (i : Fin n) (r : Step) : Prop where
  inv : Inv g
  alive : g.w.alive i = true
  lock : LockShape (g.pc i) r
  begin_ok : r.op = Op.Begin → ∀ j, j ≠ i → g.w.alive j = true → heldB (g.pc j) = false

@[simp] theorem apply_alive {n : Nat} (w : W n) (i : Fin n) (op : Op) : (w.apply i op).alive = w.alive := by
  cases op with
  | Commit x => cases x <;> simp [W.apply]
  | _ => simp [W.apply]

@[simp] theorem after_w {n : Nat} (g : G n) (i : Fin n) (r : Step) : (g.after i r).w = g.w.apply i r.op := rfl

@[simp] theorem after_pc {n : Nat} (g : G n) (i : Fin n) (r : Step) (j : Fin n) :
    (g.after i r).pc j = if j = i then r.next else g.pc j := by
  simp [G.after, Function.update_apply]

/-- After any step the write lock is still held by one process at most. -/
theorem ctx_excl {n : Nat} {g : G n} {i : Fin n} {r : Step} (c : Ctx g i r) :
    ∀ a b, a ≠ b → (g.after i r).w.alive a = true → (g.after i r).w.alive b = true →
      heldB ((g.after i r).pc a) = true → heldB ((g.after i r).pc b) = false := by
  intro a b hab ha hb hh
  simp only [after_w, apply_alive, after_pc] at *
  obtain ⟨hbeg, hrel, hsame⟩ := c.lock
  have hex := c.inv.excl
  by_cases hai : a = i
  · subst hai
    simp at hh
    have hbi : b ≠ a := fun h => hab h.symm
    simp [hbi]
    by_cases hop : r.op = Op.Begin
    · exact c.begin_ok hop b hbi hb
    · have hnab : r.op ≠ Op.Abort := by
        intro h; have := (hrel (Or.inl h)).2; simp_all
      have hnc : ∀ w, r.op ≠ Op.Commit w := by
        intro w h; have := (hrel (Or.inr ⟨w, h⟩)).2; simp_all
      have := hsame hop hnab hnc
      exact hex a b hab ha hb (by rw [← this]; exact hh)
  · by_cases hbi : b = i
    · subst hbi
      simp [hai] at hh
      simp
      by_cases hop : r.op = Op.Begin
      · have := c.begin_ok hop a hai ha
        simp_all
      · by_cases hrl : r.op = Op.Abort ∨ ∃ w, r.op = Op.Commit w
        · exact (hrel hrl).2
        · push Not at hrl
          rw [hsame hop hrl.1 hrl.2]
          exact hex a b hab ha hb hh
    · simp [hai, hbi] at hh ⊢
      exact hex a b hab ha hb hh


/-- A step of process `i` keeps what every other process that lives knows (`Phase`). -/
theorem ctx_phase_others {n : Nat} {g : G n} {i : Fin n} {r : Step} (c : Ctx g i r)
    (k : Fin n) (hk : k ≠ i) (hak : g.w.alive k = true) :
    Phase (g.w.apply i r.op) k (g.pc k) := by
  have hph := c.inv.phase k hak
  cases hop : r.op with
  | Commit x =>
    have hrel := (c.lock.release (Or.inr ⟨x, hop⟩)).1
    have hu := c.inv.excl i k (Ne.symm hk) c.alive hak hrel
    refine phase_unheld (w := g.w) hu ?_ ?_ ?_ ?_ hph <;> cases x <;> simp [W.apply]
  | Nop => exact phase_frame (w := g.w) rfl rfl rfl rfl rfl rfl rfl rfl hph
  | Begin => exact phase_frame (w := g.w) rfl rfl rfl rfl rfl rfl rfl rfl hph
  | Abort => exact phase_frame (w := g.w) rfl rfl rfl rfl rfl rfl rfl rfl hph
  | Look => exact phase_frame (w := g.w) rfl rfl rfl rfl rfl rfl (by simp [W.apply, hk]) (by simp [W.apply, hk]) hph
  | Unshare => exact phase_frame (w := g.w) rfl rfl rfl rfl (by simp [W.apply, hk]) (by simp [W.apply, hk]) rfl rfl hph
  | Maps => exact phase_frame (w := g.w) rfl rfl rfl rfl rfl rfl rfl rfl hph
  | Join u way =>
    exact phase_frame (w := g.w) rfl rfl rfl rfl (by simp [W.apply, hk]) (by cases way <;> simp [W.apply, hk]) rfl rfl hph


/-- Once a pair is recorded, some row stays: a step writes a row or leaves the rows as they are. -/
theorem rows_exist_apply {n : Nat} (w : W n) (i : Fin n) (op : Op)
    (h : w.recU ≠ none → ∃ j, w.row j = true) :
    (w.apply i op).recU ≠ none → ∃ j, (w.apply i op).row j = true := by
  cases op with
  | Commit x =>
    cases x
    · simpa [W.apply] using h
    · intro _; exact ⟨i, by simp [W.apply]⟩
    · intro _; exact ⟨i, by simp [W.apply]⟩
    · intro _; exact ⟨i, by simp [W.apply]⟩
  | _ => simpa [W.apply] using h

/-- A look changes no row and no process, so nobody that lives holds a row after it either. -/
theorem noLive_apply_look {n : Nat} (w : W n) (i : Fin n) (h : NoLive w) : NoLive (w.apply i Op.Look) := by
  intro j hj; exact h j (by simpa [W.apply, W.live] using hj)

open Classical in
/-- Right after the look, the plan is a plan for what was seen (the look and the plan are one step). -/
theorem phase_look {n : Nat} (w : W n) (i : Fin n) (p : Plan) (l : Bool)
    (hmem : ∀ j, w.live j →
      w.recU ≠ none ∧ w.uns j = w.recU ∧ w.recM ≠ none ∧ w.mns j = w.recM)
    (hok : PlanOk (w.obs i).in_user (w.obs i).in_mnt (w.obs i).user (w.obs i).mnt p) :
    Phase (w.apply i Op.Look) i (Pc.Run p l) := by
  have hU : ∀ j, w.live j → w.recU ≠ none ∧ w.uns j = w.recU := fun j hj => ⟨(hmem j hj).1, (hmem j hj).2.1⟩
  have hM : ∀ j, w.live j → w.recM ≠ none ∧ w.mns j = w.recM :=
    fun j hj => ⟨(hmem j hj).2.2.1, (hmem j hj).2.2.2⟩
  cases p with
  | Inside => simp [PlanOk, W.obs] at hok; simp [Phase, W.apply]; grind
  | Blocked k => simp [Phase]
  | Fresh =>
    simp [PlanOk, W.obs] at hok
    simp [Phase]
    intro _
    exact noLive_apply_look w i (seen_absent w _ _ hU hok.2)
  | Join u way =>
    obtain ⟨hu, hfound, hway⟩ := hok
    have hin : (w.obs i).in_user = true → w.recU ≠ none ∧ w.uns i = w.recU := by simp [W.obs]
    have hinm : (w.obs i).in_mnt = true → w.recM ≠ none ∧ w.mns i = w.recM := by simp [W.obs]
    simp only [W.obs] at hfound hway
    simp only [Phase, W.apply, Function.update_self]
    have hf1 := seen_found w w.recU w.uns
    have hf2 := seen_found w w.recM w.mns
    have hab : w.seen w.recM w.mns = Seen.Absent → NoLive w := seen_absent w w.recM w.mns hM
    have hfu : (w.obs i).in_user = false → w.seen w.recU w.uns = Seen.Found := hfound
    have hS : (w.obs i).in_mnt = true → w.recM ≠ none ∧ w.mns i = w.recM := hinm
    have hwS : way = MntWay.Stay → (w.obs i).in_mnt = true := by
      intro h; subst h; exact hway
    have hwJ : way = MntWay.Join → (w.obs i).in_mnt = false ∧ w.seen w.recM w.mns = Seen.Found := by
      intro h; subst h; exact hway
    have hwM : way = MntWay.Make → (w.obs i).in_mnt = false ∧ w.seen w.recM w.mns = Seen.Absent := by
      intro h; subst h; exact hway
    have hnn : ∀ x : Option (Fin n), x ≠ none → ∃ a, x = some a := fun x h => Option.ne_none_iff_exists'.1 h
    -- (the way for the mount namespace, the same in both cases)
    have hpinM : way = MntWay.Join → (if w.seen w.recM w.mns = Seen.Found then w.recM else w.pinM i) = w.recM := by
      intro h; simp [(hwJ h).2]
    have hnoM : way = MntWay.Make → NoLive w := fun h => hab (hwM h).2
    have hrM' : way = MntWay.Join → w.recM ≠ none := fun h => hf2 (hwJ h).2
    cases hiu : (w.obs i).in_user
    · have hu' : u = true := by simp [hiu] at hu; exact hu
      subst hu'
      have hs := hfu hiu
      have hr := hf1 hs
      have hpin : (if w.seen w.recU w.uns = Seen.Found then w.recU else w.pinU i) = w.recU := by simp [hs]
      rw [hpin]
      refine ⟨fun _ => hnn _ hr, by simp, fun h => ?_, fun h => ?_, fun _ => ⟨hr, fun _ => rfl, by simp, fun h => ?_, fun h => ?_, fun h => ?_⟩⟩
      · exact ((hS (hwS h)).2 ▸ (hS (hwS h)).1)
      · rw [hpinM h]; exact hnn _ (hrM' h)
      · exact hS (hwS h)
      · rw [hpinM h]; exact ⟨hrM' h, rfl⟩
      · exact hnoM h
    · have hu' : u = false := by simp [hiu] at hu; exact hu
      subst hu'
      have hI := hin hiu
      refine ⟨by simp, fun _ => fun h => hI.1 (h ▸ hI.2.symm), fun h => ?_, fun h => ?_, fun _ => ⟨hI.1, by simp, fun _ => hI.2, fun h => ?_, fun h => ?_, fun h => ?_⟩⟩
      · exact ((hS (hwS h)).2 ▸ (hS (hwS h)).1)
      · rw [hpinM h]; exact hnn _ (hrM' h)
      · exact hS (hwS h)
      · rw [hpinM h]; exact ⟨hrM' h, rfl⟩
      · exact hnoM h

/-- A step whose op is the look: it changes only what the process holds a descriptor of. -/
theorem inv_of_look {n : Nat} {g : G n} {i : Fin n} {r : Step} (c : Ctx g i r)
    (hop : r.op = Op.Look) (hnm0 : NotMaps (g.pc i)) (hrf0 : RowFalse (g.pc i))
    (hphase : Phase (g.w.apply i Op.Look) i r.next) : Inv (g.after i r) := by
  obtain ⟨hex, hmem, hrU, hrM, hpU, hpM, hunsc, hmnsc, hrow, hph, hrx⟩ := c.inv
  have hnm : ∀ j, NotMaps ((g.after i r).pc j) → NotMaps (g.pc j) := by
    intro j; simp only [after_pc]; split
    · subst_vars; exact fun _ => hnm0
    · exact id
  -- (the parts of `Inv`, in its order: the lock is `ctx_excl`, the last is `rows_exist_apply`)
  refine ⟨ctx_excl c, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, rows_exist_apply g.w i r.op hrx⟩
  · intro j hj
    have := hmem j (by simpa [hop, W.apply, W.live] using hj)
    simpa [hop, W.apply] using this
  · intro a h; simp [hop, W.apply] at h ⊢; exact hrU a h
  · intro a h; simp [hop, W.apply] at h ⊢; exact hrM a h
  · intro j a h
    simp only [after_w, hop, W.apply, Function.update_apply] at h ⊢
    split at h
    · split at h
      · exact hrU a h
      · exact hpU _ _ h
    · exact hpU _ _ h
  · intro j a h
    simp only [after_w, hop, W.apply, Function.update_apply] at h ⊢
    split at h
    · split at h
      · exact hrM a h
      · exact hpM _ _ h
    · exact hpM _ _ h
  · intro j a hn' h
    simp [hop, W.apply] at h ⊢; exact hunsc j a (hnm j hn') h
  · intro j a hn' h
    simp [hop, W.apply] at h ⊢; exact hmnsc j a (hnm j hn') h
  · intro j hj
    simp only [after_pc] at hj
    simp only [after_w, hop, W.apply]
    split at hj
    · subst_vars; exact hrow _ hrf0
    · exact hrow j hj
  · intro k hk
    simp only [after_w, after_pc]
    by_cases hki : k = i
    · subst hki
      simpa [hop] using hphase
    · simp [hki]
      exact ctx_phase_others c k hki (by simpa using hk)

/-- The first look keeps the invariant. -/
theorem inv_start {n : Nat} {g : G n} {i : Fin n} {r : Step} (c : Ctx g i r)
    (hp : g.pc i = Pc.Start) (hs : step Pc.Start (g.w.obs i) = ok r) : Inv (g.after i r) := by
  obtain ⟨p, hok, hop, hn, _⟩ := step_start _ _ hs
  refine inv_of_look c hop (by simp [hp, NotMaps]) (by simp [hp, RowFalse]) ?_
  rcases hn with hn | hn <;> rw [hn]
  · simp [Phase]
  · exact phase_look _ _ _ _ c.inv.members hok

/-- The look under the lock keeps the invariant. -/
theorem inv_locked {n : Nat} {g : G n} {i : Fin n} {r : Step} (c : Ctx g i r)
    (hp : g.pc i = Pc.Locked) (hs : step Pc.Locked (g.w.obs i) = ok r) : Inv (g.after i r) := by
  obtain ⟨p, hok, hop, hn⟩ := step_locked _ _ hs
  refine inv_of_look c hop (by simp [hp, NotMaps]) (by simp [hp, RowFalse]) ?_
  rw [hn]
  exact phase_look _ _ _ _ c.inv.members hok

/-- A step that changes nothing of the world (it chooses the next step, or takes or lets go of
the lock). -/
theorem inv_of_idle {n : Nat} {g : G n} {i : Fin n} {r : Step} (c : Ctx g i r)
    (hop : r.op = Op.Nop ∨ r.op = Op.Begin ∨ r.op = Op.Abort) (hnm0 : NotMaps (g.pc i))
    (hrf : RowFalse r.next → g.w.row i = false) (hphase : Phase g.w i r.next) :
    Inv (g.after i r) := by
  obtain ⟨hex, hmem, hrU, hrM, hpU, hpM, hunsc, hmnsc, hrow, hph, hrx⟩ := c.inv
  have hw : (g.after i r).w = g.w := by rcases hop with h | h | h <;> simp [h, W.apply]
  have hnm : ∀ j, NotMaps ((g.after i r).pc j) → NotMaps (g.pc j) := by
    intro j; simp only [after_pc]; split
    · subst_vars; exact fun _ => hnm0
    · exact id
  -- (the parts of `Inv`, in its order: the lock is `ctx_excl`, the last is `rows_exist_apply`)
  refine ⟨ctx_excl c, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, rows_exist_apply g.w i r.op hrx⟩
  · intro j hj; rw [hw] at hj ⊢; exact hmem j hj
  · intro a h; rw [hw] at h ⊢; exact hrU a h
  · intro a h; rw [hw] at h ⊢; exact hrM a h
  · intro j a h; rw [hw] at h ⊢; exact hpU j a h
  · intro j a h; rw [hw] at h ⊢; exact hpM j a h
  · intro j a hn' h; rw [hw] at h ⊢; exact hunsc j a (hnm j hn') h
  · intro j a hn' h; rw [hw] at h ⊢; exact hmnsc j a (hnm j hn') h
  · intro j hj
    rw [hw]
    simp only [after_pc] at hj
    split at hj
    · subst_vars; exact hrf hj
    · exact hrow j hj
  · intro k hk
    rw [hw] at hk ⊢
    simp only [after_pc]
    by_cases hki : k = i
    · subst hki; simpa using hphase
    · simp only [hki, ite_false]
      have := ctx_phase_others c k hki hk
      rcases hop with h | h | h <;> simpa [h, W.apply] using this

/-- Wanting the lock keeps the invariant. -/
theorem inv_want {n : Nat} {g : G n} {i : Fin n} {r : Step} (c : Ctx g i r)
    (hp : g.pc i = Pc.Want) (hs : step Pc.Want (g.w.obs i) = ok r) : Inv (g.after i r) := by
  have hr := step_want _ _ hs
  subst hr
  exact inv_of_idle c (by simp) (by simp [hp, NotMaps])
    (fun _ => c.inv.row_false i (by simp [hp, RowFalse])) (by simp [Phase])

/-- Beginning the transaction of `register_holder` keeps the invariant. -/
theorem inv_regstart {n : Nat} {g : G n} {i : Fin n} {r : Step} (c : Ctx g i r)
    (hp : g.pc i = Pc.RegStart) (hs : step Pc.RegStart (g.w.obs i) = ok r) : Inv (g.after i r) := by
  have hr := step_regstart _ _ hs
  subst hr
  have := c.inv.phase i c.alive
  rw [hp] at this
  exact inv_of_idle c (by simp) (by simp [hp, NotMaps])
    (fun _ => c.inv.row_false i (by simp [hp, RowFalse])) (by simpa [Phase] using this)

/-- A process that is inside takes a step that changes nothing. -/
theorem inv_run_inside {n : Nat} {g : G n} {i : Fin n} {r : Step} (l : Bool) (c : Ctx g i r)
    (hp : g.pc i = Pc.Run Plan.Inside l) (hs : step (Pc.Run Plan.Inside l) (g.w.obs i) = ok r) :
    Inv (g.after i r) := by
  have hr := step_run_inside _ _ l hs
  subst hr
  have := c.inv.phase i c.alive
  rw [hp] at this
  exact inv_of_idle c (by simp) (by simp [hp, NotMaps])
    (fun _ => c.inv.row_false i (by simp [hp, RowFalse])) (by simpa [Phase] using this)

/-- A refused plan changes nothing. -/
theorem inv_run_blocked {n : Nat} {g : G n} {i : Fin n} {r : Step} (k : Kind) (l : Bool) (c : Ctx g i r)
    (hp : g.pc i = Pc.Run (Plan.Blocked k) l)
    (hs : step (Pc.Run (Plan.Blocked k) l) (g.w.obs i) = ok r) : Inv (g.after i r) := by
  have hr := step_run_blocked _ _ k l hs
  subst hr
  exact inv_of_idle c (by cases l <;> simp) (by simp [hp, NotMaps])
    (fun _ => c.inv.row_false i (by simp [hp, RowFalse])) (by simp [Phase])

/-- A process that took no lock ends `enter` having recorded nothing. -/
theorem inv_executed_unlocked {n : Nat} {g : G n} {i : Fin n} {r : Step} (w : Write) (c : Ctx g i r)
    (hp : g.pc i = Pc.Executed w false) (hs : step (Pc.Executed w false) (g.w.obs i) = ok r) :
    Inv (g.after i r) := by
  rcases step_executed _ _ w false hs with ⟨h, _⟩ | ⟨_, hr⟩
  · simp at h
  · subst hr
    have := c.inv.phase i c.alive
    rw [hp] at this
    refine inv_of_idle c (by simp) (by simp [hp, NotMaps])
      (fun _ => c.inv.row_false i (by simp [hp, RowFalse])) ?_
    cases w <;> simp_all [Phase]

/-- The end of `enter` changes nothing. -/
theorem inv_entered {n : Nat} {g : G n} {i : Fin n} {r : Step} (b : Bool) (c : Ctx g i r)
    (hp : g.pc i = Pc.Entered b) (hs : step (Pc.Entered b) (g.w.obs i) = ok r) : Inv (g.after i r) := by
  obtain ⟨hop, hn⟩ := step_entered _ _ b hs
  have := c.inv.phase i c.alive
  rw [hp] at this
  refine inv_of_idle c (Or.inl hop) (by simp [hp, NotMaps]) ?_ ?_
  · intro hr
    rcases hn with hn | ⟨hb, hn⟩
    · rw [hn] at hr; simp [RowFalse] at hr
    · subst hb; exact c.inv.row_false i (by simp [hp, RowFalse])
  · rcases hn with hn | ⟨hb, hn⟩
    · rw [hn]; simp [Phase]
    · subst hb; rw [hn]; simpa [Phase] using this

/-- `register_holder` decides under the lock: refuse, or what it will write, which it found true of the world it saw. -/
theorem inv_reglocked {n : Nat} {g : G n} {i : Fin n} {r : Step} (c : Ctx g i r)
    (hp : g.pc i = Pc.RegLocked) (hs : step Pc.RegLocked (g.w.obs i) = ok r) : Inv (g.after i r) := by
  have hph := c.inv.phase i c.alive
  rw [hp] at hph
  have hrf : g.w.row i = false := c.inv.row_false i (by simp [hp, RowFalse])
  have hmem := c.inv.members
  rcases step_reglocked _ _ hs with hr | ⟨hr, h1, h2⟩ | ⟨hr, h1, h2⟩ | ⟨hr, h1, h2, h3⟩ <;> subst hr
  · exact inv_of_idle c (by simp) (by simp [hp, NotMaps]) (fun _ => hrf) (by simp [Phase])
  · have a1 : g.w.recU ≠ none ∧ g.w.uns i = g.w.recU := by simpa [W.obs] using h1
    have a2 : g.w.recM ≠ none ∧ g.w.mns i = g.w.recM := by simpa [W.obs] using h2
    exact inv_of_idle c (by simp) (by simp [hp, NotMaps]) (fun _ => hrf) (by simp [Phase, a1, a2])
  · have a1 : ¬ (g.w.recU ≠ none ∧ g.w.uns i = g.w.recU) := by simpa [W.obs] using h1
    have a2 : NoLive g.w := seen_absent g.w _ _ (fun j hj => ⟨(hmem j hj).1, (hmem j hj).2.1⟩) h2
    exact inv_of_idle c (by simp) (by simp [hp, NotMaps]) (fun _ => hrf)
      (by simp [Phase, a2]; simpa [Phase] using hph)
  · have a1 : g.w.recU ≠ none ∧ g.w.uns i = g.w.recU := by simpa [W.obs] using h1
    have a3 : NoLive g.w := seen_absent g.w _ _ (fun j hj => ⟨(hmem j hj).2.2.1, (hmem j hj).2.2.2⟩) h3
    exact inv_of_idle c (by simp) (by simp [hp, NotMaps]) (fun _ => hrf)
      (by simp [Phase, a1, a3]; simp [Phase] at hph; exact hph.2)

/-- `NoLive` depends on the rows and on who lives only. -/
theorem noLive_of_same {n : Nat} {w w' : W n} (hr : w'.row = w.row) (ha : w'.alive = w.alive)
    (h : NoLive w) : NoLive w' := by
  intro j hj; exact h j (by simpa [W.live, hr, ha] using hj)

/-- `unshare` makes the namespaces of a process that is no holder: no row names it. -/
theorem inv_unshare {n : Nat} {g : G n} {i : Fin n} {r : Step} (l : Bool) (c : Ctx g i r)
    (hp : g.pc i = Pc.Run Plan.Fresh l) (hs : step (Pc.Run Plan.Fresh l) (g.w.obs i) = ok r) :
    Inv (g.after i r) := by
  have hr := step_run_fresh _ _ l hs
  subst hr
  obtain ⟨hex, hmem, hrU, hrM, hpU, hpM, hunsc, hmnsc, hrow, hph, hrx⟩ := c.inv
  have hphi := hph i c.alive
  rw [hp] at hphi
  have hrf : g.w.row i = false := hrow i (by simp [hp, RowFalse])
  -- (the parts of `Inv`, in its order: the lock is `ctx_excl`, the last is `rows_exist_apply`)
  refine ⟨ctx_excl c, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, rows_exist_apply g.w i (Op.Unshare) hrx⟩
  · intro j hj
    simp [W.apply, W.live] at hj ⊢
    have hji : j ≠ i := by rintro rfl; simp [hrf] at hj
    simp [hji] at hj ⊢
    exact hmem j hj
  · intro a h; simp [W.apply] at h ⊢; exact hrU a h
  · intro a h; simp [W.apply] at h ⊢; exact hrM a h
  · intro j a h; simp [W.apply] at h ⊢; exact hpU j a h
  · intro j a h; simp [W.apply] at h ⊢; exact hpM j a h
  · intro j a hn' h
    simp only [after_pc] at hn'
    by_cases hji : j = i
    · subst hji; simp [NotMaps] at hn'
    · simp [hji] at hn'
      simp [W.apply, hji] at h ⊢
      exact hunsc j a hn' h
  · intro j a hn' h
    simp only [after_pc] at hn'
    by_cases hji : j = i
    · subst hji; simp [NotMaps] at hn'
    · simp [hji] at hn'
      simp [W.apply, hji] at h ⊢
      exact hmnsc j a hn' h
  · intro j hj
    simp only [after_pc] at hj
    simp only [after_w, W.apply]
    split at hj
    · subst_vars; exact hrf
    · exact hrow j hj
  · intro k hk
    simp only [after_w, after_pc]
    by_cases hki : k = i
    · subst hki
      simp only [ite_true]
      simp only [Phase] at hphi ⊢
      refine ⟨by simp [W.apply], by simp [W.apply], fun hl => ?_⟩
      exact noLive_of_same (by simp [W.apply]) (by simp [W.apply]) (hphi hl)
    · simp [hki]
      exact ctx_phase_others c k hki (by simpa using hk)

/-- Writing the id maps makes the namespaces whole. -/
theorem inv_maps {n : Nat} {g : G n} {i : Fin n} {r : Step} (l : Bool) (c : Ctx g i r)
    (hp : g.pc i = Pc.Maps l) (hs : step (Pc.Maps l) (g.w.obs i) = ok r) : Inv (g.after i r) := by
  have hr := step_maps _ _ l hs
  subst hr
  obtain ⟨hex, hmem, hrU, hrM, hpU, hpM, hunsc, hmnsc, hrow, hph, hrx⟩ := c.inv
  have hphi := hph i c.alive
  rw [hp] at hphi
  have hmono : ∀ a, g.w.complete a = true → (g.w.apply i Op.Maps).complete a = true := by
    intro a h; simp [W.apply, Function.update_apply]; exact Or.inr h
  -- (the parts of `Inv`, in its order: the lock is `ctx_excl`, the last is `rows_exist_apply`)
  refine ⟨ctx_excl c, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, rows_exist_apply g.w i (Op.Maps) hrx⟩
  · intro j hj; simpa [W.apply, W.live] using hmem j (by simpa [W.apply, W.live] using hj)
  · intro a h; simp [W.apply] at h; exact hmono a (hrU a h)
  · intro a h; simp [W.apply] at h; exact hmono a (hrM a h)
  · intro j a h; simp [W.apply] at h; exact hmono a (hpU j a h)
  · intro j a h; simp [W.apply] at h; exact hmono a (hpM j a h)
  · intro j a hn' h
    simp only [after_pc] at hn'
    by_cases hji : j = i
    · subst hji
      simp [W.apply] at h
      simp [Phase] at hphi
      rw [hphi.1] at h
      cases h
      simp [W.apply]
    · simp [hji] at hn'
      simp [W.apply] at h
      exact hmono a (hunsc j a hn' h)
  · intro j a hn' h
    simp only [after_pc] at hn'
    by_cases hji : j = i
    · subst hji
      simp [W.apply] at h
      simp [Phase] at hphi
      rw [hphi.2.1] at h
      cases h
      simp [W.apply]
    · simp [hji] at hn'
      simp [W.apply] at h
      exact hmono a (hmnsc j a hn' h)
  · intro j hj
    simp only [after_pc] at hj
    simp only [after_w, W.apply]
    split at hj
    · subst_vars; exact hrow _ (by simp [hp, RowFalse])
    · exact hrow j hj
  · intro k hk
    simp only [after_w, after_pc]
    by_cases hki : k = i
    · subst hki
      simp only [ite_true]
      simp only [Phase] at hphi ⊢
      exact ⟨hphi.1, hphi.2.1, fun hl => noLive_of_same (by simp [W.apply]) (by simp [W.apply]) (hphi.2.2 hl)⟩
    · simp [hki]
      exact ctx_phase_others c k hki (by simpa using hk)

/-- A join changes no row and no process. -/
theorem noLive_apply_join {n : Nat} (w : W n) (i : Fin n) (u : Bool) (way : MntWay) :
    NoLive (w.apply i (Op.Join u way)) ↔ NoLive w :=
  ⟨noLive_of_same (by simp [W.apply]) (by simp [W.apply]), noLive_of_same (by simp [W.apply]) (by simp [W.apply])⟩

/-- A join takes the descriptors it opened, or makes the mount namespace, for a process that is no holder yet. -/
theorem inv_join {n : Nat} {g : G n} {i : Fin n} {r : Step} (u : Bool) (way : MntWay) (l : Bool)
    (c : Ctx g i r) (hp : g.pc i = Pc.Run (Plan.Join u way) l)
    (hs : step (Pc.Run (Plan.Join u way) l) (g.w.obs i) = ok r) : Inv (g.after i r) := by
  have hr := step_run_join _ _ u way l hs
  subst hr
  obtain ⟨hex, hmem, hrU, hrM, hpU, hpM, hunsc, hmnsc, hrow, hph, hrx⟩ := c.inv
  have hphi := hph i c.alive
  rw [hp] at hphi
  obtain ⟨hpu, hun, hst, hjn, hl⟩ := hphi
  have hrf : g.w.row i = false := hrow i (by simp [hp, RowFalse])
  have hnmi : NotMaps (g.pc i) := by simp [hp, NotMaps]
  have hmono : ∀ a, g.w.complete a = true → (g.w.apply i (Op.Join u way)).complete a = true := by
    intro a h; cases way <;> simp [W.apply, Function.update_apply, h]
  -- (the parts of `Inv`, in its order: the lock is `ctx_excl`, the last is `rows_exist_apply`)
  refine ⟨ctx_excl c, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, rows_exist_apply g.w i (Op.Join u way) hrx⟩
  · intro j hj
    simp only [after_w, W.apply, W.live] at hj
    have hji : j ≠ i := by rintro rfl; simp [hrf] at hj
    have := hmem j hj
    cases way <;> simpa [after_w, W.apply, Function.update_apply, hji] using this
  · intro a h; simp only [after_w, W.apply] at h; exact hmono a (hrU a h)
  · intro a h; simp only [after_w, W.apply] at h; exact hmono a (hrM a h)
  · intro j a h; simp only [after_w, W.apply] at h; exact hmono a (hpU j a h)
  · intro j a h; simp only [after_w, W.apply] at h; exact hmono a (hpM j a h)
  · intro j a hn' h
    simp only [after_pc, after_w] at hn' h
    by_cases hji : j = i
    · subst hji
      cases u
      · simp [W.apply] at h; exact hmono a (hunsc j a hnmi h)
      · simp [W.apply] at h; exact hmono a (hpU j a h)
    · simp [hji] at hn'
      simp [W.apply, hji] at h
      exact hmono a (hunsc j a hn' h)
  · intro j a hn' h
    simp only [after_pc, after_w] at hn' h
    by_cases hji : j = i
    · subst hji
      cases way
      · simp [W.apply] at h; exact hmono a (hmnsc j a hnmi h)
      · simp [W.apply] at h; exact hmono a (hpM j a h)
      · simp [W.apply] at h; subst h; simp [W.apply]
    · simp [hji] at hn'
      cases way <;> simp [W.apply, hji] at h <;> exact hmono a (hmnsc j a hn' h)
  · intro j hj
    simp only [after_pc] at hj
    simp only [after_w]
    split at hj
    · subst_vars; cases way <;> exact hrf
    · cases way <;> exact hrow j hj
  · intro k hk
    simp only [after_w, after_pc]
    by_cases hki : k = i
    · subst hki
      simp only [ite_true]
      have hnn : ∀ x : Option (Fin n), (∃ a, x = some a) → x ≠ none := by rintro x ⟨a, rfl⟩; simp
      cases way <;> cases u <;> simp only [Phase, joinWrite, noLive_apply_join] <;> simp [W.apply] <;> grind
    · simp [hki]
      exact ctx_phase_others c k hki (by simpa using hk)

/-- What a process that commits `w` has found under the lock. -/
def CommitPre {n : Nat} (w : Write) (wd : W n) (i : Fin n) : Prop :=
  match w with
  | Write.Nothing => True
  | Write.Add => wd.recU ≠ none ∧ wd.uns i = wd.recU ∧ wd.recM ≠ none ∧ wd.mns i = wd.recM
  | Write.NewMnt => wd.recU ≠ none ∧ wd.uns i = wd.recU ∧ wd.mns i ≠ none ∧ NoLive wd
  | Write.Fresh => wd.uns i ≠ none ∧ wd.mns i ≠ none ∧ NoLive wd

/-- A commit writes what its process found true under the lock, and keeps the invariant. -/
theorem inv_commit {n : Nat} {g : G n} {i : Fin n} {r : Step} (w : Write) (c : Ctx g i r)
    (hop : r.op = Op.Commit w) (hpre : CommitPre w g.w i) (hnm0 : NotMaps (g.pc i))
    (hrfn : w = Write.Nothing → g.w.row i = false)
    (hnext : RowFalse r.next → w = Write.Nothing)
    (hphase : Phase (g.w.apply i (Op.Commit w)) i r.next) : Inv (g.after i r) := by
  obtain ⟨hex, hmem, hrU, hrM, hpU, hpM, hunsc, hmnsc, hrow, hph, hrx⟩ := c.inv
  have hnm : ∀ j, NotMaps ((g.after i r).pc j) → NotMaps (g.pc j) := by
    intro j; simp only [after_pc]; split
    · subst_vars; exact fun _ => hnm0
    · exact id
  have hcomp : (g.w.apply i (Op.Commit w)).complete = g.w.complete := by cases w <;> simp [W.apply]
  have hunsE : ∀ j, (g.w.apply i (Op.Commit w)).uns j = g.w.uns j := by intro j; cases w <;> simp [W.apply]
  have hmnsE : ∀ j, (g.w.apply i (Op.Commit w)).mns j = g.w.mns j := by intro j; cases w <;> simp [W.apply]
  have hpinU : (g.w.apply i (Op.Commit w)).pinU = g.w.pinU := by cases w <;> simp [W.apply]
  have hpinM : (g.w.apply i (Op.Commit w)).pinM = g.w.pinM := by cases w <;> simp [W.apply]
  -- (the parts of `Inv`, in its order: the lock is `ctx_excl`, the last is `rows_exist_apply`)
  refine ⟨ctx_excl c, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, rows_exist_apply g.w i r.op hrx⟩
  · intro j hj
    simp only [after_w] at hj ⊢
    rw [hop] at hj ⊢
    cases w
    · simpa [W.apply, W.live] using hmem j (by simpa [W.apply, W.live] using hj)
    · simp only [CommitPre] at hpre
      simp [W.apply, W.live, Function.update_apply] at hj ⊢
      by_cases hji : j = i
      · subst hji; simpa using hpre
      · simp [hji] at hj; exact hmem j hj
    · simp only [CommitPre] at hpre
      simp [W.apply, W.live, Function.update_apply] at hj ⊢
      by_cases hji : j = i
      · subst hji; exact ⟨hpre.1, hpre.2.1, hpre.2.2.1, rfl⟩
      · simp [hji] at hj; exact absurd ⟨hj.1, hj.2⟩ (hpre.2.2.2 j)
    · simp only [CommitPre] at hpre
      simp [W.apply, W.live] at hj ⊢
      simp [hj.2]; exact ⟨hpre.1, hpre.2.1⟩
  · intro a h
    simp only [after_w] at h ⊢; rw [hop] at h ⊢; rw [hcomp]
    cases w
    · exact hrU a (by simpa [W.apply] using h)
    · exact hrU a (by simpa [W.apply] using h)
    · exact hrU a (by simpa [W.apply] using h)
    · simp [W.apply] at h
      exact hunsc i a hnm0 (by rw [← h])
  · intro a h
    simp only [after_w] at h ⊢; rw [hop] at h ⊢; rw [hcomp]
    cases w
    · exact hrM a (by simpa [W.apply] using h)
    · exact hrM a (by simpa [W.apply] using h)
    · simp [W.apply] at h
      exact hmnsc i a hnm0 (by rw [← h])
    · simp [W.apply] at h
      exact hmnsc i a hnm0 (by rw [← h])
  · intro j a h
    simp only [after_w] at h ⊢; rw [hop] at h ⊢; rw [hcomp]; rw [hpinU] at h; exact hpU j a h
  · intro j a h
    simp only [after_w] at h ⊢; rw [hop] at h ⊢; rw [hcomp]; rw [hpinM] at h; exact hpM j a h
  · intro j a hn' h
    simp only [after_w] at h ⊢; rw [hop] at h ⊢; rw [hcomp]; rw [hunsE] at h
    exact hunsc j a (hnm j hn') h
  · intro j a hn' h
    simp only [after_w] at h ⊢; rw [hop] at h ⊢; rw [hcomp]; rw [hmnsE] at h
    exact hmnsc j a (hnm j hn') h
  · intro j hj
    simp only [after_pc] at hj
    simp only [after_w]; rw [hop]
    split at hj
    · subst_vars
      have hw := hnext hj
      subst hw
      simpa [W.apply] using hrfn rfl
    · have := hrow j hj
      rename_i hji
      cases w <;> simp [W.apply, hji, this]
  · intro k hk
    simp only [after_w, after_pc]
    by_cases hki : k = i
    · subst hki
      simp only [ite_true]
      rw [hop]
      exact hphase
    · simp [hki]
      have := ctx_phase_others c k hki (by simpa using hk)
      rw [hop] at this ⊢
      exact this

/-- The commit of `enter` keeps the invariant. -/
theorem inv_executed_locked {n : Nat} {g : G n} {i : Fin n} {r : Step} (w : Write) (c : Ctx g i r)
    (hp : g.pc i = Pc.Executed w true) (hs : step (Pc.Executed w true) (g.w.obs i) = ok r) :
    Inv (g.after i r) := by
  have hph := c.inv.phase i c.alive
  rw [hp] at hph
  have hrf : g.w.row i = false := c.inv.row_false i (by simp [hp, RowFalse])
  rcases step_executed _ _ w true hs with ⟨_, hop, hn⟩ | ⟨h, _⟩
  · refine inv_commit w c hop ?_ (by simp [hp, NotMaps]) (fun _ => hrf) ?_ ?_
    · cases w <;> simp_all [Phase, CommitPre]
    · rcases hn with hn | ⟨hw, _⟩
      · rw [hn]; simp [RowFalse]
      · exact fun _ => hw
    · rcases hn with hn | ⟨hw, hn⟩
      · rw [hn]; simp [Phase]
      · subst hw; rw [hn]; simpa [Phase, W.apply] using hph
  · simp at h

/-- The commit of `register_holder` keeps the invariant. -/
theorem inv_regwrite {n : Nat} {g : G n} {i : Fin n} {r : Step} (w : Write) (c : Ctx g i r)
    (hp : g.pc i = Pc.RegWrite w) (hs : step (Pc.RegWrite w) (g.w.obs i) = ok r) :
    Inv (g.after i r) := by
  have hph := c.inv.phase i c.alive
  rw [hp] at hph
  have hrf : g.w.row i = false := c.inv.row_false i (by simp [hp, RowFalse])
  have hr := step_regwrite _ _ w hs
  subst hr
  refine inv_commit w c rfl ?_ (by simp [hp, NotMaps]) (fun _ => hrf) (by simp [RowFalse]) (by simp [Phase])
  cases w <;> simp_all [Phase, CommitPre]

/-- Every step of every process keeps the invariant. -/
theorem inv_run {n : Nat} {g g' : G n} (hI : Inv g) (hm : Run g g') : Inv g' := by
  cases hm with
  | step i r hal hd hf hs hb =>
    have c : Ctx g i r := ⟨hI, hal, lock_shape _ _ _ ⟨hd, hf⟩ hs, hb⟩
    cases hp : g.pc i with
    | Start => rw [hp] at hs; exact inv_start c hp hs
    | Want => rw [hp] at hs; exact inv_want c hp hs
    | Locked => rw [hp] at hs; exact inv_locked c hp hs
    | Run p l =>
      rw [hp] at hs
      cases p with
      | Inside => exact inv_run_inside l c hp hs
      | Blocked k => exact inv_run_blocked k l c hp hs
      | Fresh => exact inv_unshare l c hp hs
      | Join u way => exact inv_join u way l c hp hs
    | Maps l => rw [hp] at hs; exact inv_maps l c hp hs
    | Executed w l =>
      rw [hp] at hs
      cases l
      · exact inv_executed_unlocked w c hp hs
      · exact inv_executed_locked w c hp hs
    | Entered b => rw [hp] at hs; exact inv_entered b c hp hs
    | RegStart => rw [hp] at hs; exact inv_regstart c hp hs
    | RegLocked => rw [hp] at hs; exact inv_reglocked c hp hs
    | RegWrite w => rw [hp] at hs; exact inv_regwrite w c hp hs
    | Done => exact absurd hp hd
    | Failed => exact absurd hp hf

/-- Every state a run can reach has the invariant: the claims of Spec.lean are read from it. -/
theorem reach_inv {n : Nat} {g : G n} (h : Reach g) : Inv g := by
  induction h with
  | init g h => exact inv_init g h
  | step _ hm ih =>
    cases hm with
    | run hr => exact inv_run ih hr
    | die hd => exact inv_die ih hd

end TreeCore
