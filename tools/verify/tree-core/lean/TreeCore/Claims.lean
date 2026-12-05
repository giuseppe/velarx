-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof of each claim of Spec.lean, from the invariant of every
-- reachable state (Inv.lean, Preserve.lean) and the facts about one step (Plan.lean).
-- Why it is needed: Theorems.lean ties each claim to its proof.
-- Read before this file: Spec.lean.
import TreeCore.Spec
import TreeCore.Preserve
open Aeneas Aeneas.Std Result velarx_tree_core
namespace TreeCore

theorem the_plan_of_a_process : ThePlanOfAProcess := by
  intro a b c d
  cases a <;> cases b <;> cases c <;> cases d <;> simp [plan, found, unknown]

theorem the_need_to_write : TheNeedToWrite := by
  intro p register
  cases p <;> cases register <;> simp [needs_write]

theorem the_write_of_a_plan : TheWriteOfAPlan := by
  intro p
  cases p with
  | Join u way => cases way <;> simp [written]
  | Blocked k => cases k <;> simp [written]
  | _ => simp [written]

theorem the_record_of_a_process : TheRecordOfAProcess := by
  refine ⟨?_, ?_⟩
  · intro a b; cases a <;> cases b <;> simp [replaced]
  · intro x seen; cases x <;> cases seen <;> simp [record]

theorem the_lock_is_held_from_begin_to_commit : TheLockIsHeldFromBeginToCommit := by
  refine ⟨by simp [heldB_eq], by simp [heldB_eq], ?_⟩
  intro pc obs r hd hf h
  have := lock_shape pc obs r ⟨hd, hf⟩ h
  exact ⟨this.begin_, this.release, this.same⟩

theorem the_lock_is_asked_only_to_record : TheLockIsAskedOnlyToRecord := by
  refine ⟨?_, ?_⟩
  · intro pc obs r h hb
    cases pc with
    | Start => obtain ⟨p, _, hop, _⟩ := step_start obs r h; simp [hop] at hb
    | Want => simp
    | Locked => obtain ⟨p, _, hop, _⟩ := step_locked obs r h; simp [hop] at hb
    | Run p l =>
      cases p with
      | Inside => rw [step_run_inside obs r l h] at hb; simp at hb
      | Fresh => rw [step_run_fresh obs r l h] at hb; simp at hb
      | Blocked k => rw [step_run_blocked obs r k l h] at hb; cases l <;> simp at hb
      | Join u way => rw [step_run_join obs r u way l h] at hb; simp at hb
    | Maps l => rw [step_maps obs r l h] at hb; simp at hb
    | Executed w l =>
      rcases step_executed obs r w l h with ⟨_, hop, _⟩ | ⟨_, hr⟩
      · simp [hop] at hb
      · subst hr; simp at hb
    | Entered b => obtain ⟨hop, _⟩ := step_entered obs r b h; simp [hop] at hb
    | RegStart => simp
    | RegLocked =>
      rcases step_reglocked obs r h with hr | ⟨hr, _⟩ | ⟨hr, _⟩ | ⟨hr, _⟩ <;> subst hr <;> simp at hb
    | RegWrite w => rw [step_regwrite obs r w h] at hb; simp at hb
    | Done => simp [step, go] at h; subst h; simp at hb
    | Failed => simp [step, go] at h; subst h; simp at hb
  · intro obs r h hn
    obtain ⟨_, _, _, _, hr⟩ := step_start obs r h
    exact hr hn

theorem a_blocked_plan_is_refused_at_once : ABlockedPlanIsRefusedAtOnce := by
  refine ⟨?_, ?_, ?_⟩
  · intro k l obs
    cases l <;> simp [step, run, go]
  · intro obs; simp [step, go]
  · intro obs r h hop
    rcases step_reglocked obs r h with hr | ⟨hr, _⟩ | ⟨hr, _⟩ | ⟨hr, _⟩ <;> subst hr <;> simp_all

theorem the_write_lock_is_exclusive : TheWriteLockIsExclusive :=
  fun _ _ h i j hij ai aj hh => (reach_inv h).excl i j hij ai aj hh

/-- A step that is not a commit leaves the rows and the recorded pair as they are. -/
theorem apply_keeps_the_record {n : Nat} (w : W n) (i : Fin n) (op : Op) (h : ∀ x, op ≠ Op.Commit x) :
    (w.apply i op).row = w.row ∧ (w.apply i op).recU = w.recU ∧ (w.apply i op).recM = w.recM := by
  cases op with
  | Commit x => exact absurd rfl (h x)
  | _ => simp [W.apply]

theorem the_database_is_written_only_under_the_lock : TheDatabaseIsWrittenOnlyUnderTheLock := by
  intro n g g' h hm hch
  cases hm with
  | die hd => cases hd; simp at hch
  | run hr =>
    cases hr with
    | step i r hal hd hf hs hb =>
      by_cases hc : ∃ x, r.op = Op.Commit x
      · obtain ⟨x, hx⟩ := hc
        exact ⟨i, hal, ((lock_shape _ _ _ ⟨hd, hf⟩ hs).release (Or.inr ⟨x, hx⟩)).1⟩
      · push Not at hc
        obtain ⟨h1, h2, h3⟩ := apply_keeps_the_record g.w i r.op hc
        simp [G.after, h1, h2, h3] at hch

/-- Where a commit comes from, and what its process found. -/
theorem commit_origin {n : Nat} {g : G n} (hI : Inv g) {i : Fin n} {r : Step} {w : Write}
    (hal : g.w.alive i = true) (hd : g.pc i ≠ Pc.Done) (hf : g.pc i ≠ Pc.Failed)
    (hs : step (g.pc i) (g.w.obs i) = ok r) (hc : r.op = Op.Commit w) : CommitPre w g.w i := by
  have hph := hI.phase i hal
  cases hp : g.pc i with
  | Executed x l =>
    rw [hp] at hs hph
    rcases step_executed _ _ x l hs with ⟨hl, hop, _⟩ | ⟨_, hr⟩
    · subst hl
      rw [hop] at hc
      have hxw : x = w := by injection hc
      subst hxw
      cases x <;> simp_all [Phase, CommitPre]
    · rw [hr] at hc; simp at hc
  | RegWrite x =>
    rw [hp] at hs hph
    rw [step_regwrite _ _ x hs] at hc
    simp at hc; subst hc
    cases x <;> simp_all [Phase, CommitPre]
  | Start => rw [hp] at hs; obtain ⟨_, _, hop, _⟩ := step_start _ _ hs; rw [hop] at hc; simp at hc
  | Want => rw [hp] at hs; rw [step_want _ _ hs] at hc; simp at hc
  | Locked => rw [hp] at hs; obtain ⟨_, _, hop, _⟩ := step_locked _ _ hs; rw [hop] at hc; simp at hc
  | Run p l =>
    rw [hp] at hs
    cases p with
    | Inside => rw [step_run_inside _ _ l hs] at hc; simp at hc
    | Fresh => rw [step_run_fresh _ _ l hs] at hc; simp at hc
    | Blocked k => rw [step_run_blocked _ _ k l hs] at hc; cases l <;> simp at hc
    | Join u way => rw [step_run_join _ _ u way l hs] at hc; simp at hc
  | Maps l => rw [hp] at hs; rw [step_maps _ _ l hs] at hc; simp at hc
  | Entered b => rw [hp] at hs; obtain ⟨hop, _⟩ := step_entered _ _ b hs; rw [hop] at hc; simp at hc
  | RegStart => rw [hp] at hs; rw [step_regstart _ _ hs] at hc; simp at hc
  | RegLocked =>
    rw [hp] at hs
    rcases step_reglocked _ _ hs with hr | ⟨hr, _⟩ | ⟨hr, _⟩ | ⟨hr, _⟩ <;> rw [hr] at hc <;> simp at hc
  | Done => exact absurd hp hd
  | Failed => exact absurd hp hf

theorem at_most_one_pair_has_holders : AtMostOnePairHasHolders := by
  intro n g h i j ai ri aj rj
  have hI := reach_inv h
  obtain ⟨_, hu, _, hm⟩ := hI.members i ⟨ai, ri⟩
  obtain ⟨_, hu', _, hm'⟩ := hI.members j ⟨aj, rj⟩
  exact ⟨hu.trans hu'.symm, hm.trans hm'.symm⟩

theorem a_holder_is_never_without_a_pair_to_join : AHolderIsNeverWithoutAPairToJoin := by
  intro n g h i ai ri
  have hI := reach_inv h
  obtain ⟨hu0, hu, hm0, hm⟩ := hI.members i ⟨ai, ri⟩
  obtain ⟨a, ha⟩ := Option.ne_none_iff_exists'.1 hu0
  obtain ⟨b, hb⟩ := Option.ne_none_iff_exists'.1 hm0
  exact ⟨a, b, ha, hb, hI.recU_complete a ha, hI.recM_complete b hb, hu.trans ha, hm.trans hb⟩

theorem the_pair_is_replaced_only_where_no_holder_lives : ThePairIsReplacedOnlyWhereNoHolderLives := by
  intro n g g' h hm hch j
  have hI := reach_inv h
  cases hm with
  | die hd => cases hd; simp at hch
  | run hr =>
    cases hr with
    | step i r hal hd hf hs hb =>
      by_cases hc : ∃ x, r.op = Op.Commit x
      · obtain ⟨x, hx⟩ := hc
        have hpre := commit_origin hI hal hd hf hs hx
        cases x with
        | Nothing => simp [G.after, hx, W.apply] at hch
        | Add => simp [G.after, hx, W.apply] at hch
        | NewMnt => exact hpre.2.2.2 j
        | Fresh => exact hpre.2.2 j
      · push Not at hc
        obtain ⟨h1, h2, h3⟩ := apply_keeps_the_record g.w i r.op hc
        simp [G.after, h2, h3] at hch

theorem when_nobody_dies_one_pair_is_made : WhenNobodyDiesOnePairIsMade := by
  intro n g g' h hm hal hrec
  by_contra hne
  have hch : g'.w.recU ≠ g.w.recU ∨ g'.w.recM ≠ g.w.recM := by
    by_cases h1 : g'.w.recU = g.w.recU
    · right; intro h2; exact hne ⟨h1, h2⟩
    · left; exact h1
  obtain ⟨j, hj⟩ := (reach_inv h).rows_exist hrec
  exact the_pair_is_replaced_only_where_no_holder_lives n g g' h hm hch j ⟨hal j, hj⟩

theorem a_namespace_is_recorded_or_joined_only_when_made : ANamespaceIsRecordedOrJoinedOnlyWhenMade :=
  fun _ _ h =>
    ⟨(reach_inv h).recU_complete, (reach_inv h).recM_complete, (reach_inv h).pinU_complete,
      (reach_inv h).pinM_complete⟩

theorem a_join_takes_the_namespace_it_opened : AJoinTakesTheNamespaceItOpened := by
  intro n g h i u way l hp hal
  have hph := (reach_inv h).phase i hal
  rw [hp] at hph
  obtain ⟨h1, _, _, h4, h5⟩ := hph
  refine ⟨h1, h4, fun hl => ?_⟩
  obtain ⟨_, h6, _, _, h9, _⟩ := h5 hl
  exact ⟨h6, fun hw => (h9 hw).2⟩

/-- A look that found a holder: one lives, can be opened, and is in the recorded namespace. -/
theorem seen_found_exists {n : Nat} (w : W n) (rec : Option (Fin n)) (nsOf : Fin n → Option (Fin n))
    (h : w.seen rec nsOf = Seen.Found) :
    ∃ j, w.alive j = true ∧ w.row j = true ∧ w.hidden j = false ∧ rec ≠ none ∧ nsOf j = rec := by
  unfold W.seen at h
  split at h
  · rename_i h1
    obtain ⟨j, hj, hh, hr, hn⟩ := h1
    exact ⟨j, hj.1, hj.2, hh, hr, hn⟩
  · split at h <;> simp at h

theorem a_look_opens_only_the_namespace_of_a_live_holder : ALookOpensOnlyTheNamespaceOfALiveHolder := by
  intro n g g' hm i
  cases hm with
  | die hd => cases hd; simp
  | run hr =>
    cases hr with
    | step k r hal hd hf hs hb =>
      by_cases hl : r.op = Op.Look
      · constructor
        · intro hne
          by_cases hik : i = k
          · subst hik
            by_cases hfound : g.w.seen g.w.recU g.w.uns = Seen.Found
            · obtain ⟨j, hj⟩ := seen_found_exists _ _ _ hfound
              simp [G.after, hl, W.apply, hfound]
              exact ⟨j, hj⟩
            · simp [G.after, hl, W.apply, hfound] at hne
          · simp [G.after, hl, W.apply, hik] at hne
        · intro hne
          by_cases hik : i = k
          · subst hik
            by_cases hfound : g.w.seen g.w.recM g.w.mns = Seen.Found
            · obtain ⟨j, hj⟩ := seen_found_exists _ _ _ hfound
              simp [G.after, hl, W.apply, hfound]
              exact ⟨j, hj⟩
            · simp [G.after, hl, W.apply, hfound] at hne
          · simp [G.after, hl, W.apply, hik] at hne
      · have hp : (g.w.apply k r.op).pinU = g.w.pinU ∧ (g.w.apply k r.op).pinM = g.w.pinM := by
          cases hop : r.op with
          | Commit x => cases x <;> simp [W.apply]
          | _ => simp_all [W.apply]
        simp [G.after, hp.1, hp.2]

theorem no_deadlock : NoDeadlock := by
  intro n g h
  by_cases hall : ∀ i, g.w.alive i = true → g.pc i = Pc.Done ∨ g.pc i = Pc.Failed
  · exact Or.inl hall
  right
  push Not at hall
  obtain ⟨i0, hal0, hd0, hf0⟩ := hall
  -- the process that moves: the one that holds the lock if there is one, else any
  have hnt : ∀ j, heldB (g.pc j) = true → g.pc j ≠ Pc.Done ∧ g.pc j ≠ Pc.Failed := by
    intro j hj
    constructor <;> intro h <;> simp [h, heldB_eq] at hj
  by_cases hholder : ∃ j, g.w.alive j = true ∧ heldB (g.pc j) = true
  · obtain ⟨j, haj, hhj⟩ := hholder
    obtain ⟨r, hr⟩ := step_returns (g.pc j) (g.w.obs j)
    refine ⟨_, Run.step g j r haj (hnt j hhj).1 (hnt j hhj).2 hr ?_⟩
    intro hb
    have := ((lock_shape _ _ _ (hnt j hhj) hr).begin_ hb).1
    simp_all
  · push Not at hholder
    obtain ⟨r, hr⟩ := step_returns (g.pc i0) (g.w.obs i0)
    refine ⟨_, Run.step g i0 r hal0 hd0 hf0 hr ?_⟩
    intro _ j _ haj
    simpa using hholder j haj

end TreeCore
