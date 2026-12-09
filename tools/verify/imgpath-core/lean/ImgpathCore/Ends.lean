-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: a driven walk ends: from every sound walk, whatever tree answers, there is no
-- infinite run.
-- Why it is needed: the walk follows the links of an image nobody vouched for, and a loop of links
-- must end in an error, not in a build that never ends.
-- Read before this file: Spec.lean, Walk.lean.
import ImgpathCore.Walk
open Aeneas Aeneas.Std Result velarx_imgpath_core
set_option linter.deprecated false
set_option linter.unusedSimpArgs false
namespace ImgpathCore

/-- What a turn takes away: a link counted, else bytes read. -/
def Measure (w : Walk) : Nat × Nat := (40 - w.links.val, PendingLen w + w.pending.val)

theorem step_again {w w' : Walk} (sd : Sound w) (h : w.step = ok (Step.Again, w')) :
    Sound w' ∧ w'.links = w.links ∧ PendingLen w' + w'.pending.val < PendingLen w + w.pending.val := by
  have := step_spec w sd
  rw [h] at this
  obtain ⟨s, _, hl, _, _, hm, _⟩ := (Std.WP.spec_ok _).mp this
  exact ⟨s, hl, hm (by intro e; cases e)⟩

theorem step_look {w w1 : Walk} {p : Std.Usize} {n : Span} (sd : Sound w)
    (h : w.step = ok (Step.Look p n, w1)) :
    Sound w1 ∧ w1.links = w.links ∧ PendingLen w1 + w1.pending.val < PendingLen w + w.pending.val := by
  have := step_spec w sd
  rw [h] at this
  obtain ⟨s, _, hl, _, _, hm, _⟩ := (Std.WP.spec_ok _).mp this
  exact ⟨s, hl, hm (by intro e; cases e)⟩

theorem turn_takes_away (T : Oracle) (small : ∀ p n t, T p n = Ans.link t → t.length ≤ Std.Usize.max / 128)
    {w' w : Walk} (h : Turn T w' w) : Prod.Lex (· < ·) (· < ·) (Measure w') (Measure w) := by
  obtain ⟨sd, d⟩ := h
  cases d with
  | again hs =>
    obtain ⟨_, hl, hm⟩ := step_again sd hs
    unfold Measure
    rw [hl]
    exact Prod.Lex.right _ hm
  | missing hs ht ha =>
    obtain ⟨sd1, hl, hm⟩ := step_look sd hs
    have := answer_spec _ none sd1
    unfold Walk.missing at ha
    rw [ha] at this
    obtain ⟨_, _, htodo, hpend, hlinks, _⟩ := (Std.WP.spec_ok _).mp this
    unfold Measure PendingLen
    rw [htodo, hpend, hlinks, hl]
    exact Prod.Lex.right _ (by unfold PendingLen at hm; exact hm)
  | found hs ht ha =>
    rename_i w1 _ _ k
    obtain ⟨sd1, hl, hm⟩ := step_look sd hs
    have := answer_spec _ (some k) sd1
    unfold Walk.found at ha
    rw [ha] at this
    obtain ⟨_, _, htodo, hpend, hlinks, _⟩ := (Std.WP.spec_ok _).mp this
    unfold Measure PendingLen
    rw [htodo, hpend, hlinks, hl]
    exact Prod.Lex.right _ (by unfold PendingLen at hm; exact hm)
  | link hs ht ha =>
    obtain ⟨sd1, hl, hm⟩ := step_look sd hs
    have := link_spec _ _ sd1 (small _ _ _ ht)
    rw [ha] at this
    obtain ⟨_, _, _, _, hr⟩ := (Std.WP.spec_ok _).mp this
    obtain ⟨c, _, lt, hlk, _⟩ := hr rfl
    unfold Measure
    apply Prod.Lex.left
    rw [hlk, hl]
    have h40 : w.links.val < 40 := by rw [← hl]; exact lt
    omega

/-- **A driven walk ends**: whatever tree answers, no run goes on for ever. -/
theorem walk_ends (T : Oracle) (small : ∀ p n t, T p n = Ans.link t → t.length ≤ Std.Usize.max / 128) :
    ∀ w, Acc (Turn T) w := by
  have wf : WellFounded (InvImage (Prod.Lex (· < ·) (· < ·)) Measure) :=
    InvImage.wf _ (WellFounded.prod_lex Nat.lt_wfRel.wf Nat.lt_wfRel.wf)
  intro w
  exact (Subrelation.wf (fun {a b} h => turn_takes_away T small h) wf).apply w

end ImgpathCore
