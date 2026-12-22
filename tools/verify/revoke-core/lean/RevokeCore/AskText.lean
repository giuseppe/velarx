-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what the checks of a whole text come to, when `ask` is called as the shell
-- calls it, one part after the other: of the heads of one issuer that are newer than what is held,
-- the first two are asked, whatever the other issuers' heads are.
-- Why it is needed: the claims of Spec.lean about a text are read from `asks_answer`.
-- Read before this file: Spec.lean, AskLoop.lean.
-- Notation: `l.take j` is the first `j` elements of `l`; `l ++ l'` is `l` and then `l'`.
import RevokeCore.AskLoop

open Aeneas Aeneas.Std Result velarx_revoke_core

open Classical

namespace RevokeCore

theorem count_of_append (asked : List Held) (e : Held) (k : Std.U64) :
    CountOf (asked ++ [e]) k = CountOf asked k + (if e.issuer = k then 1 else 0) := by
  unfold CountOf CountFrom
  simp only [List.drop_zero, List.filter_append, List.length_append]
  by_cases c : e.issuer = k <;> simp [c]

theorem newer_before_cons' (held : List Held) (h : Std.U64 × Std.U64)
    (rest : List (Std.U64 × Std.U64)) (j : Nat) (k : Std.U64) :
    NewerHeadsBefore held (h :: rest) (j + 1) k =
      (if h.1 = k ∧ NewerThanHeld held h.1 h.2 then 1 else 0) + NewerHeadsBefore held rest j k := by
  unfold NewerHeadsBefore
  rw [List.take_succ_cons, List.filter_cons]
  by_cases c1 : h.1 = k
  · subst c1
    by_cases c2 : NewerThanHeld held h.1 h.2 <;> simp [c2] <;> omega
  · simp [c1]

/-- **The checks of a text**: for every state of what was asked, the answer at a place is true
exactly when the head is newer than what is held and the entries asked plus the newer heads of
its issuer before it are fewer than two; and no more than two of an issuer are asked after. -/
theorem asks_answer (held : Slice Held) (heads : List (Std.U64 × Std.U64)) :
    ∀ (asked : List Held), (∀ k, CountOf asked k ≤ 2) →
      asked.length + heads.length ≤ Std.Usize.max →
      Asks held asked heads ⦃ r =>
        r.1.length = heads.length ∧
        (∀ j h, heads[j]? = some h →
          (r.1[j]? = some true ↔
            NewerThanHeld held.val h.1 h.2 ∧
              CountOf asked h.1 + NewerHeadsBefore held.val heads j h.1 < 2)) ∧
        (∀ k, CountOf r.2 k ≤ 2) ⦄ := by
  induction heads with
  | nil =>
    intro asked hu _
    unfold Asks
    refine (WP.spec_ok _).mpr ?_
    simp [hu]
  | cons h rest ih =>
    intro asked hu fits
    unfold Asks
    have hl : asked.length ≤ Std.Usize.max := by simp at fits; omega
    simp only [hl, ↓reduceDIte]
    step with ask_is_newer_and_few held (Slice.from asked hl) h.1 h.2 as ⟨ r, hr ⟩
    have hr' : r = true ↔ NewerThanHeld held.val h.1 h.2 ∧ CountOf asked h.1 < 2 := by
      have e : (Slice.from asked hl).val = asked := Slice.from_val _ _
      rw [e] at hr; exact hr
    have hcount : ∀ k, CountOf (if r = true then asked ++ [{ issuer := h.1, number := h.2 : Held }]
        else asked) k = CountOf asked k + (if r = true ∧ h.1 = k then 1 else 0) := by
      intro k
      by_cases rt : r = true
      · simp only [rt, ite_true, true_and]
        rw [count_of_append]
      · simp [rt]
    have hu' : ∀ k, CountOf (if r = true then asked ++ [{ issuer := h.1, number := h.2 : Held }]
        else asked) k ≤ 2 := by
      intro k
      rw [hcount k]
      have hk := hu k
      by_cases rt : r = true ∧ h.1 = k
      · obtain ⟨rt1, rt2⟩ := rt
        subst rt2
        have := (hr'.mp rt1).2
        simp [rt1]; omega
      · simp [rt]; omega
    have fits' : (if r = true then asked ++ [{ issuer := h.1, number := h.2 : Held }]
        else asked).length + rest.length ≤ Std.Usize.max := by
      split <;> simp at fits ⊢ <;> omega
    step with ih _ hu' fits' as ⟨ more, hlen, hj, hfin ⟩
    refine ⟨by simp [hlen], ?_, hfin⟩
    intro j h' hj'
    rcases j with _ | j
    · -- the first head

      simp only [List.getElem?_cons_zero, Option.some.injEq] at hj'
      subst hj'
      simp [NewerHeadsBefore, hr']
    · simp only [List.getElem?_cons_succ] at hj'
      have := hj j h' hj'
      simp only [List.getElem?_cons_succ]
      rw [this, hcount, newer_before_cons']
      by_cases c : r = true ∧ h.1 = h'.1
      · obtain ⟨c1, c2⟩ := c
        have hn : NewerThanHeld held.val h.1 h.2 := (hr'.mp c1).1
        rw [← c2]
        simp [c1, hn]
        omega
      · by_cases c2 : h.1 = h'.1
        · have rf : r = false := by
            cases hr0 : r
            · rfl
            · exact absurd ⟨hr0, c2⟩ c
          have hn : ¬ (NewerThanHeld held.val h.1 h.2 ∧ CountOf asked h.1 < 2) := by
            intro hh; have := hr'.mpr hh; simp [rf] at this
          have hz : CountOf asked h.1 ≥ 2 ∨ ¬ NewerThanHeld held.val h.1 h.2 := by
            by_cases hnn : NewerThanHeld held.val h.1 h.2
            · left; by_contra hlt; exact hn ⟨hnn, by omega⟩
            · right; exact hnn
          rw [← c2]
          simp [rf]
          intro _
          rcases hz with hz | hz
          · omega
          · simp [hz]
        · simp [c2]

end RevokeCore
