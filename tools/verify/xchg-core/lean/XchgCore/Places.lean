-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `range_place`, `one_frame`, `push_piece`, `is_pull` and `auth_verdict` answer.
-- Why it is needed: the places of the data of a request of ranges, the answer that has one frame, the pieces of a push and what a worker may ask the daemon to authorize.
-- Read before this file: Spec.lean, Basics.lean.
-- Notation: `f x ⦃ r => P r ⦄` is "the Rust `f` returns on `x`, with no panic and no endless loop, and its answer `r` satisfies `P`"; `step as ⟨ x, hx ⟩` runs one line of a Rust function and names its result `x` and what is known of it `hx`; `scalar_tac` and `omega` prove facts about machine numbers by arithmetic; `x.val` is the number a machine integer holds.
import Steps
import Lists
import XchgCore.Spec
import XchgCore.Basics
open Aeneas Aeneas.Std Result velarx_xchg_core
namespace XchgCore

theorem the_ranges_are_the_only_places : TheRangesAreTheOnlyPlaces := by
  intro ranges tag offset len
  unfold range_place
  have s_len : ranges.val.length = ranges.length := rfl
  by_cases out : tag ≥ Slice.len ranges
  · have : ranges.val.length ≤ tag.val := by scalar_tac
    simp only [out, ite_true]
    refine (WP.spec_ok _).mpr ⟨?_, ?_⟩
    · simp
      intro x y hr _
      rw [List.getElem?_eq_none this] at hr
      cases hr
    · simp [this]
  · have inside : tag.val < ranges.val.length := by scalar_tac
    simp only [out, ite_false]
    step as ⟨ p ⟩
    rename_i hpair
    obtain ⟨start, e⟩ := p
    step as ⟨ l, hl ⟩
    have hl' : l.val = len.val := by rw [hl, cast_usize_u64]
    simp only [lift, Std.bind_ok]
    have at_tag : ranges.val[tag.val]? = some (start, e) := by
      rw [List.getElem?_eq_getElem inside]; simp [← hpair]
    have he : e.val ≤ Std.U64.max := by scalar_tac
    rcases checked_add_cases offset l with ⟨z, hz, hzv, hle⟩ | ⟨hz, hbig⟩
    · rw [hz]
      simp only
      by_cases h1 : offset ≥ start
      · have h1' : start.val ≤ offset.val := by scalar_tac
        by_cases h2 : z ≤ e
        · have h2' : z.val ≤ e.val := by scalar_tac
          simp [h1, h2, WP.spec_ok]
          exact ⟨⟨start, e, at_tag, by omega, by omega⟩, inside⟩
        · have h2' : e.val < z.val := by scalar_tac
          simp [h1, h2, WP.spec_ok]
          refine ⟨fun x y hr hx => ?_, inside⟩
          rw [at_tag] at hr
          cases hr
          omega
      · have h1' : offset.val < start.val := by scalar_tac
        simp [h1, WP.spec_ok]
        refine ⟨fun x y hr hx => ?_, inside⟩
        rw [at_tag] at hr
        cases hr
        omega
    · rw [hz]
      simp [WP.spec_ok]
      refine ⟨fun x y hr hx => ?_, inside⟩
      rw [at_tag] at hr
      cases hr
      omega

theorem the_one_frame_answer : TheOneFrameAnswer := by
  intro have' tag offset
  unfold one_frame
  cases have' <;> simp [WP.spec_ok]
  by_cases h1 : tag = 0#usize
  · subst h1
    by_cases h2 : offset = 0#u64
    · subst h2; simp
    · simp [h2]
      intro ho; exact h2 (by scalar_tac)
  · simp [h1]
    intro ht; exact absurd (by scalar_tac) h1

theorem the_authorization_answer : TheAuthorizationAnswer := by
  intro pull brokered
  unfold auth_verdict
  cases pull <;> cases brokered <;> simp [WP.spec_ok]

theorem the_pieces_of_a_push : ThePiecesOfAPush := by
  intro at' size len max_piece
  unfold push_piece
  by_cases h0 : len = 0#usize
  · subst h0; simp [WP.spec_ok]
  · have h0' : 0 < len.val := by scalar_tac
    simp [h0]
    by_cases hm : max_piece.val < len.val
    · simp [hm, WP.spec_ok]
    · simp only [hm, ite_false]
      step as ⟨ l, hl ⟩
      have hl' : l.val = len.val := by rw [hl, cast_usize_u64]
      simp only [lift, Std.bind_ok]
      rcases checked_add_cases at' l with ⟨z, hz, hzv, hle⟩ | ⟨hz, hbig⟩
      · rw [hz]
        by_cases hs : z.val ≤ size.val
        · simp [hs, WP.spec_ok]
          omega
        · simp [hs, WP.spec_ok]
          intro _ _
          omega
      · rw [hz]
        simp [WP.spec_ok]
        have : size.val ≤ Std.U64.max := by scalar_tac
        intro _ _
        omega

theorem only_pull : OnlyPull := by
  intro actions
  unfold is_pull
  by_cases h4 : Slice.len actions = 4#usize
  · simp only [h4, ite_true]
    have hl : actions.val.length = 4 := by scalar_tac
    obtain ⟨a, b, c, d, hv⟩ := List.length_eq_four.mp hl
    have ha : actions.val[0]? = some a := by simp [hv]
    have hb : actions.val[1]? = some b := by simp [hv]
    have hc : actions.val[2]? = some c := by simp [hv]
    have hd : actions.val[3]? = some d := by simp [hv]
    step as ⟨ i1, h1 ⟩
    have i1a : i1 = a := by rw [h1]; simp [hv]
    subst i1a
    by_cases e1 : i1 = 112#u8
    · simp only [e1, ite_true]
      step as ⟨ i2, h2 ⟩
      have i2b : i2 = b := by rw [h2]; simp [hv]
      subst i2b
      by_cases e2 : i2 = 117#u8
      · simp only [e2, ite_true]
        step as ⟨ i3, h3 ⟩
        have i3c : i3 = c := by rw [h3]; simp [hv]
        subst i3c
        by_cases e3 : i3 = 108#u8
        · simp only [e3, ite_true]
          step as ⟨ i4, h4' ⟩
          have i4d : i4 = d := by rw [h4']; simp [hv]
          subst i4d
          simp [hv]
          constructor
          · intro h; exact ⟨by scalar_tac, by scalar_tac, by scalar_tac, by scalar_tac⟩
          · rintro ⟨_, _, _, h⟩; scalar_tac
        · simp [e3, WP.spec_ok, hv]
          intros; scalar_tac
      · simp [e2, WP.spec_ok, hv]
        intros; scalar_tac
    · simp [e1, WP.spec_ok, hv]
      intros; scalar_tac
  · have hl : actions.val.length ≠ 4 := by scalar_tac
    simp [h4, WP.spec_ok]
    intro h; apply hl; simpa using congrArg List.length h
end XchgCore
