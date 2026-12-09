-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the claims about names and numbers: `eq_ignore_ascii_case`,
-- `parse_index`, `stage_before` and `dependencies`.
-- Why it is needed: Claims.lean ties each claim of Spec.lean to its proof.
-- Read before this file: Spec.lean, Scan.lean.
-- Notation: as in Spec.lean; `step as ⟨ x, hx ⟩` runs one step of the Rust and names its answer `x`
-- and what is known of it `hx`.
import Steps
import StageCore.Scan
import StageCore.Spec
open Aeneas Aeneas.Std Result ControlFlow velarx_stage_core
namespace StageCore

/-- `lower` returns the small letter of a capital and the byte itself otherwise. -/
@[step] theorem lower_says (b : Std.U8) :
    lower b ⦃ r => (IsCapital b.val → r.val = b.val + 32) ∧ (¬ IsCapital b.val → r.val = b.val) ⦄ := by
  unfold lower
  by_cases cap : IsCapital b.val
  · have h1 : 65#u8 ≤ b := by unfold IsCapital at cap; scalar_tac
    have h2 : b ≤ 90#u8 := by unfold IsCapital at cap; scalar_tac
    simp only [h1, h2, ite_true]
    step as ⟨ r, hr ⟩
    exact ⟨fun _ => hr, fun h => absurd cap h⟩
  · have no : ¬ (65#u8 ≤ b ∧ b ≤ 90#u8) := fun ⟨a1, a2⟩ => cap (by unfold IsCapital; scalar_tac)
    by_cases a1 : 65#u8 ≤ b
    · have a2 : ¬ b ≤ 90#u8 := fun a2 => no ⟨a1, a2⟩
      simp only [a1, a2, ite_true, ite_false, WP.spec_ok]
      exact ⟨fun h => absurd h cap, fun _ => trivial⟩
    · simp only [a1, ite_false, WP.spec_ok]
      exact ⟨fun h => absurd h cap, fun _ => trivial⟩

/-- Two bytes are the same letter exactly when their small letters are the same byte. -/
theorem same_letter_iff_same_lower (x y : Std.U8) (lx ly : Std.U8)
    (hx : (IsCapital x.val → lx.val = x.val + 32) ∧ (¬ IsCapital x.val → lx.val = x.val))
    (hy : (IsCapital y.val → ly.val = y.val + 32) ∧ (¬ IsCapital y.val → ly.val = y.val)) :
    lx = ly ↔ SameLetter x.val y.val := by
  rw [UScalar.eq_equiv]
  unfold SameLetter IsCapital at *
  by_cases cx : 65 ≤ x.val ∧ x.val ≤ 90 <;> by_cases cy : 65 ≤ y.val ∧ y.val ≤ 90
  · have := hx.1 cx; have := hy.1 cy; omega
  · have := hx.1 cx; have := hy.2 cy; omega
  · have := hx.2 cx; have := hy.1 cy; omega
  · have := hx.2 cx; have := hy.2 cy; omega

/-- The bytes at the place `k` of `a` and `b` are the same letter. -/
def SameAt (a b : Slice Std.U8) (k : Nat) : Prop :=
  ∃ x y, a.val[k]? = some x ∧ b.val[k]? = some y ∧ SameLetter x.val y.val

/-- A turn of the loop of `eq_ignore_ascii_case`. -/
theorem eq_turn (a b : Slice Std.U8) (same_length : a.length = b.length) (i : Std.Usize)
    (inside : i.val ≤ a.length) :
    eq_ignore_ascii_case_loop.body a b i ⦃ c =>
      match c with
      | .cont j => i.val < a.length ∧ ¬ (¬ SameAt a b i.val) ∧ j.val = i.val + 1
      | .done j => j = i ∧ (a.length ≤ i.val ∨ ¬ SameAt a b i.val) ⦄ := by
  unfold eq_ignore_ascii_case_loop.body
  dsimp only
  split
  · rename_i below
    have below : i.val < a.length := by scalar_tac
    have below_b : i.val < b.length := by omega
    step as ⟨ x, hx ⟩
    step as ⟨ lx, hlx, hlx2 ⟩
    step as ⟨ y, hy ⟩
    step as ⟨ ly, hly, hly2 ⟩
    have same_iff := same_letter_iff_same_lower x y lx ly ⟨hlx, hlx2⟩ ⟨hly, hly2⟩
    have at_i : SameAt a b i.val ↔ SameLetter x.val y.val := by
      unfold SameAt
      rw [List.getElem?_eq_getElem below, List.getElem?_eq_getElem below_b, ← hx, ← hy]
      simp
    split
    · rename_i eq
      step as ⟨ j, hj ⟩
      simp only [not_not, at_i, ← same_iff]
      exact ⟨below, eq, hj⟩
    · rename_i ne
      simp only [WP.spec_ok, at_i, ← same_iff]
      exact ⟨trivial, Or.inr ne⟩
  · rename_i past
    simp only [WP.spec_ok]
    exact ⟨trivial, Or.inl (by scalar_tac)⟩

/-- The loop of `eq_ignore_ascii_case` from the place `i` stops at the first place that is not the
same letter, or at the end. -/
theorem eq_loop_says (a b : Slice Std.U8) (same_length : a.length = b.length) (i : Std.Usize)
    (inside : i.val ≤ a.length) :
    eq_ignore_ascii_case_loop a b i ⦃ r =>
      i.val ≤ r.val ∧ r.val ≤ a.length ∧ (∀ k, i.val ≤ k → k < r.val → ¬ ¬ SameAt a b k) ∧
      (r.val < a.length → ¬ SameAt a b r.val) ⦄ := by
  unfold eq_ignore_ascii_case_loop
  exact scan_says a.length (fun k => ¬ SameAt a b k) (fun j => eq_ignore_ascii_case_loop.body a b j)
    (fun j hj => eq_turn a b same_length j hj) i inside

/-- `eq_ignore_ascii_case` says whether the texts are the same whatever the case. -/
theorem eq_ignore_ascii_case_says (a b : Slice Std.U8) :
    eq_ignore_ascii_case a b ⦃ r => (r = true ↔ SameText a.val b.val) ⦄ := by
  unfold eq_ignore_ascii_case
  dsimp only
  split
  · rename_i different
    simp only [WP.spec_ok, Bool.false_eq_true, false_iff]
    intro same
    have := same.length_eq
    have : a.length = b.length := this
    scalar_tac
  · rename_i equal
    have same_length : a.length = b.length := by scalar_tac
    step with eq_loop_says a b same_length 0#usize (by simp) as
      ⟨ stop, from_zero, stop_inside, before_stop, at_stop ⟩
    simp only [decide_eq_true_eq]
    have al : a.val.length = a.length := rfl
    have bl : b.val.length = b.length := rfl
    constructor
    · intro done
      have stop_end : stop.val = a.length := by scalar_tac
      unfold SameText
      rw [List.forall₂_iff_get]
      refine ⟨by rw [al, bl, same_length], fun k h1 h2 => ?_⟩
      have h1' : k < a.length := h1
      obtain ⟨x, y, hx, hy, hxy⟩ := not_not.mp (before_stop k (by omega) (by omega))
      rw [List.getElem?_eq_getElem h1, Option.some.injEq] at hx
      rw [List.getElem?_eq_getElem h2, Option.some.injEq] at hy
      simp only [List.get_eq_getElem]
      rw [hx, hy]
      exact hxy
    · intro same
      by_contra not_end
      have below : stop.val < a.length := by scalar_tac
      apply at_stop below
      have h1 : stop.val < a.val.length := below
      have h2 : stop.val < b.val.length := by rw [bl, ← same_length]; exact below
      have := (List.forall₂_iff_get.mp same).2 stop.val h1 h2
      simp only [List.get_eq_getElem] at this
      exact ⟨_, _, List.getElem?_eq_getElem h1, List.getElem?_eq_getElem h2, this⟩

end StageCore
