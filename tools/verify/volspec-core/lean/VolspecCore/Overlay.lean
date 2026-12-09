-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the checks that end `parse_options`: the directories of an overlay
-- (`upperdir`, `workdir`: only with `O`, both or none, absolute), and what `O` excludes.
-- Why it is needed: they are the only rules that look at the options as a whole.
-- Read before this file: Spec.lean, Lits.lean.
import VolspecCore.Lits
open Aeneas Aeneas.Std Result velarx_volspec_core
set_option linter.unusedSimpArgs false
namespace VolspecCore

/-- **`is_abs`** says the piece begins with `/`. -/
theorem is_abs_says (text : Slice Std.U8) (s : Span) (ordered : s.start.val ≤ s.end.val)
    (inside : s.end.val ≤ text.length) :
    is_abs text s ⦃ r => (r = true ↔ (Piece (Bytes text.val) s.start s.end).head? = some 47) ⦄ := by
  unfold is_abs is_empty
  simp only [Std.bind_ok]
  split
  · rename_i empty
    have : s.start.val ≥ s.end.val := by simpa [UScalar.le_equiv] using empty
    have e : Piece (Bytes text.val) s.start s.end = [] := by simp [Piece]; omega
    simp [e]
  · rename_i nonempty
    have lt : s.start.val < s.end.val := by simpa [UScalar.le_equiv] using nonempty
    step as ⟨ x, x_post ⟩
    have x_at := bytes_at text s.start x (by omega) x_post
    rw [piece_cons _ _ _ _ lt x_at]
    simp [UScalar.eq_equiv]

/-- **`is_absolute_dir`** says the piece is an absolute path with no `:`. -/
theorem is_absolute_dir_says (text : Slice Std.U8) (d : Span) (ordered : d.start.val ≤ d.end.val)
    (inside : d.end.val ≤ text.length) :
    is_absolute_dir text d ⦃ r => (r = true ↔ AbsoluteDir (Piece (Bytes text.val) d.start d.end)) ⦄ := by
  unfold is_absolute_dir
  apply Std.WP.spec_bind (is_abs_says text d ordered inside)
  intro b hb
  split
  · rename_i yes
    step as ⟨ b1, hb1 ⟩
    simp only [AbsoluteDir]
    have := hb.mp yes
    simp [this, hb1]
  · rename_i no
    refine (Std.WP.spec_ok _).mpr ?_
    simp only [AbsoluteDir]
    constructor
    · intro h; cases h
    · intro h; exact absurd (hb.mpr h.1) no



theorem check_dir_says (text : Slice Std.U8) (dir : Option Span) (well : WellDir text dir) :
    check_dir text dir ⦃ r => (r = core.result.Result.Ok () ↔
      ∀ d, dir = some d → AbsoluteDir (Piece (Bytes text.val) d.start d.end)) ⦄ := by
  unfold check_dir
  cases dir with
  | none => refine (Std.WP.spec_ok _).mpr ?_; simp
  | some d =>
    obtain ⟨o, i⟩ := well d rfl
    apply Std.WP.spec_bind (is_absolute_dir_says text d o i)
    intro b hb
    split
    · rename_i yes
      refine (Std.WP.spec_ok _).mpr ?_
      simp [hb.mp yes]
    · rename_i no
      simp only [fault, Std.bind_ok]
      refine (Std.WP.spec_ok _).mpr ?_
      simp only [Option.some.injEq, forall_eq']
      constructor
      · intro h; cases h
      · intro h; exact absurd (hb.mpr h) no

theorem check_dirs_need_o_says (s : Spec) :
    check_dirs_need_o s ⦃ r => (r = core.result.Result.Ok () ↔
      (s.overlay = false → s.upperdir = none ∧ s.workdir = none)) ⦄ := by
  unfold check_dirs_need_o has_dirs
  split
  · rename_i o
    refine (Std.WP.spec_ok _).mpr ?_
    simp [o]
  · rename_i o
    have o' : s.overlay = false := by simpa using o
    cases hu : s.upperdir <;> cases hw : s.workdir <;>
      simp [core.option.Option.is_some, plain, o']



theorem check_dirs_together_says (s : Spec) :
    check_dirs_together s ⦃ r => (r = core.result.Result.Ok () ↔
      s.upperdir.isSome = s.workdir.isSome) ⦄ := by
  unfold check_dirs_together
  cases hu : s.upperdir <;> cases hw : s.workdir <;>
    simp [core.option.Option.is_some, plain]

/-- **The directories of an overlay**: `check_overlay_dirs` accepts exactly when there are none
without `O`, both or none, and each one is absolute. -/
theorem check_overlay_dirs_says (text : Slice Std.U8) (s : Spec) (wu : WellDir text s.upperdir)
    (ww : WellDir text s.workdir) :
    check_overlay_dirs text s ⦃ r => (r = core.result.Result.Ok () ↔
      ((s.overlay = false → s.upperdir = none ∧ s.workdir = none) ∧
        s.upperdir.isSome = s.workdir.isSome ∧
        (∀ d, s.upperdir = some d → AbsoluteDir (Piece (Bytes text.val) d.start d.end)) ∧
        (∀ d, s.workdir = some d → AbsoluteDir (Piece (Bytes text.val) d.start d.end)))) ⦄ := by
  unfold check_overlay_dirs
  apply Std.WP.spec_bind (check_dirs_need_o_says s)
  intro r1 h1
  cases r1 with
  | Ok u =>
    simp only [branch_ok, Std.bind_ok]
    apply Std.WP.spec_bind (check_dirs_together_says s)
    intro r2 h2
    cases r2 with
    | Ok u2 =>
      simp only [branch_ok, Std.bind_ok]
      apply Std.WP.spec_bind (check_dir_says text s.upperdir wu)
      intro r3 h3
      cases r3 with
      | Ok u3 =>
        simp only [branch_ok, Std.bind_ok]
        apply Std.WP.spec_mono (check_dir_says text s.workdir ww)
        intro r4 h4
        rw [h4]
        have a1 := h1.mp rfl
        have a2 := h2.mp rfl
        have a3 := h3.mp rfl
        constructor
        · intro h; exact ⟨a1, a2, a3, h⟩
        · intro h; exact h.2.2.2
      | Err f3 =>
        simp only [branch_err, from_residual_err, Std.bind_ok]
        refine (Std.WP.spec_ok _).mpr ?_
        constructor
        · intro h; cases h
        · intro h; exact absurd (h3.mpr h.2.2.1) (by simp)
    | Err f2 =>
      simp only [branch_err, from_residual_err, Std.bind_ok]
      refine (Std.WP.spec_ok _).mpr ?_
      constructor
      · intro h; cases h
      · intro h; exact absurd (h2.mpr h.2.1) (by simp)
  | Err f1 =>
    simp only [branch_err, from_residual_err, Std.bind_ok]
    refine (Std.WP.spec_ok _).mpr ?_
    constructor
    · intro h; cases h
    · intro h; exact absurd (h1.mpr h.1) (by simp)

theorem check_overlay_alone_says (s : Spec) :
    check_overlay_alone s ⦃ r => (r = core.result.Result.Ok () ↔
      (s.overlay = true → s.relabel = none ∧ s.chown = false ∧ s.idmap = none)) ⦄ := by
  unfold check_overlay_alone has_owner_option
  cases ho : s.overlay <;> cases hr : s.relabel <;> cases hc : s.chown <;> cases hi : s.idmap <;>
    simp [core.option.Option.is_some, plain]

end VolspecCore
