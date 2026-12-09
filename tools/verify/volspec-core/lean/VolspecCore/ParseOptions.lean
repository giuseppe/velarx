-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the loop of `parse_options` over the options of `-v`, and `parse_options`
-- itself: it accepts exactly the options that are table options (at most one `bind` or `rbind`)
-- and an overlay that keeps its rules, and changes the mount only as `OnlyTable` says.
-- Why it is needed: `parse_volume` and `from_values` take their options from here.
-- Read before this file: Spec.lean, Options.lean, Overlay.lean.
import VolspecCore.Options
import VolspecCore.Overlay
open Aeneas Aeneas.Std Result velarx_volspec_core
set_option linter.unusedSimpArgs false
namespace VolspecCore

open Classical

/-- A change by the options of a list is a change by the options of a longer list. -/
theorem only_table_mono {text : List Nat} {a b : List Span} {s s' : Spec} (h : OnlyTable text a s s')
    (sub : ∀ x ∈ a, x ∈ b) (le : a.length ≤ b.length) : OnlyTable text b s s' := by
  obtain ⟨k, so, t, sb, i, d, ⟨n, e, l, a1⟩, u, w, m⟩ := h
  refine ⟨k, so, t, sb, i, d, ⟨n, e, by omega, fun x hx => ?_⟩, ?_, ?_, ?_⟩
  · obtain ⟨v, o, ho, h⟩ := a1 x hx
    exact ⟨v, o, sub o ho, h⟩
  · intro x hx
    rcases u x hx with h | ⟨o, ho, v⟩
    · exact Or.inl h
    · exact Or.inr ⟨o, sub o ho, v⟩
  · intro x hx
    rcases w x hx with h | ⟨o, ho, v⟩
    · exact Or.inl h
    · exact Or.inr ⟨o, sub o ho, v⟩
  · intro x hx
    rcases m x hx with h | ⟨o, ho, v⟩
    · exact Or.inl h
    · exact Or.inr ⟨o, sub o ho, v⟩

/-- `bind` and `rbind` are not the empty option. -/
theorem not_isrec_nil : ¬ IsRecursion [] := by
  rintro (m | m) <;> simp [OptMatch, OptionTable, W] at m

/-- One more option: each is empty or a table option, and the number of `bind` and `rbind`. -/
theorem are_options_snoc (ps : List (List Nat)) (p : List Nat) :
    AreOptions (ps ++ [p]) ↔ AreOptions ps ∧ (p = [] ∨ TableOption p) ∧
      (IsRecursion p → ∀ q ∈ ps, ¬ IsRecursion q) := by
  simp only [AreOptions, AtMostOneRecursion, List.countP_append, List.mem_append, List.mem_singleton]
  constructor
  · rintro ⟨all, cnt⟩
    refine ⟨⟨fun q hq => all q (Or.inl hq), ?_⟩, all p (Or.inr rfl), ?_⟩
    · exact le_trans (Nat.le_add_right _ _) cnt
    · intro hp q hq hqr
      have : 0 < ps.countP (fun p => decide (IsRecursion p)) :=
        List.countP_pos_iff.mpr ⟨q, hq, by simpa using hqr⟩
      have hp1 : [p].countP (fun p => decide (IsRecursion p)) = 1 := by simp [hp]
      rw [hp1] at cnt
      omega
  · rintro ⟨⟨all, cnt⟩, tp, rec⟩
    refine ⟨fun q hq => ?_, ?_⟩
    · rcases hq with hq | rfl
      · exact all q hq
      · exact tp
    · by_cases hp : IsRecursion p
      · have : ps.countP (fun p => decide (IsRecursion p)) = 0 :=
          List.countP_eq_zero.mpr (fun q hq => by simpa using rec hp q hq)
        simp [hp, this]
      · simp [hp]; exact cnt

/-- A longer list of options being options, so is the beginning of it. -/
theorem are_options_take (ps : List (List Nat)) (n : Nat) (h : AreOptions ps) :
    AreOptions (ps.take n) := by
  have : ps = ps.take n ++ ps.drop n := (List.take_append_drop n ps).symm
  rw [this] at h
  obtain ⟨all, cnt⟩ := h
  refine ⟨fun p hp => all p (List.mem_append_left _ hp), ?_⟩
  simp only [AtMostOneRecursion, List.countP_append] at cnt
  simp only [AtMostOneRecursion]
  omega



/-- What the loop keeps of the fault and of the recursion flag when one option more is read. -/
theorem inv_snoc {ps : List (List Nat)} {P : List Nat} {rg rg' : Bool} {err err' : Option Fault}
    (err_iff : err = none ↔ AreOptions ps) (err_none : err = none)
    (rg_iff : rg = true ↔ ∃ p ∈ ps, IsRecursion p)
    (ok_iff : err' = none ↔ (P = [] ∨ TableOption P) ∧ (IsRecursion P → rg = false))
    (flag : err' = none → (rg' = true ↔ rg = true ∨ IsRecursion P)) :
    (err' = none ↔ AreOptions (ps ++ [P])) ∧
    (err' = none → (rg' = true ↔ ∃ p ∈ ps ++ [P], IsRecursion p)) := by
  have ao := err_iff.mp err_none
  constructor
  · rw [are_options_snoc, ok_iff]
    constructor
    · rintro ⟨a, b⟩
      refine ⟨ao, a, fun hp q hq hqr => ?_⟩
      have := b hp
      exact absurd (rg_iff.mpr ⟨q, hq, hqr⟩) (by simp [this])
    · rintro ⟨_, a, c⟩
      refine ⟨a, fun hp => ?_⟩
      by_contra h
      have h' : rg = true := by simpa using h
      obtain ⟨q, hq, hqr⟩ := rg_iff.mp h'
      exact c hp q hq hqr
  · intro e'
    rw [flag e', rg_iff]
    simp

/-- **The loop over the options.**  Started with no recursion given and no fault, it ends with a
mount changed only as `OnlyTable` says, and no fault exactly when the options are options. -/
theorem parse_options_loop_says (text : Slice Std.U8) (items : Slice Span) (s0 : Spec)
    (well : ∀ o ∈ items.val, o.start.val ≤ o.end.val ∧ o.end.val ≤ text.length)
    (room : text.length < Std.Usize.max)
    (room_extra : s0.extra.val.length + items.length ≤ Std.Usize.max) :
    parse_options_loop text items s0 false none 0#usize ⦃ r =>
      OnlyTable (Bytes text.val) items.val s0 r.1 ∧
      (r.2 = none ↔ AreOptions (Pieces (Bytes text.val) items.val)) ⦄ := by
  unfold parse_options_loop
  apply loop.spec_decr_nat
    (fun (q : Spec × Bool × Option Fault × Std.Usize) =>
      if q.2.2.1.isNone then items.length + 1 - q.2.2.2.val else 0)
    (fun (q : Spec × Bool × Option Fault × Std.Usize) =>
      q.2.2.2.val ≤ items.length ∧
      OnlyTable (Bytes text.val) (items.val.take q.2.2.2.val) s0 q.1 ∧
      (q.2.2.1 = none ↔ AreOptions (Pieces (Bytes text.val) (items.val.take q.2.2.2.val))) ∧
      (q.2.2.1 = none → (q.2.1 = true ↔
        ∃ p ∈ Pieces (Bytes text.val) (items.val.take q.2.2.2.val), IsRecursion p)))
  · rintro ⟨s, rg, err, i⟩ ⟨i_le, chg, err_iff, rg_iff⟩
    simp only at i_le chg err_iff rg_iff
    unfold parse_options_loop.body
    dsimp only
    split
    · rename_i below
      have below' : i.val < items.length := by simpa [UScalar.lt_equiv] using below
      have il : items.length = items.val.length := rfl
      split
      · rename_i is_none
        have err_none : err = none := by simpa using is_none
        step as ⟨ o, o_post ⟩
        have o_mem : o ∈ items.val := by rw [o_post]; exact List.getElem_mem below'
        obtain ⟨o_ord, o_in⟩ := well o o_mem
        have take_o : items.val.take (i.val + 1) = items.val.take i.val ++ [o] := by
          rw [take_succ_snoc _ _ below', o_post]
        have pieces_o : Pieces (Bytes text.val) (items.val.take (i.val + 1)) =
            Pieces (Bytes text.val) (items.val.take i.val) ++
              [Piece (Bytes text.val) o.start.val o.end.val] := by
          rw [take_o]; simp [Pieces]
        have chg_sub : ∀ x ∈ items.val.take i.val, x ∈ items.val.take (i.val + 1) := by
          intro x hx; rw [take_o]; exact List.mem_append_left _ hx
        have len_le : (items.val.take i.val).length ≤ (items.val.take (i.val + 1)).length := by
          rw [take_o]; simp
        simp only [is_empty, Std.bind_ok]
        split
        · rename_i empty
          have empty' : o.start.val ≥ o.end.val := by simpa [UScalar.le_equiv] using empty
          have pe : Piece (Bytes text.val) o.start.val o.end.val = [] := by simp [Piece]; omega
          step as ⟨ i2, i2_post ⟩
          have inv := inv_snoc (P := Piece (Bytes text.val) o.start.val o.end.val) (rg' := rg) (err' := err)
            err_iff err_none (rg_iff err_none)
            (by rw [pe]; exact ⟨fun _ => ⟨Or.inl rfl, fun h => absurd h not_isrec_nil⟩, fun _ => err_none⟩)
            (fun _ => by rw [pe]; simp [not_isrec_nil])
          refine ⟨by omega, ?_, ?_, ?_, ?_⟩
          · rw [i2_post]; exact only_table_mono chg chg_sub len_le
          · rw [i2_post, pieces_o]; exact inv.1
          · intro h; rw [i2_post, pieces_o]; exact inv.2 h
          · simp [err_none]; omega
        · rename_i nonempty
          have lt : o.start.val < o.end.val := by simpa [UScalar.le_equiv] using nonempty
          have ne : Piece (Bytes text.val) o.start.val o.end.val ≠ [] := by
            intro h; have := congrArg List.length h
            rw [piece_length _ _ _ o_ord (by simp [Bytes]; exact o_in)] at this; simp at this; omega
          have room_s : s.extra.val.length < Std.Usize.max := by
            obtain ⟨_, _, _, _, _, _, ⟨new, e, l, _⟩, _⟩ := chg
            rw [e]; simp only [List.length_append]
            have : (items.val.take i.val).length ≤ i.val := by simp
            have : items.length ≤ Std.Usize.max := items.val.length |> fun _ => by scalar_tac
            omega
          simp only [Std.bind_assoc]
          apply Std.WP.spec_bind (option_item_says' text o s rg o_ord o_in room room_s)
          intro rr ⟨r_iff, chg2, rg_flag⟩
          obtain ⟨r, s2, rg2⟩ := rr
          dsimp only at r_iff chg2 rg_flag ⊢
          have chg3 : OnlyTable (Bytes text.val) (items.val.take (i.val + 1)) s0 s2 := by
            rw [take_o]; exact only_table_snoc chg chg2
          have step_inv : ∀ (err' : Option Fault),
              (err' = none ↔ r = core.result.Result.Ok ()) →
              (err' = none ↔ AreOptions (Pieces (Bytes text.val) (items.val.take (i.val + 1)))) ∧
              (err' = none → (rg2 = true ↔
                ∃ p ∈ Pieces (Bytes text.val) (items.val.take (i.val + 1)), IsRecursion p)) := by
            intro err' he
            rw [pieces_o]
            refine inv_snoc err_iff err_none (rg_iff err_none) ?_ (fun h => rg_flag (he.mp h))
            rw [he, r_iff]
            constructor
            · rintro ⟨a, b⟩; exact ⟨Or.inr a, b⟩
            · rintro ⟨a | a, b⟩
              · exact absurd a ne
              · exact ⟨a, b⟩
          cases r with
          | Ok u =>
            simp
            step as ⟨ i2, i2_post ⟩
            have inv := step_inv err (by simp [err_none])
            refine ⟨by omega, ?_, ?_, ?_, ?_⟩
            · rw [i2_post]; exact chg3
            · rw [i2_post]; exact inv.1
            · rw [i2_post]; exact inv.2
            · simp [err_none]; omega
          | Err f =>
            simp
            step as ⟨ i2, i2_post ⟩
            have inv := step_inv (some f) (by simp)
            refine ⟨by omega, ?_, ?_, ?_, ?_⟩
            · rw [i2_post]; exact chg3
            · rw [i2_post]; exact inv.1
            · rw [i2_post]; exact inv.2
            · simp [err_none]; omega
      · rename_i not_none
        have err_some : err ≠ none := by simpa using not_none
        refine (Std.WP.spec_ok _).mpr ?_
        refine ⟨only_table_mono chg (fun x hx => List.mem_of_mem_take hx) (by simp), ?_⟩
        constructor
        · intro h; exact absurd h err_some
        · intro h
          apply absurd (err_iff.mpr _) err_some
          have := are_options_take _ i.val h
          simpa [Pieces, List.map_take] using this
    · rename_i not_below
      have i_len : i.val = items.length := by
        have : ¬ i.val < items.length := by simpa [UScalar.lt_equiv] using not_below
        omega
      refine (Std.WP.spec_ok _).mpr ?_
      rw [i_len] at chg err_iff
      have tk : items.val.take items.length = items.val := List.take_of_length_le (by simp [Slice.length])
      rw [tk] at chg err_iff
      exact ⟨chg, err_iff⟩
  · refine ⟨by simp, ?_, ?_, ?_⟩
    · simp
      exact only_table_refl _ _ _
    · simp [Pieces, AreOptions, AtMostOneRecursion]
    · intro _; simp [Pieces]



/-- The directories that the options leave are pieces of the text. -/
theorem well_dir_after {text : Slice Std.U8} {items : List Span} {s s1 : Spec}
    (well : ∀ o ∈ items, o.start.val ≤ o.end.val ∧ o.end.val ≤ text.length)
    (chg : OnlyTable (Bytes text.val) items s s1) (wu : WellDir text s.upperdir)
    (ww : WellDir text s.workdir) : WellDir text s1.upperdir ∧ WellDir text s1.workdir := by
  obtain ⟨_, _, _, _, _, _, _, u, w, _⟩ := chg
  constructor
  · intro d hd
    rcases u d hd with h | ⟨o, _, _, _, ordered, inside, _⟩
    · exact wu d h
    · exact ⟨ordered, by simpa [Bytes] using inside⟩
  · intro d hd
    rcases w d hd with h | ⟨o, _, _, _, ordered, inside, _⟩
    · exact ww d h
    · exact ⟨ordered, by simpa [Bytes] using inside⟩

/-- **`parse_options`.**  It accepts exactly when each option is empty or a table option, at most one is
`bind` or `rbind`, and the mount it leaves keeps the rules of an overlay; and it changes the mount
only as `OnlyTable` says. -/
theorem parse_options_says (text : Slice Std.U8) (items : Slice Span) (s : Spec)
    (well : ∀ o ∈ items.val, o.start.val ≤ o.end.val ∧ o.end.val ≤ text.length)
    (room : text.length < Std.Usize.max)
    (room_extra : s.extra.val.length + items.length ≤ Std.Usize.max)
    (wu : WellDir text s.upperdir) (ww : WellDir text s.workdir) :
    parse_options text items s ⦃ r =>
      (r.1 = core.result.Result.Ok () ↔
        (AreOptions (Pieces (Bytes text.val) items.val) ∧ OverlayRules (Bytes text.val) r.2)) ∧
      OnlyTable (Bytes text.val) items.val s r.2 ⦄ := by
  unfold parse_options
  apply Std.WP.spec_bind (parse_options_loop_says text items s well room room_extra)
  intro ⟨s1, err⟩ ⟨chg, err_iff⟩
  dsimp only at chg err_iff ⊢
  cases err with
  | some f =>
    refine (Std.WP.spec_ok _).mpr ?_
    refine ⟨⟨fun h => (by cases h), fun h => ?_⟩, chg⟩
    exact absurd (err_iff.mpr h.1) (by simp)
  | none =>
    have ao := err_iff.mp rfl
    obtain ⟨wu1, ww1⟩ := well_dir_after well chg wu ww
    apply Std.WP.spec_bind (check_overlay_dirs_says text s1 wu1 ww1)
    intro r1 h1
    cases r1 with
    | Ok u =>
      simp only [branch_ok, Std.bind_ok]
      apply Std.WP.spec_bind (check_overlay_alone_says s1)
      intro r2 h2
      refine (Std.WP.spec_ok _).mpr ?_
      refine ⟨?_, chg⟩
      simp only [OverlayRules, and_assoc]
      rw [h2]
      have d1 := h1.mp rfl
      constructor
      · intro h; exact ⟨ao, d1.1, d1.2.1, d1.2.2.1, d1.2.2.2, h⟩
      · intro h; exact h.2.2.2.2.2
    | Err f =>
      simp only [branch_err, from_residual_err, Std.bind_ok]
      refine (Std.WP.spec_ok _).mpr ?_
      refine ⟨⟨fun h => (by cases h), fun h => ?_⟩, chg⟩
      have h2 := h.2
      simp only [OverlayRules] at h2
      obtain ⟨a, b, c, d, _⟩ := h2
      cases h1.mpr ⟨a, b, c, d⟩



/-- From a mount with nothing set, the options leave `NoInjection`. -/
theorem no_injection_of_only_table {text : List Nat} {options : List Span} {s0 s : Spec}
    (h : OnlyTable text options s0 s) (e0 : s0.extra.val = []) (d0 : s0.data.val = [])
    (u0 : s0.upperdir = none) (w0 : s0.workdir = none) (m0 : s0.idmap = none) :
    NoInjection text options s := by
  obtain ⟨_, _, _, _, _, hd, ⟨new, hex, _, hnew⟩, hu, hw, hm⟩ := h
  refine ⟨by rw [hd, d0], ?_, ?_, ?_, ?_⟩
  · intro x hx
    rw [hex, e0] at hx
    exact hnew x (by simpa using hx)
  · intro d hd'
    rcases hu d hd' with h | ⟨o, ho, v⟩
    · rw [u0] at h; cases h
    · exact ⟨o, ho, v⟩
  · intro d hd'
    rcases hw d hd' with h | ⟨o, ho, v⟩
    · rw [w0] at h; cases h
    · exact ⟨o, ho, v⟩
  · intro d hd'
    rcases hm d hd' with h | ⟨o, ho, v⟩
    · rw [m0] at h; cases h
    · exact ⟨o, ho, v⟩

theorem options_are_exactly_the_table : OptionsAreExactlyTheTable := by
  intro text items s well room room_extra wu ww
  apply Std.WP.spec_mono (parse_options_says text items s well room room_extra wu ww)
  intro r hr
  exact hr.1

theorem options_change_only_what_the_table_says : OptionsChangeOnlyWhatTheTableSays := by
  intro text items s well room room_extra wu ww
  apply Std.WP.spec_mono (parse_options_says text items s well room room_extra wu ww)
  intro r hr
  exact hr.2

end VolspecCore
