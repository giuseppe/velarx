-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `group_gid` and `has_gid` answer, and the bounds of a group line.
-- Why it is needed: a group given by name becomes a gid with `group_gid`.
-- Read before this file: Find.lean.
-- Notation: `f x ⦃ r => P r ⦄` is "the Rust `f` returns on `x`, with no panic and no endless loop,
--    and its answer `r` satisfies `P`"; `step` goes through one line of the Rust function and
--    `scalar_tac` proves a fact about machine numbers by arithmetic; `↑x` is the number a
--    machine integer is.
import UserCore.Find
open Aeneas Aeneas.Std Result velarx_user_core
namespace UserCore

/-- The name and the members of a group line are ranges of its line. -/
theorem group_entry_bounds (d : List Std.U8) (start stop : Nat) (g : GroupLine)
    (h : IsGroupEntry d start stop g) :
    g.name.1.val ≤ g.name.2.val ∧ g.name.2.val < stop ∧ g.members.1.val ≤ g.members.2.val ∧
      g.members.2.val ≤ stop := by
  obtain ⟨_, c0, c1, c2, rest, hL, n1, n2, _, m1, m2⟩ := h
  have sorted := colons_sorted d start stop
  have inside : ∀ x ∈ Colons d start stop, start ≤ x ∧ x < stop := fun x hx => by
    have := (mem_colons _ _ _ _).mp hx; exact ⟨this.1, this.2.1⟩
  rw [hL] at sorted inside
  simp only [List.pairwise_cons, List.mem_cons] at sorted
  have c0in := inside c0 (by simp)
  have c2in := inside c2 (by simp)
  have lt12 : c1 < c2 := sorted.2.1 _ (by simp)
  refine ⟨by omega, by omega, ?_, ?_⟩
  all_goals
    cases rest with
    | nil => simp at m2; omega
    | cons r rs =>
      have rin := inside r (by simp)
      have lt2r : c2 < r := sorted.2.2.1 _ (by simp)
      simp at m2; omega

/-- The loop of `group_gid` returns; a gid it answers is that of the first group line of the file
with that name, and none means the file has no group line of that name. -/
theorem group_gid_loop_first (group nm : Slice Std.U8) (pos : Std.Usize) (found : Option Std.U32)
    (short : group.length < Std.Usize.max) (hpos : pos.val ≤ group.length + 1)
    (starts : pos.val < group.length → pos.val = 0 ∨ ByteAt group.val (pos.val - 1) 10)
    (first : ∀ g, found = some g → FirstGroupNamed group.val nm.val g)
    (clean : found = none → ∀ s t g, IsLine group.val s t → s < pos.val →
      IsGroupEntry group.val s t g → List.slice g.name.1.val g.name.2.val group.val ≠ nm.val) :
    group_gid_loop group nm pos found ⦃ r =>
      (∀ g, r = some g → FirstGroupNamed group.val nm.val g) ∧
      (r = none → NoGroupNamed group.val nm.val) ⦄ := by
  unfold group_gid_loop
  apply loop.spec_decr_nat (fun (q : Std.Usize × Option Std.U32) => group.length + 1 - q.1.val)
    (fun (q : Std.Usize × Option Std.U32) => q.1.val ≤ group.length + 1 ∧
      (q.1.val < group.length → q.1.val = 0 ∨ ByteAt group.val (q.1.val - 1) 10) ∧
      (∀ g, q.2 = some g → FirstGroupNamed group.val nm.val g) ∧
      (q.2 = none → ∀ s t g, IsLine group.val s t → s < q.1.val →
        IsGroupEntry group.val s t g → List.slice g.name.1.val g.name.2.val group.val ≠ nm.val))
  · rintro ⟨pos1, found1⟩ ⟨h1, h2, h3, h4⟩
    simp only at h1 h2 h3 h4 ⊢
    unfold group_gid_loop.body
    have exit : found1 = none → pos1.val ≥ group.length → NoGroupNamed group.val nm.val := by
      intro hnone hge ⟨s, t, g, hl, he, same⟩
      have := group_entry_start_lt _ _ _ _ he
      have := hl.2.1
      have lenp : group.val.length = group.length := rfl
      exact h4 hnone s t g hl (by omega) he same
    by_cases below : pos1 < Slice.len group
    · simp only [below, ite_true]
      by_cases isnone : core.option.Option.is_none found1 = true
      · have hnone : found1 = none := by cases found1 <;> simp_all [core.option.Option.is_none]
        simp only [isnone, ite_true]
        have lt : pos1.val < group.length := by scalar_tac
        step with line_at_spec group pos1 (by omega) (h2 lt) as ⟨ fin, stop, hline, hsf, hfin_le,
          hfin_nl, hnonl ⟩
        step with group_line_spec group pos1 stop hline.1 hline.2.1 as ⟨ o, o_post, o_none ⟩
        have hps : pos1.val ≤ stop.val := hline.1
        have noovf : fin.val + 1 ≤ Std.Usize.max := by scalar_tac
        have cover := fun s t (hl : IsLine group.val s t) (hs : s < fin.val + 1) =>
          line_covered group.val pos1.val fin.val stop.val s t hline hnonl hs hl
        have finish : ∀ (found2 : Option Std.U32) (pos2 : Std.Usize), pos2.val = fin.val + 1 →
            (∀ g, found2 = some g → FirstGroupNamed group.val nm.val g) →
            (found2 = none → ∀ s t g, IsLine group.val s t → s < pos2.val →
              IsGroupEntry group.val s t g → List.slice g.name.1.val g.name.2.val group.val ≠
                nm.val) →
            pos2.val ≤ group.length + 1 ∧
            (pos2.val < group.length → pos2.val = 0 ∨ ByteAt group.val (pos2.val - 1) 10) ∧
            (∀ g, found2 = some g → FirstGroupNamed group.val nm.val g) ∧
            (found2 = none → ∀ s t g, IsLine group.val s t → s < pos2.val →
              IsGroupEntry group.val s t g → List.slice g.name.1.val g.name.2.val group.val ≠
                nm.val) ∧
            group.length + 1 - pos2.val < group.length + 1 - pos1.val := by
          intro found2 pos2 pos2_post first2 clean2
          refine ⟨by omega, ?_, first2, clean2, by omega⟩
          intro lt2
          right
          have := hfin_nl (by omega)
          rw [pos2_post]; simpa using this
        rcases o with _ | g
        · simp only [bind_ok]
          step as ⟨ pos2, pos2_post ⟩
          refine finish found1 pos2 pos2_post h3 ?_
          intro _ s t g' hl hs he'
          rcases cover s t hl (by omega) with early | ⟨same_s, same_t⟩
          · exact h4 hnone s t g' hl early he'
          · subst same_s same_t
            exact absurd he' (o_none rfl g')
        · have entry := o_post g rfl
          have ⟨name_le, name_lt, _, _⟩ := group_entry_bounds _ _ _ g entry
          have name_in : g.name.2.val ≤ group.length := by omega
          simp only []
          step with is_text_spec group g.name.1 g.name.2 nm name_le name_in as ⟨ b1, hb1 ⟩
          by_cases hb : b1 = true
          · rw [if_yes hb]; simp only [bind_ok]
            step as ⟨ pos2, pos2_post ⟩
            refine finish (some g.gid) pos2 pos2_post ?_ (fun h => by cases h)
            intro x hx; cases hx
            refine ⟨pos1.val, stop.val, g, hline, entry, rfl, hb1.mp hb, ?_⟩
            intro s' t' g' hl' hlt he'
            exact h4 hnone s' t' g' hl' hlt he'
          · rw [if_no hb]; simp only [bind_ok]
            step as ⟨ pos2, pos2_post ⟩
            refine finish found1 pos2 pos2_post h3 ?_
            intro _ s t g' hl hs he'
            rcases cover s t hl (by omega) with early | ⟨same_s, same_t⟩
            · exact h4 hnone s t g' hl early he'
            · subst same_s same_t
              have same := group_entry_unique _ _ _ _ _ entry he'
              subst same
              intro eq
              exact hb (hb1.mpr eq)
      · have hsome : found1 ≠ none := by
          intro h; apply isnone; rw [h]; rfl
        simp only [isnone, Bool.false_eq_true, ite_false]
        refine (WP.spec_ok _).mpr ⟨h3, fun h => absurd h hsome⟩
    · simp only [below, ite_false]
      refine (WP.spec_ok _).mpr ⟨h3, fun h => exit h (by scalar_tac)⟩
  · exact ⟨hpos, starts, first, clean⟩

/-- `group_gid` returns; a gid it answers is that of the first group line of the file with that
name, and none means the file has no group line of that name. -/
theorem group_gid_first_spec (group nm : Slice Std.U8) (short : group.length < Std.Usize.max) :
    group_gid group nm ⦃ r =>
      (∀ g, r = some g → FirstGroupNamed group.val nm.val g) ∧
      (r = none → NoGroupNamed group.val nm.val) ⦄ := by
  unfold group_gid
  exact group_gid_loop_first group nm 0#usize none short (by simp) (fun _ => Or.inl rfl)
    (by simp) (fun _ s t g hl hs _ => absurd hs (by simp))

/-- `group_gid` returns, and a gid it answers is that of a group line of the file with that name. -/
theorem group_gid_spec (group nm : Slice Std.U8) (short : group.length < Std.Usize.max) :
    group_gid group nm ⦃ r => ∀ g, r = some g → GroupNamed group.val nm.val g ⦄ := by
  refine WP.spec_mono (group_gid_first_spec group nm short) ?_
  intro r h g hg
  obtain ⟨start, stop, gl, hl, he, hgid, hname, _⟩ := h.1 g hg
  exact ⟨start, stop, gl, hl, he, hgid, hname⟩

/-- The loop of `has_gid` returns. -/
theorem has_gid_loop_spec (group : Slice Std.U8) (gid : Std.U32) (pos : Std.Usize) (found : Bool)
    (short : group.length < Std.Usize.max) (hpos : pos.val ≤ group.length + 1)
    (starts : pos.val < group.length → pos.val = 0 ∨ ByteAt group.val (pos.val - 1) 10) :
    has_gid_loop group gid pos found ⦃ _ => True ⦄ := by
  unfold has_gid_loop
  apply loop.spec_decr_nat (fun (q : Std.Usize × Bool) => group.length + 1 - q.1.val)
    (fun (q : Std.Usize × Bool) => q.1.val ≤ group.length + 1 ∧
      (q.1.val < group.length → q.1.val = 0 ∨ ByteAt group.val (q.1.val - 1) 10))
  · rintro ⟨pos1, found1⟩ ⟨h1, h2⟩
    simp only at h1 h2 ⊢
    unfold has_gid_loop.body
    step*
    rename_i below _
    have lt : pos1.val < group.length := by scalar_tac
    step with line_at_spec group pos1 (by omega) (h2 lt) as ⟨ fin, stop, hline, hsf, hfin_le,
      hfin_nl, hnonl ⟩
    step with group_line_spec group pos1 stop hline.1 hline.2.1 as ⟨ o, o_post, o_none ⟩
    have hps : pos1.val ≤ stop.val := hline.1
    have noovf : fin.val + 1 ≤ Std.Usize.max := by scalar_tac
    rcases o with _ | g
    · simp only [bind_ok]
      step as ⟨ pos2, pos2_post ⟩
      refine ⟨by omega, ?_, by omega⟩
      intro lt2; right
      have := hfin_nl (by omega)
      rw [pos2_post]; simpa using this
    · simp only [bind_ok]
      step as ⟨ pos2, pos2_post ⟩
      refine ⟨by omega, ?_, by omega⟩
      intro lt2; right
      have := hfin_nl (by omega)
      rw [pos2_post]; simpa using this
  · exact ⟨hpos, starts⟩

/-- `has_gid` returns. -/
theorem has_gid_spec (group : Slice Std.U8) (gid : Std.U32) (short : group.length < Std.Usize.max) :
    has_gid group gid ⦃ _ => True ⦄ := by
  unfold has_gid
  exact has_gid_loop_spec group gid 0#usize false short (by simp) (fun _ => Or.inl rfl)

/-- The loop of `has_gid` answers true exactly when some group line of the file has the gid: `found`
is true exactly when a line before `pos` has it, and the loop stops at the first. -/
theorem has_gid_loop_exact (group : Slice Std.U8) (gid : Std.U32) (pos : Std.Usize) (found : Bool)
    (short : group.length < Std.Usize.max) (hpos : pos.val ≤ group.length + 1)
    (starts : pos.val < group.length → pos.val = 0 ∨ ByteAt group.val (pos.val - 1) 10)
    (inv : found = true ↔ ∃ s t g, IsLine group.val s t ∧ s < pos.val ∧
      IsGroupEntry group.val s t g ∧ g.gid = gid) :
    has_gid_loop group gid pos found ⦃ r =>
      r = true ↔ ∃ s t g, IsLine group.val s t ∧ IsGroupEntry group.val s t g ∧ g.gid = gid ⦄ := by
  unfold has_gid_loop
  apply loop.spec_decr_nat (fun (q : Std.Usize × Bool) => group.length + 1 - q.1.val)
    (fun (q : Std.Usize × Bool) => q.1.val ≤ group.length + 1 ∧
      (q.1.val < group.length → q.1.val = 0 ∨ ByteAt group.val (q.1.val - 1) 10) ∧
      (q.2 = true ↔ ∃ s t g, IsLine group.val s t ∧ s < q.1.val ∧
        IsGroupEntry group.val s t g ∧ g.gid = gid))
  · rintro ⟨pos1, found1⟩ ⟨h1, h2, h3⟩
    simp only at h1 h2 h3 ⊢
    unfold has_gid_loop.body
    by_cases below : pos1 < Slice.len group
    · simp only [below, ite_true]
      by_cases hf : found1 = true
      · simp only [hf, ite_true]
        refine (WP.spec_ok _).mpr ⟨fun _ => ?_, fun _ => rfl⟩
        obtain ⟨s, t, g, hl, _, he, hg⟩ := h3.mp hf
        exact ⟨s, t, g, hl, he, hg⟩
      · simp only [hf, Bool.false_eq_true, ite_false]
        have lt : pos1.val < group.length := by scalar_tac
        step with line_at_spec group pos1 (by omega) (h2 lt) as ⟨ fin, stop, hline, hsf, hfin_le,
          hfin_nl, hnonl ⟩
        step with group_line_spec group pos1 stop hline.1 hline.2.1 as ⟨ o, o_post, o_none ⟩
        have hps : pos1.val ≤ stop.val := hline.1
        have noovf : fin.val + 1 ≤ Std.Usize.max := by scalar_tac
        have cover := fun s t (hl : IsLine group.val s t) (hs : s < fin.val + 1) =>
          line_covered group.val pos1.val fin.val stop.val s t hline hnonl hs hl
        have before : ∀ s t g, IsLine group.val s t → s < pos1.val →
            IsGroupEntry group.val s t g → g.gid = gid → False := fun s t g hl hs he hg =>
          hf (h3.mpr ⟨s, t, g, hl, hs, he, hg⟩)
        rcases o with _ | g
        · simp only [bind_ok]
          step as ⟨ pos2, pos2_post ⟩
          refine ⟨by omega, ?_, ?_, by omega⟩
          · intro lt2; right
            have := hfin_nl (by omega)
            rw [pos2_post]; simpa using this
          · constructor
            · intro h; cases h
            · rintro ⟨s, t, g', hl, hs, he', hg'⟩
              rcases cover s t hl (by omega) with early | ⟨same_s, same_t⟩
              · exact absurd hg' (fun h => before s t g' hl early he' h)
              · subst same_s same_t
                exact absurd he' (o_none rfl g')
        · have entry := o_post g rfl
          simp only [bind_ok]
          step as ⟨ pos2, pos2_post ⟩
          refine ⟨by omega, ?_, ?_, by omega⟩
          · intro lt2; right
            have := hfin_nl (by omega)
            rw [pos2_post]; simpa using this
          · simp only [decide_eq_true_eq]
            constructor
            · intro h
              exact ⟨pos1.val, stop.val, g, hline, by omega, entry, h⟩
            · rintro ⟨s, t, g', hl, hs, he', hg'⟩
              rcases cover s t hl (by omega) with early | ⟨same_s, same_t⟩
              · exact absurd hg' (fun h => before s t g' hl early he' h)
              · subst same_s same_t
                have same := group_entry_unique _ _ _ _ _ entry he'
                subst same
                exact hg'
    · simp only [below, ite_false]
      refine (WP.spec_ok _).mpr ⟨fun hf2 => ?_, fun ex => ?_⟩
      · obtain ⟨s, t, g, hl, _, he, hg⟩ := h3.mp hf2
        exact ⟨s, t, g, hl, he, hg⟩
      · obtain ⟨s, t, g, hl, he, hg⟩ := ex
        have := group_entry_start_lt _ _ _ _ he
        have := hl.2.1
        have lenp : group.val.length = group.length := rfl
        exact h3.mpr ⟨s, t, g, hl, by scalar_tac, he, hg⟩
  · exact ⟨hpos, starts, inv⟩

/-- `has_gid` answers true exactly when some line of the group file is a group line with the gid. -/
theorem has_gid_exact (group : Slice Std.U8) (gid : Std.U32) (short : group.length < Std.Usize.max) :
    has_gid group gid ⦃ b => b = true ↔
      ∃ s t g, IsLine group.val s t ∧ IsGroupEntry group.val s t g ∧ g.gid = gid ⦄ := by
  unfold has_gid
  exact has_gid_loop_exact group gid 0#usize false short (by simp) (fun _ => Or.inl rfl)
    (by
      constructor
      · intro h; cases h
      · rintro ⟨s, t, g, _, hs, _⟩
        exact absurd hs (by simp))

end UserCore
