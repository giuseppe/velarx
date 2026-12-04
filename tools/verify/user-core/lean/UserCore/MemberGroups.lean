-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: `add_member_groups`: the gids of the groups that list the user are added.
-- Why it is needed: the last step of `resolve` for a user with no group part.
-- Read before this file: Members.lean, GroupIds.lean.
-- Notation: `f x ⦃ r => P r ⦄` is "the Rust `f` returns on `x`, with no panic and no endless loop,
--    and its answer `r` satisfies `P`"; `step` goes through one line of the Rust function and
--    `scalar_tac` proves a fact about machine numbers by arithmetic; `↑x` is the number a
--    machine integer is.
import UserCore.GroupIds
open Aeneas Aeneas.Std Result velarx_user_core
namespace UserCore

/-- The loop of `add_member_groups` returns, keeps `GroupState`, adds only gids of lines that list
the
name, and when it ends with room left every line that lists the name has its gid in the list. -/
theorem member_groups_loop_spec (group who : Slice Std.U8) (gids0 : alloc.vec.Vec Std.U32)
    (short : group.length < Std.Usize.max)
    (gids seen : alloc.vec.Vec Std.U32) (pos : Std.Usize) (room : Bool)
    (hpos : pos.val ≤ group.length + 1)
    (starts : pos.val < group.length → pos.val = 0 ∨ ByteAt group.val (pos.val - 1) 10)
    (state : GroupState gids seen)
    (extra : List Std.U32) (hext : gids.val = gids0.val ++ extra)
    (listed : ∀ x ∈ extra, ListedIn group.val who.val x)
    (done : room = true → ∀ s t g, IsLine group.val s t → s < pos.val →
      IsGroupEntry group.val s t g → Lists group.val (g.members.1.val, g.members.2.val) who.val →
      g.gid ∈ gids.val)
    (full : room = false → ∃ x, gids.val.length = 65536 ∧ x ∉ gids.val ∧
      ListedIn group.val who.val x) :
    add_member_groups_loop group gids seen who pos room ⦃ r => GroupState r.2.1 r.2.2 ∧
      (∃ extra, r.2.1.val = gids0.val ++ extra ∧ ∀ x ∈ extra, ListedIn group.val who.val x) ∧
      (r.1 = true → ∀ s t g, IsLine group.val s t → IsGroupEntry group.val s t g →
        Lists group.val (g.members.1.val, g.members.2.val) who.val → g.gid ∈ r.2.1.val) ∧
      (r.1 = false → ∃ x, r.2.1.val.length = 65536 ∧ x ∉ r.2.1.val ∧
        ListedIn group.val who.val x) ⦄ := by
  unfold add_member_groups_loop
  apply loop.spec_decr_nat
    (fun (q : (alloc.vec.Vec Std.U32) × (alloc.vec.Vec Std.U32) × Std.Usize × Bool) =>
      group.length + 1 - q.2.2.1.val)
    (fun (q : (alloc.vec.Vec Std.U32) × (alloc.vec.Vec Std.U32) × Std.Usize × Bool) =>
      q.2.2.1.val ≤ group.length + 1 ∧
      (q.2.2.1.val < group.length → q.2.2.1.val = 0 ∨ ByteAt group.val (q.2.2.1.val - 1) 10) ∧
      GroupState q.1 q.2.1 ∧
      (∃ extra, q.1.val = gids0.val ++ extra ∧ ∀ x ∈ extra, ListedIn group.val who.val x) ∧
      (q.2.2.2 = true → ∀ s t g, IsLine group.val s t → s < q.2.2.1.val →
        IsGroupEntry group.val s t g → Lists group.val (g.members.1.val, g.members.2.val) who.val →
        g.gid ∈ q.1.val) ∧
      (q.2.2.2 = false → ∃ x, q.1.val.length = 65536 ∧ x ∉ q.1.val ∧
        ListedIn group.val who.val x))
  · rintro ⟨gids1, seen1, pos1, room1⟩ ⟨h1, h2, h3, ⟨extra1, hext1, listed1⟩, h5, h6⟩
    simp only at h1 h2 h3 hext1 listed1 h5 h6 ⊢
    unfold add_member_groups_loop.body
    by_cases below : pos1 < Slice.len group
    · simp only [below, ite_true]
      by_cases hroom : room1 = true
      · rw [if_yes hroom]
        have lt : pos1.val < group.length := by scalar_tac
        step with line_at_spec group pos1 (by omega) (h2 lt) as ⟨ fin, stop, hline, hsf, hfin_le,
          hfin_nl, hnonl ⟩
        step with group_line_spec group pos1 stop hline.1 hline.2.1 as ⟨ o, o_post, o_none ⟩
        have hps : pos1.val ≤ stop.val := hline.1
        have noovf : fin.val + 1 ≤ Std.Usize.max := by scalar_tac
        have cover := fun s t (hl : IsLine group.val s t) (hs : s < fin.val + 1) =>
          line_covered group.val pos1.val fin.val stop.val s t hline hnonl hs hl
        have finish : ∀ (R F : Prop) (gids2 seen2 : alloc.vec.Vec Std.U32) (pos2 : Std.Usize),
            pos2.val = fin.val + 1 →
            GroupState gids2 seen2 → (∃ extra, gids2.val = gids0.val ++ extra ∧
              ∀ x ∈ extra, ListedIn group.val who.val x) →
            (R → ∀ s t g, IsLine group.val s t → s < pos2.val →
              IsGroupEntry group.val s t g →
              Lists group.val (g.members.1.val, g.members.2.val) who.val → g.gid ∈ gids2.val) →
            (F → ∃ x, gids2.val.length = 65536 ∧ x ∉ gids2.val ∧ ListedIn group.val who.val x) →
            pos2.val ≤ group.length + 1 ∧
            (pos2.val < group.length → pos2.val = 0 ∨ ByteAt group.val (pos2.val - 1) 10) ∧
            GroupState gids2 seen2 ∧ (∃ extra, gids2.val = gids0.val ++ extra ∧
              ∀ x ∈ extra, ListedIn group.val who.val x) ∧
            (R → ∀ s t g, IsLine group.val s t → s < pos2.val →
              IsGroupEntry group.val s t g →
              Lists group.val (g.members.1.val, g.members.2.val) who.val → g.gid ∈ gids2.val) ∧
            (F → ∃ x, gids2.val.length = 65536 ∧ x ∉ gids2.val ∧ ListedIn group.val who.val x) ∧
            group.length + 1 - pos2.val < group.length + 1 - pos1.val := by
          intro R F gids2 seen2 pos2 pos2_post st2 ex2 cl2 fl2
          refine ⟨by omega, ?_, st2, ex2, cl2, fl2, by omega⟩
          intro lt2
          right
          have := hfin_nl (by omega)
          rw [pos2_post]; simpa using this
        rcases o with _ | g
        · simp only [bind_ok]
          step as ⟨ pos2, pos2_post ⟩
          refine finish (room1 = true) (room1 = false) gids1 seen1 pos2 pos2_post h3 ⟨extra1,
            hext1, listed1⟩ ?_ h6
          intro hr s t g' hl hs he' hlist
          rcases cover s t hl (by omega) with early | ⟨same_s, same_t⟩
          · exact h5 hr s t g' hl early he' hlist
          · subst same_s same_t
            exact absurd he' (o_none rfl g')
        · have entry := o_post g rfl
          have ⟨_, name_lt, mem_le, mem_in⟩ := group_entry_bounds _ _ _ g entry
          have mem_in' : g.members.2.val ≤ group.length := by omega
          simp only []
          step with is_member_spec group g.members who mem_le mem_in' short as ⟨ b, hb ⟩
          by_cases hbt : b = true
          · rw [if_yes hbt]
            have small : g.gid.val < NoId := by
              obtain ⟨_, c0, c1, c2, rest, _, _, _, parsed, _⟩ := entry
              exact parsed.2.2
            simp only [Std.bind_assoc]
            step with add_gid_spec gids1 seen1 g.gid h3 small as ⟨ r, st2, grew, mem, full' ⟩
            obtain ⟨room2, gids2, seen2⟩ := r
            simp only at st2 grew mem full'
            step as ⟨ pos2, pos2_post ⟩
            have here : ListedIn group.val who.val g.gid :=
              ⟨pos1.val, stop.val, g, hline, entry, rfl, hb.mp hbt⟩
            have ex2 : ∃ extra, gids2.val = gids0.val ++ extra ∧
                ∀ x ∈ extra, ListedIn group.val who.val x := by
              rcases grew with h | h
              · exact ⟨extra1, by rw [h]; exact hext1, listed1⟩
              · refine ⟨extra1 ++ [g.gid], by rw [h, hext1]; simp, ?_⟩
                intro x hx
                rcases List.mem_append.mp hx with hx | hx
                · exact listed1 x hx
                · simp at hx; subst hx; exact here
            refine finish (room2 = true) (room2 = false) gids2 seen2 pos2 pos2_post st2 ex2 ?_
              (fun hf => ⟨g.gid, (full' hf).1, (full' hf).2, here⟩)
            intro hr s t g' hl hs he' hlist
            rcases cover s t hl (by omega) with early | ⟨same_s, same_t⟩
            · have old := h5 hroom s t g' hl early he' hlist
              rcases grew with h | h
              · rw [h]; exact old
              · rw [h]; exact List.mem_append_left _ old
            · subst same_s same_t
              have same := group_entry_unique _ _ _ _ _ entry he'
              subst same
              exact mem hr
          · rw [if_no hbt]
            step as ⟨ pos2, pos2_post ⟩
            refine finish True (true = false) gids1 seen1 pos2 pos2_post h3 ⟨extra1, hext1,
              listed1⟩ ?_
              (fun h => by cases h)
            intro hr s t g' hl hs he' hlist
            rcases cover s t hl (by omega) with early | ⟨same_s, same_t⟩
            · exact h5 hroom s t g' hl early he' hlist
            · subst same_s same_t
              have same := group_entry_unique _ _ _ _ _ entry he'
              subst same
              exact absurd (hb.mpr hlist) hbt
      · rw [if_no hroom]
        refine (WP.spec_ok _).mpr ⟨h3, ⟨extra1, hext1, listed1⟩, (fun h => absurd h hroom),
          fun _ => h6 (by simpa using hroom)⟩
    · simp only [below, ite_false]
      refine (WP.spec_ok _).mpr ⟨h3, ⟨extra1, hext1, listed1⟩, ?_, fun hf => h6 hf⟩
      intro hr s t g hl he hlist
      have := group_entry_start_lt _ _ _ _ he
      have := hl.2.1
      have lenp : group.val.length = group.length := rfl
      exact h5 hr s t g hl (by scalar_tac) he hlist
  · exact ⟨hpos, starts, state, ⟨extra, hext, listed⟩, done, full⟩

/-- `add_member_groups` returns, keeps `GroupState`, adds only gids of lines that list the name of
the
entry, and when it says true every line that lists the name of the entry has its gid in the list. -/
theorem add_member_groups_spec (group passwd : Slice Std.U8) (entry : Option Passwd)
    (gids seen : alloc.vec.Vec Std.U32) (short : group.length < Std.Usize.max)
    (state : GroupState gids seen)
    (hent : ∀ e, entry = some e → e.name.1.val ≤ e.name.2.val ∧ e.name.2.val ≤ passwd.length) :
    add_member_groups group passwd entry gids seen ⦃ r => GroupState r.2.1 r.2.2 ∧
      (r.1 = true → ∀ e, entry = some e → e.name.1.val < e.name.2.val →
        ∀ x, ListedIn group.val (List.slice e.name.1.val e.name.2.val passwd.val) x →
          x ∈ r.2.1.val) ∧
      (r.1 = false → ∃ e, entry = some e ∧ e.name.1.val < e.name.2.val ∧ ∃ x,
        r.2.1.val.length = 65536 ∧ x ∉ r.2.1.val ∧
        ListedIn group.val (List.slice e.name.1.val e.name.2.val passwd.val) x) ∧
      ∃ extra, r.2.1.val = gids.val ++ extra ∧
        ∀ x ∈ extra, ∃ e, entry = some e ∧ e.name.1.val < e.name.2.val ∧
          ListedIn group.val (List.slice e.name.1.val e.name.2.val passwd.val) x ⦄ := by
  unfold add_member_groups
  rcases entry with _ | e
  · exact (WP.spec_ok _).mpr ⟨state, (fun _ e he => by cases he), (fun h => by cases h), [],
    by simp, by simp⟩
  · obtain ⟨hab, hb⟩ := hent e rfl
    obtain ⟨⟨n1, n2⟩, uid, gid, gecos, home⟩ := e
    simp only at hab hb ⊢
    by_cases empty : n1 ≥ n2
    · simp
      have e' : n2.val ≤ n1.val := by scalar_tac
      rw [if_yes e']
      refine (WP.spec_ok _).mpr ⟨state, ?_, (fun h => by cases h), [], by simp, by simp⟩
      intro _ e he hlt
      cases he
      omega
    · simp
      have e' : ¬ (n2.val ≤ n1.val) := by scalar_tac
      rw [if_no e']
      step as ⟨ who, who_post, who_len ⟩
      refine WP.spec_mono (member_groups_loop_spec group who gids short gids seen 0#usize true
        (by simp) (by simp) state [] (by simp) (by simp)
        (fun _ s t g hl hs => absurd hs (by simp)) (fun h => by cases h)) ?_
      rintro r ⟨st, ⟨extra, hext, hl⟩, hcomp, hfull⟩
      refine ⟨st, ?_, ?_, extra, hext, ?_⟩
      · rintro hr _ x ⟨s, t, g, hline, hentry, hgid, hlist⟩
        rw [← hgid]
        refine hcomp hr s t g hline hentry ?_
        rw [who_post]
        exact hlist
      · intro hf
        obtain ⟨x, hlen, hnot, hlist⟩ := hfull hf
        rw [who_post] at hlist
        exact ⟨by scalar_tac, hlen, x, hnot, hlist⟩
      · intro x hx
        refine ⟨by scalar_tac, ?_⟩
        have := hl x hx
        rw [who_post] at this
        exact this

end UserCore
