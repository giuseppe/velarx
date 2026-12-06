-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: `group_id`, `add_group` and `add_groups`: a group of the request becomes a gid and is added.
-- Why it is needed: the groups of `group_add` and the group part are read with them.
-- Read before this file: AddGid.lean.
-- Notation: `f x ⦃ r => P r ⦄` is "the Rust `f` returns on `x`, with no panic and no endless loop,
--    and its answer `r` satisfies `P`"; `step` goes through one line of the Rust function and
--    `scalar_tac` proves a fact about machine numbers by arithmetic; `↑x` is the number a
--    machine integer is.
import UserCore.AddGid
open Aeneas Aeneas.Std Result velarx_user_core
namespace UserCore

/-- There is one first group line of a name. -/
theorem first_group_unique (d : List Std.U8) (word : List Std.U8) (x y : Std.U32)
    (hx : FirstGroupNamed d word x) (hy : FirstGroupNamed d word y) : x = y := by
  obtain ⟨s, t, g, hl, he, hg, hn, before⟩ := hx
  obtain ⟨s', t', g', hl', he', hg', hn', before'⟩ := hy
  rcases Nat.lt_trichotomy s s' with lt | eq | gt
  · exact absurd hn (before' s t g hl lt he)
  · subst eq
    have same := isLine_unique d s t t' hl hl'
    subst same
    have := group_entry_unique d s t g g' he he'
    subst this
    rw [← hg, ← hg']
  · exact absurd hn' (before s' t' g' hl' gt he')

/-- `group_id` returns; an id it answers is below `NoId` and is what the text names; a refusal is
for a bad id or an unknown name; and when the text is read as the id `x` (`GroupIs`) the answer is
`x`. -/
theorem group_id_spec (group g : Slice Std.U8) (which : Group) (short : group.length < Std.Usize.max) :
    group_id group g which ⦃ r =>
      (∀ x, r = core.result.Result.Ok x → x.val < NoId ∧ NamesGroup group.val g.val x) ∧
      (∀ e,
        r = core.result.Result.Err e → e = Refusal.BadGroupId which ∨ e = Refusal.NoGroup which) ∧
      (∀ x, GroupIs group.val g.val x → r = core.result.Result.Ok x) ∧
      (∀ x, r = core.result.Result.Ok x → GroupIs group.val g.val x) ∧
      (r = core.result.Result.Err (Refusal.BadGroupId which) →
        IsDigits g.val ∧ NoId ≤ Value g.val) ∧
      (r = core.result.Result.Err (Refusal.NoGroup which) →
        ¬ IsDigits g.val ∧ NoGroupNamed group.val g.val) ⦄ := by
  unfold group_id
  step with parse_id_spec g as ⟨ o, o_post ⟩
  rcases o with _ | x
  · simp only []
    step with is_digits_spec g as ⟨ b, b_post ⟩
    by_cases hb : b = true
    · rw [if_yes hb]
      refine (WP.spec_ok _).mpr ⟨by simp, by simp, ?_, by simp, ?_, by simp⟩
      · intro y hy
        rcases hy with parsed | ⟨nd, _⟩
        · have := (o_post y).mpr parsed; cases this
        · exact absurd (b_post.mp hb) nd
      · intro _
        refine ⟨b_post.mp hb, ?_⟩
        by_contra small
        obtain ⟨k, hk⟩ := parsed_of_small _ (b_post.mp hb) (by omega)
        have := (o_post k).mpr hk
        cases this
    · rw [if_no hb]
      step with group_gid_first_spec group g short as ⟨ o1, o1_post, o1_none ⟩
      rcases o1 with _ | gid
      · refine (WP.spec_ok _).mpr ⟨by simp, by simp, ?_, by simp, by simp, ?_⟩
        · intro y hy
          rcases hy with parsed | ⟨nd, ⟨s, t, gl, hl, he, _, hn, _⟩⟩
          · have := (o_post y).mpr parsed; cases this
          · exact absurd ⟨s, t, gl, hl, he, hn⟩ (o1_none rfl)
        · intro _
          exact ⟨fun h => hb (b_post.mpr h), o1_none rfl⟩
      · refine (WP.spec_ok _).mpr ⟨?_, by simp, ?_, ?_, by simp, by simp⟩
        · intro y hy
          cases hy
          have first := o1_post gid rfl
          obtain ⟨start, stop, gl, hl, entry, hg, hn, _⟩ := first
          have small : gid.val < NoId := by
            obtain ⟨_, c0, c1, c2, rest, _, _, _, parsed, _⟩ := id entry
            rw [← hg]; exact parsed.2.2
          exact ⟨small, Or.inr ⟨fun h => hb (b_post.mpr h), start, stop, gl, hl, entry, hg, hn⟩⟩
        · intro y hy
          rcases hy with parsed | ⟨nd, hy⟩
          · have := (o_post y).mpr parsed; cases this
          · rw [first_group_unique _ _ _ _ hy (o1_post gid rfl)]
        · intro y hy
          cases hy
          exact Or.inr ⟨fun h => hb (b_post.mpr h), o1_post gid rfl⟩
  · refine (WP.spec_ok _).mpr ⟨fun y hy => by cases hy; exact ⟨((o_post x).mp rfl).2.2,
      Or.inl ((o_post x).mp rfl)⟩, by simp, ?_, ?_, by simp, by simp⟩
    · intro y hy
      rcases hy with parsed | ⟨nd, _⟩
      · rw [parsed_unique _ _ _ parsed ((o_post x).mp rfl)]
      · exact absurd ((o_post x).mp rfl).1 nd
    · intro y hy
      cases hy
      exact Or.inl ((o_post x).mp rfl)

/-- `add_group` returns, keeps `GroupState`, adds the gid of the group `i` of `group_add` or
nothing, refuses only for the groups, and when it does not refuse the gid the group is read as is in
the list. -/
theorem add_group_spec (group : Slice Std.U8) (ga : Slice (alloc.vec.Vec Std.U8)) (i : Std.Usize)
    (gids seen : alloc.vec.Vec Std.U32) (short : group.length < Std.Usize.max)
    (hi : i.val < ga.length) (state : GroupState gids seen) :
    add_group group ga i gids seen ⦃ r => GroupState r.2.1 r.2.2 ∧
      (r.2.1.val = gids.val ∨ ∃ (x : Std.U32) (s : alloc.vec.Vec Std.U8), r.2.1.val = gids.val ++ [x] ∧
        ga.val[i.val]? = some s ∧
        NamesGroup group.val s.val x) ∧
      (∀ ref, r.1 = some ref → GroupRefusal ref) ∧
      (∀ s : alloc.vec.Vec Std.U8, ga.val[i.val]? = some s → r.1 = none →
        ∀ x, GroupIs group.val s.val x → x ∈ r.2.1.val) ∧
      (r.1 = some Refusal.TooManyGroups → ∃ x, r.2.1.val.length = 65536 ∧ x ∉ r.2.1.val ∧
        ∃ s, ga.val[i.val]? = some s ∧ NamesGroup group.val s.val x) ∧
      (∀ w, r.1 = some (Refusal.BadGroupId w) → w = Group.Add i ∧
        ∃ s, ga.val[i.val]? = some s ∧ IsDigits s.val ∧ NoId ≤ Value s.val) ∧
      (∀ w, r.1 = some (Refusal.NoGroup w) → w = Group.Add i ∧
        ∃ s, ga.val[i.val]? = some s ∧ ¬ IsDigits s.val ∧ NoGroupNamed group.val s.val) ∧
      (∀ s : alloc.vec.Vec Std.U8, ga.val[i.val]? = some s → r.1 = none →
        ∃ x, NamesGroup group.val s.val x) ⦄ := by
  unfold add_group
  -- the group at the place `i`
  step as ⟨ v, v_post ⟩
  have at_i : ga.val[i.val]? = some v := by
    rw [v_post]; simp [Slice.length] at *
  step with group_id_spec group (alloc.vec.Vec.deref v) (Group.Add i) short as ⟨ r, ok_post,
    err_post, comp, snd, why1, why2 ⟩
  rcases r with x | e
  · -- it names a gid, which is added if there is room
    simp only []
    obtain ⟨small, names⟩ := ok_post x rfl
    have names : NamesGroup group.val v.val x := by simpa [alloc.vec.Vec.deref] using names
    step with add_gid_spec gids seen x state small as ⟨ b, gids1, seen1, st1, grew, mem, full ⟩
    have complete : ∀ s : alloc.vec.Vec Std.U8, ga.val[i.val]? = some s → b = true →
        ∀ y, GroupIs group.val s.val y → y ∈ gids1.val := by
      intro s hs hb y hy
      rw [at_i] at hs
      cases hs
      have := comp y (by simpa [alloc.vec.Vec.deref] using hy)
      cases this
      exact mem hb
    by_cases hb : b = true
    · rw [if_yes hb]
      refine (WP.spec_ok _).mpr ⟨st1, ?_, by simp, (fun s hs _ => complete s hs hb),
        (fun h => by cases h),
        (fun w h => by cases h), (fun w h => by cases h),
        (fun s hs _ => by
          rw [at_i] at hs
          cases hs
          exact ⟨x, names⟩)⟩
      rcases grew with h | h
      · exact Or.inl h
      · exact Or.inr ⟨x, v, h, at_i, names⟩
    · rw [if_no hb]
      have hbf : b = false := by simpa using hb
      refine (WP.spec_ok _).mpr ⟨st1, ?_, ?_, (fun _ _ h => by cases h), ?_,
        (fun w h => by cases h), (fun w h => by cases h), (fun _ _ h => by cases h)⟩
      · rcases grew with h | h
        · exact Or.inl h
        · exact Or.inr ⟨x, v, h, at_i, names⟩
      · intro ref href; cases href; exact Or.inl rfl
      · intro _
        obtain ⟨hlen, hnot⟩ := full hbf
        exact ⟨x, hlen, hnot, v, at_i, names⟩
  · -- it is refused
    simp only []
    refine (WP.spec_ok _).mpr ⟨state, Or.inl rfl, ?_, (fun _ _ h => by cases h), ?_, ?_, ?_,
      (fun _ _ h => by cases h)⟩
    · intro ref href; cases href
      rcases err_post e rfl with h | h
      · exact Or.inr (Or.inl ⟨_, h⟩)
      · exact Or.inr (Or.inr ⟨_, h⟩)
    · intro h
      have h' := Option.some.inj h
      rcases err_post e rfl with h'' | h'' <;> rw [h''] at h' <;> cases h'
    · intro w h
      have h' := Option.some.inj h
      rcases err_post e rfl with h'' | h''
      · rw [h''] at h'
        have hw : Group.Add i = w := by injection h'
        subst hw
        refine ⟨rfl, v, at_i, ?_⟩
        simpa [alloc.vec.Vec.deref] using why1 (by rw [h''])
      · rw [h''] at h'; cases h'
    · intro w h
      have h' := Option.some.inj h
      rcases err_post e rfl with h'' | h''
      · rw [h''] at h'; cases h'
      · rw [h''] at h'
        have hw : Group.Add i = w := by injection h'
        subst hw
        refine ⟨rfl, v, at_i, ?_⟩
        simpa [alloc.vec.Vec.deref] using why2 (by rw [h''])

/-- `add_groups` returns, keeps `GroupState`, adds only gids of the groups of `group_add`, refuses
only for the groups, and when it does not refuse every group of `group_add` read as a gid is in the
list. -/
theorem add_groups_spec (group : Slice Std.U8) (ga : Slice (alloc.vec.Vec Std.U8))
    (gids0 seen0 : alloc.vec.Vec Std.U32) (short : group.length < Std.Usize.max)
    (state : GroupState gids0 seen0) :
    add_groups group ga gids0 seen0 ⦃ r => GroupState r.2.1 r.2.2 ∧
      ∃ extra, r.2.1.val = gids0.val ++ extra ∧
        (∀ x ∈ extra, ∃ (k : Nat) (s : alloc.vec.Vec Std.U8), ga.val[k]? = some s ∧
          NamesGroup group.val s.val x) ∧
        (∀ ref, r.1 = some ref → GroupRefusal ref) ∧
        (r.1 = none → ∀ (k : Nat) (s : alloc.vec.Vec Std.U8), ga.val[k]? = some s →
          ∀ x, GroupIs group.val s.val x → x ∈ r.2.1.val) ∧
        (r.1 = some Refusal.TooManyGroups → ∃ x, r.2.1.val.length = 65536 ∧ x ∉ r.2.1.val ∧
          ∃ (k : Nat) (s : alloc.vec.Vec Std.U8), ga.val[k]? = some s ∧
            NamesGroup group.val s.val x) ∧
        (∀ w, r.1 = some (Refusal.BadGroupId w) → ∃ (i : Std.Usize) (s : alloc.vec.Vec Std.U8),
          w = Group.Add i ∧ ga.val[i.val]? = some s ∧ IsDigits s.val ∧ NoId ≤ Value s.val) ∧
        (∀ w, r.1 = some (Refusal.NoGroup w) → ∃ (i : Std.Usize) (s : alloc.vec.Vec Std.U8),
          w = Group.Add i ∧ ga.val[i.val]? = some s ∧ ¬ IsDigits s.val ∧
            NoGroupNamed group.val s.val) ∧
        (r.1 = none → ∀ (k : Nat) (s : alloc.vec.Vec Std.U8), ga.val[k]? = some s →
          ∃ x, NamesGroup group.val s.val x) ⦄ := by
  unfold add_groups add_groups_loop
  -- the loop goes through the groups in order, until the end or a refusal
  apply loop.spec_decr_nat
    (fun (q : (alloc.vec.Vec Std.U32) × (alloc.vec.Vec Std.U32) × (Option Refusal) × Std.Usize) =>
      ga.length - q.2.2.2.val)
    (fun (q : (alloc.vec.Vec Std.U32) × (alloc.vec.Vec Std.U32) × (Option Refusal) × Std.Usize) =>
      q.2.2.2.val ≤ ga.length ∧ GroupState q.1 q.2.1 ∧
      (∃ extra, q.1.val = gids0.val ++ extra ∧
        ∀ x ∈ extra, ∃ (k : Nat) (s : alloc.vec.Vec Std.U8), ga.val[k]? = some s ∧
          NamesGroup group.val s.val x) ∧
      (∀ ref, q.2.2.1 = some ref → GroupRefusal ref) ∧
      (q.2.2.1 = none → ∀ (k : Nat) (s : alloc.vec.Vec Std.U8), k < q.2.2.2.val →
        ga.val[k]? = some s → ∀ x, GroupIs group.val s.val x → x ∈ q.1.val) ∧
      (q.2.2.1 = some Refusal.TooManyGroups → ∃ x, q.1.val.length = 65536 ∧ x ∉ q.1.val ∧
        ∃ (k : Nat) (s : alloc.vec.Vec Std.U8), ga.val[k]? = some s ∧
          NamesGroup group.val s.val x) ∧
      (∀ w, q.2.2.1 = some (Refusal.BadGroupId w) → ∃ (i : Std.Usize) (s : alloc.vec.Vec Std.U8),
        w = Group.Add i ∧ ga.val[i.val]? = some s ∧ IsDigits s.val ∧ NoId ≤ Value s.val) ∧
      (∀ w, q.2.2.1 = some (Refusal.NoGroup w) → ∃ (i : Std.Usize) (s : alloc.vec.Vec Std.U8),
        w = Group.Add i ∧ ga.val[i.val]? = some s ∧ ¬ IsDigits s.val ∧
          NoGroupNamed group.val s.val) ∧
      (q.2.2.1 = none → ∀ (k : Nat) (s : alloc.vec.Vec Std.U8), k < q.2.2.2.val →
        ga.val[k]? = some s → ∃ x, NamesGroup group.val s.val x))
  · rintro ⟨gids1, seen1, refusal1, i1⟩
      ⟨h_le, st1, ⟨extra1, hext1, src1⟩, refs1, done1, over1, bad1, nog1, named1⟩
    simp only at h_le st1 hext1 src1 refs1 done1 over1 bad1 nog1 named1 ⊢
    unfold add_groups_loop.body
    by_cases more : i1 < Slice.len ga
    · have lt : i1.val < ga.length := by scalar_tac
      simp only [more, ↓reduceIte]
      by_cases none_yet : refusal1.isNone = true
      · -- the group `i1` is added (or refused), and the loop goes on
        have hnone : refusal1 = none := by cases refusal1 <;> simp_all
        simp only [core.option.Option.is_none, none_yet, ↓reduceIte]
        step with add_group_spec group ga i1 gids1 seen1 short lt st1
          as ⟨ o, gids2, seen2, st2, grew, refused, completes, over, bad, nog, named ⟩
        step as ⟨ i2, i2_post ⟩
        refine ⟨by omega, st2, ?_, refused, ?_, ?_, ?_, ?_, ?_, by omega⟩
        · rcases grew with h | ⟨x, s, h, hs, hnames⟩
          · exact ⟨extra1, by rw [h, hext1], src1⟩
          · refine ⟨extra1 ++ [x], by rw [h, hext1]; simp, ?_⟩
            intro y hy
            rcases List.mem_append.mp hy with hy | hy
            · exact src1 y hy
            · simp at hy; subst hy; exact ⟨i1.val, s, hs, hnames⟩
        · intro none2 k s hk hs x hx
          have grown : gids1.val ⊆ gids2.val := by
            rcases grew with h | ⟨x', s', h, _⟩
            · rw [h]
            · rw [h]; exact List.subset_append_left _ _
          by_cases here : k = i1.val
          · subst here
            exact completes s hs none2 x hx
          · exact grown (done1 hnone k s (by omega) hs x hx)
        · intro h
          obtain ⟨x, hlen, hnot, s, hs, hn⟩ := over h
          exact ⟨x, hlen, hnot, i1.val, s, hs, hn⟩
        · intro w h
          obtain ⟨hw, s, hs, hd⟩ := bad w h
          exact ⟨i1, s, hw, hs, hd⟩
        · intro w h
          obtain ⟨hw, s, hs, hd⟩ := nog w h
          exact ⟨i1, s, hw, hs, hd⟩
        · intro none2 k s hk hs
          by_cases here : k = i1.val
          · subst here
            exact named s hs none2
          · exact named1 hnone k s (by omega) hs
      · -- a refusal ends the loop
        simp only [core.option.Option.is_none, none_yet, Bool.false_eq_true, ↓reduceIte]
        refine (WP.spec_ok _).mpr ⟨st1, extra1, hext1, src1, refs1, fun h => ?_, over1, bad1, nog1,
          fun h => ?_⟩
        · have h' : refusal1 = none := h
          exact absurd (by rw [h']; rfl) none_yet
        · have h' : refusal1 = none := h
          exact absurd (by rw [h']; rfl) none_yet
    · -- the end of the list ends the loop
      simp only [more, ↓reduceIte]
      have hlen : ga.val.length = ga.length := rfl
      have hge : ¬ i1.val < ga.length := by scalar_tac
      refine (WP.spec_ok _).mpr ⟨st1, extra1, hext1, src1, refs1, ?_, over1, bad1, nog1, ?_⟩
      · intro none1 k s hs x hx
        have none1' : refusal1 = none := none1
        have hk : k < ga.val.length := (List.getElem?_eq_some_iff.mp hs).1
        exact done1 none1' k s (by omega) hs x hx
      · intro none1 k s hs
        have none1' : refusal1 = none := none1
        have hk : k < ga.val.length := (List.getElem?_eq_some_iff.mp hs).1
        exact named1 none1' k s (by omega) hs
  · exact ⟨by simp, state, ⟨[], by simp, by simp⟩, by simp, by simp, (fun h => by cases h),
      (fun w h => by cases h), (fun w h => by cases h), (fun h k s hk hs => absurd hk (by simp))⟩

end UserCore
