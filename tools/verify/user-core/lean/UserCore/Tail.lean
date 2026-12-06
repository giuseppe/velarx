-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `resolve_user` does once it knows the uid, the gid and the home: it adds the groups.
-- Why it is needed: the same text ends every way of reaching an answer.
-- Read before this file: MemberGroups.lean.
-- Notation: `f x ⦃ r => P r ⦄` is "the Rust `f` returns on `x`, with no panic and no endless loop,
--    and its answer `r` satisfies `P`"; `step` goes through one line of the Rust function and
--    `scalar_tac` proves a fact about machine numbers by arithmetic; `↑x` is the number a
--    machine integer is.
import UserCore.MemberGroups
open Aeneas Aeneas.Std Result velarx_user_core
namespace UserCore

/-- What the groups of an answer are, once the uid, the gid and the home are known. -/
def TailPost (passwd group : Slice Std.U8) (ga : Slice (alloc.vec.Vec Std.U8)) (strict own_group : Bool)
    (entry : Option Passwd) (uid gid : Std.U32) (home : Option (Std.Usize × Std.Usize))
    (r : core.result.Result Resolved Refusal) : Prop :=
  (∀ res, r = core.result.Result.Ok res → res.uid = uid ∧ res.gid = gid ∧ res.home = home ∧
    res.gids.val.head? = some gid ∧ res.gids.val.Nodup ∧ res.gids.val.length ≤ 65536 ∧
    (∀ x ∈ res.gids.val, x.val < NoId) ∧
    (∀ x ∈ res.gids.val, x = gid ∨
      (∃ (k : Nat) (s : alloc.vec.Vec Std.U8), ga.val[k]? = some s ∧ NamesGroup group.val s.val x) ∨
      (own_group = true ∧ strict = false ∧ ∃ e, entry = some e ∧ e.name.1.val < e.name.2.val ∧
        ListedIn group.val (List.slice e.name.1.val e.name.2.val passwd.val) x)) ∧
    (∀ (k : Nat) (s : alloc.vec.Vec Std.U8), ga.val[k]? = some s →
      ∀ x, GroupIs group.val s.val x → x ∈ res.gids.val) ∧
    (own_group = true → strict = false → ∀ e, entry = some e → e.name.1.val < e.name.2.val →
      ∀ x, ListedIn group.val (List.slice e.name.1.val e.name.2.val passwd.val) x →
        x ∈ res.gids.val) ∧
    (∀ (k : Nat) (s : alloc.vec.Vec Std.U8), ga.val[k]? = some s →
      ∃ x, NamesGroup group.val s.val x)) ∧
  (∀ ref, r = core.result.Result.Err ref → GroupRefusal ref ∧
    (ref = Refusal.TooManyGroups → FullList group ga gid (fun x => own_group = true ∧
      strict = false ∧ ∃ e, entry = some e ∧ e.name.1.val < e.name.2.val ∧
        ListedIn group.val (List.slice e.name.1.val e.name.2.val passwd.val) x)) ∧
    (∀ w, ref = Refusal.BadGroupId w → ∃ (i : Std.Usize) (s : alloc.vec.Vec Std.U8),
      w = Group.Add i ∧ ga.val[i.val]? = some s ∧ IsDigits s.val ∧ NoId ≤ Value s.val) ∧
    (∀ w, ref = Refusal.NoGroup w → ∃ (i : Std.Usize) (s : alloc.vec.Vec Std.U8),
      w = Group.Add i ∧ ga.val[i.val]? = some s ∧ ¬ IsDigits s.val ∧
        NoGroupNamed group.val s.val))

/-- A list of gids with no repeat and as many as a process may have, and one more gid that is not
in it, are a full list when each is a source of the answer. -/
theorem full_list (group : Slice Std.U8) (ga : Slice (alloc.vec.Vec Std.U8)) (g0 x : Std.U32)
    (member : Std.U32 → Prop) (gids : List Std.U32) (nodup : gids.Nodup)
    (len : gids.length = 65536) (absent : x ∉ gids)
    (from_gids : ∀ y ∈ gids, y = g0 ∨
      (∃ (k : Nat) (s : alloc.vec.Vec Std.U8), ga.val[k]? = some s ∧ NamesGroup group.val s.val y) ∨
      member y)
    (from_x : x = g0 ∨
      (∃ (k : Nat) (s : alloc.vec.Vec Std.U8), ga.val[k]? = some s ∧ NamesGroup group.val s.val x) ∨
      member x) :
    FullList group ga g0 member := by
  refine ⟨gids ++ [x], ?_, by simp [len], ?_⟩
  · rw [List.nodup_append]
    exact ⟨nodup, List.nodup_singleton x, fun a ha b hb h => by
      rw [List.mem_singleton.mp hb] at h; subst h; exact absurd ha absent⟩
  · intro y hy
    rcases List.mem_append.mp hy with h | h
    · exact from_gids y h
    · rw [List.mem_singleton.mp h]; exact from_x

/-- Once the uid, gid and home are known, `resolve_user` adds the groups and answers: the groups are those of the claims, a refusal is for the groups. -/
theorem tail_spec (passwd group : Slice Std.U8) (ga : Slice (alloc.vec.Vec Std.U8)) (strict own_group : Bool)
    (entry : Option Passwd) (uid gid : Std.U32) (home : Option (Std.Usize × Std.Usize))
    (short : group.length < Std.Usize.max)
    (small : gid.val < NoId)
    (hent : ∀ e, entry = some e → e.name.1.val ≤ e.name.2.val ∧ e.name.2.val ≤ passwd.length) :
    (do
      let y ← lift (Std.Array.to_slice (Array.make 1#usize [ gid ] : Array Std.U32 1#usize))
      let ret := alloc.slice.Slice.into_vec y
      let y1 ← lift (Std.Array.to_slice (Array.make 1#usize [ gid ] : Array Std.U32 1#usize))
      let ret1 := alloc.slice.Slice.into_vec y1
      let (o, ret2, ret3) ← add_groups group ga ret ret1
      match o with
      | none =>
        if own_group = true then
          if strict = true then
            ok (core.result.Result.Ok { uid := uid, gid := gid, home := home, gids := ret2 })
          else do
            let (b3, ret4, _) ← add_member_groups group passwd entry ret2 ret3
            if b3 = true then
              ok (core.result.Result.Ok { uid := uid, gid := gid, home := home, gids := ret4 })
            else ok (core.result.Result.Err Refusal.TooManyGroups)
        else ok (core.result.Result.Ok { uid := uid, gid := gid, home := home, gids := ret2 })
      | some r => ok (core.result.Result.Err r) : Result (core.result.Result Resolved Refusal)) ⦃ r =>
      TailPost passwd group ga strict own_group entry uid gid home r ⦄ := by
  step*
  have hv : (alloc.slice.Slice.into_vec y).val = [gid] := by simp [y_post, alloc.slice.Slice.into_vec, alloc.vec.Vec.val, Std.Array.to_slice]
  have hv1 : (alloc.slice.Slice.into_vec y1).val = [gid] := by
    simp [y1_post, alloc.slice.Slice.into_vec, alloc.vec.Vec.val, Std.Array.to_slice]
  have state0 : GroupState (alloc.slice.Slice.into_vec y) (alloc.slice.Slice.into_vec y1) := by
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩ <;> simp [hv, hv1, small]
  step with add_groups_spec group ga _ _ short state0
    as ⟨ o, gids2, seen2, st, extra, hext, hsrc, hrefs, hcompl, hover, hbad, hnog, hnamed ⟩
  unfold TailPost
  rw [hv] at hext
  have heads : gids2.val.head? = some gid := by
    cases extra <;> simp [hext]
  have from_ga : ∀ x ∈ gids2.val, x = gid ∨
      (∃ (k : Nat) (s : alloc.vec.Vec Std.U8), ga.val[k]? = some s ∧ NamesGroup group.val s.val x) := by
    intro x hx
    rw [hext] at hx
    simp only [List.mem_append, List.mem_singleton] at hx
    rcases hx with hx | hx
    · exact Or.inl hx
    · obtain ⟨k, s, hk, hn⟩ := hsrc x hx
      exact Or.inr ⟨k, s, hk, hn⟩
  rcases o with _ | refusal
  · simp only []
    by_cases own : own_group = true
    · rw [if_yes own]
      by_cases hs : strict = true
      · rw [if_yes hs]
        refine (WP.spec_ok _).mpr ⟨?_, by simp⟩
        intro res hres; cases hres
        refine ⟨rfl, rfl, rfl, heads, st.1, st.2.1, st.2.2.1, ?_, ?_, ?_, hnamed rfl⟩
        · intro x hx
          rcases from_ga x hx with h | h
          · exact Or.inl h
          · exact Or.inr (Or.inl h)
        · intro k s hk x hx
          exact hcompl rfl k s hk x hx
        · intro _ h; exact absurd h (by simp [hs])
      · rw [if_no hs]
        step with add_member_groups_spec group passwd entry gids2 seen2 short st hent
          as ⟨ b3, gids4, seen4, st4, hcomp4, hfull4, extra4, hext4, hsrc4 ⟩
        by_cases hb : b3 = true
        · rw [if_yes hb]
          refine (WP.spec_ok _).mpr ⟨?_, by simp⟩
          intro res hres; cases hres
          refine ⟨rfl, rfl, rfl, ?_, st4.1, st4.2.1, st4.2.2.1, ?_, ?_, ?_, hnamed rfl⟩
          · rw [hext4, hext]; cases extra <;> simp
          · intro x hx
            rw [hext4] at hx
            rcases List.mem_append.mp hx with hx | hx
            · rcases from_ga x hx with h | h
              · exact Or.inl h
              · exact Or.inr (Or.inl h)
            · obtain ⟨e, he, hlt, hl⟩ := hsrc4 x hx
              exact Or.inr (Or.inr ⟨own, by simpa using hs, e, he, hlt, hl⟩)
          · intro k s hk x hx
            rw [hext4]
            exact List.mem_append_left _ (hcompl rfl k s hk x hx)
          · intro _ _ e he hlt x hx
            exact hcomp4 hb e he hlt x hx
        · rw [if_no hb]
          refine (WP.spec_ok _).mpr ⟨by simp, ?_⟩
          intro ref href; cases href
          refine ⟨Or.inl rfl, fun _ => ?_, (fun w h => by cases h), (fun w h => by cases h)⟩
          obtain ⟨e, he, hlt, x, hlen, hnot, hl⟩ := hfull4 (by simpa using hb)
          refine full_list group ga gid x _ gids4.val st4.1 hlen hnot ?_
            (Or.inr (Or.inr ⟨own, by simpa using hs, e, he, hlt, hl⟩))
          intro y hy
          rw [hext4] at hy
          rcases List.mem_append.mp hy with hy | hy
          · rcases from_ga y hy with h | h
            · exact Or.inl h
            · exact Or.inr (Or.inl h)
          · obtain ⟨e', he', hlt', hl'⟩ := hsrc4 y hy
            exact Or.inr (Or.inr ⟨own, by simpa using hs, e', he', hlt', hl'⟩)
    · rw [if_no own]
      refine (WP.spec_ok _).mpr ⟨?_, by simp⟩
      intro res hres; cases hres
      refine ⟨rfl, rfl, rfl, heads, st.1, st.2.1, st.2.2.1, ?_, ?_, ?_, hnamed rfl⟩
      · intro x hx
        rcases from_ga x hx with h | h
        · exact Or.inl h
        · exact Or.inr (Or.inl h)
      · intro k s hk x hx
        exact hcompl rfl k s hk x hx
      · intro h; exact absurd h own
  · simp only []
    refine (WP.spec_ok _).mpr ⟨by simp, ?_⟩
    intro ref href; cases href
    refine ⟨hrefs _ rfl, fun htm => ?_, fun w h => hbad w (by rw [h]),
      fun w h => hnog w (by rw [h])⟩
    obtain ⟨x, hlen, hnot, k, s, hk, hn⟩ := hover (by rw [htm])
    refine full_list group ga gid x _ gids2.val st.1 hlen hnot ?_ (Or.inr (Or.inl ⟨k, s, hk, hn⟩))
    intro y hy
    rcases from_ga y hy with h | h
    · exact Or.inl h
    · exact Or.inr (Or.inl h)

end UserCore
