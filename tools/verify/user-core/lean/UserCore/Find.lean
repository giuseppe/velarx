-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `passwd_find` and `find_user` answer: an entry of a line of the file with the name or uid asked.
-- Why it is needed: `resolve` finds the entry of the user with them.
-- Read before this file: Entries.lean.
-- Notation: `f x ⦃ r => P r ⦄` is "the Rust `f` returns on `x`, with no panic and no endless loop,
--    and its answer `r` satisfies `P`"; `step` goes through one line of the Rust function and
--    `scalar_tac` proves a fact about machine numbers by arithmetic; `↑x` is the number a
--    machine integer is.
import UserCore.Entries
import UserCore.SpecEq
open Aeneas Aeneas.Std Result velarx_user_core
namespace UserCore

/-- The comparison of an optional uid with a uid says whether they are equal. -/
theorem option_eq_u32 (u : Option Std.U32) (x : Std.U32) :
    core.option.Option.Insts.CoreCmpPartialEqOption.eq core.cmp.PartialEqU32 u (some x) ⦃ b =>
      b = true ↔ u = some x ⦄ := by
  cases u with
  | none => simp [core.option.Option.Insts.CoreCmpPartialEqOption.eq]
  | some y =>
    simp only [core.option.Option.Insts.CoreCmpPartialEqOption.eq]
    simp [liftFun2, core.cmp.impls.PartialEqU32.eq]

/-- The name of an entry is a range of its line, before its stop. -/
theorem passwd_entry_bounds (d : List Std.U8) (start stop : Nat) (e : Passwd)
    (h : IsPasswdEntry d start stop e) :
    e.name.1.val ≤ e.name.2.val ∧ e.name.2.val < stop := by
  obtain ⟨c0, c1, c2, c3, c4, c5, rest, hL, n1, n2, _⟩ := h
  have sorted := colons_sorted d start stop
  have inside : ∀ x ∈ Colons d start stop, start ≤ x ∧ x < stop := fun x hx => by
    have := (mem_colons _ _ _ _).mp hx; exact ⟨this.1, this.2.1⟩
  have := inside c0 (by rw [hL]; simp)
  omega

/-- The test by name returns the entry, and says true exactly when the bytes of its name are the
name asked for. -/
theorem by_name_spec (passwd : Slice Std.U8) (e : Passwd) (who : Option (Slice Std.U8))
    (hab : e.name.1.val ≤ e.name.2.val) (hb : e.name.2.val ≤ passwd.length) :
    (do
      match who with
      | none => ok (e, false)
      | some n =>
        do
        let by_name ← is_text passwd e.name n
        ok (e, by_name)) ⦃ r => r.1 = e ∧
          (r.2 = true ↔ ∃ n,
            who = some n ∧ List.slice e.name.1.val e.name.2.val passwd.val = n.val) ⦄ := by
  cases who with
  | none => exact (WP.spec_ok _).mpr ⟨rfl, by simp⟩
  | some n =>
    step with is_text_spec passwd e.name.1 e.name.2 n hab hb as ⟨ r, r_post ⟩
    refine ⟨fun h => ⟨n, rfl, r_post.mp h⟩, ?_⟩
    rintro ⟨n', hn', hs⟩
    cases hn'
    exact r_post.mpr hs

/-- A line of the file before the place the walk is at is a line the walk has seen: it is before the
place, or it is the line at the place, with the end of text the walk found. -/
theorem line_covered (data : List Std.U8) (pos fin stop s t : Nat) (hline : IsLine data pos stop)
    (hnonl : NoByte data 10 pos fin) (hs : s < fin + 1) (hl : IsLine data s t) :
    s < pos ∨ (s = pos ∧ t = stop) := by
  by_cases lt : s < pos
  · exact Or.inl lt
  · by_cases eq : s = pos
    · subst eq
      exact Or.inr ⟨rfl, isLine_unique data s t stop hl hline⟩
    · exfalso
      rcases hl.2.2.1 with zero | nl
      · omega
      · exact hnonl (s - 1) (by omega) (by omega) nl

/-- The loop of `passwd_find` returns; an entry it answers is the first entry of the file with the
name or the uid asked for, and when it answers none the file has no such entry. -/
theorem passwd_find_loop_first (passwd : Slice Std.U8) (who : Option (Slice Std.U8))
    (uid : Option Std.U32) (pos : Std.Usize) (found : Option Passwd)
    (short : passwd.length < Std.Usize.max) (hpos : pos.val ≤ passwd.length + 1)
    (starts : pos.val < passwd.length → pos.val = 0 ∨ ByteAt passwd.val (pos.val - 1) 10)
    (first : ∀ e, found = some e → FirstEntry passwd.val who uid e)
    (clean : found = none → ∀ s t e, IsLine passwd.val s t → s < pos.val →
      IsPasswdEntry passwd.val s t e → ¬ Matches passwd.val who uid e) :
    passwd_find_loop passwd who uid pos found ⦃ r =>
      (∀ e, r = some e → FirstEntry passwd.val who uid e) ∧
      (r = none → NoEntry passwd.val who uid) ⦄ := by
  unfold passwd_find_loop
  apply loop.spec_decr_nat (fun (q : Option (Slice Std.U8) × Std.Usize × Option Passwd) =>
      passwd.length + 1 - q.2.1.val)
    (fun (q : Option (Slice Std.U8) × Std.Usize × Option Passwd) =>
      q.1 = who ∧ q.2.1.val ≤ passwd.length + 1 ∧
      (q.2.1.val < passwd.length → q.2.1.val = 0 ∨ ByteAt passwd.val (q.2.1.val - 1) 10) ∧
      (∀ e, q.2.2 = some e → FirstEntry passwd.val who uid e) ∧
      (q.2.2 = none → ∀ s t e, IsLine passwd.val s t → s < q.2.1.val →
        IsPasswdEntry passwd.val s t e → ¬ Matches passwd.val who uid e))
  · rintro ⟨who1, pos1, found1⟩ ⟨hw, h1, h2, h3, h4⟩
    simp only at hw h1 h2 h3 h4 ⊢
    subst hw
    unfold passwd_find_loop.body
    have exit : found1 = none → pos1.val ≥ passwd.length → NoEntry passwd.val who1 uid := by
      intro hnone hge ⟨s, t, e, hl, he, m⟩
      have := entry_start_lt _ _ _ _ he
      have := hl.2.1
      have lenp : passwd.val.length = passwd.length := rfl
      exact h4 hnone s t e hl (by omega) he m
    by_cases below : pos1 < Slice.len passwd
    · simp only [below, ite_true]
      by_cases isnone : core.option.Option.is_none found1 = true
      · have hnone : found1 = none := by cases found1 <;> simp_all [core.option.Option.is_none]
        simp only [isnone, ite_true]
        have lt : pos1.val < passwd.length := by scalar_tac
        step with line_at_spec passwd pos1 (by omega) (h2 lt) as ⟨ fin, stop, hline, hsf, hfin_le,
          hfin_nl, hnonl ⟩
        step with passwd_line_spec passwd pos1 stop hline.1 hline.2.1 as ⟨ o, o_post, o_none ⟩
        have hps : pos1.val ≤ stop.val := hline.1
        have noovf : fin.val + 1 ≤ Std.Usize.max := by scalar_tac
        have cover := fun s t (hl : IsLine passwd.val s t) (hs : s < fin.val + 1) =>
          line_covered passwd.val pos1.val fin.val stop.val s t hline hnonl hs hl
        have finish : ∀ (found2 : Option Passwd) (pos2 : Std.Usize), pos2.val = fin.val + 1 →
            (∀ e, found2 = some e → FirstEntry passwd.val who1 uid e) →
            (found2 = none → ∀ s t e, IsLine passwd.val s t → s < pos2.val →
              IsPasswdEntry passwd.val s t e → ¬ Matches passwd.val who1 uid e) →
            pos2.val ≤ passwd.length + 1 ∧
            (pos2.val < passwd.length → pos2.val = 0 ∨ ByteAt passwd.val (pos2.val - 1) 10) ∧
            (∀ e, found2 = some e → FirstEntry passwd.val who1 uid e) ∧
            (found2 = none → ∀ s t e, IsLine passwd.val s t → s < pos2.val →
              IsPasswdEntry passwd.val s t e → ¬ Matches passwd.val who1 uid e) ∧
            passwd.length + 1 - pos2.val < passwd.length + 1 - pos1.val := by
          intro found2 pos2 pos2_post first2 clean2
          refine ⟨by omega, ?_, first2, clean2, by omega⟩
          intro lt2
          right
          have := hfin_nl (by omega)
          rw [pos2_post]; simpa using this
        have first_here : ∀ e, IsPasswdEntry passwd.val pos1.val stop.val e →
            Matches passwd.val who1 uid e → FirstEntry passwd.val who1 uid e := by
          intro e entry m
          refine ⟨pos1.val, stop.val, hline, entry, m, ?_⟩
          intro s' t' e' hl' hlt he'
          exact h4 hnone s' t' e' hl' hlt he'
        rcases o with _ | e
        · simp only [bind_ok]
          step as ⟨ pos2, pos2_post ⟩
          refine finish found1 pos2 pos2_post h3 ?_
          intro _ s t e' hl hs he'
          rcases cover s t hl (by omega) with early | ⟨same_s, same_t⟩
          · exact h4 hnone s t e' hl early he'
          · subst same_s same_t
            exact absurd he' (o_none rfl e')
        · have entry := o_post e rfl
          have ⟨name_le, name_lt⟩ := passwd_entry_bounds _ _ _ e entry
          have name_in : e.name.2.val ≤ passwd.length := by omega
          simp only
          step with by_name_spec passwd e who1 name_le name_in as ⟨ r, he1, hname ⟩
          obtain ⟨e1, bn⟩ := r
          simp only at he1 hname
          subst he1
          cases bn
          · simp
            step with option_eq_u32 uid e1.uid as ⟨ b1, hb1 ⟩
            by_cases hb : b1 = true
            · simp [hb]
              step as ⟨ pos2, pos2_post ⟩
              refine finish (some e1) pos2 pos2_post ?_ (fun h => by cases h)
              intro e' he'; cases he'
              exact first_here e1 entry (Or.inr (hb1.mp hb))
            · simp [hb]
              step as ⟨ pos2, pos2_post ⟩
              refine finish found1 pos2 pos2_post h3 ?_
              intro _ s t e' hl hs he'
              rcases cover s t hl (by omega) with early | ⟨same_s, same_t⟩
              · exact h4 hnone s t e' hl early he'
              · subst same_s same_t
                have same := entry_unique _ _ _ _ _ entry he'
                subst same
                rintro (⟨n, hn, hs⟩ | hu)
                · exact absurd (hname.mpr ⟨n, hn, hs⟩) (by simp)
                · exact hb (hb1.mpr hu)
          · simp
            step as ⟨ pos2, pos2_post ⟩
            refine finish (some e1) pos2 pos2_post ?_ (fun h => by cases h)
            intro e' he'; cases he'
            obtain ⟨n, hn1, hn2⟩ := hname.mp rfl
            exact first_here e1 entry (Or.inl ⟨n, hn1, hn2⟩)
      · have hsome : found1 ≠ none := by
          intro h; apply isnone; rw [h]; rfl
        simp only [isnone, Bool.false_eq_true, ite_false]
        refine (WP.spec_ok _).mpr ⟨h3, fun h => absurd h hsome⟩
    · simp only [below, ite_false]
      refine (WP.spec_ok _).mpr ⟨h3, fun h => exit h (by scalar_tac)⟩
  · exact ⟨rfl, hpos, starts, first, clean⟩

/-- `passwd_find` returns; an entry it answers is the first entry of the file with the name or the
uid asked for, and none means the file has no such entry. -/
theorem passwd_find_first_spec (passwd : Slice Std.U8) (who : Option (Slice Std.U8))
    (uid : Option Std.U32) (short : passwd.length < Std.Usize.max) :
    passwd_find passwd who uid ⦃ r =>
      (∀ e, r = some e → FirstEntry passwd.val who uid e) ∧
      (r = none → NoEntry passwd.val who uid) ⦄ := by
  unfold passwd_find
  exact passwd_find_loop_first passwd who uid 0#usize none short (by simp) (fun _ => Or.inl rfl)
    (by simp) (fun _ s t e hl hs _ => absurd hs (by simp))

/-- There is one first entry. -/
theorem first_unique (d : List Std.U8) (who : Option (Slice Std.U8)) (uid : Option Std.U32)
    (e e' : Passwd) (h : FirstEntry d who uid e) (h' : FirstEntry d who uid e') : e = e' := by
  obtain ⟨s, t, hl, he, m, before⟩ := h
  obtain ⟨s', t', hl', he', m', before'⟩ := h'
  rcases Nat.lt_trichotomy s s' with lt | eq | gt
  · exact absurd m (before' s t e hl lt he)
  · subst eq
    have same := isLine_unique d s t t' hl hl'
    subst same
    exact entry_unique d s t e e' he he'
  · exact absurd m' (before s' t' e' hl' gt he')

/-- `passwd_find` answers exactly the first entry of the file with the name or the uid asked for,
and none exactly when the file has none. -/
theorem passwd_find_exact (passwd : Slice Std.U8) (who : Option (Slice Std.U8))
    (uid : Option Std.U32) (short : passwd.length < Std.Usize.max) :
    passwd_find passwd who uid ⦃ r =>
      (∀ e, r = some e ↔ FirstEntry passwd.val who uid e) ∧
      (r = none ↔ NoEntry passwd.val who uid) ⦄ := by
  refine WP.spec_mono (passwd_find_first_spec passwd who uid short) ?_
  rintro r ⟨first, none⟩
  refine ⟨fun e => ⟨first e, fun h => ?_⟩, ⟨none, fun h => ?_⟩⟩
  · cases r with
    | none =>
      obtain ⟨s, t, hl, he, m, _⟩ := h
      exact absurd ⟨s, t, e, hl, he, m⟩ (none rfl)
    | some e' => rw [first_unique _ _ _ _ _ (first e' rfl) h]
  · cases r with
    | none => rfl
    | some e' =>
      obtain ⟨s, t, hl, he, m, _⟩ := first e' rfl
      exact absurd ⟨s, t, e', hl, he, m⟩ h

/-- A search that answers the entry answers it for the first entry. -/
theorem find_of_first (passwd : Slice Std.U8) (who : Option (Slice Std.U8)) (uid : Option Std.U32)
    (short : passwd.length < Std.Usize.max) (e : Passwd) (h : FirstEntry passwd.val who uid e) :
    passwd_find passwd who uid = ok (some e) := by
  obtain ⟨r, hr, hiff, _⟩ := spec_ok_eq (passwd_find_exact passwd who uid short)
  rw [hr, (hiff e).mpr h]

/-- A search that answered the entry found the first entry. -/
theorem first_of_find (passwd : Slice Std.U8) (who : Option (Slice Std.U8)) (uid : Option Std.U32)
    (short : passwd.length < Std.Usize.max) (e : Passwd)
    (h : passwd_find passwd who uid = ok (some e)) : FirstEntry passwd.val who uid e := by
  obtain ⟨r, hr, hiff, _⟩ := spec_ok_eq (passwd_find_exact passwd who uid short)
  rw [hr] at h
  have : r = some e := by simpa using h
  exact (hiff e).mp this

/-- A search that answered none found no entry. -/
theorem noentry_of_find (passwd : Slice Std.U8) (who : Option (Slice Std.U8)) (uid : Option Std.U32)
    (short : passwd.length < Std.Usize.max) (h : passwd_find passwd who uid = ok none) :
    NoEntry passwd.val who uid := by
  obtain ⟨r, hr, _, hnone⟩ := spec_ok_eq (passwd_find_exact passwd who uid short)
  rw [hr] at h
  have : r = none := by simpa using h
  exact hnone.mp this

/-- `passwd_find` returns, and an entry it answers is an entry of a line of the file with the name or the uid asked for. -/
theorem passwd_find_spec (passwd : Slice Std.U8) (who : Option (Slice Std.U8))
    (uid : Option Std.U32) (short : passwd.length < Std.Usize.max) :
    passwd_find passwd who uid ⦃ r => ∀ e, r = some e → FoundEntry passwd.val who uid e ⦄ := by
  refine WP.spec_mono (passwd_find_first_spec passwd who uid short) ?_
  intro r h e he
  obtain ⟨start, stop, hl, hp, m, _⟩ := h.1 e he
  exact ⟨start, stop, hl, hp, m⟩

/-- `find_user` looks by uid when it has an id, by name otherwise. -/
theorem find_user_spec (passwd nm : Slice Std.U8) (id : Option Std.U32)
    (short : passwd.length < Std.Usize.max) :
    find_user passwd nm id ⦃ r =>
      (∀ n, id = some n → ∀ e, r = some e → FoundEntry passwd.val none id e) ∧
      (id = none → ∀ e, r = some e → FoundEntry passwd.val (some nm) none e) ⦄ := by
  unfold find_user
  cases id with
  | some n =>
    rw [if_yes (by simp)]
    step with passwd_find_spec passwd none (some n) short as ⟨ r, r_post ⟩
    refine ⟨fun m hm e he => ?_, by simp⟩
    cases hm; exact r_post e he
  | none =>
    rw [if_no (by simp)]
    step with passwd_find_spec passwd (some nm) none short as ⟨ r, r_post ⟩
    exact ⟨by simp, fun _ => r_post _⟩

end UserCore
