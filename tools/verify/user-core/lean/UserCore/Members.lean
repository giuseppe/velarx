-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `is_member` answers: the name is a whole comma separated field of the members.
-- Why it is needed: the groups of a user are the lines that list its name.
-- Read before this file: Groups.lean.
-- Notation: `f x ⦃ r => P r ⦄` is "the Rust `f` returns on `x`, with no panic and no endless loop,
--    and its answer `r` satisfies `P`"; `step` goes through one line of the Rust function and
--    `scalar_tac` proves a fact about machine numbers by arithmetic; `↑x` is the number a
--    machine integer is.
import UserCore.Groups
import UserCore.SpecEq
open Aeneas Aeneas.Std Result velarx_user_core
namespace UserCore

/-- The inner loop of `is_member` finds the end of the field: the next comma or the end of the members. -/
theorem member_field_loop_spec (data : Slice Std.U8) (i upto : Std.Usize) (hi : i.val ≤ data.length)
    (ht : upto.val ≤ i.val) :
    is_member_loop0_loop0 data i upto ⦃ r => upto.val ≤ r.val ∧ r.val ≤ i.val ∧
      NoByte data.val 44 upto.val r.val ∧ (r.val < i.val → ByteAt data.val r.val 44) ⦄ := by
  unfold is_member_loop0_loop0
  apply loop.spec_decr_nat (fun (q : Std.Usize) => i.val - q.val)
    (fun (q : Std.Usize) => upto.val ≤ q.val ∧ q.val ≤ i.val ∧ NoByte data.val 44 upto.val q.val)
  · intro e ⟨h1, h2, h3⟩
    unfold is_member_loop0_loop0.body
    step*
    · rename_i below _ isnt
      have below' : e.val < data.length := by scalar_tac
      have byte : data.val[e.val]? = some i1 := by rw [i1_post]; simp [below']
      have ne : i1.val ≠ 44 := by
        intro h; simp only [bne_iff_ne, ne_eq] at isnt; apply isnt; scalar_tac
      refine ⟨by scalar_tac, by scalar_tac, ?_, by scalar_tac⟩
      intro j hj1 hj2 hb
      by_cases hj : j = e.val
      · subst hj; exact ne ((byteAt_iff _ _ _ byte _).mp hb)
      · exact h3 j hj1 (by scalar_tac) hb
    · rename_i below isnt
      have below' : e.val < data.length := by scalar_tac
      have byte : data.val[e.val]? = some i1 := by rw [i1_post]; simp [below']
      have eq : i1.val = 44 := by
        by_contra h; apply isnt; simp only [bne_iff_ne, ne_eq]; scalar_tac
      exact ⟨h1, h2, h3, fun _ => (byteAt_iff _ _ _ byte _).mpr eq⟩
  · exact ⟨le_refl _, ht, fun j h1 h2 => by omega⟩

/-- The loop of `is_member` returns, and says true only for a whole field of the members. -/
theorem is_member_loop_spec (data : Slice Std.U8) (m0 i : Std.Usize) (word : Slice Std.U8)
    (found : Bool) (from_ : Std.Usize) (hi : i.val < Std.Usize.max) (hlen : i.val ≤ data.length)
    (hfrom : m0.val ≤ from_.val ∧ from_.val ≤ i.val + 1)
    (starts : from_.val ≤ i.val → from_.val = m0.val ∨ ByteAt data.val (from_.val - 1) 44)
    (sound : found = true → Lists data.val (m0.val, i.val) word.val) :
    is_member_loop0 data i word found from_ ⦃ r =>
      r = true → Lists data.val (m0.val, i.val) word.val ⦄ := by
  unfold is_member_loop0
  apply loop.spec_decr_nat (fun (q : Bool × Std.Usize) => i.val + 1 - q.2.val)
    (fun (q : Bool × Std.Usize) => m0.val ≤ q.2.val ∧ q.2.val ≤ i.val + 1 ∧
      (q.2.val ≤ i.val → q.2.val = m0.val ∨ ByteAt data.val (q.2.val - 1) 44) ∧
      (q.1 = true → Lists data.val (m0.val, i.val) word.val))
  · rintro ⟨found1, f1⟩ ⟨h1, h2, h3, h4⟩
    simp only at h1 h2 h3 h4 ⊢
    unfold is_member_loop0.body
    step*
    rename_i inside notfound
    have fle : f1.val ≤ i.val := by scalar_tac
    step with member_field_loop_spec data i f1 hlen fle as ⟨ upto, hu1, hu2, hu3, hu4 ⟩
    step with is_text_spec data f1 upto word hu1 (by omega) as ⟨ b, hb ⟩
    have noovf : upto.val + 1 ≤ Std.Usize.max := by omega
    step as ⟨ f2, f2_post ⟩
    refine ⟨by omega, by omega, ?_, ?_, by omega⟩
    · intro le2
      right
      have := hu4 (by omega)
      rw [f2_post]; simpa using this
    · intro hb'
      refine ⟨f1.val, upto.val, ⟨h1, hu1, hu2, h3 fle, ?_, hu3⟩, hb.mp hb'⟩
      by_cases e : upto.val = i.val
      · exact Or.inl e
      · exact Or.inr (hu4 (by omega))
  · exact ⟨hfrom.1, hfrom.2, starts, sound⟩

/-- `is_member` returns, and says true only when the name is a whole field of the members. -/
theorem is_member_sound (data : Slice Std.U8) (m : Std.Usize × Std.Usize) (word : Slice Std.U8)
    (hab : m.1.val ≤ m.2.val) (hlen : m.2.val ≤ data.length) (short : data.length < Std.Usize.max) :
    is_member data m word ⦃ r => r = true → Lists data.val (m.1.val, m.2.val) word.val ⦄ := by
  obtain ⟨m0, m1⟩ := m
  simp only at hab hlen ⊢
  unfold is_member
  exact is_member_loop_spec data m0 m1 word false m0 (by omega) hlen ⟨le_refl _, by omega⟩
    (fun _ => Or.inl rfl) (by simp)

/-- A field of the members ends at one place: the first comma from its start, or the end of the
members. -/
theorem field_end_unique (d : List Std.U8) (m0 m1 a b b' : Nat) (h : FieldOf d m0 m1 a b)
    (h' : FieldOf d m0 m1 a b') : b = b' := by
  have both : ∀ x y : Nat, FieldOf d m0 m1 a x → FieldOf d m0 m1 a y → x < y → False := by
    intro x y ⟨_, ax, xm, _, endx, nox⟩ ⟨_, ay, ym, _, endy, noy⟩ lt
    rcases endx with at_end | comma
    · omega
    · exact noy x ax lt comma
  by_contra ne
  rcases Nat.lt_or_gt_of_ne ne with lt | lt
  · exact both _ _ h h' lt
  · exact both _ _ h' h lt

/-- The loop of `is_member` finds the name when a field of the members is it: the fields from the
place
are the only ones it has not looked at, so it ends having found any field that is the name. -/
theorem is_member_loop_complete (data : Slice Std.U8) (m0 i : Std.Usize) (word : Slice Std.U8)
    (found : Bool) (from_ : Std.Usize) (hi : i.val < Std.Usize.max) (hlen : i.val ≤ data.length)
    (hfrom : m0.val ≤ from_.val ∧ from_.val ≤ i.val + 1)
    (seen : found = true ∨ ∀ a b, FieldOf data.val m0.val i.val a b →
      List.slice a b data.val = word.val → from_.val ≤ a) :
    is_member_loop0 data i word found from_ ⦃ r =>
      ∀ a b, FieldOf data.val m0.val i.val a b → List.slice a b data.val = word.val → r = true ⦄ :=
        by
  unfold is_member_loop0
  apply loop.spec_decr_nat (fun (q : Bool × Std.Usize) => i.val + 1 - q.2.val)
    (fun (q : Bool × Std.Usize) => m0.val ≤ q.2.val ∧ q.2.val ≤ i.val + 1 ∧
      (q.1 = true ∨ ∀ a b, FieldOf data.val m0.val i.val a b →
        List.slice a b data.val = word.val → q.2.val ≤ a))
  · rintro ⟨found1, f1⟩ ⟨h1, h2, h3⟩
    simp only at h1 h2 h3 ⊢
    unfold is_member_loop0.body
    step*
    · rename_i inside notfound
      have fle : f1.val ≤ i.val := by scalar_tac
      have not_found : found1 = false := by simpa using notfound
      step with member_field_loop_spec data i f1 hlen fle as ⟨ upto, hu1, hu2, hu3, hu4 ⟩
      step with is_text_spec data f1 upto word hu1 (by omega) as ⟨ b, hb ⟩
      have noovf : upto.val + 1 ≤ Std.Usize.max := by omega
      step as ⟨ f2, f2_post ⟩
      refine ⟨by omega, by omega, ?_, by omega⟩
      by_cases bt : b = true
      · exact Or.inl bt
      · right
        intro a b' field same
        have from_a : f1.val ≤ a := by
          rcases h3 with c | c
          · rw [not_found] at c; cases c
          · exact c a b' field same
        have a_ge : upto.val + 1 ≤ a := by
          by_contra small
          have a_eq : a = f1.val := by
            by_contra ne
            obtain ⟨_, _, _, start, _, _⟩ := field
            rcases start with is_m0 | comma
            · omega
            · exact hu3 (a - 1) (by omega) (by omega) comma
          subst a_eq
          have up_field : FieldOf data.val m0.val i.val f1.val upto.val := by
            obtain ⟨c1, _, _, c4, _, _⟩ := field
            refine ⟨c1, hu1, hu2, c4, ?_, hu3⟩
            by_cases e : upto.val = i.val
            · exact Or.inl e
            · exact Or.inr (hu4 (by omega))
          have := field_end_unique _ _ _ _ _ _ field up_field
          subst this
          exact bt (hb.mpr same)
        rw [f2_post]; exact a_ge
    · rename_i notbelow
      intro a b' field same
      rcases h3 with c | c
      · exact c
      · have := c a b' field same
        have := field.2.1
        have := field.2.2.1
        simp at notbelow
        omega
  · exact ⟨hfrom.1, hfrom.2, seen⟩

/-- `is_member` says true when the name is one of the comma separated fields of the members. -/
theorem is_member_complete (data : Slice Std.U8) (m : Std.Usize × Std.Usize) (word : Slice Std.U8)
    (hab : m.1.val ≤ m.2.val) (hlen : m.2.val ≤ data.length) (short : data.length < Std.Usize.max) :
    is_member data m word ⦃ r => Lists data.val (m.1.val, m.2.val) word.val → r = true ⦄ := by
  obtain ⟨m0, m1⟩ := m
  simp only at hab hlen ⊢
  unfold is_member
  refine WP.spec_mono (is_member_loop_complete data m0 m1 word false m0 (by omega) hlen
    ⟨le_refl _, by omega⟩ (Or.inr fun a b field _ => field.1)) ?_
  rintro r h ⟨a, b, field, same⟩
  exact h a b field same

/-- `is_member` returns, and says true exactly when the name is a whole comma separated field of the
members. -/
theorem is_member_spec (data : Slice Std.U8) (m : Std.Usize × Std.Usize) (word : Slice Std.U8)
    (hab : m.1.val ≤ m.2.val) (hlen : m.2.val ≤ data.length) (short : data.length < Std.Usize.max) :
    is_member data m word ⦃ r => r = true ↔ Lists data.val (m.1.val, m.2.val) word.val ⦄ := by
  obtain ⟨r, hr, sound⟩ := spec_ok_eq (is_member_sound data m word hab hlen short)
  obtain ⟨r', hr', complete⟩ := spec_ok_eq (is_member_complete data m word hab hlen short)
  rw [hr] at hr'
  have : r' = r := by simpa using hr'.symm
  subst this
  rw [hr]
  exact (WP.spec_ok _).mpr ⟨sound, complete⟩

end UserCore
