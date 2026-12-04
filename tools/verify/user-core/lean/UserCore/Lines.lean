-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `line_at` answers: where a line of the file ends and where its text ends.
-- Why it is needed: `passwd_find`, `has_gid`, `group_gid` and the group loop walk the file line by line.
-- Read before this file: Split.lean.
-- Notation: `f x ⦃ r => P r ⦄` is "the Rust `f` returns on `x`, with no panic and no endless loop,
--    and its answer `r` satisfies `P`"; `step` goes through one line of the Rust function and
--    `scalar_tac` proves a fact about machine numbers by arithmetic; `↑x` is the number a
--    machine integer is.
import UserCore.Split
open Aeneas Aeneas.Std Result velarx_user_core
namespace UserCore

/-- A byte read from the list is the byte at its place. -/
theorem byteAt_of_get (d : List Std.U8) (i : Nat) (b : Std.U8) (h : d[i]? = some b) :
    ByteAt d i b.val := by simp [ByteAt, h]

/-- The byte at a place is the number `c` exactly when the byte read there is. -/
theorem byteAt_iff (d : List Std.U8) (i : Nat) (b : Std.U8) (h : d[i]? = some b) (c : Nat) :
    ByteAt d i c ↔ b.val = c := by simp [ByteAt, h, eq_comm]

/-- The loop of `line_at` finds the first newline from the place, or the end. -/
theorem line_end_loop_spec (data : Slice Std.U8) (pos : Std.Usize) (hp : pos.val ≤ data.length) :
    line_at_loop data pos ⦃ r => pos.val ≤ r.val ∧ r.val ≤ data.length ∧
      NoByte data.val 10 pos.val r.val ∧ (r.val < data.length → ByteAt data.val r.val 10) ⦄ := by
  unfold line_at_loop
  apply loop.spec_decr_nat (fun (q : Std.Usize) => data.length - q.val)
    (fun (q : Std.Usize) => pos.val ≤ q.val ∧ q.val ≤ data.length ∧ NoByte data.val 10 pos.val q.val)
  · intro e ⟨h1, h2, h3⟩
    unfold line_at_loop.body
    step*
    · rename_i below _ isnt
      have below' : e.val < data.length := by scalar_tac
      have byte : data.val[e.val]? = some i1 := by rw [i1_post]; simp [below']
      have ne : i1.val ≠ 10 := by
        intro h; simp only [bne_iff_ne, ne_eq] at isnt; apply isnt; scalar_tac
      refine ⟨by scalar_tac, by scalar_tac, ?_, by scalar_tac⟩
      intro j hj1 hj2 hb
      by_cases hj : j = e.val
      · subst hj; exact ne ((byteAt_iff _ _ _ byte _).mp hb)
      · exact h3 j hj1 (by scalar_tac) hb
    · rename_i below isnt
      have below' : e.val < data.length := by scalar_tac
      have byte : data.val[e.val]? = some i1 := by rw [i1_post]; simp [below']
      have eq : i1.val = 10 := by
        by_contra h; apply isnt; simp only [bne_iff_ne, ne_eq]; scalar_tac
      exact ⟨h1, h2, h3, fun _ => (byteAt_iff _ _ _ byte _).mpr eq⟩
  · exact ⟨le_refl _, hp, fun i h1 h2 => by omega⟩

/-- `line_at` returns the end of the line and the end of its text, and the text is a line of the file. -/
theorem line_at_spec (data : Slice Std.U8) (pos : Std.Usize) (hp : pos.val ≤ data.length)
    (starts : pos.val = 0 ∨ ByteAt data.val (pos.val - 1) 10) :
    line_at data pos ⦃ r => IsLine data.val pos.val r.2.val ∧ r.2.val ≤ r.1.val ∧
      r.1.val ≤ data.length ∧ (r.1.val < data.length → ByteAt data.val r.1.val 10) ∧
      NoByte data.val 10 pos.val r.1.val ⦄ := by
  unfold line_at
  step with line_end_loop_spec as ⟨ e, h1, h2, h3, h4 ⟩
  have plain : ∀ stop : Std.Usize, stop = e →
      (e.val < data.length → ¬ (pos.val < e.val ∧ ByteAt data.val (e.val - 1) 13)) →
      IsLine data.val pos.val stop.val ∧ stop.val ≤ e.val ∧ e.val ≤ data.length ∧
        (e.val < data.length → ByteAt data.val e.val 10) ∧ NoByte data.val 10 pos.val e.val := by
    intro stop same no13
    subst same
    refine ⟨⟨h1, h2, starts, h3, ?_⟩, le_refl _, h2, h4, h3⟩
    by_cases lt : stop.val < data.length
    · exact Or.inr (Or.inl ⟨h4 lt, no13 lt⟩)
    · exact Or.inl (by simp only [Slice.length] at *; omega)
  by_cases lt : e < Slice.len data
  · have lt' : e.val < data.length := by scalar_tac
    simp only [lt, ite_true]
    by_cases gt : e > pos
    · simp only [gt, ite_true]
      step as ⟨ i1, i1_post ⟩
      step as ⟨ i2, i2_post ⟩
      have byte : data.val[i1.val]? = some i2 := by
        rw [i2_post]; simp only [Slice.length] at *; simp
      by_cases is13 : i2 = 13#u8
      · simp only [is13, ite_true]
        refine (WP.spec_ok _).mpr ?_
        have c13 : i2.val = 13 := by rw [is13]; rfl
        refine ⟨⟨by scalar_tac, by scalar_tac, starts, fun j a b => h3 j a (by scalar_tac), ?_⟩,
          by scalar_tac, h2, h4, h3⟩
        right; right
        refine ⟨(byteAt_iff _ _ _ byte _).mpr c13, ?_⟩
        have : i1.val + 1 = e.val := by omega
        rw [this]; exact h4 lt'
      · simp only [is13, ite_false]
        refine (WP.spec_ok _).mpr (plain e rfl ?_)
        intro _ ⟨_, c⟩
        have : i1.val = e.val - 1 := by omega
        rw [this] at byte
        have := (byteAt_iff _ _ _ byte 13).mp c
        apply is13
        scalar_tac
    · simp only [gt, ite_false]
      refine (WP.spec_ok _).mpr (plain e rfl ?_)
      intro _ ⟨c, _⟩
      scalar_tac
  · simp only [lt, ite_false]
    exact (WP.spec_ok _).mpr (plain e rfl (fun l => absurd (by scalar_tac) lt))

/-- A byte at a place is inside the data. -/
theorem byteAt_lt (d : List Std.U8) (i c : Nat) (h : ByteAt d i c) : i < d.length := by
  unfold ByteAt at h
  by_contra no
  rw [List.getElem?_eq_none (by omega)] at h
  cases h

/-- The byte at a place is one number. -/
theorem byteAt_unique (d : List Std.U8) (i c c' : Nat) (h : ByteAt d i c) (h' : ByteAt d i c') :
    c = c' := by
  unfold ByteAt at h h'
  rw [h] at h'
  exact Option.some.inj h'

/-- A line has one end of its text. -/
theorem isLine_unique (d : List Std.U8) (start stop stop' : Nat) (h : IsLine d start stop)
    (h' : IsLine d start stop') : stop = stop' := by
  have both : ∀ a b : Nat, IsLine d start a → IsLine d start b → a < b → False := by
    intro a b ⟨le_a, in_a, _, no_a, end_a⟩ ⟨le_b, in_b, _, no_b, end_b⟩ lt
    rcases end_a with at_len | ⟨nl, _⟩ | ⟨cr, nl⟩
    · omega
    · exact no_b a le_a lt nl
    · have : b = a + 1 := by
        by_contra ne
        exact no_b (a + 1) (by omega) (by omega) nl
      subst this
      rcases end_b with at_len | ⟨nl_b, no_cr⟩ | ⟨cr_b, _⟩
      · have := byteAt_lt d _ _ nl; omega
      · exact no_cr ⟨by omega, by simpa using cr⟩
      · have := byteAt_unique d _ _ _ nl cr_b; omega
  by_contra ne
  rcases Nat.lt_or_gt_of_ne ne with lt | lt
  · exact both _ _ h h' lt
  · exact both _ _ h' h lt

end UserCore
