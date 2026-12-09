-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs that `parse_size` reads a whole number of bytes with a unit exactly: the units of the table are their power of two, the end of the number is found from the end of the text, `decimal` reads a number of digits (and a minus sign) to its value, and the scaling does nothing for an exponent of 0; and `TheSizeOfWholeNumbers` follows.
-- Why it is needed: a size is a text of a client, and `-5g` must not be 5 GiB: the claim says what each text of the shape `[-]digits unit` becomes.
-- Read before this file: Size.lean.
-- Notation: `f x ⦃ r => P r ⦄` is "the Rust `f` returns on `x`, with no panic and no endless loop,
--    and its answer `r` satisfies `P`"; `step` goes through one line of the Rust function and
--    `scalar_tac` proves a fact about machine numbers by arithmetic; `↑x` (or `x.val`) is the number
--    a machine integer is.
import LimitCore.Size
open Aeneas Aeneas.Std Aeneas.Data.Coinductive Result velarx_limit_core
namespace LimitCore

@[step] theorem lower_is (b : Std.U8) : lower b ⦃ r => r.val = Lower b ⦄ := by
  unfold lower Lower
  step*

theorem unit_shift_one (u : Slice Std.U8) (c0 : Std.U8) (hu : u.val = [c0]) :
    unit_shift u ⦃ r => ∀ shift, (Lower c0 = 98 ∧ shift = 0 ∨ LetterShift (Lower c0) shift) →
      ∃ n, r = some n ∧ n.val = shift ⦄ := by
  have hlen : u.length = 1 := by simp [Slice.length, hu]
  unfold unit_shift
  step*
  all_goals (intro shift hs)
  all_goals (simp only [LetterShift] at hs)
  all_goals (have hi1 : i1 = c0 := by simpa [hu] using i1_post)
  all_goals (rw [hi1] at c_post)
  all_goals first
    | (refine ⟨_, rfl, ?_⟩; scalar_tac)
    | (exfalso; scalar_tac)

theorem unit_shift_two (u : Slice Std.U8) (c0 d0 : Std.U8) (hu : u.val = [c0, d0]) :
    unit_shift u ⦃ r => ∀ shift, (LetterShift (Lower c0) shift ∧ Lower d0 = 98) →
      ∃ n, r = some n ∧ n.val = shift ⦄ := by
  have hlen : u.length = 2 := by simp [Slice.length, hu]
  unfold unit_shift
  step*
  all_goals (intro shift hs1 hs2)
  all_goals (simp only [LetterShift] at hs1)
  all_goals (simp only [hu, List.getElem_cons_zero, List.getElem_cons_succ] at *)
  all_goals (subst_vars)
  all_goals first
    | (refine ⟨_, rfl, ?_⟩; scalar_tac)
    | (exfalso; scalar_tac)

theorem unit_shift_three (u : Slice Std.U8) (c0 d0 e0 : Std.U8) (hu : u.val = [c0, d0, e0]) :
    unit_shift u ⦃ r => ∀ shift, (LetterShift (Lower c0) shift ∧ Lower d0 = 105 ∧ Lower e0 = 98) →
      ∃ n, r = some n ∧ n.val = shift ⦄ := by
  have hlen : u.length = 3 := by simp [Slice.length, hu]
  unfold unit_shift
  step*
  all_goals (intro shift hs1 hs2 hs3)
  all_goals (simp only [LetterShift] at hs1)
  all_goals (simp only [hu, List.getElem_cons_zero, List.getElem_cons_succ] at *)
  all_goals (subst_vars)
  all_goals first
    | (refine ⟨_, rfl, ?_⟩; scalar_tac)
    | (exfalso; scalar_tac)

theorem unit_shift_nil (u : Slice Std.U8) (hu : u.val = []) :
    unit_shift u ⦃ r => ∃ n, r = some n ∧ n.val = 0 ⦄ := by
  have hlen : u.length = 0 := by simp [Slice.length, hu]
  unfold unit_shift
  step*

/-- A unit that `unit_shift` takes is one of the table. -/
theorem unit_shift_sound (u : Slice Std.U8) :
    unit_shift u ⦃ r => ∀ n, r = some n → UnitShiftIs u.val n.val ⦄ := by
  rcases hu : u.val with _ | ⟨c0, _ | ⟨d0, _ | ⟨e0, _ | ⟨f0, rest⟩⟩⟩⟩
  · have hlen : u.length = 0 := by simp [Slice.length, hu]
    unfold unit_shift
    step*
    intro n hn
    simp only [Option.some.injEq] at hn
    subst hn
    simp [UnitShiftIs]
  · have hlen : u.length = 1 := by simp [Slice.length, hu]
    unfold unit_shift
    step*
    all_goals (intro n hn)
    all_goals (simp only [Option.some.injEq] at hn)
    all_goals (subst hn)
    all_goals (have hi1 : i1 = c0 := by simpa [hu] using i1_post)
    all_goals (rw [hi1] at c_post)
    all_goals (simp [UnitShiftIs, LetterShift])
    all_goals scalar_tac
  · have hlen : u.length = 2 := by simp [Slice.length, hu]
    unfold unit_shift
    step*
    all_goals (intro n hn)
    all_goals (simp only [Option.some.injEq] at hn)
    all_goals (subst hn)
    all_goals (simp only [hu, List.getElem_cons_zero, List.getElem_cons_succ] at *)
    all_goals (subst_vars)
    all_goals (simp [UnitShiftIs, LetterShift])
    all_goals scalar_tac
  · have hlen : u.length = 3 := by simp [Slice.length, hu]
    unfold unit_shift
    step*
    all_goals (intro n hn)
    all_goals (simp only [Option.some.injEq] at hn)
    all_goals (subst hn)
    all_goals (simp only [hu, List.getElem_cons_zero, List.getElem_cons_succ] at *)
    all_goals (subst_vars)
    all_goals (simp [UnitShiftIs, LetterShift])
    all_goals scalar_tac
  · have hlen : 4 ≤ u.length := by simp [Slice.length, hu]
    unfold unit_shift
    step*

/-- A text that is not a unit of the table is not taken by `unit_shift`. -/
theorem unit_shift_refuses (u : Slice Std.U8) (h : ∀ shift, ¬ UnitShiftIs u.val shift) :
    unit_shift u ⦃ r => r = none ⦄ :=
  WP.spec_mono (unit_shift_sound u) (fun r hr => by
    cases r with
    | none => rfl
    | some n => exact absurd (hr n rfl) (h _))

/-- `unit_shift` of a unit of the table is its power of two. -/
theorem unit_shift_is (u : Slice Std.U8) (shift : Nat) (h : UnitShiftIs u.val shift) :
    unit_shift u ⦃ r => ∃ n, r = some n ∧ n.val = shift ⦄ := by
  rcases h with ⟨he, hs⟩ | ⟨c, hc, hl, hs⟩ | ⟨c, hc, hl⟩ | ⟨c, d, hc, hl, hd⟩ | ⟨c, d, e, hc, hl, hd, he⟩
  · subst hs; exact unit_shift_nil u he
  · refine WP.spec_mono (unit_shift_one u c hc) (fun r hr => hr shift (Or.inl ⟨hl, hs⟩))
  · refine WP.spec_mono (unit_shift_one u c hc) (fun r hr => hr shift (Or.inr hl))
  · exact WP.spec_mono (unit_shift_two u c d hc) (fun r hr => hr shift ⟨hl, hd⟩)
  · exact WP.spec_mono (unit_shift_three u c d e hc) (fun r hr => hr shift ⟨hl, hd, he⟩)


theorem sep_loop_exact (s : Slice Std.U8) (sep i : Std.Usize)
    (h : i.val ≤ s.length ∧
      (sep.val = s.length → ∀ k, i.val ≤ k → k < s.length → ∃ c, s.val[k]? = some c ∧ ¬ EndsNumber c) ∧
      (sep.val < s.length → (∃ c, s.val[sep.val]? = some c ∧ EndsNumber c) ∧
        ∀ k, sep.val < k → k < s.length → ∃ c, s.val[k]? = some c ∧ ¬ EndsNumber c) ∧
      sep.val ≤ s.length) :
    parse_size_in_loop0 s sep i ⦃ r =>
      r.val ≤ s.length ∧
      (r.val = s.length → ∀ k, k < s.length → ∃ c, s.val[k]? = some c ∧ ¬ EndsNumber c) ∧
      (r.val < s.length → (∃ c, s.val[r.val]? = some c ∧ EndsNumber c) ∧
        ∀ k, r.val < k → k < s.length → ∃ c, s.val[k]? = some c ∧ ¬ EndsNumber c) ⦄ := by
  unfold parse_size_in_loop0
  apply loop.spec_decr_nat (fun (q : Std.Usize × Std.Usize) => q.2.val)
    (fun (q : Std.Usize × Std.Usize) => q.2.val ≤ s.length ∧
      (q.1.val = s.length → ∀ k, q.2.val ≤ k → k < s.length → ∃ c, s.val[k]? = some c ∧ ¬ EndsNumber c) ∧
      (q.1.val < s.length → (∃ c, s.val[q.1.val]? = some c ∧ EndsNumber c) ∧
        ∀ k, q.1.val < k → k < s.length → ∃ c, s.val[k]? = some c ∧ ¬ EndsNumber c) ∧
      q.1.val ≤ s.length)
    (fun (r : Std.Usize) =>
      r.val ≤ s.length ∧
      (r.val = s.length → ∀ k, k < s.length → ∃ c, s.val[k]? = some c ∧ ¬ EndsNumber c) ∧
      (r.val < s.length → (∃ c, s.val[r.val]? = some c ∧ EndsNumber c) ∧
        ∀ k, r.val < k → k < s.length → ∃ c, s.val[k]? = some c ∧ ¬ EndsNumber c))
  · rintro ⟨sep1, i1⟩ ⟨h1, h2, h3, h4⟩
    simp only at h1 h2 h3 h4 ⊢
    unfold parse_size_in_loop0.body
    split
    · rename_i pos
      dsimp only
      split
      · rename_i atend
        step as ⟨i2, hi2⟩
        step as ⟨i3, hi3⟩
        have hq : s.val[i2.val]? = some i3 := by
          rw [hi3]; exact List.getElem?_eq_getElem (by scalar_tac)
        step as ⟨b, hb⟩
        have hall : ∀ k, i2.val + 1 ≤ k → k < s.length → ∃ c, s.val[k]? = some c ∧ ¬ EndsNumber c :=
          fun k hk1 hk2 => h2 (by scalar_tac) k (by scalar_tac) hk2
        split
        · rename_i isd
          simp only [WP.spec_ok]
          exact ⟨by scalar_tac, fun hh => by scalar_tac,
            fun _ => ⟨⟨i3, hq, Or.inl (hb.mp isd)⟩, fun k hk1 hk2 => hall k (by scalar_tac) hk2⟩,
            by scalar_tac, by scalar_tac⟩
        · rename_i notd
          split
          · rename_i dot
            simp only [WP.spec_ok]
            exact ⟨by scalar_tac, fun hh => by scalar_tac,
              fun _ => ⟨⟨i3, hq, Or.inr (Or.inl (by scalar_tac))⟩, fun k hk1 hk2 => hall k (by scalar_tac) hk2⟩,
              by scalar_tac, by scalar_tac⟩
          · rename_i notdot
            split
            · rename_i sp
              simp only [WP.spec_ok]
              exact ⟨by scalar_tac, fun hh => by scalar_tac,
                fun _ => ⟨⟨i3, hq, Or.inr (Or.inr (by scalar_tac))⟩, fun k hk1 hk2 => hall k (by scalar_tac) hk2⟩,
                by scalar_tac, by scalar_tac⟩
            · rename_i notsp
              simp only [WP.spec_ok]
              have hne : ¬ EndsNumber i3 := by
                unfold EndsNumber
                intro hh
                rcases hh with hh | hh | hh
                · exact notd (hb.mpr hh)
                · exact notdot (by scalar_tac)
                · exact notsp (by scalar_tac)
              refine ⟨by scalar_tac, fun hh k hk1 hk2 => ?_, fun hh => h3 hh, by scalar_tac, by scalar_tac⟩
              by_cases hk : k = i2.val
              · subst hk; exact ⟨i3, hq, hne⟩
              · exact h2 hh k (by scalar_tac) hk2
      · rename_i notend
        simp only [WP.spec_ok]
        exact ⟨h4, fun hh => absurd hh (by scalar_tac), h3⟩
    · rename_i nopos
      simp only [WP.spec_ok]
      have : i1.val = 0 := by scalar_tac
      refine ⟨h4, fun hh k hk2 => h2 hh k (by scalar_tac) hk2, h3⟩
  · exact h

theorem decimal_loop_digits (s : Slice Std.U8) (i0 : Std.Usize)
    (h : i0.val ≤ s.length ∧ s.length - i0.val ≤ 19 ∧
      ∀ k, i0.val ≤ k → k < s.length → ∃ c, s.val[k]? = some c ∧ IsDigit c) :
    decimal_loop s i0 0#u64 0#i64 0#usize false ⦃ r =>
      r.1.val = s.length ∧ r.2.1.val = NumberOf (Seg s.val i0.val s.length) ∧
      r.2.2.1.val = 0 ∧ r.2.2.2.val = s.length - i0.val ⦄ := by
  unfold decimal_loop
  apply loop.spec_decr_nat (fun (q : Std.Usize × Std.U64 × Std.I64 × Std.Usize × Bool) => s.length - q.1.val)
    (fun (q : Std.Usize × Std.U64 × Std.I64 × Std.Usize × Bool) => i0.val ≤ q.1.val ∧ q.1.val ≤ s.length ∧
      q.2.1.val = NumberOf (Seg s.val i0.val q.1.val) ∧ q.2.1.val < 10 ^ (q.1.val - i0.val) ∧
      q.2.2.1.val = 0 ∧ q.2.2.2.1.val = q.1.val - i0.val ∧ q.2.2.2.2 = false)
    (fun (r : Std.Usize × Std.U64 × Std.I64 × Std.Usize) =>
      r.1.val = s.length ∧ r.2.1.val = NumberOf (Seg s.val i0.val s.length) ∧
      r.2.2.1.val = 0 ∧ r.2.2.2.val = s.length - i0.val)
  · rintro ⟨i1, m1, e1, d1, f1⟩ ⟨h1, h2, h3, h4, h5, h6, h7⟩
    simp only at h1 h2 h3 h4 h5 h6 h7 ⊢
    subst h7
    unfold decimal_loop.body
    dsimp only
    split
    · rename_i lt
      step as ⟨c, hc⟩
      have hcq : s.val[i1.val]? = some c := by
        rw [hc]; exact List.getElem?_eq_getElem (by scalar_tac)
      obtain ⟨c', hc', hd⟩ := h.2.2 i1.val h1 (by scalar_tac)
      rw [hcq] at hc'
      cases hc'
      step as ⟨b, hb⟩
      have hb' : b = true := by
        rcases Bool.eq_false_or_eq_true b with h | h
        · exact h
        · exact absurd (hb.mpr ⟨hd.1, hd.2⟩) (by simp [h])
      subst hb'
      have hc46 : ¬ c = 46#u8 := by
        intro e; have := hd.1; rw [e] at this; simp at this
      have hm17 : m1.val < 10 ^ 18 := by
        have : i1.val - i0.val ≤ 18 := by scalar_tac
        exact lt_of_lt_of_le h4 (Nat.pow_le_pow_right (by norm_num) this)
      have hlt : m1 < 1000000000000000000#u64 := by scalar_tac
      simp only [↓reduceIte, hc46, Bool.false_eq_true, hlt]
      step as ⟨d2, hd2⟩
      step as ⟨i5, hi5⟩
      step as ⟨i6, hi6⟩
      step as ⟨i7, hi7⟩
      step as ⟨m2, hm2⟩
      step as ⟨i3, hi3⟩
      have hi7v : i7.val = c.val - 48 := by
        rw [hi7]; simp [UScalar.cast_val_eq]
        have := i6.hBounds
        simp only [UScalarTy.numBits] at this ⊢
        rw [Nat.mod_eq_of_lt (by omega)]; omega
      have hseg := seg_snoc s.val i0.val i1.val c h1 hcq
      have hnum : m2.val = NumberOf (Seg s.val i0.val i3.val) := by
        rw [hi3, hseg, number_of_snoc, hm2, hi5, hi7v, h3]
      refine ⟨by scalar_tac, by scalar_tac, hnum, ?_, h5, by scalar_tac, by scalar_tac⟩
      have : i3.val - i0.val = (i1.val - i0.val) + 1 := by scalar_tac
      rw [this, pow_succ]
      have hcd : c.val ≤ 57 := hd.2
      scalar_tac
    · rename_i nlt
      simp only [WP.spec_ok]
      have : i1.val = s.length := by scalar_tac
      refine ⟨this, by rw [h3, this], h5, by scalar_tac⟩
  · exact ⟨le_refl _, h.1, by simp [seg_nil, number_of_nil], by simp, by simp, by simp, rfl⟩

theorem digits_of_append (pre d : List Std.U8) (hd : Digits d) :
    ∀ k, pre.length ≤ k → k < (pre ++ d).length → ∃ c, (pre ++ d)[k]? = some c ∧ IsDigit c := by
  intro k hk1 hk2
  have hk3 : k - pre.length < d.length := by simp at hk2; omega
  refine ⟨d[k - pre.length], ?_, hd.2 _ (List.getElem_mem hk3)⟩
  rw [List.getElem?_append_right hk1]
  exact List.getElem?_eq_getElem hk3

theorem seg_after_prefix (pre d : List Std.U8) : Seg (pre ++ d) pre.length (pre ++ d).length = d := by
  simp [Seg]

theorem decimal_whole (s : Slice Std.U8) (neg : Bool) (d : List Std.U8) (hd : Digits d) (h19 : d.length ≤ 19)
    (hs : s.val = (if neg then [45#u8] else []) ++ d) :
    decimal s ⦃ r => ∃ m exp, r = some (neg, m, exp) ∧ m.val = NumberOf d ∧ exp.val = 0 ⦄ := by
  have hdl : 0 < d.length := List.length_pos_iff.mpr hd.1
  unfold decimal
  cases neg
  · simp only [Bool.false_eq_true, ↓reduceIte, List.nil_append] at hs
    have hlen : s.length = d.length := by simp [Slice.length, hs]
    have hdig := digits_of_append [] d hd
    rw [← hs] at hdig
    simp only [List.length_nil] at hdig
    have hs0 : ∃ c, s.val[0]? = some c ∧ IsDigit c := hdig 0 (le_refl _) (by simp [Slice.length] at hlen ⊢; omega)
    obtain ⟨c0, hc0, hdc0⟩ := hs0
    simp only [show (0#usize < s.len) = True by simp [Slice.len]; scalar_tac, ↓reduceIte]
    step as ⟨i2, hi2⟩
    have hi2' : i2 = c0 := by
      have : s.val[0]? = some i2 := by rw [hi2]; exact List.getElem?_eq_getElem (by scalar_tac)
      rw [hc0] at this; exact (Option.some.inj this).symm
    have h43 : ¬ i2 = 43#u8 := by rw [hi2']; intro e; have := hdc0.1; rw [e] at this; simp at this
    have h45 : ¬ i2 = 45#u8 := by rw [hi2']; intro e; have := hdc0.1; rw [e] at this; simp at this
    simp only [h43, h45, ↓reduceIte]
    step with decimal_loop_digits s 0#usize (by
        refine ⟨by scalar_tac, by scalar_tac, fun k hk1 hk2 => hdig k hk1 hk2⟩) as ⟨i4, m, ex, dg, f1, f2, f3, f4⟩
    have hseg : Seg s.val 0 s.length = d := by
      show Seg s.val 0 s.val.length = d
      rw [hs]; simpa using seg_after_prefix [] d
    have hdg : ¬ dg = 0#usize := by scalar_tac
    have hnl : ¬ i4 < s.len := by scalar_tac
    have hne : ¬ (i4 != s.len) = true := by simp; scalar_tac
    simp only [hdg, hnl, hne, Bool.false_eq_true, ↓reduceIte, WP.spec_ok]
    exact ⟨m, ex, rfl, by rw [f2, hseg], by scalar_tac⟩
  · simp only [ite_true] at hs
    have hlen : s.length = 1 + d.length := by simp [Slice.length, hs]; omega
    have hdig := digits_of_append [45#u8] d hd
    rw [← hs] at hdig
    simp only [List.length_singleton] at hdig
    have hs0 : s.val[0]? = some 45#u8 := by rw [hs]; simp
    simp only [show (0#usize < s.len) = True by simp [Slice.len]; scalar_tac, ↓reduceIte]
    step as ⟨i2, hi2⟩
    have hi2' : i2 = 45#u8 := by
      have : s.val[0]? = some i2 := by rw [hi2]; exact List.getElem?_eq_getElem (by scalar_tac)
      rw [hs0] at this; exact (Option.some.inj this).symm
    simp only [hi2', show ¬ (45#u8 = 43#u8) by decide, ↓reduceIte]
    step as ⟨i3, hi3⟩
    step with decimal_loop_digits s i3 (by
        refine ⟨by scalar_tac, by scalar_tac, fun k hk1 hk2 => hdig k (by scalar_tac) hk2⟩) as ⟨i4, m, ex, dg, f1, f2, f3, f4⟩
    have hseg : Seg s.val 1 s.length = d := by
      show Seg s.val 1 s.val.length = d
      rw [hs]; simpa using seg_after_prefix [45#u8] d
    have hdg : ¬ dg = 0#usize := by scalar_tac
    have hnl : ¬ i4 < s.len := by scalar_tac
    have hne : ¬ (i4 != s.len) = true := by simp; scalar_tac
    have hi3v : i3.val = 1 := by scalar_tac
    simp only [hdg, hnl, hne, Bool.false_eq_true, ↓reduceIte, WP.spec_ok]
    exact ⟨m, ex, by simp, by rw [f2, hi3v, hseg], by scalar_tac⟩

/-- No byte of a unit of the table ends a number: it is not a digit, a dot or a space. -/
theorem unit_does_not_end_a_number (u : List Std.U8) (shift : Nat) (h : UnitShiftIs u shift) :
    ∀ c ∈ u, ¬ EndsNumber c := by
  have key : ∀ c : Std.U8, 98 ≤ Lower c → ¬ EndsNumber c := by
    intro c hc
    unfold Lower at hc; unfold EndsNumber
    split_ifs at hc <;> omega
  rcases h with ⟨he, _⟩ | ⟨c, hc, hl, _⟩ | ⟨c, hc, hl⟩ | ⟨c, d, hc, hl, hd⟩ | ⟨c, d, e, hc, hl, hd, he⟩
  · subst he; simp
  · subst hc; simp only [List.mem_singleton, forall_eq]; exact key c (by omega)
  · subst hc; simp only [List.mem_singleton, forall_eq]
    exact key c (by simp only [LetterShift] at hl; omega)
  · subst hc; simp only [List.mem_cons, List.not_mem_nil, or_false, forall_eq_or_imp, forall_eq]
    exact ⟨key c (by simp only [LetterShift] at hl; omega), key d (by omega)⟩
  · subst hc; simp only [List.mem_cons, List.not_mem_nil, or_false, forall_eq_or_imp, forall_eq]
    exact ⟨key c (by simp only [LetterShift] at hl; omega), key d (by omega), key e (by omega)⟩


/-- The loop that scales by the power of ten does nothing for an exponent of 0. -/
theorem scale_zero (exp : Std.I64) (v : Std.U128) : parse_size_in_loop1 exp v 0#i64 ⦃ r => r = v ⦄ := by
  unfold parse_size_in_loop1
  apply loop.spec_decr_nat (fun (q : Std.U128 × Std.I64) => q.2.val.toNat)
    (fun (q : Std.U128 × Std.I64) => q.1 = v ∧ q.2.val = 0) (fun (r : Std.U128) => r = v)
  · rintro ⟨v1, k1⟩ ⟨h1, h2⟩
    simp only at h1 h2 ⊢
    unfold parse_size_in_loop1.body
    have : ¬ k1 > 0#i64 := by scalar_tac
    simp only [this, ↓reduceIte, WP.spec_ok]
    exact h1
  · exact ⟨rfl, rfl⟩

/-- The powers of two of a unit are at most 50. -/
theorem unit_shift_le (u : List Std.U8) (shift : Nat) (h : UnitShiftIs u shift) : shift ≤ 50 := by
  rcases h with ⟨_, hs⟩ | ⟨c, _, _, hs⟩ | ⟨c, _, hl⟩ | ⟨c, d, _, hl, _⟩ | ⟨c, d, e, _, hl, _, _⟩ <;>
    first | omega | (simp only [LetterShift] at hl; omega)

/-- The tens of the power of two of a unit: it is a multiple of 10. -/
theorem unit_shift_tens (u : List Std.U8) (shift : Nat) (h : UnitShiftIs u shift) : shift % 10 = 0 := by
  rcases h with ⟨_, hs⟩ | ⟨c, _, _, hs⟩ | ⟨c, _, hl⟩ | ⟨c, d, _, hl, _⟩ | ⟨c, d, e, _, hl, _, _⟩ <;>
    first | omega | (simp only [LetterShift] at hl; omega)

/-- One reader for both bases: a text of the shape `[-]digits unit` is the number times `F`, the
size of the unit, which is 2 to the power of the unit's shift for the powers of 1024 and 1000 to the
power of its tens for the powers of 1000. -/
theorem parse_size_in_whole (s : Slice Std.U8) (si : Bool) (neg : Bool) (d u : List Std.U8) (shift : Nat)
    (F : Nat) (hF : F = if si then 1000 ^ (shift / 10) else 2 ^ shift)
    (hs : s.val = (if neg then [45#u8] else []) ++ d ++ u)
    (hd : Digits d) (h19 : d.length ≤ 19) (hu : UnitShiftIs u shift) :
    parse_size_in s si ⦃ r =>
      (neg = true → NumberOf d ≠ 0 → r = core.result.Result.Err SizeError.Invalid) ∧
      ((neg = false ∨ NumberOf d = 0) →
        (NumberOf d * F < 2 ^ 63 - 1 →
          ∃ n, r = core.result.Result.Ok n ∧ n.val = ((NumberOf d * F : Nat) : Int)) ∧
        (2 ^ 63 - 1 ≤ NumberOf d * F → r = core.result.Result.Err SizeError.Invalid)) ⦄ := by
  have hdl : 0 < d.length := List.length_pos_iff.mpr hd.1
  have hno := unit_does_not_end_a_number u shift hu
  set pre : List Std.U8 := if neg then [45#u8] else [] with hpre
  have hprel : pre.length ≤ 1 := by rw [hpre]; split <;> simp
  have hlen : s.length = pre.length + d.length + u.length := by simp [Slice.length, hs]; omega
  have hsd : ∀ k, pre.length ≤ k → k < pre.length + d.length → ∃ c, s.val[k]? = some c ∧ IsDigit c := by
    intro k hk1 hk2
    have := digits_of_append pre d hd k hk1 (by simp; omega)
    obtain ⟨c, hc, hdc⟩ := this
    refine ⟨c, ?_, hdc⟩
    rw [hs, List.getElem?_append_left (by simp; omega)]
    exact hc
  have hsu : ∀ k, pre.length + d.length ≤ k → k < s.length → ∃ c, s.val[k]? = some c ∧ ¬ EndsNumber c := by
    intro k hk1 hk2
    have hk3 : k - (pre.length + d.length) < u.length := by omega
    refine ⟨u[k - (pre.length + d.length)], ?_, hno _ (List.getElem_mem hk3)⟩
    rw [hs, List.getElem?_append_right (by simp only [List.length_append]; omega), List.length_append]
    exact List.getElem?_eq_getElem hk3
  unfold parse_size_in
  step with sep_loop_exact s s.len s.len (by
      refine ⟨by scalar_tac, fun _ k hk1 hk2 => ?_, fun hh => absurd hh (by scalar_tac), by scalar_tac⟩
      exact absurd hk2 (by scalar_tac)) as ⟨sep1, hs1, hs2, hs3⟩
  have hL : sep1.val = pre.length + d.length - 1 := by
    have hLd := hsd (pre.length + d.length - 1) (by omega) (by omega)
    obtain ⟨cL, hcL, hdL⟩ := hLd
    have hEL : EndsNumber cL := Or.inl hdL
    by_cases hlt : sep1.val < s.length
    · obtain ⟨⟨c1, hc1, he1⟩, hall⟩ := hs3 hlt
      by_contra hne
      rcases Nat.lt_or_gt_of_ne hne with lt | gt
      · obtain ⟨c2, hc2, hn2⟩ := hall (pre.length + d.length - 1) lt (by omega)
        rw [hcL] at hc2; cases hc2; exact hn2 hEL
      · obtain ⟨c2, hc2, hn2⟩ := hsu sep1.val (by omega) hlt
        rw [hc1] at hc2; cases hc2; exact hn2 he1
    · have hlen' : sep1.val = s.length := by scalar_tac
      obtain ⟨c2, hc2, hn2⟩ := hs2 hlen' (pre.length + d.length - 1) (by omega)
      rw [hcL] at hc2; cases hc2; exact absurd hEL hn2
  have hsl : ¬ sep1 = s.len := by scalar_tac
  simp only [hsl, ↓reduceIte]
  step as ⟨i2, hi2⟩
  have hL1 : pre.length + d.length - 1 < s.length := by omega
  have hdL := hsd (pre.length + d.length - 1) (by omega) (by omega)
  obtain ⟨cL, hcL, hdcL⟩ := hdL
  have hi2' : i2 = cL := by
    have : s.val[sep1.val]? = some i2 := by rw [hi2]; exact List.getElem?_eq_getElem (by scalar_tac)
    rw [hL, hcL] at this; exact (Option.some.inj this).symm
  have h32 : ¬ i2 = 32#u8 := by
    rw [hi2']; intro e; have := hdcL.1; rw [e] at this; simp at this
  simp only [h32, ↓reduceIte]
  step as ⟨i3, hi3⟩
  step as ⟨s1, hs1v⟩
  have hi3v : i3.val = pre.length + d.length := by scalar_tac
  have hs1' : s1.val = pre ++ d := by
    rw [hs1v]; simp only [List.slice, hs, hi3v, List.drop_zero, Nat.sub_zero]
    exact List.take_left' (by simp)
  step with decimal_whole s1 neg d hd h19 (by rw [hs1']) as ⟨o, m, ex, ho, hm, hex⟩
  subst ho
  dsimp only
  by_cases hz : neg = true ∧ ¬ m = 0#u64
  · obtain ⟨hneg, hm0⟩ := hz
    subst hneg
    have hbz : (m != 0#u64) = true := by simp [hm0]
    show WP.spec (Std.bind _ _) _
    simp only [← bind_tc_eq, bind_tc_ok, hbz, ↓reduceIte]
    refine (WP.spec_ok _).mpr ?_
    refine ⟨fun _ _ => rfl, fun h => ?_⟩
    exfalso
    rcases h with h | h
    · simp at h
    · apply hm0; exact UScalar.eq_of_val_eq (by rw [hm, h]; rfl)
  · have hbz' : (if neg = true then ok (m != 0#u64) else ok false : Result Bool) = ok false := by
      by_cases hn : neg = true
      · have : m = 0#u64 := by by_contra h; exact hz ⟨hn, h⟩
        simp [hn, this]
      · simp [hn]
    show WP.spec (Std.bind _ _) _
    rw [hbz']
    simp only [← bind_tc_eq, bind_tc_ok, Bool.false_eq_true, ↓reduceIte]
    step as ⟨s2, hs2v⟩
    have hs2' : s2.val = u := by
      rw [hs2v, hi3v, hs]
      exact List.drop_left' (by simp)
    have hsh := unit_shift_le u shift hu
    step with unit_shift_is s2 shift (by rw [hs2']; exact hu) as ⟨o1, n, ho1, hn⟩
    subst ho1
    simp only []
    obtain ⟨base, hbase1, hbase2⟩ : ∃ base : Std.U128,
        (if si then ok 1000#u128 else ok 1024#u128 : Result Std.U128) = ok base ∧
        base.val = (if si then 1000 else 1024) := by
      cases si <;> exact ⟨_, rfl, rfl⟩
    rw [hbase1]
    simp only [bind_tc_ok]
    step as ⟨i3', hi3'⟩
    have hi3v' : i3'.val = m.val := by
      rw [hi3']; simp only [UScalar.cast_val_eq, UScalarTy.numBits]
      have := m.hBounds
      simp only [UScalarTy.numBits] at this
      exact Nat.mod_eq_of_lt (by omega)
    have hbb : base.val ≤ 1024 := by rw [hbase2]; split <;> omega
    have hn50 : n.val ≤ 50 := by rw [hn]; exact hsh
    step with unit_factor_spec n base hn50 hbb as ⟨fac, hfac, hfacb⟩
    have hbF : base.val ^ (shift / 10) = F := by
      rw [hF, hbase2]
      split
      · rfl
      · have h10 := unit_shift_tens u shift hu
        have : shift = 10 * (shift / 10) := by omega
        calc 1024 ^ (shift / 10) = (2 ^ 10) ^ (shift / 10) := by norm_num
          _ = 2 ^ (10 * (shift / 10)) := (Nat.pow_mul 2 10 (shift / 10)).symm
          _ = 2 ^ shift := by rw [← this]
    have hmb := m.hBounds
    simp only [UScalarTy.numBits] at hmb
    have hprod : i3'.val * fac.val ≤ 2 ^ 64 * 2 ^ 50 := by
      rw [hi3v']
      exact Nat.mul_le_mul (by omega) hfacb
    have hs128 : U128.size = 2 ^ 128 := by rw [U128.size]; simp [U128.numBits]
    step as ⟨v, hv⟩
    have hvv : v.val = NumberOf d * F := by
      rw [hv, hi3v', hm, hfac, hn, hbF]
    have hex0 : ex = 0#i64 := IScalar.eq_of_val_eq (by rw [hex]; rfl)
    subst hex0
    have hnl : ¬ (0#i64 < 0#i64) := by scalar_tac
    simp only [hnl, ↓reduceIte, bind_tc_ok]
    step with scale_zero 0#i64 v as ⟨v1, hv1⟩
    subst hv1
    step as ⟨imax, himax⟩
    have himaxv : imax.val = 2 ^ 63 - 1 := by rw [himax]; exact hcast_max_u128
    split
    · rename_i big
      refine (WP.spec_ok _).mpr ?_
      refine ⟨fun _ _ => rfl, fun _ => ⟨fun lt => ?_, fun _ => rfl⟩⟩
      exfalso
      rw [ge_iff_le, UScalar.le_equiv] at big
      omega
    · rename_i small
      step as ⟨i6, hi6⟩
      rw [ge_iff_le, UScalar.le_equiv, not_le] at small
      have hlt : v1.val < 2 ^ 63 - 1 := by omega
      refine ⟨fun hneg hne => ?_, fun _ => ⟨fun _ => ⟨i6, rfl, ?_⟩, fun ge => ?_⟩⟩
      · exfalso
        have : m = 0#u64 := by by_contra h; exact hz ⟨hneg, h⟩
        apply hne; rw [← hm, this]; rfl
      · rw [hi6, hcast_u128_i64 v1 (by omega), hvv]
      · exfalso; omega

/-- A text `[-]digits unit` whose unit is not one of the table (and has no digit, dot or space) is
refused: `Invalid` when the number is negative and not 0, else `Suffix` at the place the unit starts. -/
theorem parse_size_in_bad_unit (s : Slice Std.U8) (si : Bool) (neg : Bool) (d u : List Std.U8)
    (hs : s.val = (if neg then [45#u8] else []) ++ d ++ u)
    (hd : Digits d) (h19 : d.length ≤ 19) (hno : ∀ c ∈ u, ¬ EndsNumber c)
    (hu : ∀ shift, ¬ UnitShiftIs u shift) :
    parse_size_in s si ⦃ r =>
      (neg = true → NumberOf d ≠ 0 → r = core.result.Result.Err SizeError.Invalid) ∧
      ((neg = false ∨ NumberOf d = 0) →
        ∃ k : Std.Usize, k.val = (if neg then 1 else 0) + d.length ∧
          r = core.result.Result.Err (SizeError.Suffix k)) ⦄ := by
  have hdl : 0 < d.length := List.length_pos_iff.mpr hd.1
  set pre : List Std.U8 := if neg then [45#u8] else [] with hpre
  have hprel : pre.length ≤ 1 := by rw [hpre]; split <;> simp
  have hlen : s.length = pre.length + d.length + u.length := by simp [Slice.length, hs]; omega
  have hsd : ∀ k, pre.length ≤ k → k < pre.length + d.length → ∃ c, s.val[k]? = some c ∧ IsDigit c := by
    intro k hk1 hk2
    have := digits_of_append pre d hd k hk1 (by simp; omega)
    obtain ⟨c, hc, hdc⟩ := this
    refine ⟨c, ?_, hdc⟩
    rw [hs, List.getElem?_append_left (by simp; omega)]
    exact hc
  have hsu : ∀ k, pre.length + d.length ≤ k → k < s.length → ∃ c, s.val[k]? = some c ∧ ¬ EndsNumber c := by
    intro k hk1 hk2
    have hk3 : k - (pre.length + d.length) < u.length := by omega
    refine ⟨u[k - (pre.length + d.length)], ?_, hno _ (List.getElem_mem hk3)⟩
    rw [hs, List.getElem?_append_right (by simp only [List.length_append]; omega), List.length_append]
    exact List.getElem?_eq_getElem hk3
  unfold parse_size_in
  step with sep_loop_exact s s.len s.len (by
      refine ⟨by scalar_tac, fun _ k hk1 hk2 => ?_, fun hh => absurd hh (by scalar_tac), by scalar_tac⟩
      exact absurd hk2 (by scalar_tac)) as ⟨sep1, hs1, hs2, hs3⟩
  have hL : sep1.val = pre.length + d.length - 1 := by
    have hLd := hsd (pre.length + d.length - 1) (by omega) (by omega)
    obtain ⟨cL, hcL, hdL⟩ := hLd
    have hEL : EndsNumber cL := Or.inl hdL
    by_cases hlt : sep1.val < s.length
    · obtain ⟨⟨c1, hc1, he1⟩, hall⟩ := hs3 hlt
      by_contra hne
      rcases Nat.lt_or_gt_of_ne hne with lt | gt
      · obtain ⟨c2, hc2, hn2⟩ := hall (pre.length + d.length - 1) lt (by omega)
        rw [hcL] at hc2; cases hc2; exact hn2 hEL
      · obtain ⟨c2, hc2, hn2⟩ := hsu sep1.val (by omega) hlt
        rw [hc1] at hc2; cases hc2; exact hn2 he1
    · have hlen' : sep1.val = s.length := by scalar_tac
      obtain ⟨c2, hc2, hn2⟩ := hs2 hlen' (pre.length + d.length - 1) (by omega)
      rw [hcL] at hc2; cases hc2; exact absurd hEL hn2
  have hsl : ¬ sep1 = s.len := by scalar_tac
  simp only [hsl, ↓reduceIte]
  step as ⟨i2, hi2⟩
  have hL1 : pre.length + d.length - 1 < s.length := by omega
  have hdL := hsd (pre.length + d.length - 1) (by omega) (by omega)
  obtain ⟨cL, hcL, hdcL⟩ := hdL
  have hi2' : i2 = cL := by
    have : s.val[sep1.val]? = some i2 := by rw [hi2]; exact List.getElem?_eq_getElem (by scalar_tac)
    rw [hL, hcL] at this; exact (Option.some.inj this).symm
  have h32 : ¬ i2 = 32#u8 := by
    rw [hi2']; intro e; have := hdcL.1; rw [e] at this; simp at this
  simp only [h32, ↓reduceIte]
  step as ⟨i3, hi3⟩
  step as ⟨s1, hs1v⟩
  have hi3v : i3.val = pre.length + d.length := by scalar_tac
  have hs1' : s1.val = pre ++ d := by
    rw [hs1v]; simp only [List.slice, hs, hi3v, List.drop_zero, Nat.sub_zero]
    exact List.take_left' (by simp)
  step with decimal_whole s1 neg d hd h19 (by rw [hs1']) as ⟨o, m, ex, ho, hm, hex⟩
  subst ho
  dsimp only
  by_cases hz : neg = true ∧ ¬ m = 0#u64
  · obtain ⟨hneg, hm0⟩ := hz
    subst hneg
    have hbz : (m != 0#u64) = true := by simp [hm0]
    show WP.spec (Std.bind _ _) _
    simp only [← bind_tc_eq, bind_tc_ok, hbz, ↓reduceIte]
    refine (WP.spec_ok _).mpr ?_
    refine ⟨fun _ _ => rfl, fun h => ?_⟩
    exfalso
    rcases h with h | h
    · simp at h
    · apply hm0; exact UScalar.eq_of_val_eq (by rw [hm, h]; rfl)
  · have hbz' : (if neg = true then ok (m != 0#u64) else ok false : Result Bool) = ok false := by
      by_cases hn : neg = true
      · have : m = 0#u64 := by by_contra h; exact hz ⟨hn, h⟩
        simp [hn, this]
      · simp [hn]
    show WP.spec (Std.bind _ _) _
    rw [hbz']
    simp only [← bind_tc_eq, bind_tc_ok, Bool.false_eq_true, ↓reduceIte]
    step as ⟨s2, hs2v⟩
    have hs2' : s2.val = u := by
      rw [hs2v, hi3v, hs]
      exact List.drop_left' (by simp)
    step with unit_shift_refuses s2 (by rw [hs2']; exact hu) as ⟨o1, ho1⟩
    subst ho1
    simp only []
    refine (WP.spec_ok _).mpr ⟨fun hneg hne => ?_, fun _ => ⟨i3, ?_, rfl⟩⟩
    · exfalso
      have : m = 0#u64 := by by_contra h; exact hz ⟨hneg, h⟩
      apply hne; rw [← hm, this]; rfl
    · rw [hi3v]; simp only [hpre]; split <;> simp

/-- A text with no byte that ends a number finds no end for it: the answer is `Invalid`. -/
theorem parse_size_in_no_number (s : Slice Std.U8) (si : Bool) (h : ∀ c ∈ s.val, ¬ EndsNumber c) :
    parse_size_in s si ⦃ r => r = core.result.Result.Err SizeError.Invalid ⦄ := by
  unfold parse_size_in
  step with sep_loop_exact s s.len s.len (by
      refine ⟨by scalar_tac, fun _ k hk1 hk2 => ?_, fun hh => absurd hh (by scalar_tac), by scalar_tac⟩
      exact absurd hk2 (by scalar_tac)) as ⟨sep1, hs1, hs2, hs3⟩
  have hsl : sep1 = s.len := by
    by_contra hne
    have hlt : sep1.val < s.length := by scalar_tac
    obtain ⟨⟨c, hc, he⟩, _⟩ := hs3 hlt
    exact h c (List.mem_of_getElem? hc) he
  simp only [hsl, ↓reduceIte, WP.spec_ok]

end LimitCore
