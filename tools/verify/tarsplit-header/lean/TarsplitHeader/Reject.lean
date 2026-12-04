-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of `DecimalRefusesWhatIsNotDigits`,
-- `NumberRefusesWhatIsNotOctal` and `NumberReadsSpacePaddedOctal` (Spec.lean): `decimal` and
-- `number` of crates/tarsplit-header refuse a byte that is no digit, and `number` drops the spaces
-- around the digits and no other byte.
--
-- Why it is needed: the sizes of the entries of a layer come from these two functions, read from
-- an archive that is not trusted; a reader that took a letter for a digit, or dropped the test,
-- would still never panic, so the claims that say only that it returns do not see it.
--
-- The argument follows the Rust, loop by loop: the loops that read the digits note in a flag that
-- a byte is no digit (`decimal_loop_invalid`, `octal_loop2_invalid`: the flag is set exactly
-- when there is one); `octal_trimmed` finds in `octal` the spaces that are dropped (the loops
-- before and after the digits stop at the first and the last byte that is no space) and what
-- is left is read; `number_of_low` says a field without the marker bit is read by `octal` of what
-- `cstr` returns, and the claims are read off it.
--
-- Read before this file: Number.lean and Cstr.lean, and the statements in Spec.lean.
--
-- Notation: as in Cstr.lean and Number.lean.  `sp ++ m ++ sp'` is the list `sp`, then `m`, then
-- `sp'`; `x ∈ l` is "`x` is an element of `l`"; `l.head?` and `l.getLast?` are the first and the
-- last element of `l`, if there is one.
import TarsplitHeader.Emit

open Aeneas Aeneas.Std Result velarx_tarsplit_header

namespace TarsplitHeader

/-- The loop of `decimal` sets its flag `invalid` exactly when it was set or a byte is no digit. -/
theorem decimal_loop_invalid (s : Slice Std.U8) (invalid0 : Bool) :
    decimal_loop ⟨s, 0⟩ 0#u64 invalid0 false ⦃ r =>
      (r.2.1 = true ↔ invalid0 = true ∨ ∃ b ∈ s.val, ¬(48 ≤ b.val ∧ b.val ≤ 57)) ⦄ := by
  unfold decimal_loop
  apply loop.spec_decr_nat (fun p => s.length - p.1.i)
    (fun p => p.1.slice = s ∧ p.1.i ≤ s.length ∧
      (p.2.2.1 = true ↔ invalid0 = true ∨ ∃ b ∈ s.val.take p.1.i, ¬(48 ≤ b.val ∧ b.val ≤ 57)))
  · rintro ⟨it, value, invalid, overflow⟩ ⟨hs, hi, hflag⟩
    simp only at hs hi hflag ⊢
    unfold decimal_loop.body
    simp only [core.slice.iter.IteratorSliceIter.next, Slice.len]
    split
    · simp only [Std.bind_ok]
      rename_i inside
      step*
      simp only [lift, Std.bind_ok]
      have top : core.num.U64.MAX.val = 2 ^ 64 - 1 := by decide
      step*
      all_goals
        subst hs
        have hlt : it.i < it.slice.val.length := by scalar_tac
        refine ⟨rfl, by scalar_tac, ?_, by scalar_tac⟩
        have key : (∃ b ∈ List.take (it.i + 1) it.slice.val, ¬(48 ≤ b.val ∧ b.val ≤ 57)) ↔
            (∃ b ∈ List.take it.i it.slice.val, ¬(48 ≤ b.val ∧ b.val ≤ 57)) ∨
              ¬(48 ≤ it.slice[it.i].val ∧ it.slice[it.i].val ≤ 57) := by
          rw [List.take_add_one, List.getElem?_eq_getElem hlt]
          simp only [Option.toList_some, List.mem_append, List.mem_singleton]
          constructor
          · rintro ⟨b, hb | rfl, bad⟩
            · exact Or.inl ⟨b, hb, bad⟩
            · exact Or.inr bad
          · rintro (⟨b, hb, bad⟩ | bad)
            · exact ⟨b, Or.inl hb, bad⟩
            · exact ⟨_, Or.inr rfl, bad⟩
        rw [key, Bool.or_eq_true, hflag, b1_post]
        simp only [decide_not, Bool.not_eq_true', decide_eq_false_iff_not, decide_eq_true_eq,
          or_assoc]
        exact Iff.rfl
    · simp
      subst hs
      have : it.slice.val.length ≤ it.i := by scalar_tac
      rw [List.take_of_length_le this] at hflag
      simpa using hflag
  · simp

/-- `decimal` refuses no digit at all and any byte that is no digit. -/
theorem decimal_refuses (s : Slice Std.U8)
    (bad : s.val = [] ∨ ∃ b ∈ s.val, ¬(48 ≤ b.val ∧ b.val ≤ 57)) :
    decimal s ⦃ r => r = core.result.Result.Err NumError.Invalid ⦄ := by
  unfold decimal
  step as ⟨ empty, hempty ⟩
  step as ⟨ iter, hiter, hfirst ⟩
  obtain rfl : iter = ⟨s, 0⟩ := by cases iter; simp_all
  step with decimal_loop_invalid s empty as ⟨ value, invalid, overflow, hflag ⟩
  have : invalid = true := by
    rw [hflag]
    rcases bad with none | some
    · left
      have : s.length = 0 := by simp [Slice.length, none]
      simpa [this] using hempty.symm
    · exact Or.inr some
  simp [this]

/-- `decimal` refuses what is not digits, as Spec.lean says. -/
theorem decimal_refuses_what_is_not_digits : DecimalRefusesWhatIsNotDigits :=
  fun s bad => decimal_refuses s bad

/-- A list is spaces, then what is between, then spaces, and what is between does not begin or end
with a space (it is empty if the list is spaces only). -/
theorem trim_decomp (l : List Std.U8) :
    ∃ sp m sp', l = sp ++ m ++ sp' ∧ (∀ x ∈ sp, x = 32#u8) ∧ (∀ x ∈ sp', x = 32#u8) ∧
      (m = [] ∨ (m.head? ≠ some 32#u8 ∧ m.getLast? ≠ some 32#u8)) := by
  -- the spaces at the end
  have back : ∀ l : List Std.U8, ∃ m sp', l = m ++ sp' ∧ (∀ x ∈ sp', x = 32#u8) ∧
      (m = [] ∨ m.getLast? ≠ some 32#u8) := by
    intro l
    induction l using List.reverseRecOn with
    | nil => exact ⟨[], [], rfl, by simp, Or.inl rfl⟩
    | append_singleton t x ih =>
      by_cases hx : x = 32#u8
      · obtain ⟨m, sp', rfl, hsp, hm⟩ := ih
        exact ⟨m, sp' ++ [x], by simp, fun y hy => by
          simp only [List.mem_append, List.mem_singleton] at hy
          rcases hy with hy | rfl
          exacts [hsp y hy, hx], hm⟩
      · exact ⟨t ++ [x], [], by simp, by simp, Or.inr (by simpa using hx)⟩
  -- the spaces in front
  have front : ∀ l : List Std.U8, ∃ sp r, l = sp ++ r ∧ (∀ x ∈ sp, x = 32#u8) ∧
      (r = [] ∨ r.head? ≠ some 32#u8) := by
    intro l
    induction l with
    | nil => exact ⟨[], [], rfl, by simp, Or.inl rfl⟩
    | cons x t ih =>
      by_cases hx : x = 32#u8
      · obtain ⟨sp, r, rfl, hsp, hr⟩ := ih
        exact ⟨x :: sp, r, rfl, by simpa [hx] using hsp, hr⟩
      · exact ⟨[], x :: t, rfl, by simp, Or.inr (by simpa using hx)⟩
  obtain ⟨sp, r, rfl, hsp, hr⟩ := front l
  obtain ⟨m, sp', rfl, hsp', hm⟩ := back r
  refine ⟨sp, m, sp', by simp, hsp, hsp', ?_⟩
  cases m with
  | nil => exact Or.inl rfl
  | cons a t =>
    refine Or.inr ⟨?_, ?_⟩
    · rcases hr with h | h
      · simp at h
      · simpa using h
    · rcases hm with h | h
      · simp at h
      · exact h

/-- The loop of `octal` that reads the digits sets its flag `invalid` exactly when a byte is not
an octal digit. -/
theorem octal_loop2_invalid (s : Slice Std.U8) :
    octal_loop2 ⟨s, 0⟩ 0#u64 false false ⦃ r =>
      (r.2.1 = true ↔ ∃ b ∈ s.val, ¬(48 ≤ b.val ∧ b.val ≤ 55)) ⦄ := by
  unfold octal_loop2
  apply loop.spec_decr_nat (fun p => s.length - p.1.i)
    (fun p => p.1.slice = s ∧ p.1.i ≤ s.length ∧
      (p.2.2.1 = true ↔ ∃ b ∈ s.val.take p.1.i, ¬(48 ≤ b.val ∧ b.val ≤ 55)))
  · rintro ⟨it, value, invalid, overflow⟩ ⟨hs, hi, hflag⟩
    simp only at hs hi hflag ⊢
    unfold octal_loop2.body
    simp only [core.slice.iter.IteratorSliceIter.next, Slice.len]
    split
    · simp only [Std.bind_ok]
      rename_i inside
      step as ⟨ ri, hs1, hs2, hex ⟩
      rw [contains_u8 ri _ hex]
      simp only [Std.bind_ok]
      step*
      simp only [lift, Std.bind_ok, Std.WP.spec_ok]
      subst hs
      have hlt : it.i < it.slice.val.length := by scalar_tac
      have hlt' : it.i < it.slice.length := by scalar_tac
      refine ⟨rfl, hlt', ?_, by omega⟩
      have key : (∃ b ∈ List.take (it.i + 1) it.slice.val, ¬(48 ≤ b.val ∧ b.val ≤ 55)) ↔
          (∃ b ∈ List.take it.i it.slice.val, ¬(48 ≤ b.val ∧ b.val ≤ 55)) ∨
            ¬(48 ≤ it.slice[it.i].val ∧ it.slice[it.i].val ≤ 55) := by
        rw [List.take_add_one, List.getElem?_eq_getElem hlt]
        simp only [Option.toList_some, List.mem_append, List.mem_singleton]
        constructor
        · rintro ⟨b, hb | rfl, bad⟩
          · exact Or.inl ⟨b, hb, bad⟩
          · exact Or.inr bad
        · rintro (⟨b, hb, bad⟩ | bad)
          · exact ⟨b, Or.inl hb, bad⟩
          · exact ⟨_, Or.inr rfl, bad⟩
      rw [key, Bool.or_eq_true, hflag]
      simp only [hs1, hs2, decide_not, Bool.not_eq_true', decide_eq_false_iff_not,
        decide_eq_true_eq]
      exact Iff.rfl
    · simp
      subst hs
      have : it.slice.val.length ≤ it.i := by scalar_tac
      rw [List.take_of_length_le this] at hflag
      simpa using hflag
  · simp

/-- The longest beginning of spaces of `sp ++ r` is `sp` when `r` does not begin with a space. -/
theorem takeWhile_spaces (sp r : List Std.U8) (hsp : ∀ x ∈ sp, x = 32#u8)
    (hr : r.head? ≠ some 32#u8) :
    (sp ++ r).takeWhile (fun b => decide (b = 32#u8)) = sp := by
  induction sp with
  | nil =>
    cases r with
    | nil => simp
    | cons a t =>
      rw [List.nil_append, List.takeWhile_cons_of_neg]
      simpa using hr
  | cons x t ih =>
    rw [List.cons_append, List.takeWhile_cons_of_pos (by simp [hsp x (by simp)]),
      ih (fun y hy => hsp y (by simp [hy]))]

/-- What `octal` does with a field that is `sp`, `m`, `sp'`, where `sp` and `sp'` are spaces and
`m` neither begins nor ends with one (or is empty): it reads `m`, which is refused when a byte is
no octal digit, and is its value otherwise. -/
theorem octal_trimmed (s : Slice Std.U8) :
    octal s ⦃ r => ∀ sp m sp', s.val = sp ++ m ++ sp' → (∀ x ∈ sp, x = 32#u8) →
      (∀ x ∈ sp', x = 32#u8) → (m = [] ∨ (m.head? ≠ some 32#u8 ∧ m.getLast? ≠ some 32#u8)) →
      ((∃ b ∈ m, ¬(48 ≤ b.val ∧ b.val ≤ 55)) → r = core.result.Result.Err NumError.Invalid) ∧
      ((∀ b ∈ m, 48 ≤ b.val ∧ b.val ≤ 55) →
        if octalValue m < 2 ^ 64 then
          ∃ n : Std.U64, r = core.result.Result.Ok n ∧ n.val = octalValue m
        else r = core.result.Result.Err NumError.Overflow) ⦄ := by
  unfold octal
  step as ⟨ start, hstart, hskipped ⟩
  step as ⟨ stop, hstop, hstop_le, hspaces, hmax ⟩
  step as ⟨ digits, hdigits_val, hdigits_len ⟩
  step as ⟨ iter, hiter, hfirst ⟩
  obtain rfl : iter = ⟨digits, 0⟩ := by cases iter; simp_all
  have hdig : ∀ sp m sp', s.val = sp ++ m ++ sp' → (∀ x ∈ sp, x = 32#u8) →
      (∀ x ∈ sp', x = 32#u8) → (m = [] ∨ (m.head? ≠ some 32#u8 ∧ m.getLast? ≠ some 32#u8)) →
      digits.val = m := by
    intro sp m sp' hs hsp hsp' hm
    have hlen : s.val.length = sp.length + m.length + sp'.length := by simp [hs]; omega
    have hs_len : s.len.val = s.val.length := by simp [Slice.len]
    by_cases hmn : m = []
    · -- nothing but spaces: nothing is read
      subst hmn
      have all : s.val.takeWhile (fun b => decide (b = 32#u8)) = s.val := by
        have := takeWhile_spaces (sp ++ sp') [] (by
          intro x hx
          rcases List.mem_append.mp hx with h | h
          exacts [hsp x h, hsp' x h]) (fun h => by cases h)
        rw [hs]
        simpa using this
      rw [all] at hskipped
      have := congrArg List.length hskipped
      simp only [List.length_take] at this
      have h1 : start.val = s.val.length := by
        have : s.val.length ≤ start.val := by omega
        have : start.val ≤ s.val.length := by scalar_tac
        omega
      have h2 : stop.val = s.val.length := by omega
      rw [hdigits_val, h1, h2]
      simp [List.slice]
    · obtain ⟨a, t, rfl⟩ := List.exists_cons_of_ne_nil hmn
      have hhead : (a :: t).head? ≠ some 32#u8 := (hm.resolve_left hmn).1
      have hstart_eq : start.val = sp.length := by
        have hs' : s.val = sp ++ (a :: t ++ sp') := by simp [hs]
        have hsk : List.take start.val s.val = sp := by
          rw [hskipped, hs', takeWhile_spaces sp (a :: t ++ sp') hsp hhead]
        have := congrArg List.length hsk
        simp only [List.length_take] at this
        have : start.val ≤ s.val.length := hstart
        have : sp.length < s.val.length := by
          have := hlen
          simp only [List.length_cons] at this
          omega
        omega
      have hlast : (a :: t).getLast? ≠ some 32#u8 := (hm.resolve_left hmn).2
      have hlen' : s.val.length = sp.length + (t.length + 1) + sp'.length := by
        have := hlen
        simp only [List.length_cons] at this
        omega
      have h1 : sp.length + (t.length + 1) ≤ stop.val := by
        by_contra lt
        have hj := hspaces (sp.length + t.length) (by omega) (by omega)
        have same : s.val[sp.length + t.length]? = (a :: t).getLast? := by
          rw [hs, List.getElem?_append_left (by simp),
            List.getElem?_append_right (by omega), List.getLast?_eq_getElem?]
          simp
        exact hlast (by rw [← same]; exact hj)
      have h2 : stop.val ≤ sp.length + (t.length + 1) := by
        by_contra gt
        rcases hmax with h | h
        · omega
        · apply h
          have inside : stop.val - 1 - (sp.length + (t.length + 1)) < sp'.length := by omega
          have same : s.val[stop.val - 1]? =
              sp'[stop.val - 1 - (sp.length + (t.length + 1))]? := by
            rw [hs, List.getElem?_append_right (by simp; omega)]
            simp only [List.length_append, List.length_cons]
          rw [same, List.getElem?_eq_getElem inside]
          exact congrArg some (hsp' _ (List.getElem_mem inside))
      have h3 : stop.val = sp.length + (t.length + 1) := by omega
      rw [hdigits_val, hstart_eq, h3, hs]
      simp [List.slice]
  step with Std.WP.spec_and (octal_loop2_spec digits) (octal_loop2_invalid digits) as
    ⟨ value, invalid, overflow, hloop, hinv ⟩
  by_cases hi : invalid = true
  · simp only [hi, ↓reduceIte, Std.WP.spec_ok]
    intro sp m sp' hs hsp hsp' hm
    have hd := hdig sp m sp' hs hsp hsp' hm
    rw [hd] at hloop hinv
    refine ⟨fun _ _ _ => trivial, fun good => ?_⟩
    have := (hloop good).1
    simp [hi] at this
  by_cases ho : overflow = true
  · simp only [hi, ho, Bool.false_eq_true, ↓reduceIte, Std.WP.spec_ok]
    intro sp m sp' hs hsp hsp' hm
    have hd := hdig sp m sp' hs hsp hsp' hm
    rw [hd] at hloop hinv
    refine ⟨fun b hb bad => absurd (hinv.mpr ⟨b, hb, bad⟩) hi, fun good => ?_⟩
    have := (hloop good).2.2 ho
    have no_fit : ¬ octalValue m < 2 ^ 64 := not_lt.mpr this
    simp only [no_fit, ↓reduceIte]
  · simp only [hi, ho, Bool.false_eq_true, ↓reduceIte, Std.WP.spec_ok]
    intro sp m sp' hs hsp hsp' hm
    have hd := hdig sp m sp' hs hsp hsp' hm
    rw [hd] at hloop hinv
    refine ⟨fun b hb bad => absurd (hinv.mpr ⟨b, hb, bad⟩) hi, fun good => ?_⟩
    have := (hloop good).2.1 (by simpa using ho)
    have fits : octalValue m < 2 ^ 64 := by
      rw [← this]
      have := value.hBounds
      simpa [UScalarTy.numBits] using this
    simp only [fits, ↓reduceIte]
    exact ⟨value, rfl, this⟩

/-- The bytes that are not NUL in front of `rest` stay in front of what `takeWhile` takes of `rest`. -/
theorem takeWhile_ne_zero (pre rest : List Std.U8) (nonzero : ∀ x ∈ pre, x ≠ 0#u8) :
    (pre ++ rest).takeWhile (· != 0#u8) = pre ++ rest.takeWhile (· != 0#u8) := by
  induction pre with
  | nil => simp
  | cons x t ih =>
    rw [List.cons_append, List.takeWhile_cons_of_pos (by simpa using nonzero x (by simp)),
      ih (fun y hy => nonzero y (by simp [hy]))]
    rfl

/-- `number` of a field whose first byte has no marker bit is `octal` of what `cstr` returns. -/
theorem number_of_low (field : Slice Std.U8) (low : ∀ f ∈ field.val.head?, f.val < 128)
    (P : WP.Post (core.result.Result Std.U64 NumError))
    (h : (do let s ← cstr field; octal s) ⦃ P ⦄) : number field ⦃ P ⦄ := by
  unfold number
  step as ⟨ empty, hempty ⟩
  split
  · exact h
  rename_i nonempty
  step as ⟨ first, hfirst ⟩
  step as ⟨ marker, hmarker ⟩
  split
  · rename_i marked
    exfalso
    have hne : field.val ≠ [] := by
      intro e
      apply nonempty
      simpa [e, Slice.length] using hempty
    obtain ⟨a, t, hf⟩ := List.exists_cons_of_ne_nil hne
    have hfa : first = a := by rw [hfirst]; simp [hf]
    have : first.val < 128 := by
      rw [hfa]
      exact low a (by simp [hf])
    have : marker = 0#u8 := UScalar.eq_of_val_eq (by rw [hmarker]; exact no_marker_bit first this)
    simp [this] at marked
  · exact h

/-- `number` refuses a byte that is no octal digit, as Spec.lean says. -/
theorem number_refuses_what_is_not_octal : NumberRefusesWhatIsNotOctal := by
  intro field pre post b hf hpre hb0 hb32 hbad low
  apply number_of_low field low
  step with cstr_is_the_prefix field as ⟨ text, htext ⟩
  have htv : text.val = pre ++ b :: post.takeWhile (· != 0#u8) := by
    rw [htext, hf, takeWhile_ne_zero pre _ hpre, List.takeWhile_cons_of_pos (by simpa using hb0)]
  obtain ⟨sp, m, sp', hdec, hsp, hsp', hm⟩ := trim_decomp text.val
  refine Std.WP.spec_mono (octal_trimmed text) fun r hr => ?_
  have hbm : b ∈ m := by
    have : b ∈ text.val := by rw [htv]; simp
    rw [hdec] at this
    simp only [List.mem_append] at this
    rcases this with (h | h) | h
    · exact absurd (hsp b h) hb32
    · exact h
    · exact absurd (hsp' b h) hb32
  exact (hr sp m sp' hdec hsp hsp' hm).1 ⟨b, hbm, hbad⟩

/-- The first byte of a list of bytes below 128 followed by a NUL or nothing is below 128. -/
theorem head_low (l tail : List Std.U8) (low : ∀ x ∈ l, x.val < 128)
    (tail_ok : tail = [] ∨ ∃ rest, tail = 0#u8 :: rest) : ∀ f ∈ (l ++ tail).head?, f.val < 128 := by
  intro f hf
  cases l with
  | nil =>
    rcases tail_ok with rfl | ⟨rest, rfl⟩
    · simp at hf
    · simp at hf
      subst hf
      decide
  | cons a t =>
    simp at hf
    subst hf
    exact low _ (by simp)

/-- `number` reads spaces, octal digits, spaces, as Spec.lean says. -/
theorem number_reads_space_padded_octal : NumberReadsSpacePaddedOctal := by
  intro field sp ds sp' tail hf hsp hds hsp' tail_ok
  have all_low : ∀ x ∈ sp ++ ds ++ sp', x.val < 128 := by
    intro x hx
    simp only [List.mem_append] at hx
    rcases hx with (h | h) | h
    · rw [hsp x h]; decide
    · have := hds x h; omega
    · rw [hsp' x h]; decide
  have low : ∀ f ∈ field.val.head?, f.val < 128 := by
    rw [hf]
    exact head_low _ _ all_low tail_ok
  apply number_of_low field low
  step with cstr_is_the_prefix field as ⟨ text, htext ⟩
  have nonzero : ∀ x ∈ sp ++ ds ++ sp', x ≠ 0#u8 := by
    intro x hx h
    have := all_low x hx
    simp only [List.mem_append] at hx
    rcases hx with (hx | hx) | hx
    · have := hsp x hx; rw [h] at this; exact absurd this (by decide)
    · have := hds x hx; rw [h] at this; exact absurd this.1 (by decide)
    · have := hsp' x hx; rw [h] at this; exact absurd this (by decide)
  have htv : text.val = sp ++ ds ++ sp' := by
    rw [htext, hf, takeWhile_ne_zero _ _ nonzero]
    rcases tail_ok with rfl | ⟨rest, rfl⟩
    · simp
    · simp [List.takeWhile_cons_of_neg]
  refine Std.WP.spec_mono (octal_trimmed text) fun r hr => ?_
  by_cases hnil : ds = []
  · subst hnil
    have := (hr (sp ++ sp') [] [] (by simp [htv]) (by
      intro x hx
      rcases List.mem_append.mp hx with h | h
      exacts [hsp x h, hsp' x h]) (by simp) (Or.inl rfl)).2 (by simp)
    simpa [octalValue] using this
  · have hhead : ds.head? ≠ some 32#u8 := by
      obtain ⟨a, t, rfl⟩ := List.exists_cons_of_ne_nil hnil
      intro h
      have := hds a (by simp)
      have ha : a = 32#u8 := Option.some.inj h
      rw [ha] at this
      exact absurd this.1 (by decide)
    have hlast : ds.getLast? ≠ some 32#u8 := by
      intro h
      have := hds _ (List.mem_of_getLast? h)
      have h2 := hds 32#u8 (List.mem_of_getLast? h)
      exact absurd h2.1 (by decide)
    exact (hr sp ds sp' (by simp [htv]) hsp hsp' (Or.inr ⟨hhead, hlast⟩)).2 hds

end TarsplitHeader
