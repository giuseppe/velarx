-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs that `part_range`, which reads the headers of a part line by
-- line, returns for every list of bytes (`PartRangeAlwaysReturns`), and that `open_part` judges
-- the range it answers against the range asked (`OpenPartAcceptsOnlyTheRangeAsked`).
--
-- Why it is needed: the headers of a part are written by the server, so `part_range` has to be
-- safe on any bytes: every index it reads is inside the block, no number overflows, and its loop
-- over the lines ends (each turn goes past a carriage return and a line feed).  What it answers
-- is not claimed, only that it answers; `open_part` then accepts exactly the range asked.
--
-- Read before this file: Spec.lean, Scan.lean and Grammar.lean, and `part_range` and `open_part`
-- in crates/range-core/src/lib.rs.
--
-- Notation: as in Scan.lean.
import RangeCore.Grammar

open Aeneas Aeneas.Std Aeneas.Data.Coinductive Result velarx_range_core

unseal Result
attribute [local implicit_reducible] Result

namespace RangeCore

/-- The loop of `find_crlf` returns a place from `lo` to `hi`. -/
theorem find_crlf_loop_bounds (v : Slice Std.U8) (lo hi : Std.Usize) (lo_le : lo.val ≤ hi.val)
    (inside : hi.val ≤ v.length) :
    find_crlf_loop v hi lo ⦃ r => lo.val ≤ r.val ∧ r.val ≤ hi.val ⦄ := by
  unfold find_crlf_loop
  apply loop.spec_decr_nat (fun i => hi.val - i.val) (fun i => lo.val ≤ i.val ∧ i.val ≤ hi.val)
  · intro i ⟨from_lo, to_hi⟩
    unfold find_crlf_loop.body
    step as ⟨ gap, is_gap ⟩
    by_cases two : gap >= 2#usize
    · rw [if_pos two]
      have two' : 2 ≤ gap.val := by scalar_tac
      step as ⟨ x, is_x ⟩
      by_cases cr : x = 13#u8
      · rw [if_pos cr]
        step as ⟨ i3, is_i3 ⟩
        step as ⟨ y, is_y ⟩
        by_cases lf : y = 10#u8
        · rw [if_pos lf]
          exact (WP.spec_ok _).mpr ⟨from_lo, to_hi⟩
        · rw [if_neg lf]
          refine (WP.spec_ok _).mpr ⟨by scalar_tac, by scalar_tac, by scalar_tac⟩
      · rw [if_neg cr]
        step as ⟨ i3, is_i3 ⟩
        refine ⟨by scalar_tac, by scalar_tac, by scalar_tac⟩
    · rw [if_neg two]
      exact (WP.spec_ok _).mpr ⟨from_lo, to_hi⟩
  · exact ⟨le_refl _, lo_le⟩

/-- `find_crlf` returns a place from `lo` to `hi`, and when it is before `hi`, there are two
bytes there. -/
@[step]
theorem find_crlf_spec (v : Slice Std.U8) (lo hi : Std.Usize) (lo_le : lo.val ≤ hi.val)
    (inside : hi.val ≤ v.length) :
    find_crlf v lo hi ⦃ r => lo.val ≤ r.val ∧ r.val ≤ hi.val ∧ (r.val < hi.val → r.val + 1 < hi.val) ⦄ := by
  unfold find_crlf
  step with find_crlf_loop_bounds v lo hi lo_le inside as ⟨ i, i_lo, i_hi ⟩
  step as ⟨ gap, is_gap ⟩
  by_cases two : gap >= 2#usize
  · rw [if_pos two]
    refine (WP.spec_ok _).mpr ⟨i_lo, i_hi, ?_⟩
    scalar_tac
  · rw [if_neg two]
    refine (WP.spec_ok _).mpr ⟨lo_le, le_refl _, fun h => absurd h (lt_irrefl _)⟩

/-- The loop that takes the white space off the end of a name returns a place of the name. -/
theorem trim_loop_spec (block : Slice Std.U8) (lo hi : Std.Usize) (lo_le : lo.val ≤ hi.val)
    (inside : hi.val ≤ block.length) :
    part_range_loop0_loop0 block lo hi ⦃ r => lo.val ≤ r.val ∧ r.val ≤ hi.val ⦄ := by
  unfold part_range_loop0_loop0
  apply loop.spec_decr_nat (fun e => e.val) (fun e => lo.val ≤ e.val ∧ e.val ≤ hi.val)
  · intro e ⟨from_lo, to_hi⟩
    unfold part_range_loop0_loop0.body
    by_cases some_left : e > lo
    · rw [if_pos some_left]
      step as ⟨ last, is_last ⟩
      step as ⟨ b, is_b ⟩
      step as ⟨ space, is_space ⟩
      by_cases sp : space = true
      · rw [if_pos sp]
        refine (WP.spec_ok _).mpr ⟨by scalar_tac, by scalar_tac, by scalar_tac⟩
      · rw [if_neg sp]
        exact (WP.spec_ok _).mpr ⟨from_lo, to_hi⟩
    · rw [if_neg some_left]
      exact (WP.spec_ok _).mpr ⟨from_lo, to_hi⟩
  · exact ⟨lo_le, le_refl _⟩

/-- What a turn of the loop over the lines does at its end: it goes past the line end it found
(two bytes on), or stops. -/
theorem line_tail (block : Slice Std.U8) (len e line : Std.Usize)
    (found1 : Option (Std.U64 × Std.U64)) (more : Bool) (is_more : more = true)
    (len_is : len.val = block.length) (e_lo : line.val ≤ e.val) (e_hi : e.val ≤ len.val)
    (e_cr : e.val < len.val → e.val + 1 < len.val) :
    (if e < len then
        (do
          let line1 ← e + 2#usize
          ok (ControlFlow.cont (found1, line1, more)))
      else ok (ControlFlow.cont (found1, line, false))) ⦃ r =>
      match r with
      | ControlFlow.done (_ : Option (Std.U64 × Std.U64)) => True
      | ControlFlow.cont x' => x'.2.1.val ≤ block.length ∧
          block.length - x'.2.1.val + (if x'.2.2 then 1 else 0) <
            block.length - line.val + (if more then 1 else 0) ⦄ := by
  subst is_more
  by_cases before : e < len
  · rw [if_pos before]
    have before' : e.val < len.val := by scalar_tac
    have := e_cr before'
    step as ⟨ line1, is_line1 ⟩
    refine ⟨by scalar_tac, ?_⟩
    simp
    scalar_tac
  · rw [if_neg before]
    refine (WP.spec_ok _).mpr ⟨by scalar_tac, ?_⟩
    simp

/-- The loop over the lines of the headers of a part returns. -/
theorem part_range_loop_returns (block : Slice Std.U8) (found0 : Option (Std.U64 × Std.U64))
    (line0 : Std.Usize) (more0 : Bool) (line_le : line0.val ≤ block.length) :
    part_range_loop0 block (Slice.len block) found0 line0 more0 ⦃ _ => True ⦄ := by
  have len_is : (Slice.len block).val = block.length := by simp [Slice.len, Slice.length]
  unfold part_range_loop0
  apply loop.spec_decr_nat
    (fun q => block.length - q.2.1.val + (if q.2.2 then 1 else 0))
    (fun q => q.2.1.val ≤ block.length)
  · rintro ⟨found, line, more⟩ line_le
    simp only at line_le ⊢
    unfold part_range_loop0.body
    by_cases keep_on : more = true
    · rw [if_pos keep_on]
      step as ⟨ e, e_lo, e_hi, e_cr ⟩
      step as ⟨ colon, c_lo, c_hi, c_win ⟩
      have fin : ∀ found1 : Option (Std.U64 × Std.U64),
          (if e < Slice.len block then
              (do
                let line1 ← e + 2#usize
                ok (ControlFlow.cont (found1, line1, more)))
            else ok (ControlFlow.cont (found1, line, false))) ⦃ r =>
            ∀ x', r = (ControlFlow.cont x' : ControlFlow (Option (Std.U64 × Std.U64) × Std.Usize × Bool)
                (Option (Std.U64 × Std.U64))) → x'.2.1.val ≤ block.length ∧
                block.length - x'.2.1.val + (if x'.2.2 then 1 else 0) <
                  block.length - line.val + (if more then 1 else 0) ⦄ := by
        intro found1
        refine WP.spec_mono (line_tail block (Slice.len block) e line found1 more keep_on len_is
          (by scalar_tac) (by scalar_tac) e_cr) ?_
        intro r h x' hx
        subst hx
        exact h
      by_cases has : colon < e
      · rw [if_pos has]
        step as ⟨ ns, ns_lo, ns_hi, ns_win ⟩
        step with trim_loop_spec block ns colon (by scalar_tac) (by scalar_tac) as ⟨ ne, ne_lo, ne_hi ⟩
        step as ⟨ i, is_i ⟩
        by_cases thirteen : i = 13#usize
        · rw [if_pos thirteen]
          simp only [lift, Std.bind_ok]
          step as ⟨ same, is_same ⟩
          by_cases here : same = true
          · rw [if_pos here]
            step as ⟨ i1, is_i1 ⟩
            step as ⟨ found1, post ⟩
            try simp only [Std.bind_ok]
            refine WP.spec_mono (fin found1) ?_
            intro r h
            cases r with
            | done y => trivial
            | cont x' => exact h x' rfl
          · rw [if_neg here]
            try simp only [Std.bind_ok]
            refine WP.spec_mono (fin found) ?_
            intro r h
            cases r with
            | done y => trivial
            | cont x' => exact h x' rfl
        · rw [if_neg thirteen]
          try simp only [Std.bind_ok]
          refine WP.spec_mono (fin found) ?_
          intro r h
          cases r with
          | done y => trivial
          | cont x' => exact h x' rfl
      · rw [if_neg has]
        try simp only [Std.bind_ok]
        refine WP.spec_mono (fin found) ?_
        intro r h
        cases r with
        | done y => trivial
        | cont x' => exact h x' rfl
    · rw [if_neg keep_on]
      exact (WP.spec_ok _).mpr trivial
  · simpa using line_le

/-- `part_range` returns for every block of headers. -/
theorem part_range_always_returns : PartRangeAlwaysReturns := by
  intro block
  have len_is : (Slice.len block).val = block.length := by simp [Slice.len, Slice.length]
  unfold part_range
  exact part_range_loop_returns block none 0#usize true (by simp)

/-- A function that returns satisfies a claim only if it has an answer. -/
theorem spec_exists {α : Type} {m : Result α} {p : α → Prop} (h : m ⦃ r => p r ⦄) :
    ∃ r, m = ok r ∧ p r := by
  cases m using ITree.cases with
  | ret x => exact ⟨x, rfl, (WP.spec_ok x).mp h⟩
  | vis e k => exact ((WP.spec_vis e k).mp h).elim
  | div => exact (WP.spec_div.mp h).elim

/-- `open_part` accepts a part exactly when its range is the range asked. -/
theorem open_part_accepts_only_the_range_asked : OpenPartAcceptsOnlyTheRangeAsked := by
  intro block want
  obtain ⟨range, hr, _⟩ := spec_exists (part_range_always_returns block)
  rw [hr]
  refine (WP.spec_ok _).mpr ?_
  unfold open_part
  rw [hr]
  simp only [Std.bind_ok]
  cases range with
  | none => exact (WP.spec_ok _).mpr rfl
  | some p =>
    obtain ⟨s, e⟩ := p
    cases want with
    | none => exact (WP.spec_ok _).mpr rfl
    | some w =>
      obtain ⟨ws, we⟩ := w
      show (if s = ws then
          (if e = we then
            (if s < e then (do let i ← e - s; ok (Part.Accepted i)) else ok (Part.Wrong s e))
          else ok (Part.Wrong s e))
        else ok (Part.Wrong s e)) ⦃ r => _ ⦄
      by_cases same_start : s = ws
      · rw [if_pos same_start]
        by_cases same_end : e = we
        · rw [if_pos same_end]
          by_cases nonempty : s < e
          · rw [if_pos nonempty]
            step as ⟨ left, is_left ⟩
            have nonempty' : s.val < e.val := by scalar_tac
            rw [if_pos ⟨same_start, same_end, nonempty'⟩]
            exact ⟨left, rfl, is_left⟩
          · rw [if_neg nonempty]
            have not_lt : ¬ s.val < e.val := by scalar_tac
            refine (WP.spec_ok _).mpr ?_
            dsimp only
            rw [if_neg (fun h : s = ws ∧ e = we ∧ s.val < e.val => not_lt h.2.2)]
        · rw [if_neg same_end]
          refine (WP.spec_ok _).mpr ?_
          dsimp only
          rw [if_neg (fun h : s = ws ∧ e = we ∧ s.val < e.val => same_end h.2.1)]
      · rw [if_neg same_start]
        refine (WP.spec_ok _).mpr ?_
        dsimp only
        rw [if_neg (fun h : s = ws ∧ e = we ∧ s.val < e.val => same_start h.1)]

/-- The loop of `find_crlf`, when there is no carriage return in the text: it stops at the last place
or the one before it. -/
theorem find_crlf_loop_no_cr (v : Slice Std.U8) (lo hi : Std.Usize) (lo_le : lo.val ≤ hi.val)
    (inside : hi.val ≤ v.length) (nocr : ∀ b ∈ Win v lo.val hi.val, b.val ≠ 13) :
    find_crlf_loop v hi lo ⦃ r => lo.val ≤ r.val ∧ r.val ≤ hi.val ∧ hi.val < r.val + 2 ⦄ := by
  have hl : v.length = v.val.length := rfl
  unfold find_crlf_loop
  apply loop.spec_decr_nat (fun i => hi.val - i.val)
    (fun i => lo.val ≤ i.val ∧ i.val ≤ hi.val ∧ ∀ b ∈ Win v i.val hi.val, b.val ≠ 13)
  · intro i ⟨from_lo, to_hi, clean⟩
    unfold find_crlf_loop.body
    step as ⟨ gap, is_gap ⟩
    by_cases two : gap >= 2#usize
    · rw [if_pos two]
      have two' : 2 ≤ gap.val := by scalar_tac
      have lt : i.val < hi.val := by omega
      step as ⟨ x, is_x ⟩
      have not_cr : x ≠ 13#u8 := by
        intro h
        have cons := win_cons v i.val hi.val lt (by omega) x is_x
        exact clean x (by rw [cons]; exact List.mem_cons_self) (by rw [h]; rfl)
      rw [if_neg not_cr]
      step as ⟨ i3, is_i3 ⟩
      refine ⟨by scalar_tac, by scalar_tac, ?_, by scalar_tac⟩
      intro b hb
      apply clean b
      rw [win_cons v i.val hi.val lt (by omega) x is_x]
      exact List.mem_cons_of_mem _ (by rw [is_i3] at hb; exact hb)
    · rw [if_neg two]
      refine (WP.spec_ok _).mpr ⟨from_lo, to_hi, by scalar_tac⟩
  · exact ⟨le_refl _, lo_le, nocr⟩

/-- `find_crlf` of a text with no carriage return answers the end of the text. -/
theorem find_crlf_no_cr (v : Slice Std.U8) (lo hi : Std.Usize) (lo_le : lo.val ≤ hi.val)
    (inside : hi.val ≤ v.length) (nocr : ∀ b ∈ Win v lo.val hi.val, b.val ≠ 13) :
    find_crlf v lo hi ⦃ r => r = hi ⦄ := by
  unfold find_crlf
  step with find_crlf_loop_no_cr v lo hi lo_le inside nocr as ⟨ i, i_lo, i_hi, i_near ⟩
  step as ⟨ gap, is_gap ⟩
  by_cases two : gap >= 2#usize
  · exfalso; scalar_tac
  · rw [if_neg two]
    exact (WP.spec_ok _).mpr rfl


/-- The window `i` to `j` of a text that is read up to `j` has `j - i` bytes. -/
theorem win_length (v : Slice Std.U8) (i j : Nat) (inside : j ≤ v.val.length) :
    (Win v i j).length = j - i := by
  simp [Win]
  omega

/-- When the last byte of the name `ns` to `ne` is not white space, trimming the white space at the end
of the name leaves it as it is: the loop of `part_range` that does it stops at once. -/
theorem trim_stops (block : Slice Std.U8) (ns ne : Std.Usize) (gt : ns.val < ne.val) (inside : ne.val ≤ block.length)
    (at_last : block.val[ne.val - 1]? = some 101#u8) :
    part_range_loop0_loop0 block ns ne ⦃ r => r = ne ⦄ := by
  unfold part_range_loop0_loop0
  unfold loop
  simp only [part_range_loop0_loop0.body]
  have gt' : ne > ns := by scalar_tac
  simp only [gt', ite_true, if_true, Std.bind_assoc]
  step as ⟨ i, is_i ⟩
  step as ⟨ i1, is_i1 ⟩
  have byte : i1 = 101#u8 := by
    have h : block.val[i.val]? = some 101#u8 := by rw [is_i]; exact at_last
    rw [is_i1]
    rw [List.getElem?_eq_getElem (by simpa using (List.getElem?_eq_some_iff.mp h).1)] at h
    exact Option.some.inj h
  have sp : is_space i1 = ok false := by
    rw [byte]; simp [is_space]
  rw [sp]
  simp only [Std.bind_ok, Bool.false_eq_true, ite_false]
  exact (WP.spec_ok _).mpr rfl

/-- Proof of `PartRangeReadsItsLine`: the loop over the lines has one turn that reads the line (the
carriage return is not there, so the line goes to the end), and one that sees it is over. -/
theorem part_range_reads_its_line : PartRangeReadsItsLine := by
  intro block value hblock nocr
  have len_is : block.length = 14 + value.length := by
    simp [Slice.length, hblock, ContentRangeName]; omega
  have len_val : (Slice.len block).val = block.length := by simp [Slice.len, Slice.length]
  have hl : block.length = block.val.length := rfl
  have whole : Win block 0 block.length = ContentRangeName ++ 58#u8 :: value := by
    rw [win_all, hblock]
  have nocr_all : ∀ b ∈ Win block 0 (Slice.len block).val, b.val ≠ 13 := by
    rw [len_val, whole]
    intro b hb
    rcases List.mem_append.mp hb with h | h
    · have names : ∀ b ∈ ContentRangeName, b.val ≠ 13 := by decide
      exact names b h
    · rcases List.mem_cons.mp h with h | h
      · subst h; decide
      · exact nocr b h
  unfold part_range
  simp only []
  unfold part_range_loop0
  unfold loop
  simp only [part_range_loop0.body, ite_true, if_true, Std.bind_assoc]
  step with find_crlf_no_cr block 0#usize (Slice.len block) (by simp) (by scalar_tac) nocr_all as ⟨ e, he ⟩
  subst he
  step as ⟨ colon, c1, c2, c3 ⟩
  rw [len_val] at c2 c3
  rw [whole] at c3
  have drop_name : (ContentRangeName ++ 58#u8 :: value).dropWhile (fun b => b != 58#u8) = 58#u8 :: value := by
    simp [ContentRangeName]
  rw [drop_name] at c3
  have colon13 : colon.val = 13 := by
    have := win_length block colon.val block.length (by rw [hl]) 
    rw [c3] at this
    simp at this
    omega
  have lt : colon < block.len := by scalar_tac
  simp only [lt, ite_true]
  have win_name : Win block 0 colon.val = ContentRangeName := by
    rw [colon13]
    simp [Win, hblock, ContentRangeName]
  have at_last : block.val[colon.val - 1]? = some 101#u8 := by
    rw [colon13, hblock]
    simp [ContentRangeName]
  simp only [Std.bind_assoc]
  step as ⟨ ns, n1, n2, n3 ⟩
  rw [win_name] at n3
  have ns0 : ns.val = 0 := by
    have sp67 : IsSpace 67#u8 = false := by decide
    have hd : ContentRangeName.dropWhile IsSpace = ContentRangeName := by
      simp only [ContentRangeName, List.dropWhile_cons, sp67, Bool.false_eq_true, ite_false]
    rw [hd] at n3
    have := win_length block ns.val colon.val (by omega)
    rw [n3] at this
    simp [ContentRangeName] at this
    omega
  step with trim_stops block ns colon (by omega) (by omega) at_last as ⟨ ne, hne ⟩
  subst hne
  step as ⟨ i, is_i ⟩
  clear n3
  have i13 : i = 13#usize := by scalar_tac
  simp only [i13, ite_true]
  simp only [lift, Std.bind_ok, Std.bind_assoc]
  step as ⟨ b, hb ⟩
  have b_true : b = true := by
    refine hb.mpr ?_
    have wn : Win block ns.val ne.val = ContentRangeName := by rw [ns0]; exact win_name
    rw [wn]
    rfl
  simp only [b_true, ite_true]
  step as ⟨ i1, is_i1 ⟩
  have value_win : Win block i1.val block.length = value := by
    have := win_drop block 0 14 block.length
    rw [whole] at this
    rw [show i1.val = 0 + 14 by omega, this]
    simp [ContentRangeName]
  step with content_range_in_spec block i1 block.len (by scalar_tac) (by scalar_tac) as ⟨ r, hr ⟩
  rw [len_val, value_win] at hr
  simp only [lt_irrefl, ite_false, Bool.false_eq_true]
  unfold loop
  simp only [part_range_loop0.body, Bool.false_eq_true, ite_false, Std.bind_ok]
  exact (WP.spec_ok _).mpr hr

end RangeCore
