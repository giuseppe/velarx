-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the claims of Spec.lean about the steps of the parser of a
-- `multipart/byteranges` body that are arithmetic or a search for a fixed byte pattern
-- (`take_len`, `body_step`, `delimiter_take`, `delimiter_tail`, `block_step`, `preamble_step`).
--
-- Why it is needed: these are the decisions with which the pull holds the bytes of a stranger:
-- how many bytes of what is at hand belong to a part (no more than its range), how many bytes of
-- a delimiter are still missing, where the headers of a part end (no later than 8 KiB), where the
-- first boundary is (no later than 4 KiB and the boundary).
--
-- Read before this file: Spec.lean and Scan.lean, and the functions of the same names in
-- crates/range-core/src/lib.rs.
--
-- Notation: as in Scan.lean.  `l[j]?` is the byte `j` of the list `l`, if there is one.
import RangeCore.Scan

open Aeneas Aeneas.Std Result velarx_range_core

namespace RangeCore

/-- A `usize` and a `u64` hold the same number when it is a number of both: the 64-bit machine of
the code (a `usize` has at most 64 bits). -/
theorem cast_usize_u64 (avail : Std.Usize) : (UScalar.cast .U64 avail).val = avail.val := by
  apply UScalar.cast_val_mod_pow_greater_numBits_eq
  rw [UScalarTy.Usize_numBits_eq]
  cases System.Platform.numBits_eq <;> simp_all

/-- `take_len` is the smaller of `left` and `avail`. -/
@[step]
theorem take_len_spec (left : Std.U64) (avail : Std.Usize) :
    take_len left avail ⦃ n => n.val = min left.val avail.val ⦄ := by
  have cast_avail := cast_usize_u64 avail
  unfold take_len
  simp only [lift, Std.bind_ok]
  split
  · rename_i below
    have below' : left.val < avail.val := by rw [← cast_avail]; scalar_tac
    have inb : left.val < 2 ^ UScalarTy.Usize.numBits := by
      have := avail.hBounds; omega
    refine (WP.spec_ok _).mpr ?_
    rw [UScalar.cast_val_mod_pow_of_inBounds_eq .Usize left inb]
    omega
  · rename_i above
    have above' : ¬ left.val < avail.val := by rw [← cast_avail]; scalar_tac
    refine (WP.spec_ok _).mpr ?_
    omega

/-- A step through the data of a part stays in the range, as `BodyStepStaysInTheRange` says. -/
theorem body_step_stays (offset left : Std.U64) (avail : Std.Usize)
    (fits : offset.val + left.val ≤ Std.U64.max) :
    body_step offset left avail ⦃ b =>
      b.take.val = min left.val avail.val ∧ b.offset.val = offset.val + b.take.val ∧
      b.left.val = left.val - b.take.val ∧ b.offset.val + b.left.val = offset.val + left.val ⦄ := by
  unfold body_step
  step as ⟨ take, is_take ⟩
  simp only [lift, Std.bind_ok]
  have take_le : take.val ≤ left.val := by omega
  have cast_take : (UScalar.cast .U64 take).val = take.val := cast_usize_u64 take
  step as ⟨ moved, is_moved ⟩
  step as ⟨ rest, is_rest ⟩
  refine ⟨is_take, ?_, ?_, ?_⟩ <;> omega

/-- `delimiter_take` takes what completes the delimiter and its two bytes. -/
theorem delimiter_take_fills (read delimiter avail : Std.Usize) :
    delimiter_take read delimiter avail ⦃ n =>
      n.val = min avail.val (delimiter.val + 2 - read.val) ⦄ := by
  unfold delimiter_take
  by_cases short : read < delimiter
  · simp only [short, ite_true]
    step as ⟨ gap, is_gap ⟩
    by_cases small : avail <= gap
    · simp only [small, ite_true]
      refine (WP.spec_ok _).mpr ?_
      scalar_tac
    · simp only [small, Bool.false_eq_true, ite_false]
      step as ⟨ rest, is_rest ⟩
      by_cases wide : rest >= 2#usize
      · simp only [wide, ite_true]
        step as ⟨ more, is_more ⟩
        scalar_tac
      · simp only [wide, Bool.false_eq_true, ite_false]
        refine (WP.spec_ok _).mpr ?_
        scalar_tac
  · simp only [short, Bool.false_eq_true, ite_false]
    step as ⟨ over, is_over ⟩
    by_cases inside : over < 2#usize
    · simp only [inside, ite_true]
      step as ⟨ missing, is_missing ⟩
      by_cases few : avail < missing
      · simp only [few, ite_true]
        refine (WP.spec_ok _).mpr ?_
        scalar_tac
      · simp only [few, Bool.false_eq_true, ite_false]
        refine (WP.spec_ok _).mpr ?_
        scalar_tac
    · simp only [inside, Bool.false_eq_true, ite_false]
      refine (WP.spec_ok _).mpr ?_
      scalar_tac

/-- Two bytes after the delimiter, and the delimiter before them, make the text. -/
theorem split_tail (scratch delimiter : List Std.U8) (a b : Std.U8) :
    scratch = delimiter ++ [a, b] ↔
      scratch.length = delimiter.length + 2 ∧ scratch.take delimiter.length = delimiter ∧
      scratch[delimiter.length]? = some a ∧ scratch[delimiter.length + 1]? = some b := by
  constructor
  · rintro rfl
    simp
  · rintro ⟨len, head, ha, hb⟩
    obtain ⟨x, y, h⟩ := List.length_eq_two.mp
      (show (scratch.drop delimiter.length).length = 2 by simp; omega)
    have hx : scratch[delimiter.length]? = some x := by
      have := congrArg (fun m => m[0]?) h
      simpa [List.getElem?_drop] using this
    have hy : scratch[delimiter.length + 1]? = some y := by
      have := congrArg (fun m => m[1]?) h
      simpa [List.getElem?_drop, Nat.add_comm] using this
    rw [hx] at ha
    rw [hy] at hb
    simp only [Option.some.injEq] at ha hb
    subst ha
    subst hb
    calc scratch = scratch.take delimiter.length ++ scratch.drop delimiter.length :=
          (List.take_append_drop _ _).symm
      _ = _ := by rw [head, h]

/-- Four bytes are a blank line when each is the one the blank line has. -/
theorem blank_iff (l : List Std.U8) (j : Nat) : BlankAt l j ↔
    l[j]? = some 13#u8 ∧ l[j + 1]? = some 10#u8 ∧ l[j + 2]? = some 13#u8 ∧
    l[j + 3]? = some 10#u8 := by
  unfold BlankAt
  have take4 : ∀ (r : List Std.U8), r.take 4 = [13#u8, 10#u8, 13#u8, 10#u8] ↔
      r[0]? = some 13#u8 ∧ r[1]? = some 10#u8 ∧ r[2]? = some 13#u8 ∧ r[3]? = some 10#u8 := by
    intro r
    match r with
    | [] => simp
    | [x] => simp
    | [x, y] => simp
    | [x, y, z] => simp
    | x :: y :: z :: w :: rest => simp [and_assoc]
  rw [take4]
  simp [List.getElem?_drop]

/-- The byte `x` found at the place `k` of the slice is the one the list has there. -/
theorem got (l : List Std.U8) (k : Nat) (inside : k < l.length) (x : Std.U8)
    (isx : x = l[k]) : l[k]? = some x := by
  subst isx; simp

/-- The loop of `block_step` finds the first blank line, or none. -/
theorem block_loop_spec (scratch : Slice Std.U8) :
    block_step_loop scratch (Slice.len scratch) 0#usize false ⦃ r =>
      (r.2 = true → BlankAt scratch.val r.1.val ∧ ∀ j, j < r.1.val → ¬ BlankAt scratch.val j) ∧
      (r.2 = false → ∀ j, ¬ BlankAt scratch.val j) ⦄ := by
  have len_is : (Slice.len scratch).val = scratch.length := by simp [Slice.len, Slice.length]
  have sl : scratch.length = scratch.val.length := rfl
  unfold block_step_loop
  apply loop.spec_decr_nat (fun q => scratch.length - q.1.val + (if q.2 then 0 else 1))
    (fun q => q.1.val ≤ scratch.length ∧
      (q.2 = true → BlankAt scratch.val q.1.val ∧ ∀ j, j < q.1.val → ¬ BlankAt scratch.val j) ∧
      (q.2 = false → ∀ j, j < q.1.val → ¬ BlankAt scratch.val j))
  · rintro ⟨i, found⟩ ⟨i_le, when_found, when_not⟩
    simp only at i_le when_found when_not ⊢
    unfold block_step_loop.body
    -- no blank line begins at or after `i` when fewer than four bytes are left from there
    have none_after : scratch.length < i.val + 4 → found = false → ∀ j, ¬ BlankAt scratch.val j := by
      intro short not_found j hb
      by_cases before : j < i.val
      · exact when_not not_found j before hb
      · have last := ((blank_iff _ _).1 hb).2.2.2
        obtain ⟨inb, _⟩ := List.getElem?_eq_some_iff.1 last
        have sl : scratch.length = scratch.val.length := rfl
        omega
    by_cases long : Slice.len scratch >= 4#usize
    · simp only [long, ite_true]
      step as ⟨ last, is_last ⟩
      by_cases room : i <= last
      · simp only [room, ite_true]
        by_cases was : found = true
        · simp only [was, ite_true]
          refine (WP.spec_ok _).mpr ⟨fun _ => when_found was, by simp [was]⟩
        · have not_found : found = false := by simpa using was
          simp only [was, Bool.false_eq_true, ite_false]
          have i_in : i.val + 3 < scratch.length := by scalar_tac
          have advance : ¬ BlankAt scratch.val i.val → ∀ j, j < i.val + 1 → ¬ BlankAt scratch.val j := by
            intro nb j hj
            by_cases below : j < i.val
            · exact when_not not_found j below
            · have : j = i.val := by omega
              subst this; exact nb
          step as ⟨ c0, is_c0 ⟩
          by_cases b0 : c0 = 13#u8
          · simp only [b0, ite_true]
            step as ⟨ i3, is_i3 ⟩
            step as ⟨ c1, is_c1 ⟩
            by_cases b1 : c1 = 10#u8
            · simp only [b1, ite_true]
              step as ⟨ i5, is_i5 ⟩
              step as ⟨ c2, is_c2 ⟩
              by_cases b2 : c2 = 13#u8
              · simp only [b2, ite_true]
                step as ⟨ i7, is_i7 ⟩
                step as ⟨ c3, is_c3 ⟩
                by_cases b3 : c3 = 10#u8
                · simp only [b3, ite_true]
                  have blank : BlankAt scratch.val i.val := by
                    rw [blank_iff]
                    refine ⟨?_, ?_, ?_, ?_⟩
                    · rw [got _ _ (by omega) c0 is_c0, b0]
                    · rw [got _ _ (by omega) c1 (by simpa [is_i3] using is_c1), b1]
                    · rw [got _ _ (by omega) c2 (by simpa [is_i5] using is_c2), b2]
                    · rw [got _ _ (by omega) c3 (by simpa [is_i7] using is_c3), b3]
                  refine (WP.spec_ok _).mpr ⟨by scalar_tac, ?_, ?_, ?_⟩
                  · intro _; exact ⟨blank, fun j hj => when_not not_found j hj⟩
                  · intro h; simp at h
                  · simp [not_found]
                · simp only [b3, Bool.false_eq_true, ite_false]
                  refine (WP.spec_ok _).mpr ⟨by scalar_tac, ?_, ?_, ?_⟩
                  · intro h; simp at h
                  · intro _
                    rw [is_i3]
                    apply advance
                    intro hb
                    have := ((blank_iff _ _).1 hb).2.2.2
                    rw [got _ _ (by omega) c3 (by simpa [is_i7] using is_c3)] at this
                    exact b3 (Option.some.inj this)
                  · simp [not_found]; scalar_tac
              · simp only [b2, Bool.false_eq_true, ite_false]
                refine (WP.spec_ok _).mpr ⟨by scalar_tac, ?_, ?_, ?_⟩
                · intro h; simp at h
                · intro _
                  rw [is_i3]
                  apply advance
                  intro hb
                  have := ((blank_iff _ _).1 hb).2.2.1
                  rw [got _ _ (by omega) c2 (by simpa [is_i5] using is_c2)] at this
                  exact b2 (Option.some.inj this)
                · simp [not_found]; scalar_tac
            · simp only [b1, Bool.false_eq_true, ite_false]
              refine (WP.spec_ok _).mpr ⟨by scalar_tac, ?_, ?_, ?_⟩
              · intro h; simp at h
              · intro _
                rw [is_i3]
                apply advance
                intro hb
                have := ((blank_iff _ _).1 hb).2.1
                rw [got _ _ (by omega) c1 (by simpa [is_i3] using is_c1)] at this
                exact b1 (Option.some.inj this)
              · simp [not_found]; scalar_tac
          · simp only [b0, Bool.false_eq_true, ite_false]
            step as ⟨ i3, is_i3 ⟩
            refine ⟨by scalar_tac, ?_, ?_, ?_⟩
            · intro h; simp at h
            · intro _
              rw [is_i3]
              apply advance
              intro hb
              have := ((blank_iff _ _).1 hb).1
              rw [got _ _ (by omega) c0 is_c0] at this
              exact b0 (Option.some.inj this)
            · simp [not_found]; scalar_tac
      · simp only [room, Bool.false_eq_true, ite_false]
        have gap : scratch.length < i.val + 4 := by scalar_tac
        refine (WP.spec_ok _).mpr ⟨?_, ?_⟩
        · intro f; exact when_found f
        · intro f; exact none_after gap f
    · simp only [long, Bool.false_eq_true, ite_false]
      have short : scratch.length < 4 := by scalar_tac
      refine (WP.spec_ok _).mpr ⟨?_, ?_⟩
      · intro f; exact when_found f
      · intro f; exact none_after (by omega) f
  · exact ⟨by simp, by simp, by simp⟩

/-- `block_step` ends the headers at the first blank line and bounds them. -/
theorem block_step_first_blank (scratch : Slice Std.U8) :
    block_step scratch ⦃ r =>
      match r with
      | Block.Found i => i.val ≤ 8192 ∧ BlankAt scratch.val i.val ∧
          ∀ j, j < i.val → ¬ BlankAt scratch.val j
      | Block.Need => scratch.length ≤ 8192 ∧ ∀ j, ¬ BlankAt scratch.val j
      | Block.TooLong => 8192 < scratch.length ∧ ∀ j, j ≤ 8192 → ¬ BlankAt scratch.val j ⦄ := by
  have cap : MAX_PART_HEADERS.val = 8192 := by simp [MAX_PART_HEADERS]
  have len_is : (Slice.len scratch).val = scratch.length := by simp [Slice.len, Slice.length]
  unfold block_step
  step with block_loop_spec scratch as ⟨ i, found, with_blank, without ⟩
  by_cases f : found = true
  · obtain ⟨blank, before⟩ := with_blank f
    have in_text : i.val + 3 < scratch.length := by
      have last := ((blank_iff _ _).1 blank).2.2.2
      obtain ⟨inb, _⟩ := List.getElem?_eq_some_iff.1 last
      have sl : scratch.length = scratch.val.length := rfl
      omega
    simp only [f, ite_true]
    by_cases big : i > MAX_PART_HEADERS
    · simp only [big, ite_true]
      refine (WP.spec_ok _).mpr ⟨by scalar_tac, fun j hj => before j (by scalar_tac)⟩
    · simp only [big, Bool.false_eq_true, ite_false]
      exact (WP.spec_ok _).mpr ⟨by scalar_tac, blank, before⟩
  · have not_found : found = false := by simpa using f
    have none_at := without not_found
    simp only [f, Bool.false_eq_true, ite_false]
    by_cases big : Slice.len scratch > MAX_PART_HEADERS
    · simp only [big, ite_true]
      exact (WP.spec_ok _).mpr ⟨by scalar_tac, fun j _ => none_at j⟩
    · simp only [big, Bool.false_eq_true, ite_false]
      exact (WP.spec_ok _).mpr ⟨by scalar_tac, none_at⟩

/-- A list that begins with the probe, as `begins` says it, begins with it as `BoundaryAt` says
it: a list of bytes is the same as the list of their numbers. -/
theorem begins_prefix (v : Slice Std.U8) (i hi : Nat) (probe : List Std.U8)
    (room : probe.length ≤ hi - i) (inside : hi ≤ v.length) :
    ((Win v i hi).take probe.length).map (Compare false) = probe.map (·.val) ↔
      (v.val.drop i).take probe.length = probe := by
  have win : (Win v i hi).take probe.length = (v.val.drop i).take probe.length := by
    simp only [Win, List.drop_take, List.take_take]
    congr 1
    omega
  have cmp : Compare false = fun b : Std.U8 => b.val := by funext b; simp [Compare]
  rw [win, cmp]
  constructor
  · intro h
    exact List.map_injective_iff.2 (fun a b hab => UScalar.eq_of_val_eq hab) h
  · intro h; rw [h]

/-- The two bytes before the place `i` of `l` are a carriage return and a line feed. -/
theorem line_end_iff (l : List Std.U8) (i : Nat) (two : 2 ≤ i) :
    (l.drop (i - 2)).take 2 = [13#u8, 10#u8] ↔ l[i - 2]? = some 13#u8 ∧ l[i - 1]? = some 10#u8 := by
  have take2 : ∀ (r : List Std.U8), r.take 2 = [13#u8, 10#u8] ↔
      r[0]? = some 13#u8 ∧ r[1]? = some 10#u8 := by
    intro r
    match r with
    | [] => simp
    | [x] => simp
    | x :: y :: rest => simp
  rw [take2]
  have : i - 2 + 1 = i - 1 := by omega
  simp [List.getElem?_drop, this]

/-- The place `i` of `l` is the beginning, or a carriage return and a line feed are just before
it. -/
def LineStart (l : List Std.U8) (i : Nat) : Prop :=
  i = 0 ∨ (2 ≤ i ∧ l[i - 2]? = some 13#u8 ∧ l[i - 1]? = some 10#u8)

/-- What `BoundaryAt` asks of the line, as bytes. -/
theorem line_start_boundary {l : List Std.U8} {i : Nat} (h : LineStart l i) :
    i = 0 ∨ (2 ≤ i ∧ (l.drop (i - 2)).take 2 = [13#u8, 10#u8]) := by
  rcases h with h | ⟨two, a, b⟩
  · exact Or.inl h
  · exact Or.inr ⟨two, (line_end_iff l i two).2 ⟨a, b⟩⟩

/-- And the way back. -/
theorem boundary_line_start {l : List Std.U8} {i : Nat}
    (h : i = 0 ∨ (2 ≤ i ∧ (l.drop (i - 2)).take 2 = [13#u8, 10#u8])) : LineStart l i := by
  rcases h with h | ⟨two, e⟩
  · exact Or.inl h
  · exact Or.inr ⟨two, ((line_end_iff l i two).1 e).1, ((line_end_iff l i two).1 e).2⟩

/-- The byte `x` read at the place `k` of the list is the one there (`k` named by a number `n`). -/
theorem got_at (l : List Std.U8) (k : Std.Usize) (n : Nat) (hk : k.val = n)
    (inside : k.val < l.length) (x : Std.U8) (isx : x = l[k.val]) : l[n]? = some x := by
  subst hk; exact got l k.val inside x isx

/-- `at_line_start` says whether `i` is the beginning or follows a line end. -/
@[step]
theorem at_line_start_spec (v : Slice Std.U8) (i : Std.Usize) :
    at_line_start v i ⦃ r => r = true ↔ LineStart v.val i.val ⦄ := by
  have sl : v.length = v.val.length := rfl
  have len_is : (Slice.len v).val = v.length := by simp [Slice.len, Slice.length]
  unfold at_line_start
  by_cases zero : i = 0#usize
  · rw [if_pos zero]
    refine (WP.spec_ok _).mpr ?_
    have : i.val = 0 := by scalar_tac
    simp [LineStart, this]
  · rw [if_neg zero]
    have nz : i.val ≠ 0 := by scalar_tac
    by_cases two : i >= 2#usize
    · rw [if_pos two]
      by_cases inside : i <= Slice.len v
      · rw [if_pos inside]
        have i_le : i.val ≤ v.val.length := by scalar_tac
        step as ⟨ i2, is_i2 ⟩
        step as ⟨ x, is_x ⟩
        have g0 : v.val[i.val - 2]? = some x :=
          got_at v.val i2 (i.val - 2) is_i2 (by omega) x is_x
        by_cases c : x = 13#u8
        · rw [if_pos c]
          step as ⟨ i4, is_i4 ⟩
          step as ⟨ y, is_y ⟩
          have g1 : v.val[i.val - 1]? = some y :=
            got_at v.val i4 (i.val - 1) is_i4 (by omega) y is_y
          simp only [decide_eq_true_eq]
          constructor
          · intro hy
            refine Or.inr ⟨by scalar_tac, ?_, ?_⟩
            · rw [g0, c]
            · rw [g1, hy]
          · rintro (h | ⟨_, a, b⟩)
            · exact absurd h nz
            · rw [g1] at b
              simpa using b
        · rw [if_neg c]
          refine (WP.spec_ok _).mpr ?_
          simp only [Bool.false_eq_true, false_iff]
          rintro (h | ⟨_, a, b⟩)
          · exact nz h
          · rw [g0] at a
            exact c (by simpa using a)
      · rw [if_neg inside]
        refine (WP.spec_ok _).mpr ?_
        simp only [Bool.false_eq_true, false_iff]
        rintro (h | ⟨_, a, b⟩)
        · exact nz h
        · have := (List.getElem?_eq_some_iff.1 b).1
          scalar_tac
    · rw [if_neg two]
      refine (WP.spec_ok _).mpr ?_
      simp only [Bool.false_eq_true, false_iff]
      rintro (h | ⟨t, _, _⟩)
      · exact nz h
      · scalar_tac

/-- A tail that is one of three is `Bad` exactly when it is neither of the other two. -/
theorem tail_post (r : Tail) (done next : Prop) (is_done : r = Tail.Done ↔ done)
    (is_next : r = Tail.Next ↔ next) (exclusive : ¬ (done ∧ next)) :
    (r = Tail.Done ↔ done) ∧ (r = Tail.Next ↔ next) ∧ (r = Tail.Bad ↔ ¬ done ∧ ¬ next) := by
  refine ⟨is_done, is_next, ?_⟩
  cases r <;> simp_all

/-- `delimiter_tail` judges the end of a delimiter exactly. -/
theorem delimiter_tail_exact (scratch delimiter : Slice Std.U8) :
    delimiter_tail scratch delimiter ⦃ r =>
      (r = Tail.Done ↔ scratch.val = delimiter.val ++ [45#u8, 45#u8]) ∧
      (r = Tail.Next ↔ scratch.val = delimiter.val ++ [13#u8, 10#u8]) ∧
      (r = Tail.Bad ↔ scratch.val ≠ delimiter.val ++ [45#u8, 45#u8] ∧
        scratch.val ≠ delimiter.val ++ [13#u8, 10#u8]) ⦄ := by
  have exclusive : ¬ (scratch.val = delimiter.val ++ [45#u8, 45#u8] ∧
      scratch.val = delimiter.val ++ [13#u8, 10#u8]) := by
    rintro ⟨h1, h2⟩
    rw [h1] at h2
    have := List.append_cancel_left h2
    simp at this
  have sl : scratch.length = scratch.val.length := rfl
  have dl : delimiter.length = delimiter.val.length := rfl
  have len_s : (Slice.len scratch).val = scratch.length := by simp [Slice.len, Slice.length]
  have len_d : (Slice.len delimiter).val = delimiter.length := by simp [Slice.len, Slice.length]
  -- the answer is `Bad` when the text cannot be the delimiter and two bytes
  have bad_when : (¬ (scratch.val = delimiter.val ++ [45#u8, 45#u8])) →
      (¬ (scratch.val = delimiter.val ++ [13#u8, 10#u8])) →
      (Tail.Bad = Tail.Done ↔ scratch.val = delimiter.val ++ [45#u8, 45#u8]) ∧
      (Tail.Bad = Tail.Next ↔ scratch.val = delimiter.val ++ [13#u8, 10#u8]) ∧
      (Tail.Bad = Tail.Bad ↔ scratch.val ≠ delimiter.val ++ [45#u8, 45#u8] ∧
        scratch.val ≠ delimiter.val ++ [13#u8, 10#u8]) := by
    intro n1 n2
    simp [n1, n2]
  have wrong_length : ∀ a b : Std.U8, scratch.length ≠ delimiter.length + 2 →
      ¬ (scratch.val = delimiter.val ++ [a, b]) := by
    intro a b wrong h
    have := congrArg List.length h
    simp at this
    omega
  unfold delimiter_tail
  by_cases short : Slice.len scratch < 2#usize
  · rw [if_pos short]
    refine (WP.spec_ok _).mpr (bad_when (wrong_length _ _ (by scalar_tac)) (wrong_length _ _ (by scalar_tac)))
  · rw [if_neg short]
    step as ⟨ rest, is_rest ⟩
    by_cases other : rest != Slice.len delimiter
    · rw [if_pos other]
      refine (WP.spec_ok _).mpr (bad_when (wrong_length _ _ ?_) (wrong_length _ _ ?_)) <;>
        (simp at other; scalar_tac)
    · rw [if_neg other]
      have right_length : scratch.length = delimiter.length + 2 := by
        simp at other; scalar_tac
      have room : (Slice.len delimiter).val ≤ scratch.length := by scalar_tac
      step as ⟨ b, is_b ⟩
      have b_iff : b = true ↔ scratch.val.take delimiter.val.length = delimiter.val := by
        rw [is_b]
        have := begins_prefix scratch 0 (Slice.len delimiter).val delimiter.val
          (by simp [len_d, dl]) (by scalar_tac)
        simpa [len_d, dl] using this
      by_cases same : b = true
      · rw [if_pos same]
        step as ⟨ first, is_first ⟩
        step as ⟨ i3, is_i3 ⟩
        step as ⟨ second, is_second ⟩
        have text : scratch.val = delimiter.val ++ [first, second] := by
          rw [split_tail]
          refine ⟨by omega, b_iff.mp same, ?_, ?_⟩
          · exact got_at scratch.val _ delimiter.length (by scalar_tac) (by scalar_tac) first is_first
          · exact got_at scratch.val i3 (delimiter.length + 1) (by scalar_tac) (by scalar_tac) second is_second
        have eq_iff : ∀ a b : Std.U8, scratch.val = delimiter.val ++ [a, b] ↔ first = a ∧ second = b := by
          intro a b
          rw [text]
          simp
        by_cases dash : first = 45#u8
        · rw [if_pos dash]
          by_cases dash2 : second = 45#u8
          · rw [if_pos dash2]
            refine (WP.spec_ok _).mpr (tail_post _ _ _ ?_ ?_ exclusive)
            · simp [eq_iff, dash, dash2]
            · simp [eq_iff, dash]
          · rw [if_neg dash2]
            refine (WP.spec_ok _).mpr (bad_when ?_ ?_)
            · rw [eq_iff]; simp [dash2]
            · rw [eq_iff]; intro ⟨h, _⟩; subst dash; simp at h
        · rw [if_neg dash]
          by_cases cr : first = 13#u8
          · rw [if_pos cr]
            by_cases lf : second = 10#u8
            · rw [if_pos lf]
              refine (WP.spec_ok _).mpr (tail_post _ _ _ ?_ ?_ exclusive)
              · simp [eq_iff]; intro h; subst cr; simp at h
              · simp [eq_iff, cr, lf]
            · rw [if_neg lf]
              refine (WP.spec_ok _).mpr (bad_when ?_ ?_)
              · rw [eq_iff]; intro ⟨h, _⟩; exact dash h
              · rw [eq_iff]; simp [lf]
          · rw [if_neg cr]
            refine (WP.spec_ok _).mpr (bad_when ?_ ?_)
            · rw [eq_iff]; intro ⟨h, _⟩; exact dash h
            · rw [eq_iff]; intro ⟨h, _⟩; exact cr h
      · rw [if_neg same]
        have not_prefix : ¬ scratch.val.take delimiter.val.length = delimiter.val := fun h => same (b_iff.mpr h)
        have no_text : ∀ a b : Std.U8, ¬ (scratch.val = delimiter.val ++ [a, b]) := by
          intro a b h
          apply not_prefix
          rw [h]
          simp
        exact (WP.spec_ok _).mpr (bad_when (no_text _ _) (no_text _ _))

/-- The loop of `preamble_step` finds the first boundary, or none. -/
theorem preamble_loop_spec (scratch probe : Slice Std.U8) (some_probe : 0 < probe.length) :
    preamble_step_loop scratch probe (Slice.len scratch) (Slice.len probe) 0#usize false ⦃ r =>
      (r.2 = true → BoundaryAt scratch.val probe.val r.1.val ∧
        ∀ j, j < r.1.val → ¬ BoundaryAt scratch.val probe.val j) ∧
      (r.2 = false → ∀ j, ¬ BoundaryAt scratch.val probe.val j) ⦄ := by
  have len_is : (Slice.len scratch).val = scratch.length := by simp [Slice.len, Slice.length]
  have n_is : (Slice.len probe).val = probe.length := by simp [Slice.len, Slice.length]
  have sl : scratch.length = scratch.val.length := rfl
  have pl : probe.length = probe.val.length := rfl
  unfold preamble_step_loop
  apply loop.spec_decr_nat (fun q => scratch.length - q.1.val + (if q.2 then 0 else 1))
    (fun q => q.1.val ≤ scratch.length ∧
      (q.2 = true → BoundaryAt scratch.val probe.val q.1.val ∧
        ∀ j, j < q.1.val → ¬ BoundaryAt scratch.val probe.val j) ∧
      (q.2 = false → ∀ j, j < q.1.val → ¬ BoundaryAt scratch.val probe.val j))
  · rintro ⟨i, found⟩ ⟨i_le, when_found, when_not⟩
    simp only at i_le when_found when_not ⊢
    unfold preamble_step_loop.body
    -- from a place with fewer than `n` bytes after it no boundary begins
    have none_after : scratch.length < i.val + probe.length → found = false →
        ∀ j, ¬ BoundaryAt scratch.val probe.val j := by
      intro short not_found j hb
      by_cases before : j < i.val
      · exact when_not not_found j before hb
      · have fits := hb.1
        have : probe.length ≤ scratch.length - j := by
          have := congrArg List.length fits
          simp at this
          omega
        omega
    by_cases fits : Slice.len probe <= Slice.len scratch
    · simp only [fits, ite_true]
      step as ⟨ last, is_last ⟩
      by_cases room : i <= last
      · simp only [room, ite_true]
        by_cases was : found = true
        · simp only [was, ite_true]
          exact (WP.spec_ok _).mpr ⟨fun _ => when_found was, by simp [was]⟩
        · have not_found : found = false := by simpa using was
          simp only [was, Bool.false_eq_true, ite_false]
          have advance : ¬ BoundaryAt scratch.val probe.val i.val →
              ∀ j, j < i.val + 1 → ¬ BoundaryAt scratch.val probe.val j := by
            intro nb j hj
            by_cases below : j < i.val
            · exact when_not not_found j below
            · have : j = i.val := by omega
              subst this; exact nb
          have i_in : i.val + probe.length ≤ scratch.length := by scalar_tac
          step as ⟨ line, is_line ⟩
          by_cases at_line : line = true
          · simp only [at_line, ite_true]
            step as ⟨ same, is_same ⟩
            by_cases here : same = true
            · simp only [here, ite_true]
              have at_text : (scratch.val.drop i.val).take probe.length = probe.val := by
                rw [← begins_prefix scratch i.val scratch.length probe.val (by omega) (le_refl _)]
                have := is_same.mp here
                simpa [len_is] using this
              have start : LineStart scratch.val i.val := is_line.mp at_line
              refine (WP.spec_ok _).mpr ⟨by scalar_tac, ?_, ?_, ?_⟩
              · intro _
                exact ⟨⟨at_text, line_start_boundary start⟩, fun j hj => when_not not_found j hj⟩
              · intro h; simp at h
              · simp [not_found]
            · simp only [here, Bool.false_eq_true, ite_false]
              step as ⟨ next, is_next ⟩
              have here' : same = false := by simpa using here
              have nb : ¬ BoundaryAt scratch.val probe.val i.val := by
                intro bd
                have : same = true := by
                  rw [is_same]
                  simpa [len_is] using (begins_prefix scratch i.val scratch.length probe.val (by omega) (le_refl _)).2 bd.1
                exact here this
              refine ⟨by scalar_tac, ?_, ?_, ?_⟩
              · intro h; simp at h
              · intro _; rw [is_next]; exact advance nb
              · simp [not_found]; scalar_tac
          · simp only [at_line, Bool.false_eq_true, ite_false]
            step as ⟨ next, is_next ⟩
            have nb : ¬ BoundaryAt scratch.val probe.val i.val := by
              intro bd
              have : line = true := is_line.mpr (boundary_line_start bd.2)
              exact at_line this
            refine ⟨by scalar_tac, ?_, ?_, ?_⟩
            · intro h; simp at h
            · intro _; rw [is_next]; exact advance nb
            · simp [not_found]; scalar_tac
      · simp only [room, Bool.false_eq_true, ite_false]
        have gap : scratch.length < i.val + probe.length := by scalar_tac
        exact (WP.spec_ok _).mpr ⟨fun f => when_found f, fun f => none_after gap f⟩
    · simp only [fits, Bool.false_eq_true, ite_false]
      have gap : scratch.length < i.val + probe.length := by scalar_tac
      exact (WP.spec_ok _).mpr ⟨fun f => when_found f, fun f => none_after gap f⟩
  · exact ⟨by simp, by simp, by simp⟩

/-- `preamble_step` finds the first boundary, and bounds the preamble. -/
theorem preamble_step_first_boundary : PreambleStepIsTheFirstBoundary := by
  intro scratch probe some_probe
  have cap : MAX_PREAMBLE.val = 4096 := by simp [MAX_PREAMBLE]
  have len_is : (Slice.len scratch).val = scratch.length := by simp [Slice.len, Slice.length]
  have n_is : (Slice.len probe).val = probe.length := by simp [Slice.len, Slice.length]
  unfold preamble_step
  step with preamble_loop_spec scratch probe some_probe as ⟨ i, found, with_boundary, without ⟩
  by_cases f : found = true
  · obtain ⟨boundary, before⟩ := with_boundary f
    rw [if_pos f]
    have within : i.val + probe.length ≤ scratch.val.length := by
      have l := congrArg List.length boundary.1
      have pl : probe.length = probe.val.length := rfl
      simp at l
      omega
    have hmax := scratch.property
    step as ⟨ e, is_e ⟩
    exact ⟨i.val, by scalar_tac, boundary, before⟩
  · have not_found : found = false := by simpa using f
    have none_at := without not_found
    rw [if_neg f]
    by_cases big : Slice.len scratch > MAX_PREAMBLE
    · rw [if_pos big]
      step as ⟨ rest, is_rest ⟩
      by_cases long : rest > Slice.len probe
      · rw [if_pos long]
        exact (WP.spec_ok _).mpr ⟨by scalar_tac, none_at⟩
      · rw [if_neg long]
        exact (WP.spec_ok _).mpr ⟨by scalar_tac, none_at⟩
    · rw [if_neg big]
      exact (WP.spec_ok _).mpr ⟨by scalar_tac, none_at⟩

end RangeCore
