-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the claims about names: `DepthIsTheNumberOfComponents`,
-- `TooDeepIsDepthAboveTheLimit` and `CheckNamesAcceptsExactlyTheGoodNames` (Spec.lean).
--
-- The two loops of the Rust (`has_nul`, `depth`) walk the path byte by byte.  Each is proved by
-- saying what is true after `i` bytes (the invariant) and that the next byte keeps it:
--   - `has_nul`: the answer so far is "there is a NUL among the first `i` bytes";
--   - `depth`: the Rust keeps three small numbers instead of the piece it is reading (its length,
--     and whether it is exactly `.`); the invariant says there is a piece (`cur`) of that length,
--     that is `.` exactly when the flag says so, and that the components counted so far, plus
--     those `componentsFrom` finds in the bytes that are left, are all the components of the path.
-- Neither loop can overflow: the counts are never above the bytes read.
--
-- Read before this file: the statements in Spec.lean (`components`, `componentsFrom`).
--
-- Notation: as in Flags.lean; `loop.spec_decr_nat` is Aeneas's rule for a loop: an invariant, kept
-- by the body, and a number that goes down on each turn (so the loop ends); `l.drop i` is the
-- list `l` without its first `i` elements, `l.take i` its first `i`.
import TarCore.Spec

open Aeneas Aeneas.Std Result velarx_tar_core

namespace TarCore

/-- The loop of `has_nul` ends with "there is a NUL in the path" exactly when there is one: after
`i` bytes its answer is whether there is one among them. -/
@[step]
theorem has_nul_loop_is (path : Slice Std.U8) :
    has_nul_loop path false 0#usize ⦃ r => (r = true ↔ 0#u8 ∈ path.val) ⦄ := by
  unfold has_nul_loop
  apply loop.spec_decr_nat (fun s => path.length - s.2.val)
    (fun s => s.2.val ≤ path.length ∧ (s.1 = true ↔ 0#u8 ∈ path.val.take s.2.val))
  · intro ⟨found, i⟩ ⟨hi, hf⟩
    simp only [has_nul_loop.body, Slice.len]
    split
    · rename_i inside
      have hlt : i.val < path.val.length := by scalar_tac
      step as ⟨ b, hb ⟩
      step as ⟨ i1, hi1 ⟩
      refine ⟨by scalar_tac, ?_, by scalar_tac⟩
      rw [hi1, List.take_add_one, List.getElem?_eq_getElem hlt]
      simp only [List.mem_append, Option.toList_some, List.mem_singleton, Bool.or_eq_true, decide_eq_true_eq]
      rw [hf]
      constructor
      · rintro (h | h)
        · exact Or.inl h
        · exact Or.inr (by rw [← h, hb])
      · rintro (h | h)
        · exact Or.inl h
        · exact Or.inr (by rw [hb, h])
    · rename_i outside
      simp only [Std.WP.spec_ok]
      have : i.val = path.val.length := by scalar_tac
      rw [hf, this, List.take_length]
  · simp

/-- A `/` ends the piece: it counts if it is a component, and the next piece starts empty. -/
theorem componentsFrom_slash (cur rest : List Std.U8) :
    componentsFrom cur (47#u8 :: rest) = pieceCount cur + componentsFrom [] rest := by
  simp [componentsFrom]

/-- Any other byte goes on the piece. -/
theorem componentsFrom_byte (cur rest : List Std.U8) (b : Std.U8) (not_slash : b ≠ 47#u8) :
    componentsFrom cur (b :: rest) = componentsFrom (cur ++ [b]) rest := by
  simp [componentsFrom, not_slash]

/-- The loop of `depth` keeps its invariant (see the top of the file) and ends with the count of
the components of the path. -/
@[step]
theorem depth_loop_is (path : Slice Std.U8) :
    depth_loop path 0#usize 0#usize false 0#usize ⦃ r =>
      ∃ cur : List Std.U8, r.2.1.val = cur.length ∧ (r.2.2 = true ↔ cur = [46#u8]) ∧
        r.1.val + r.2.1.val ≤ path.length ∧ r.1.val + pieceCount cur = components path.val ⦄ := by
  unfold depth_loop
  apply loop.spec_decr_nat (fun s => path.length - s.2.2.2.val)
    (fun s => s.2.2.2.val ≤ path.length ∧ ∃ cur : List Std.U8, s.2.1.val = cur.length ∧
      (s.2.2.1 = true ↔ cur = [46#u8]) ∧ s.1.val + s.2.1.val ≤ s.2.2.2.val ∧
      s.1.val + componentsFrom cur (path.val.drop s.2.2.2.val) = components path.val)
  · intro ⟨count, len, dot, i⟩ ⟨hi, cur, hlen, hdot, hsum, hcount⟩
    simp only [depth_loop.body, Slice.len]
    split
    · rename_i inside
      have hlt : i.val < path.val.length := by scalar_tac
      step as ⟨ b, hb ⟩
      have hdrop : path.val.drop i.val = b :: path.val.drop (i.val + 1) := by
        rw [List.drop_eq_getElem_cons hlt, hb]
      simp only at hi hlen hdot hsum hcount
      rw [hdrop] at hcount
      by_cases slash : b = 47#u8
      · -- a `/` ends the piece
        rw [slash, componentsFrom_slash] at hcount
        simp only [slash, ite_true]
        split
        · rename_i long
          split
          · -- the piece is `.`: it is not a component
            rename_i isdot
            have hcur : cur = [46#u8] := hdot.mp (by simpa using isdot)
            step as ⟨ i1, hi1 ⟩
            refine ⟨by scalar_tac, ⟨[], by simp, by simp, by scalar_tac, ?_⟩, by scalar_tac⟩
            rw [hi1]
            simpa [pieceCount, hcur] using hcount
          · -- a piece that is not `.`: one more component
            rename_i isdot
            step as ⟨ c1, hc1 ⟩
            step as ⟨ i1, hi1 ⟩
            have hne : cur ≠ [] := by
              rintro rfl; simp at hlen; scalar_tac
            have hne1 : cur ≠ [46#u8] := fun h => isdot (by simpa using hdot.mpr h)
            refine ⟨by scalar_tac, ⟨[], by simp, by simp, by scalar_tac, ?_⟩, by scalar_tac⟩
            rw [hi1, hc1]
            simp only [pieceCount, hne, hne1, or_self, ite_false] at hcount
            omega
        · -- nothing since the last `/`
          rename_i long
          step as ⟨ i1, hi1 ⟩
          have hnil : cur = [] := by
            apply List.eq_nil_of_length_eq_zero; scalar_tac
          refine ⟨by scalar_tac, ⟨[], by simp, by simp, by scalar_tac, ?_⟩, by scalar_tac⟩
          rw [hi1]
          simpa [pieceCount, hnil] using hcount
      · -- any other byte goes on the piece
        rw [componentsFrom_byte _ _ _ slash] at hcount
        simp only [slash, ite_false]
        split
        · -- the first byte of a piece: it is `.` if the byte is
          rename_i first
          have hnil : cur = [] := by
            apply List.eq_nil_of_length_eq_zero; scalar_tac
          step as ⟨ len2, hlen2 ⟩
          step as ⟨ i1, hi1 ⟩
          refine ⟨by scalar_tac, ⟨cur ++ [b], by simp; scalar_tac, ?_, by scalar_tac, by rw [hi1]; exact hcount⟩, by scalar_tac⟩
          simp [hnil]
        · -- a later byte: the piece is longer than `.`
          rename_i later
          step as ⟨ len2, hlen2 ⟩
          step as ⟨ i1, hi1 ⟩
          have hne : cur ≠ [] := by
            rintro rfl; simp at hlen; scalar_tac
          refine ⟨by scalar_tac, ⟨cur ++ [b], by simp; scalar_tac, ?_, by scalar_tac, by rw [hi1]; exact hcount⟩, by scalar_tac⟩
          simp
          intro h
          apply hne
          have hl := congrArg List.length h
          simp at hl
          exact hl
    · rename_i outside
      have : i.val = path.val.length := by scalar_tac
      simp only [Std.WP.spec_ok]
      refine ⟨cur, hlen, hdot, by scalar_tac, ?_⟩
      rw [this, List.drop_length] at hcount
      simpa [componentsFrom] using hcount
  · refine ⟨by simp, [], by simp, by simp, by simp, ?_⟩
    simp [components]

/-- `depth` returns, and is the number of components, never above the bytes. -/
@[step]
theorem depth_spec (path : Slice Std.U8) :
    depth path ⦃ r => r.val = components path.val ∧ r.val ≤ path.length ⦄ := by
  unfold depth
  step as ⟨ count, len, dot, cur, hlen, hdot, hsum, hcount ⟩
  split
  · rename_i long
    split
    · rename_i isdot
      have hcur : cur = [46#u8] := hdot.mp (by simpa using isdot)
      simp only [Std.WP.spec_ok]
      refine ⟨?_, by scalar_tac⟩
      simpa [pieceCount, hcur] using hcount
    · rename_i isdot
      step as ⟨ c1, hc1 ⟩
      have hne : cur ≠ [] := by
        rintro rfl; simp at hlen; scalar_tac
      have hne1 : cur ≠ [46#u8] := fun h => isdot (by simpa using hdot.mpr h)
      simp only [pieceCount, hne, hne1, or_self, ite_false] at hcount
      constructor <;> scalar_tac
  · rename_i short
    have hnil : cur = [] := by
      apply List.eq_nil_of_length_eq_zero; scalar_tac
    simp only [Std.WP.spec_ok]
    refine ⟨?_, by scalar_tac⟩
    simpa [pieceCount, hnil] using hcount

/-- As Spec.lean says. -/
theorem depth_is_the_number_of_components : DepthIsTheNumberOfComponents := depth_spec

/-- `too_deep` says yes exactly when `depth` is above 512. -/
@[step]
theorem too_deep_spec (path : Slice Std.U8) :
    too_deep path ⦃ r => (r = true ↔ 512 < components path.val) ⦄ := by
  unfold too_deep
  step as ⟨ d, hd, _ ⟩
  have hmax : MAX_PATH_DEPTH.val = 512 := by unfold MAX_PATH_DEPTH; rfl
  simp only [decide_eq_true_eq]
  constructor <;> intro h <;> scalar_tac

/-- As Spec.lean says. -/
theorem too_deep_is_depth_above_the_limit : TooDeepIsDepthAboveTheLimit := too_deep_spec

/-- `has_nul` is the loop started at the first byte. -/
@[step]
theorem has_nul_spec (path : Slice Std.U8) :
    has_nul path ⦃ r => (r = true ↔ 0#u8 ∈ path.val) ⦄ := has_nul_loop_is path

/-- `check_names` goes through its four checks in order: the lengths, the depth, the NUL. -/
theorem check_names_accepts_exactly_the_good_names : CheckNamesAcceptsExactlyTheGoodNames := by
  intro path link
  unfold check_names
  have hn : MAX_NAME_LEN.val = 4096 := by unfold MAX_NAME_LEN; trivial
  simp only [Slice.len]
  split
  · -- the path is too long
    rename_i long
    simp only [Std.WP.spec_ok]
    have : 4096 < path.length := by scalar_tac
    refine ⟨⟨fun h => (by cases h), fun h => absurd h.1 (by omega)⟩, fun _ => trivial,
      fun h => absurd h (by omega), fun h => absurd h (by omega)⟩
  split
  · -- the link is too long
    rename_i path_ok link_long
    simp only [Std.WP.spec_ok]
    have : 4096 < link.length := by scalar_tac
    refine ⟨⟨fun h => (by cases h), fun h => absurd h.2.1 (by omega)⟩, fun _ => trivial,
      fun _ h => absurd h (by omega), fun _ h => absurd h (by omega)⟩
  · rename_i path_ok link_ok
    have hp : path.length ≤ 4096 := by scalar_tac
    have hl : link.length ≤ 4096 := by scalar_tac
    step as ⟨ deep, hdeep ⟩
    split
    · -- too many components
      rename_i yes
      simp only [Std.WP.spec_ok]
      have hd : 512 < components path.val := hdeep.mp yes
      refine ⟨⟨fun h => (by cases h), fun h => absurd h.2.2.1 (by omega)⟩, fun h => absurd h (by omega),
        fun _ _ _ => trivial, fun _ _ h => absurd h (by omega)⟩
    · rename_i no
      have hd : components path.val ≤ 512 := by
        have := mt hdeep.mpr (by simpa using no)
        omega
      step as ⟨ nul, hnul ⟩
      split
      · rename_i yes
        simp only [Std.WP.spec_ok]
        have hin : 0#u8 ∈ path.val := hnul.mp yes
        refine ⟨⟨fun h => (by cases h), fun h => absurd hin h.2.2.2⟩, fun h => absurd h (by omega),
          fun _ _ h => absurd h (by omega), fun _ _ _ _ => trivial⟩
      · rename_i no_nul
        simp only [Std.WP.spec_ok]
        have hout : 0#u8 ∉ path.val := fun h => no_nul (hnul.mpr h)
        refine ⟨⟨fun _ => ⟨hp, hl, hd, hout⟩, fun _ => trivial⟩, fun h => absurd h (by omega),
          fun _ _ h => absurd h (by omega), fun _ _ _ h => absurd h hout⟩

end TarCore
