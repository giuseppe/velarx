-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `read_digits` of crates/digest-core says, and `from_hex` and `encode`
-- which are made of the same loops: the digits are accepted exactly when there are twice as many as the
-- digest has bytes and every one is a lower-case hex digit, the bytes they stand for are written to the
-- output as `DecodedBytes` says, and a refusal names the length or the first fault as `DigitsFault`
-- says.
-- Why it is needed: every reader of Spec.lean ends with `read_digits`; this is where the loops are
-- turned into the sentences of the claims.
-- Read before this file: Spec.lean and Pieces.lean.
-- Notation: as in Pieces.lean; `Array.update a i v` is `a` with the byte `i` set to `v`.
import DigestCore.Pieces
open Aeneas Aeneas.Std Result velarx_digest_core
namespace DigestCore

/-- Every digit of `ds` from the place `a` up to, not including, the place `b` is a lower-case hex
digit (a place past the end counts as the number 0, which is none). -/
def AllHexIn (ds : List Nat) (a b : Nat) : Prop :=
  ∀ j, a ≤ j → j < b → IsLowerHex (ds.getD j 0)

/-- What the loop of `read_digits` has written after the places up to `j`: the bytes from `first` up
to, not including, `j` are decoded from the digits, and the others are what the output had. -/
def DecodedFrom (ds out out' : List Nat) (first j : Nat) : Prop :=
  ∀ k, out'[k]? =
    if first ≤ k ∧ k < j
    then some (16 * HexValue (ds.getD (2 * k) 0) + HexValue (ds.getD (2 * k + 1) 0))
    else out[k]?

/-- To be lower-case hex from the place `2j` is to be so at `2j` and `2j + 1` and from `2j + 2`. -/
theorem all_hex_one_more {ds : List Nat} {j n : Nat} (below : j < n) :
    AllHexIn ds (2 * j) (2 * n) ↔
      IsLowerHex (ds.getD (2 * j) 0) ∧ IsLowerHex (ds.getD (2 * j + 1) 0) ∧
        AllHexIn ds (2 * (j + 1)) (2 * n) := by
  unfold AllHexIn
  constructor
  · intro all
    exact ⟨all _ le_rfl (by omega), all _ (by omega) (by omega), fun k a b => all k (by omega) b⟩
  · rintro ⟨h1, h2, rest⟩ k from_k below_k
    rcases Nat.lt_or_ge k (2 * j + 1) with first | later
    · have : k = 2 * j := by omega
      rw [this]; exact h1
    · rcases Nat.lt_or_ge k (2 * j + 2) with second | later
      · have : k = 2 * j + 1 := by omega
        rw [this]; exact h2
      · exact rest k (by omega) below_k

/-- The two digits of a pair, each under 16, make the byte `16 * high + low`, the way the Rust code
shifts and ors them. -/
theorem shift_or_is_the_byte : ∀ a, a < 16 → ∀ b, b < 16 → ((a <<< 4) % U8.size ||| b) = 16 * a + b := by
  have size : U8.size = 256 := by scalar_tac
  rw [size]
  decide

/-- The digit of `ds` at the place `j` is the byte of the text at `digits + j`. -/
theorem digit_of_text (text : Slice Std.U8) (digits : Nat) (ds : List Nat)
    (hds : ds = Bytes (text.val.drop digits)) (j : Nat) (h : digits + j < text.length) :
    ds.getD j 0 = text.val[digits + j].val := by
  subst hds
  have : j < (text.val.drop digits).length := by
    have h2 : text.val.length = text.length := rfl
    simp only [List.length_drop]; omega
  simp only [Bytes, List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_drop,
    List.getElem?_eq_getElem h]
  rfl

/-- The loop of `read_digits`, started at the pair `i` with the answer `ok1` of what was read
before, answers `true` exactly when `ok1` is true and every digit from `2i` to `2n` is a lower-case
hex digit; and then it has written the bytes `i` to `n` of the output from the digits. -/
theorem read_digits_loop_says (text : Slice Std.U8) (digits n : Std.Usize)
    (out : Array Std.U8 64#usize) (i : Std.Usize) (ok1 : Bool) (ds : List Nat)
    (hds : ds = Bytes (text.val.drop digits.val)) (fits : digits.val + 2 * n.val ≤ text.length)
    (small : n.val ≤ 64) (inside : i.val ≤ n.val) :
    read_digits_loop text digits out n i ok1 ⦃ q =>
      (q.2 = true ↔ ok1 = true ∧ AllHexIn ds (2 * i.val) (2 * n.val)) ∧
      (q.2 = true → DecodedFrom ds (Bytes out.val) (Bytes q.1.val) i.val n.val) ⦄ := by
  unfold read_digits_loop
  apply loop.spec_decr_nat (fun (q : Array Std.U8 64#usize × Std.Usize × Bool) => n.val - q.2.1.val)
    (fun (q : Array Std.U8 64#usize × Std.Usize × Bool) => q.2.1.val ≤ n.val ∧ i.val ≤ q.2.1.val ∧
      ((q.2.2 = true ∧ AllHexIn ds (2 * q.2.1.val) (2 * n.val)) ↔
        (ok1 = true ∧ AllHexIn ds (2 * i.val) (2 * n.val))) ∧
      (q.2.2 = true → DecodedFrom ds (Bytes out.val) (Bytes q.1.val) i.val q.2.1.val))
    (fun (r : Array Std.U8 64#usize × Bool) =>
      (r.2 = true ↔ ok1 = true ∧ AllHexIn ds (2 * i.val) (2 * n.val)) ∧
      (r.2 = true → DecodedFrom ds (Bytes out.val) (Bytes r.1.val) i.val n.val))
  · rintro ⟨out1, j, ok2⟩ ⟨j_inside, from_i, inv, written⟩
    simp only at j_inside from_i inv written ⊢
    unfold read_digits_loop.body
    split
    · rename_i below
      split
      · rename_i still_ok
        have below : j.val < n.val := by scalar_tac
        step as ⟨ i1, h1 ⟩
        step as ⟨ i2, h2 ⟩
        step as ⟨ b1, hb1 ⟩
        step as ⟨ o, ho, ho_none ⟩
        step as ⟨ i4, h4 ⟩
        step as ⟨ i5, h5 ⟩
        step as ⟨ b2, hb2 ⟩
        step as ⟨ o1, ho1, ho1_none ⟩
        have d1 : ds.getD (2 * j.val) 0 = b1.val := by
          rw [digit_of_text text digits.val ds hds _ (by scalar_tac), hb1]
          congr 2; scalar_tac
        have d2 : ds.getD (2 * j.val + 1) 0 = b2.val := by
          rw [digit_of_text text digits.val ds hds _ (by scalar_tac), hb2]
          congr 2; scalar_tac
        by_cases hex1 : IsLowerHex b1.val
        · obtain ⟨hi, rfl, hv1⟩ := ho hex1
          by_cases hex2 : IsLowerHex b2.val
          · obtain ⟨lo, rfl, hv2⟩ := ho1 hex2
            simp only []
            step as ⟨ i7, h7 ⟩
            step as ⟨ i8, h8 ⟩
            have hi_small : hi.val < 16 := by rw [hv1]; exact (hex_value_of_digit hex1).1
            have lo_small : lo.val < 16 := by rw [hv2]; exact (hex_value_of_digit hex2).1
            have byte : i8.val = 16 * HexValue (ds.getD (2 * j.val) 0) +
                HexValue (ds.getD (2 * j.val + 1) 0) := by
              rw [d1, d2, ← hv1, ← hv2, h8, UScalar.val_or, h7]
              exact shift_or_is_the_byte _ hi_small _ lo_small
            step as ⟨ out2, hout2 ⟩
            step as ⟨ next, hnext ⟩
            have more := (all_hex_one_more (ds := ds) below)
            refine ⟨by scalar_tac, by scalar_tac, ?_, fun _ k => ?_, by scalar_tac⟩
            · rw [hnext, ← inv, more]
              simp only [still_ok, true_and, d1, d2, hex1, hex2, true_and]
            · rw [hnext, hout2]
              have w := written still_ok k
              simp only [Bytes, List.getElem?_map] at w ⊢
              rw [Std.Array.set_val_eq, List.getElem?_set]
              by_cases at_j : j.val = k
              · have room : j.val < out1.val.length := by have := out1.property; scalar_tac
                subst at_j
                have in_range : i.val ≤ j.val ∧ j.val < j.val + 1 := ⟨from_i, by omega⟩
                have j64 : j.val < 64 := by scalar_tac
                simp [j64, in_range, byte]
              · have same_range : (↑i ≤ k ∧ k < ↑j + 1) ↔ (↑i ≤ k ∧ k < ↑j) := by omega
                simp only [at_j, ite_false, same_range]
                exact w
          · have bad : ¬ AllHexIn ds (2 * j.val) (2 * n.val) := by
              rw [all_hex_one_more below]
              rintro ⟨_, second, _⟩
              rw [d2] at second
              exact hex2 second
            rw [ho1_none hex2]
            simp only []
            step as ⟨ next, hnext ⟩
            refine ⟨by scalar_tac, by scalar_tac, ?_, fun h => by simp at h, by scalar_tac⟩
            simp only [Bool.false_eq_true, false_and, false_iff]
            exact fun R => bad (inv.2 R).2
        · have bad : ¬ AllHexIn ds (2 * j.val) (2 * n.val) := by
            rw [all_hex_one_more below]
            rintro ⟨first, _, _⟩
            rw [d1] at first
            exact hex1 first
          rw [ho_none hex1]
          simp only []
          step as ⟨ next, hnext ⟩
          refine ⟨by scalar_tac, by scalar_tac, ?_, fun h => by simp at h, by scalar_tac⟩
          simp only [Bool.false_eq_true, false_and, false_iff]
          exact fun R => bad (inv.2 R).2
      · rename_i stopped
        simp only [WP.spec_ok]
        have not_ok : ok2 = false := by simpa using stopped
        subst not_ok
        refine ⟨?_, fun h => by simp at h⟩
        simp only [Bool.false_eq_true, false_and, false_iff] at inv ⊢
        exact inv
    · rename_i finished
      simp only [WP.spec_ok]
      have at_end : j.val = n.val := by scalar_tac
      refine ⟨?_, fun ok => by rw [← at_end]; exact written ok⟩
      rw [← inv]
      have nothing : AllHexIn ds (2 * j.val) (2 * n.val) := fun k a b => by omega
      simp only [nothing, and_true]
  · refine ⟨inside, le_refl _, Iff.rfl, fun _ k => ?_⟩
    simp only [Bytes, List.getElem?_map]
    have empty : ¬ (i.val ≤ k ∧ k < i.val) := by omega
    simp only [empty, ite_false]

/-- Every place of `ds` up to its length is lower-case hex exactly when every element is. -/
theorem all_hex_in_all (ds : List Nat) : AllHexIn ds 0 ds.length ↔ ∀ b ∈ ds, IsLowerHex b := by
  unfold AllHexIn
  constructor
  · intro all b mem
    obtain ⟨j, hj, rfl⟩ := List.getElem_of_mem mem
    have := all j (Nat.zero_le _) hj
    simpa [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem hj] using this
  · intro all j _ below
    have := all (ds[j]) (List.getElem_mem below)
    simpa [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem below] using this

/-- `read_digits` accepts the digits exactly when they are the digits of the algorithm, writes the
bytes they stand for, and refuses with the fault `DigitsFault` names. -/
theorem read_digits_says (text : Slice Std.U8) (digits : Std.Usize) (alg : Alg)
    (out : Array Std.U8 64#usize) (inside : digits.val ≤ text.length) :
    read_digits text digits alg out ⦃ q =>
      (q.1 = core.result.Result.Ok () ↔ Digits alg (Bytes (text.val.drop digits.val))) ∧
      (∀ e, q.1 = core.result.Result.Err e ↔
        DigitsFault alg digits.val (Bytes (text.val.drop digits.val)) e) ∧
      (q.1 = core.result.Result.Ok () →
        DecodedBytes alg (Bytes (text.val.drop digits.val)) (Bytes out.val) (Bytes q.2.val)) ⦄ := by
  have ds_length : (Bytes (text.val.drop digits.val)).length = text.length - digits.val := by
    simp [Bytes]
  have bytes_small : AlgBytes alg ≤ 64 := by cases alg <;> simp [AlgBytes]
  unfold read_digits
  step as ⟨ n, hn ⟩
  step as ⟨ got, hgot ⟩
  step as ⟨ twice, htwice ⟩
  split
  · rename_i wrong_length
    simp only [WP.spec_ok]
    have different : (Bytes (text.val.drop digits.val)).length ≠ 2 * AlgBytes alg := by
      rw [ds_length]; scalar_tac
    refine ⟨?_, fun e => ?_, fun h => by simp at h⟩
    · simp only [reduceCtorEq, false_iff]
      exact fun digits_ok => different digits_ok.1
    · simp only [core.result.Result.Err.injEq, DigitsFault, different, ne_eq, not_false_eq_true,
        true_and, false_and, or_false]
      constructor
      · rintro rfl
        exact ⟨_, _, _, rfl, by simp, by simp [ds_length]; scalar_tac, by scalar_tac⟩
      · rintro ⟨d, g, w, rfl, hd, hg, hw⟩
        have : Error.Length alg d g w = Error.Length alg digits got twice := by
          rw [UScalar.eq_of_val_eq hd, UScalar.eq_of_val_eq (by scalar_tac : g.val = got.val),
            UScalar.eq_of_val_eq (by scalar_tac : w.val = twice.val)]
        exact this.symm
  · rename_i right_length
    have right_length : (Bytes (text.val.drop digits.val)).length = 2 * AlgBytes alg := by
      rw [ds_length]; scalar_tac
    step with read_digits_loop_says text digits n out 0#usize true (Bytes (text.val.drop digits.val))
      rfl (by scalar_tac) (by scalar_tac) (by simp) as ⟨ out1, ok1, hq_ok, hq_written ⟩
    have hn' : (2 * n.val) = (Bytes (text.val.drop digits.val)).length := by scalar_tac
    have all_iff : AllHexIn (Bytes (text.val.drop digits.val)) (2 * (0#usize).val) (2 * n.val) ↔
        ∀ b ∈ Bytes (text.val.drop digits.val), IsLowerHex b := by
      rw [← all_hex_in_all, hn']
      simp
    have hq_ok' : ok1 = true ↔ ∀ b ∈ Bytes (text.val.drop digits.val), IsLowerHex b :=
      ⟨fun h => all_iff.1 (hq_ok.1 h), fun h => hq_ok.2 (all_iff.2 h)⟩
    split
    · rename_i good
      simp only [WP.spec_ok]
      replace hq_ok := hq_ok'.1 good
      refine ⟨iff_of_true trivial ⟨right_length, hq_ok⟩, fun e => ?_, fun _ k => ?_⟩
      · simp only [reduceCtorEq, false_iff, DigitsFault]
        rintro (⟨wrong, _⟩ | ⟨_, ⟨b, mem, bad⟩, _⟩)
        · exact wrong right_length
        · exact bad (hq_ok b mem)
      · have := hq_written good k
        simp only [Nat.zero_le, true_and] at this
        rw [this]
        have n_is : n.val = AlgBytes alg := hn
        rw [n_is]
    · rename_i bad
      simp only [WP.spec_ok]
      have not_all : ¬ ∀ b ∈ Bytes (text.val.drop digits.val), IsLowerHex b :=
        fun all => bad (hq_ok'.2 all)
      have some_bad : ∃ b ∈ Bytes (text.val.drop digits.val), ¬ IsLowerHex b := by
        by_contra none_bad
        exact not_all (fun b mem => by by_contra not_hex; exact none_bad ⟨b, mem, not_hex⟩)
      refine ⟨?_, fun e => ?_, fun h => by simp at h⟩
      · simp only [reduceCtorEq, false_iff]
        exact fun digits_ok => not_all digits_ok.2
      · simp only [core.result.Result.Err.injEq, DigitsFault]
        constructor
        · rintro rfl
          exact Or.inr ⟨right_length, some_bad, _, rfl, rfl⟩
        · rintro (⟨wrong, _⟩ | ⟨_, _, d, rfl, hd⟩)
          · exact absurd right_length wrong
          · rw [UScalar.eq_of_val_eq hd]

end DigestCore
