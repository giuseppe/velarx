-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what the small functions of crates/digest-core say: the table (`alg_name`,
-- `alg_len`), `has_at` (is a literal at a place of the text), `first_colon` (where the first `:`
-- is), `nibble` and `digit` (a hex digit and its value), `is_hex_byte`.
-- Why it is needed: the readers of Spec.lean are made of them; each is turned here, once, into a
-- sentence about lists of numbers, and the files after this one only use the sentence.
-- Read before this file: Spec.lean, and the functions in src/lib.rs.
-- Notation: `f x ⦃ r => P r ⦄` is "the Rust function `f` returns on `x`, and its answer `r` satisfies
-- `P r`"; `loop.spec_decr_nat` proves that a loop returns because a number goes down at each turn
-- and a fact (the invariant) is kept by each turn; `step as ⟨ x, hx ⟩` runs one Rust line and names
-- its result `x` and what is known of it `hx`; `l1 <+: l2` is "l1 is the beginning of l2".
import DigestCore.Spec
open Aeneas Aeneas.Std Result velarx_digest_core
namespace DigestCore

/-- The bytes of the constant `SHA256` are `sha256`. -/
theorem sha256_is_sha256 : Bytes SHA256.val = AlgName Alg.Sha256 := by
  unfold SHA256 AlgName Ascii Bytes
  rfl

/-- The bytes of the constant `SHA512` are `sha512`. -/
theorem sha512_is_sha512 : Bytes SHA512.val = AlgName Alg.Sha512 := by
  unfold SHA512 AlgName Ascii Bytes
  rfl

/-- The bytes of the constant `FSVERITY` are `fsverity-`. -/
theorem fsverity_is_fsverity : Bytes FSVERITY.val = Ascii "fsverity-" := by
  unfold FSVERITY Ascii Bytes
  rfl

/-- The bytes of the constant `BLOCK_12` are `-12`. -/
theorem block_12_is_minus_12 : Bytes BLOCK_12.val = Ascii "-12" := by
  unfold BLOCK_12 Ascii Bytes
  rfl

/-- The constant `NOTHING` has no bytes. -/
theorem nothing_is_empty : NOTHING.val = [] := by
  unfold NOTHING
  rfl

/-- `alg_name` answers the name of the algorithm. -/
@[step] theorem alg_name_says (a : Alg) : alg_name a ⦃ n => Bytes n.val = AlgName a ⦄ := by
  cases a <;> simp [alg_name, sha256_is_sha256, sha512_is_sha512]

/-- `alg_len` answers the number of bytes of a digest of the algorithm. -/
@[step] theorem alg_len_says (a : Alg) : alg_len a ⦃ n => n.val = AlgBytes a ⦄ := by
  cases a <;> simp [alg_len, AlgBytes]

/-- `x` and `y` are the same byte exactly when their numbers are. -/
theorem same_byte (x y : Std.U8) : (x = y) ↔ x.val = y.val := by
  constructor
  · intro h; rw [h]
  · intro h; exact UScalar.eq_of_val_eq h

/-- The loop of `has_at`, started at the place `i` of the literal with the answer `same` of what was
compared before, answers `true` exactly when `same` is true and what is left of the literal is the
beginning of the text from there.  (The text has room for the whole literal at `pos`.) -/
theorem has_at_loop_says (text lit : Slice Std.U8) (pos i : Std.Usize) (same : Bool)
    (room : pos.val + lit.length ≤ text.length) (inside : i.val ≤ lit.length) :
    has_at_loop text pos lit i same ⦃ r =>
      (r = true ↔ same = true ∧ lit.val.drop i.val <+: text.val.drop (pos.val + i.val)) ⦄ := by
  unfold has_at_loop
  apply loop.spec_decr_nat (fun q => lit.length - q.1.val)
    (fun q => q.1.val ≤ lit.length ∧
      ((q.2 = true ∧ lit.val.drop q.1.val <+: text.val.drop (pos.val + q.1.val)) ↔
        (same = true ∧ lit.val.drop i.val <+: text.val.drop (pos.val + i.val))))
    (fun r => (r = true ↔ same = true ∧ lit.val.drop i.val <+: text.val.drop (pos.val + i.val)))
  · rintro ⟨j, s⟩ ⟨j_inside, inv⟩
    simp only at j_inside inv ⊢
    unfold has_at_loop.body
    have lit_len : (Slice.len lit).val = lit.length := rfl
    dsimp only
    split
    · rename_i below
      split
      · rename_i still_same
        have below : j.val < lit.length := by scalar_tac
        step as ⟨ at_text, at_text_post ⟩
        step as ⟨ x, hx ⟩
        step as ⟨ y, hy ⟩
        step as ⟨ next, hnext ⟩
        refine ⟨by scalar_tac, ?_, by scalar_tac⟩
        -- the byte `j` of the literal is compared with the byte `pos + j` of the text
        have text_below : pos.val + j.val < text.length := by scalar_tac
        have lit_cons : lit.val.drop j.val = lit.val[j.val] :: lit.val.drop (j.val + 1) :=
          List.drop_eq_getElem_cons below
        have text_cons : text.val.drop (pos.val + j.val) =
            text.val[pos.val + j.val] :: text.val.drop (pos.val + j.val + 1) :=
          List.drop_eq_getElem_cons text_below
        have x_is : x = text.val[pos.val + j.val] := by
          simp only [hx, at_text_post]
        have y_is : y = lit.val[j.val] := by rw [hy]
        rw [← inv, hnext, lit_cons, text_cons, List.cons_prefix_cons, still_same, x_is, y_is]
        simp only [same_byte, decide_eq_true_eq, true_and, show pos.val + (j.val + 1) = pos.val + j.val + 1 by omega]
        constructor
        · rintro ⟨eq, rest⟩; exact ⟨eq.symm, rest⟩
        · rintro ⟨eq, rest⟩; exact ⟨eq.symm, rest⟩
      · rename_i not_same
        simp only [WP.spec_ok]
        rw [← inv]
        simp [not_same]
    · rename_i past
      simp only [WP.spec_ok]
      have past : lit.length ≤ j.val := by scalar_tac
      have empty : lit.val.drop j.val = [] := List.drop_eq_nil_of_le past
      rw [empty] at inv
      simp only [List.nil_prefix, and_true] at inv
      exact inv
  · refine ⟨inside, ?_⟩
    exact Iff.rfl

/-- `has_at` says `true` exactly when the literal fits in the text at `pos` and is what the text
holds there. -/
@[step] theorem has_at_says (text : Slice Std.U8) (pos : Std.Usize) (lit : Slice Std.U8) :
    has_at text pos lit ⦃ r =>
      (r = true ↔ pos.val + lit.length ≤ text.length ∧ lit.val <+: text.val.drop pos.val) ⦄ := by
  unfold has_at
  dsimp only
  split
  · rename_i beyond
    simp only [WP.spec_ok]
    have : text.length < pos.val := by scalar_tac
    simp only [Bool.false_eq_true, false_iff, not_and]
    omega
  · rename_i inside
    step as ⟨ left, hleft ⟩
    split
    · rename_i too_short
      simp only [WP.spec_ok]
      have : left < lit.length := by scalar_tac
      simp only [Bool.false_eq_true, false_iff, not_and]
      scalar_tac
    · rename_i fits
      have room : pos.val + lit.length ≤ text.length := by scalar_tac
      refine WP.spec_mono (has_at_loop_says text lit pos 0#usize true room (by scalar_tac)) ?_
      intro r hr
      have zero : (0#usize).val = 0 := rfl
      simp only [zero, List.drop_zero, Nat.add_zero, true_and] at hr
      rw [hr]
      simp only [room, true_and]

/-- The two literals `a` and `b` are in the list one after the other exactly when `a ++ b` is its
beginning. -/
theorem prefix_append_iff {α : Type} (a b l : List α) :
    a ++ b <+: l ↔ a <+: l ∧ b <+: l.drop a.length := by
  constructor
  · rintro ⟨t, rfl⟩
    refine ⟨⟨b ++ t, by simp⟩, ?_⟩
    rw [List.append_assoc, List.drop_left]
    exact ⟨t, rfl⟩
  · rintro ⟨⟨s, rfl⟩, ⟨t, ht⟩⟩
    rw [List.drop_left] at ht
    exact ⟨t, by rw [List.append_assoc, ht]⟩

/-- `is_named` says `true` exactly when `pre`, `nm` and `suf` are in the text one after the other from
its start (`has_at` at each place) and the three have `stop` bytes. -/
@[step] theorem is_named_says (text : Slice Std.U8) (stop : Std.Usize) (pre nm suf : Slice Std.U8) :
    is_named text stop pre nm suf ⦃ r =>
      (r = true ↔
        0 + pre.length ≤ text.length ∧ pre.val <+: text.val.drop 0 ∧
        pre.length + nm.length ≤ text.length ∧ nm.val <+: text.val.drop pre.length ∧
        pre.length + nm.length + suf.length ≤ text.length ∧
          suf.val <+: text.val.drop (pre.length + nm.length) ∧
        pre.length + nm.length + suf.length = stop.val) ⦄ := by
  have pre_len : (Slice.len pre).val = pre.length := rfl
  have nm_len : (Slice.len nm).val = nm.length := rfl
  have suf_len : (Slice.len suf).val = suf.length := rfl
  unfold is_named
  step as ⟨ b1, hb1 ⟩
  split
  · rename_i f1
    step as ⟨ b2, hb2 ⟩
    split
    · rename_i f2
      simp only [f2, true_iff] at hb2
      step as ⟨ p2, hp2 ⟩
      step as ⟨ b3, hb3 ⟩
      split
      · rename_i f3
        simp only [f3, true_iff] at hb3
        step as ⟨ p3, hp3 ⟩
        step as ⟨ p4, hp4 ⟩
        simp only [decide_eq_true_eq]
        have : (0 + pre.length ≤ text.length ∧ pre.val <+: text.val.drop 0) := by simpa [f1] using hb1
        simp_all
        scalar_tac
      · rename_i f3
        simp only [WP.spec_ok]
        simp_all
    · rename_i f2
      simp only [WP.spec_ok]
      simp_all
  · rename_i f1
    simp only [WP.spec_ok]
    simp_all

/-- Two lists of bytes are equal exactly when their numbers are. -/
theorem bytes_inj {a b : List Std.U8} : Bytes a = Bytes b ↔ a = b := by
  unfold Bytes
  constructor
  · intro h
    exact List.map_injective_iff.2 (fun x y hxy => UScalar.eq_of_val_eq hxy) h
  · intro h; rw [h]

/-- The bytes of the beginning of a list are the beginning of its bytes. -/
theorem bytes_take (n : Nat) (l : List Std.U8) : Bytes (l.take n) = (Bytes l).take n := by
  unfold Bytes; rw [List.map_take]

/-- The three literals are in the text one after the other, as `is_named` checks, exactly when the
text begins with them and they are all of it up to `stop`. -/
theorem spelled_iff (text pre nm suf : List Std.U8) (stop : Nat) :
    (0 + pre.length ≤ text.length ∧ pre <+: text.drop 0 ∧
      pre.length + nm.length ≤ text.length ∧ nm <+: text.drop pre.length ∧
      pre.length + nm.length + suf.length ≤ text.length ∧
        suf <+: text.drop (pre.length + nm.length) ∧
      pre.length + nm.length + suf.length = stop) ↔
    (stop ≤ text.length ∧ text.take stop = pre ++ nm ++ suf) := by
  simp only [Nat.zero_add, List.drop_zero]
  constructor
  · rintro ⟨_, h1, _, h2, _, h3, rfl⟩
    have whole : pre ++ nm ++ suf <+: text :=
      (prefix_append_iff _ _ _).2 ⟨(prefix_append_iff _ _ _).2 ⟨h1, h2⟩, by simpa using h3⟩
    have := List.prefix_iff_eq_take.1 whole
    simp only [List.length_append] at this
    have long := whole.length_le
    simp only [List.length_append] at long
    exact ⟨by omega, this.symm⟩
  · rintro ⟨inside, eq⟩
    have whole : pre ++ nm ++ suf <+: text := eq ▸ List.take_prefix _ _
    have len : (pre ++ nm ++ suf).length = stop := by
      have := congrArg List.length eq
      simp only [List.length_take, List.length_append] at this ⊢
      omega
    obtain ⟨⟨h1, h2⟩, h3⟩ := ((prefix_append_iff _ _ _).1 whole).imp_left (prefix_append_iff _ _ _).1
    have := whole.length_le
    simp only [List.length_append] at len this
    refine ⟨by omega, h1, by omega, h2, by omega, by simpa using h3, by omega⟩

/-- `alg_between` finds the algorithm whose name, between `pre` and `suf`, is the text up to `stop`. -/
@[step] theorem alg_between_says (text : Slice Std.U8) (stop : Std.Usize) (pre suf : Slice Std.U8) :
    alg_between text stop pre suf ⦃ r =>
      ∀ a, r = some a ↔ (stop.val ≤ text.length ∧
        Bytes (text.val.take stop.val) = Bytes pre.val ++ AlgName a ++ Bytes suf.val) ⦄ := by
  have different : AlgName Alg.Sha256 ≠ AlgName Alg.Sha512 := by decide
  have named : ∀ (nm : Slice Std.U8) (a : Alg), Bytes nm.val = AlgName a →
      ((stop.val ≤ text.length ∧ Bytes (text.val.take stop.val) = Bytes pre.val ++ AlgName a ++ Bytes suf.val) ↔
        (stop.val ≤ text.length ∧ text.val.take stop.val = pre.val ++ nm.val ++ suf.val)) := by
    intro nm a is_a
    rw [← is_a, bytes_take, ← bytes_inj (a := text.val.take stop.val), bytes_take]
    simp only [Bytes, List.map_append]
  have both : ∀ (text_part : List Nat),
      text_part = Bytes pre.val ++ AlgName Alg.Sha256 ++ Bytes suf.val →
      text_part = Bytes pre.val ++ AlgName Alg.Sha512 ++ Bytes suf.val → False := by
    intro part h1 h2
    have := h1.symm.trans h2
    simp only [List.append_cancel_left_eq, List.append_cancel_right_eq] at this
    exact different this
  have q256 := named SHA256 Alg.Sha256 sha256_is_sha256
  have q512 := named SHA512 Alg.Sha512 sha512_is_sha512
  unfold alg_between
  step as ⟨ b1, hb1 ⟩
  replace hb1 := hb1.trans (spelled_iff text.val pre.val SHA256.val suf.val stop.val)
  split
  · rename_i first
    simp only [WP.spec_ok]
    intro a
    simp only [first, true_iff] at hb1
    cases a
    · simp only [true_iff]
      exact q256.2 hb1
    · simp only [Option.some.injEq, reduceCtorEq, false_iff]
      intro q
      exact both _ ((q256.2 hb1).2) q.2
  · rename_i first
    simp only [first, Bool.false_eq_true, false_iff] at hb1
    step as ⟨ b2, hb2 ⟩
    replace hb2 := hb2.trans (spelled_iff text.val pre.val SHA512.val suf.val stop.val)
    split
    · rename_i second
      simp only [WP.spec_ok]
      simp only [second, true_iff] at hb2
      intro a
      cases a
      · simp only [reduceCtorEq, Option.some.injEq, false_iff]
        intro q
        exact hb1 (q256.1 q)
      · simp only [true_iff]
        exact q512.2 hb2
    · rename_i second
      simp only [WP.spec_ok]
      simp only [second, Bool.false_eq_true, false_iff] at hb2
      intro a
      cases a
      · simp only [reduceCtorEq, false_iff]
        intro q
        exact hb1 (q256.1 q)
      · simp only [reduceCtorEq, false_iff]
        intro q
        exact hb2 (q512.1 q)

/-- The loop of `first_colon`, started at the place `i`, stops at a place `r` from `i` on where the
text has a `:`, with no `:` between `i` and `r`, or at the end of the text. -/
theorem first_colon_loop_says (text : Slice Std.U8) (i : Std.Usize) (inside : i.val ≤ text.length) :
    first_colon_loop text i ⦃ r =>
      i.val ≤ r.val ∧ r.val ≤ text.length ∧ (∀ j, i.val ≤ j → j < r.val → text.val[j]? ≠ some 58#u8) ∧
      (r.val < text.length → text.val[r.val]? = some 58#u8) ⦄ := by
  unfold first_colon_loop
  apply loop.spec_decr_nat (fun (j : Std.Usize) => text.length - j.val)
    (fun (j : Std.Usize) => i.val ≤ j.val ∧ j.val ≤ text.length ∧
      ∀ k, i.val ≤ k → k < j.val → text.val[k]? ≠ some 58#u8)
    (fun (r : Std.Usize) => i.val ≤ r.val ∧ r.val ≤ text.length ∧ (∀ j, i.val ≤ j → j < r.val → text.val[j]? ≠ some 58#u8) ∧
      (r.val < text.length → text.val[r.val]? = some 58#u8))
  · intro j ⟨from_i, j_inside, before⟩
    unfold first_colon_loop.body
    dsimp only
    split
    · rename_i below
      have below : j.val < text.length := by scalar_tac
      step as ⟨ byte, hbyte ⟩
      split
      · rename_i not_colon
        step as ⟨ next, hnext ⟩
        refine ⟨by scalar_tac, by scalar_tac, fun k from_k below_next => ?_, by scalar_tac⟩
        rcases Nat.lt_or_ge k j.val with earlier | here
        · exact before k from_k earlier
        · have : k = j.val := by scalar_tac
          subst this
          rw [List.getElem?_eq_getElem below]
          intro same
          have is_58 : byte = 58#u8 := by rw [hbyte]; simpa using same
          simp [is_58] at not_colon
      · rename_i is_colon
        simp only [WP.spec_ok]
        refine ⟨from_i, j_inside, before, fun _ => ?_⟩
        rw [List.getElem?_eq_getElem below, ← hbyte]
        have is_58 : byte = 58#u8 := UScalar.eq_of_val_eq (by simpa using is_colon)
        rw [is_58]
    · rename_i past
      simp only [WP.spec_ok]
      have : j.val = text.length := by scalar_tac
      exact ⟨from_i, j_inside, before, fun h => by omega⟩
  · exact ⟨le_refl _, inside, fun k h1 h2 => by omega⟩

/-- `first_colon` answers none only when there is no `:` in the text, and otherwise the place of the
first one. -/
@[step] theorem first_colon_says (text : Slice Std.U8) :
    first_colon text ⦃ r =>
      (r = none → 58 ∉ Bytes text.val) ∧
      (∀ c, r = some c → ColonAt (Bytes text.val) c.val) ⦄ := by
  unfold first_colon
  step with first_colon_loop_says text 0#usize (by simp) as ⟨ stop, from_zero, stop_inside, before_stop, at_stop_or_end ⟩
  have no_colon_before : ∀ j, j < stop.val → text.val[j]? ≠ some 58#u8 := fun j below =>
    before_stop j (by simp) below
  split
  · rename_i found
    simp only [WP.spec_ok]
    refine ⟨by simp, fun c same => ?_⟩
    have : c = stop := by simpa using same.symm
    subst this
    have at_stop := at_stop_or_end found
    refine ⟨?_, fun b mem => ?_⟩
    · simp only [Bytes, List.getElem?_map, at_stop]
      rfl
    · obtain ⟨j, below_take, rfl⟩ := List.getElem_of_mem mem
      simp only [List.getElem_take, Bytes, List.getElem_map, List.length_take, List.length_map] at below_take ⊢
      intro is_colon
      have is_58 : text.val[j] = 58#u8 := UScalar.eq_of_val_eq (by simpa using is_colon)
      exact no_colon_before j (by omega) (by rw [List.getElem?_eq_getElem (by omega), is_58])
  · rename_i none_found
    simp only [WP.spec_ok]
    refine ⟨fun _ mem => ?_, by simp⟩
    obtain ⟨j, below, is_colon⟩ := List.getElem_of_mem mem
    simp only [Bytes, List.getElem_map, List.length_map] at below is_colon
    have is_58 : text.val[j] = 58#u8 := UScalar.eq_of_val_eq (by simpa using is_colon)
    exact no_colon_before j (by simp at none_found; scalar_tac) (by rw [List.getElem?_eq_getElem below, is_58])

/-- `nibble` answers the value of a lower-case hex digit, and none for any other byte. -/
@[step] theorem nibble_says (b : Std.U8) :
    nibble b ⦃ r =>
      (IsLowerHex b.val → ∃ v, r = some v ∧ v.val = HexValue b.val) ∧
      (¬ IsLowerHex b.val → r = none) ⦄ := by
  unfold nibble IsLowerHex HexValue
  by_cases low : 48#u8 ≤ b <;> by_cases nine : b ≤ 57#u8 <;> by_cases a_ : 97#u8 ≤ b <;>
    by_cases f : b ≤ 102#u8 <;> simp only [low, nine, a_, f, ite_true, ite_false, WP.spec_ok] <;>
    (try step as ⟨ i, hi ⟩) <;> (try step as ⟨ j, hj ⟩) <;> (try scalar_tac) <;>
    first | (refine ⟨fun _ => ⟨_, rfl, ?_⟩, fun not_hex => absurd ?_ not_hex⟩ <;>
      (first | scalar_tac | (split <;> scalar_tac)))

/-- A value under 16 has a lower-case hex digit, and that digit stands for the value. -/
theorem hex_digit_of_value {v : Nat} (small : v < 16) :
    IsLowerHex (HexDigitOf v) ∧ HexValue (HexDigitOf v) = v := by
  unfold IsLowerHex HexDigitOf HexValue
  split <;> split <;> omega

/-- The value of a lower-case hex digit is under 16, and its digit is that digit. -/
theorem hex_value_of_digit {b : Nat} (hex : IsLowerHex b) :
    HexValue b < 16 ∧ HexDigitOf (HexValue b) = b := by
  unfold IsLowerHex at hex
  unfold HexDigitOf HexValue
  split <;> split <;> omega

/-- `digit` answers the lower-case hex digit of a value under 16. -/
@[step] theorem digit_says (v : Std.U8) (small : v.val < 16) :
    digit v ⦃ r => r.val = HexDigitOf v.val ⦄ := by
  unfold digit HexDigitOf
  split
  · rename_i below
    step as ⟨ r, hr ⟩
    split <;> scalar_tac
  · rename_i above
    step as ⟨ i, hi ⟩
    step as ⟨ r, hr ⟩
    split <;> scalar_tac

/-- `is_hex_byte` says `true` exactly for a hex digit of either case. -/
@[step] theorem is_hex_byte_says (b : Std.U8) :
    is_hex_byte b ⦃ r => (r = true ↔ IsHexAnyCase b.val) ⦄ := by
  unfold is_hex_byte IsHexAnyCase IsLowerHex
  by_cases a1 : 48#u8 ≤ b <;> by_cases a2 : b ≤ 57#u8 <;> by_cases a3 : 97#u8 ≤ b <;>
    by_cases a4 : b ≤ 102#u8 <;> by_cases a5 : 65#u8 ≤ b <;> by_cases a6 : b ≤ 70#u8 <;>
    simp only [a1, a2, a3, a4, a5, a6, ite_true, ite_false, WP.spec_ok] <;> scalar_tac

/-- The loop of `is_hex_id`, started at the place `i`, stops at the first byte that is no hex digit
(of either case) from `i` on, or at the end. -/
theorem is_hex_id_loop_says (s : Slice Std.U8) (i : Std.Usize) (inside : i.val ≤ s.length) :
    is_hex_id_loop s i ⦃ r =>
      i.val ≤ r.val ∧ r.val ≤ s.length ∧
      (∀ j, i.val ≤ j → ∀ h : j < s.length, j < r.val → IsHexAnyCase s.val[j].val) ∧
      (∀ h : r.val < s.length, ¬ IsHexAnyCase s.val[r.val].val) ⦄ := by
  unfold is_hex_id_loop
  apply loop.spec_decr_nat (fun (j : Std.Usize) => s.length - j.val)
    (fun (j : Std.Usize) => i.val ≤ j.val ∧ j.val ≤ s.length ∧
      ∀ k, i.val ≤ k → ∀ h : k < s.length, k < j.val → IsHexAnyCase s.val[k].val)
    (fun (r : Std.Usize) => i.val ≤ r.val ∧ r.val ≤ s.length ∧
      (∀ j, i.val ≤ j → ∀ h : j < s.length, j < r.val → IsHexAnyCase s.val[j].val) ∧
      (∀ h : r.val < s.length, ¬ IsHexAnyCase s.val[r.val].val))
  · intro j ⟨from_i, j_inside, before⟩
    unfold is_hex_id_loop.body
    dsimp only
    split
    · rename_i below
      have below : j.val < s.length := by scalar_tac
      step as ⟨ byte, hbyte ⟩
      step as ⟨ is_hex, his_hex ⟩
      split
      · rename_i hex
        step as ⟨ next, hnext ⟩
        refine ⟨by scalar_tac, by scalar_tac, fun k from_k h below_next => ?_, by scalar_tac⟩
        rcases Nat.lt_or_ge k j.val with earlier | here
        · exact before k from_k h earlier
        · have : k = j.val := by scalar_tac
          subst this
          have : byte = s.val[j.val] := by rw [hbyte]
          rw [← this]
          exact his_hex.1 hex
      · rename_i not_hex
        simp only [WP.spec_ok]
        refine ⟨from_i, j_inside, before, fun h => ?_⟩
        have : byte = s.val[j.val] := by rw [hbyte]
        rw [← this]
        intro bad
        exact not_hex (his_hex.2 bad)
    · rename_i past
      simp only [WP.spec_ok]
      have : j.val = s.length := by scalar_tac
      exact ⟨from_i, j_inside, before, fun h => by omega⟩
  · exact ⟨le_refl _, inside, fun k h1 h h2 => by omega⟩

/-- `is_hex_id` says `true` exactly for a non-empty run of hex digits of either case. -/
theorem is_hex_id_says : IsHexIdIsExact := by
  intro s
  unfold is_hex_id
  step with is_hex_id_loop_says s 0#usize (by simp) as ⟨ stop, from_zero, stop_inside, all_hex, stops_at_bad ⟩
  have all_hex_iff : (s.val ≠ [] ∧ ∀ b ∈ Bytes s.val, IsHexAnyCase b) →
      ∀ (h : stop.val < s.length), False := by
    rintro ⟨_, every⟩ h
    exact stops_at_bad h (every _ (by simp only [Bytes, List.mem_map]; exact ⟨_, List.getElem_mem h, rfl⟩))
  split
  · rename_i some_hex
    have len_eq : (Slice.len s).val = s.length := rfl
    simp only [WP.spec_ok, decide_eq_true_eq, Std.UScalar.eq_equiv, len_eq]
    constructor
    · intro same
      have same' : stop.val = s.length := by scalar_tac
      refine ⟨?_, fun b mem => ?_⟩
      · intro empty
        have : s.length = 0 := by simp [empty]
        scalar_tac
      · simp only [Bytes, List.mem_map] at mem
        obtain ⟨x, mem_x, rfl⟩ := mem
        obtain ⟨j, hj, rfl⟩ := List.getElem_of_mem mem_x
        have hj' : j < s.length := hj
        exact all_hex j (by omega) hj (by scalar_tac)
    · intro good
      by_contra different
      exact all_hex_iff good (by scalar_tac)
  · rename_i not_some
    simp only [WP.spec_ok, Bool.false_eq_true, false_iff, not_and]
    intro non_empty every
    exact all_hex_iff ⟨non_empty, every⟩ (by
      have : s.length ≠ 0 := fun h => non_empty (List.eq_nil_of_length_eq_zero h)
      scalar_tac)

end DigestCore
