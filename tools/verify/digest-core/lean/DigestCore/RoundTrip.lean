-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the two round trips of Spec.lean on plain lists of numbers.  The digits of a
-- digest, decoded into bytes (`DecodedBytes`) and written back (`EncodedDigits`), are the same digits;
-- and the bytes written as digits and decoded are the same bytes.
-- Why it is needed: `decode_then_encode` and `encode_then_decode` of Claims.lean use these once the
-- Rust functions have been turned into `DecodedBytes` and `EncodedDigits`.
-- Read before this file: Spec.lean and Pieces.lean (`hex_digit_of_value`, `hex_value_of_digit`).
-- Notation: as in Pieces.lean.
import DigestCore.Encode
open Aeneas Aeneas.Std Result velarx_digest_core
namespace DigestCore

/-- The digits of a digest, read into bytes and written back, are the digits. -/
theorem digits_survive_decoding {a : Alg} {ds out bytes buf buf' : List Nat}
    (digits : Digits a ds) (decoded : DecodedBytes a ds out bytes)
    (written : EncodedDigits a bytes buf buf') :
    ∀ j, j < 2 * AlgBytes a → buf'[j]? = ds[j]? := by
  intro j below
  have len : ds.length = 2 * AlgBytes a := digits.1
  have in_digits : j < ds.length := by rw [digits.1]; exact below
  have hex_at : ∀ k, k < ds.length → IsLowerHex (ds.getD k 0) := fun k lt => by
    have := digits.2 (ds[k]) (List.getElem_mem lt)
    simpa [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem lt] using this
  have byte_at : bytes.getD (j / 2) 0 = 16 * HexValue (ds.getD (2 * (j / 2)) 0) +
      HexValue (ds.getD (2 * (j / 2) + 1) 0) := by
    have := decoded (j / 2)
    have lt : j / 2 < AlgBytes a := by omega
    simp only [lt, ite_true] at this
    simp only [List.getD_eq_getElem?_getD, this]
    rfl
  have low_hex : HexValue (ds.getD (2 * (j / 2) + 1) 0) < 16 :=
    (hex_value_of_digit (hex_at _ (by omega))).1
  have high_hex : HexValue (ds.getD (2 * (j / 2)) 0) < 16 :=
    (hex_value_of_digit (hex_at _ (by omega))).1
  rw [written j]; simp only [below, ite_true]
  have digit_at : ds[j]? = some (ds.getD j 0) := by
    simp [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem in_digits]
  rw [digit_at, byte_at]
  congr 1
  split
  · rename_i even
    have : 2 * (j / 2) = j := by omega
    rw [this] at low_hex ⊢
    have : (16 * HexValue (ds.getD j 0) + HexValue (ds.getD (j + 1) 0)) / 16 = HexValue (ds.getD j 0) := by
      omega
    rw [this]
    exact (hex_value_of_digit (hex_at j in_digits)).2
  · rename_i odd
    have : 2 * (j / 2) + 1 = j := by omega
    rw [this] at low_hex ⊢
    have : (16 * HexValue (ds.getD (2 * (j / 2)) 0) + HexValue (ds.getD j 0)) % 16 = HexValue (ds.getD j 0) := by
      omega
    rw [this]
    exact (hex_value_of_digit (hex_at j in_digits)).2

/-- The digits written for bytes (each under 256) are the digits of a digest of the algorithm. -/
theorem encoded_digits_are_digits {a : Alg} {raw buf buf' : List Nat}
    (small : ∀ b ∈ raw, b < 256) (written : EncodedDigits a raw buf buf') :
    Digits a (buf'.take (2 * AlgBytes a)) := by
  have digit_at : ∀ j, j < 2 * AlgBytes a → ∃ v, v < 16 ∧ buf'[j]? = some (HexDigitOf v) := by
    intro j below
    refine ⟨if j % 2 = 0 then raw.getD (j / 2) 0 / 16 else raw.getD (j / 2) 0 % 16, ?_, ?_⟩
    · have : raw.getD (j / 2) 0 < 256 := by
        by_cases inside : j / 2 < raw.length
        · simpa [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem inside] using
            small _ (List.getElem_mem inside)
        · simp [List.getD_eq_getElem?_getD, List.getElem?_eq_none (by omega : raw.length ≤ j / 2)]
      split <;> omega
    · have := written j
      simp only [below, ite_true] at this
      exact this
  have long : 2 * AlgBytes a ≤ buf'.length := by
    by_contra short
    obtain ⟨v, _, hv⟩ := digit_at (buf'.length) (by omega)
    rw [List.getElem?_eq_none (le_refl _)] at hv
    simp at hv
  refine ⟨by simp [List.length_take]; omega, fun b mem => ?_⟩
  obtain ⟨j, lt, rfl⟩ := List.getElem_of_mem mem
  have lt' : j < 2 * AlgBytes a := by simp only [List.length_take] at lt; omega
  obtain ⟨v, small_v, at_j⟩ := digit_at j lt'
  have in_buf : j < buf'.length := by simp only [List.length_take] at lt; omega
  have : buf'[j]'in_buf = HexDigitOf v := by
    have := List.getElem?_eq_getElem in_buf
    rw [at_j] at this
    exact (Option.some.inj this).symm
  simp only [List.getElem_take, this]
  exact (hex_digit_of_value small_v).1

/-- The bytes written as digits and read back are the same bytes. -/
theorem bytes_survive_encoding {a : Alg} {raw buf buf' out out' : List Nat}
    (small : ∀ b ∈ raw, b < 256) (written : EncodedDigits a raw buf buf')
    (decoded : DecodedBytes a (buf'.take (2 * AlgBytes a)) out out')
    (room : AlgBytes a ≤ raw.length) :
    ∀ k, k < AlgBytes a → out'[k]? = raw[k]? := by
  intro k below
  have digits := encoded_digits_are_digits small written
  have digit_value : ∀ j, j < 2 * AlgBytes a → ∃ v, v < 16 ∧
      (buf'.take (2 * AlgBytes a)).getD j 0 = HexDigitOf v ∧
      v = (if j % 2 = 0 then raw.getD (j / 2) 0 / 16 else raw.getD (j / 2) 0 % 16) := by
    intro j lt
    have := written j
    simp only [lt, ite_true] at this
    have in_buf : j < buf'.length := by
      by_contra not_in
      rw [List.getElem?_eq_none (by omega)] at this
      simp at this
    refine ⟨_, ?_, ?_, rfl⟩
    · have : raw.getD (j / 2) 0 < 256 := by
        have inside : j / 2 < raw.length := by omega
        simpa [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem inside] using
          small _ (List.getElem_mem inside)
      split <;> omega
    · simp only [List.getD_eq_getElem?_getD, List.getElem?_take, lt, ite_true, this]
      rfl
  have := decoded k
  simp only [below, ite_true] at this
  rw [this]
  obtain ⟨hv, hv_small, hv_digit, hv_eq⟩ := digit_value (2 * k) (by omega)
  obtain ⟨lv, lv_small, lv_digit, lv_eq⟩ := digit_value (2 * k + 1) (by omega)
  rw [hv_digit, lv_digit, (hex_digit_of_value hv_small).2, (hex_digit_of_value lv_small).2, hv_eq, lv_eq]
  have even : 2 * k % 2 = 0 := by omega
  have odd : (2 * k + 1) % 2 = 1 := by omega
  have half : 2 * k / 2 = k := by omega
  have half' : (2 * k + 1) / 2 = k := by omega
  have inside : k < raw.length := by omega
  simp only [List.getElem?_eq_getElem inside, List.getD_eq_getElem?_getD, even, odd, half, half',
    ite_true, one_ne_zero, ite_false, Option.getD_some]
  congr 1
  omega

end DigestCore
