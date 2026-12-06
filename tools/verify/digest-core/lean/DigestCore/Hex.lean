-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `from_hex` and `from_id` of crates/digest-core say: the digits alone of an
-- algorithm that the caller names, and an image id whose length tells the algorithm.
-- Why it is needed: Spec.lean says it of both; they are `read_digits` (ReadDigits.lean) with the
-- digits from the place 0, and `from_id` first looks at the length.
-- Read before this file: Spec.lean and ReadDigits.lean.
-- Notation: as in Pieces.lean.
import DigestCore.ReadDigits
open Aeneas Aeneas.Std Result velarx_digest_core
namespace DigestCore

/-- `from_hex` is `read_digits` from the place 0 of the digits. -/
theorem from_hex_says (a : Alg) (ds : Slice Std.U8) (out : Array Std.U8 64#usize) :
    from_hex a ds out ⦃ q =>
      (q.1 = core.result.Result.Ok () ↔ Digits a (Bytes ds.val)) ∧
      (∀ e, q.1 = core.result.Result.Err e ↔ DigitsFault a 0 (Bytes ds.val) e) ∧
      (q.1 = core.result.Result.Ok () →
        DecodedBytes a (Bytes ds.val) (Bytes out.val) (Bytes q.2.val)) ⦄ := by
  unfold from_hex
  refine WP.spec_mono (read_digits_says ds 0#usize a out (by simp)) ?_
  have zero : (0#usize).val = 0 := rfl
  simpa only [zero, List.drop_zero] using fun q h => h

/-- The digest of an algorithm has two digits a byte, so the lengths of the two algorithms differ. -/
theorem alg_of_length {a a' : Alg} (same : 2 * AlgBytes a = 2 * AlgBytes a') : a = a' := by
  cases a <;> cases a' <;> simp_all [AlgBytes]

/-- When the id is as long as the digits of `a`, `from_id` reads it as `a`'s: the answers of
`from_hex` are the answers of `from_id`, with `Ok` naming the algorithm. -/
theorem from_id_of_length (a : Alg) (id : Slice Std.U8) (out : Array Std.U8 64#usize)
    (long_enough : id.length = 2 * AlgBytes a) :
    (do
      let (r, out1) ← from_hex a id out
      match r with
      | core.result.Result.Ok _ => ok (core.result.Result.Ok a, out1)
      | core.result.Result.Err e => ok (core.result.Result.Err e, out1) :
        Result (core.result.Result Alg velarx_digest_core.Error × Std.Array Std.U8 64#usize)) ⦃ q =>
      (∀ a', q.1 = core.result.Result.Ok a' ↔ Digits a' (Bytes id.val)) ∧
      (∀ e, q.1 = core.result.Result.Err e ↔ IdRefusal (Bytes id.val) e) ∧
      (∀ a', q.1 = core.result.Result.Ok a' →
        DecodedBytes a' (Bytes id.val) (Bytes out.val) (Bytes q.2.val)) ⦄ := by
  have length : (Bytes id.val).length = 2 * AlgBytes a := by simp [Bytes, ← long_enough]
  have size : (2 * AlgBytes a = 64 ∨ 2 * AlgBytes a = 128) := by cases a <;> simp [AlgBytes]
  have only_a : ∀ a', Digits a' (Bytes id.val) → a' = a := fun a' digits =>
    alg_of_length (digits.1.symm.trans length)
  step with from_hex_says a id out as ⟨ r, out1, r_ok, r_err, r_dec ⟩
  cases which : r with
  | Ok u =>
    simp only [WP.spec_ok]
    have digits_ok : Digits a (Bytes id.val) := by rw [which] at r_ok; exact r_ok.1 rfl
    refine ⟨fun a' => ?_, fun e => ?_, fun a' h => ?_⟩
    · simp only [core.result.Result.Ok.injEq]
      constructor
      · rintro rfl; exact digits_ok
      · intro d; exact (only_a a' d).symm
    · simp only [reduceCtorEq, false_iff, IdRefusal]
      rintro (⟨not_64, not_128, _⟩ | ⟨a', size', fault⟩)
      · omega
      · have : a' = a := alg_of_length (size'.symm.trans length)
        subst this
        rcases fault with ⟨wrong, _⟩ | ⟨_, ⟨b, mem, bad⟩, _⟩
        · exact wrong digits_ok.1
        · exact bad (digits_ok.2 b mem)
    · simp only [core.result.Result.Ok.injEq] at h
      subst h
      rw [which] at r_dec
      exact r_dec rfl
  | Err e0 =>
    simp only [WP.spec_ok]
    rw [which] at r_ok r_err
    refine ⟨fun a' => ?_, fun e => ?_, fun a' h => by simp at h⟩
    · simp only [reduceCtorEq, false_iff]
      intro d
      have := only_a a' d
      subst this
      have := r_ok.2 d
      simp at this
    · simp only [core.result.Result.Err.injEq, IdRefusal]
      constructor
      · rintro rfl
        exact Or.inr ⟨a, length.symm ▸ rfl, (r_err e0).1 rfl⟩
      · rintro (⟨not_64, not_128, _⟩ | ⟨a', size', fault⟩)
        · omega
        · have : a' = a := alg_of_length (size'.symm.trans length)
          subst this
          exact core.result.Result.Err.inj ((r_err e).2 fault)

/-- `from_id` answers the algorithm the length of the id tells, when its digits are those of it. -/
theorem from_id_says (id : Slice Std.U8) (out : Array Std.U8 64#usize) :
    from_id id out ⦃ q =>
      (∀ a, q.1 = core.result.Result.Ok a ↔ Digits a (Bytes id.val)) ∧
      (∀ e, q.1 = core.result.Result.Err e ↔ IdRefusal (Bytes id.val) e) ∧
      (∀ a, q.1 = core.result.Result.Ok a →
        DecodedBytes a (Bytes id.val) (Bytes out.val) (Bytes q.2.val)) ⦄ := by
  have length : (Bytes id.val).length = id.length := by simp [Bytes]
  unfold from_id
  simp only [alg_len, Std.bind_ok]
  step as ⟨ i2, hi2 ⟩
  split
  · rename_i is_256
    exact from_id_of_length Alg.Sha256 id out (by simp [AlgBytes]; scalar_tac)
  · rename_i not_256
    step as ⟨ i5, hi5 ⟩
    split
    · rename_i is_512
      exact from_id_of_length Alg.Sha512 id out (by simp [AlgBytes]; scalar_tac)
    · rename_i not_512
      simp only [WP.spec_ok]
      refine ⟨fun a => ?_, fun e => ?_, fun a h => by simp at h⟩
      · simp only [reduceCtorEq, false_iff]
        rintro ⟨size, _⟩
        have : 2 * AlgBytes a = 64 ∨ 2 * AlgBytes a = 128 := by cases a <;> simp [AlgBytes]
        scalar_tac
      · simp only [core.result.Result.Err.injEq, IdRefusal]
        constructor
        · rintro rfl
          refine Or.inl ⟨by scalar_tac, by scalar_tac, _, rfl, by simp [Bytes]⟩
        · rintro (⟨_, _, n, rfl, hn⟩ | ⟨a, size, _⟩)
          · have : id.len = n := UScalar.eq_of_val_eq (by simp [Bytes] at hn; rw [hn]; rfl)
            rw [this]
          · have : 2 * AlgBytes a = 64 ∨ 2 * AlgBytes a = 128 := by cases a <;> simp [AlgBytes]
            scalar_tac

end DigestCore
