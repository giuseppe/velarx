-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs that a head that `encode_head` or `encode_mux_head` of
-- crates/ttrpc-core writes is read back by `head` or `mux_head`, the claims of Spec.lean that
-- name each function and the claim theorems that Theorems.lean lists.
--
-- Why it is needed: the plugin and velarx write the heads with one function and read them with the
-- other, so the two must be inverses: this is what makes a message that is sent arrive as it was
-- sent.  The proof writes the number in the four bytes (`put_be32`), takes the array that results
-- as the slice `mux_head` or `head` reads, and uses what they answer for exactly those bytes
-- (TtrpcCore/Heads.lean).
--
-- Read before this file: TtrpcCore/Spec.lean and TtrpcCore/Heads.lean.
--
-- Notation: `f x ⦃ r => P r ⦄` reads: the Rust function `f`, given `x`, returns (it does not panic)
-- and its answer `r` satisfies `P r`; `f x ⦃ a => g a ⦃ r => P r ⦄ ⦄` that `g` of the answer of `f`
-- returns too.  `l.val` is the list of bytes of a slice; `a :: l` the list `l` with `a` before it;
-- `step` goes through one line of the Rust function; `scalar_tac` and `omega` prove facts about
-- numbers by arithmetic; `∀ x, P` is "for every x, P"; `∃` "there is".
import TtrpcCore.Heads
open Aeneas Aeneas.Std Result velarx_ttrpc_core
namespace TtrpcCore

/-- A head that is written is read back by `head`. -/
theorem encode_head_read_back (h : Header) :
    encode_head h ⦃ a => head (Array.to_slice a) ⦃ r => r = some h ⦄ ⦄ := by
  unfold encode_head
  have z : (Array.repeat 10#usize 0#u8).val = [] ++ 0#u8 :: 0#u8 :: 0#u8 :: 0#u8 ::
      [0#u8, 0#u8, 0#u8, 0#u8, 0#u8, 0#u8] := by simp [Array.repeat_val]
  -- the array of ten zeros, as a slice to write in
  step as ⟨ s, back, hs, hback ⟩
  -- the length is written in the first four bytes
  have p1 := put_be32_spec s 0#usize [] [0#u8, 0#u8, 0#u8, 0#u8, 0#u8, 0#u8] 0#u8 0#u8 0#u8 0#u8 h.len
    (by rw [hs, z]) (by simp)
  step with p1 as ⟨ s1, b0, b1, b2, b3, hs1, hbe1 ⟩
  have l1 : s1.val.length = 10 := by simp [hs1]
  have bk : (back s1).val = s1.val := by
    rw [hback]; exact Array.from_slice_val _ _ (by simpa using l1)
  -- the id is written in the next four
  step as ⟨ s2, back2, hs2, hback2 ⟩
  have p2 := put_be32_spec s2 4#usize [b0, b1, b2, b3] [0#u8, 0#u8] 0#u8 0#u8 0#u8 0#u8 h.stream
    (by rw [hs2, bk, hs1]; simp) (by simp)
  step with p2 as ⟨ s3, c0, c1, c2, c3, hs3, hbe2 ⟩
  have l3 : s3.val.length = 10 := by simp [hs3]
  have bk2 : (back2 s3).val = s3.val := by
    rw [hback2]; exact Array.from_slice_val _ _ (by simpa using l3)
  -- then the kind and the flags
  step as ⟨ o1, ho1 ⟩
  step as ⟨ o2, ho2 ⟩
  -- the array is now the ten bytes, which `head` reads as the head that was written
  have ov : o2.val = [b0, b1, b2, b3, c0, c1, c2, c3, h.kind, h.flags] := by
    rw [ho2, ho1]
    simp [Array.set_val_eq, bk2, hs3]
  have sl : (Array.to_slice o2).val = o2.val := by simp [Array.to_slice]
  refine WP.spec_mono (head_spec (Array.to_slice o2)) ?_
  intro r ⟨_, hr⟩
  obtain ⟨hd, hrd, h1, h2, h3, h4⟩ := hr b0 b1 b2 b3 c0 c1 c2 c3 h.kind h.flags [] (by rw [sl, ov])
  subst hrd
  have e1 : hd.len = h.len := UScalar.eq_of_val_eq (by rw [h1]; exact hbe1)
  have e2 : hd.stream = h.stream := UScalar.eq_of_val_eq (by rw [h2]; exact hbe2)
  have : hd = h := by
    cases hd; cases h
    simp only at e1 e2 h3 h4
    subst e1 e2 h3 h4
    rfl
  rw [this]


/-- A frame head that is written is read back by `mux_head`, for a length that fits. -/
theorem encode_mux_head_spec (conn : Std.U32) (len : Std.Usize) :
    encode_mux_head conn len ⦃ r =>
      (4194314 < len.val → r = none) ∧
      (len.val ≤ 4194314 → ∃ a, r = some a ∧
        mux_head (Array.to_slice a) ⦃ m => m = Mux.Ready conn len ⦄) ⦄ := by
  unfold encode_mux_head
  have hmax : MAX_MUX_PAYLOAD = 4194314#usize := by unfold MAX_MUX_PAYLOAD; rfl
  rw [hmax]
  by_cases big : len > 4194314#usize
  -- over the limit: none
  · simp only [big, ite_true]
    refine (WP.spec_ok _).mpr ⟨fun _ => rfl, fun le => by scalar_tac⟩
  -- within it: the connection in the first four bytes, the length in the next four
  · simp only [big, ite_false]
    have small : len.val ≤ 4194314 := by scalar_tac
    have z : (Array.repeat 8#usize 0#u8).val = [] ++ 0#u8 :: 0#u8 :: 0#u8 :: 0#u8 ::
        [0#u8, 0#u8, 0#u8, 0#u8] := by simp [Array.repeat_val]
    step as ⟨ s, back, hs, hback ⟩
    have p1 := put_be32_spec s 0#usize [] [0#u8, 0#u8, 0#u8, 0#u8] 0#u8 0#u8 0#u8 0#u8 conn
      (by rw [hs, z]) (by simp)
    step with p1 as ⟨ s1, b0, b1, b2, b3, hs1, hbe1 ⟩
    have l1 : s1.val.length = 8 := by simp [hs1]
    have bk : (back s1).val = s1.val := by
      rw [hback]; exact Array.from_slice_val _ _ (by simpa using l1)
    step as ⟨ s2, back2, hs2, hback2 ⟩
    step as ⟨ i1, hi1 ⟩
    have lc : i1.val = len.val := by
      rw [hi1]
      apply UScalar.cast_val_mod_pow_of_inBounds_eq
      simp; scalar_tac
    have p2 := put_be32_spec s2 4#usize [b0, b1, b2, b3] [] 0#u8 0#u8 0#u8 0#u8
      i1 (by rw [hs2, bk, hs1]; simp) (by simp)
    step with p2 as ⟨ s3, c0, c1, c2, c3, hs3, hbe2 ⟩
    have l3 : s3.val.length = 8 := by simp [hs3]
    have bk2 : (back2 s3).val = s3.val := by
      rw [hback2]; exact Array.from_slice_val _ _ (by simpa using l3)
    refine ⟨fun big' => by omega, fun _ => ⟨back2 s3, rfl, ?_⟩⟩
    have sl : (Array.to_slice (back2 s3)).val = [b0, b1, b2, b3, c0, c1, c2, c3] := by
      simp [Array.to_slice, bk2, hs3]
    refine WP.spec_mono (mux_head_spec (Array.to_slice (back2 s3))) ?_
    intro m ⟨_, hm⟩
    obtain ⟨hr1, hr2⟩ := hm b0 b1 b2 b3 c0 c1 c2 c3 [] (by rw [sl])
    have hle : Be c0 c1 c2 c3 ≤ 4194314 := by rw [hbe2, lc]; exact small
    have rdy := hr2 hle
    cases m with
    | Need => simp [IsMuxReady] at rdy
    | TooLarge => simp [IsMuxReady] at rdy
    | Ready c l =>
      simp only [IsMuxReady] at rdy
      obtain ⟨e1, e2⟩ := rdy
      have : c = conn := UScalar.eq_of_val_eq (by rw [e1]; exact hbe1)
      have : l = len := UScalar.eq_of_val_eq (by rw [e2, hbe2, lc])
      subst_vars; rfl


/-! ## The claims -/

/-- The claim `MuxHeadIsWhatTheBytesSay`. -/
theorem mux_head_is_what_the_bytes_say : MuxHeadIsWhatTheBytesSay := mux_head_spec

/-- The claim `HeadIsWhatTheBytesSay`. -/
theorem head_is_what_the_bytes_say : HeadIsWhatTheBytesSay := head_spec

/-- The claim `AMuxHeadIsReadBack`. -/
theorem a_mux_head_is_read_back : AMuxHeadIsReadBack := encode_mux_head_spec

/-- The claim `AHeadIsReadBack`. -/
theorem a_head_is_read_back : AHeadIsReadBack := encode_head_read_back

/-- The claim `OversizeIsOverTheLimit`. -/
theorem oversize_is_over_the_limit : OversizeIsOverTheLimit := is_oversize_spec

/-- The claim `FromClientIsOdd`. -/
theorem from_client_is_odd : FromClientIsOdd := from_client_spec

end TtrpcCore
