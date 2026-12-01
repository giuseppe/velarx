-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs that `mux_head` and `head` of crates/ttrpc-core answer what the
-- bytes say, and what `Header::is_oversize` and `Header::from_client` answer.
--
-- Why it is needed: these are the functions that read what a plugin sends.  The claims of Spec.lean
-- are proved from `be32` (TtrpcCore/Bytes.lean): the function checks the length of the buffer,
-- reads the numbers, and compares the length with the limit; the proof follows those lines and
-- takes the buffer apart as a list of its bytes, which is how the claim says it.
--
-- Read before this file: TtrpcCore/Spec.lean and TtrpcCore/Bytes.lean.
--
-- Notation: `f x ⦃ r => P r ⦄` reads: the Rust function `f`, given `x`, returns (it does not panic)
-- and its answer `r` satisfies `P r`.  `l.val` is the list of bytes of a slice; `a :: l` the list
-- `l` with `a` before it; `step` goes through one line of the Rust function; `scalar_tac` and
-- `omega` prove facts about numbers by arithmetic; `∀ x, P` is "for every x, P"; `∃` "there is".
import TtrpcCore.Bytes
open Aeneas Aeneas.Std Result velarx_ttrpc_core
namespace TtrpcCore

/-- `mux_head` answers what the bytes say. -/
theorem mux_head_spec (buf : Slice Std.U8) :
    mux_head buf ⦃ r =>
      (buf.val.length < 8 → r = Mux.Need) ∧
      (∀ a b c d e f g h rest, buf.val = a :: b :: c :: d :: e :: f :: g :: h :: rest →
        (4194314 < Be e f g h → r = Mux.TooLarge) ∧
        (Be e f g h ≤ 4194314 → IsMuxReady r (Be a b c d) (Be e f g h))) ⦄ := by
  unfold mux_head
  -- the constants of the Rust code, as numbers
  have hlen : MUX_HEADER_LEN = 8#usize := by unfold MUX_HEADER_LEN; rfl
  have hmax : MAX_MUX_PAYLOAD = 4194314#usize := by unfold MAX_MUX_PAYLOAD; rfl
  by_cases small : buf.val.length < 8
  -- fewer than eight bytes: the function answers `Need`, and no list of eight bytes is the buffer
  · have : Slice.len buf < MUX_HEADER_LEN := by
      rw [hlen]; simp [Slice.len]; scalar_tac
    simp only [this, ite_true]
    refine (WP.spec_ok _).mpr ⟨fun _ => rfl, ?_⟩
    intro a b c d e f g h rest hb
    exfalso; simp [hb] at small; omega
  · have notsmall : ¬ Slice.len buf < MUX_HEADER_LEN := by
      rw [hlen]; simp [Slice.len]; scalar_tac
    simp only [notsmall, ite_false]
    -- eight or more: the buffer is its first eight bytes and the rest
    obtain ⟨a, b, c, d, e, f, g, h, rest, hb⟩ : ∃ a b c d e f g h rest,
        buf.val = a :: b :: c :: d :: e :: f :: g :: h :: rest := by
      match hv : buf.val with
      | a :: b :: c :: d :: e :: f :: g :: h :: rest => exact ⟨a, b, c, d, e, f, g, h, rest, rfl⟩
      | [] | [_] | [_, _] | [_, _, _] | [_, _, _, _] | [_, _, _, _, _] | [_, _, _, _, _, _]
      | [_, _, _, _, _, _, _] => rw [hv] at small; simp at small
    have s1 := be32_spec buf 4#usize [a, b, c, d] rest e f g h (by simp [hb]) (by simp)
    -- the length is read first (`be32 buf 4`)
    step with s1 as ⟨ i1, hi1 ⟩
    simp only [lift, Std.bind_ok]
    have cv := cast_usize i1
    rw [hmax]
    by_cases big : 4194314 < Be e f g h
    -- over the limit: `TooLarge`, and the connection is not read
    · have gt : UScalar.cast UScalarTy.Usize i1 > 4194314#usize := by scalar_tac
      simp only [gt, ite_true]
      refine (WP.spec_ok _).mpr ⟨fun h8 => by omega, ?_⟩
      intro a' b' c' d' e' f' g' h' rest' hb'
      have same := hb.symm.trans hb'
      simp only [List.cons.injEq] at same
      obtain ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩ := same
      refine ⟨fun _ => rfl, fun le => by omega⟩
    -- within it: the connection is read (`be32 buf 0`) and the answer is `Ready`
    · have le : ¬ UScalar.cast UScalarTy.Usize i1 > 4194314#usize := by scalar_tac
      simp only [le, ite_false]
      have s0 := be32_spec buf 0#usize [] (e :: f :: g :: h :: rest) a b c d (by simp [hb]) (by simp)
      step with s0 as ⟨ i2, hi2 ⟩
      refine ⟨fun h8 => by omega, ?_⟩
      intro a' b' c' d' e' f' g' h' rest' hb'
      have same := hb.symm.trans hb'
      simp only [List.cons.injEq] at same
      obtain ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩ := same
      refine ⟨fun big' => by omega, fun _ => ?_⟩
      simp only [IsMuxReady]
      exact ⟨hi2, by omega⟩

/-- `head` answers what the bytes say. -/
theorem head_spec (buf : Slice Std.U8) :
    head buf ⦃ r =>
      (buf.val.length < 10 → r = none) ∧
      (∀ a b c d e f g h i j rest,
        buf.val = a :: b :: c :: d :: e :: f :: g :: h :: i :: j :: rest →
        ∃ hd : Header, r = some hd ∧ hd.len.val = Be a b c d ∧ hd.stream.val = Be e f g h ∧
          hd.kind = i ∧ hd.flags = j) ⦄ := by
  unfold head
  have hlen : HEADER_LEN = 10#usize := by unfold HEADER_LEN; rfl
  by_cases small : buf.val.length < 10
  -- fewer than ten bytes: none
  · have : Slice.len buf < HEADER_LEN := by
      rw [hlen]; simp [Slice.len]; scalar_tac
    simp only [this, ite_true]
    refine (WP.spec_ok _).mpr ⟨fun _ => rfl, ?_⟩
    intro a b c d e f g h i j rest hb
    exfalso; simp [hb] at small; omega
  · have notsmall : ¬ Slice.len buf < HEADER_LEN := by
      rw [hlen]; simp [Slice.len]; scalar_tac
    simp only [notsmall, ite_false]
    obtain ⟨a, b, c, d, e, f, g, h, i, j, rest, hb⟩ : ∃ a b c d e f g h i j rest,
        buf.val = a :: b :: c :: d :: e :: f :: g :: h :: i :: j :: rest := by
      match hv : buf.val with
      | a :: b :: c :: d :: e :: f :: g :: h :: i :: j :: rest =>
        exact ⟨a, b, c, d, e, f, g, h, i, j, rest, rfl⟩
      | [] | [_] | [_, _] | [_, _, _] | [_, _, _, _] | [_, _, _, _, _] | [_, _, _, _, _, _]
      | [_, _, _, _, _, _, _] | [_, _, _, _, _, _, _, _] | [_, _, _, _, _, _, _, _, _] =>
        rw [hv] at small; simp at small
    -- ten or more: the length, the id, then the two single bytes
    have s0 := be32_spec buf 0#usize [] (e :: f :: g :: h :: i :: j :: rest) a b c d (by simp [hb]) (by simp)
    have s1 := be32_spec buf 4#usize [a, b, c, d] (i :: j :: rest) e f g h (by simp [hb]) (by simp)
    step with s0 as ⟨ l, hl ⟩
    step with s1 as ⟨ st, hst ⟩
    step as ⟨ k, hk ⟩
    step as ⟨ fl, hfl ⟩
    refine ⟨fun h10 => by omega, ?_⟩
    intro a' b' c' d' e' f' g' h' i' j' rest' hb'
    have same := hb.symm.trans hb'
    simp only [List.cons.injEq] at same
    obtain ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩ := same
    refine ⟨{ len := l, stream := st, kind := k, flags := fl }, rfl, hl, hst, ?_, ?_⟩
    · simp [hk, hb]
    · simp [hfl, hb]

/-- `is_oversize` is "the length is more than 4 MiB". -/
theorem is_oversize_spec (h : Header) :
    Header.is_oversize h ⦃ r => r = decide (4194304 < h.len.val) ⦄ := by
  unfold Header.is_oversize
  simp only [lift, Std.bind_ok]
  have cv := cast_usize h.len
  have hm : MAX_MESSAGE = 4194304#usize := by unfold MAX_MESSAGE; rfl
  rw [hm]
  refine (WP.spec_ok _).mpr ?_
  by_cases c : 4194304 < h.len.val
  · have : UScalar.cast UScalarTy.Usize h.len > 4194304#usize := by scalar_tac
    simp [this, c]
  · have : ¬ UScalar.cast UScalarTy.Usize h.len > 4194304#usize := by scalar_tac
    simp [this, c]

/-- `from_client` is "the id is odd". -/
theorem from_client_spec (h : Header) :
    Header.from_client h ⦃ r => r = decide (h.stream.val % 2 = 1) ⦄ := by
  unfold Header.from_client
  step as ⟨ i, hi ⟩
  by_cases c : h.stream.val % 2 = 1
  · have : i = 1#u32 := UScalar.eq_of_val_eq (by simp [hi, c])
    simp [this, c]
  · have : ¬ i = 1#u32 := fun e => c (by have := congrArg UScalar.val e; simpa [hi] using this)
    simp [this, c]

end TtrpcCore
