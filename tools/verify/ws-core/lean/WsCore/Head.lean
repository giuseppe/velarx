-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof that `head` answers what the table of Spec.lean says, for every
-- list of bytes.
--
-- Why it is needed: it is the claim.  The proof reads the answer of `length` (Heads.lean), then
-- goes through the cases of the code: the key is there or it is not, the mask flag is set or not.
--
-- Read before this file: WsCore/Spec.lean, WsCore/Heads.lean and WsCore/Keys.lean.
--
-- Notation: `f x ⦃ r => P r ⦄` reads: the Rust function `f`, given `x`, returns and its answer `r`
-- satisfies `P r`.  `s.drop i` and `s.take i` are the list `s` without its first `i` elements and its
-- first `i` elements.  `step` goes through one line of the Rust function; `scalar_tac` and `omega`
-- prove facts about numbers by arithmetic.  A loop is proved with an INVARIANT, a statement true at
-- every round, and a MEASURE, a number that falls at every round (the places left), which is why the
-- loop ends.
import WsCore.Keys
open Aeneas Aeneas.Std Result velarx_ws_core
namespace WsCore

theorem head_is_what_the_bytes_say : HeadIsWhatTheBytesSay := by
  intro buf
  unfold head
  by_cases lt2 : buf.len < 2#usize
  · simp only [lt2, ite_true]
    refine (WP.spec_ok _).mpr ?_
    have : buf.len.val < 2 := (UScalar.lt_equiv _ _).mp lt2
    simp only [Slice.len_val] at this
    refine ⟨fun _ => rfl, ?_⟩
    intro b0 b1 rest is_buf
    have : buf.val.length = rest.length + 2 := by simp [is_buf]
    simp only [Slice.length] at *
    omega
  · simp only [lt2, ite_false]
    have two : 2 ≤ buf.length := by
      have h : ¬ buf.len.val < 2 := (UScalar.lt_equiv _ _).not.mp lt2
      have : buf.len.val = buf.length := Slice.len_val _
      omega
    obtain ⟨b0, b1, rest, is_buf⟩ : ∃ b0 b1 rest, buf.val = b0 :: b1 :: rest := by
      match h : buf.val with
      | [] => simp [Slice.length, h] at two
      | [_] => simp [Slice.length, h] at two
      | b0 :: b1 :: rest => exact ⟨b0, b1, rest, rfl⟩
    refine WP.spec_bind (length_answers buf b0 b1 rest is_buf) ?_
    intro l hl
    have uniq : ∀ c0 c1 rest', buf.val = c0 :: c1 :: rest' → c0 = b0 ∧ c1 = b1 ∧ rest' = rest := by
      intro c0 c1 rest' h
      rw [is_buf] at h
      simp at h
      exact ⟨h.1.symm, h.2.1.symm, h.2.2.symm⟩
    have long : 2 ≤ buf.val.length := by simpa [Slice.length] using two
    rcases l with _ | _ | ⟨len, at_⟩
    · -- the head is not all there: the length bytes are not
      dsimp only
      refine (WP.spec_ok _).mpr ?_
      refine ⟨fun h => by omega, ?_⟩
      intro c0 c1 rest' h
      obtain ⟨rfl, rfl, rfl⟩ := uniq c0 c1 rest' h
      obtain ⟨need, big, ok⟩ := hl
      -- the other two cases of `hl` cannot be: `Need` is neither `TooLarge` nor `Is`
      have not_there : ¬ LengthBytes c1 ≤ rest'.length := by
        intro enough
        by_cases large : MaxPayload < Declared c1 rest'
        · exact absurd (big enough large) (by simp)
        · obtain ⟨_, _, h, _⟩ := ok enough (by omega)
          exact absurd h (by simp)
      refine ⟨fun _ => rfl, fun h => absurd h not_there, fun h => absurd h not_there,
        fun h => absurd h not_there⟩
    · -- the length is too large
      dsimp only
      refine (WP.spec_ok _).mpr ?_
      refine ⟨fun h => by omega, ?_⟩
      intro c0 c1 rest' h
      obtain ⟨rfl, rfl, rfl⟩ := uniq c0 c1 rest' h
      obtain ⟨need, big, ok⟩ := hl
      have enough : LengthBytes c1 ≤ rest'.length := by
        by_contra short
        exact absurd (need (by omega)) (by simp)
      have large : MaxPayload < Declared c1 rest' := by
        by_contra small
        obtain ⟨_, _, h, _⟩ := ok enough (by omega)
        exact absurd h (by simp)
      refine ⟨fun h => by omega, fun _ _ => rfl, fun _ h => by omega, fun _ h => by omega⟩
    · -- the length is known
      obtain ⟨need, big, ok⟩ := hl
      have enough : LengthBytes b1 ≤ rest.length := by
        by_contra short
        exact absurd (need (by omega)) (by simp)
      have small : Declared b1 rest ≤ MaxPayload := by
        by_contra large
        exact absurd (big enough (by omega)) (by simp)
      obtain ⟨len', at', is_is, len_val, at_val⟩ := ok enough small
      have inj := Length.Is.injEq len at_ len' at'
      rw [eq_comm] at is_is
      simp only [Length.Is.injEq] at is_is
      obtain ⟨rfl, rfl⟩ := is_is
      dsimp only
      step as ⟨ x, is_x ⟩
      have x_b1 : x = b1 := by rw [is_x]; simp [is_buf]
      subst x_b1
      step as ⟨ i2, is_i2 ⟩
      simp only [lift, Std.bind_ok]
      have i2_eq : i2 = x &&& 128#u8 := UScalar.eq_of_val_eq is_i2
      have masked_iff : (i2 != 0#u8) = decide (x.val ≥ 128) := by rw [i2_eq]; exact and_128 x
      have buf_len : buf.length = rest.length + 2 := by
        have : buf.val.length = rest.length + 2 := by simp [is_buf]
        simpa [Slice.length] using this
      have max_big : MaxPayload = 16777216 := rfl
      -- what the bytes before the payload are, once the length has been read
      have fin_bit (i4 : Std.U8) : (i4 &&& 128#u8 != 0#u8) = decide (i4.val ≥ 128) := and_128 i4
      by_cases masked : x.val ≥ 128
      · have hl_len : HeaderLength x = at'.val + 4 := by
          unfold HeaderLength; simp only [at_val, masked, ite_true]
        simp only [masked_iff, masked, decide_true, ite_true]
        have lb_small : LengthBytes x ≤ 8 := by unfold LengthBytes; split_ifs <;> omega
        step as ⟨ hd, is_hd ⟩
        by_cases short : buf.len < hd
        · simp only [short, ite_true]
          refine (WP.spec_ok _).mpr ?_
          have : buf.len.val < hd.val := (UScalar.lt_equiv _ _).mp short
          simp only [Slice.len_val] at this
          refine ⟨fun h => by omega, ?_⟩
          intro c0 c1 rest' h
          obtain ⟨rfl, rfl, rfl⟩ := uniq c0 c1 rest' h
          exact ⟨fun h => by omega, fun _ h => by omega, fun _ _ _ => rfl,
            fun _ _ h => by omega⟩
        · simp only [short, ite_false]
          have not_short : hd.val ≤ buf.len.val := by
            have h : ¬ buf.len.val < hd.val := (UScalar.lt_equiv _ _).not.mp short
            omega
          have there : at'.val + 4 ≤ buf.length := by
            have h1 : buf.len.val = buf.length := Slice.len_val _
            have h2 : buf.length = buf.val.length := rfl
            omega
          refine WP.spec_bind (key_loop_answers buf at' (Array.repeat 4#usize 0#u8) 0#usize
            there (by simp) (by simp)) ?_
          intro mask1 is_mask1
          step as ⟨ i4, is_i4 ⟩
          have b0_is : i4 = b0 := by rw [is_i4]; simp [is_buf]
          subst b0_is
          refine ⟨fun h => by omega, ?_⟩
          intro c0 c1 rest' h
          obtain ⟨rfl, rfl, rfl⟩ := uniq c0 c1 rest' h
          refine ⟨fun h => by omega, fun _ h => by omega, fun _ _ h => by omega, fun _ _ _ => ?_⟩
          simp only [IsReady, fin_bit, and_15, masked, decide_true, ite_true, true_and]
          refine ⟨?_, ?_, ?_⟩
          · rw [is_mask1, at_val, is_buf]; simp
          · omega
          · exact len_val
      · have hl_len : HeaderLength x = at'.val := by
          unfold HeaderLength; simp [at_val, masked]
        simp only [masked_iff, masked, decide_false, Bool.false_eq_true, ↓reduceIte]
        step as ⟨ i4, is_i4 ⟩
        have b0_is : i4 = b0 := by rw [is_i4]; simp [is_buf]
        subst b0_is
        refine ⟨fun h => by omega, ?_⟩
        intro c0 c1 rest' h
        obtain ⟨rfl, rfl, rfl⟩ := uniq c0 c1 rest' h
        refine ⟨fun h => by omega, fun _ h => by omega, fun _ _ h => by omega, fun _ _ _ => ?_⟩
        simp only [IsReady, fin_bit, and_15, masked, decide_false, ite_false, true_and]
        refine ⟨?_, ?_, ?_⟩
        · rfl
        · omega
        · exact len_val

end WsCore
