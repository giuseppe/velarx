-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `decode` of crates/sigstore-core/src/base64.rs does with a whole
-- text.  Its loop (`decode_loop`) reads the text four symbols at a time with `decode_group`.
-- `decode_loop_sound`: when the loop says yes, the text is the base64 text of the bytes it wrote.
-- `decode_loop_complete`: for a text that is the base64 text of some bytes, it says yes and wrote
-- exactly those bytes.  The three claims about `decode` follow.
--
-- Why it is needed: these are the claims of Spec.lean about the decoder, the one that reads the
-- signature, the payload and the Rekor entry of a bundle nobody vouched for.
--
-- Read before this file: Spec.lean, Base64Symbols.lean, Base64Group.lean, and `decode` in base64.rs.
--
-- Notation: `loop.spec_decr_nat` proves that a loop returns because a number goes down at each turn
-- and a fact (the invariant) is kept by each turn; `split` makes one case of each `if`; `step as
-- ⟨ x, hx ⟩` runs one Rust line and names its result `x` and what is known of it `hx`; `subst`
-- replaces a name by what it is equal to; `l.take k`, `l.drop k` are the first `k` elements of a
-- list and the rest; `omega` and `scalar_tac` decide linear arithmetic.
import SigstoreCore.Base64Group

open Aeneas Aeneas.Std Result velarx_sigstore_core

namespace SigstoreCore

/-- The loop of `decode`, from the start, on a text whose length `n` is a multiple of four: when it
says yes, the text is exactly the base64 text of the bytes it wrote.  At each turn the bytes written
so far are `P`, the text before `i` is the text of `P`, and while the end is not reached `P` has a
multiple of three bytes (no padding was met). -/
theorem decode_loop_sound (input : Slice Std.U8) (n : Std.Usize) (n_is : n.val = input.length)
    (aligned : n.val % 4 = 0) :
    base64.decode_loop input n (alloc.vec.Vec.new Std.U8) 0#usize true ⦃ r =>
      r.2 = true → B64 (Bytes r.1.val) = Bytes input.val ⦄ := by
  unfold base64.decode_loop
  apply loop.spec_decr_nat (fun q => if q.2.2 = true then n.val + 1 - q.2.1.val else 0)
    (fun q => q.2.1.val % 4 = 0 ∧ q.2.1.val ≤ n.val ∧
      (q.2.2 = true → q.1.length ≤ q.2.1.val ∧ ∃ P : List Nat, Bytes q.1.val = P ∧
        B64 P = (Bytes input.val).take q.2.1.val ∧ (q.2.1.val < n.val → P.length % 3 = 0)))
  · rintro ⟨out, i, ok1⟩ ⟨i4, i_le, kept⟩
    simp only at i4 i_le kept ⊢
    unfold base64.decode_loop.body
    split
    · rename_i going
      split
      · -- a group is read
        rename_i below
        have below : i.val < n.val := by scalar_tac
        obtain ⟨small, P, out_is, text, whole⟩ := kept going
        have room : i.val + 4 ≤ input.length := by omega
        step as ⟨ i1, h1 ⟩
        step with group_sound input i (decide (i1 = n)) out room small as ⟨ ok2, out1, grew ⟩
        refine ⟨by omega, by omega, fun is_ok => ?_, by split <;> omega⟩
        obtain ⟨t, out1_is, tx, tlen, tfull⟩ := grew is_ok
        have lengths : (Bytes out1.val).length = out1.length := by
          simp [Bytes, alloc.vec.Vec.length]
        have lengths0 : (Bytes out.val).length = out.length := by
          simp [Bytes, alloc.vec.Vec.length]
        rw [out1_is] at lengths ⊢
        simp only [List.length_append] at lengths
        subst out_is
        refine ⟨by omega, ?_, fun inside => ?_⟩
        · -- the text so far is the text of the bytes so far and these
          rw [B64_append _ _ (whole below), text, tx, h1, ← List.take_add]
        · have not_last : decide (i1 = n) = false := by simp; omega
          have := tfull not_last
          simp only [List.length_append]
          have := whole below
          omega
      · -- the whole text was read
        rename_i not_below
        have at_end : i.val = n.val := by scalar_tac
        obtain ⟨_, P, out_is, text, _⟩ := kept going
        subst out_is
        refine (WP.spec_ok _).mpr (fun _ => ?_)
        rw [text, at_end, n_is]
        simp [Bytes]
    · -- a group was refused: the loop ends, and says no
      rename_i stopped
      refine (WP.spec_ok _).mpr (fun is_ok => absurd is_ok stopped)
  · refine ⟨by simp, by simp, fun _ => ⟨by simp [alloc.vec.Vec.length, alloc.vec.Vec.new], [],
      by simp [Bytes, alloc.vec.Vec.new], by simp [B64], fun _ => rfl⟩⟩

/-- The loop of `decode`, from the start, on the base64 text of the bytes `b` (a text whose length
`n` is a multiple of four): it says yes and wrote exactly `b`.  At each turn the bytes written so
far are the first `3 * (i / 4)` of `b`, and the text from `i` on is the text of the others. -/
theorem decode_loop_complete (input : Slice Std.U8) (n : Std.Usize) (n_is : n.val = input.length)
    (aligned : n.val % 4 = 0) (b : List Nat) (bytes : ∀ x ∈ b, x < 256)
    (text : B64 b = Bytes input.val) :
    base64.decode_loop input n (alloc.vec.Vec.new Std.U8) 0#usize true ⦃ r =>
      r.2 = true ∧ Bytes r.1.val = b ⦄ := by
  unfold base64.decode_loop
  apply loop.spec_decr_nat (fun q => n.val + 1 - q.2.1.val)
    (fun q => q.2.2 = true ∧ q.2.1.val % 4 = 0 ∧ q.2.1.val ≤ n.val ∧ q.1.length ≤ q.2.1.val ∧
      Bytes q.1.val = b.take (3 * (q.2.1.val / 4)) ∧
      (Bytes input.val).drop q.2.1.val = B64 (b.drop (3 * (q.2.1.val / 4))))
  · rintro ⟨out, i, ok1⟩ ⟨going, i4, i_le, small, out_is, rest_text⟩
    simp only at going i4 i_le small out_is rest_text ⊢
    subst going
    unfold base64.decode_loop.body
    simp only [ite_true]
    have Llen : (Bytes input.val).length = n.val := by simp [Bytes, n_is, Slice.length]
    split
    · -- a group is read
      rename_i below
      have below : i.val < n.val := by scalar_tac
      have room : i.val + 4 ≤ input.length := by omega
      -- how many bytes of `b` are left, and the text they make
      have drop_len := congrArg List.length rest_text
      simp only [List.length_drop, Llen] at drop_len
      have rest_pos : 0 < b.length - 3 * (i.val / 4) := by
        rcases Nat.eq_zero_or_pos (b.length - 3 * (i.val / 4)) with zero | pos
        · have : b.drop (3 * (i.val / 4)) = [] := List.drop_eq_nil_of_le (by omega)
          rw [this] at drop_len
          simp [B64] at drop_len
          omega
        · exact pos
      step as ⟨ i1, h1 ⟩
      -- the next three bytes of `b` (or the last one or two) are what the group stands for
      have group := group_complete input i (decide (i1 = n)) out room small
        ((b.drop (3 * (i.val / 4))).take 3) (by simp; omega) (by simp)
        (fun x hx => bytes x (List.mem_of_mem_drop (List.mem_of_mem_take hx)))
        (fun short => by
          simp only [List.length_take, List.length_drop] at short
          rw [B64_length] at drop_len
          simp only [List.length_drop] at drop_len
          have : i1 = n := UScalar.eq_of_val_eq (by omega)
          simp [this])
        (by rw [B64_take, ← rest_text])
      step with group as ⟨ ok2, out1, ok2_true, out1_is ⟩
      subst ok2_true
      have lengths : (Bytes out1.val).length = out1.length := by
        simp [Bytes, alloc.vec.Vec.length]
      rw [out1_is] at lengths
      simp only [List.length_append, List.length_take] at lengths
      have lengths0 : (Bytes out.val).length = out.length := by
        simp [Bytes, alloc.vec.Vec.length]
      refine ⟨rfl, by omega, by omega, by omega, ?_, ?_, by omega⟩
      · rw [out1_is, out_is, h1, show 3 * ((i.val + 4) / 4) = 3 * (i.val / 4) + 3 by omega,
          List.take_add]
      · have e1 : (Bytes input.val).drop (i.val + 4) = ((Bytes input.val).drop i.val).drop 4 := by
          rw [List.drop_drop]
        rw [h1, show 3 * ((i.val + 4) / 4) = 3 * (i.val / 4) + 3 by omega, e1, rest_text,
          B64_drop, List.drop_drop]
    · -- the whole text was read: nothing is left of `b`
      rename_i not_below
      have at_end : i.val = n.val := by scalar_tac
      have nothing : (Bytes input.val).drop i.val = [] := List.drop_eq_nil_of_le (by omega)
      rw [nothing] at rest_text
      have empty := B64_eq_nil _ rest_text.symm
      refine (WP.spec_ok _).mpr ⟨rfl, ?_⟩
      rw [out_is]
      exact List.take_of_length_le (by simpa using empty)
  · refine ⟨rfl, by simp, by simp, by simp [alloc.vec.Vec.length, alloc.vec.Vec.new],
      by simp [Bytes, alloc.vec.Vec.new], by simpa using text.symm⟩

/-- Two lists of machine bytes with the same numbers are the same list. -/
theorem bytes_inj (l m : List Std.U8) (same : Bytes l = Bytes m) : l = m := by
  have : Function.Injective (fun x : Std.U8 => x.val) := fun x y h => UScalar.eq_of_val_eq h
  exact List.map_injective_iff.mpr this same

/-- `decode` returns on any text, and when it answers some bytes, their base64 text is the text. -/
theorem decode_sound (input : Slice Std.U8) : base64.decode input ⦃ r =>
    ∀ v, r = some v → B64 (Bytes v.val) = Bytes input.val ⦄ := by
  unfold base64.decode
  step as ⟨ i, hi ⟩
  split
  · -- the length is not a multiple of four
    simp only [WP.spec_ok]; intro v h; simp at h
  · rename_i aligned
    have aligned : (Slice.len input).val % 4 = 0 := by
      have : i.val = 0 := by simpa using aligned
      scalar_tac
    step with decode_loop_sound input (Slice.len input) (by simp) aligned as ⟨ out, ok1, hr ⟩
    split
    · rename_i is_ok
      simp only [WP.spec_ok]; intro v h; cases h; exact hr is_ok
    · simp only [WP.spec_ok]; intro v h; simp at h

/-- `decode` of the base64 text of `data` returns, and answers `data`. -/
theorem decode_complete (input : Slice Std.U8) (data : List Std.U8)
    (canonical : B64 (Bytes data) = Bytes input.val) :
    base64.decode input ⦃ r => ∃ v, r = some v ∧ v.val = data ⦄ := by
  have bytes : ∀ x ∈ Bytes data, x < 256 := by
    intro x hx
    simp only [Bytes, List.mem_map] at hx
    obtain ⟨u, _, rfl⟩ := hx
    scalar_tac
  have len := congrArg List.length canonical
  rw [B64_length] at len
  have n_is : (Slice.len input).val = input.length := by simp
  have aligned : (Slice.len input).val % 4 = 0 := by
    have : (Bytes input.val).length = input.length := by simp [Bytes]
    omega
  unfold base64.decode
  step as ⟨ i, hi ⟩
  split
  · rename_i bad
    have : i.val = 0 := by simp at bad; scalar_tac
    scalar_tac
  · step with decode_loop_complete input (Slice.len input) n_is aligned (Bytes data) bytes canonical
      as ⟨ out, ok1, is_ok, out_is ⟩
    subst is_ok
    simp only [ite_true]
    exact (WP.spec_ok _).mpr ⟨out, rfl, bytes_inj _ _ out_is⟩

/-- When `decode` refuses a text, it is the base64 text of no bytes: if it were, `decode_complete`
says it would have been accepted. -/
theorem decode_refuses (input : Slice Std.U8) : base64.decode input ⦃ r =>
    r = none → ∀ data : List Std.U8, B64 (Bytes data) ≠ Bytes input.val ⦄ := by
  by_cases canonical : ∃ data : List Std.U8, B64 (Bytes data) = Bytes input.val
  · obtain ⟨data, is_canonical⟩ := canonical
    exact WP.spec_mono (decode_complete input data is_canonical)
      (fun r ⟨v, is_some, _⟩ is_none => by simp [is_some] at is_none)
  · exact WP.spec_mono (decode_sound input) (fun r _ _ data e => canonical ⟨data, e⟩)

end SigstoreCore
