-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `decode_group` of crates/sigstore-core/src/base64.rs does with one
-- group of four symbols of the text.  `group_sound`: when it says yes, the bytes it appended to
-- `out` are one, two or three bytes whose base64 text (`B64`) is exactly those four symbols (and
-- three bytes unless the group is the last).  `group_complete`: for the one, two or three bytes
-- whose text is the four symbols, it says yes and appends exactly them.
--
-- Why it is needed: `decode` (Base64Decode.lean) is a loop over the groups of the text; the two
-- claims about the whole text follow from these two about one group.
--
-- Read before this file: Spec.lean, Base64Symbols.lean, and `decode_group` in base64.rs.
--
-- Notation: `r.1`, `r.2` are the parts of the pair `decode_group` returns (is the group good, the
-- bytes so far); `rcases` splits a fact into cases; `obtain ⟨a, b⟩ := h` takes a fact `h` apart;
-- `subst` replaces a name by what it is equal to; `Slice.index_usize` is `input[i]`.
import SigstoreCore.Base64Symbols

open Aeneas Aeneas.Std Result velarx_sigstore_core

namespace SigstoreCore

/-- `pads` of `decode_group`, which counts the padding at the end of the last group, is 2 exactly
for a last group that ends in two `=`, 1 exactly for one that ends in one `=` after a symbol, and 0
otherwise. -/
theorem pads_spec (last : Bool) (c2 c3 : Std.U8) :
    (if last = true then if c3 = 61#u8 then if c2 = 61#u8 then ok 2#i32 else ok 1#i32
      else ok 0#i32 else ok 0#i32 : Result Std.I32) ⦃ p =>
      (p = 2#i32 ↔ (last = true ∧ c3 = 61#u8 ∧ c2 = 61#u8)) ∧
      (p = 1#i32 ↔ (last = true ∧ c3 = 61#u8 ∧ c2 ≠ 61#u8)) ∧
      (p = 0#i32 ↔ ¬ (last = true ∧ c3 = 61#u8)) ∧ (p = 2#i32 ∨ p = 1#i32 ∨ p = 0#i32) ⦄ := by
  split
  · split
    · split <;> simp [*]
    · simp [*]
  · simp [*]

/-- When `decode_group` says yes for the group of four bytes at `i`, what it appended to `out` is
one to three bytes `t` whose base64 text is the four symbols, and three bytes when the group is not
the last.  (`out` has room: it is not longer than `i`, and `i + 4` is inside the input.) -/
theorem group_sound (input : Slice Std.U8) (i : Std.Usize) (last : Bool)
    (out : alloc.vec.Vec Std.U8) (room : i.val + 4 ≤ input.length) (small : out.length ≤ i.val) :
    base64.decode_group input i last out ⦃ r =>
      r.1 = true → ∃ t : List Nat, Bytes r.2.val = Bytes out.val ++ t ∧
        B64 t = ((Bytes input.val).drop i.val).take 4 ∧ t.length ≤ 3 ∧
        (last = false → t.length = 3) ⦄ := by
  have in0 : i.val < input.length := by omega
  have in1 : i.val + 1 < input.length := by omega
  have in2 : i.val + 2 < input.length := by omega
  have in3 : i.val + 3 < input.length := by omega
  unfold base64.decode_group
  step as ⟨ c0, hc0 ⟩
  step with sextet_says as ⟨ a, ha ⟩
  step as ⟨ i2, hi2 ⟩
  step as ⟨ c1, hc1 ⟩
  step with sextet_says as ⟨ b, hb ⟩
  step as ⟨ i4, hi4 ⟩
  step as ⟨ c2, hc2 ⟩
  step as ⟨ i5, hi5 ⟩
  step as ⟨ c3, hc3 ⟩
  have txt := take4 (Bytes input.val) i.val c0.val c1.val c2.val c3.val
    (bytes_at input i.val c0 in0 hc0)
    (bytes_at input (i.val + 1) c1 in1 (by rw [hc1]; simp [hi2]))
    (bytes_at input (i.val + 2) c2 in2 (by rw [hc2]; simp [hi4]))
    (bytes_at input (i.val + 3) c3 in3 (by rw [hc3]; simp [hi5]))
  step with pads_spec last c2 c3 as ⟨ pads, hp2, hp1, hp0, hp ⟩
  have bad : ∀ (v : alloc.vec.Vec Std.U8),
      (ok (false, v) : Result (Bool × alloc.vec.Vec Std.U8)) ⦃ r =>
        r.1 = true → ∃ t : List Nat, Bytes r.2.val = Bytes out.val ++ t ∧
          B64 t = ((Bytes input.val).drop i.val).take 4 ∧ t.length ≤ 3 ∧
          (last = false → t.length = 3) ⦄ := by
    intro v; simp only [WP.spec_ok]; intro h; exact absurd h (by simp)
  -- the first symbol is not one
  split
  · exact bad out
  -- the second symbol is not one
  split
  · exact bad out
  obtain ⟨a_lt, a_sym⟩ : a.val < 64 ∧ Sym a.val = c0.val := by
    rcases ha with ha | ⟨ha, _⟩
    · exact ha
    · scalar_tac
  obtain ⟨b_lt, b_sym⟩ : b.val < 64 ∧ Sym b.val = c1.val := by
    rcases hb with hb | ⟨hb, _⟩
    · exact hb
    · scalar_tac
  split
  · -- the last group, two `=`: one byte
    rename_i p2
    obtain ⟨is_last, c3_pad, c2_pad⟩ := hp2.mp p2
    step as ⟨ i6, h6 ⟩
    split
    · exact bad out
    · rename_i aligned
      have aligned : b.val % 16 = 0 := by
        have : i6.val = 0 := by simpa using aligned
        scalar_tac
      step as ⟨ i7, h7 ⟩
      step as ⟨ i8, h8 ⟩
      step as ⟨ i9, h9 ⟩
      step as ⟨ out1, h1 ⟩
      intro _
      refine ⟨[i9.val], ?_, ?_, by simp, fun not_last => absurd is_last (by simp [not_last])⟩
      · simp [Bytes, h1]
      · rw [txt]
        have e0 : i9.val / 4 = a.val := by scalar_tac
        have e1 : i9.val % 4 * 16 = b.val := by scalar_tac
        have p2 : c2.val = 61 := by simp [c2_pad]
        have p3 : c3.val = 61 := by simp [c3_pad]
        simp [B64, e0, e1, a_sym, b_sym, p2, p3]
  · rename_i not2
    step with sextet_says as ⟨ c, hc ⟩
    -- the third symbol is not one
    split
    · exact bad out
    obtain ⟨c_lt, c_sym⟩ : c.val < 64 ∧ Sym c.val = c2.val := by
      rcases hc with hc | ⟨hc, _⟩
      · exact hc
      · scalar_tac
    split
    · -- the last group, one `=`: two bytes
      rename_i p1
      obtain ⟨is_last, c3_pad, _⟩ := hp1.mp p1
      step as ⟨ i6, h6 ⟩
      split
      · exact bad out
      · rename_i aligned
        have aligned : c.val % 4 = 0 := by
          have : i6.val = 0 := by simpa using aligned
          scalar_tac
        step as ⟨ i7, h7 ⟩
        step as ⟨ i8, h8 ⟩
        step as ⟨ i9, h9 ⟩
        step as ⟨ out1, h1 ⟩
        have l1 : out1.length = out.length + 1 := by simp [alloc.vec.Vec.length, h1]
        step as ⟨ i10, h10 ⟩
        step as ⟨ i11, h11 ⟩
        step as ⟨ i12, h12 ⟩
        step as ⟨ i13, h13 ⟩
        step as ⟨ out2, h2 ⟩
        intro _
        refine ⟨[i9.val, i13.val], ?_, ?_, by simp, fun not_last =>
          absurd is_last (by simp [not_last])⟩
        · simp [Bytes, h1, h2]
        · rw [txt]
          have e0 : i9.val / 4 = a.val := by scalar_tac
          have e1 : i9.val % 4 * 16 + i13.val / 16 = b.val := by scalar_tac
          have e2 : i13.val % 16 * 4 = c.val := by scalar_tac
          have p3 : c3.val = 61 := by simp [c3_pad]
          simp [B64, e0, e1, e2, a_sym, b_sym, c_sym, p3]
    · -- four symbols: three bytes
      rename_i not1
      step with sextet_says as ⟨ d, hd ⟩
      -- the fourth symbol is not one
      split
      · exact bad out
      obtain ⟨d_lt, d_sym⟩ : d.val < 64 ∧ Sym d.val = c3.val := by
        rcases hd with hd | ⟨hd, _⟩
        · exact hd
        · scalar_tac
      step as ⟨ i6, h6 ⟩
      step as ⟨ i7, h7 ⟩
      step as ⟨ i8, h8 ⟩
      step as ⟨ out1, h1 ⟩
      have l1 : out1.length = out.length + 1 := by simp [alloc.vec.Vec.length, h1]
      step as ⟨ i9, h9 ⟩
      step as ⟨ i10, h10 ⟩
      step as ⟨ i11, h11 ⟩
      step as ⟨ i12, h12 ⟩
      step as ⟨ out2, h2 ⟩
      have l2 : out2.length = out.length + 2 := by simp [alloc.vec.Vec.length, h2, l1]
      step as ⟨ i13, h13 ⟩
      step as ⟨ i14, h14 ⟩
      step as ⟨ i15, h15 ⟩
      step as ⟨ out3, h3 ⟩
      intro _
      refine ⟨[i8.val, i12.val, i15.val], ?_, ?_, by simp, fun _ => rfl⟩
      · simp [Bytes, h1, h2, h3]
      · rw [txt]
        have e0 : i8.val / 4 = a.val := by scalar_tac
        have e1 : i8.val % 4 * 16 + i12.val / 16 = b.val := by scalar_tac
        have e2 : i12.val % 16 * 4 + i15.val / 64 = c.val := by scalar_tac
        have e3 : i15.val % 64 = d.val := by scalar_tac
        simp [B64, e0, e1, e2, e3, a_sym, b_sym, c_sym, d_sym]

/-- For one to three bytes `t` whose base64 text is the four symbols at `i` (and three bytes unless
the group is the last), `decode_group` says yes and appends exactly `t` to `out`. -/
theorem group_complete (input : Slice Std.U8) (i : Std.Usize) (last : Bool)
    (out : alloc.vec.Vec Std.U8) (room : i.val + 4 ≤ input.length) (small : out.length ≤ i.val)
    (t : List Nat) (some_bytes : 0 < t.length) (at_most_three : t.length ≤ 3)
    (bytes : ∀ x ∈ t, x < 256) (padded : t.length < 3 → last = true)
    (text : B64 t = ((Bytes input.val).drop i.val).take 4) :
    base64.decode_group input i last out ⦃ r =>
      r.1 = true ∧ Bytes r.2.val = Bytes out.val ++ t ⦄ := by
  have in0 : i.val < input.length := by omega
  have in1 : i.val + 1 < input.length := by omega
  have in2 : i.val + 2 < input.length := by omega
  have in3 : i.val + 3 < input.length := by omega
  unfold base64.decode_group
  step as ⟨ c0, hc0 ⟩
  step with sextet_says as ⟨ a, ha ⟩
  step as ⟨ i2, hi2 ⟩
  step as ⟨ c1, hc1 ⟩
  step with sextet_says as ⟨ b, hb ⟩
  step as ⟨ i4, hi4 ⟩
  step as ⟨ c2, hc2 ⟩
  step as ⟨ i5, hi5 ⟩
  step as ⟨ c3, hc3 ⟩
  have txt := take4 (Bytes input.val) i.val c0.val c1.val c2.val c3.val
    (bytes_at input i.val c0 in0 hc0)
    (bytes_at input (i.val + 1) c1 in1 (by rw [hc1]; simp [hi2]))
    (bytes_at input (i.val + 2) c2 in2 (by rw [hc2]; simp [hi4]))
    (bytes_at input (i.val + 3) c3 in3 (by rw [hc3]; simp [hi5]))
  rw [txt] at text
  step with pads_spec last c2 c3 as ⟨ pads, hp2, hp1, hp0, hp ⟩
  rcases t with _ | ⟨x, _ | ⟨y, _ | ⟨z, _ | ⟨w, rest⟩⟩⟩⟩
  · simp at some_bytes
  · -- one byte and two paddings
    have is_last : last = true := padded (by simp)
    have x_lt : x < 256 := bytes x (by simp)
    simp only [B64, List.cons.injEq, and_true] at text
    obtain ⟨t0, t1, t2, t3⟩ := text
    have a_is : a.val = x / 4 := sextet_inv c0 a _ ha (by omega) t0
    have b_is : b.val = x % 4 * 16 := sextet_inv c1 b _ hb (by omega) t1
    have c2_pad : c2 = 61#u8 := by apply UScalar.eq_of_val_eq; simp [← t2]
    have c3_pad : c3 = 61#u8 := by apply UScalar.eq_of_val_eq; simp [← t3]
    have p2 : pads = 2#i32 := hp2.mpr ⟨is_last, c3_pad, c2_pad⟩
    split
    · scalar_tac
    split
    · scalar_tac
    step as ⟨ i6, h6 ⟩
    split
    · rename_i bad
      exfalso
      have : i6.val ≠ 0 := by simpa using bad
      scalar_tac
    · step as ⟨ i7, h7 ⟩
      step as ⟨ i8, h8 ⟩
      step as ⟨ i9, h9 ⟩
      step as ⟨ out1, h1 ⟩
      have : i9.val = x := by scalar_tac
      simp [Bytes, h1, this]
  · -- two bytes and one padding
    have is_last : last = true := padded (by simp)
    have x_lt : x < 256 := bytes x (by simp)
    have y_lt : y < 256 := bytes y (by simp)
    simp only [B64, List.cons.injEq, and_true] at text
    obtain ⟨t0, t1, t2, t3⟩ := text
    have a_is : a.val = x / 4 := sextet_inv c0 a _ ha (by omega) t0
    have b_is : b.val = x % 4 * 16 + y / 16 := sextet_inv c1 b _ hb (by omega) t1
    have c3_pad : c3 = 61#u8 := by apply UScalar.eq_of_val_eq; simp [← t3]
    have c2_not_pad : c2 ≠ 61#u8 := by
      intro h
      have : c2.val = 61 := by simp [h]
      exact sym_not_pad (y % 16 * 4) (by omega) (by rw [t2, this])
    have p1 : pads = 1#i32 := hp1.mpr ⟨is_last, c3_pad, c2_not_pad⟩
    have not2 : ¬ pads = 2#i32 := by rw [p1]; decide
    split
    · scalar_tac
    split
    · scalar_tac
    step with sextet_says as ⟨ c, hc ⟩
    have c_is : c.val = y % 16 * 4 := sextet_inv c2 c _ hc (by omega) t2
    split
    · scalar_tac
    step as ⟨ i6, h6 ⟩
    split
    · rename_i bad
      exfalso
      have : i6.val ≠ 0 := by simpa using bad
      scalar_tac
    · step as ⟨ i7, h7 ⟩
      step as ⟨ i8, h8 ⟩
      step as ⟨ i9, h9 ⟩
      step as ⟨ out1, h1 ⟩
      have l1 : out1.length = out.length + 1 := by simp [alloc.vec.Vec.length, h1]
      step as ⟨ i10, h10 ⟩
      step as ⟨ i11, h11 ⟩
      step as ⟨ i12, h12 ⟩
      step as ⟨ i13, h13 ⟩
      step as ⟨ out2, h2 ⟩
      have b16 : b.val % 16 = y / 16 := by omega
      have c4 : c.val / 4 = y % 16 := by omega
      have e0 : i9.val = x := by omega
      have e1 : i13.val = y := by omega
      simp [Bytes, h1, h2, e0, e1]
  · -- three bytes
    have x_lt : x < 256 := bytes x (by simp)
    have y_lt : y < 256 := bytes y (by simp)
    have z_lt : z < 256 := bytes z (by simp)
    simp only [B64, List.cons.injEq, and_true, List.append_nil] at text
    obtain ⟨t0, t1, t2, t3⟩ := text
    have a_is : a.val = x / 4 := sextet_inv c0 a _ ha (by omega) t0
    have b_is : b.val = x % 4 * 16 + y / 16 := sextet_inv c1 b _ hb (by omega) t1
    have c3_not_pad : ¬ c3 = 61#u8 := by
      intro h
      have : c3.val = 61 := by simp [h]
      exact sym_not_pad (z % 64) (by omega) (by rw [t3, this])
    have p0 : pads = 0#i32 := hp0.mpr (fun ⟨_, h⟩ => c3_not_pad h)
    have not2 : ¬ pads = 2#i32 := by rw [p0]; decide
    have not1 : ¬ pads = 1#i32 := by rw [p0]; decide
    split
    · scalar_tac
    split
    · scalar_tac
    step with sextet_says as ⟨ c, hc ⟩
    have c_is : c.val = y % 16 * 4 + z / 64 := sextet_inv c2 c _ hc (by omega) t2
    split
    · scalar_tac
    step with sextet_says as ⟨ d, hd ⟩
    have d_is : d.val = z % 64 := sextet_inv c3 d _ hd (by omega) t3
    split
    · scalar_tac
    step as ⟨ i6, h6 ⟩
    step as ⟨ i7, h7 ⟩
    step as ⟨ i8, h8 ⟩
    step as ⟨ out1, h1 ⟩
    have l1 : out1.length = out.length + 1 := by simp [alloc.vec.Vec.length, h1]
    step as ⟨ i9, h9 ⟩
    step as ⟨ i10, h10 ⟩
    step as ⟨ i11, h11 ⟩
    step as ⟨ i12, h12 ⟩
    step as ⟨ out2, h2 ⟩
    have l2 : out2.length = out.length + 2 := by simp [alloc.vec.Vec.length, h2, l1]
    step as ⟨ i13, h13 ⟩
    step as ⟨ i14, h14 ⟩
    step as ⟨ i15, h15 ⟩
    step as ⟨ out3, h3 ⟩
    have b16 : b.val % 16 = y / 16 := by omega
    have c4 : c.val / 4 = y % 16 := by omega
    have c64 : c.val % 4 = z / 64 := by omega
    have e0 : i8.val = x := by omega
    have e1 : i12.val = y := by omega
    have e2 : i15.val = z := by omega
    simp [Bytes, h1, h2, h3, e0, e1, e2]
  · simp at at_most_three; omega

end SigstoreCore
