-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: `algorithm` of crates/sigstore-core/src/digest.rs accepts exactly the text
-- of a digest of the hashes it knows (see `DigestOf` in Spec.lean): `has_prefix` and `hex_tail`,
-- the two checks it is made of, are exactly "begins with" and "the rest is that many lower case
-- hexadecimal digits", and the three names cannot be confused.
--
-- Why it is needed: the payload of a signature names the manifest it signs by such a digest, and
-- the shell hashes the manifest with the algorithm `algorithm` names, so a digest that is accepted
-- with a wrong shape would be compared (or not) in the wrong way.
--
-- Read before this file: Spec.lean, Base64Symbols.lean (`bytes_at`), and digest.rs.
--
-- Notation: `a <+: b` is "`a` is the beginning of `b`"; `loop.spec_decr_nat` proves that a loop
-- returns because a number goes down at each turn and a fact (the invariant) is kept by each turn;
-- `split` makes one case of each `if`; `step as ⟨ x, hx ⟩` runs one Rust line and names its result
-- `x` and what is known of it `hx`; `simp only [..]` rewrites with the facts named.
import SigstoreCore.Base64Symbols

open Aeneas Aeneas.Std Result velarx_sigstore_core

namespace SigstoreCore

/-- `is_lower_hex` of any byte says whether it is one of `0` to `9`, `a` to `f`. -/
theorem is_lower_hex_says (b : Std.U8) :
    digest.is_lower_hex b ⦃ r => (r = true ↔ LowerHex b.val) ⦄ := by
  unfold digest.is_lower_hex LowerHex
  split
  · simp only [WP.spec_ok]; scalar_tac
  split
  · simp only [WP.spec_ok]; scalar_tac
  split
  · simp only [WP.spec_ok]; scalar_tac
  · simp only [WP.spec_ok]; scalar_tac

/-- "Every byte from `k` on is a lower case hexadecimal digit", said one place at a time. -/
theorem hex_from_pointwise (l : List Nat) (k : Nat) :
    HexFrom l k ↔ ∀ j, k ≤ j → ∀ c, l[j]? = some c → LowerHex c := by
  constructor
  · intro all j from_k c at_j
    apply all
    rw [List.mem_iff_getElem?]
    exact ⟨j - k, by rw [List.getElem?_drop, show k + (j - k) = j by omega]; exact at_j⟩
  · intro all c inside
    rw [List.mem_iff_getElem?] at inside
    obtain ⟨j, hj⟩ := inside
    rw [List.getElem?_drop] at hj
    exact all (k + j) (by omega) c hj

/-- The loop of `hex_tail`, started at `start` inside the bytes, says yes exactly when every byte
from `start` on is a lower case hexadecimal digit. -/
theorem hex_tail_loop_says (d : Slice Std.U8) (start : Std.Usize) (inside : start.val ≤ d.length) :
    digest.hex_tail_loop d start ⦃ r => (r = true ↔ HexFrom (Bytes d.val) start.val) ⦄ := by
  simp only [hex_from_pointwise]
  unfold digest.hex_tail_loop
  apply loop.spec_decr_nat (fun i => d.length - i.val)
    (fun i => start.val ≤ i.val ∧ i.val ≤ d.length ∧
      ∀ j, start.val ≤ j → j < i.val → ∀ c, (Bytes d.val)[j]? = some c → LowerHex c)
  · intro i ⟨from_start, i_le, clean⟩
    unfold digest.hex_tail_loop.body
    simp only [Slice.len]
    split
    · rename_i below
      have below : i.val < d.length := by scalar_tac
      step as ⟨ c, hc ⟩
      have c_at := bytes_at d i.val c below hc
      step with is_lower_hex_says as ⟨ ok, hok ⟩
      split
      · -- a digit: the loop goes on
        rename_i good
        step as ⟨ i1, h1 ⟩
        refine ⟨by omega, by omega, fun j from_j before c' at_j => ?_, by omega⟩
        by_cases here : j = i.val
        · subst here
          rw [c_at] at at_j
          cases at_j
          exact hok.mp good
        · exact clean j from_j (by omega) c' at_j
      · -- not a digit: the loop ends, and says no
        rename_i bad
        refine (WP.spec_ok _).mpr ?_
        simp only [Bool.false_eq_true, false_iff]
        intro all
        have := all i.val from_start c.val c_at
        apply bad
        exact hok.mpr this
    · -- the end: every byte was a digit
      rename_i not_below
      refine (WP.spec_ok _).mpr ?_
      simp only [true_iff]
      intro j from_j c at_j
      have in_range : j < (Bytes d.val).length := by
        rcases Nat.lt_or_ge j (Bytes d.val).length with h | h
        · exact h
        · simp [List.getElem?_eq_none h] at at_j
      have BL : (Bytes d.val).length = d.length := by simp [Bytes, Slice.length]
      exact clean j from_j (by scalar_tac) c at_j
  · exact ⟨le_refl _, inside, fun j h1 h2 => by omega⟩

/-- `hex_tail` of the bytes `d` from `start` (inside them) with `len` says yes exactly when there
are `len` bytes from `start` on and all are lower case hexadecimal digits. -/
theorem hex_tail_says (d : Slice Std.U8) (start len : Std.Usize) (inside : start.val ≤ d.length) :
    digest.hex_tail d start len ⦃ r =>
      (r = true ↔ d.length - start.val = len.val ∧ HexFrom (Bytes d.val) start.val) ⦄ := by
  unfold digest.hex_tail
  step as ⟨ rest, h_rest ⟩
  have rest_is : rest.val = d.length - start.val := by scalar_tac
  split
  · -- not the right number of bytes
    rename_i wrong
    refine (WP.spec_ok _).mpr ?_
    simp only [Bool.false_eq_true, false_iff, not_and]
    intro same
    exfalso
    have : rest ≠ len := by simpa using wrong
    exact this (UScalar.eq_of_val_eq (by omega))
  · rename_i right
    have same : rest.val = len.val := by simpa using right
    have same : d.length - start.val = len.val := by omega
    step with hex_tail_loop_says d start inside as ⟨ r, hr ⟩
    simp only [hr, same, true_and]

/-- The loop of `has_prefix` says yes exactly when the bytes of `p` are the beginning of `d` (which
is not shorter). -/
theorem has_prefix_loop_says (d p : Slice Std.U8) (inside : p.length ≤ d.length) :
    digest.has_prefix_loop d p 0#usize ⦃ r =>
      (r = true ↔ Bytes p.val <+: Bytes d.val) ⦄ := by
  rw [List.prefix_iff_getElem?]
  unfold digest.has_prefix_loop
  apply loop.spec_decr_nat (fun i => p.length - i.val)
    (fun i => i.val ≤ p.length ∧
      ∀ j (h : j < (Bytes p.val).length), j < i.val → (Bytes d.val)[j]? = some (Bytes p.val)[j])
  · intro i ⟨i_le, clean⟩
    unfold digest.has_prefix_loop.body
    simp only [Slice.len]
    split
    · rename_i below
      have below : i.val < p.length := by scalar_tac
      step as ⟨ c, hc ⟩
      step as ⟨ e, he ⟩
      have c_at := bytes_at d i.val c (by omega) hc
      have e_at := bytes_at p i.val e below he
      have BLp : (Bytes p.val).length = p.length := by simp [Bytes, Slice.length]
      have p_at : (Bytes p.val)[i.val]'(by omega) = e.val := by
        have := e_at
        rw [List.getElem?_eq_getElem (by omega)] at this
        exact Option.some.inj this
      split
      · -- the bytes differ: the loop ends, and says no
        rename_i differ
        refine (WP.spec_ok _).mpr ?_
        simp only [Bool.false_eq_true, false_iff]
        intro all
        have := all i.val (by omega)
        rw [c_at, p_at] at this
        have same : c.val = e.val := Option.some.inj this
        have : c = e := UScalar.eq_of_val_eq same
        simp [this] at differ
      · rename_i same
        have same : c = e := UScalar.eq_of_val_eq (by simpa using same)
        step as ⟨ i1, h1 ⟩
        refine ⟨by omega, fun j hj before => ?_, by omega⟩
        by_cases here : j = i.val
        · subst here
          rw [c_at, p_at, same]
        · exact clean j hj (by omega)
    · -- the end of the prefix: all of it matched
      rename_i not_below
      have at_end : i.val = p.length := by scalar_tac
      refine (WP.spec_ok _).mpr ?_
      simp only [true_iff]
      intro j hj
      have BLp : (Bytes p.val).length = p.length := by simp [Bytes, Slice.length]
      exact clean j hj (by omega)
  · have z : (0#usize : Std.Usize).val = 0 := rfl
    exact ⟨by omega, fun j hj before => by omega⟩

/-- `has_prefix` of any bytes `d` and `p` says yes exactly when `p` is the beginning of `d`. -/
theorem has_prefix_says (d p : Slice Std.U8) :
    digest.has_prefix d p ⦃ r => (r = true ↔ Bytes p.val <+: Bytes d.val) ⦄ := by
  unfold digest.has_prefix
  simp only [Slice.len]
  split
  · -- `d` is shorter than `p`
    rename_i short
    refine (WP.spec_ok _).mpr ?_
    simp only [Bool.false_eq_true, false_iff]
    intro pre
    have := pre.length_le
    have BLd : (Bytes d.val).length = d.length := by simp [Bytes, Slice.length]
    have BLp : (Bytes p.val).length = p.length := by simp [Bytes, Slice.length]
    have : d.length < p.length := by scalar_tac
    omega
  · rename_i long
    exact has_prefix_loop_says d p (by scalar_tac)

/-- The text of the digest of `hash` has a head of 7 bytes, for the three names of `algorithm`. -/
theorem head256 : Head "sha256" = [115, 104, 97, 50, 53, 54, 58] := by decide
theorem head384 : Head "sha384" = [115, 104, 97, 51, 56, 52, 58] := by decide
theorem head512 : Head "sha512" = [115, 104, 97, 53, 49, 50, 58] := by decide

/-- A text with a head of 7 bytes is a digest of `hash` with `hexlen` digits exactly when it begins
with the head and the 7 bytes are followed by `hexlen` lower case digits. -/
theorem digest_of_iff (hash : String) (hexlen : Nat) (T : List Nat)
    (seven : (Head hash).length = 7) :
    DigestOf hash hexlen T ↔ (Head hash <+: T ∧ T.length - 7 = hexlen ∧ HexFrom T 7) := by
  have len : (hash ++ ":").length = 7 := by
    simp only [Head, List.length_map] at seven
    exact seven
  unfold DigestOf
  rw [len]
  constructor
  · rintro ⟨pre, l, hex⟩
    exact ⟨pre, by omega, hex⟩
  · rintro ⟨pre, l, hex⟩
    have := pre.length_le
    exact ⟨pre, by omega, hex⟩

/-- A text that begins with one head of the same length does not begin with another. -/
theorem only_one_prefix (a b T : List Nat) (same_length : a.length = b.length) (ne : a ≠ b)
    (pa : a <+: T) : ¬ b <+: T := by
  intro pb
  rw [List.prefix_iff_eq_take] at pa pb
  apply ne
  rw [pa, pb, same_length]

/-- `algorithm` of any bytes returns the hash whose digest they are, and none when they are the
digest of none (see `DigestOf`). -/
theorem algorithm_is_the_shape (text : Slice Std.U8) :
    digest.algorithm text ⦃ r =>
      (r = some .Sha256 ↔ DigestOf "sha256" 64 (Bytes text.val)) ∧
      (r = some .Sha384 ↔ DigestOf "sha384" 96 (Bytes text.val)) ∧
      (r = some .Sha512 ↔ DigestOf "sha512" 128 (Bytes text.val)) ⦄ := by
  have BL : (Bytes text.val).length = text.length := by simp [Bytes, Slice.length]
  have d256 := digest_of_iff "sha256" 64 (Bytes text.val) (by rw [head256]; rfl)
  have d384 := digest_of_iff "sha384" 96 (Bytes text.val) (by rw [head384]; rfl)
  have d512 := digest_of_iff "sha512" 128 (Bytes text.val) (by rw [head512]; rfl)
  have n12 : ∀ T, Head "sha256" <+: T → ¬ Head "sha384" <+: T := fun T h =>
    only_one_prefix _ _ T (by rw [head256, head384]; rfl) (by rw [head256, head384]; decide) h
  have n13 : ∀ T, Head "sha256" <+: T → ¬ Head "sha512" <+: T := fun T h =>
    only_one_prefix _ _ T (by rw [head256, head512]; rfl) (by rw [head256, head512]; decide) h
  have n23 : ∀ T, Head "sha384" <+: T → ¬ Head "sha512" <+: T := fun T h =>
    only_one_prefix _ _ T (by rw [head384, head512]; rfl) (by rw [head384, head512]; decide) h
  unfold digest.algorithm
  step as ⟨ s, hs ⟩
  have s_val : s.val = [115#u8, 104#u8, 97#u8, 50#u8, 53#u8, 54#u8, 58#u8] := by rw [hs]; rfl
  step with has_prefix_says text s as ⟨ b, hb ⟩
  have hb : b = true ↔ Head "sha256" <+: Bytes text.val := by
    rw [hb, head256, s_val]; rfl
  split
  · -- it begins with `sha256:`
    rename_i has256
    have pre := hb.mp has256
    have len7 : 7 ≤ text.length := by
      have := pre.length_le; rw [head256] at this; simp at this; omega
    step with hex_tail_says text 7#usize 64#usize (by simp; omega) as ⟨ b1, hb1 ⟩
    split
    · rename_i hex
      have ok256 := hb1.mp hex
      refine (WP.spec_ok _).mpr ⟨by simpa using d256.mpr ⟨pre, by omega, ok256.2⟩, ?_, ?_⟩
      · simp only [Option.some.injEq, reduceCtorEq, false_iff]
        exact fun h => (n12 _ pre) ((d384.mp h).1)
      · simp only [Option.some.injEq, reduceCtorEq, false_iff]
        exact fun h => (n13 _ pre) ((d512.mp h).1)
    · rename_i no_hex
      refine (WP.spec_ok _).mpr ⟨?_, ?_, ?_⟩
      · simp only [reduceCtorEq, false_iff]
        intro h
        obtain ⟨_, l, hex⟩ := (d256.mp h)
        exact no_hex (hb1.mpr ⟨by omega, hex⟩)
      · simp only [reduceCtorEq, false_iff]
        exact fun h => (n12 _ pre) ((d384.mp h).1)
      · simp only [reduceCtorEq, false_iff]
        exact fun h => (n13 _ pre) ((d512.mp h).1)
  · rename_i not256
    have not1 : ¬ Head "sha256" <+: Bytes text.val := fun h => not256 (hb.mpr h)
    step as ⟨ s1, hs1 ⟩
    have s1_val : s1.val = [115#u8, 104#u8, 97#u8, 51#u8, 56#u8, 52#u8, 58#u8] := by
      rw [hs1]; rfl
    step with has_prefix_says text s1 as ⟨ b1, hb1 ⟩
    have hb1 : b1 = true ↔ Head "sha384" <+: Bytes text.val := by
      rw [hb1, head384, s1_val]; rfl
    split
    · -- it begins with `sha384:`
      rename_i has384
      have pre := hb1.mp has384
      have len7 : 7 ≤ text.length := by
        have := pre.length_le; rw [head384] at this; simp at this; omega
      step with hex_tail_says text 7#usize 96#usize (by simp; omega) as ⟨ b2, hb2 ⟩
      split
      · rename_i hex
        have ok384 := hb2.mp hex
        refine (WP.spec_ok _).mpr ⟨?_, by simpa using d384.mpr ⟨pre, by omega, ok384.2⟩, ?_⟩
        · simp only [Option.some.injEq, reduceCtorEq, false_iff]
          exact fun h => not1 ((d256.mp h).1)
        · simp only [Option.some.injEq, reduceCtorEq, false_iff]
          exact fun h => (n23 _ pre) ((d512.mp h).1)
      · rename_i no_hex
        refine (WP.spec_ok _).mpr ⟨?_, ?_, ?_⟩
        · simp only [reduceCtorEq, false_iff]
          exact fun h => not1 ((d256.mp h).1)
        · simp only [reduceCtorEq, false_iff]
          intro h
          obtain ⟨_, l, hex⟩ := (d384.mp h)
          exact no_hex (hb2.mpr ⟨by omega, hex⟩)
        · simp only [reduceCtorEq, false_iff]
          exact fun h => (n23 _ pre) ((d512.mp h).1)
    · rename_i not384
      have not2 : ¬ Head "sha384" <+: Bytes text.val := fun h => not384 (hb1.mpr h)
      step as ⟨ s2, hs2 ⟩
      have s2_val : s2.val = [115#u8, 104#u8, 97#u8, 53#u8, 49#u8, 50#u8, 58#u8] := by
        rw [hs2]; rfl
      step with has_prefix_says text s2 as ⟨ b3, hb3 ⟩
      have hb3 : b3 = true ↔ Head "sha512" <+: Bytes text.val := by
        rw [hb3, head512, s2_val]; rfl
      split
      · -- it begins with `sha512:`
        rename_i has512
        have pre := hb3.mp has512
        have len7 : 7 ≤ text.length := by
          have := pre.length_le; rw [head512] at this; simp at this; omega
        step with hex_tail_says text 7#usize 128#usize (by simp; omega) as ⟨ b4, hb4 ⟩
        split
        · rename_i hex
          have ok512 := hb4.mp hex
          refine (WP.spec_ok _).mpr ⟨?_, ?_, by simpa using d512.mpr ⟨pre, by omega, ok512.2⟩⟩
          · simp only [Option.some.injEq, reduceCtorEq, false_iff]
            exact fun h => not1 ((d256.mp h).1)
          · simp only [Option.some.injEq, reduceCtorEq, false_iff]
            exact fun h => not2 ((d384.mp h).1)
        · rename_i no_hex
          refine (WP.spec_ok _).mpr ⟨?_, ?_, ?_⟩
          · simp only [reduceCtorEq, false_iff]
            exact fun h => not1 ((d256.mp h).1)
          · simp only [reduceCtorEq, false_iff]
            exact fun h => not2 ((d384.mp h).1)
          · simp only [reduceCtorEq, false_iff]
            intro h
            obtain ⟨_, l, hex⟩ := (d512.mp h)
            exact no_hex (hb4.mpr ⟨by omega, hex⟩)
      · -- it begins with none of the three
        rename_i not512
        have not3 : ¬ Head "sha512" <+: Bytes text.val := fun h => not512 (hb3.mpr h)
        refine (WP.spec_ok _).mpr ⟨?_, ?_, ?_⟩
        · simp only [reduceCtorEq, false_iff]
          exact fun h => not1 ((d256.mp h).1)
        · simp only [reduceCtorEq, false_iff]
          exact fun h => not2 ((d384.mp h).1)
        · simp only [reduceCtorEq, false_iff]
          exact fun h => not3 ((d512.mp h).1)

end SigstoreCore
