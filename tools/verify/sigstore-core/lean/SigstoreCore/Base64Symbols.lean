-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the two small functions of crates/sigstore-core/src/base64.rs that turn a
-- byte into a base64 value (`sextet`) and a value into a byte (`symbol`) are exactly the table of
-- the alphabet of Spec.lean (`Sym`), and the facts about `B64`, the base64 text of Spec.lean, that
-- the proofs of the loops need: its length, how it splits at a multiple of three bytes, and how
-- four bytes of a list are read.
--
-- Why it is needed: the decoder and the encoder (Base64Group.lean, Base64Decode.lean,
-- Base64Encode.lean) are written with arithmetic on `u8` and the two functions below; the claims of
-- Spec.lean are about `B64`.  This file is the bridge between the two.
--
-- Read before this file: Spec.lean.
--
-- Notation: `decide` checks a statement about finitely many numbers by computing it; `scalar_tac`
-- and `omega` decide facts of linear arithmetic on machine integers and numbers; `split` makes one
-- case of each `if`; `step as ⟨ x, hx ⟩` runs one Rust line and names its result `x` and what is
-- known of it `hx`.
import SigstoreCore.Spec

open Aeneas Aeneas.Std Result velarx_sigstore_core

namespace SigstoreCore

/-- The alphabet has 64 symbols. -/
theorem alphabet_length : Alphabet.length = 64 := by decide

/-- The symbol of a value below 64, written as the five ranges of the alphabet (so that `omega`
can read it). -/
theorem sym_table : ∀ v, v < 64 → Sym v =
    (if v < 26 then 65 + v else if v < 52 then 97 + (v - 26) else if v < 62 then 48 + (v - 52)
      else if v = 62 then 43 else 47) := by decide

/-- A value that is not below 64 has the symbol `=`. -/
theorem sym_big (v : Nat) (big : 64 ≤ v) : Sym v = 61 := by
  simp [Sym, List.getD_eq_getElem?_getD, alphabet_length, big]

/-- Two values below 64 with the same symbol are the same value. -/
theorem sym_injective : ∀ u, u < 64 → ∀ v, v < 64 → Sym u = Sym v → u = v := by decide

/-- No symbol of the alphabet is the padding `=`. -/
theorem sym_not_pad : ∀ v, v < 64 → Sym v ≠ 61 := by decide

/-- A symbol is `+`, `/`, a digit, a capital letter or a small letter. -/
theorem sym_class : ∀ v, v < 64 → Sym v = 43 ∨ Sym v = 47 ∨ (48 ≤ Sym v ∧ Sym v ≤ 57) ∨
    (65 ≤ Sym v ∧ Sym v ≤ 90) ∨ (97 ≤ Sym v ∧ Sym v ≤ 122) := by decide

/-- What `sextet c` answers `r` says of the byte `c`: either `r` is the value of the symbol `c`
(below 64), or `r` is 64 and `c` is the symbol of no value. -/
def SextetOf (c : Std.U8) (r : Std.U8) : Prop :=
  (r.val < 64 ∧ Sym r.val = c.val) ∨ (r.val = 64 ∧ ∀ v, v < 64 → Sym v ≠ c.val)

/-- The answer 64 is right for a byte that is the symbol of no value. -/
theorem sextet_none (c : Std.U8) (not_sym : ∀ v, v < 64 → Sym v ≠ c.val) :
    (ok 64#u8 : Result Std.U8) ⦃ r => SextetOf c r ⦄ := by
  simp only [WP.spec_ok, SextetOf]
  exact Or.inr ⟨rfl, not_sym⟩

/-- `sextet` of any byte returns, and its answer is the value of the symbol, or 64 for a byte that
is not a symbol. -/
theorem sextet_says (c : Std.U8) : base64.sextet c ⦃ r => SextetOf c r ⦄ := by
  unfold base64.sextet
  -- below `+`
  split
  · exact sextet_none c (fun v hv => by have := sym_class v hv; scalar_tac)
  -- `+`
  split
  · simp only [WP.spec_ok, SextetOf]
    refine Or.inl ⟨by simp, ?_⟩
    rw [show (62#u8 : Std.U8).val = 62 from rfl, sym_table 62 (by omega)]; simp; scalar_tac
  -- between `+` and `/`
  split
  · exact sextet_none c (fun v hv => by have := sym_class v hv; scalar_tac)
  -- `/`
  split
  · simp only [WP.spec_ok, SextetOf]
    refine Or.inl ⟨by simp, ?_⟩
    rw [show (63#u8 : Std.U8).val = 63 from rfl, sym_table 63 (by omega)]; simp; scalar_tac
  -- between `/` and `0`
  split
  · exact sextet_none c (fun v hv => by have := sym_class v hv; scalar_tac)
  -- a digit
  split
  · step as ⟨ i, hi ⟩
    step as ⟨ r, hr ⟩
    refine Or.inl ⟨by scalar_tac, ?_⟩
    rw [sym_table r.val (by scalar_tac)]; split_ifs <;> scalar_tac
  -- between the digits and the capitals
  split
  · exact sextet_none c (fun v hv => by have := sym_class v hv; scalar_tac)
  -- a capital letter
  split
  · step as ⟨ r, hr ⟩
    refine Or.inl ⟨by scalar_tac, ?_⟩
    rw [sym_table r.val (by scalar_tac)]; split_ifs <;> scalar_tac
  -- between the capitals and the small letters
  split
  · exact sextet_none c (fun v hv => by have := sym_class v hv; scalar_tac)
  -- a small letter
  split
  · step as ⟨ i, hi ⟩
    step as ⟨ r, hr ⟩
    refine Or.inl ⟨by scalar_tac, ?_⟩
    rw [sym_table r.val (by scalar_tac)]; split_ifs <;> scalar_tac
  -- above `z`
  · exact sextet_none c (fun v hv => by have := sym_class v hv; scalar_tac)

/-- `symbol` of any value returns the symbol of Spec.lean for it (`=` for a value that is not below
64). -/
theorem symbol_says (v : Std.U8) : base64.symbol v ⦃ r => r.val = Sym v.val ⦄ := by
  unfold base64.symbol
  split
  · step as ⟨ r, hr ⟩
    rw [sym_table v.val (by scalar_tac)]; split_ifs <;> scalar_tac
  split
  · step as ⟨ i, hi ⟩
    step as ⟨ r, hr ⟩
    rw [sym_table v.val (by scalar_tac)]; split_ifs <;> scalar_tac
  split
  · step as ⟨ i, hi ⟩
    step as ⟨ r, hr ⟩
    rw [sym_table v.val (by scalar_tac)]; split_ifs <;> scalar_tac
  split
  · simp only [WP.spec_ok]
    rw [sym_table v.val (by scalar_tac)]; split_ifs <;> scalar_tac
  split
  · simp only [WP.spec_ok]
    rw [sym_table v.val (by scalar_tac)]; split_ifs <;> scalar_tac
  · simp only [WP.spec_ok]
    rw [sym_big v.val (by scalar_tac)]; rfl

/-- When `c` is the symbol of the value `v` (below 64), any answer `a` that `SextetOf` allows is
`v`. -/
theorem sextet_inv (c a : Std.U8) (v : Nat) (ha : SextetOf c a) (below : v < 64)
    (is_sym : Sym v = c.val) : a.val = v := by
  rcases ha with ⟨a_lt, a_sym⟩ | ⟨_, none⟩
  · exact sym_injective _ a_lt _ below (by rw [a_sym, is_sym])
  · exact absurd is_sym (none v below)

/-! ### The base64 text `B64` -/

/-- Three bytes and the bytes after them: the text is four symbols and the text of the rest. -/
theorem B64_quad (x y z : Nat) (rest : List Nat) : B64 (x :: y :: z :: rest) =
    [Sym (x / 4), Sym (x % 4 * 16 + y / 16), Sym (y % 16 * 4 + z / 64), Sym (z % 64)] ++
      B64 rest := rfl

/-- The text of `l` has four bytes for each three bytes of `l`, rounded up. -/
theorem B64_length : ∀ l : List Nat, (B64 l).length = 4 * ((l.length + 2) / 3) := by
  intro l
  induction l using B64.induct with
  | case1 => simp [B64]
  | case2 x => simp [B64]
  | case3 x y => simp [B64]
  | case4 x y z rest ih => simp [B64, ih]; omega

/-- The text of `l` followed by `t` is the text of `l` and the text of `t`, when the length of `l`
is a multiple of three (no padding is written in the middle). -/
theorem B64_append : ∀ l t : List Nat, l.length % 3 = 0 → B64 (l ++ t) = B64 l ++ B64 t := by
  intro l t
  induction l using B64.induct with
  | case1 => simp [B64]
  | case2 x => intro h; simp at h
  | case3 x y => intro h; simp at h
  | case4 x y z rest ih => intro h; simp [B64] at h ⊢; exact ih (by omega)

/-- The first four symbols of the text of `rest` are the text of its first three bytes. -/
theorem B64_take (rest : List Nat) : B64 (rest.take 3) = (B64 rest).take 4 := by
  rcases rest with _ | ⟨x, _ | ⟨y, _ | ⟨z, r⟩⟩⟩ <;> simp [B64]

/-- The symbols of the text of `rest` after the first four are the text of the bytes after its
first three. -/
theorem B64_drop (rest : List Nat) : (B64 rest).drop 4 = B64 (rest.drop 3) := by
  rcases rest with _ | ⟨x, _ | ⟨y, _ | ⟨z, r⟩⟩⟩ <;> simp [B64]

/-- Only the empty list has the empty text. -/
theorem B64_eq_nil (l : List Nat) (empty : B64 l = []) : l = [] := by
  have := B64_length l
  rw [empty] at this
  simp at this
  exact List.eq_nil_of_length_eq_zero (by omega)

/-! ### Reading bytes of a slice -/

/-- The byte `c` read at `j` of a slice is the element `j` of its list of numbers. -/
theorem bytes_at (input : Slice Std.U8) (j : Nat) (c : Std.U8) (inside : j < input.length)
    (is_c : c = input.val[j]) : (Bytes input.val)[j]? = some c.val := by
  simp [Bytes, is_c, List.getElem?_eq_getElem inside]

/-- The four elements of a list from `i` on, when they are there. -/
theorem take4 (l : List Nat) (i : Nat) (a b c d : Nat) (h0 : l[i]? = some a)
    (h1 : l[i+1]? = some b) (h2 : l[i+2]? = some c) (h3 : l[i+3]? = some d) :
    (l.drop i).take 4 = [a, b, c, d] := by
  apply List.ext_getElem?
  intro k
  rcases k with _ | _ | _ | _ | k
  · simpa using h0
  · simpa [Nat.add_comm] using h1
  · simpa [Nat.add_comm] using h2
  · simpa [Nat.add_comm] using h3
  · simp

/-- The first `i + 3` elements of a list are the first `i` and the three after them. -/
theorem take3 (l : List Nat) (i : Nat) (a b c : Nat) (h0 : l[i]? = some a)
    (h1 : l[i+1]? = some b) (h2 : l[i+2]? = some c) : l.take (i + 3) = l.take i ++ [a, b, c] := by
  rw [List.take_add]
  congr 1
  apply List.ext_getElem?
  intro k
  rcases k with _ | _ | _ | k
  · simpa using h0
  · simpa [Nat.add_comm] using h1
  · simpa [Nat.add_comm] using h2
  · simp

/-- The first `i + 2` elements of a list are the first `i` and the two after them. -/
theorem take2 (l : List Nat) (i : Nat) (a b : Nat) (h0 : l[i]? = some a)
    (h1 : l[i+1]? = some b) : l.take (i + 2) = l.take i ++ [a, b] := by
  rw [List.take_add]
  congr 1
  apply List.ext_getElem?
  intro k
  rcases k with _ | _ | k
  · simpa using h0
  · simpa [Nat.add_comm] using h1
  · simp

/-- The first `i + 1` elements of a list are the first `i` and the one after them. -/
theorem take1 (l : List Nat) (i : Nat) (a : Nat) (h0 : l[i]? = some a) :
    l.take (i + 1) = l.take i ++ [a] := by
  rw [List.take_add]
  congr 1
  apply List.ext_getElem?
  intro k
  rcases k with _ | k
  · simpa using h0
  · simp

end SigstoreCore
