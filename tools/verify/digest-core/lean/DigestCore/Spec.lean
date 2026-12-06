-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of crates/digest-core, the grammar of a digest `algorithm:hex`
-- (`sha256:` and 64 hex digits, `sha512:` and 128), in words and in statements, with no proof.  This
-- file is what a reviewer reads; Lean checks the rest (the proofs are in the other files of
-- DigestCore/, and Theorems.lean ties each claim below to its proof).
--
-- Why it is needed: a digest comes from a registry, from an image, from the database or from a
-- user, and names a file of the store, so a digest that is not exactly what it looks like is a path
-- or a hash the engine did not mean.  The tests of the crate (src/tests.rs) check the grammar on
-- every short string over a small alphabet; each claim below is the same rule for EVERY byte
-- string.  A proof is worth what its statement says, so each claim has a comment of what it claims
-- and of what it does NOT.
--
-- The grammar is written first, over plain lists of numbers (each byte as a number from 0 to 255),
-- by what a digest IS (`Digits`, `Spells`), and not as the Rust code again, so a claim that says the
-- code accepts the grammar says something.  What the code accepts:
--   * an OCI digest (`parse`): the name `sha256` and 64, or `sha512` and 128, lower-case hex digits
--     `0-9a-f`, with a `:` between; the name is what is before the FIRST `:`;
--   * the text of an fs-verity digest (`parse_fsverity`): `fsverity-sha256-12:` or
--     `fsverity-sha512-12:` and the digits; the form of the TOC of a layer (`parse_toc_fsverity`):
--     `sha256-12:` or `sha512-12:` and the digits; a key (`parse_key`) is the fs-verity text when it
--     begins with `fsverity-`, and an OCI digest when not;
--   * the digits alone (`from_hex`) of an algorithm that the caller names, and an image id
--     (`from_id`): 64 or 128 lower-case hex digits, the length telling the algorithm;
--   * `is_hex_id`: any non-empty run of hex digits of either case (the id or the prefix of an id a
--     user types).
-- Upper case, white space, a second `:`, any byte over 127 and a length that is not exactly the
-- algorithm's are refused.
--
-- What is accepted is DECODED into the first bytes of an output array (as many as the algorithm
-- has: 32 or 64): byte `k` is 16 times the value of digit `2k` plus the value of digit `2k + 1`
-- (`DecodedBytes`), and nothing else of the array changes.  `encode` is the other way: the lower-case
-- digits of the bytes.
--
-- Total correctness: each claim says that the function RETURNS (no panic, no overflow, no index
-- outside a slice or an array, every loop ends) and what its answer is.  Nothing is assumed of the
-- bytes.
--
-- Both directions: "what is accepted is in the grammar" alone is satisfied by a parser that refuses
-- everything.  So each reader is claimed to accept EXACTLY the grammar (what it accepts is in it,
-- and everything in it is accepted), and to name the reason of every refusal exactly.
--
-- Read before this file: the header of crates/digest-core/src/lib.rs (its numbered rules).
--
-- Index.  What each claim is about:
--
--   Claimed (each for every byte string):
--     TheTableIsFixed                  `alg_name` and `alg_len`: sha256 has 32 bytes (64 digits)
--                                      and sha512 64 (128), and no more than the output holds
--     TextsAreAcceptedExactlyWhenInTheGrammar
--                                      `parse`, `parse_fsverity`, `parse_toc_fsverity` and
--                                      `parse_key` accept a text, with its kind and algorithm,
--                                      exactly when it is in the grammar above
--     DigitsAreAcceptedExactlyWhenInTheGrammar
--                                      `from_hex` accepts exactly the lower-case digits of the
--                                      right length, `from_id` exactly 64 or 128 of them
--     AcceptedDigitsAreDecoded         what the six readers accept is decoded into the output as
--                                      `DecodedBytes` says, past the digest nothing is changed
--     EveryRefusalHasItsReason         the error of each reader is exactly the first fault: no `:`,
--                                      an unknown name, the number of digits, a byte that is no
--                                      digit; and where in the text
--     EncodeWritesTheDigits            `encode` writes, for each byte, its two lower-case digits
--     DecodeThenEncodeIsTheIdentity    the digits of an accepted text, decoded and encoded, are the
--                                      same digits (lower case is canonical)
--     EncodeThenDecodeIsTheIdentity    the bytes of a digest, encoded and decoded, are the same
--                                      bytes
--     IsHexIdIsExact                   `is_hex_id` says `true` exactly for a non-empty run of hex
--                                      digits of either case
--     EveryFunctionReturns             each of the functions above returns on every input
--
--   Trusted: Charon and Aeneas (../../pins) and Lean; nothing else (the crate calls no function of
--   the standard library that has to be modelled by hand).
--
--   Not claimed: the hashing itself (that a digest is the digest of anything: `Digest::of` and
--   `verify` of crates/types hash with the sha2 crate); that the shell (crates/types/src/digest.rs)
--   passes these functions the right text and puts the answer in a `Digest` (it maps the types
--   one to one, and words each error of the core as its message); the `Display`, serde, SQL and
--   zlink conversions; the order and hashing of digests; the error MESSAGES (the core names the
--   reason and the offsets, the shell writes the words); that the digits left of an output array
--   past the digest are zero (they are left as the caller had them); that a digest of the grammar is
--   the digest of anything the caller holds.
--
-- Notation (the logic symbols and `f x ⦃ r => P r ⦄` are in tools/verify/README.md), here the rest:
--   - `s : Slice Std.U8` is a Rust slice of bytes; `s.val` is the list inside it; `Bytes s.val` the
--     bytes as numbers; `out : Array Std.U8 64#usize` is the output array of 64 bytes.
--   - `l ++ l'` is `l` followed by `l'`; `x :: l` is `l` with `x` before it; `l.take n`/`l.drop n`
--     are the first n elements and the others; `l[k]?` is the element `k` of `l` if there is one,
--     `l.getD k 0` that element or 0; `58` is the byte `:`.
--   - `r = core.result.Result.Ok p` is Rust's `r == Ok(p)`, `.Err e` likewise; a function that
--     changes its output array answers a pair `(result, new array)`: `q.1`, `q.2`.
import Extracted.Funs

open Aeneas Aeneas.Std Result velarx_digest_core

namespace DigestCore

/-! ### Bytes -/

/-- The bytes of a slice or an array as plain numbers from 0 to 255. -/
def Bytes (l : List Std.U8) : List Nat := l.map (·.val)

/-- The numbers of the bytes of a piece of text, for example `Ascii "sha256"`. -/
def Ascii (text : String) : List Nat := text.toList.map Char.toNat

/-- A lower-case hex digit: `0` to `9`, `a` to `f`. -/
def IsLowerHex (b : Nat) : Prop := (48 ≤ b ∧ b ≤ 57) ∨ (97 ≤ b ∧ b ≤ 102)

/-- A hex digit of either case: the lower-case ones and `A` to `F`. -/
def IsHexAnyCase (b : Nat) : Prop := IsLowerHex b ∨ (65 ≤ b ∧ b ≤ 70)

/-- The number a lower-case hex digit stands for: `0` to `9` for `0` to `9`, 10 to 15 for `a` to `f`. -/
def HexValue (b : Nat) : Nat := if b ≤ 57 then b - 48 else b - 87

/-- The lower-case hex digit of a number from 0 to 15. -/
def HexDigitOf (v : Nat) : Nat := if v < 10 then 48 + v else 87 + v

/-! ### The algorithms -/

/-- The name of an algorithm in the text of a digest. -/
def AlgName : Alg → List Nat
  | Alg.Sha256 => Ascii "sha256"
  | Alg.Sha512 => Ascii "sha512"

/-- The length of a digest of the algorithm, in bytes. -/
def AlgBytes : Alg → Nat
  | Alg.Sha256 => 32
  | Alg.Sha512 => 64

/-- The name of an algorithm in the text of an fs-verity digest, `fsverity-sha256-12`. -/
def FsverityName (a : Alg) : List Nat := Ascii "fsverity-" ++ AlgName a ++ Ascii "-12"

/-- The name of an algorithm in the form of the TOC of a layer, `sha256-12`. -/
def TocName (a : Alg) : List Nat := AlgName a ++ Ascii "-12"

/-! ### The grammar -/

/-- `ds` are the digits of a digest of the algorithm: exactly twice as many lower-case hex digits as
the digest has bytes. -/
def Digits (a : Alg) (ds : List Nat) : Prop :=
  ds.length = 2 * AlgBytes a ∧ ∀ b ∈ ds, IsLowerHex b

/-- `text` is a name written with `named`, a `:` and the digits of the algorithm: `sha256:` and 64
digits when `named` is `AlgName`. -/
def Spells (named : Alg → List Nat) (a : Alg) (text : List Nat) : Prop :=
  ∃ ds, Digits a ds ∧ text = named a ++ 58 :: ds

/-- The first `:` of `text` is its byte `c`: that is a `:` and no byte before it is. -/
def ColonAt (text : List Nat) (c : Nat) : Prop :=
  text[c]? = some 58 ∧ ∀ b ∈ text.take c, b ≠ 58

/-! ### The byte for each pair of digits, and the digits for each byte -/

/-- What the bytes of the output must be after the digits `ds` of a digest of the algorithm are read:
byte `k` of the digest is 16 times the value of digit `2k` plus the value of digit `2k + 1`, and the
bytes past the digest are what `out` had. -/
def DecodedBytes (a : Alg) (ds out out' : List Nat) : Prop :=
  ∀ k, out'[k]? =
    if k < AlgBytes a
    then some (16 * HexValue (ds.getD (2 * k) 0) + HexValue (ds.getD (2 * k + 1) 0))
    else out[k]?

/-- What the digits written by `encode` of the bytes `raw` must be: digit `2k` is the digit of the
high half of byte `k`, digit `2k + 1` that of the low half, and the places past the digits are what
`out` had. -/
def EncodedDigits (a : Alg) (raw out out' : List Nat) : Prop :=
  ∀ j, out'[j]? =
    if j < 2 * AlgBytes a
    then some (HexDigitOf (if j % 2 = 0 then raw.getD (j / 2) 0 / 16 else raw.getD (j / 2) 0 % 16))
    else out[j]?

/-! ### The reasons of a refusal -/

/-- Why the digits `ds`, which begin at the place `start` of the text read, are refused for the
algorithm: either there are not twice as many as the digest has bytes (the error says where they
begin, how many there are and how many there should be), or there are and a byte is no lower-case hex
digit (the error says where the digits begin). -/
def DigitsFault (a : Alg) (start : Nat) (ds : List Nat) (e : velarx_digest_core.Error) : Prop :=
  (ds.length ≠ 2 * AlgBytes a ∧
    ∃ d g w, e = Error.Length a d g w ∧ d.val = start ∧ g.val = ds.length ∧ w.val = 2 * AlgBytes a) ∨
  (ds.length = 2 * AlgBytes a ∧ (∃ b ∈ ds, ¬ IsLowerHex b) ∧ ∃ d, e = Error.NotHex d ∧ d.val = start)

/-- Why a text read as `named`, a `:` and digits is refused, and with which error: there is no `:`;
or the name before the first `:` is none of the algorithms' (the error `unknown` says where the `:` is);
or the name is one and its digits are at fault (`DigitsFault`, from the place after the `:`). -/
def NamedRefusal (named : Alg → List Nat) (unknown : Std.Usize → velarx_digest_core.Error) (text : List Nat)
    (e : velarx_digest_core.Error) : Prop :=
  (58 ∉ text ∧ e = Error.NoAlgorithm) ∨
  (∃ c, ColonAt text c ∧ (∀ a, text.take c ≠ named a) ∧ ∃ u, e = unknown u ∧ u.val = c) ∨
  (∃ c a, ColonAt text c ∧ text.take c = named a ∧ DigitsFault a (c + 1) (text.drop (c + 1)) e)

/-- Why an image id of that many bytes is refused: it is neither 64 nor 128 bytes (the error says how
many), or it is of an algorithm's length and its digits are at fault (from the place 0). -/
def IdRefusal (id : List Nat) (e : velarx_digest_core.Error) : Prop :=
  (id.length ≠ 64 ∧ id.length ≠ 128 ∧ ∃ n, e = Error.IdLength n ∧ n.val = id.length) ∨
  (∃ a, id.length = 2 * AlgBytes a ∧ DigitsFault a 0 id e)

/-- The text of a key begins with `fsverity-`. -/
def IsFsverityKey (text : List Nat) : Prop := Ascii "fsverity-" <+: text

/-! ### The claims -/

/-- `alg_name` and `alg_len` are the table: `sha256` has 32 bytes, so 64 digits, `sha512` 64 bytes, so
128, and a digest is never longer than the 64 bytes of the output.  Not claimed: that these are the
right algorithms for the engine. -/
def TheTableIsFixed : Prop :=
  (∀ a, alg_name a ⦃ n => Bytes n.val = AlgName a ⦄) ∧
  (∀ a, alg_len a ⦃ n => n.val = AlgBytes a ∧ AlgBytes a ≤ 64 ⦄) ∧
  2 * AlgBytes Alg.Sha256 = 64 ∧ 2 * AlgBytes Alg.Sha512 = 128

/-- Each of the four readers of a whole text answers `Ok` with a kind and an algorithm exactly when the
text is in its grammar, and answers `Ok` with that kind and no other:
`parse` OCI texts (kind content), `parse_fsverity` fs-verity texts and `parse_toc_fsverity` the form
of the TOC (kind fs-verity), `parse_key` either of the first two (an OCI one is content, an fs-verity
one is fs-verity).  So what is refused is exactly what is outside: upper case, white space, a second
`:`, a wrong length, a name the table has not.  Not claimed: what the shell does with the answer. -/
def TextsAreAcceptedExactlyWhenInTheGrammar : Prop :=
  (∀ (text : Slice Std.U8) (out : Array Std.U8 64#usize), parse text out ⦃ q =>
    ∀ k a, q.1 = core.result.Result.Ok ⟨k, a⟩ ↔
      (k = Kind.Content ∧ Spells AlgName a (Bytes text.val)) ⦄) ∧
  (∀ (text : Slice Std.U8) (out : Array Std.U8 64#usize), parse_fsverity text out ⦃ q =>
    ∀ k a, q.1 = core.result.Result.Ok ⟨k, a⟩ ↔
      (k = Kind.FsVerity ∧ Spells FsverityName a (Bytes text.val)) ⦄) ∧
  (∀ (text : Slice Std.U8) (out : Array Std.U8 64#usize), parse_toc_fsverity text out ⦃ q =>
    ∀ k a, q.1 = core.result.Result.Ok ⟨k, a⟩ ↔
      (k = Kind.FsVerity ∧ Spells TocName a (Bytes text.val)) ⦄) ∧
  (∀ (text : Slice Std.U8) (out : Array Std.U8 64#usize), parse_key text out ⦃ q =>
    ∀ k a, q.1 = core.result.Result.Ok ⟨k, a⟩ ↔
      ((k = Kind.Content ∧ Spells AlgName a (Bytes text.val)) ∨
       (k = Kind.FsVerity ∧ Spells FsverityName a (Bytes text.val))) ⦄)

/-- `from_hex` of an algorithm accepts exactly the digits of that algorithm (`Digits`), and `from_id`
exactly the digits of 64 or 128 lower-case hex digits, answering the algorithm the length tells. -/
def DigitsAreAcceptedExactlyWhenInTheGrammar : Prop :=
  (∀ (a : Alg) (ds : Slice Std.U8) (out : Array Std.U8 64#usize), from_hex a ds out ⦃ q =>
    (q.1 = core.result.Result.Ok () ↔ Digits a (Bytes ds.val)) ⦄) ∧
  (∀ (id : Slice Std.U8) (out : Array Std.U8 64#usize), from_id id out ⦃ q =>
    ∀ a, q.1 = core.result.Result.Ok a ↔ Digits a (Bytes id.val) ⦄)

/-- What a reader accepts is decoded into the output: byte `k` of the digest is 16 times the value of
digit `2k` plus the value of digit `2k + 1`, for the first `32` or `64` bytes, and the rest of the
output is as the caller left it.  Said for the six readers; the digits of the text are what comes
after its `:` (all of an id and of the digits `from_hex` is given). -/
def AcceptedDigitsAreDecoded : Prop :=
  (∀ (text : Slice Std.U8) (out : Array Std.U8 64#usize), parse text out ⦃ q =>
    ∀ k a ds, q.1 = core.result.Result.Ok ⟨k, a⟩ → Bytes text.val = AlgName a ++ 58 :: ds →
      DecodedBytes a ds (Bytes out.val) (Bytes q.2.val) ⦄) ∧
  (∀ (text : Slice Std.U8) (out : Array Std.U8 64#usize), parse_fsverity text out ⦃ q =>
    ∀ k a ds, q.1 = core.result.Result.Ok ⟨k, a⟩ → Bytes text.val = FsverityName a ++ 58 :: ds →
      DecodedBytes a ds (Bytes out.val) (Bytes q.2.val) ⦄) ∧
  (∀ (text : Slice Std.U8) (out : Array Std.U8 64#usize), parse_toc_fsverity text out ⦃ q =>
    ∀ k a ds, q.1 = core.result.Result.Ok ⟨k, a⟩ → Bytes text.val = TocName a ++ 58 :: ds →
      DecodedBytes a ds (Bytes out.val) (Bytes q.2.val) ⦄) ∧
  (∀ (text : Slice Std.U8) (out : Array Std.U8 64#usize), parse_key text out ⦃ q =>
    ∀ k a ds, q.1 = core.result.Result.Ok ⟨k, a⟩ →
      (Bytes text.val = AlgName a ++ 58 :: ds ∨ Bytes text.val = FsverityName a ++ 58 :: ds) →
      DecodedBytes a ds (Bytes out.val) (Bytes q.2.val) ⦄) ∧
  (∀ (a : Alg) (ds : Slice Std.U8) (out : Array Std.U8 64#usize), from_hex a ds out ⦃ q =>
    q.1 = core.result.Result.Ok () → DecodedBytes a (Bytes ds.val) (Bytes out.val) (Bytes q.2.val) ⦄) ∧
  (∀ (id : Slice Std.U8) (out : Array Std.U8 64#usize), from_id id out ⦃ q =>
    ∀ a, q.1 = core.result.Result.Ok a →
      DecodedBytes a (Bytes id.val) (Bytes out.val) (Bytes q.2.val) ⦄)

/-- The error of each reader is exactly the first fault of the text, with the places it names (the
`:` for the name, the first digit for the digits): `NamedRefusal` for the four readers of a whole text
(the fault of the name is `UnknownAlgorithm` for an OCI text and `UnknownKind` for the fs-verity ones),
`DigitsFault` for `from_hex` (from place 0), `IdRefusal` for `from_id`.  Every error is one of them
and every one of them is the error of such a text: the length is looked at before the digits. -/
def EveryRefusalHasItsReason : Prop :=
  (∀ (text : Slice Std.U8) (out : Array Std.U8 64#usize), parse text out ⦃ q =>
    ∀ e, q.1 = core.result.Result.Err e ↔
      NamedRefusal AlgName Error.UnknownAlgorithm (Bytes text.val) e ⦄) ∧
  (∀ (text : Slice Std.U8) (out : Array Std.U8 64#usize), parse_fsverity text out ⦃ q =>
    ∀ e, q.1 = core.result.Result.Err e ↔
      NamedRefusal FsverityName Error.UnknownKind (Bytes text.val) e ⦄) ∧
  (∀ (text : Slice Std.U8) (out : Array Std.U8 64#usize), parse_toc_fsverity text out ⦃ q =>
    ∀ e, q.1 = core.result.Result.Err e ↔
      NamedRefusal TocName Error.UnknownKind (Bytes text.val) e ⦄) ∧
  (∀ (text : Slice Std.U8) (out : Array Std.U8 64#usize), parse_key text out ⦃ q =>
    ∀ e, q.1 = core.result.Result.Err e ↔
      ((IsFsverityKey (Bytes text.val) →
          NamedRefusal FsverityName Error.UnknownKind (Bytes text.val) e) ∧
       (¬ IsFsverityKey (Bytes text.val) →
          NamedRefusal AlgName Error.UnknownAlgorithm (Bytes text.val) e)) ⦄) ∧
  (∀ (a : Alg) (ds : Slice Std.U8) (out : Array Std.U8 64#usize), from_hex a ds out ⦃ q =>
    ∀ e, q.1 = core.result.Result.Err e ↔ DigitsFault a 0 (Bytes ds.val) e ⦄) ∧
  (∀ (id : Slice Std.U8) (out : Array Std.U8 64#usize), from_id id out ⦃ q =>
    ∀ e, q.1 = core.result.Result.Err e ↔ IdRefusal (Bytes id.val) e ⦄)

/-- `encode` of the bytes of an `a` digest writes `2 * AlgBytes a` digits at the start of the output:
two lower-case hex digits for each byte, the high half first, and nothing else is changed; it answers
how many digits it wrote. -/
def EncodeWritesTheDigits : Prop :=
  ∀ (a : Alg) (raw : Array Std.U8 64#usize) (out : Array Std.U8 128#usize),
    encode a raw out ⦃ q =>
      q.1.val = 2 * AlgBytes a ∧ EncodedDigits a (Bytes raw.val) (Bytes out.val) (Bytes q.2.val) ⦄

/-- Decode then encode is the identity on what is accepted: for the digits of a text that `from_hex`
accepts, `encode` of the bytes it wrote gives those digits again, and so does it for what `parse`
accepts of an OCI text: lower case is the one spelling of a digest, upper case is not accepted.
Not claimed: that the digits are those of any content. -/
def DecodeThenEncodeIsTheIdentity : Prop :=
  (∀ (a : Alg) (ds : Slice Std.U8) (out : Array Std.U8 64#usize) (buf : Array Std.U8 128#usize),
    from_hex a ds out ⦃ q => q.1 = core.result.Result.Ok () →
      encode a q.2 buf ⦃ w => ∀ j, j < 2 * AlgBytes a → (Bytes w.2.val)[j]? = (Bytes ds.val)[j]? ⦄ ⦄) ∧
  (∀ (text : Slice Std.U8) (out : Array Std.U8 64#usize) (buf : Array Std.U8 128#usize),
    parse text out ⦃ q => ∀ k a ds, q.1 = core.result.Result.Ok ⟨k, a⟩ →
      Bytes text.val = AlgName a ++ 58 :: ds →
      encode a q.2 buf ⦃ w => ∀ j, j < 2 * AlgBytes a → (Bytes w.2.val)[j]? = ds[j]? ⦄ ⦄)

/-- Encode then decode is the identity on the bytes of a digest: the digits `encode` writes of the
first `AlgBytes a` bytes of `raw`, given to `from_hex`, are accepted and decode to those bytes. -/
def EncodeThenDecodeIsTheIdentity : Prop :=
  ∀ (a : Alg) (raw : Array Std.U8 64#usize) (buf : Array Std.U8 128#usize)
    (out : Array Std.U8 64#usize),
    encode a raw buf ⦃ w => ∀ digits : Slice Std.U8, Bytes digits.val = (Bytes w.2.val).take w.1.val →
      from_hex a digits out ⦃ q => q.1 = core.result.Result.Ok () ∧
        ∀ k, k < AlgBytes a → (Bytes q.2.val)[k]? = (Bytes raw.val)[k]? ⦄ ⦄

/-- `is_hex_id` says `true` exactly when the bytes are not empty and every one is a hex digit of either
case. -/
def IsHexIdIsExact : Prop :=
  ∀ s : Slice Std.U8, is_hex_id s ⦃ r =>
    (r = true ↔ s.val ≠ [] ∧ ∀ b ∈ Bytes s.val, IsHexAnyCase b) ⦄

/-- Each function returns on every input: no panic, no overflow, no index outside a slice or an array,
and no loop that does not end. -/
def EveryFunctionReturns : Prop :=
  (∀ (text : Slice Std.U8) (out : Array Std.U8 64#usize),
    parse text out ⦃ _ => True ⦄ ∧ parse_fsverity text out ⦃ _ => True ⦄ ∧
    parse_toc_fsverity text out ⦃ _ => True ⦄ ∧ parse_key text out ⦃ _ => True ⦄ ∧
    from_id text out ⦃ _ => True ⦄) ∧
  (∀ (a : Alg) (ds : Slice Std.U8) (out : Array Std.U8 64#usize), from_hex a ds out ⦃ _ => True ⦄) ∧
  (∀ s : Slice Std.U8, is_hex_id s ⦃ _ => True ⦄) ∧
  (∀ (a : Alg) (raw : Array Std.U8 64#usize) (out : Array Std.U8 128#usize),
    encode a raw out ⦃ _ => True ⦄)

end DigestCore
