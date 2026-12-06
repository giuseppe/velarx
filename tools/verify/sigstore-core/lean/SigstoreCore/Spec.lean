-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of crates/sigstore-core, the decisions of a sigstore
-- signature that are made on bytes and numbers (the base64 of the signature and of the bundle,
-- the frame of a signature blob, the shape of a digest, the shape of the trust roots of a
-- requirement), in words and in statements, with no proof.  This file is what a reviewer reads;
-- Lean checks the rest (the proofs are in Base64Symbols.lean, Base64Group.lean,
-- Base64Decode.lean, Base64Encode.lean, Frame.lean, Digest.lean, Roots.lean and Claims.lean).
--
-- Why it is needed: the signature comes from a registry or a file nobody vouched for.  The shell
-- (crates/signature/src/sigstore.rs) decodes its base64 fields, reads the frame of the blob,
-- checks the digest the payload names and the roots of the requirement by calling this crate; so
-- these claims are about the bytes an attacker controls.  The tests of the crate compare each
-- function with the plain reader the shell used before (the `base64` crate, a `match`, `split_once`)
-- on every short string over the interesting bytes; each claim below is the same rule for EVERY
-- string.  A proof is worth what its statement says, so each claim has a comment of what it
-- claims and of what it does NOT.
--
-- Total correctness: each claim says that the function RETURNS (no panic, no overflow, no index
-- outside the bytes, every loop ends) on every input of the claim, and that its answer is as
-- stated.  The one condition on an input is named where it is made (`EncodeIsTheBase64Text`).
--
-- Read before this file: lib.rs of crates/sigstore-core and the file for each function.
--
-- Index.  What each claim is about, what is trusted and what is not claimed:
--
--   Claimed (each for every input; the function returns, and):
--     DecodeAcceptsOnlyCanonicalText    `base64::decode` answers some bytes only when the text is
--                                       exactly the canonical base64 of those bytes
--     DecodeReadsEveryCanonicalText     the canonical base64 of any bytes is decoded, to them
--     DecodeRefusesTheRest              a refusal means the text is the canonical base64 of no
--                                       bytes at all
--     EncodeIsTheBase64Text             `base64::encode` writes the canonical base64 of the bytes
--     HeadIsTheFrame                    `blob::head` says what the first bytes of a signature
--                                       blob are: empty, an OpenPGP message, a NUL and a format
--                                       name that ends at the FIRST newline (and where the data
--                                       after it begins), a NUL and no newline, or any other byte
--     AlgorithmIsTheShape               `digest::algorithm` accepts exactly `sha256:`, `sha384:`
--                                       or `sha512:` and then 64, 96 or 128 lower case
--                                       hexadecimal digits
--     CheckIsTheRules                   `roots::check` accepts the roots exactly when there is
--                                       one source of keys, Fulcio has a Rekor key and its
--                                       fields, a PKI has no Rekor key and a subject; a refusal
--                                       names a rule that is broken
--
--   Trusted: Charon and Aeneas (../../pins) and the models of the standard library Aeneas itself
--   has (the integer operations, slice indexing, `Vec::push`, `Array::to_slice`); no model is
--   written by hand.
--
--   Not claimed: that the field of a bundle is base64 at all (the JSON, the PEM and the
--   certificates are read by the shell, by libraries); that the bytes decoded from a signature
--   are a good signature (that is the cryptography of OpenSSL); that the Rekor integrated time
--   lies in a window or a certificate was valid then (sigstore.rs does not compare them itself:
--   it hands the time to OpenSSL to check the chain); a Merkle inclusion proof (the bundle
--   `velarx-signature` reads, the signed entry timestamp of Rekor, has none); the DER of a
--   certificate (read by `velarx-sigparse-core`, which has its own proofs); that the digest a
--   payload names is the digest of the manifest (the shell hashes it); the text of the errors;
--   the lengths of the roots' keys (the shell counts them and passes the numbers); memory
--   exhaustion, and for `encode` a text that does not fit in the largest `usize` (the one
--   condition of `EncodeIsTheBase64Text`; every slice of Rust has at most 2^63 - 1 bytes, and for
--   that many the text is 4 * ((2^63 + 1) / 3), under 2^64 - 1 bytes: the condition holds for
--   every slice the shell can pass).  What changed from the code the crate replaced: the error
--   of a field that is not base64 no longer says why the base64 library refused it (the text of
--   the errors is not claimed); `decode` takes exactly the canonical text, as that library did
--   (the tests compare the two on every short text).
--
-- Notation (the logic symbols and `f x ⦃ r => P r ⦄` are in tools/verify/README.md), here the rest:
--   - `base64.decode input ⦃ r => P r ⦄` reads: the Rust function `decode`, given the bytes
--     `input`, returns (it does not panic, it does not loop for ever) and its answer `r`
--     satisfies `P r`.  `r = some v` is Rust's `Some(v)`, `r = none` is `None`.
--   - `Bytes l` is the list of the numbers of a list of machine bytes (a `Slice` or a `Vec` holds
--     such a list in `.val`).
--   - `l[j]?` is the byte `j` of a list if there is one; `l.take k`, `l.drop k` are its first
--     `k` elements and the rest; `a <+: b` is "`a` is the beginning of `b`".
import Extracted.Funs

open Aeneas Aeneas.Std Result velarx_sigstore_core

namespace SigstoreCore

/-! ### The words of the statements -/

/-- The numbers of a list of machine bytes (what a `Slice` or a `Vec` holds in `.val`). -/
def Bytes (l : List Std.U8) : List Nat := l.map (·.val)

/-- The 64 symbols of the base64 alphabet of RFC 4648, in the order of their values: `A` to `Z`,
`a` to `z`, `0` to `9`, `+`, `/` (as the numbers of the characters in ASCII). -/
def Alphabet : List Nat :=
  (List.range 26).map (65 + ·) ++ (List.range 26).map (97 + ·) ++ (List.range 10).map (48 + ·) ++
    [43, 47]

/-- The base64 symbol of the value `v`: the character `v` of the alphabet, and `=` (61) for any
value that is not below 64. -/
def Sym (v : Nat) : Nat := Alphabet.getD v 61

/-- The base64 text of some bytes, as RFC 4648, 4 writes it: each three bytes (24 bits) make four
symbols of 6 bits; one byte left makes two symbols and `==`, two bytes left make three symbols and
`=`, the bits that carry no data being zero.  (The list is of the numbers of the bytes; `x / 4` is
the first six bits of the byte `x`, `x % 4 * 16` its last two bits followed by four zeros, and so
on.) -/
def B64 : List Nat → List Nat
  | [] => []
  | [x] => [Sym (x / 4), Sym (x % 4 * 16), 61, 61]
  | [x, y] => [Sym (x / 4), Sym (x % 4 * 16 + y / 16), Sym (y % 16 * 4), 61]
  | x :: y :: z :: rest =>
      [Sym (x / 4), Sym (x % 4 * 16 + y / 16), Sym (y % 16 * 4 + z / 64), Sym (z % 64)] ++ B64 rest

/-- The bytes of a signature blob (as numbers) begin a signed OpenPGP message: the first byte of a
compressed data, a one-pass signature or a signature packet, in the old or the new format. -/
def BeginsMessage (b : Nat) : Prop :=
  b = 0x3d ∨ (0x88 ≤ b ∧ b ≤ 0x8B) ∨ (0x90 ≤ b ∧ b ≤ 0x92) ∨ (0xA0 ≤ b ∧ b ≤ 0xA3) ∨
    b = 0xC2 ∨ b = 0xC4 ∨ b = 0xC8

/-- What `blob::head` says of a blob `bytes`: `Empty` when it has no byte; `Message` when its first
byte begins a message; `Framed k` when it begins with a NUL, the name of the format is the bytes
from 1 to `k - 2`, none of them a newline, the byte `k - 1` is the first newline, and the data of
the format is the bytes from `k` on; `NoNewline` when it begins with a NUL and has no newline;
`Unknown b` when its first byte is `b`, which is neither a NUL nor the beginning of a message.  Each
blob has one of these and only one. -/
def HeadIs (bytes : List Nat) : blob.Head → Prop
  | .Empty => bytes = []
  | .Message => ∃ b, bytes[0]? = some b ∧ BeginsMessage b
  | .Framed k => bytes[0]? = some 0 ∧ 2 ≤ k.val ∧ k.val ≤ bytes.length ∧
      bytes[k.val - 1]? = some 10 ∧ ∀ j, 1 ≤ j → j < k.val - 1 → bytes[j]? ≠ some 10
  | .NoNewline => bytes[0]? = some 0 ∧ ∀ j, 1 ≤ j → j < bytes.length → bytes[j]? ≠ some 10
  | .Unknown b => bytes[0]? = some b.val ∧ b.val ≠ 0 ∧ ¬ BeginsMessage b.val

/-- The number `c` is the ASCII code of a lower case hexadecimal digit: `0` to `9` or `a` to `f`. -/
def LowerHex (c : Nat) : Prop := (48 ≤ c ∧ c ≤ 57) ∨ (97 ≤ c ∧ c ≤ 102)

/-- Every byte of the list `l` from the place `k` on is a lower case hexadecimal digit. -/
def HexFrom (l : List Nat) (k : Nat) : Prop := ∀ c ∈ l.drop k, LowerHex c

/-- The head of the text of a digest of the hash `hash`: its name and a colon, as the numbers of
the characters. -/
def Head (hash : String) : List Nat := (hash ++ ":").toList.map Char.toNat

/-- The bytes `text` are a digest of the hash `hash`: its name, a colon, and exactly `hexlen`
lower case hexadecimal digits, and nothing else. -/
def DigestOf (hash : String) (hexlen : Nat) (text : List Nat) : Prop :=
  Head hash <+: text ∧ text.length = (hash ++ ":").length + hexlen ∧
    HexFrom text (hash ++ ":").length

/-- The roots hold exactly one source of keys: public keys, or Fulcio, or a PKI. -/
def OneSource (r : roots.Roots) : Prop :=
  (0 < r.public_keys.val ∧ r.fulcio = false ∧ r.pki = false) ∨
  (r.public_keys.val = 0 ∧ r.fulcio = true ∧ r.pki = false) ∨
  (r.public_keys.val = 0 ∧ r.fulcio = false ∧ r.pki = true)

/-- The roots of a requirement are good: one source of keys; if it is Fulcio, there is a Rekor
public key and Fulcio has its OIDC issuer and its subject email; if it is a PKI, there is no Rekor
public key and the PKI has a subject email or a subject hostname. -/
def RootsOk (r : roots.Roots) : Prop :=
  OneSource r ∧
  (r.fulcio = true → 0 < r.rekor_keys.val ∧ r.fulcio_incomplete = false) ∧
  (r.pki = true → r.rekor_keys.val = 0 ∧ r.pki_nameless = false)

/-! ### The claims -/

/-- `base64::decode` of any bytes `input` returns, and when it answers some bytes `v`, the
canonical base64 text of `v` is exactly `input`: nothing but canonical text is accepted (no
whitespace, no missing or extra padding, no data bit set in the unused bits of the last symbol, no
byte outside the alphabet).  It does NOT say that every canonical text is accepted (see
`DecodeReadsEveryCanonicalText`). -/
def DecodeAcceptsOnlyCanonicalText : Prop :=
  ∀ input : Slice Std.U8, base64.decode input ⦃ r =>
    ∀ v, r = some v → B64 (Bytes v.val) = Bytes input.val ⦄

/-- The canonical base64 text of any bytes `data` is decoded, and to `data`: `decode` is the
inverse of the encoding.  It does NOT say what happens to a text that is not canonical (see
`DecodeAcceptsOnlyCanonicalText`). -/
def DecodeReadsEveryCanonicalText : Prop :=
  ∀ (input : Slice Std.U8) (data : List Std.U8), B64 (Bytes data) = Bytes input.val →
    base64.decode input ⦃ r => ∃ v, r = some v ∧ v.val = data ⦄

/-- When `base64::decode` refuses a text, no bytes at all have it as their canonical base64 text:
a refusal is never made of a good text (with the two claims above, `decode` accepts EXACTLY the
canonical texts). -/
def DecodeRefusesTheRest : Prop :=
  ∀ input : Slice Std.U8, base64.decode input ⦃ r =>
    r = none → ∀ data : List Std.U8, B64 (Bytes data) ≠ Bytes input.val ⦄

/-- `base64::encode` of any bytes `data` returns the canonical base64 text of `data`, when the text
fits in a `usize` (the number of bytes of a text is four for each three bytes of data, rounded up;
that is the one condition, and it is a limit of the memory, not of the code).  It does NOT say
that the text is well formed for the user of it (that is `decode`'s claims). -/
def EncodeIsTheBase64Text : Prop :=
  ∀ data : Slice Std.U8, 4 * ((data.length + 2) / 3) ≤ Std.Usize.max →
    base64.encode data ⦃ out => Bytes out.val = B64 (Bytes data.val) ⦄

/-- `blob::head` of any bytes returns the frame they have (see `HeadIs`).  It does NOT say what the
format name is (the shell compares the bytes between the NUL and the newline) or that the data
after the newline is valid. -/
def HeadIsTheFrame : Prop :=
  ∀ bytes : Slice Std.U8, blob.head bytes ⦃ r => HeadIs (Bytes bytes.val) r ⦄

/-- `digest::algorithm` of any bytes `text` returns `Sha256` exactly when `text` is a SHA-256
digest (`sha256:` and 64 lower case hexadecimal digits), `Sha384` exactly when it is a SHA-384
digest (96 digits), `Sha512` exactly when it is a SHA-512 digest (128 digits), and none otherwise
(no upper case digit, no other length, no other name, no byte after the digits).  It does NOT say
that the digits are the hash of anything. -/
def AlgorithmIsTheShape : Prop :=
  ∀ text : Slice Std.U8, digest.algorithm text ⦃ r =>
    (r = some .Sha256 ↔ DigestOf "sha256" 64 (Bytes text.val)) ∧
    (r = some .Sha384 ↔ DigestOf "sha384" 96 (Bytes text.val)) ∧
    (r = some .Sha512 ↔ DigestOf "sha512" 128 (Bytes text.val)) ⦄

/-- `roots::check` of any roots returns no refusal exactly when the roots are good (`RootsOk`), and
a refusal names a rule that is broken: `Sources` that there is not exactly one source of keys,
`FulcioWithoutRekor` that Fulcio is there and no Rekor key, `PkiWithRekor` that a PKI is there
with a Rekor key, `FulcioIncomplete` and `PkiNameless` that Fulcio lacks its issuer or its email
and the PKI its subject.  It does NOT say which refusal is given when several rules are broken
(the first the code finds), or that the keys and certificates counted are valid. -/
def CheckIsTheRules : Prop :=
  ∀ r : roots.Roots, roots.check r ⦃ x =>
    (x = none ↔ RootsOk r) ∧
    (x = some .Sources → ¬ OneSource r) ∧
    (x = some .FulcioWithoutRekor → r.fulcio = true ∧ r.rekor_keys.val = 0) ∧
    (x = some .PkiWithRekor → r.pki = true ∧ 0 < r.rekor_keys.val) ∧
    (x = some .FulcioIncomplete → r.fulcio = true ∧ r.fulcio_incomplete = true) ∧
    (x = some .PkiNameless → r.pki = true ∧ r.pki_nameless = true) ⦄

end SigstoreCore
