-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of crates/ws-core, how the streaming server of the CRI reads
-- the head of a WebSocket frame that a client sends (`head`), how it unmasks the payload
-- (`unmask`), in words and in statements, with no proof.  This file is what a reviewer reads; Lean
-- checks the rest (the proofs are in the other files of WsCore/, and Theorems.lean ties each claim
-- below to its proof).
--
-- Why it is needed: the server reads the bytes of `kubectl exec` and `attach` from a socket, so
-- they are a client's: a frame can be cut at any byte, say it is 2^63 bytes long, or lie about
-- what follows.  The server must ask for more bytes exactly when the head is not all there, refuse
-- a payload of more than 16 MiB before it allocates, and never read a byte that is not there.
-- The unit tests of the crate and a fuzz target (cri_websocket) check examples and arbitrary bytes;
-- each claim below is the rule for EVERY list of bytes.  A proof is worth what its statement says,
-- so each claim has a comment of what it claims and of what it does NOT.
--
-- Words.  A frame begins with two bytes: the first has the FIN flag (the top bit) and the OPCODE
-- (the low four bits); the second has the MASK flag (the top bit) and a 7 bit LENGTH FIELD.  A
-- length field of 126 says the payload length is the 16 bit number in the next two bytes, one of 127
-- the 64 bit number in the next eight; any other is the length itself.  When the mask flag is set,
-- four bytes of KEY follow, and the payload (after them) is the data xored, byte by byte, with the
-- key, over and over.  The HEAD is all of that, up to the payload.
--
-- Total correctness: each claim says that the function RETURNS (no panic, no overflow), and what its
-- answer is, for every input.
--
-- Both directions: the claim of `head` is a table that says the answer for every list of bytes, so
-- that "never asks for more" or "always refuses" is not satisfied by accident.
--
-- Read before this file: the header of crates/ws-core/src/lib.rs, and `parse_frame` in
-- crates/cri/src/stream.rs, which calls it.
--
-- Index.  What each claim is about, what is trusted and what is not claimed:
--
--   Claimed (each for every list of bytes):
--     HeadIsWhatTheBytesSay     `head` answers `Need`, `TooLarge` or `Ready` exactly as the table
--                               below says, from the bytes alone
--     UnmaskIsXor               `unmask` returns, keeps the length, and byte `i` of the answer is
--                               byte `i` of the payload xored with byte `i mod 4` of the key
--
--   Trusted: Charon and Aeneas (../../pins) and the models of the standard library Aeneas itself
--   has (the integer operations, `Vec`, slices and arrays); no model is written by hand.
--
--   Not claimed: that the payload bytes are there (`parse_frame` asks `head`, then takes the
--   payload from the buffer only when it is all there: its code is two lines, not extracted); that
--   fragments joined stay under the limit of a message (`read_messages`); that the opcode is one
--   the protocol defines, or that the client masks (the reading is as lax as the RFC lets a server
--   be); how the frame is used.
--
-- Notation:
--   - `f x ⦃ r => P r ⦄` reads: the Rust function `f`, given `x`, returns (it does not panic) and
--     its answer `r` satisfies `P r`.
--   - `l.val` is the list of bytes of a slice; `x :: l` the list `l` with `x` before it; `l.take n`
--     and `l.drop n` its first `n` bytes and what is after them; `b.val` the number a byte is.
--   - `∀ x, P` is "for every x, P"; `∃ x, P` is "there is an x such that P"; `∧` is "and", `∨` is
--     "or", `→` is "if ... then", `↔` is "exactly when", `¬` is "not".
import Extracted.Funs

open Aeneas Aeneas.Std Result velarx_ws_core

namespace WsCore

/-- The payloads of more than this are refused: 16 MiB. -/
def MaxPayload : Nat := 16777216

/-- The number that bytes make, the first the most significant. -/
def Number (bytes : List Std.U8) : Nat := bytes.foldl (fun n b => 256 * n + b.val) 0

/-- How many bytes of length follow the two first, which the length field of the second byte `b1`
says: two for 126, eight for 127, none for the others. -/
def LengthBytes (b1 : Std.U8) : Nat :=
  if b1.val % 128 = 126 then 2 else if b1.val % 128 = 127 then 8 else 0

/-- The length of the payload that the head says: the length field itself, or the number made by
the bytes of length that follow the two first (`rest`). -/
def Declared (b1 : Std.U8) (rest : List Std.U8) : Nat :=
  if LengthBytes b1 = 0 then b1.val % 128 else Number (rest.take (LengthBytes b1))

/-- The size of the head in bytes: the two first, the bytes of length, and the key when the mask
flag of `b1` is set. -/
def HeaderLength (b1 : Std.U8) : Nat :=
  2 + LengthBytes b1 + (if b1.val ≥ 128 then 4 else 0)

/-- A `Ready` head with these fields (the key as its four bytes). -/
def IsReady (r : Head) (fin : Bool) (opcode : Nat) (masked : Bool) (key : List Std.U8)
    (header len : Nat) : Prop :=
  match r with
  | Head.Ready f o m k h l =>
    f = fin ∧ o.val = opcode ∧ m = masked ∧ k.val = key ∧ h.val = header ∧ l.val = len
  | _ => False

/-- **`head` answers what the bytes say, for every list of bytes.**  With fewer than two bytes, or
fewer than the bytes of length the second byte announces, it answers `Need`.  With these, a declared
length of more than 16 MiB is `TooLarge`, whatever follows.  Otherwise it is `Need` until the key is
all there when the mask flag is set, and then `Ready` with the flags, the opcode, the key (four zero
bytes when there is none), the size of the head and the length of the payload.  Not claimed: what the
payload is or that it is there. -/
def HeadIsWhatTheBytesSay : Prop :=
  ∀ buf : Slice Std.U8, head buf ⦃ r =>
    (buf.val.length < 2 → r = Head.Need) ∧
    (∀ b0 b1 rest, buf.val = b0 :: b1 :: rest →
      (rest.length < LengthBytes b1 → r = Head.Need) ∧
      (LengthBytes b1 ≤ rest.length → MaxPayload < Declared b1 rest → r = Head.TooLarge) ∧
      (LengthBytes b1 ≤ rest.length → Declared b1 rest ≤ MaxPayload →
        rest.length + 2 < HeaderLength b1 → r = Head.Need) ∧
      (LengthBytes b1 ≤ rest.length → Declared b1 rest ≤ MaxPayload →
        HeaderLength b1 ≤ rest.length + 2 →
        IsReady r (decide (b0.val ≥ 128)) (b0.val % 16) (decide (b1.val ≥ 128))
          (if b1.val ≥ 128 then (rest.drop (LengthBytes b1)).take 4 else [0#u8, 0#u8, 0#u8, 0#u8])
          (HeaderLength b1) (Declared b1 rest))) ⦄

/-- **`unmask` xors the payload with the key**: it returns a payload of the same length whose byte
`i` is byte `i` of the payload xored with byte `i mod 4` of the key.  Applied twice it gives the
payload back (a fact of xor).  Not claimed: that the key is the one of the frame. -/
def UnmaskIsXor : Prop :=
  ∀ (payload : Slice Std.U8) (key : Array Std.U8 4#usize),
    unmask payload key ⦃ r =>
      r.val.length = payload.val.length ∧
      ∀ i (b : Std.U8) (k : Std.U8), payload.val[i]? = some b → key.val[i % 4]? = some k →
        r.val[i]? = some (b ^^^ k) ⦄

end WsCore
