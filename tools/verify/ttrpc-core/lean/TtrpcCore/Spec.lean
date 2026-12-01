-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of crates/ttrpc-core, the two heads of ttrpc over the
-- multiplexed socket of NRI, in words and in statements, with no proof.  This file is what a
-- reviewer reads; Lean checks the rest (the proofs are in Bytes.lean, Heads.lean and Readback.lean
-- of TtrpcCore/, and Theorems.lean ties each claim below to its proof).
--
-- Why it is needed: a plugin writes the bytes the runtime reads from its socket, so they are
-- not the runtime's: a head can be cut at any byte, say its payload is 4 GiB long, or lie about what
-- follows.  The runtime must ask for more bytes exactly when the head is not all there, take a
-- frame that is over the limit as the end of the socket (there is no marker to start again from),
-- and tell a message that is over the limit before it allocates for it.  The unit tests and the
-- fuzz targets (ttrpc_frame, ttrpc_trunk) check examples and arbitrary bytes; each claim below is
-- the rule for EVERY list of bytes.  A proof is worth what its statement says, so each claim has a
-- comment of what it claims and of what it does NOT.
--
-- Words.  A FRAME of the socket begins with the MUX HEAD: eight bytes, the id of the connection
-- and the length of the payload, each a number of four bytes, the first the most significant.  A
-- MESSAGE begins with its HEAD: ten bytes, the length of the payload (four), the id of the call
-- (four), the kind of the message (one) and flags (one).  The limits are 4 MiB for the payload of a
-- message (4194304) and, for a frame, that and the ten bytes of a head (4194314).
--
-- Total correctness: each claim says that the function RETURNS (no panic, no index outside the
-- slice, no overflow), and what its answer is, for every input.
--
-- Both directions: the claims of `mux_head` and `head` say the answer for every list of bytes, so
-- that "never asks for more" or "always refuses" is not satisfied by accident.
--
-- Read before this file: the header of crates/ttrpc-core/src/lib.rs.
--
-- Index.  What each claim is about, what is trusted and what is not claimed:
--
--   Claimed (each for every list of bytes, or every head):
--     MuxHeadIsWhatTheBytesSay   `mux_head` answers `Need`, `TooLarge` or `Ready` as the table
--                                below says, from the bytes alone
--     HeadIsWhatTheBytesSay      `head` answers no head with fewer than ten bytes, and with ten the
--                                head the bytes say, whatever follows
--     AMuxHeadIsReadBack         `encode_mux_head` refuses a length over the limit, and writes one
--                                that `mux_head` reads as the same connection and length
--     AHeadIsReadBack            what `encode_head` writes `head` reads as the same head
--     OversizeIsOverTheLimit     `is_oversize` is "the length is more than 4 MiB"
--     FromClientIsOdd            `from_client` is "the id of the call is odd"
--
--   Trusted: Charon and Aeneas (../../pins) and the models of the standard library Aeneas itself
--   has (the integer operations, casts, `Slice`, `Array`); no model is written by hand.
--
--   Not claimed: that the payload is there (the reader of `velarx-ttrpc` asks `head`, then takes
--   the payload from its buffer when it is all there: not extracted, it uses tokio); what the
--   kinds and flags mean; that the id of a call is not used twice; what is done with a frame of a
--   connection nobody opened.
--
-- Notation: `f x ⦃ r => P r ⦄` reads: the Rust function `f`, given `x`, returns (it does not panic)
-- and its answer `r` satisfies `P r`; `f x ⦃ a => g a ⦃ r => P r ⦄ ⦄` that `g` of the answer of
-- `f` returns too.  `l.val` is the list of bytes of a slice; `a :: l` the list `l` with `a` before
-- it, so `buf.val = a :: b :: l` is "`buf` is the bytes `a`, `b` and then `l`"; `x.val` the number
-- a byte or a `u32` is; `∀ x, P` is "for every x, P"; `∃ x, P` is "there is an x such that P";
-- `∧` is "and", `→` is "if ... then", `<` and `≤` are as in arithmetic.
import Extracted.Funs

open Aeneas Aeneas.Std Result velarx_ttrpc_core

namespace TtrpcCore

/-- The number that four bytes make, the first the most significant. -/
def Be (a b c d : Std.U8) : Nat := a.val * 16777216 + b.val * 65536 + c.val * 256 + d.val

/-- A `Ready` answer of `mux_head` for this connection and this length. -/
def IsMuxReady (r : Mux) (conn len : Nat) : Prop :=
  match r with
  | Mux.Ready c l => c.val = conn ∧ l.val = len
  | _ => False

/-- **`mux_head` answers what the bytes say, for every list of bytes.**  With fewer than eight
bytes it answers `Need`.  With eight or more (`a b c d` the connection, `e f g h` the length), a
length of more than 4194314 is `TooLarge`, and any other is `Ready` with the connection and the
length the bytes make, whatever follows.  Not claimed: that the connection was opened. -/
def MuxHeadIsWhatTheBytesSay : Prop :=
  ∀ buf : Slice Std.U8, mux_head buf ⦃ r =>
    (buf.val.length < 8 → r = Mux.Need) ∧
    (∀ a b c d e f g h rest, buf.val = a :: b :: c :: d :: e :: f :: g :: h :: rest →
      (4194314 < Be e f g h → r = Mux.TooLarge) ∧
      (Be e f g h ≤ 4194314 → IsMuxReady r (Be a b c d) (Be e f g h))) ⦄

/-- **`head` answers what the bytes say, for every list of bytes.**  With fewer than ten bytes it
answers none.  With ten or more (`a b c d` the length, `e f g h` the id, `i` the kind, `j` the
flags) it answers a head with exactly these, whatever follows.  The length is not checked here:
`is_oversize` says whether it is over the limit.  Not claimed: that the payload is there. -/
def HeadIsWhatTheBytesSay : Prop :=
  ∀ buf : Slice Std.U8, head buf ⦃ r =>
    (buf.val.length < 10 → r = none) ∧
    (∀ a b c d e f g h i j rest,
      buf.val = a :: b :: c :: d :: e :: f :: g :: h :: i :: j :: rest →
      ∃ hd : Header, r = some hd ∧ hd.len.val = Be a b c d ∧ hd.stream.val = Be e f g h ∧
        hd.kind = i ∧ hd.flags = j) ⦄

/-- **A frame head that is written is read back.**  `encode_mux_head` for a length of more than
4194314 answers none; for any other it answers eight bytes that `mux_head` reads as `Ready` with
that connection and that length.  Not claimed: that the frame is sent. -/
def AMuxHeadIsReadBack : Prop :=
  ∀ (conn : Std.U32) (len : Std.Usize), encode_mux_head conn len ⦃ r =>
    (4194314 < len.val → r = none) ∧
    (len.val ≤ 4194314 → ∃ a, r = some a ∧
      mux_head (Array.to_slice a) ⦃ m => m = Mux.Ready conn len ⦄) ⦄

/-- **A message head that is written is read back.**  For every head (of any length, id, kind and
flags) `encode_head` answers ten bytes that `head` reads as the same head.  Not claimed: that the
length is within the limit (see `OversizeIsOverTheLimit`). -/
def AHeadIsReadBack : Prop :=
  ∀ h : Header, encode_head h ⦃ a => head (Array.to_slice a) ⦃ r => r = some h ⦄ ⦄

/-- **`is_oversize` says the length is more than 4 MiB**, for every head: the limit of a message
is 4194304, and a length of exactly that is not over it. -/
def OversizeIsOverTheLimit : Prop :=
  ∀ h : Header, Header.is_oversize h ⦃ r => r = decide (4194304 < h.len.val) ⦄

/-- **`from_client` says the id of the call is odd**, for every head: the calls of a client are
numbered 1, 3, 5, ... -/
def FromClientIsOdd : Prop :=
  ∀ h : Header, Header.from_client h ⦃ r => r = decide (h.stream.val % 2 = 1) ⦄

end TtrpcCore
