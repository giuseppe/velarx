-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of crates/signed-core, the bytes that the key of a node
-- signs for the swarm (a broadcast, the open of a stream, the answer to it, the request for a
-- certificate), in words and in statements, with no proof.  This file is what a reviewer reads;
-- Lean checks the rest (the proofs are in SignedCore/Bytes.lean, Layout.lean and
-- ClaimsOfStatements.lean, and Theorems.lean ties each claim below to its proof).
--
-- Why it is needed: the one ed25519 key of a node signs several things.  The TLS 1.3 handshake of
-- the QUIC connections and the Noise handshake of libp2p have it sign bytes that a peer chooses in
-- part; if what the swarm has it sign could be the same bytes as one of those, or as another
-- thing the swarm has it sign, a signature made for one purpose would be good for the other.  A
-- peer who got a node to sign a statement of one kind (by opening a stream to it, say) would
-- hold a signature of another kind.  The rules that stop it are rules of the BYTES, and are
-- proved here for every field, of any length (but the one against TLS and Noise, which the
-- tests hold).  The tests of the crate (src/tests.rs) hold the
-- bytes themselves, and check the same rules on every small world.
--
-- Words.  A STATEMENT is the list of bytes the key signs.  There are four kinds:
--   - a BROADCAST: the label, the length of the topic (8 bytes, big end first), the topic, the
--     time it was sent (8 bytes), its nonce (8 bytes), the length of the payload (8 bytes), the
--     payload;
--   - a STREAM OPEN: the label, the exporter of the connection (32 bytes), the service;
--   - a STREAM ANSWER: the label, the exporter (32 bytes), the service, the status (1 byte);
--   - a REQUEST for a certificate: the label, a space, the key of the node.
-- The label of a kind is a fixed text that begins with `v` and differs from the others.  The
-- exporter is a value both ends of a connection derive from it (the proof is good on that
-- connection only); the crate sees only its 32 bytes.
--
-- The claims are about answers that exist (`f x = ok r`) and assume nothing of the sizes; the
-- worked examples are of small inputs, which fit in a `usize`.  That a function returns at all
-- is not a claim: it is a few appends.
--
-- Both directions: "no two statements are equal" alone is satisfied by a function that returns
-- something different each time.  So the claims say what the bytes are as well: the worked
-- examples give them literally (the bytes on the wire must not change between builds).
--
-- Read before this file: the head of crates/signed-core/src/lib.rs.
--
-- Index.  What each claim is about:
--
--   Claimed (each for every field):
--
--   One kind
--     EachKindIsInjective            two statements of one kind that are the same bytes are made
--                                    of the same fields
--
--   Two kinds
--     StatementsOfTwoKindsDiffer     statements of two different kinds are never the same bytes
--
--   The bytes
--     WorkedExamples                 one statement of each kind, written out byte by byte
--
--   Trusted: Charon and Aeneas (../../pins) and Lean, and the model Aeneas has of
--   `u64::to_be_bytes` (the 8 bytes of a number, big end first: a worked example below shows it
--   gives them so).
--
--   Not claimed:
--   - that the shell signs what these functions return and verifies against the same bytes (it
--     calls them, and the tests of the shell sign and verify across them), nor the signature, its
--     verification, or that ed25519 is secure;
--   - that no OTHER thing the node's key signs can be these bytes, TLS 1.3 (64 spaces first) and
--     Noise (`noise-libp2p-static-key:` first) included: no statement begins so, but that is
--     held by the tests of the crate (src/tests.rs), not proved here.  A future use of the key
--     must be added there;
--   - that a statement is fresh: a broadcast carries the time and a nonce, which the shell checks
--     (broadcast.rs), a stream carries the exporter of its connection, which is the proof that
--     it was made for that connection.  Replay is not a property of the bytes;
--   - that the exporter is the real exporter of the connection, and that the status byte and the
--     service are those of the stream;
--   - the revocation lists: they are signed by the key of an AUTHORITY (the CA), not by the key of
--     a node, so they are not a statement of a node's key and are not here.  Their bytes are the
--     text of the list, which begins with `LIST_HEADER` of authority.rs, a text that is no label
--     here; that header is not in this crate, so nothing is claimed of it;
--
-- Notation (the logic symbols and `f x ⦃ r => P r ⦄` are in tools/verify/README.md), here the rest:
--   - `s : Slice U8` is a Rust slice of bytes; `s.val` is the list inside it, `s.val.length` its
--     length; `x.val` is the number a machine integer holds;
--   - `exporter : Array U8 32#usize` is an array of 32 bytes, `exporter.val` the list;
--   - `l ++ l'` is the list `l` and then `l'`; `l <+: l'` reads `l` is the start of `l'`;
--     `List.replicate n x` is the list of `n` times `x`.
import Extracted.Funs

open Aeneas Aeneas.Std Result velarx_signed_core

namespace SignedCore

noncomputable section

/-! ### The claims -/

/-- **Each kind is injective.**  If two statements of one kind are the same bytes, every field is
the same: the topic, the time, the nonce and the payload of a broadcast; the exporter and the
service of an open; those and the status of an answer; the key of a request.  So a signature of
one broadcast is a signature of no other message: not one with the topic and the payload moved
over (the lengths are in the bytes), not one with another nonce.  For the open and the answer the
service is the last field and the answer's status is one byte after it, so no service can eat
the status; the exporter has always 32 bytes.

Not said: that the fields are what the shell means by them (see the head). -/
def EachKindIsInjective : Prop :=
  (∀ (topic payload topic' payload' : Slice Std.U8) (sent nonce sent' nonce' : Std.U64)
      (r r' : alloc.vec.Vec Std.U8),
    broadcast topic sent nonce payload = ok r → broadcast topic' sent' nonce' payload' = ok r' →
      r.val = r'.val →
        topic.val = topic'.val ∧ sent = sent' ∧ nonce = nonce' ∧ payload.val = payload'.val) ∧
  (∀ (exporter exporter' : Array Std.U8 32#usize) (service service' : Slice Std.U8)
      (r r' : alloc.vec.Vec Std.U8),
    stream_open exporter service = ok r → stream_open exporter' service' = ok r' →
      r.val = r'.val → exporter.val = exporter'.val ∧ service.val = service'.val) ∧
  (∀ (exporter exporter' : Array Std.U8 32#usize) (service service' : Slice Std.U8)
      (status status' : Std.U8) (r r' : alloc.vec.Vec Std.U8),
    stream_answer exporter service status = ok r → stream_answer exporter' service' status' = ok r' →
      r.val = r'.val →
        exporter.val = exporter'.val ∧ service.val = service'.val ∧ status = status') ∧
  (∀ (key key' : Slice Std.U8) (r r' : alloc.vec.Vec Std.U8),
    enrolment key = ok r → enrolment key' = ok r' → r.val = r'.val → key.val = key'.val)

/-- **Two kinds are never the same bytes.**  A broadcast, an open, an answer and a request
differ pairwise, whatever their fields: no statement of one kind is a statement of another.  So
a stream answer signed by a node is not a stream open, whatever service and exporter the
asker picked, and neither is a broadcast.

Not said: that the labels are the ones other versions use (a new version needs a new label). -/
def StatementsOfTwoKindsDiffer : Prop :=
  (∀ (topic payload service : Slice Std.U8) (sent nonce : Std.U64) (exporter : Array Std.U8 32#usize)
      (r r' : alloc.vec.Vec Std.U8),
    broadcast topic sent nonce payload = ok r → stream_open exporter service = ok r' →
      r.val ≠ r'.val) ∧
  (∀ (topic payload service : Slice Std.U8) (sent nonce : Std.U64) (exporter : Array Std.U8 32#usize)
      (status : Std.U8) (r r' : alloc.vec.Vec Std.U8),
    broadcast topic sent nonce payload = ok r → stream_answer exporter service status = ok r' →
      r.val ≠ r'.val) ∧
  (∀ (topic payload key : Slice Std.U8) (sent nonce : Std.U64) (r r' : alloc.vec.Vec Std.U8),
    broadcast topic sent nonce payload = ok r → enrolment key = ok r' → r.val ≠ r'.val) ∧
  (∀ (exporter exporter' : Array Std.U8 32#usize) (service service' : Slice Std.U8)
      (status : Std.U8) (r r' : alloc.vec.Vec Std.U8),
    stream_open exporter service = ok r → stream_answer exporter' service' status = ok r' →
      r.val ≠ r'.val) ∧
  (∀ (exporter : Array Std.U8 32#usize) (service key : Slice Std.U8) (r r' : alloc.vec.Vec Std.U8),
    stream_open exporter service = ok r → enrolment key = ok r' → r.val ≠ r'.val) ∧
  (∀ (exporter : Array Std.U8 32#usize) (service key : Slice Std.U8) (status : Std.U8)
      (r r' : alloc.vec.Vec Std.U8),
    stream_answer exporter service status = ok r → enrolment key = ok r' → r.val ≠ r'.val)

/-! ### Examples -/

/-- A slice of bytes, for the examples. -/
def BytesOf (bytes : List Std.U8) (few : bytes.length ≤ 255 := by decide) : Slice Std.U8 :=
  Slice.from bytes (by scalar_tac)

/-- **The bytes**, written out.  The label is `velarx-p2p broadcast 1` and a zero byte (23 bytes:
118, 101, ...), and so on for the others.
1. A broadcast of the topic `ab`, sent at 258, nonce 3, payload `x`: the label, 2 as 8 bytes, `ab`,
   258 as 8 bytes (0, 0, 0, 0, 0, 0, 1, 2), 3 as 8 bytes, 1 as 8 bytes, `x`.
2. A stream open of the exporter of 32 times 7 and the service `s`: the label of an open, the 32
   bytes, `s`.
3. A stream answer of the same with the status 2: the label of an answer, the 32 bytes, `s`, 2.
4. A request for the key made of the byte 5: the label, a space, 5. -/
def WorkedExamples : Prop :=
  (broadcast (BytesOf [97#u8, 98#u8]) 258#u64 3#u64 (BytesOf [120#u8]) ⦃ r =>
    r.val = [118#u8, 101#u8, 108#u8, 97#u8, 114#u8, 120#u8, 45#u8, 112#u8, 50#u8, 112#u8, 32#u8,
      98#u8, 114#u8, 111#u8, 97#u8, 100#u8, 99#u8, 97#u8, 115#u8, 116#u8, 32#u8, 49#u8, 0#u8,
      0#u8, 0#u8, 0#u8, 0#u8, 0#u8, 0#u8, 0#u8, 2#u8, 97#u8, 98#u8,
      0#u8, 0#u8, 0#u8, 0#u8, 0#u8, 0#u8, 1#u8, 2#u8,
      0#u8, 0#u8, 0#u8, 0#u8, 0#u8, 0#u8, 0#u8, 3#u8,
      0#u8, 0#u8, 0#u8, 0#u8, 0#u8, 0#u8, 0#u8, 1#u8, 120#u8] ⦄) ∧
  (stream_open (Array.repeat 32#usize 7#u8) (BytesOf [115#u8]) ⦃ r =>
    r.val = [118#u8, 101#u8, 108#u8, 97#u8, 114#u8, 120#u8, 45#u8, 112#u8, 50#u8, 112#u8, 32#u8,
      115#u8, 116#u8, 114#u8, 101#u8, 97#u8, 109#u8, 32#u8, 111#u8, 112#u8, 101#u8, 110#u8, 32#u8,
      49#u8, 0#u8] ++ List.replicate 32 7#u8 ++ [115#u8] ⦄) ∧
  (stream_answer (Array.repeat 32#usize 7#u8) (BytesOf [115#u8]) 2#u8 ⦃ r =>
    r.val = [118#u8, 101#u8, 108#u8, 97#u8, 114#u8, 120#u8, 45#u8, 112#u8, 50#u8, 112#u8, 32#u8,
      115#u8, 116#u8, 114#u8, 101#u8, 97#u8, 109#u8, 32#u8, 97#u8, 110#u8, 115#u8, 119#u8, 101#u8,
      114#u8, 32#u8, 49#u8, 0#u8] ++ List.replicate 32 7#u8 ++ [115#u8, 2#u8] ⦄) ∧
  (enrolment (BytesOf [5#u8]) ⦃ r =>
    r.val = [118#u8, 101#u8, 108#u8, 97#u8, 114#u8, 120#u8, 45#u8, 101#u8, 110#u8, 114#u8, 111#u8,
      108#u8, 109#u8, 101#u8, 110#u8, 116#u8, 47#u8, 49#u8, 32#u8, 5#u8] ⦄)

end

end SignedCore
