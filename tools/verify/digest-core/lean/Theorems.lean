-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the list of what is proved of crates/digest-core.  The statements are in
-- DigestCore/Spec.lean, the proofs in DigestCore/Claims.lean (which uses the files before it in
-- DigestCore/).
-- ../../run ends on this file: it fails unless every line `#proved T` below prints "proved: T".
--
-- Why it is needed: Lean checks a proof when it is read, but nothing says that the theorem is the
-- one of the statement or that no `sorry` or new axiom is behind it.  `#proved T`
-- (../../Proved.lean) prints the axioms `T` rests on and fails unless they are the three of Lean
-- and the library functions the crate has no model of (there are none: the crate calls no function
-- of the standard library).
--
-- Read before this file: DigestCore/Spec.lean.
import Proved
import DigestCore.Claims

-- Each theorem is a proof of the statement of that name in Spec.lean: Lean checks the type of each
-- line below, so Theorems.lean and Spec.lean suffice.
example : DigestCore.TheTableIsFixed :=
  DigestCore.the_table_is_fixed
example : DigestCore.TextsAreAcceptedExactlyWhenInTheGrammar :=
  DigestCore.texts_are_accepted_exactly_when_in_the_grammar
example : DigestCore.DigitsAreAcceptedExactlyWhenInTheGrammar :=
  DigestCore.digits_are_accepted_exactly_when_in_the_grammar
example : DigestCore.AcceptedDigitsAreDecoded :=
  DigestCore.accepted_digits_are_decoded
example : DigestCore.EveryRefusalHasItsReason :=
  DigestCore.every_refusal_has_its_reason
example : DigestCore.EncodeWritesTheDigits :=
  DigestCore.encode_writes_the_digits
example : DigestCore.DecodeThenEncodeIsTheIdentity :=
  DigestCore.decode_then_encode_is_the_identity
example : DigestCore.EncodeThenDecodeIsTheIdentity :=
  DigestCore.encode_then_decode_is_the_identity
example : DigestCore.IsHexIdIsExact :=
  DigestCore.is_hex_id_is_exact
example : DigestCore.EveryFunctionReturns :=
  DigestCore.every_function_returns

#proved DigestCore.the_table_is_fixed
#proved DigestCore.texts_are_accepted_exactly_when_in_the_grammar
#proved DigestCore.digits_are_accepted_exactly_when_in_the_grammar
#proved DigestCore.accepted_digits_are_decoded
#proved DigestCore.every_refusal_has_its_reason
#proved DigestCore.encode_writes_the_digits
#proved DigestCore.decode_then_encode_is_the_identity
#proved DigestCore.encode_then_decode_is_the_identity
#proved DigestCore.is_hex_id_is_exact
#proved DigestCore.every_function_returns
