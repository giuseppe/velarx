-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the list of what is proved of crates/sigstore-core.  The statements are in
-- SigstoreCore/Spec.lean, the proofs in SigstoreCore/Claims.lean (which uses the files before it
-- in SigstoreCore/).
-- ../../run ends on this file: it fails unless every line `#proved T` below
-- prints "proved: T".
--
-- Why it is needed: Lean checks a proof when it is read, but nothing
-- says that the theorem is the one of the statement or that no `sorry`
-- or new axiom is behind it.  `#proved T` (../../Proved.lean) prints the
-- axioms `T` rests on and fails unless they are the three of Lean and the
-- library functions the crate has no model of (the run prints none for this crate).
--
-- Read before this file: SigstoreCore/Spec.lean.
import Proved
import SigstoreCore.Claims

-- Each theorem is a proof of the statement of that name in Spec.lean: Lean
-- checks the type of each line below, so Theorems.lean and Spec.lean suffice.
example : SigstoreCore.DecodeAcceptsOnlyCanonicalText :=
  SigstoreCore.decode_accepts_only_canonical_text
example : SigstoreCore.DecodeReadsEveryCanonicalText :=
  SigstoreCore.decode_reads_every_canonical_text
example : SigstoreCore.DecodeRefusesTheRest :=
  SigstoreCore.decode_refuses_the_rest
example : SigstoreCore.EncodeIsTheBase64Text :=
  SigstoreCore.encode_is_the_base64_text
example : SigstoreCore.HeadIsTheFrame :=
  SigstoreCore.head_is_the_frame_claim
example : SigstoreCore.AlgorithmIsTheShape :=
  SigstoreCore.algorithm_is_the_shape_claim
example : SigstoreCore.CheckIsTheRules :=
  SigstoreCore.check_is_the_rules_claim

#proved SigstoreCore.decode_accepts_only_canonical_text
#proved SigstoreCore.decode_reads_every_canonical_text
#proved SigstoreCore.decode_refuses_the_rest
#proved SigstoreCore.encode_is_the_base64_text
#proved SigstoreCore.head_is_the_frame_claim
#proved SigstoreCore.algorithm_is_the_shape_claim
#proved SigstoreCore.check_is_the_rules_claim
