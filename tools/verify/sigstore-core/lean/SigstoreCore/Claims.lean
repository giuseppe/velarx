-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof of each claim of Spec.lean, from the theorems of the files before
-- it (each is a claim that the theorem named proves, with the statement of Spec.lean as its type).
--
-- Why it is needed: Theorems.lean names the claims; this file gives each its proof, so that the
-- statement a reviewer reads in Spec.lean is exactly the one proved.
--
-- Read before this file: Spec.lean.
import SigstoreCore.Base64Decode
import SigstoreCore.Base64Encode
import SigstoreCore.Frame
import SigstoreCore.Digest
import SigstoreCore.Roots

open Aeneas Aeneas.Std Result velarx_sigstore_core

namespace SigstoreCore

/-- Proof of `DecodeAcceptsOnlyCanonicalText`. -/
theorem decode_accepts_only_canonical_text : DecodeAcceptsOnlyCanonicalText :=
  fun input => decode_sound input

/-- Proof of `DecodeReadsEveryCanonicalText`. -/
theorem decode_reads_every_canonical_text : DecodeReadsEveryCanonicalText :=
  fun input data canonical => decode_complete input data canonical

/-- Proof of `DecodeRefusesTheRest`. -/
theorem decode_refuses_the_rest : DecodeRefusesTheRest :=
  fun input => decode_refuses input

/-- Proof of `EncodeIsTheBase64Text`. -/
theorem encode_is_the_base64_text : EncodeIsTheBase64Text :=
  fun data fits => encode_is_b64 data fits

/-- Proof of `HeadIsTheFrame`. -/
theorem head_is_the_frame_claim : HeadIsTheFrame :=
  fun bytes => head_is_the_frame bytes

/-- Proof of `AlgorithmIsTheShape`. -/
theorem algorithm_is_the_shape_claim : AlgorithmIsTheShape :=
  fun text => algorithm_is_the_shape text

/-- Proof of `CheckIsTheRules`. -/
theorem check_is_the_rules_claim : CheckIsTheRules :=
  fun r => check_is_the_rules r

end SigstoreCore
