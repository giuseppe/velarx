-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof of each claim of Spec.lean, from the files before it.
-- Why it is needed: Theorems.lean names each of them and Lean checks it has the type of the claim.
-- Read before this file: Spec.lean.
-- Notation: `WP.spec_mono` weakens what a function is known to answer.
import DigestCore.Texts
import DigestCore.Hex
import DigestCore.RoundTrip
open Aeneas Aeneas.Std Result velarx_digest_core
namespace DigestCore

/-- `alg_name` and `alg_len` are the table. -/
theorem the_table_is_fixed : TheTableIsFixed :=
  ⟨fun a => alg_name_says a,
   fun a => WP.spec_mono (alg_len_says a)
     (fun n hn => ⟨hn, by cases a <;> simp [AlgBytes]⟩),
   rfl, rfl⟩

/-- The four readers of a whole text accept exactly the grammar. -/
theorem texts_are_accepted_exactly_when_in_the_grammar :
    TextsAreAcceptedExactlyWhenInTheGrammar :=
  ⟨fun text out => WP.spec_mono (parse_says text out) (fun _ h => h.1),
   fun text out => WP.spec_mono (parse_fsverity_says text out) (fun _ h => h.1),
   fun text out => WP.spec_mono (parse_toc_fsverity_says text out) (fun _ h => h.1),
   fun text out => WP.spec_mono (parse_key_says text out) (fun _ h => h.1)⟩

/-- `from_hex` and `from_id` accept exactly the digits of the grammar. -/
theorem digits_are_accepted_exactly_when_in_the_grammar :
    DigitsAreAcceptedExactlyWhenInTheGrammar :=
  ⟨fun a ds out => WP.spec_mono (from_hex_says a ds out) (fun _ h => h.1),
   fun id out => WP.spec_mono (from_id_says id out) (fun _ h => h.1)⟩

/-- What the six readers accept is decoded into the output. -/
theorem accepted_digits_are_decoded : AcceptedDigitsAreDecoded :=
  ⟨fun text out => WP.spec_mono (parse_says text out) (fun _ h => h.2.2),
   fun text out => WP.spec_mono (parse_fsverity_says text out) (fun _ h => h.2.2),
   fun text out => WP.spec_mono (parse_toc_fsverity_says text out) (fun _ h => h.2.2),
   fun text out => WP.spec_mono (parse_key_says text out) (fun _ h => h.2.2),
   fun a ds out => WP.spec_mono (from_hex_says a ds out) (fun _ h => h.2.2),
   fun id out => WP.spec_mono (from_id_says id out) (fun _ h => h.2.2)⟩

/-- The error of each reader is the first fault. -/
theorem every_refusal_has_its_reason : EveryRefusalHasItsReason :=
  ⟨fun text out => WP.spec_mono (parse_says text out) (fun _ h => h.2.1),
   fun text out => WP.spec_mono (parse_fsverity_says text out) (fun _ h => h.2.1),
   fun text out => WP.spec_mono (parse_toc_fsverity_says text out) (fun _ h => h.2.1),
   fun text out => WP.spec_mono (parse_key_says text out) (fun _ h => h.2.1),
   fun a ds out => WP.spec_mono (from_hex_says a ds out) (fun _ h => h.2.1),
   fun id out => WP.spec_mono (from_id_says id out) (fun _ h => h.2.1)⟩

/-- `encode` writes the digits of the bytes. -/
theorem encode_writes_the_digits : EncodeWritesTheDigits := encode_says

/-- The digits of an accepted text, decoded and written again, are the same digits. -/
theorem decode_then_encode_is_the_identity : DecodeThenEncodeIsTheIdentity := by
  refine ⟨fun a ds out buf => ?_, fun text out buf => ?_⟩
  · refine WP.spec_mono (from_hex_says a ds out) ?_
    rintro q ⟨ok_iff, _, decoded⟩ ok
    refine WP.spec_mono (encode_says a q.2 buf) ?_
    rintro w ⟨_, written⟩ j below
    exact digits_survive_decoding (ok_iff.1 ok) (decoded ok) written j below
  · refine WP.spec_mono (parse_says text out) ?_
    rintro q ⟨accepts, _, decoded⟩ k a ds ok spelled
    refine WP.spec_mono (encode_says a q.2 buf) ?_
    rintro w ⟨_, written⟩ j below
    obtain ⟨_, digits_alg⟩ := (accepts k a).1 ok
    obtain ⟨ds', digits, spelled'⟩ := digits_alg
    have same : ds' = ds := by
      have := spelled'.symm.trans spelled
      simpa using this
    subst same
    exact digits_survive_decoding digits (decoded k a ds' ok spelled) written j below

/-- The bytes of a digest, written as digits and read, are the same bytes. -/
theorem encode_then_decode_is_the_identity : EncodeThenDecodeIsTheIdentity := by
  intro a raw buf out
  refine WP.spec_mono (encode_says a raw buf) ?_
  rintro w ⟨count, written⟩ digits same
  have small : ∀ b ∈ Bytes raw.val, b < 256 := by
    intro b mem
    simp only [Bytes, List.mem_map] at mem
    obtain ⟨x, _, rfl⟩ := mem
    scalar_tac
  have room : AlgBytes a ≤ (Bytes raw.val).length := by
    have := raw.property
    have bytes_small : AlgBytes a ≤ 64 := by cases a <;> simp [AlgBytes]
    simp only [Bytes, List.length_map]
    scalar_tac
  have same' : Bytes digits.val = (Bytes w.2.val).take (2 * AlgBytes a) := by rw [same, count]
  have digits_ok : Digits a (Bytes digits.val) := by
    rw [same']; exact encoded_digits_are_digits small written
  refine WP.spec_mono (from_hex_says a digits out) ?_
  rintro q ⟨ok_iff, _, decoded⟩
  have ok := ok_iff.2 digits_ok
  refine ⟨ok, ?_⟩
  have decoded := decoded ok
  rw [same'] at decoded
  exact fun k below => bytes_survive_encoding small written decoded room k below

/-- `is_hex_id` is exact. -/
theorem is_hex_id_is_exact : IsHexIdIsExact := is_hex_id_says

/-- Every function returns. -/
theorem every_function_returns : EveryFunctionReturns := by
  refine ⟨fun text out => ⟨?_, ?_, ?_, ?_, ?_⟩, fun a ds out => ?_, fun s => ?_, fun a raw out => ?_⟩
  · exact WP.spec_mono (parse_says text out) (fun _ _ => trivial)
  · exact WP.spec_mono (parse_fsverity_says text out) (fun _ _ => trivial)
  · exact WP.spec_mono (parse_toc_fsverity_says text out) (fun _ _ => trivial)
  · exact WP.spec_mono (parse_key_says text out) (fun _ _ => trivial)
  · exact WP.spec_mono (from_id_says text out) (fun _ _ => trivial)
  · exact WP.spec_mono (from_hex_says a ds out) (fun _ _ => trivial)
  · exact WP.spec_mono (is_hex_id_says s) (fun _ _ => trivial)
  · exact WP.spec_mono (encode_says a raw out) (fun _ _ => trivial)

end DigestCore
