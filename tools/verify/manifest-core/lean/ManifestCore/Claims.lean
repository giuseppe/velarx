-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the claims of Spec.lean.
-- Why it is needed: Theorems.lean ties each claim to its proof.
-- Read before this file: Spec.lean; then SameBytes.lean, Lower.lean and Literals.lean, which say
-- what the comparison functions answer and that the Rust constants are the texts of the tables.
-- Notation: as in Spec.lean; `step` goes through one line of the Rust function, `scalar_tac`
-- proves a fact about machine numbers by arithmetic.
import ManifestCore.Literals

open Aeneas Aeneas.Std Result velarx_manifest_core

namespace ManifestCore

/-- A size that is not negative keeps its value when read as an unsigned 64-bit number (the
Rust `size as u64`). -/
theorem as_unsigned_keeps_the_size (size : Std.I64) (non_negative : 0 ≤ size.val) :
    ((IScalar.hcast UScalarTy.U64 size).val : Int) = size.val := by
  rw [IScalar.hcast_val_eq]
  have : size.val < 2 ^ 63 := by scalar_tac
  simp only [UScalarTy.numBits]
  rw [Int.emod_eq_of_lt (by omega) (by omega)]
  exact Int.toNat_of_nonneg (by omega)

/-- Proof of `TheLimitsAreFixed`: the constants compute. -/
theorem the_limits_are_fixed : TheLimitsAreFixed := by
  refine ⟨?_, ?_, ?_⟩
  · unfold MAX_MANIFEST
    step as ⟨ i, is_i ⟩
    step as ⟨ j, is_j ⟩
    scalar_tac
  · unfold MAX_CONFIG
    step as ⟨ i, is_i ⟩
    step as ⟨ j, is_j ⟩
    scalar_tac
  · unfold MAX_INDEX_LEVELS; rfl

/-- Proof of `SizesAreJudgedByTheirCap`. -/
theorem sizes_are_judged_by_their_cap : SizesAreJudgedByTheirCap := by
  intro size cap
  unfold fits
  refine (WP.spec_ok _).mpr ?_
  simp only [decide_eq_true_eq]
  scalar_tac

/-- Proof of `DescriptorSizesAreExact`. -/
theorem descriptor_sizes_are_exact : DescriptorSizesAreExact := by
  intro size cap
  unfold descriptor_size
  by_cases negative : size < 0#i64
  · simp only [negative, ite_true]
    refine (WP.spec_ok _).mpr ?_
    have : size.val < 0 := by scalar_tac
    simp [this]
  · simp only [negative, ite_false]
    have non_negative : 0 ≤ size.val := by scalar_tac
    step as ⟨ big, is_big ⟩
    have big_val : (big.val : Int) = size.val := by
      rw [is_big]; exact as_unsigned_keeps_the_size size non_negative
    by_cases over : big > cap
    · simp only [over, ite_true]
      refine (WP.spec_ok _).mpr ?_
      have : (cap.val : Int) < size.val := by scalar_tac
      simp [this, non_negative]
    · simp only [over, ite_false]
      refine (WP.spec_ok _).mpr ?_
      have : size.val ≤ (cap.val : Int) := by scalar_tac
      simp [this, non_negative]

/-- Proof of `IndexesGoTwoLevelsDeep`. -/
theorem indexes_go_two_levels_deep : IndexesGoTwoLevelsDeep := by
  intro level
  unfold level_ok MAX_INDEX_LEVELS
  refine (WP.spec_ok _).mpr ?_
  simp only [decide_eq_true_eq]
  scalar_tac

/-- Proof of `ABlobIsAsLongAsItsDescriptor`. -/
theorem a_blob_is_as_long_as_its_descriptor : ABlobIsAsLongAsItsDescriptor := by
  intro announced got
  unfold length_matches
  by_cases negative : announced >= 0#i64
  · simp only [negative, ite_true]
    step as ⟨ big, is_big ⟩
    have big_val : (big.val : Int) = announced.val := by
      rw [is_big]; exact as_unsigned_keeps_the_size announced (by scalar_tac)
    have non_negative : 0 ≤ announced.val := by scalar_tac
    simp only [decide_eq_true_eq]
    constructor
    · intro same; exact ⟨non_negative, by rw [← big_val, same]⟩
    · rintro ⟨_, same⟩; apply Std.UScalar.eq_of_val_eq; omega
  · simp only [negative, ite_false]
    refine (WP.spec_ok _).mpr ?_
    have : announced.val < 0 := by scalar_tac
    simp
    omega

/-- Proof of `TheDockerTableIsExact`: `docker_class` asks `same_lower` of the five texts of the
table in the order of `DockerOf`, then `starts_with_lower` of the prefix. -/
theorem the_docker_table_is_exact : TheDockerTableIsExact := by
  intro media_type
  unfold docker_class DockerOf
  simp only []
  step as ⟨ b0, is_b0 ⟩
  rw [docker_manifest_is_text] at is_b0
  by_cases found0 : b0 = true
  · simp only [found0, ite_true]
    refine (WP.spec_ok _).mpr ?_
    simp [is_b0.mp found0]
  · simp only [found0, ite_false, Bool.false_eq_true]
    have not0 := mt is_b0.mpr found0
    simp only [not0, ite_false]
    step as ⟨ b1, is_b1 ⟩
    rw [docker_list_is_text] at is_b1
    by_cases found1 : b1 = true
    · simp only [found1, ite_true]
      refine (WP.spec_ok _).mpr ?_
      simp [is_b1.mp found1]
    · simp only [found1, ite_false, Bool.false_eq_true]
      have not1 := mt is_b1.mpr found1
      simp only [not1, ite_false]
      step as ⟨ b2, is_b2 ⟩
      rw [docker_config_is_text] at is_b2
      by_cases found2 : b2 = true
      · simp only [found2, ite_true]
        refine (WP.spec_ok _).mpr ?_
        simp [is_b2.mp found2]
      · simp only [found2, ite_false, Bool.false_eq_true]
        have not2 := mt is_b2.mpr found2
        simp only [not2, ite_false]
        step as ⟨ b3, is_b3 ⟩
        rw [docker_gzip_is_text] at is_b3
        by_cases found3 : b3 = true
        · simp only [found3, ite_true]
          refine (WP.spec_ok _).mpr ?_
          simp [is_b3.mp found3]
        · simp only [found3, ite_false, Bool.false_eq_true]
          have not3 := mt is_b3.mpr found3
          simp only [not3, ite_false]
          step as ⟨ b4, is_b4 ⟩
          rw [docker_plain_is_text] at is_b4
          by_cases found4 : b4 = true
          · simp only [found4, ite_true]
            refine (WP.spec_ok _).mpr ?_
            simp [is_b4.mp found4]
          · simp only [found4, ite_false, Bool.false_eq_true]
            have not4 := mt is_b4.mpr found4
            simp only [not4, ite_false]
            step as ⟨ b5, is_b5 ⟩
            rw [docker_prefix_is_text] at is_b5
            by_cases found5 : b5 = true
            · simp only [found5, ite_true]
              refine (WP.spec_ok _).mpr ?_
              simp [is_b5.mp found5]
            · simp only [found5, ite_false, Bool.false_eq_true]
              refine (WP.spec_ok _).mpr ?_
              simp only [mt is_b5.mpr found5, ite_false]


/-- The eight answers of `layer_kind` in order (the first that is true is the one) are the table of
`LayerOf`: three lists, tried in order, whichever of their members the bytes are.  Stated for any
eight yes/no answers `b0`..`b7` that are true exactly when the propositions `P0`..`P7` hold. -/
theorem the_chain_is_the_table (b0 b1 b2 b3 b4 b5 b6 b7 : Bool) (P0 P1 P2 P3 P4 P5 P6 P7 : Prop) [Decidable P0] [Decidable P1] [Decidable P2] [Decidable P3] [Decidable P4] [Decidable P5] [Decidable P6] [Decidable P7]
    (h0 : b0 = true ↔ P0) (h1 : b1 = true ↔ P1) (h2 : b2 = true ↔ P2) (h3 : b3 = true ↔ P3) (h4 : b4 = true ↔ P4) (h5 : b5 = true ↔ P5) (h6 : b6 = true ↔ P6) (h7 : b7 = true ↔ P7) :
    (if b0 = true then ok (some Layer.Plain) else if b1 = true then ok (some Layer.Plain)
      else if b2 = true then ok (some Layer.Plain) else if b3 = true then ok (some Layer.Gzip)
      else if b4 = true then ok (some Layer.Gzip) else if b5 = true then ok (some Layer.Gzip)
      else if b6 = true then ok (some Layer.Zstd) else if b7 = true then ok (some Layer.Zstd)
      else ok none) =
    ok (if P0 ∨ P1 ∨ P2 then some Layer.Plain else if P3 ∨ P4 ∨ P5 then some Layer.Gzip
      else if P6 ∨ P7 then some Layer.Zstd else none) := by
  simp only [← h0, ← h1, ← h2, ← h3, ← h4, ← h5, ← h6, ← h7]
  cases b0 <;> cases b1 <;> cases b2 <;> cases b3 <;> cases b4 <;> cases b5 <;> cases b6 <;>
    cases b7 <;> simp

/-- Proof of `TheLayerTableIsExact`: `layer_kind` asks `same` of the eight texts in order; each
answer is that the bytes are the text, so what is found is the first text of the table that the
bytes are, which is what `LayerOf` says of its three lists. -/
theorem the_layer_table_is_exact : TheLayerTableIsExact := by
  intro media_type
  obtain ⟨b0, is_ok0, is_b0⟩ := same_returns media_type OCI_PLAIN _ oci_plain_is_text
  obtain ⟨b1, is_ok1, is_b1⟩ := same_returns media_type OCI_PLAIN_ND _ oci_plain_nd_is_text
  obtain ⟨b2, is_ok2, is_b2⟩ := same_returns media_type DOCKER_PLAIN _ docker_plain_is_text
  obtain ⟨b3, is_ok3, is_b3⟩ := same_returns media_type OCI_GZIP _ oci_gzip_is_text
  obtain ⟨b4, is_ok4, is_b4⟩ := same_returns media_type OCI_GZIP_ND _ oci_gzip_nd_is_text
  obtain ⟨b5, is_ok5, is_b5⟩ := same_returns media_type DOCKER_GZIP _ docker_gzip_is_text
  obtain ⟨b6, is_ok6, is_b6⟩ := same_returns media_type OCI_ZSTD _ oci_zstd_is_text
  obtain ⟨b7, is_ok7, is_b7⟩ := same_returns media_type OCI_ZSTD_ND _ oci_zstd_nd_is_text
  unfold layer_kind LayerOf
  simp only [is_ok0, is_ok1, is_ok2, is_ok3, is_ok4, is_ok5, is_ok6, is_ok7, bind_ok]
  rw [the_chain_is_the_table b0 b1 b2 b3 b4 b5 b6 b7 _ _ _ _ _ _ _ _ is_b0 is_b1 is_b2 is_b3 is_b4 is_b5 is_b6 is_b7]
  refine (WP.spec_ok _).mpr ?_
  simp only [List.mem_cons, List.not_mem_nil, or_false]

/-- `is_index_type` returns some `b`, true exactly when the bytes are the OCI index type or the
Docker manifest list type. -/
theorem is_index_type_returns (media_type : Slice Std.U8) :
    ∃ b, is_index_type media_type = ok b ∧
      (b = true ↔ Bytes media_type.val = Text "application/vnd.oci.image.index.v1+json" ∨
        Bytes media_type.val = Text "application/vnd.docker.distribution.manifest.list.v2+json") := by
  obtain ⟨b0, is_ok0, is_b0⟩ := same_returns media_type OCI_INDEX _ oci_index_is_text
  obtain ⟨b1, is_ok1, is_b1⟩ := same_returns media_type DOCKER_LIST _ docker_list_is_text
  unfold is_index_type
  simp only [is_ok0, is_ok1, bind_ok]
  by_cases first : b0 = true
  · exact ⟨true, by simp [first], by simp [is_b0.mp first]⟩
  · refine ⟨b1, by simp [first], ?_⟩
    have not_oci : ¬ Bytes media_type.val = Text "application/vnd.oci.image.index.v1+json" :=
      fun equal => first (is_b0.mpr equal)
    rw [is_b1]
    simp [not_oci]

/-- Proof of `TheKindOfADocumentIsExact`. -/
theorem the_kind_of_a_document_is_exact : TheKindOfADocumentIsExact := by
  intro media_type has_manifests has_config has_layers
  cases media_type with
  | none =>
    unfold document_kind
    simp only [bind_ok]
    cases has_manifests <;> cases has_config <;> cases has_layers <;>
      simp [WP.spec_ok, TypedAsAnIndex, TypedAsAnotherType]
  | some t =>
    obtain ⟨b, is_ok, is_b⟩ := is_index_type_returns t
    have index : TypedAsAnIndex (some t) ↔ b = true := by simp [TypedAsAnIndex, is_b]
    have other : TypedAsAnotherType (some t) ↔ ¬ b = true := by
      simp [TypedAsAnotherType, ← index, TypedAsAnIndex]
    unfold document_kind
    simp only [is_ok, bind_ok]
    cases b <;> cases has_manifests <;> cases has_config <;> cases has_layers <;>
      simp [WP.spec_ok, index, other]

end ManifestCore
