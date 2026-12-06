-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the list of what is proved of crates/manifest-core.  The statements are in
-- ManifestCore/Spec.lean, the proofs in ManifestCore/Claims.lean (which uses the files before it in
-- ManifestCore/).
-- ../../run ends on this file: it fails unless every line `#proved T` below prints "proved: T".
--
-- Why it is needed: Lean checks a proof when it is read, but nothing says that the theorem is the
-- one of the statement or that no `sorry` or new axiom is behind it.  `#proved T`
-- (../../Proved.lean) prints the axioms `T` rests on and fails unless they are the three of Lean
-- and the library functions the crate has no model of (there are none: the crate calls no function
-- of the standard library but the length of a slice, which Aeneas models).
--
-- Read before this file: ManifestCore/Spec.lean.
import Proved
import ManifestCore.Claims

-- Each theorem is a proof of the statement of that name in Spec.lean: Lean checks the type of each
-- line below, so Theorems.lean and Spec.lean suffice.
example : ManifestCore.TheLimitsAreFixed :=
  ManifestCore.the_limits_are_fixed
example : ManifestCore.SizesAreJudgedByTheirCap :=
  ManifestCore.sizes_are_judged_by_their_cap
example : ManifestCore.DescriptorSizesAreExact :=
  ManifestCore.descriptor_sizes_are_exact
example : ManifestCore.IndexesGoTwoLevelsDeep :=
  ManifestCore.indexes_go_two_levels_deep
example : ManifestCore.ABlobIsAsLongAsItsDescriptor :=
  ManifestCore.a_blob_is_as_long_as_its_descriptor
example : ManifestCore.TheDockerTableIsExact :=
  ManifestCore.the_docker_table_is_exact
example : ManifestCore.TheLayerTableIsExact :=
  ManifestCore.the_layer_table_is_exact
example : ManifestCore.TheKindOfADocumentIsExact :=
  ManifestCore.the_kind_of_a_document_is_exact

#proved ManifestCore.the_limits_are_fixed
#proved ManifestCore.sizes_are_judged_by_their_cap
#proved ManifestCore.descriptor_sizes_are_exact
#proved ManifestCore.indexes_go_two_levels_deep
#proved ManifestCore.a_blob_is_as_long_as_its_descriptor
#proved ManifestCore.the_docker_table_is_exact
#proved ManifestCore.the_layer_table_is_exact
#proved ManifestCore.the_kind_of_a_document_is_exact
