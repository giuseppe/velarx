-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the list of what is proved of crates/answer-core.  The statements are in
-- AnswerCore/Spec.lean, the proofs in AnswerCore/Claims.lean (which uses the files before it in
-- AnswerCore/).
-- ../../run ends on this file: it fails unless every line `#proved T` below prints "proved: T".
--
-- Why it is needed: Lean checks a proof when it is read, but nothing says that the theorem is the
-- one of the statement or that no `sorry` or new axiom is behind it.  `#proved T`
-- (../../Proved.lean) prints the axioms `T` rests on and fails unless they are the three of Lean
-- and the library functions the crate has no model of (the run prints none for this crate).
--
-- Read before this file: AnswerCore/Spec.lean.
import Proved
import AnswerCore.Claims

-- Each theorem is a proof of the statement of that name in Spec.lean: Lean checks the type of each
-- line below, so Theorems.lean and Spec.lean suffice.
example : AnswerCore.VerityIsAcceptedExactly :=
  AnswerCore.verity_is_accepted_exactly
example : AnswerCore.TheUnacceptedLayerIsTheFirst :=
  AnswerCore.the_unaccepted_layer_is_the_first
example : AnswerCore.TheMappingIsAcceptedExactly :=
  AnswerCore.the_mapping_is_accepted_exactly
example : AnswerCore.ThePlanMapsExactlyForMount :=
  AnswerCore.the_plan_maps_exactly_for_mount
example : AnswerCore.ALabelIsMissingExactly :=
  AnswerCore.a_label_is_missing_exactly
example : AnswerCore.TheWayFollowsTheEnforcement :=
  AnswerCore.the_way_follows_the_enforcement
example : AnswerCore.AMountWithNoServerIsRefused :=
  AnswerCore.a_mount_with_no_server_is_refused
example : AnswerCore.FitsMeansBelowMax :=
  AnswerCore.fits_means_below_max
example : AnswerCore.PlacesAreExactlyThoseOfTheAnswer :=
  AnswerCore.places_are_exactly_those_of_the_answer
example : AnswerCore.PlacedRangesNeverOverlap :=
  AnswerCore.placed_ranges_never_overlap
example : AnswerCore.OverlapIsASharedDescriptor :=
  AnswerCore.overlap_is_a_shared_descriptor
example : AnswerCore.NoClashMeansDisjoint :=
  AnswerCore.no_clash_means_disjoint
example : AnswerCore.AClashIsTheFirstOne :=
  AnswerCore.a_clash_is_the_first_one
example : AnswerCore.FollowersAreWhereTheEngineWritesThem :=
  AnswerCore.followers_are_where_the_engine_writes_them

#proved AnswerCore.verity_is_accepted_exactly
#proved AnswerCore.the_unaccepted_layer_is_the_first
#proved AnswerCore.the_mapping_is_accepted_exactly
#proved AnswerCore.the_plan_maps_exactly_for_mount
#proved AnswerCore.a_label_is_missing_exactly
#proved AnswerCore.the_way_follows_the_enforcement
#proved AnswerCore.a_mount_with_no_server_is_refused
#proved AnswerCore.fits_means_below_max
#proved AnswerCore.places_are_exactly_those_of_the_answer
#proved AnswerCore.placed_ranges_never_overlap
#proved AnswerCore.overlap_is_a_shared_descriptor
#proved AnswerCore.no_clash_means_disjoint
#proved AnswerCore.a_clash_is_the_first_one
#proved AnswerCore.followers_are_where_the_engine_writes_them
