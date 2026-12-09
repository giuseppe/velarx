-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the list of what is proved of crates/imgpath-core.  The statements are in
-- ImgpathCore/Spec.lean, the proofs in the other files of ImgpathCore/ (the end of them is
-- ImgpathCore/Claims.lean).
-- ../../run ends on this file: it fails unless every line `#proved T` below prints "proved: T".
--
-- Why it is needed: Lean checks a proof when it is read, but nothing says that a theorem is the
-- one of the statement or that no `sorry` or new axiom is behind it.  `#proved T`
-- (../../Proved.lean) prints the axioms `T` rests on and fails unless they are the three of Lean
-- and the library functions the crate has no model of (the run prints none for this crate).
--
-- Read before this file: ImgpathCore/Spec.lean.
import Proved
import ImgpathCore.Claims

example : ImgpathCore.EveryCallKeepsTheWalkSound := ImgpathCore.every_call_keeps_the_walk_sound
example : ImgpathCore.TheResolvedPathIsClean := ImgpathCore.the_resolved_path_is_clean
example : ImgpathCore.ADotDotTakesOneComponentOff := ImgpathCore.a_dot_dot_takes_one_component_off
example : ImgpathCore.AtMostFortyLinks := ImgpathCore.at_most_forty_links
example : ImgpathCore.ADrivenWalkKeepsItsShape := ImgpathCore.a_driven_walk_keeps_its_shape
example : ImgpathCore.TheWalkIsTheReference := ImgpathCore.the_walk_is_the_reference
example : ImgpathCore.TheEndOfTheWalkIsTheEndOfTheReference :=
  ImgpathCore.the_end_of_the_walk_is_the_end_of_the_reference
example : ImgpathCore.ARefusedLinkIsTheErrorOfTheReference :=
  ImgpathCore.a_refused_link_is_the_error_of_the_reference
example : ImgpathCore.TheReferenceIsOneRun := ImgpathCore.the_reference_is_one_run
example : ImgpathCore.TheWalkEnds := ImgpathCore.the_walk_ends
example : ImgpathCore.ADestinationFollowsALinkOnlyToADirectory :=
  ImgpathCore.a_destination_follows_a_link_only_to_a_directory
example : ImgpathCore.ContextRelativeKeepsTheKeptComponents :=
  ImgpathCore.context_relative_keeps_the_kept_components
example : ImgpathCore.ContextRelativeStaysInside := ImgpathCore.context_relative_stays_inside
example : ImgpathCore.ThePivotIsAtMostTheComponents := ImgpathCore.the_pivot_is_at_most_the_components

#proved ImgpathCore.every_call_keeps_the_walk_sound
#proved ImgpathCore.the_resolved_path_is_clean
#proved ImgpathCore.a_dot_dot_takes_one_component_off
#proved ImgpathCore.at_most_forty_links
#proved ImgpathCore.a_driven_walk_keeps_its_shape
#proved ImgpathCore.the_walk_is_the_reference
#proved ImgpathCore.the_end_of_the_walk_is_the_end_of_the_reference
#proved ImgpathCore.a_refused_link_is_the_error_of_the_reference
#proved ImgpathCore.the_reference_is_one_run
#proved ImgpathCore.the_walk_ends
#proved ImgpathCore.a_destination_follows_a_link_only_to_a_directory
#proved ImgpathCore.context_relative_keeps_the_kept_components
#proved ImgpathCore.context_relative_stays_inside
#proved ImgpathCore.the_pivot_is_at_most_the_components
