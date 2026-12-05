-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the claims of AnswerCore/Spec.lean.  Each claim is one
-- statement proved in the files before this one, read at the shape the Spec gives it.
--
-- Why it is needed: the Spec says what is claimed and nothing else; Theorems.lean ties each claim
-- to the proof here, and Lean checks the type of each.
--
-- Read before this file: AnswerCore/Spec.lean.
import AnswerCore.CheckVerity
import AnswerCore.FirstClash

open Aeneas Aeneas.Std Result velarx_answer_core

namespace AnswerCore

theorem verity_is_accepted_exactly : VerityIsAcceptedExactly := by
  intro enforce accepted done measured fd server lease
  exact WP.spec_mono (check_verity_answers enforce accepted done measured fd server lease)
    (fun _ h => h.1)

theorem the_unaccepted_layer_is_the_first : TheUnacceptedLayerIsTheFirst := by
  intro enforce accepted done measured fd server lease
  exact WP.spec_mono (check_verity_answers enforce accepted done measured fd server lease)
    (fun _ h => h.2)

theorem the_mapping_is_accepted_exactly : TheMappingIsAcceptedExactly :=
  check_idmap_answers

theorem the_plan_maps_exactly_for_mount : ThePlanMapsExactlyForMount :=
  plan_idmap_answers

theorem a_label_is_missing_exactly : ALabelIsMissingExactly :=
  label_missing_answers

theorem the_way_follows_the_enforcement : TheWayFollowsTheEnforcement :=
  way_of_answers

theorem a_mount_with_no_server_is_refused : AMountWithNoServerIsRefused :=
  server_missing_answers

theorem fits_means_below_max : FitsMeansBelowMax :=
  fits_answers

theorem places_are_exactly_those_of_the_answer : PlacesAreExactlyThoseOfTheAnswer :=
  places_answers

theorem placed_ranges_never_overlap : PlacedRangesNeverOverlap :=
  placed_ranges_are_disjoint

theorem overlap_is_a_shared_descriptor : OverlapIsASharedDescriptor :=
  overlap_answers

theorem no_clash_means_disjoint : NoClashMeansDisjoint := by
  intro ranges
  refine WP.spec_mono (first_clash_answers ranges) ?_
  rintro r (⟨rfl, no_share⟩ | ⟨c, rfl, earlier, ⟨a, b, ha, hb, shared⟩, _⟩)
  · refine ⟨fun _ i j a b lt is_a is_b => no_share i j a b lt ?_ is_a is_b, fun _ => rfl⟩
    exact (List.getElem?_eq_some_iff.mp is_b).1
  · refine ⟨fun h => (by cases h), fun all => ?_⟩
    exact absurd shared (all _ _ a b earlier ha hb)

theorem a_clash_is_the_first_one : AClashIsTheFirstOne := by
  intro ranges
  refine WP.spec_mono (first_clash_answers ranges) ?_
  rintro r (⟨rfl, _⟩ | ⟨c, rfl, props⟩) c' is_c
  · cases is_c
  · cases is_c
    exact props

theorem followers_are_where_the_engine_writes_them : FollowersAreWhereTheEngineWritesThem :=
  followers_answers

end AnswerCore
