-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the list of what is proved of crates/mount-core.  The statements are in
-- MountCore/Spec.lean, the proofs in MountCore/Claims.lean (which uses the files before it in
-- MountCore/).
-- ../../run ends on this file: it fails unless every line `#proved T` below prints "proved: T".
--
-- Why it is needed: Lean checks a proof when it is read, but nothing says that the theorem is the
-- one of the statement or that no `sorry` or new axiom is behind it.  `#proved T`
-- (../../Proved.lean) prints the axioms `T` rests on and fails unless they are the three of Lean
-- and the library functions the crate has no model of (the run prints none for this crate).
--
-- Read before this file: MountCore/Spec.lean.
import Proved
import MountCore.Claims
import MountCore.Driver

-- Each theorem is a proof of the statement of that name in Spec.lean: Lean checks the type of each
-- line below, so Theorems.lean and Spec.lean suffice.
example : MountCore.BeneathIsWhatItSays :=
  MountCore.beneath_is_what_it_says
example : MountCore.DecideNeverPanics :=
  MountCore.decide_never_panics
example : MountCore.NoLayerLeavesItsMount :=
  MountCore.no_layer_leaves_its_mount
example : MountCore.ARefusalIsExactlyAnEscape :=
  MountCore.a_refusal_is_exactly_an_escape
example : MountCore.TheRefusalNamesALayerThatLeaves :=
  MountCore.the_refusal_names_a_layer_that_leaves
example : MountCore.MappedExactlyWhenEveryLowerIs :=
  MountCore.mapped_exactly_when_every_lower_is
example : MountCore.DigestsAreEnforcedExactlyWhenMeasured :=
  MountCore.digests_are_enforced_exactly_when_measured
example : MountCore.ServerEnforcesExactlyWhenMeasuredStubsLowestAndTwoLowers :=
  MountCore.server_enforces_exactly_when_measured_stubs_lowest_and_two_lowers
example : MountCore.TheOverlayRequiresWhatIsEnforced :=
  MountCore.the_overlay_requires_what_is_enforced
example : MountCore.EnforcedIsAskedOrRequired :=
  MountCore.enforced_is_asked_or_required
example : MountCore.ThePlanReturns :=
  MountCore.the_plan_returns
example : MountCore.TheFirstReasonThatHoldsIsTheRefusal :=
  MountCore.the_first_reason_that_holds_is_the_refusal
example : MountCore.AMountIsRefusedExactlyWhenAReasonHolds :=
  MountCore.a_mount_is_refused_exactly_when_a_reason_holds
example : MountCore.ALazyImageIsNeverStartedEnforced :=
  MountCore.a_lazy_image_is_never_started_enforced
example : MountCore.TheKernelMountsExactlyAWholeImageThatKeepsItsOwners :=
  MountCore.the_kernel_mounts_exactly_a_whole_image_that_keeps_its_owners
example : MountCore.TheLayersAreIdmappedExactlyForTheKernelAndAMapping :=
  MountCore.the_layers_are_idmapped_exactly_for_the_kernel_and_a_mapping
example : MountCore.AnEnforcedPlanRequiresVerity :=
  MountCore.an_enforced_plan_requires_verity
example : MountCore.TheOverlayVerityIsWhatTheStoreAndTheStartSay :=
  MountCore.the_overlay_verity_is_what_the_store_and_the_start_say
example : MountCore.TheProbesAreReadOnlyWhereThePlanLooks :=
  MountCore.the_probes_are_read_only_where_the_plan_looks
example : MountCore.TheListsAreOnePerLayerWhenTheStartEnforces :=
  MountCore.the_lists_are_one_per_layer_when_the_start_enforces
example : MountCore.AnImageIsMeasuredStrictlyUnderListsOrARequiredStore :=
  MountCore.an_image_is_measured_strictly_under_lists_or_a_required_store
example : MountCore.AnEnforcedMountIsRefusedOrRequiredAndStrict :=
  MountCore.an_enforced_mount_is_refused_or_required_and_strict
example : MountCore.TheOverlayRequiresExactlyWhenTheListsAreHeld :=
  MountCore.the_overlay_requires_exactly_when_the_lists_are_held

#proved MountCore.beneath_is_what_it_says
#proved MountCore.decide_never_panics
#proved MountCore.no_layer_leaves_its_mount
#proved MountCore.a_refusal_is_exactly_an_escape
#proved MountCore.the_refusal_names_a_layer_that_leaves
#proved MountCore.mapped_exactly_when_every_lower_is
#proved MountCore.digests_are_enforced_exactly_when_measured
#proved MountCore.server_enforces_exactly_when_measured_stubs_lowest_and_two_lowers
#proved MountCore.the_overlay_requires_what_is_enforced
#proved MountCore.enforced_is_asked_or_required
#proved MountCore.the_plan_returns
#proved MountCore.the_first_reason_that_holds_is_the_refusal
#proved MountCore.a_mount_is_refused_exactly_when_a_reason_holds
#proved MountCore.a_lazy_image_is_never_started_enforced
#proved MountCore.the_kernel_mounts_exactly_a_whole_image_that_keeps_its_owners
#proved MountCore.the_layers_are_idmapped_exactly_for_the_kernel_and_a_mapping
#proved MountCore.an_enforced_plan_requires_verity
#proved MountCore.the_overlay_verity_is_what_the_store_and_the_start_say
#proved MountCore.the_probes_are_read_only_where_the_plan_looks
#proved MountCore.the_lists_are_one_per_layer_when_the_start_enforces
#proved MountCore.an_image_is_measured_strictly_under_lists_or_a_required_store
#proved MountCore.an_enforced_mount_is_refused_or_required_and_strict
#proved MountCore.the_overlay_requires_exactly_when_the_lists_are_held
