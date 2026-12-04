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

#proved MountCore.beneath_is_what_it_says
#proved MountCore.decide_never_panics
#proved MountCore.no_layer_leaves_its_mount
#proved MountCore.a_refusal_is_exactly_an_escape
#proved MountCore.the_refusal_names_a_layer_that_leaves
#proved MountCore.mapped_exactly_when_every_lower_is
#proved MountCore.digests_are_enforced_exactly_when_measured
#proved MountCore.server_enforces_exactly_when_measured_stubs_lowest_and_two_lowers
#proved MountCore.the_overlay_requires_what_is_enforced
