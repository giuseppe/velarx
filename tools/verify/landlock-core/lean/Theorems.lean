-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the list of what is proved of crates/landlock-core.
-- The statements are in LandlockCore/Spec.lean, the proofs in LandlockCore/Claims.lean (which
-- uses LandlockCore/Table.lean).
-- ../../run ends on this file: it fails unless every line `#proved T` below
-- prints "proved: T".
--
-- Why it is needed: Lean checks a proof when it is read, but nothing
-- says that the theorem is the one of the statement or that no `sorry`
-- or new axiom is behind it.  `#proved T` (../../Proved.lean) prints the
-- axioms `T` rests on and fails unless they are the three of Lean and the
-- library functions the crate has no model of (the run prints none for this crate).
--
-- Read before this file: LandlockCore/Spec.lean.
import Proved
import LandlockCore.Claims

-- Each theorem is a proof of the statement of that name in Spec.lean: Lean
-- checks the type of each line below, so Theorems.lean and Spec.lean suffice.
example : LandlockCore.NothingPanics :=
  LandlockCore.nothing_panics
example : LandlockCore.TheRightsOfEachAbi :=
  LandlockCore.the_rights_of_each_abi
example : LandlockCore.RightsGrowWithTheAbi :=
  LandlockCore.rights_grow_with_the_abi
example : LandlockCore.EveryKnownRightIsHandled :=
  LandlockCore.every_known_right_is_handled
example : LandlockCore.NoRuleIsEmpty :=
  LandlockCore.no_rule_is_empty
example : LandlockCore.ARuleIsWithinTheHandled :=
  LandlockCore.a_rule_is_within_the_handled
example : LandlockCore.NoRightTheKernelHasIsDropped :=
  LandlockCore.no_right_the_kernel_has_is_dropped
example : LandlockCore.TheFirstRightsAreAlwaysRequired :=
  LandlockCore.the_first_rights_are_always_required
example : LandlockCore.TheFloorIsRequired :=
  LandlockCore.the_floor_is_required
example : LandlockCore.NothingBeyondTheFloorIsRequired :=
  LandlockCore.nothing_beyond_the_floor_is_required
example : LandlockCore.ARefusalIsOfAnOlderKernel :=
  LandlockCore.a_refusal_is_of_an_older_kernel
example : LandlockCore.LaterRightsAreBestEffort :=
  LandlockCore.later_rights_are_best_effort

#proved LandlockCore.nothing_panics
#proved LandlockCore.the_rights_of_each_abi
#proved LandlockCore.rights_grow_with_the_abi
#proved LandlockCore.every_known_right_is_handled
#proved LandlockCore.no_rule_is_empty
#proved LandlockCore.a_rule_is_within_the_handled
#proved LandlockCore.no_right_the_kernel_has_is_dropped
#proved LandlockCore.the_first_rights_are_always_required
#proved LandlockCore.the_floor_is_required
#proved LandlockCore.nothing_beyond_the_floor_is_required
#proved LandlockCore.a_refusal_is_of_an_older_kernel
#proved LandlockCore.later_rights_are_best_effort
