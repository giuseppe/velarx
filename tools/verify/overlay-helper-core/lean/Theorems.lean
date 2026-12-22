-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the list of what is proved of crates/overlay-helper-core.  The statements
-- are in OverlayHelperCore/Spec.lean; the proofs are in OverlayHelperCore/ClaimsOf*.lean, which
-- use what Blocks.lean says of the small functions under the checks.
-- ../../run ends on this file: it fails unless every line `#proved T` below prints "proved: T".
--
-- Why it is needed: Lean checks a proof when it is read, but nothing says that the theorem is the
-- one of the statement or that no `sorry` or new axiom is behind it.  `#proved T`
-- (../../Proved.lean) prints the axioms `T` rests on and fails unless they are the three of Lean
-- and the library functions the crate has no model of (there are none).
--
-- Read before this file: OverlayHelperCore/Spec.lean.
import Proved
import OverlayHelperCore.ClaimsOfOverlay

-- Each theorem is a proof of the statement of that name in Spec.lean: Lean checks the type of each
-- line below, so Theorems.lean and Spec.lean suffice.
example : OverlayHelperCore.TheNodeAddress := OverlayHelperCore.node_address_answers
example : OverlayHelperCore.TheContainerAddress := OverlayHelperCore.container_address_answers
example : OverlayHelperCore.AnAcceptedAddressIsInTheOverlay :=
  OverlayHelperCore.accepted_address_is_in_the_overlay
example : OverlayHelperCore.TheContainersMade := OverlayHelperCore.may_make_answers

#proved OverlayHelperCore.node_address_answers
#proved OverlayHelperCore.container_address_answers
#proved OverlayHelperCore.accepted_address_is_in_the_overlay
#proved OverlayHelperCore.may_make_answers
