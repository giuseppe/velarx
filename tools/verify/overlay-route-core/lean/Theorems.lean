-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the list of what is proved of crates/overlay-route-core.  The statements are in
-- OverlayRouteCore/Spec.lean; the proofs are in HolderLoop.lean, Packets.lean, TableLoops.lean and NameLoops.lean.
-- ../../run ends on this file: it fails unless every line `#proved T` below prints "proved: T".
--
-- Why it is needed: Lean checks a proof when it is read, but nothing says that the theorem is the
-- one of the statement or that no `sorry` or new axiom is behind it.  `#proved T`
-- (../../Proved.lean) prints the axioms `T` rests on and fails unless they are the three of Lean
-- and the library functions the crate has no model of (there are none).
--
-- Read before this file: OverlayRouteCore/Spec.lean.
import Proved
import OverlayRouteCore.HolderLoop
import OverlayRouteCore.Packets
import OverlayRouteCore.TableLoops
import OverlayRouteCore.NameLoops

-- Each theorem is a proof of the statement of that name in Spec.lean: Lean checks the type of each
-- line below, so Theorems.lean and Spec.lean suffice.
example : OverlayRouteCore.ASubnetIsRoutedToItsOnlyClaimant :=
  OverlayRouteCore.a_subnet_is_routed_to_its_only_claimant
example : OverlayRouteCore.ASubnetIsAWholeTwentyFourInsideTheRange :=
  OverlayRouteCore.a_subnet_is_a_whole_twenty_four_inside_the_range
example : OverlayRouteCore.AContainerSendsOnlyFromItsOwnAddress :=
  OverlayRouteCore.a_container_sends_only_from_its_own_address
example : OverlayRouteCore.APeerSendsOnlyFromItsOwnSubnet :=
  OverlayRouteCore.a_peer_sends_only_from_its_own_subnet
example : OverlayRouteCore.ArpAnswersOnlyForTheNode :=
  OverlayRouteCore.arp_answers_only_for_the_node
example : OverlayRouteCore.AChangeTouchesOnlyItsPeer :=
  OverlayRouteCore.a_change_touches_only_its_peer
example : OverlayRouteCore.APeerHasOneClaimAtMost :=
  OverlayRouteCore.a_peer_has_one_claim_at_most
example : OverlayRouteCore.TheNodesOwnClaimNeverChanges :=
  OverlayRouteCore.the_nodes_own_claim_never_changes
example : OverlayRouteCore.TheRoutesAreTheClaimsNobodyContests :=
  OverlayRouteCore.the_routes_are_the_claims_nobody_contests
example : OverlayRouteCore.TheNameAnswersFromTheFirstRecordThatMay :=
  OverlayRouteCore.the_name_answers_from_the_first_record_that_may
example : OverlayRouteCore.ANameAnswersOnlyFromARecordThatAnswers :=
  OverlayRouteCore.a_name_answers_only_from_a_record_that_answers
example : OverlayRouteCore.ANameIsNotTakenFromItsOwner :=
  OverlayRouteCore.a_name_is_not_taken_from_its_owner

#proved OverlayRouteCore.a_subnet_is_routed_to_its_only_claimant
#proved OverlayRouteCore.a_subnet_is_a_whole_twenty_four_inside_the_range
#proved OverlayRouteCore.a_container_sends_only_from_its_own_address
#proved OverlayRouteCore.a_peer_sends_only_from_its_own_subnet
#proved OverlayRouteCore.arp_answers_only_for_the_node
#proved OverlayRouteCore.a_change_touches_only_its_peer
#proved OverlayRouteCore.a_peer_has_one_claim_at_most
#proved OverlayRouteCore.the_nodes_own_claim_never_changes
#proved OverlayRouteCore.the_routes_are_the_claims_nobody_contests
#proved OverlayRouteCore.the_name_answers_from_the_first_record_that_may
#proved OverlayRouteCore.a_name_answers_only_from_a_record_that_answers
#proved OverlayRouteCore.a_name_is_not_taken_from_its_owner
