-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the list of what is proved of crates/net-addr-core.  The statements are in
-- NetAddrCore/Spec.lean, the proofs in NetAddrCore/Claims.lean and NetAddrCore/Pools.lean (which use
-- the files before them in NetAddrCore/).
-- ../../run ends on this file: it fails unless every line `#proved T` below prints "proved: T".
--
-- Why it is needed: Lean checks a proof when it is read, but nothing says that the theorem is the
-- one of the statement or that no `sorry` or new axiom is behind it.  `#proved T`
-- (../../Proved.lean) prints the axioms `T` rests on and fails unless they are the three of Lean
-- and the library functions the crate has no model of (the run prints none for this crate).
--
-- Read before this file: NetAddrCore/Spec.lean.
import Proved
import NetAddrCore.Claims

-- Each theorem is a proof of the statement of that name in Spec.lean: Lean checks the type of each
-- line below, so Theorems.lean and Spec.lean suffice.
example : NetAddrCore.TheBlockOfASubnet :=
  NetAddrCore.the_block_of_a_subnet
example : NetAddrCore.InBlockIsTheBlock :=
  NetAddrCore.in_block_is_the_block
example : NetAddrCore.OverlapIsSharing :=
  NetAddrCore.overlap_is_sharing
example : NetAddrCore.HostsAreStrictlyInsideTheBlock :=
  NetAddrCore.hosts_are_strictly_inside_the_block
example : NetAddrCore.TheSpanIsTheHosts :=
  NetAddrCore.the_span_is_the_hosts
example : NetAddrCore.ThePickIsFree :=
  NetAddrCore.the_pick_is_free
example : NetAddrCore.ThePickFindsOneWheneverThereIsOne :=
  NetAddrCore.the_pick_finds_one_whenever_there_is_one
example : NetAddrCore.ThePickTurnsRound :=
  NetAddrCore.the_pick_turns_round
example : NetAddrCore.TheIpamGivesAHost :=
  NetAddrCore.the_ipam_gives_a_host
example : NetAddrCore.ThePoolGivesTheFirstFreeSubnet :=
  NetAddrCore.the_pool_gives_the_first_free_subnet
example : NetAddrCore.TheSubnetsOfAPoolAreInIt :=
  NetAddrCore.the_subnets_of_a_pool_are_in_it

#proved NetAddrCore.the_block_of_a_subnet
#proved NetAddrCore.in_block_is_the_block
#proved NetAddrCore.overlap_is_sharing
#proved NetAddrCore.hosts_are_strictly_inside_the_block
#proved NetAddrCore.the_span_is_the_hosts
#proved NetAddrCore.the_pick_is_free
#proved NetAddrCore.the_pick_finds_one_whenever_there_is_one
#proved NetAddrCore.the_pick_turns_round
#proved NetAddrCore.the_ipam_gives_a_host
#proved NetAddrCore.the_pool_gives_the_first_free_subnet
#proved NetAddrCore.the_subnets_of_a_pool_are_in_it
