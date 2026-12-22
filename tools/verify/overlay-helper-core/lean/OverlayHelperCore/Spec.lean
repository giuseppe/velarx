-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of crates/overlay-helper-core, the checks of the privileged
-- helper of the P2P overlay, in words and in statements, with no proof.  This file is what a
-- reviewer reads; Lean checks the rest (the proofs are in the other files of OverlayHelperCore/,
-- and Theorems.lean ties each claim below to its proof).
--
-- Why it is needed: the helper keeps CAP_NET_ADMIN and does what the service asks of it, over a
-- socket; the service talks to the network, so it is the part an attacker reaches first, and
-- these checks are the boundary.  What the helper checks of the numbers of a request is
-- arithmetic on addresses and prefixes, and a table of examples cannot cover all of it: the
-- claims below are for EVERY address and EVERY prefix length (`bits` of 0 to 32, a /0 included,
-- where a shift by 32 of a 32-bit number would be undefined).  Each claim says which attack or
-- bug it rules out.
--
-- Words.  An IPv4 address is a number below 2^32.  A NET is an address and a PREFIX LENGTH
-- (`bits`); its BLOCK is the addresses that begin with the same `bits` bits, from `FirstOf`
-- (the network address) to `LastOf` (the broadcast address).  The address of a net may have its
-- host bits set (`10.0.0.5/24`): only the block counts.  The vocabulary is written first, by
-- what things ARE: a block is the numbers from its first to its last, `2^(32 - bits)` of them.
--
-- Totality: each claim says that the function RETURNS (no panic, no overflow, every loop ends)
-- and what it answers.  Nothing is assumed of the input but `bits ≤ 32`, which a prefix length
-- of an IPv4 subnet is (the shell has it from `ipnet`).
--
-- Both directions: "an address outside the overlay is refused" alone is satisfied by a function
-- that refuses everything.  So each claim says exactly when the answer is yes.
--
-- Read before this file: crates/overlay-helper-core/src/lib.rs.
--
-- Index.  What each claim rules out:
--
--   Claimed (each for every net, address and list of containers made):
--
--   The subnet of the node (`Init`)
--     TheNodeAddress                a node's subnet that is larger than the overlay, outside
--                                   it, or too small for a container is refused, else the
--                                   node's address is the one after the network address
--                                   (rules out a service that makes the helper route the DNS
--                                   and answer for addresses outside the overlay)
--
--   The address of a container (`Prepare`)
--     TheContainerAddress           an address is accepted exactly when it is in the node's
--                                   subnet and is neither its network address, the node's
--                                   address nor its broadcast address (rules out a container
--                                   that takes the gateway, or an address of the subnet that
--                                   is no host's)
--     AnAcceptedAddressIsInTheOverlay
--                                   after an accepted `Init`, every address `Prepare` accepts
--                                   is in the overlay and is not the node's (rules out a route
--                                   and a proxy ARP entry for an address of another node or
--                                   of the host's network)
--
--   Two containers (`Prepare`)
--     TheContainersMade             a container is made exactly when no other has its veth
--                                   name or its address (rules out two ids that begin with
--                                   the same 8 characters having one veth pair: a
--                                   `Cleanup` of the first would delete the second's veth,
--                                   and a `Started` of the first would move the second's
--                                   interface into its namespace)
--
--   Trusted (not checked here): Charon and Aeneas (the versions in ../../pins) and the models
--   Aeneas has of the library; Lean itself.
--
--   Not claimed:
--   - what netlink and the kernel do with what the helper sends them;
--   - which namespace the service passes with `Started` (the helper cannot tell whose it is,
--     and checks only that the veth it made is there);
--   - the `ifname` of a `Started` (the kernel checks it when it renames the link);
--   - that the overlay range the helper was started with is the right one;
--   - that the shell calls these functions where the claims need them and builds their
--     arguments from the request: read and tested (crates/p2p), not proved;
--   - ids that differ only in case: they give the same name here and are refused as one,
--     though the kernel would tell the two veth names apart;
--   - that `Made` lists every container made: the shell keeps the list;
--   - `dns_routing`, which refuses the kernel's routing tables and the priorities that are not
--     1 to 32765: a table of cases in the Rust tests, not proved.
--
-- Notation (the logic symbols and `f x ⦃ r => P r ⦄` are in tools/verify/README.md), here the
-- rest: `x.val` is the number a machine integer holds, `2 ^ k` is two to the power k, `a / b`
-- is the whole quotient, `l.val` the list inside a slice, `m ∈ l` that `m` is an element of
-- `l`.
import Proved
import Extracted.Funs
open Aeneas Aeneas.Std Result velarx_overlay_helper_core
namespace OverlayHelperCore

/-- The number of addresses of a block of `bits` bits. -/
def BlockSize (bits : Nat) : Nat := 2 ^ (32 - bits)

/-- The first address of the block of a net: its address with the host bits cleared (the largest
multiple of the block size not above it). -/
def FirstOf (n : Net) : Nat :=
  n.address.val / BlockSize n.bits.val * BlockSize n.bits.val

/-- The last address of the block of a net (its broadcast address). -/
def LastOf (n : Net) : Nat := FirstOf n + BlockSize n.bits.val - 1

/-- `ip` is in the block of the net: from its first to its last address. -/
def InNet (n : Net) (ip : Nat) : Prop := FirstOf n ≤ ip ∧ ip ≤ LastOf n

/-- What `node_address` accepts: the node's subnet is no larger than the overlay, has room for
containers (at most a /30: the network address, the node's, a host and the broadcast address),
and its network address is in the overlay. -/
def IsNodeSubnet (all node : Net) : Prop :=
  all.bits.val ≤ node.bits.val ∧ node.bits.val ≤ 30 ∧ InNet all (FirstOf node)

/-- **The node's address.**  `node_address all node` returns.  When the subnet of the node is
no larger than the overlay, at most a /30 and has its network address in the overlay, it answers
the address after its network address (the one the containers use as gateway and name server);
otherwise it answers none.  So no subnet that is outside the overlay, or the overlay itself
widened (a /8 for a /16), is taken for the node's; and a /31 or a /32, with no room for a
container, is not either.

NOT said: that the overlay given to the helper at its start is the right one. -/
def TheNodeAddress : Prop :=
  ∀ (all node : Net), all.bits.val ≤ 32 → node.bits.val ≤ 32 →
    node_address all node ⦃ r =>
      (IsNodeSubnet all node → ∃ a, r = some a ∧ a.val = FirstOf node + 1) ∧
      (¬ IsNodeSubnet all node → r = none) ⦄

/-- **The address of a container.**  `container_address node ip` returns, and answers yes exactly
when `ip` is in the block of `node` and is neither its first address, the one after it (the
node's, when `node` is a subnet `node_address` accepted) nor its last.  So the gateway, the
network address and the broadcast address are never given to a container, and the first and the
last address of the whole address space are no overflow.

NOT said: that the address is free (that is `TheContainersMade`). -/
def TheContainerAddress : Prop :=
  ∀ (node : Net) (ip : Std.U32), node.bits.val ≤ 32 →
    container_address node ip ⦃ r =>
      (r = true ↔ InNet node ip.val ∧ ip.val ≠ FirstOf node ∧ ip.val ≠ FirstOf node + 1 ∧
        ip.val ≠ LastOf node) ⦄

/-- **An accepted address is in the overlay.**  When `node_address all node` answers the node's
address `a`, every address `container_address node` accepts is in the overlay `all` and is not
`a`.  This is what the helper relies on after `Init`: nothing it routes for a container is
outside the overlay or is the node's own address.

NOT said: anything of the addresses of the other nodes' containers. -/
def AnAcceptedAddressIsInTheOverlay : Prop :=
  ∀ (all node : Net), all.bits.val ≤ 32 → node.bits.val ≤ 32 →
    node_address all node ⦃ r =>
      ∀ a, r = some a → ∀ ip : Std.U32,
        container_address node ip ⦃ ok =>
          ok = true → InNet all ip.val ∧ ip.val ≠ a.val ⦄ ⦄

/-- **The containers made.**  `may_make made name ip` returns, whatever the list `made` (empty
included), and answers yes exactly when no entry of `made` has the veth name `name` or the
address `ip`.  The shell gives the entries of the other containers; so two containers never share
a veth pair (two ids that begin with the same 8 characters have one name), nor an address.

NOT said: that the entries are all there is (see the index). -/
def TheContainersMade : Prop :=
  ∀ (made : Slice Made) (nm ip : Std.U32),
    may_make made nm ip ⦃ r =>
      (r = true ↔ ∀ m ∈ made.val, m.«name» ≠ nm ∧ m.ip ≠ ip) ⦄

end OverlayHelperCore
