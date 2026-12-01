-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of crates/net-addr-core, the address arithmetic of the bridge
-- networks: which addresses a subnet holds, when two subnets have an address in common, which
-- address of a network the IPAM gives to a container, and which subnet of a pool a new network
-- gets.  This file is what a reviewer reads, in words and in statements, with no proof; Lean checks
-- the rest (the proofs are in the other files of NetAddrCore/, and Theorems.lean ties each claim
-- below to its proof).
--
-- Why it is needed: two networks on one host must not share an address, or a bridge shadows another
-- one, or a route of the host, and the isolation between them is gone; and a container must never
-- be given the address of the network, of the broadcast or of the gateway, or one that another
-- container has.  Nothing else guards the first: the overlap test is the only check of a new subnet
-- (crates/runtime/src/network/mod.rs, crates/netkernel/src/bridge.rs).  A wrong mask or a shift by
-- one is an error no test of a few addresses may catch; the tests of the crate check every subnet of
-- small address spaces and the edges of the real ones, each claim below is the same rule for EVERY
-- subnet.  A proof is worth what its statement says, so each claim has a comment of what it claims
-- and of what it does NOT.
--
-- Words.  An address is a NUMBER of `bits` bits (32 for IPv4, 128 for IPv6).  A SUBNET is a number
-- `net` and a PREFIX, a count of bits: its BLOCK is the numbers that begin with the first `prefix`
-- bits of `net`, so the numbers from `First` to `Last` (below), `2 ^ (bits - prefix)` of them (just
-- `net`, when the prefix is as long as the address or longer).  The first address of a block is the
-- NETWORK address, the last one the BROADCAST address of an IPv4 subnet.  A HOST address of an IPv4
-- subnet is one strictly between the two; of an IPv6 subnet one after the first (it has no
-- broadcast address).
--
-- Total correctness: each claim says that the function RETURNS (no panic, no overflow) when its
-- input is in the contract the claim states, and what its answer is.
--
-- Read before this file: the header of crates/net-addr-core/src/lib.rs, and the callers:
-- `Subnet` of crates/wire/src/addr.rs, `pick_ip` of crates/db/src/network_ext.rs, `choice` and
-- `free_subnet` of crates/runtime/src/network, `check_subnet_free` of crates/netkernel/src/bridge.rs.
--
-- Index.  What each claim is about, what is trusted and what is not claimed:
--
--   Claimed (each for every input in its contract):
--     TheBlockOfASubnet               `first` and `last` answer the first and the last number of the block
--     InBlockIsTheBlock               `in_block` answers true exactly for the numbers of the block
--     OverlapIsSharing                `overlaps` answers true exactly when some address is in both subnets
--     HostsAreStrictlyInsideTheBlock  `is_host_v4` and `is_host_v6` answer true exactly for the host addresses
--     TheSpanIsTheHosts               `span_v4` and `span_v6` answer exactly the host addresses of the range
--     ThePickIsFree                   `pick` answers an address of the span that is neither used nor excluded
--     ThePickFindsOneWheneverThereIsOne  `pick` answers nothing only when every address of the span is taken
--     ThePickTurnsRound               `pick` answers the first free address after the last one given, and
--                                     starts again from the first of the span only after the last one
--     TheIpamGivesAHost               the span of `span_v4` and `span_v6` and `pick` together give a host
--                                     address, never a used one and never the gateway, and find one
--                                     whenever there is one
--     ThePoolGivesTheFirstFreeSubnet  `pick_subnet` answers the first subnet of the pool that overlaps
--                                     none in use, among the first 2^16
--     TheSubnetsOfAPoolAreInIt        the subnets `pick_subnet` looks at are inside the pool
--
--   Trusted: Charon and Aeneas (../../pins) and the models of the standard library Aeneas itself
--   has (the integer operations and slices); no model is written by hand.
--
--   Not claimed: that a caller gives the right numbers (the shell, crates/wire, parses the text of
--   a subnet and widens the 32 bits of an address to the number); that the database's list of the
--   used addresses is complete (the unique index of the attachments is the second guard); that the
--   gateway is among the excluded (the engine puts it there: `choice`); the time `pick` takes (a
--   scan of the span with a scan of the used addresses at each step: the span is at most 2^32
--   addresses and the used ones are a few hundreds at most); that the host's routes are all read
--   (netlink's, in the shell).
--
-- Notation:
--   - `f x ⦃ r => P r ⦄` reads: the Rust function `f`, given `x`, returns (it does not panic) and
--     its answer `r` satisfies `P r`.  `x.val` is the number inside a machine integer.
--   - `∀ x, P` is "for every x, P"; `∃ x, P` is "there is an x such that P"; `∧` is "and", `∨` is
--     "or", `→` is "if ... then", `↔` is "exactly when", `¬` is "not", `x ∈ l` is "x is in the
--     list l".  `2 ^ k` is two to the power k, `a / b` the whole part of a divided by b, `a - b`
--     stops at 0.  `match r with | none => A | some c => B` says A when the function answers
--     nothing (`None`), B about `c` when it answers `Some c`.
import Extracted.Funs

open Aeneas Aeneas.Std Result velarx_net_addr_core

namespace NetAddrCore

/-- The first number of the block of the subnet `net/prefix` of `bits`-bit addresses: `net` with its
last `bits - prefix` bits cleared. -/
def First (bits net «prefix» : Nat) : Nat :=
  net / 2 ^ (bits - «prefix») * 2 ^ (bits - «prefix»)

/-- The last number of the block: the first, with the last `bits - prefix` bits set. -/
def Last (bits net «prefix» : Nat) : Nat :=
  First bits net «prefix» + 2 ^ (bits - «prefix») - 1

/-- `x` is in the block of the subnet `net/prefix`: from its first number to its last. -/
def InBlock (bits net «prefix» x : Nat) : Prop :=
  First bits net «prefix» ≤ x ∧ x ≤ Last bits net «prefix»

/-- The blocks of the subnets `a/a_prefix` and `b/b_prefix` have an address in common. -/
def Shares (bits a a_prefix b b_prefix : Nat) : Prop :=
  ∃ x, InBlock bits a a_prefix x ∧ InBlock bits b b_prefix x

/-- `x` is a host address of the IPv4 subnet `net/prefix`: neither its network address nor its
broadcast address. -/
def IsHost4 (net «prefix» x : Nat) : Prop :=
  First 32 net «prefix» < x ∧ x < Last 32 net «prefix»

/-- `x` is a host address of the IPv6 subnet `net/prefix`: not its network address (the
subnet-router anycast address); it has no broadcast address. -/
def IsHost6 (net «prefix» x : Nat) : Prop :=
  First 128 net «prefix» < x ∧ x ≤ Last 128 net «prefix»

/-- The number `x` is one of the numbers of the slice `l`. -/
def Listed (x : Nat) (l : Slice Std.U128) : Prop :=
  ∃ y ∈ l.val, y.val = x

/-- `x` is a number the IPAM may give: it is not among the addresses in use, nor among the excluded
ones (the gateway). -/
def Free (used excluded : Slice Std.U128) (x : Nat) : Prop :=
  ¬ Listed x used ∧ ¬ Listed x excluded

/-- Where the IPAM begins to look in the span `first..last` when `after` is the last address it
gave: at the address after it, when that is in the span; at the first address of the span when it is
not (nothing was given, or what was given is past the span, or is its last address). -/
def Start (first last : Nat) (after : Option Nat) : Nat :=
  match after with
  | none => first
  | some a => if first ≤ a ∧ a < last then a + 1 else first

/-- **`first` and `last` answer the first and the last number of the block** of the subnet
`net/prefix` of an address of `bits ≤ 128` bits.  Not claimed: that `net` has the host bits clear
(the first number is then `net` masked, and the claim is for every `net`); that `bits` is 32 or 128
(any address size up to 128 bits is covered, which the tests use). -/
def TheBlockOfASubnet : Prop :=
  ∀ (bits : Std.U8) (net : Std.U128) («prefix» : Std.U8), bits.val ≤ 128 →
    first bits net «prefix» ⦃ r => r.val = First bits.val net.val «prefix».val ⦄ ∧
    last bits net «prefix» ⦃ r => r.val = Last bits.val net.val «prefix».val ⦄

/-- **`in_block` answers true exactly for the numbers of the block** of the subnet. -/
def InBlockIsTheBlock : Prop :=
  ∀ (bits : Std.U8) (net : Std.U128) («prefix» : Std.U8) (ip : Std.U128), bits.val ≤ 128 →
    in_block bits net «prefix» ip ⦃ r =>
      r = true ↔ InBlock bits.val net.val «prefix».val ip.val ⦄

/-- **`overlaps` answers true exactly when some address is in both subnets**, for any two subnets
of `bits ≤ 128` bits, whatever their prefixes (a prefix over `bits` is the single address).  This
is the only check that a new network is not in the way of another one or of a route of the host.
Not claimed: that the subnets are the right ones (the parsing of their text is the shell's). -/
def OverlapIsSharing : Prop :=
  ∀ (bits : Std.U8) (a : Std.U128) (a_prefix : Std.U8) (b : Std.U128) (b_prefix : Std.U8),
    bits.val ≤ 128 →
    overlaps bits a a_prefix b b_prefix ⦃ r =>
      r = true ↔ Shares bits.val a.val a_prefix.val b.val b_prefix.val ⦄

/-- **`is_host_v4` and `is_host_v6` answer true exactly for the host addresses** of the subnet: an
IPv4 address strictly between the network and the broadcast address, an IPv6 address in the block
and not the network address.  Not claimed: that the gateway is not a host (it is the first host,
and the IPAM leaves it out: `TheIpamGivesAHost`). -/
def HostsAreStrictlyInsideTheBlock : Prop :=
  (∀ (net : Std.U128) («prefix» : Std.U8) (ip : Std.U128),
    is_host_v4 net «prefix» ip ⦃ r => r = true ↔ IsHost4 net.val «prefix».val ip.val ⦄) ∧
  (∀ (net : Std.U128) («prefix» : Std.U8) (ip : Std.U128),
    is_host_v6 net «prefix» ip ⦃ r => r = true ↔ IsHost6 net.val «prefix».val ip.val ⦄)

/-- **`span_v4` and `span_v6` answer exactly the addresses the IPAM may look at.**  For IPv4: the
host addresses of the subnet that are within `lo..hi` (the range of the network, when it has one),
between `s.1` and `s.2`; for a subnet with no host (a prefix of 31 or more) the span is empty.  For
IPv6: the host addresses, the first 2^20 of them (the scan of the IPAM stops there). -/
def TheSpanIsTheHosts : Prop :=
  (∀ (net : Std.U128) («prefix» : Std.U8) (lo hi : Std.U128),
    span_v4 net «prefix» lo hi ⦃ s => ∀ x,
      (s.1.val ≤ x ∧ x ≤ s.2.val) ↔
        (IsHost4 net.val «prefix».val x ∧ lo.val ≤ x ∧ x ≤ hi.val) ⦄) ∧
  (∀ (net : Std.U128) («prefix» : Std.U8),
    span_v6 net «prefix» ⦃ s => ∀ x,
      (s.1.val ≤ x ∧ x ≤ s.2.val) ↔
        (IsHost6 net.val «prefix».val x ∧ x ≤ First 128 net.val «prefix».val + 2 ^ 20) ⦄)

/-- **`pick` answers an address of the span `first..last` that is free**: not in the list of the used
addresses, not in the list of the excluded ones.  The span has at most 2^64 addresses (the spans
of the shell are at most 2^32: `TheSpanIsTheHosts`). -/
def ThePickIsFree : Prop :=
  ∀ (first last : Std.U128) (after : Option Std.U128) (used excluded : Slice Std.U128),
    last.val - first.val < 2 ^ 64 →
    pick first last after used excluded ⦃ r => ∀ c, r = some c →
      first.val ≤ c.val ∧ c.val ≤ last.val ∧ Free used excluded c.val ⦄

/-- **`pick` answers nothing only when no address of the span is free**: it finds an address
whenever there is one. -/
def ThePickFindsOneWheneverThereIsOne : Prop :=
  ∀ (first last : Std.U128) (after : Option Std.U128) (used excluded : Slice Std.U128),
    last.val - first.val < 2 ^ 64 →
    pick first last after used excluded ⦃ r => r = none →
      ∀ x, first.val ≤ x → x ≤ last.val → ¬ Free used excluded x ⦄

/-- **`pick` goes round**: the address it answers is the first free one from `Start`, the address
after the last one given, up to the end of the span; only when there is none there, the first free
one from the beginning of the span.  So an address that was given comes back only after every
other address of the span was looked at.  Not claimed: that `after` is the last address the
database gave (the shell reads it). -/
def ThePickTurnsRound : Prop :=
  ∀ (first last : Std.U128) (after : Option Std.U128) (used excluded : Slice Std.U128),
    last.val - first.val < 2 ^ 64 →
    pick first last after used excluded ⦃ r => ∀ c, r = some c →
      let start := Start first.val last.val (after.map (·.val))
      (start ≤ c.val → ∀ x, start ≤ x → x < c.val → ¬ Free used excluded x) ∧
      (c.val < start →
        (∀ x, start ≤ x → x ≤ last.val → ¬ Free used excluded x) ∧
        ∀ x, first.val ≤ x → x < c.val → ¬ Free used excluded x) ⦄

/-- **The IPAM gives a host address, and finds one whenever there is one.**  `span_v4` gives the
span of a subnet (and of the range of the network), `pick` looks in it: what it answers is a host
address of the subnet within the range, that is neither used nor excluded (so never the network,
the broadcast or the gateway address, when the gateway is excluded), and when it answers nothing
every host address of the range is used or excluded.  The same for IPv6, within its first 2^20
host addresses.  Not claimed: that the gateway is among `excluded`, and what the shell does with an
address it asked for itself (`requested` of the database is checked by `check_static_ip`). -/
def TheIpamGivesAHost : Prop :=
  (∀ (net : Std.U128) («prefix» : Std.U8) (lo hi : Std.U128) (after : Option Std.U128)
      (used excluded : Slice Std.U128),
    span_v4 net «prefix» lo hi ⦃ s => pick s.1 s.2 after used excluded ⦃ r =>
      (∀ c, r = some c → IsHost4 net.val «prefix».val c.val ∧ lo.val ≤ c.val ∧ c.val ≤ hi.val ∧
        Free used excluded c.val) ∧
      (r = none → ∀ x, IsHost4 net.val «prefix».val x → lo.val ≤ x → x ≤ hi.val →
        ¬ Free used excluded x) ⦄ ⦄) ∧
  (∀ (net : Std.U128) («prefix» : Std.U8) (after : Option Std.U128) (used excluded : Slice Std.U128),
    span_v6 net «prefix» ⦃ s => pick s.1 s.2 after used excluded ⦃ r =>
      (∀ c, r = some c → IsHost6 net.val «prefix».val c.val ∧ Free used excluded c.val) ∧
      (r = none → ∀ x, IsHost6 net.val «prefix».val x → x ≤ First 128 net.val «prefix».val + 2 ^ 20 →
        ¬ Free used excluded x) ⦄ ⦄)

/-- The first number of the subnet `i` of `size` bits of the pool `base/base_prefix` (IPv4): the
subnets of a pool are the blocks of `size` bits one after the other from the first number of the
pool. -/
def Candidate (base base_prefix size i : Nat) : Nat :=
  First 32 base base_prefix + i * 2 ^ (32 - size)

/-- How many subnets of the pool `pick_subnet` looks at, at most: all of them, up to 2^16. -/
def PoolLimit (base_prefix size : Nat) : Nat :=
  min (2 ^ (size - base_prefix)) (2 ^ 16)

/-- The subnet `a/size` overlaps none of the subnets `used` (their numbers and their prefixes). -/
def Clear (used : Slice (Std.U128 × Std.U8)) (a size : Nat) : Prop :=
  ∀ u ∈ used.val, ¬ Shares 32 a size u.1.val u.2.val

/-- **`pick_subnet` answers the first subnet of the pool that overlaps none in use**: for a pool
`base/base_prefix` and a size of subnet of `base_prefix` to 30 bits it answers nothing, or the
number of the subnet `i` of the pool (`Candidate`) such that it overlaps no subnet of `used` and
each subnet before it does (`i` is below `PoolLimit`).  A size outside `base_prefix..30` is nothing.
The pool is an IPv4 one: its number is below 2^32.
When it answers nothing, every subnet it looked at overlaps one in use.  Not claimed: what the
pools are (the configuration), that a size below 8 bits is no network (the shell refuses it before
the call). -/
def ThePoolGivesTheFirstFreeSubnet : Prop :=
  ∀ (base : Std.U128) (base_prefix size : Std.U8) (used : Slice (Std.U128 × Std.U8)),
    base.val < 2 ^ 32 →
    pick_subnet base base_prefix size used ⦃ r =>
      match r with
      | none => ¬ (base_prefix.val ≤ size.val ∧ size.val ≤ 30) ∨
          ∀ i, i < PoolLimit base_prefix.val size.val →
            ¬ Clear used (Candidate base.val base_prefix.val size.val i) size.val
      | some a => base_prefix.val ≤ size.val ∧ size.val ≤ 30 ∧
          ∃ i, i < PoolLimit base_prefix.val size.val ∧
            a.val = Candidate base.val base_prefix.val size.val i ∧
            Clear used a.val size.val ∧
            ∀ j, j < i → ¬ Clear used (Candidate base.val base_prefix.val size.val j) size.val ⦄

/-- **The subnets of a pool that `pick_subnet` looks at are inside the pool**: for a pool of
`base_prefix` bits and a size of subnet from `base_prefix` to 30 bits, every address of the subnet
`i` below `PoolLimit` is in the block of the pool.  So a subnet taken from the pool is a subnet of
it, and never reaches an address outside. -/
def TheSubnetsOfAPoolAreInIt : Prop :=
  ∀ (base base_prefix size i : Nat), base_prefix ≤ size → size ≤ 30 →
    i < PoolLimit base_prefix size → ∀ x, InBlock 32 (Candidate base base_prefix size i) size x →
      InBlock 32 base base_prefix x

end NetAddrCore
