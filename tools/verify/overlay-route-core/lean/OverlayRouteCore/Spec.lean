-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of crates/overlay-route-core, the routes and the packet checks
-- of the p2p container overlay, in words and in statements, with no proof.  Lean checks the rest (the
-- proofs are in the other files of OverlayRouteCore/, and Theorems.lean ties each claim below to its
-- proof).
--
-- Why it is needed: containers of different nodes talk through a tunnel of IP packets.  Every node
-- CLAIMS one subnet (a /24 of the overlay range) for its containers, and the packets for a subnet go
-- to the one peer that claims it.  What keeps a container from sending as another container, and a
-- peer from sending as a container of a peer that is not its own, is the checks here: a packet is
-- sent on only when its source is the container's own address, and delivered only when the subnet of
-- its source is routed to the peer that sent it.  A subnet that two peers claim is routed to none of
-- them (a peer cannot take the subnet of a victim, only make it unreachable).  A mistake in a check
-- is a spoofing hole that a test with a few packets does not find; each claim below is the same rule
-- for EVERY packet and every table.
--
-- The names of the containers (DNS) lean on the same routes.  A peer announces the names of its
-- containers and their addresses; a name may answer with an address only where packets for it go to
-- the peer that announced it, or else a member could point a name at the container of another node
-- (or at any address at all: a peer announces the subnet it likes, and it counts only once the
-- router has judged it).  The shell
-- hands the names the list of the routes ([`routes`]) after every change, and settles which record
-- answers a name with [`settle`].  A proof is worth what its statement says, so each claim has a
-- comment of what it claims and of what it does NOT.
--
-- Words.  A PEER is a number the shell gives each peer id (the node itself has the number `node`).
-- A `Claim` is a peer and the subnet it claims (the number of the first address of the /24).  The
-- packets are bytes; `Byte b i` is the byte at the place `i` and `Word b i` the four bytes from `i`
-- as one number, first byte first (an IPv4 address is read so).  `RoutedTo claims node s p` says
-- that the packets for the subnet `s` go to `p`: it is the only peer that claims `s`, and it is not
-- the node.
--
-- Index.  What each claim is about (each is for every input, the functions return, nothing panics):
--   Routes
--     ASubnetIsRoutedToItsOnlyClaimant   `holder` answers `p` exactly when `RoutedTo`
--     TheRoutesAreTheClaimsNobodyContests
--                                        `routes`: exactly the claims that have a route
--     ASubnetIsAWholeTwentyFourInsideTheRange
--                                        the subnet a peer id gives is a /24 inside the range
--   Packets
--     AContainerSendsOnlyFromItsOwnAddress
--                                        `outbound`: sent on only from the container's address
--     APeerSendsOnlyFromItsOwnSubnet     `inbound`: delivered only from the sender's own subnet
--     ArpAnswersOnlyForTheNode           `arp_reply`: an answer only for the address of the node
--   The table of the claims
--     AChangeTouchesOnlyItsPeer          `claim` and `remove` change the entries of their peer only
--     APeerHasOneClaimAtMost             so a peer never has two claims
--     TheNodesOwnClaimNeverChanges       and the claim of the node itself never changes
--   The names
--     TheNameAnswersFromTheFirstRecordThatMay
--                                        `settle`: exactly the first record that may answer
--     ANameAnswersOnlyFromARecordThatAnswers
--                                        so never from a record whose address has no route to its peer
--     ANameIsNotTakenFromItsOwner        and never from another peer's record while its owner has one
--
-- Trusted: Charon and Aeneas (../../pins) and Lean; nothing else (the crate calls no function of the
-- standard library that has to be modelled by hand).
--
-- Not claimed:
--   - that the shell hands `settle` the records of one name in the order of the container id and then
--     the peer, and marks them right: `answers` when the address is in the subnet `routes` gives
--     that peer (`overlay_gossip.rs`, `decide`), `owners` when the peer owns the name; the walk of
--     the small world (src/walk.rs) and the fuzz target `p2p_overlay` run the functions, no proof;
--   - who owns a name: the first peer whose record answered, an owner that disconnects loses it, and
--     the order in which the peers announce is the network's; only that an owner is not displaced
--     while it still announces the name;
--   - that the hash gives every peer another subnet (two peers can get the same: the claims say what
--     happens then), and that the shell passes the hash of a peer id (SHA-256, outside the crate);
--   - that the shell numbers the peers one to one, hands the names the routes after each change
--     (and before it does, a peer has no name), and asks the claim of a peer only when its peer id
--     gives the subnet (`add_route` of the shell);
--   - what happens to a packet after the check: the kernel's routing on the veth, the MACs.
--
-- Notation (the logic symbols and `f x ⦃ r => P r ⦄` are in tools/verify/README.md), here the rest:
--   - `s : Slice Claim` is a Rust slice; `s.val` is the list inside it.  `l.filter p` keeps the
--     elements of `l` that satisfy `p`; `l ++ l'` is `l` and then `l'`; `l.Nodup` reads: no element
--     of `l` twice.
import Extracted.Funs

open Aeneas Aeneas.Std Result velarx_overlay_route_core

namespace OverlayRouteCore

noncomputable section

/-- The byte at the place `i` of `bytes`; a place past the end reads 0 (the claims below say where
the bytes exist). -/
def Byte (bytes : List Std.U8) (i : Nat) : Nat :=
  (bytes[i]?.map fun b => b.val).getD 0

/-- The four bytes from the place `i`, as one number, first byte first (an IPv4 address of a packet
is read so). -/
def Word (bytes : List Std.U8) (i : Nat) : Nat :=
  Byte bytes i * 2 ^ 24 + Byte bytes (i + 1) * 2 ^ 16 + Byte bytes (i + 2) * 2 ^ 8 +
    Byte bytes (i + 3)

/-- The peers that claim `subnet`, in the order of the claims. -/
def Claimants (claims : List Claim) (subnet : Nat) : List Std.U64 :=
  (claims.filter fun c => c.subnet.val = subnet).map fun c => c.peer

/-- The packets for `subnet` go to `peer`: it is the only peer that claims `subnet`, and it is not
the node itself. -/
def RoutedTo (claims : List Claim) (node : Std.U64) (subnet : Nat) (peer : Std.U64) : Prop :=
  Claimants claims subnet = [peer] ∧ peer ≠ node

/-- `holder` (the peer the packets for `subnet` go to) answers `p` exactly when `p` is the only peer
that claims `subnet` and is not the node itself; it answers nothing for a subnet no peer claims, a
subnet two peers claim, and the node's own. -/
def ASubnetIsRoutedToItsOnlyClaimant : Prop :=
  ∀ (claims : Slice Claim) (node : Std.U64) (subnet : Std.U32),
    holder claims node subnet ⦃ r => ∀ p, r = some p ↔ RoutedTo claims.val node subnet.val p ⦄

/-- The claims `routes` answers are exactly those in the table whose subnet is claimed by their peer
alone, and not by the node itself (`RoutedTo`): a claim whose subnet two peers claim has no route, nor
has one of the node, nor has a claim that is not in the table.  The names answer from these only. -/
def TheRoutesAreTheClaimsNobodyContests : Prop :=
  ∀ (claims : Slice Claim) (node : Std.U64),
    routes claims node ⦃ r => ∀ c, c ∈ r.val ↔
      (c ∈ claims.val ∧ RoutedTo claims.val node c.subnet.val c.peer) ⦄

/-- A frame of the container whose address is `own` is sent on to the address `d` exactly when it holds
a whole IPv4 header (14 bytes of Ethernet, 20 of IP), its source (the bytes 26 to 29) is `own`, and
its destination (30 to 33) is `d`, which is not the node itself. -/
def AContainerSendsOnlyFromItsOwnAddress : Prop :=
  ∀ (frame : Slice Std.U8) (own node : Std.U32),
    outbound frame own node ⦃ r => ∀ d, r = some d ↔
      (34 ≤ frame.length ∧ Word frame.val 26 = own.val ∧ d.val = Word frame.val 30 ∧
        d.val ≠ node.val) ⦄

/-- A packet that the peer `peer` sent is delivered to the address `d` exactly when it is IPv4 with a
whole header (at least 20 bytes, the first four bits of the first byte are 4), the subnet of its
source (the /24 of the bytes 12 to 15) is routed to `peer`, and its destination (16 to 19) is `d`.
So a peer sends as the containers of the subnet it holds alone, and as no others. -/
def APeerSendsOnlyFromItsOwnSubnet : Prop :=
  ∀ (claims : Slice Claim) (node peer : Std.U64) (packet : Slice Std.U8),
    inbound claims node peer packet ⦃ r => ∀ d, r = some d ↔
      (20 ≤ packet.length ∧ Byte packet.val 0 / 16 = 4 ∧
        RoutedTo claims.val node (Word packet.val 12 / 256 * 256) peer ∧
        d.val = Word packet.val 16) ⦄

/-- For a range of 8 to 16 bits whose low bits are 0 (`base`, as the network address of the range
has), `subnet_network` returns, whatever the hash (the first bytes of the digest of a peer id): the
first address of a /24 (its last byte is 0) inside the range (its first `bits` bits are those of
`base`).  It does not say that two peers do not get the same subnet: they do, with a chance, and
that is what the claims of the peers about the subnets are for. -/
def ASubnetIsAWholeTwentyFourInsideTheRange : Prop :=
  ∀ (base bits hash : Std.U32), 8 ≤ bits.val → bits.val ≤ 16 →
    base.val % 2 ^ (32 - bits.val) = 0 →
    subnet_network base bits hash ⦃ r =>
      r.val % 256 = 0 ∧ r.val / 2 ^ (32 - bits.val) = base.val / 2 ^ (32 - bits.val) ⦄

/-- The `n` bytes of `bytes` from the place `i`. -/
def Bytes (bytes : List Std.U8) (i n : Nat) : List Nat :=
  (List.range n).map fun k => Byte bytes (i + k)

/-- A frame of a container is answered with the 42 bytes `reply` exactly when it asks who has the
address `node` (it holds the 14 bytes of Ethernet and the 28 of ARP; the ARP packet is for Ethernet
(type 1), IPv4 (type 0x0800), addresses of 6 and 4 bytes (0x0604), and is a request (1); the address asked is
`node`, the bytes 38 to 41) and `reply` is: to the sender (the bytes 22 to 27 of the frame), from
`mac`, ARP (0x0806); then the ARP packet that says `node` is at `mac`, to the sender (its hardware
address and its address, the bytes 22 to 27 and 28 to 31). -/
def ArpAnswersOnlyForTheNode : Prop :=
  ∀ (frame : Slice Std.U8) (node : Std.U32) (mac : Array Std.U8 6#usize),
    arp_reply frame node mac ⦃ r => ∀ reply, r = some reply ↔
      (42 ≤ frame.length ∧
        Byte frame.val 14 * 256 + Byte frame.val 15 = 1 ∧
        Byte frame.val 16 * 256 + Byte frame.val 17 = 2048 ∧
        Byte frame.val 18 * 256 + Byte frame.val 19 = 1540 ∧
        Byte frame.val 20 * 256 + Byte frame.val 21 = 1 ∧
        Word frame.val 38 = node.val ∧
        reply.val.map (fun b => b.val) =
          Bytes frame.val 22 6 ++ mac.val.map (fun b => b.val) ++ [8, 6, 0, 1, 8, 0, 6, 4, 0, 2] ++
            mac.val.map (fun b => b.val) ++
            [node.val / 2 ^ 24 % 256, node.val / 2 ^ 16 % 256, node.val / 2 ^ 8 % 256,
              node.val % 256] ++
            Bytes frame.val 22 6 ++ Bytes frame.val 28 4) ⦄

/-- Some record of the name is the owner's (the shell marks the records of the peer the name belongs
to). -/
def HasOwner (records : List NameClaim) : Prop :=
  ∃ r ∈ records, r.owners = true

/-- The record at the place `i` may answer the name: its address has a route to its peer (`answers`),
and it is the owner's when the owner has a record at all. -/
def MayAnswer (records : List NameClaim) (i : Nat) : Prop :=
  ∃ r, records[i]? = some r ∧ r.answers = true ∧ (r.owners = true ∨ ¬ HasOwner records)

/-- `settle` answers the place `i` exactly when the record there may answer and no record before it
may: the first that may answer.  It answers nothing when none may.  So the owner of a name that is
not routed leaves the name unanswered, and no other peer takes its place. -/
def TheNameAnswersFromTheFirstRecordThatMay : Prop :=
  ∀ (records : Slice NameClaim),
    settle records ⦃ r => ∀ i : Std.Usize,
      r = some i ↔ (MayAnswer records.val i.val ∧ ∀ j, j < i.val → ¬ MayAnswer records.val j) ⦄

/-- A name answers only with a record whose address is in a subnet routed to the peer that announced
it: a peer cannot point a name at an address of another node, or at one that goes nowhere. -/
def ANameAnswersOnlyFromARecordThatAnswers : Prop :=
  ∀ (records : Slice NameClaim),
    settle records ⦃ r => ∀ i : Std.Usize, r = some i →
      ∃ c, records.val[i.val]? = some c ∧ c.answers = true ⦄

/-- When the owner of a name has a record, the name answers from the owner's record or from none: a
peer that announces the name later, or whose record has the smaller container id, does not take it
from its owner, whether the owner has a route or not. -/
def ANameIsNotTakenFromItsOwner : Prop :=
  ∀ (records : Slice NameClaim),
    settle records ⦃ r => HasOwner records.val → ∀ i : Std.Usize, r = some i →
      ∃ c, records.val[i.val]? = some c ∧ c.owners = true ⦄

/-- The claims that are not `peer`'s. -/
def WithoutPeer (claims : List Claim) (peer : Std.U64) : List Claim :=
  claims.filter fun c => decide (c.peer ≠ peer)

/-- A change of the claims touches the entries of the peer it is about and no other: `claim` gives
the claims without the peer's, then its new one at the end (nothing changes when the peer is the
node itself, which only the shell's start sets); `remove` gives them without the peer's.  Both return
for every claims, whatever else they hold (`claim` pushes one entry, so the table is smaller than
the address space: `claims.length < Usize.max`). -/
def AChangeTouchesOnlyItsPeer : Prop :=
  (∀ (claims : alloc.vec.Vec Claim) (node peer : Std.U64) (subnet : Std.U32),
    claims.length < Std.Usize.max →
    claim claims node peer subnet ⦃ r =>
      r.val = if peer = node then claims.val
        else WithoutPeer claims.val peer ++ [{ peer := peer, subnet := subnet }] ⦄) ∧
  (∀ (claims : alloc.vec.Vec Claim) (node peer : Std.U64),
    remove claims node peer ⦃ r =>
      r.val = if peer = node then claims.val else WithoutPeer claims.val peer ⦄)

/-- If no peer has two claims, none has after `claim` or `remove`. -/
def APeerHasOneClaimAtMost : Prop :=
  (∀ (claims : alloc.vec.Vec Claim) (node peer : Std.U64) (subnet : Std.U32),
    claims.length < Std.Usize.max → (claims.val.map fun c => c.peer).Nodup →
    claim claims node peer subnet ⦃ r => (r.val.map fun c => c.peer).Nodup ⦄) ∧
  (∀ (claims : alloc.vec.Vec Claim) (node peer : Std.U64),
    (claims.val.map fun c => c.peer).Nodup →
    remove claims node peer ⦃ r => (r.val.map fun c => c.peer).Nodup ⦄)

/-- The claim of the node itself (its entries) is the same after `claim` and after `remove`,
whoever they are about. -/
def TheNodesOwnClaimNeverChanges : Prop :=
  (∀ (claims : alloc.vec.Vec Claim) (node peer : Std.U64) (subnet : Std.U32),
    claims.length < Std.Usize.max →
    claim claims node peer subnet ⦃ r =>
      r.val.filter (fun c => decide (c.peer = node)) =
        claims.val.filter fun c => decide (c.peer = node) ⦄) ∧
  (∀ (claims : alloc.vec.Vec Claim) (node peer : Std.U64),
    remove claims node peer ⦃ r =>
      r.val.filter (fun c => decide (c.peer = node)) =
        claims.val.filter fun c => decide (c.peer = node) ⦄)

end

end OverlayRouteCore
