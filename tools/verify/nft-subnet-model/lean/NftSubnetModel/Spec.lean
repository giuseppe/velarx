-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of the nft match of a subnet, in words
-- and in statements, with no proof.  This is the file a reviewer reads; Lean
-- checks the rest (Model.lean the functions, Claims.lean the proofs).
--
-- Why it is needed: `in_subnet` of crates/netkernel/src/firewall.rs turns
-- `ip daddr NET/LEN` into a load, maybe a mask, and a comparison.  A wrong mask
-- byte, a wrong length or a register of another size accepts the traffic of a
-- neighbour subnet (or drops that of the own one) and nothing says so.  The
-- claims say it cannot happen for EVERY net, EVERY length and EVERY address.
-- The model follows `in_subnet` line by line: the model is not the code, and
-- that they agree is the assumption.
--
-- Read before this file: Model.lean, and `in_subnet`.
--
-- Index:  SubnetIsThePrefix, SizesAgree, TooLongIsTheWholeAddress
--
-- Assumed:
--   - `|net| = w`: the net is a whole address of its family (`subnet_of`: the
--     4 or 16 bytes of an `Ipv4Addr` or `Ipv6Addr`, masked), and the packet
--     address is as long (`w` = `Fam::len`);
--   - nft does what `run` says of the three expressions, and requires what
--     `sized` says (a load of at least one byte, mask and data as long as the
--     register); the kernel and libnftnl are not modelled.
--
-- Not claimed: that the host bits of `net` are zero (the match is of the
-- first `len` bits whatever `net` has after them: they are dropped); the
-- offset of the load (`Fam::offset`); the chain, the hook, the rest of any
-- rule; that a `len` reaches `in_subnet` only in range (`subnet_of` refuses a
-- prefix longer than the address; for IPv4 `parse_with` lets 0..=30 through).
--
-- Notation (the logic symbols and `f x ⦃ r => P r ⦄` are in tools/verify/README.md), here the rest:
--   - `xs.length` is the number of elements; `l[i]!` is the element i of l.
import NftSubnetModel.Model

namespace NftSubnetModel

/-- Bit `k` of an address, counting from the most significant bit of its
first byte. -/
def bit (l : Bytes) (k : Nat) : Bool :=
  (l.getD (k / 8) 0).getLsbD (7 - k % 8)

/-- The first `len` bits of `a` and of `b` are the same. -/
def SamePrefix (len : Nat) (a b : Bytes) : Prop :=
  ∀ k, k < len → bit a k = bit b k

/-- `ip daddr NET/LEN` accepts the packet exactly when its address starts with
the same `len` bits as NET, and `ip daddr != NET/LEN` exactly when it does not:
for every `len` up to `8 * net.length` (so `len = 0`, which matches every
address, the multiples of 8 and `len = 8 * net.length` too).  NOT claimed:
anything for a `len` above that (see TooLongIsTheWholeAddress), and that nft
accepts the rule (SizesAgree). -/
def SubnetIsThePrefix : Prop :=
  ∀ (w : Nat) (net addr : Bytes) (len : Nat) (ne : Bool),
    net.length = w → addr.length = w → len ≤ 8 * net.length →
    (accepts (inSubnet w net len ne) addr = true ↔ (SamePrefix len net addr ↔ ne = false))

/-- What `sized` asks (a load of 1 to `w` bytes, mask and data as long as the
register) holds for the rule of every `len`, `0` and the ones above the
address included: in the bitwise branch the mask and the data are as long as
the loaded register.  NOT claimed: anything for an address of no byte. -/
def SizesAgree : Prop :=
  ∀ (w : Nat) (net : Bytes) (len : Nat) (ne : Bool),
    net.length = w → 0 < w → sized w (inSubnet w net len ne) 0 = true

/-- A `len` above the bits of the net gives the rule of the whole address: the
same rule as `len = 8 * net.length`, so SubnetIsThePrefix tells what it
matches.  NOT claimed: that such a `len` is wanted; the engine refuses it
before (`subnet_of`), this says only that `in_subnet` neither panics nor
matches a shorter prefix on one. -/
def TooLongIsTheWholeAddress : Prop :=
  ∀ (w : Nat) (net : Bytes) (len : Nat) (ne : Bool),
    8 * net.length < len → inSubnet w net len ne = inSubnet w net (8 * net.length) ne

end NftSubnetModel
