-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of crates/nft-subnet-core, what nftables compares for the
-- packets of a subnet, in words and in statements, with no proof.  This is the file a reviewer
-- reads; Lean checks the rest (Loops.lean shows what `subnet` answers, Reference.lean what the
-- rule it answers means, Claims.lean puts them together).
--
-- Why it is needed: `in_subnet` of crates/netkernel/src/firewall.rs turns `ip daddr NET/LEN` into
-- a load, maybe a mask, and a comparison, from the answer of `subnet`.  A wrong mask byte, a wrong
-- length or a register of another size accepts the traffic of a neighbour subnet (or drops that of
-- the own one) and nothing says so.  The claims say it cannot happen for EVERY net, EVERY length
-- and EVERY address.
--
-- Read before this file: `subnet` in crates/nft-subnet-core/src/lib.rs, `in_subnet` in
-- crates/netkernel/src/firewall.rs, and Model.lean (how nft evaluates a rule).
--
-- Index:  SubnetIsThePrefix, SizesAgree, TooLongIsTheWholeAddress
--
-- Trusted (not checked here):
--   - Charon and Aeneas (the versions in ../../pins) and the models Aeneas has of the library;
--   - nft does what `run` of Model.lean says of the three expressions, and requires what `sized`
--     says (a load of at least one byte, mask and data as long as the register); the kernel and
--     libnftnl are not modelled;
--   - `exprsOf` below is what `in_subnet` does with the answer of `subnet`: three lines of the
--     shell, read by a reviewer, not translated (the shell is not a core).
--
-- Assumed: `|net| = w`: the net is a whole address of its family (`subnet_of`: the 4 or 16 bytes
-- of an `Ipv4Addr` or `Ipv6Addr`, masked), and the packet address is as long (`w` = `Fam::len`).
--
-- Not claimed:
--   - that the host bits of `net` are zero (the match is of the first `len` bits whatever `net`
--     has after them: they are dropped);
--   - the offset of the load (`Fam::offset`); the chain, the hook, the rest of any rule;
--   - that a `len` reaches `in_subnet` only in range (`subnet_of` refuses a prefix longer than the
--     address; for IPv4 `parse_with` lets 0..=30 through);
--   - that `in_subnet` calls `subnet` with the family, the direction and `ne` it was given (the
--     offset and `ne` are copied by the shell).
--
-- Notation (the logic symbols and `f x ⦃ r => P r ⦄` are in tools/verify/README.md), here the rest:
--   - `xs.length` is the number of elements; `x.val` the number a machine integer holds.
import Extracted.Funs
import NftSubnetCore.Model
open Aeneas Aeneas.Std Result velarx_nft_subnet_core
namespace NftSubnetCore

/-- The addresses are shorter than the machine can count in bits: `8 * |net|` does not overflow.
Every address of a family (4 or 16 bytes) is. -/
def Short (l : List Std.U8) : Prop := 8 * l.length ≤ Std.Usize.max

/-- A byte of the Rust as the model sees it: the same 8 bits. -/
def toBytes (l : List Std.U8) : Bytes := l.map (·.bv)

/-- What `in_subnet` builds from the answer of `subnet`: the load of `n` bytes and the comparison
with `data`, or the load of the whole address of `w` bytes, the mask and the comparison with
`data`; `ne` is whether the comparison is `!=`. -/
def exprsOf (w : Nat) (ne : Bool) : Subnet → List Expr
  | .Bytes n data => [.load n.val, .cmp ne (toBytes data.val)]
  | .Masked mask data => [.load w, .bitwise (toBytes mask.val), .cmp ne (toBytes data.val)]

/-- **A subnet matches its prefix.**  `ip daddr NET/LEN` accepts the packet exactly when its address
starts with the same `len` bits as NET, and `ip daddr != NET/LEN` exactly when it does not: for
every `len` up to `8 * |net|` (so `len = 0`, which matches every address, the multiples of 8 and
`len = 8 * |net|` too).

NOT said: anything for a `len` above that (see `TooLongIsTheWholeAddress`), and that nft accepts the
rule (`SizesAgree`). -/
def SubnetIsThePrefix : Prop :=
  ∀ (w : Nat) (net : Slice Std.U8) (addr : List Std.U8) (len : Std.Usize) (ne : Bool),
    Short net.val → net.length = w → addr.length = w → len.val ≤ 8 * net.length →
    subnet net len ⦃ s =>
      (accepts (exprsOf w ne s) (toBytes addr) = true ↔
        (SamePrefix len.val (toBytes net.val) (toBytes addr) ↔ ne = false)) ⦄

/-- **The rule has the sizes nft requires.**  A load of 1 to `w` bytes, and a mask and data as long
as the register, hold for the rule of every `len`, `0` and the ones above the address included.

NOT said: anything for an address of no byte. -/
def SizesAgree : Prop :=
  ∀ (w : Nat) (net : Slice Std.U8) (len : Std.Usize) (ne : Bool),
    Short net.val → net.length = w → 0 < w →
    subnet net len ⦃ s => sized w (exprsOf w ne s) 0 = true ⦄

/-- **A prefix longer than the address is the whole address.**  A `len` above the bits of the net
gives the rule of `len = 8 * |net|`, so `SubnetIsThePrefix` tells what it matches.

NOT said: that such a `len` is wanted; the engine refuses it before (`subnet_of`), this says only
that `subnet` neither panics nor matches a shorter prefix on one. -/
def TooLongIsTheWholeAddress : Prop :=
  ∀ (net : Slice Std.U8) (len whole : Std.Usize), Short net.val →
    8 * net.length < len.val → whole.val = 8 * net.length →
    subnet net len ⦃ s => subnet net whole ⦃ s' => ∀ w ne, exprsOf w ne s = exprsOf w ne s' ⦄ ⦄

end NftSubnetCore
