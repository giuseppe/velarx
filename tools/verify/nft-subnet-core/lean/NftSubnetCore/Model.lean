-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: how nftables evaluates the expressions that the shell of crates/netkernel
-- (firewall.rs, `in_subnet`) builds from the answer of `subnet` (crates/nft-subnet-core) for
-- `ip daddr NET/LEN` (`ip saddr`, `ip6 ...`; `!=` when `ne`), and `inSubnet`, the rule those
-- expressions are meant to be, written as small Lean functions.  This is a model written by hand
-- (no Rust): that nft does what `run` says is assumed, and that `subnet` answers what `inSubnet`
-- says is proved (Loops.lean).
--
-- Why it is needed: a wrong mask byte or a wrong length drops or accepts the packets of another
-- subnet with no error.  The claims in Spec.lean are about the Rust `subnet`; they are stated with
-- the evaluation of nft below.
--
-- Read before this file: `subnet` in crates/nft-subnet-core/src/lib.rs and `in_subnet`,
-- `network_load` and `cmp` in crates/netkernel/src/firewall.rs.
--
-- Notation: `BitVec 8` is a byte; `a &&& b` is bit-wise "and"; `x <<< s`
-- shifts the bits of x s places to the left (a shift of 8 or more gives 0, as
-- `(0xffu16 << s) as u8` does); `x :: xs` is a list with first element x;
-- `xs.take n` is the first n elements; `match` chooses by the shape of a value.
namespace NftSubnetCore

/-- A byte. -/
abbrev Byte := BitVec 8

/-- A list of bytes: an address, a register, the data of a comparison. -/
abbrev Bytes := List Byte

/-- The expressions of a rule that `in_subnet` uses (`Expr::Payload`,
`Expr::Bitwise`, `Expr::Cmp` of the Rust; the register is always register 1). -/
inductive Expr where
  /-- `Expr::Payload`: load `n` bytes of the address into the register. -/
  | load (n : Nat)
  /-- `Expr::Bitwise`: `and` the register with `mask`. -/
  | bitwise (mask : Bytes)
  /-- `Expr::Cmp`: the rule goes on when the register equals `data`
  (when it differs, if `ne`). -/
  | cmp (ne : Bool) (data : Bytes)

/-- What nft does with the expressions `es` on a packet whose address (the one
at the offset of the load) is `addr`, the register being `reg`: `true` when
the rule goes on to its end, `false` when a `cmp` breaks it.  A load of `n`
bytes is the first `n` bytes of the address. -/
def run (addr : Bytes) : List Expr → Bytes → Bool
  | [], _ => true
  | .load n :: es, _ => run addr es (addr.take n)
  | .bitwise mask :: es, reg => run addr es (List.zipWith (· &&& ·) reg mask)
  | .cmp ne data :: es, reg => (decide (reg = data) != ne) && run addr es reg

/-- Whether the rule `es` accepts the packet with address `addr`. -/
def accepts (es : List Expr) (addr : Bytes) : Bool :=
  run addr es []

/-- What nft requires of a rule, as the model sees it (`w` is the length of an
address, `Fam::len`; `reg` the length of the register now): a load is of 1 to
`w` bytes (nft refuses a load of 0 bytes), and the mask of a `bitwise` and the
data of a `cmp` are as long as the register. -/
def sized (w : Nat) : List Expr → Nat → Bool
  | [], _ => true
  | .load n :: es, _ => (decide (0 < n) && decide (n ≤ w)) && sized w es n
  | .bitwise mask :: es, reg => (mask.length == reg) && sized w es reg
  | .cmp _ data :: es, reg => (data.length == reg) && sized w es reg

/-- The byte of the mask whose first `bits` bits are set:
`(0xffu16 << (8 - bits)) as u8`. -/
def maskByte (bits : Nat) : Byte :=
  0xff <<< (8 - bits)

/-- The mask of a `len` bit prefix over `n` bytes: byte `i` has
`min 8 (len.saturating_sub(i * 8))` bits set (a natural number subtraction
stops at 0, as `saturating_sub` does). -/
def prefixMask (len n : Nat) : Bytes :=
  (List.range n).map fun i => maskByte (min 8 (len - i * 8))

/-- `in_subnet f dst net len ne`: `w` is `f.len()`; the offset of the load is
not modelled (the address is what is loaded).  A `len` above the bits of the
net is first cut to them (`len.min(net.len() * 8)`), so it is the whole
address.  The whole bytes branch is taken for a `len` that is a multiple of 8
and not 0; `/0` goes through the bitwise branch, a mask of no bit. -/
def inSubnet (w : Nat) (net : Bytes) (len : Nat) (ne : Bool) : List Expr :=
  let len := min len (8 * net.length)
  if len ≠ 0 ∧ len % 8 = 0 then
    -- the whole bytes: load them and compare them
    [.load (len / 8), .cmp ne (net.take (len / 8))]
  else
    -- a prefix that ends inside a byte, or none: load the address, mask,
    -- compare
    [.load w, .bitwise (prefixMask len net.length),
      .cmp ne (List.zipWith (· &&& ·) net (prefixMask len net.length))]


/-- Bit `k` of an address, counting from the most significant bit of its
first byte. -/
def bit (l : Bytes) (k : Nat) : Bool :=
  (l.getD (k / 8) 0).getLsbD (7 - k % 8)

/-- The first `len` bits of `a` and of `b` are the same. -/
def SamePrefix (len : Nat) (a b : Bytes) : Prop :=
  ∀ k, k < len → bit a k = bit b k

end NftSubnetCore
