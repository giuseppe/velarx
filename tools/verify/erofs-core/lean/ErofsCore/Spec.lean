-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of crates/erofs-core, the layout arithmetic of the EROFS
-- image of a layer (crates/fuse/src/layer_erofs.rs): how many blocks a size takes, whether the
-- data of an inode is inline or in blocks of its own, where each inode record goes, how the
-- entries of a directory are cut in blocks, how big the attributes of an inode are, where the
-- data begins and how big the image is.  The statements are in words and in Lean, with no
-- proof.  This file is what a reviewer reads; Lean checks the rest (the proofs are in Claims.lean,
-- which uses Sums.lean, Shapes.lean, Places.lean and Entries.lean).
--
-- Why it is needed: the sizes come from the table of contents of a layer nobody vouched for: the
-- length of a name, of an attribute and of its value, the number of entries of a directory, the
-- size of a file.  The writer must not panic or wrap on any of them, and the numbers it writes
-- into the image must be the ones it counted: an inode must lie inside its block, the data of
-- an inode must be as many blocks as its size needs, the blocks of one inode must not run into
-- the next.  The unit tests of the crate check these on chosen numbers; each claim below is the
-- same rule for EVERY input.  A proof is worth what its statement says, so each claim has a
-- comment of what it claims and what it does NOT.
--
-- Total correctness: each claim says the function RETURNS (no panic, no overflow, no index
-- outside the slice, the loop ends) on every input of its type, and that its answer is as
-- stated.  No claim assumes anything of its input beyond the one it names.  The numbers 4096
-- (the block), 32 (a slot, the unit of the nid), 64 (the inode record), 12 (a directory entry
-- header and the header of the attributes) and 4 (an attribute header) are the constants of
-- lib.rs, written out.
--
-- Read before this file: lib.rs of crates/erofs-core and, of crates/fuse, `write_layer_image`
-- in src/layer_erofs.rs, which calls these functions.
--
-- Index.  What each claim is about, what is trusted and what is not claimed:
--
--   Claimed (each for every input; the function returns, and):
--     AlignUpIsTheLeastMultiple        `align_up`: the least multiple of the unit that is not
--                                      below the number, or nothing when there is none that is
--                                      a number (or the unit is 0)
--     BlocksOfIsTheCeiling             `blocks_of`: the size divided by 4096, rounded up
--     FitsInBlockIsTheSum              `fits_in_block`: 64 + attributes + tail is at most 4096
--     DirShapeCoversTheBytes           `dir_shape`: the size of a directory, and where its last
--                                      block goes: after the inode when it fits there
--     SymlinkShapeCoversTheBytes       `symlink_shape`: the same for a symbolic link
--     FileShapeCoversTheBytes          `file_shape`: the same for a file the image holds
--     PlaceIsTheFirstSlotWhereTheRecordFits  `place`: the first slot where the record does not
--                                      cross the end of a block, and its end
--     FirstDataBlockIsTheCeiling       `first_data_block`: the first block after the records
--     GiveBlocksIsASum                 `give_blocks`: the address and the end of the blocks of
--                                      an inode
--     ImageSizeIsTheBlocksTimes4096    `image_size`: at least one block, and the bytes
--     NidsAreSlots                     `nid_of`, `root_nid`: the nid points at the slot of the
--                                      inode
--     XattrEntryLenIsPadded            `xattr_entry_len`: the bytes of one attribute
--     XattrIcountCountsTheArea         `xattr_icount`: the count the inode states covers the area
--     DirBlockIsTheLongestRunThatFits  `dir_block`: the entries of a block, and its bytes
--
--   Trusted: Charon and Aeneas (../../pins) and the models of the standard library Aeneas itself
--   has (the integer operations and their overflow rule, the checked sums and product, slice
--   indexing); no model is written by hand.  The machine is any with 32 or 64 bit `usize`.
--
--   Not claimed:
--     - anything of the shell, crates/fuse/src/layer_erofs.rs: that it calls these functions with
--       the lengths of the real names, attributes and files, that it writes the bytes where the
--       numbers say, that the records of the inodes are the right ones, or the tree it builds;
--     - the bytes of the image, or that the kernel (or the reader of the monitor) reads it as
--       the layer: the numbers here are a layout, not a proof that the layout is a valid EROFS;
--     - that the blocks of two inodes do not overlap or that every offset the shell writes is
--       inside the image: each function here gives the numbers of one inode or one step, and
--       the shell adds them in a loop that is not translated (the claims say each step is a
--       checked sum of the one before);
--     - the cutting of the entries of a directory in the shell (the loop that asks for the next
--       block until the end: each block is at least one entry, so it ends, but that loop is the
--       shell's), the order of the entries, or that the names are the names of the layer;
--     - the choice of which files an image holds (crates/inline-core), the names of attributes
--       and their prefixes, or the digests;
--     - what the writer did differently before: every sum of a size or an offset is a checked
--       one, and an overflow is `None`, which the writer reports as an error of the layer; it is
--       never a panic and never a wrapped number (the claims say when `None` is the answer, exactly).
--
--   To check that a claim is not trivial: (a) it is about every input, so there is no hypothesis
--   to reach; (b) put in a bug the claim excludes, by hand in crates/erofs-core (let a record
--   cross a block, round a size down), and `tools/verify/run erofs-core` must fail; (c) take a
--   conjunct out of a conclusion, or make it stronger, and `run` must fail.
--
-- Notation (the logic symbols and `f x ⦃ r => P r ⦄` are in tools/verify/README.md), here the rest:
--   - `x.val` is the natural number a machine integer is; `Std.Usize.max` is the largest `usize`;
--     `lens.length` is the number of elements of a slice and `lens.val[j]!` its element `j`.
--   - `some x` and `none` are Rust's `Some(x)` and `None`; `s.inline`, `s.size` ... are the
--     fields of the structs of lib.rs; `(a + 4095) / 4096` is the whole quotient, so it is `a`
--     divided by 4096 and rounded up.
import Extracted.Funs

open Aeneas Aeneas.Std Result velarx_erofs_core

namespace ErofsCore

/-- The largest `u64`, plus one: a size that has reached it does not fit a `u64`. -/
def U64Limit : Nat := 2 ^ 64

/-- The bytes the entries of a block take in a directory, one by one: the 12 bytes of the header
of each and the bytes of its name (`lens` is the length of each name). -/
def entryBytes (lens : List Std.Usize) : Nat :=
  (lens.map (fun len => 12 + len.val)).sum

/-- **`align_up` is the least multiple.**  For a unit that is not 0 and a number `x`, the answer
is a multiple of the unit, not below `x` and less than a unit above it (so the least such
multiple); it is nothing exactly when no multiple of the unit that is not below `x` is a `usize`.
For the unit 0 the answer is nothing.

Not said: that a caller passes a unit of 32, 4096 or 4 (the callers of lib.rs do). -/
def AlignUpIsTheLeastMultiple : Prop :=
  ∀ (x unit : Std.Usize), align_up x unit ⦃ r =>
    (unit.val = 0 → r = none) ∧
    (∀ y, r = some y → 0 < unit.val ∧ x.val ≤ y.val ∧ y.val % unit.val = 0 ∧
      y.val < x.val + unit.val) ∧
    (0 < unit.val → (r = none ↔ ∀ y : Nat, x.val ≤ y → y % unit.val = 0 → Std.Usize.max < y)) ⦄

/-- **`blocks_of` is the ceiling.**  The number of blocks of `bytes` bytes is `bytes` divided by
4096 and rounded up, and it is nothing exactly when that is not a `usize` (on a machine with 32
bit `usize`, a file of 16 TiB). -/
def BlocksOfIsTheCeiling : Prop :=
  ∀ bytes : Std.U64, blocks_of bytes ⦃ r =>
    (∀ n, r = some n → n.val = (bytes.val + 4095) / 4096) ∧
    (r = none ↔ Std.Usize.max < (bytes.val + 4095) / 4096) ⦄

/-- **`fits_in_block` is the sum.**  Exactly when the 64 bytes of the inode, the attributes and the
tail are together at most one block. -/
def FitsInBlockIsTheSum : Prop :=
  ∀ xattrs tail : Std.Usize, fits_in_block xattrs tail ⦃ r =>
    (r = true ↔ 64 + xattrs.val + tail.val ≤ 4096) ⦄

/-- **A directory is its blocks, the last after the inode when it fits.**  For `count` blocks of
entries, the last of `last` bytes, and `xattrs` bytes of attributes: no block is refused, and a
size that does not fit a `u64` is.  The size is the full blocks and the last, the last is the
tail exactly when 64 + attributes + last is at most a block (then the blocks of its own are the
others), else all the blocks are of its own and there is no tail.  If the last block is not more
than a block, the tail and the blocks together hold the size.

Not said: that `last` is the number of bytes of the last block (the shell takes it from
`dir_block`, `DirBlockIsTheLongestRunThatFits`). -/
def DirShapeCoversTheBytes : Prop :=
  ∀ count last xattrs : Std.Usize, dir_shape count last xattrs ⦃ r =>
    (r = none ↔ count.val = 0 ∨ U64Limit ≤ (count.val - 1) * 4096 + last.val) ∧
    (∀ s, r = some s →
      s.size.val = (count.val - 1) * 4096 + last.val ∧
      (s.inline = true ↔ 64 + xattrs.val + last.val ≤ 4096) ∧
      (s.inline = true → s.tail = last ∧ s.blocks.val = count.val - 1) ∧
      (s.inline = false → s.tail.val = 0 ∧ s.blocks = count) ∧
      (last.val ≤ 4096 → s.size.val ≤ s.tail.val + s.blocks.val * 4096)) ⦄

/-- **A symbolic link is inline when it fits, else one block.**  A target of more than a block is
refused.  Otherwise the size is its length; it is the tail exactly when 64 + attributes + length
is at most a block (and then there are no blocks of its own), else there is no tail and one
block.  The tail and the blocks together hold the size. -/
def SymlinkShapeCoversTheBytes : Prop :=
  ∀ len xattrs : Std.Usize, symlink_shape len xattrs ⦃ r =>
    (r = none ↔ 4096 < len.val) ∧
    (∀ s, r = some s →
      s.size.val = len.val ∧
      (s.inline = true ↔ 64 + xattrs.val + len.val ≤ 4096) ∧
      (s.inline = true → s.tail = len ∧ s.blocks.val = 0) ∧
      (s.inline = false → s.tail.val = 0 ∧ s.blocks.val = 1) ∧
      s.size.val ≤ s.tail.val + s.blocks.val * 4096) ⦄

/-- **A file the image holds is inline when it fits, else as many blocks as it needs.**  The size
stated is the size of the file; the file is the tail exactly when 64 + attributes + size is at
most a block (and then there are no blocks of its own), else there is no tail and the blocks are
the size divided by 4096 and rounded up, so the fewest that hold it.  Nothing only when that is
not a `usize`.  The tail and the blocks together hold the size. -/
def FileShapeCoversTheBytes : Prop :=
  ∀ (size : Std.U64) (xattrs : Std.Usize), file_shape size xattrs ⦃ r =>
    (r = none ↔ (4096 < 64 + xattrs.val + size.val ∧ Std.Usize.max < (size.val + 4095) / 4096)) ∧
    (∀ s, r = some s →
      s.size = size ∧
      (s.inline = true ↔ 64 + xattrs.val + size.val ≤ 4096) ∧
      (s.inline = true → s.tail.val = size.val ∧ s.blocks.val = 0) ∧
      (s.inline = false → s.tail.val = 0 ∧ s.blocks.val = (size.val + 4095) / 4096) ∧
      s.size.val ≤ s.tail.val + s.blocks.val * 4096) ⦄

/-- **A record goes at the first slot where it does not cross a block.**  A record of `record`
bytes after the one that ends at `cursor` goes at an `offset` that is a multiple of 32 and not
below `cursor`; the record ends at `offset + record`; if the record can be in one block (at most
4096 bytes) it does not cross the end of a block; and no slot between `cursor` and `offset` was
good for it (it would have crossed).  The answer is nothing exactly when there is no good slot
whose end is a `usize`.

Not said: that the records of the inodes do not overlap (each is placed after the end of the
one before it, which is the shell's loop), or that `cursor` is an offset of the image. -/
def PlaceIsTheFirstSlotWhereTheRecordFits : Prop :=
  ∀ cursor record : Std.Usize, place cursor record ⦃ r =>
    (∀ spot, r = some spot →
      cursor.val ≤ spot.offset.val ∧ spot.offset.val % 32 = 0 ∧
      spot.«end».val = spot.offset.val + record.val ∧
      (record.val ≤ 4096 → spot.offset.val % 4096 + record.val ≤ 4096) ∧
      (∀ o, cursor.val ≤ o → o < spot.offset.val → o % 32 = 0 →
        record.val ≤ 4096 ∧ 4096 < o % 4096 + record.val)) ∧
    (r = none ↔ ∀ o : Nat, cursor.val ≤ o → o % 32 = 0 →
      (record.val ≤ 4096 → o % 4096 + record.val ≤ 4096) → Std.Usize.max < o + record.val) ⦄

/-- **The data begins at the first whole block after the records.**  The block is the one the
records, which end at `cursor`, do not reach into: the least number of blocks whose bytes are at
least `cursor`. -/
def FirstDataBlockIsTheCeiling : Prop :=
  ∀ cursor : Std.Usize, first_data_block cursor ⦃ r =>
    cursor.val ≤ r.val * 4096 ∧ r.val * 4096 < cursor.val + 4096 ⦄

/-- **The blocks of an inode are given in a row.**  For `blocks` blocks from `block`: with none,
the address is 0 and the next block is `block`; with some, the address is `block`, which must fit
the 32 bits of an inode, the next block is `block + blocks`, and it is a `usize`; the answer is
nothing exactly when one of the two does not hold. -/
def GiveBlocksIsASum : Prop :=
  ∀ block blocks : Std.Usize, give_blocks block blocks ⦃ r =>
    (blocks.val = 0 → ∃ run, r = some run ∧ run.blkaddr.val = 0 ∧ run.next = block) ∧
    (0 < blocks.val →
      (∀ run, r = some run → run.blkaddr.val = block.val ∧ run.next.val = block.val + blocks.val) ∧
      (r = none ↔ 4294967295 < block.val ∨ Std.Usize.max < block.val + blocks.val)) ⦄

/-- **An image has a block at least.**  For an image whose blocks end at block `end`, the number
of blocks is `end`, or 1 if it is 0 (the superblock is in the first), and the bytes are the blocks
times 4096; the answer is nothing exactly when the blocks do not fit the 32 bits of the
superblock or the bytes do not fit a `usize`. -/
def ImageSizeIsTheBlocksTimes4096 : Prop :=
  ∀ e : Std.Usize, image_size e ⦃ r =>
    (∀ size, r = some size →
      size.blocks.val = max e.val 1 ∧ size.bytes.val = size.blocks.val * 4096) ∧
    (r = none ↔ 4294967295 < max e.val 1 ∨ Std.Usize.max < max e.val 1 * 4096) ⦄

/-- **A nid is the slot of the inode.**  `nid_of` is the offset divided by 32, so for an offset
that is a multiple of 32 (every offset `place` gives) the nid times 32 is the offset; `root_nid`
is the same number when it fits the 16 bits of the superblock, and nothing when it does not. -/
def NidsAreSlots : Prop :=
  (∀ offset : Std.Usize, nid_of offset ⦃ r =>
    r.val = offset.val / 32 ∧ (offset.val % 32 = 0 → r.val * 32 = offset.val) ⦄) ∧
  (∀ offset : Std.Usize, root_nid offset ⦃ r =>
    (∀ n, r = some n → n.val = offset.val / 32) ∧ (r = none ↔ 65535 < offset.val / 32) ⦄)

/-- **An attribute takes its header, its name and its value, padded to 4.**  The name after the
prefix is at most 255 bytes and the value at most 65535 (the bytes the record keeps their
lengths in), else the attribute is refused.  Otherwise the answer is a multiple of 4, not below
4 + the name + the value and less than 4 more, so the least such: the bytes the shell reserves,
and then writes the attribute into. -/
def XattrEntryLenIsPadded : Prop :=
  ∀ name_len value_len : Std.Usize, xattr_entry_len name_len value_len ⦃ r =>
    (r = none ↔ 255 < name_len.val ∨ 65535 < value_len.val) ∧
    (∀ len, r = some len → len.val % 4 = 0 ∧ 4 + name_len.val + value_len.val ≤ len.val ∧
      len.val < 4 + name_len.val + value_len.val + 4) ⦄

/-- **The count covers the area.**  The area of attributes is 12 bytes of header and the
attributes, each a multiple of 4; the count an inode states is 1 for the header and 1 for each 4
bytes after it, so that 12 + 4 × (count - 1) is the area.  The answer is nothing exactly when the
area is under its header or the count does not fit the 16 bits of the inode.

Not said: that the area is a multiple of 4 (the lengths of `xattr_entry_len` are); for another
the count is rounded down. -/
def XattrIcountCountsTheArea : Prop :=
  ∀ area : Std.Usize, xattr_icount area ⦃ r =>
    (∀ count, r = some count → 1 ≤ count.val ∧ 12 + 4 * (count.val - 1) ≤ area.val ∧
      (area.val % 4 = 0 → 12 + 4 * (count.val - 1) = area.val)) ∧
    (r = none ↔ area.val < 12 ∨ 65535 < (area.val - 12) / 4 + 1) ⦄

/-- **A block of entries is the longest run that fits.**  For any list of name lengths and a
position `from` in it (or its end), `dir_block` returns.  Otherwise the block is the entries from
`from` to `end`, not past the list; it is not empty when there is an entry left, so that asking for
the next block from `end` goes on; its `bytes` are the headers and names of exactly these entries,
and are at most 4096, so each name offset in the block is a `u16`; and it is the longest run: the
entry after it, if there is one, would not have fitted.  The names it looks at are those of the
block and the one after it (the one that did not fit), and each is at most 255 bytes, the longest
a name of an entry is.  The answer is nothing only when a name it looks at is longer, and never
when all the names of the list are at most 255.

Not said: how the shell strings the blocks of a directory together (it asks again from `end`,
until the list is used up), or that the names are sorted. -/
def DirBlockIsTheLongestRunThatFits : Prop :=
  ∀ (lens : Slice Std.Usize) («from» : Std.Usize), «from».val ≤ lens.length →
    dir_block lens «from» ⦃ r =>
    (r = none → ∃ j, «from».val ≤ j ∧ j < lens.length ∧ 255 < lens.val[j]!.val) ∧
    ((∀ j, «from».val ≤ j → j < lens.length → lens.val[j]!.val ≤ 255) → r ≠ none) ∧
    (∀ b, r = some b →
      «from».val ≤ b.«end».val ∧ b.«end».val ≤ lens.length ∧
      («from».val < lens.length → «from».val < b.«end».val) ∧
      b.bytes.val = entryBytes ((lens.val.drop «from».val).take (b.«end».val - «from».val)) ∧
      b.bytes.val ≤ 4096 ∧
      (∀ j, «from».val ≤ j → j < b.«end».val → lens.val[j]!.val ≤ 255) ∧
      (b.«end».val < lens.length →
        lens.val[b.«end».val]!.val ≤ 255 ∧ 4096 < b.bytes.val + 12 + lens.val[b.«end».val]!.val)) ⦄

end ErofsCore
