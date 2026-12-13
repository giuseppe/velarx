-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of crates/erofs-core: the layout arithmetic of the EROFS
-- image of a layer (crates/fuse/src/layer_erofs.rs), and the reader of such an image (read.rs),
-- which the FUSE file system serves it with.  Of the writer's arithmetic: how many blocks a size
-- takes, whether the data of an inode is inline or in blocks of its own, where each inode record
-- goes, how the entries of a directory are cut in blocks, how big the attributes of an inode are,
-- where the data begins and how big the image is.  Of the reader: it returns for every image,
-- whatever its bytes, and every place it answers lies inside the image.  The statements are in
-- words and in Lean, with no proof.  This file is what a reviewer reads; Lean checks the rest (the
-- proofs are in Claims.lean, which uses Sums.lean, Shapes.lean, Places.lean, Entries.lean and
-- Reading.lean).
--
-- Why it is needed: the sizes come from the table of contents of a layer nobody vouched for: the
-- length of a name, of an attribute and of its value, the number of entries of a directory, the
-- size of a file.  The writer must not panic or wrap on any of them, and the numbers it writes
-- into the image must be the ones it counted: an inode must lie inside its block, the data of
-- an inode must be as many blocks as its size needs, the blocks of one inode must not run into
-- the next.  The reader is given the bytes of a file of the store, which a store without
-- fs-verity does not hold to what the writer made: it must not panic on any of them, and no place
-- it answers may be outside the image, or the server would read what is not the layer's (or stop).
-- The unit tests of the crate check these on chosen numbers; each claim below is the
-- same rule for EVERY input.  A proof is worth what its statement says, so each claim has a
-- comment of what it claims and what it does NOT.
--
-- Total correctness: each claim says the function RETURNS (no panic, no overflow, no index
-- outside the slice, the loop ends) on every input of its type, and that its answer is as
-- stated.  No claim assumes anything of its input beyond the one it names.  The numbers 4096
-- (the block), 32 (a slot, the unit of the nid), 64 (the inode record), 12 (a directory entry
-- header and the header of the attributes) and 4 (an attribute header) are the constants of
-- lib.rs, written out.  Of read.rs: 1024 and 128 (where the superblock is and its size), 2^30 =
-- 1073741824 (the largest image), and the layouts 0 (in blocks), 2 (the last bytes after the
-- inode) and 4 (a stub).
--
-- Read before this file: lib.rs and read.rs of crates/erofs-core and, of crates/fuse,
-- `write_layer_image` in src/layer_erofs.rs, which calls the functions of lib.rs, and
-- src/erofs_tree.rs and src/erofs_read.rs, which call those of read.rs.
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
--   Claimed of the reader (read.rs), for EVERY image and every other argument (the function
--   returns, and):
--     SuperblockIsOneTheWriterMakes    `superblock`: answered only for an image of at most 1 GiB
--                                      with the magic, blocks of 4096 bytes, metadata from block 0
--     InodeLiesInTheImage              `inode`: an extended inode whose record, attributes and
--                                      tail are in the image
--     DataBlocksAreInTheImage          `data_blocks`: the blocks of an inode are in the image
--     DirBlockCountReturns             `dir_block_count`: no more blocks than the image has, and
--                                      the tail
--     DirBlockLiesInTheImage           `dir_block_at`: the block is in the image
--     EntryCountIsSmall                `entry_count`: between 1 and 5461 entries
--     EntryLiesInItsBlock              `entry`: the name is in the block, which is in the image
--     XattrLiesInItsArea               `xattr_at`: name and value are in the area, which is in
--                                      the image, and the next position is further
--     HeldLiesInTheImage               `held`: the content of a file is in the image
--     ClipStaysInTheSpan               `clip`: a part of a span is inside it
--     LinkTargetLiesInTheImage         `link_target`: the target of a link is in the image
--     FindReturns                      `find`: it returns (no panic, both loops end)
--
--   Trusted: Charon and Aeneas (../../pins) and the models of the standard library Aeneas itself
--   has (the integer operations and their overflow rule, the checked sums and product, slice
--   indexing); no model is written by hand.  The machine is any with 32 or 64 bit `usize`.
--
--   Not claimed of the reader:
--     - anything of the shell, crates/fuse/src/erofs_tree.rs and erofs_read.rs: that it asks these
--       functions with the image it then reads and uses the places they answer (it slices the
--       image with them), its loop over the blocks and entries of a directory and the offsets of a
--       listing, its loop over the attributes (each `next` is further, so it ends, but the loop is
--       the shell's), the names of the prefixes of attributes, the digest a stub names, the tree
--       of the layers, the numbering of the nodes, or that a directory does not hold itself;
--     - the mapping of the image in memory (a file truncated or changed while it is mapped), the
--       reads from the image file, and that two calls see the same bytes;
--     - that what is read is what the writer wrote: `find` finds a name, `entry` the entries, the
--       numbers of an inode are those of its record.  These are tested (the unit tests of
--       read.rs, and the reader of composefs-rs as a second opinion in crates/fuse), not proved;
--       in particular `FindReturns` says nothing of WHICH nid is answered;
--     - that an image the writer did not make is refused: only the few checks named in
--       `SuperblockIsOneTheWriterMakes` and `InodeLiesInTheImage` are claimed (shared attributes
--       are refused by the code; that is tested, not stated), and two spans may overlap: the name
--       of an entry may lie in the headers of its block, an attribute area over another inode.
--
--   Not claimed of the writer's arithmetic:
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
--     - what the writer did differently before: every sum of a size or an offset is a checked one,
--       and an overflow is `None`, which the writer reports as an error of the layer; it is never a
--       panic and never a wrapped number (the claims say when `None` is the answer, exactly).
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

/-- The `len` bytes at `off` that `s` names are all among the first `n` bytes: a slice of them
does not go past the end of an image of `n` bytes. -/
def LiesIn (s : read.Span) (n : Nat) : Prop := s.off.val + s.len.val ≤ n

/-- Every byte of `inner` is a byte of `outer`. -/
def Within (inner outer : read.Span) : Prop :=
  outer.off.val ≤ inner.off.val ∧ inner.off.val + inner.len.val ≤ outer.off.val + outer.len.val

/-- **`superblock` answers only for an image of the kind the writer makes.**  For every image it
returns.  When it answers, the image has at most 2^30 bytes and at least the 1152 up to the end of
the superblock, has the magic of EROFS (the bytes e2 e1 f5 e0) at 1024, blocks of 2^12 bytes
(the byte 12 at 1036), and the eight bytes at 1064 (where the inodes and the shared attributes
start) are 0.

Not said: that an image with all this is answered, or what `root` and `inos` are. -/
def SuperblockIsOneTheWriterMakes : Prop :=
  ∀ img : Slice Std.U8, read.superblock img ⦃ r => r ≠ none →
    1152 ≤ img.length ∧ img.length ≤ 1073741824 ∧
    img.val[1024]!.val = 0xe2 ∧ img.val[1025]!.val = 0xe1 ∧ img.val[1026]!.val = 0xf5 ∧
    img.val[1027]!.val = 0xe0 ∧ img.val[1036]!.val = 12 ∧
    (∀ k, 1064 ≤ k → k < 1072 → img.val[k]!.val = 0) ⦄

/-- **What `inode` answers lies in the image.**  For every image and every nid it returns.  When
it answers, the 64 bytes of the record at `nid * 32` are in the image, its first byte is odd (an
extended inode, not a compact one), the layout answered is the one of the record (bits 1 to 3 of
its first byte) and one of the three the writer makes, and both the attributes and the tail are in
the image.

Not said: that the other numbers of the answer are those of the record. -/
def InodeLiesInTheImage : Prop :=
  ∀ (img : Slice Std.U8) (nid : Std.U64), read.inode img nid ⦃ r => ∀ i, r = some i →
    nid.val * 32 + 64 ≤ img.length ∧ img.val[nid.val * 32]!.val % 2 = 1 ∧
    i.layout.val = img.val[nid.val * 32]!.val / 2 % 8 ∧
    (i.layout.val = 0 ∨ i.layout.val = 2 ∨ i.layout.val = 4) ∧
    LiesIn i.xattrs img.length ∧ LiesIn i.tail img.length ⦄

/-- **The blocks of an inode are in the image.**  For every inode, whatever its numbers, and every
size of an image `len`, `data_blocks` returns; the blocks from `first` to `past` (not included) are
in an order, and when there is one, the last ends inside the image. -/
def DataBlocksAreInTheImage : Prop :=
  ∀ (len : Std.Usize) (inode : read.Inode), read.data_blocks len inode ⦃ r =>
    ∀ first past, r = some (first, past) →
      first.val ≤ past.val ∧ (first.val < past.val → past.val * 4096 ≤ len.val) ⦄

/-- **The count of the blocks of a directory.**  For every inode and size, `dir_block_count`
returns, and it is at most the blocks of the image and one more (the tail), so the loop of a
listing over them is as long as the image at most. -/
def DirBlockCountReturns : Prop :=
  ∀ (len : Std.Usize) (inode : read.Inode), read.dir_block_count len inode ⦃ r =>
    ∀ n, r = some n → n.val ≤ len.val / 4096 + 1 ⦄

/-- **A block of a directory is in the image.**  For every inode, size and number of a block
(also past the last one), `dir_block_at` returns, and the span it answers lies in the image. -/
def DirBlockLiesInTheImage : Prop :=
  ∀ (len : Std.Usize) (inode : read.Inode) (b : Std.U64), read.dir_block_at len inode b ⦃ r =>
    ∀ s, r = some s → LiesIn s len.val ⦄

/-- **A block has few entries.**  For every image and span, `entry_count` returns; when it
answers, the span lies in the image and the count is from 1 to 5461 (the offset of a listing has
16 bits for the entry in its block, so it does not run into the block number). -/
def EntryCountIsSmall : Prop :=
  ∀ (img : Slice Std.U8) (block : read.Span), read.entry_count img block ⦃ r =>
    ∀ n, r = some n → LiesIn block img.length ∧ 0 < n.val ∧ n.val ≤ 5461 ⦄

/-- **The name of an entry is in its block.**  For every image, span, count and number of an
entry (whether or not the count is the one of the block), `entry` returns; when it answers, the
entry is one of the `count`, the block lies in the image and the name lies in the block (so in the
image). -/
def EntryLiesInItsBlock : Prop :=
  ∀ (img : Slice Std.U8) (block : read.Span) (count i : Std.Usize),
    read.entry img block count i ⦃ r => ∀ e, r = some e →
      i.val < count.val ∧ LiesIn block img.length ∧ Within e.«name» block ∧
      LiesIn e.«name» img.length ⦄

/-- **An attribute is in its area.**  For every image, area and position, `xattr_at` returns; when
it answers, the area lies in the image, the name and the value lie in the area, and the next
position is after this one and not past the area: asking again and again from `next` ends. -/
def XattrLiesInItsArea : Prop :=
  ∀ (img : Slice Std.U8) (area : read.Span) (pos : Std.Usize),
    read.xattr_at img area pos ⦃ r => ∀ x, r = some x →
      LiesIn area img.length ∧ Within x.«name» area ∧ Within x.value area ∧
      pos.val < x.next.val ∧ x.next.val ≤ area.len.val ⦄

/-- **The content of a held file is in the image.**  For every inode and size, `held` returns, and
the span it answers lies in the image. -/
def HeldLiesInTheImage : Prop :=
  ∀ (len : Std.Usize) (inode : read.Inode), read.held len inode ⦃ r =>
    ∀ s, r = some s → LiesIn s len.val ⦄

/-- **A part of a span stays in it.**  For every span, offset and length, `clip` returns a span of
at most `len` bytes inside the one given.  When the end of the span given is a `usize` (it is, for
a span that lies in an image), it begins `offset` bytes in (or at the end, if the offset is past
it) and has `len` bytes or what is left, whichever is less. -/
def ClipStaysInTheSpan : Prop :=
  ∀ (span : read.Span) (offset : Std.U64) (len : Std.Usize), read.clip span offset len ⦃ r =>
    Within r span ∧ r.len.val ≤ len.val ∧
    (span.off.val + span.len.val ≤ Std.Usize.max →
      r.off.val = span.off.val + min offset.val span.len.val ∧
      r.len.val = min len.val (span.len.val - min offset.val span.len.val)) ⦄

/-- **The target of a link is in the image.**  For every inode and size, `link_target` returns,
and the span it answers lies in the image. -/
def LinkTargetLiesInTheImage : Prop :=
  ∀ (len : Std.Usize) (inode : read.Inode), read.link_target len inode ⦃ r =>
    ∀ s, r = some s → LiesIn s len.val ⦄

/-- **A lookup returns.**  For every image, inode and name, `find` returns: no panic, and the
search over the blocks and the one over the entries of a block both end.

Not said: which nid it answers, or whether it finds the name that is there. -/
def FindReturns : Prop :=
  ∀ (img : Slice Std.U8) (inode : read.Inode) (wanted : Slice Std.U8),
    read.find img inode wanted ⦃ _ => True ⦄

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
