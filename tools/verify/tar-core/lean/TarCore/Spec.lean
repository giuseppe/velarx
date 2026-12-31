-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of crates/tar-core, the decisions of the streaming tar
-- reader (crates/tarsplit/src/tar.rs): which type of entry a header is, how many bytes of data
-- follow it, which source each field is read from, where the fields of the block lie, the limits
-- on names and on extension headers, and the sums that count what is read and what is left.  The
-- statements are in words and in Lean, with no proof.  This file is what a reviewer reads; Lean
-- checks the rest (the proofs are in Flags.lean, Sizes.lean, Magics.lean, Names.lean and
-- Confine.lean).
--
-- Why it is needed: the archive comes from an image nobody vouched for.  Its headers say what
-- an entry is and how big, and the reader believes only what these functions let through: that a
-- type it does not know is refused and not guessed; that a directory, a link or a device never
-- has data (a header-only entry whose size field says 1 GiB must not swallow the headers after
-- it); that an extension header is refused by its declared size before one byte is read for it;
-- that the number of them in a row is bounded; that a path is short, shallow and free of NUL.
-- The unit tests of the crate check these on chosen cases (every one of the 256 type flags, every
-- path of up to 8 bytes of `/`, `.` and `a`); each claim below is the same rule for EVERY input.
-- A proof is worth what its statement says, so each claim has a comment of what it claims and
-- what it does NOT.
--
-- Total correctness: each claim says the function RETURNS (no panic, no overflow, no index outside
-- a block or a path, every loop ends) on every input of its type, and that its answer is as
-- stated.  No claim assumes anything of its input beyond the one it names.  The block of a header
-- is any 512 bytes.
--
-- Read before this file: lib.rs of crates/tar-core and, of crates/tarsplit, `next_entry` and
-- `read_extension` in src/tar.rs, which call these functions.
--
-- Index.  What each claim is about, what is trusted and what is not claimed:
--
--   Claimed (each for every input; the function returns, and):
--     ClassifyReadsTheTable            `classify`: each type flag is the entry type, or the
--                                      extension type, the table of lib.rs says
--     ClassifyAcceptsExactlyTheListedFlags  `classify` accepts exactly the 13 flags of the table
--                                      (so `S` sparse and every other flag are refused)
--     SettleKindTurnsOnlyOldStyleNamesIntoDirectories  `settle_kind`: a directory only from an
--                                      old-style regular file (flag NUL) whose name ends in `/`
--     OnlyARegularFileHasData          `entry_size`: size 0 for every type but a regular file,
--                                      whatever the size field and the PAX size say; for a
--                                      regular file the PAX size if there is one, else the field
--     AnOldStyleDirectoryHasNoData     the two above together: an old-style name ending in `/`
--                                      has no data, whatever the size field says
--     SourceIsGnuThenPaxThenHeader     `source`: the GNU record wins over PAX, which wins over the
--                                      field of the header
--     ExtensionSizeCapAndPadding       `extension_padding`: a size above 1 MiB is refused, else
--                                      data and padding are exactly a whole number of blocks, the
--                                      fewest that hold it, and still within 1 MiB
--     ExtensionsAreBounded             `may_extend`: the 17th extension header of an entry is
--                                      refused
--     StepIsTheSmallerOfTheTwo         `step`: the bytes asked for are the smaller of what is
--                                      left and the room, and not 0 when both are not 0
--     ConsumeSubtractsWithoutUnderflow  `consume`: what is left is `left - got`, cut at 0
--     ModeBitsAreTheLow12Bits          `mode_bits`
--     IdsFitOrAreRefused               `fits_u32`: the number if it fits 32 bits, else nothing
--     MtimeIsTheNumberOrZero           `mtime_secs`: the number if it is an `i64`, else 0
--     MagicsAreTheBytesAtTheirPlaces   `is_posix`, `is_v7`: the magic bytes of the block
--     PrefixFieldIsWhereTheMagicSays   `prefix_field`: none unless POSIX; 345..476 for a star
--                                      header, else 345..500
--     DevicesOnlyOfDeviceTypesWithAFullHeader  `has_devices`
--     DepthIsTheNumberOfComponents     `depth`: the pieces between `/` that are not empty and not
--                                      `.`, and never more than the bytes
--     TooDeepIsDepthAboveTheLimit      `too_deep`
--     CheckNamesAcceptsExactlyTheGoodNames  `check_names`: accepted exactly when path and link
--                                      are at most 4096 bytes, the path has at most 512
--                                      components and no NUL; which refusal is given
--     ConfineNeverLeavesTheRoot  `confine`: what it keeps of a name has no `..`
--
--   Trusted: Charon and Aeneas (../../pins) and the models of the standard library Aeneas itself
--   has (the integer operations and their overflow rule, slice and array indexing,
--   `slice::is_empty`); no model is written by hand.
--
--   Not claimed:
--     - anything of the shell, crates/tarsplit/src/tar.rs: that it calls these functions in this
--       order, reads the stream, counts the extension headers it passes to `may_extend`, loops
--       over the data it is told to skip, builds the `Header` and gives the sink the data;
--     - the number fields themselves, the checksum and the PAX records (crates/tarsplit-header,
--       tools/verify/tarsplit-header);
--     - that the size of an entry, or the padding of its data, adds up without overflow in the
--       shell (the padding of the data of an entry is `padding` of tarsplit-header); here `step`
--       and `consume` are the arithmetic of the loop, not the loop;
--     - that a name is valid UTF-8 (the shell checks it), that the link target has no NUL (only
--       its length is checked here), or that a path does not leave the directory it is
--       unpacked in (the unpacker's business);
--     - which refusal is given when a name is both too long and too deep (the order is the code's;
--       `CheckNamesAcceptsExactlyTheGoodNames` says the order, but a reviewer should not rely on
--       it);
--     - that a header with a good checksum is a real tar header; only the type flag, the magic and
--       the numbers are looked at;
--     - what the reader this crate replaced did differently: an extension header over the limit
--       (the 17th of `MAX_EXTENSION_HEADERS` in a row, whatever their kinds) is refused as soon as
--       its header is read, before its data is read or skipped; before, its data was read first and
--       the same error came after.  That the count is of all four kinds (`x`, `g`, `L`, `K`) is in
--       the shell, tested there (`test_every_kind_of_extension_header_counts`), not proved.
--
--   To check that a claim is not trivial: (a) it is about every input, so there is no hypothesis to
--   reach; (b) put in a bug the claim excludes, by hand in crates/tar-core (accept the flag `S`,
--   give a directory the size field), and `tools/verify/run tar-core` must fail; (c) take a
--   conjunct out of a conclusion, or make it stronger, and `run` must fail.
--
-- Notation (the logic symbols and `f x ⦃ r => P r ⦄` are in tools/verify/README.md), here the rest:
--   - `core.result.Result.Ok x` / `core.result.Result.Err why` are Rust's `Ok(x)` / `Err(why)`.
--   - `n#u8`, `n#u64` are the numbers `n` as a byte, as a 64-bit number; `x.val` is the natural
--     number a machine integer is; `block.val` is the list of the 512 bytes of a block;
--     `path.val` the list of the bytes of a slice; `l[i]?` the element `i` of a list, if any.
--   - `l.getLast? = some b` says the list `l` ends with the byte `b`.
import Extracted.Funs

open Aeneas Aeneas.Std Result velarx_tar_core

namespace TarCore

/-- The POSIX magic of a header: the bytes `ustar` and a NUL at 257 to 262. -/
def PosixMagic (block : Array Std.U8 512#usize) : Prop :=
  block.val[257]? = some 117#u8 ∧ block.val[258]? = some 115#u8 ∧ block.val[259]? = some 116#u8 ∧
  block.val[260]? = some 97#u8 ∧ block.val[261]? = some 114#u8 ∧ block.val[262]? = some 0#u8

/-- The GNU magic of a header: the bytes `ustar`, two spaces and a NUL at 257 to 264. -/
def GnuMagic (block : Array Std.U8 512#usize) : Prop :=
  block.val[257]? = some 117#u8 ∧ block.val[258]? = some 115#u8 ∧ block.val[259]? = some 116#u8 ∧
  block.val[260]? = some 97#u8 ∧ block.val[261]? = some 114#u8 ∧ block.val[262]? = some 32#u8 ∧
  block.val[263]? = some 32#u8 ∧ block.val[264]? = some 0#u8

/-- The star magic of a header: the bytes `tar` and a NUL at 508 to 511. -/
def StarMagic (block : Array Std.U8 512#usize) : Prop :=
  block.val[508]? = some 116#u8 ∧ block.val[509]? = some 97#u8 ∧ block.val[510]? = some 114#u8 ∧
  block.val[511]? = some 0#u8

/-- Whether the piece of a path read so far (the bytes since the last `/`) counts as a component:
1 if it is not empty and not exactly `.`, else 0. -/
def pieceCount (piece : List Std.U8) : Nat :=
  if piece = [] ∨ piece = [46#u8] then 0 else 1

/-- The number of components of a path, counted piece by piece: `piece` is what has been read since
the last `/`, and the list is what is left to read.  A `/` ends the piece (it counts if it is a
component) and starts another; the end of the path ends the last one.  So `a//b/./c/` has the
components `a`, `b`, `c` and `a/../b` has three. -/
def componentsFrom (piece : List Std.U8) : List Std.U8 → Nat
  | [] => pieceCount piece
  | b :: rest =>
      if b = 47#u8 then pieceCount piece + componentsFrom [] rest
      else componentsFrom (piece ++ [b]) rest

/-- The number of components of a path (`componentsFrom` with nothing read yet). -/
def components (path : List Std.U8) : Nat :=
  componentsFrom [] path

/-- **`classify` reads the table.**  The type flag `x` is a PAX header, `g` a global PAX header,
`L` and `K` the GNU long name and link target, NUL, `0` and `7` a regular file, `1` a hard link,
`2` a symbolic link, `3` a character device, `4` a block device, `5` a directory, `6` a named pipe;
`S` is refused as sparse, and every other flag is refused as unsupported, with the flag.

Not said: that a header with such a flag is well made. -/
def ClassifyReadsTheTable : Prop :=
  classify 120#u8 = ok (core.result.Result.Ok Class.Pax) ∧
  classify 103#u8 = ok (core.result.Result.Ok Class.Global) ∧
  classify 76#u8 = ok (core.result.Result.Ok Class.GnuName) ∧
  classify 75#u8 = ok (core.result.Result.Ok Class.GnuLink) ∧
  classify 0#u8 = ok (core.result.Result.Ok (Class.Entry Kind.Regular)) ∧
  classify 48#u8 = ok (core.result.Result.Ok (Class.Entry Kind.Regular)) ∧
  classify 55#u8 = ok (core.result.Result.Ok (Class.Entry Kind.Regular)) ∧
  classify 49#u8 = ok (core.result.Result.Ok (Class.Entry Kind.Hardlink)) ∧
  classify 50#u8 = ok (core.result.Result.Ok (Class.Entry Kind.Symlink)) ∧
  classify 51#u8 = ok (core.result.Result.Ok (Class.Entry Kind.Char)) ∧
  classify 52#u8 = ok (core.result.Result.Ok (Class.Entry Kind.Block)) ∧
  classify 53#u8 = ok (core.result.Result.Ok (Class.Entry Kind.Directory)) ∧
  classify 54#u8 = ok (core.result.Result.Ok (Class.Entry Kind.Fifo)) ∧
  classify 83#u8 = ok (core.result.Result.Err Refusal.Sparse)

/-- **`classify` accepts exactly the listed flags.**  For every flag, `classify` returns, and
accepts it exactly when it is one of the 13 flags of `ClassifyReadsTheTable`; a flag that is
not one of them is refused (as sparse for `S`, else as unsupported, naming the flag).

Not said: which type a listed flag gives (the claim above says it). -/
def ClassifyAcceptsExactlyTheListedFlags : Prop :=
  ∀ flag : Std.U8, classify flag ⦃ r =>
    ((∃ c, r = core.result.Result.Ok c) ↔
      flag ∈ [0#u8, 48#u8, 49#u8, 50#u8, 51#u8, 52#u8, 53#u8, 54#u8, 55#u8, 75#u8, 76#u8, 103#u8,
        120#u8]) ∧
    (flag ∉ [0#u8, 48#u8, 49#u8, 50#u8, 51#u8, 52#u8, 53#u8, 54#u8, 55#u8, 75#u8, 76#u8, 103#u8,
        120#u8, 83#u8] →
      r = core.result.Result.Err (Refusal.Unsupported flag)) ⦄

/-- **Only an old-style name ending in `/` makes a directory.**  `settle_kind` keeps every type
as it is, except that a regular file whose flag is NUL (the flag of the oldest tar, which has no
directory type) and whose name ends in `/` becomes a directory.  The flag `0` and the other types
stay: a regular file `0` named `d/` is a regular file.

Not said: anything of the name beyond its last byte. -/
def SettleKindTurnsOnlyOldStyleNamesIntoDirectories : Prop :=
  ∀ (kind : Kind) (flag : Std.U8) (path : Slice Std.U8), settle_kind kind flag path ⦃ r =>
    (r = Kind.Directory ↔
      kind = Kind.Directory ∨
        (kind = Kind.Regular ∧ flag = 0#u8 ∧ path.val.getLast? = some 47#u8)) ∧
    (r ≠ Kind.Directory → r = kind) ⦄

/-- **Only a regular file has data.**  `entry_size` gives 0 for a directory, a symbolic link, a
hard link, a character or block device and a named pipe, whatever the size field of the header
and the PAX `size` record say, so a header-only entry cannot make the reader take the next headers
for its data.  For a regular file it gives the PAX size if there is one, else the size field.

Not said: that the size is the real size of the file in the archive. -/
def OnlyARegularFileHasData : Prop :=
  ∀ (kind : Kind) (size_field : Std.U64) (pax_size : Option Std.U64),
    entry_size kind size_field pax_size ⦃ r =>
      (kind ≠ Kind.Regular → r = 0#u64) ∧
      (kind = Kind.Regular → r = match pax_size with | some s => s | none => size_field) ⦄

/-- **An old-style directory has no data.**  Settling the type of an entry whose flag is NUL and
whose name ends in `/`, and then asking its size, gives 0 whatever the size field and the PAX
size say: the entry the reader takes for a directory is not followed by data.

Not said: anything of entries that are not named like a directory. -/
def AnOldStyleDirectoryHasNoData : Prop :=
  ∀ (path : Slice Std.U8) (size_field : Std.U64) (pax_size : Option Std.U64),
    path.val.getLast? = some 47#u8 →
    settle_kind Kind.Regular 0#u8 path ⦃ kind =>
      entry_size kind size_field pax_size ⦃ r => r = 0#u64 ⦄ ⦄

/-- **The source of a field.**  `source gnu pax` (the two say whether a GNU long name or link
record, and a PAX record, was given for the property) is the GNU record if there is one, else the
PAX record, else the field of the header.

Not said: how the record is read or what it holds. -/
def SourceIsGnuThenPaxThenHeader : Prop :=
  ∀ gnu pax : Bool, source gnu pax ⦃ r =>
    (gnu = true → r = Source.Gnu) ∧
    (gnu = false → pax = true → r = Source.Pax) ∧
    (gnu = false → pax = false → r = Source.Header) ⦄

/-- **The cap of an extension header, and its padding.**  For the declared size of a PAX or GNU
long name header, `extension_padding` is called before anything is allocated or read: a size above
1 MiB (1048576) is refused (`ExtensionTooLarge`), whatever the number; any other size gets the
padding that fills its last block (less than 512 bytes), so that data and padding are the fewest
whole blocks that hold the data, and not above 1 MiB.

Not said: that the data is there; that the archive is not cut off. -/
def ExtensionSizeCapAndPadding : Prop :=
  ∀ size : Std.U64, extension_padding size ⦃ r =>
    (size.val ≤ 1048576 →
      ∃ pad : Std.U64, r = core.result.Result.Ok pad ∧ pad.val < 512 ∧
        size.val + pad.val = (size.val + 511) / 512 * 512 ∧ size.val + pad.val ≤ 1048576) ∧
    (1048576 < size.val → r = core.result.Result.Err Refusal.ExtensionTooLarge) ⦄

/-- **The number of extension headers is bounded.**  `may_extend before` (`before` extension
headers of this entry were already read) accepts exactly when `before` is below 16, so the 17th
is refused, whatever `before`.

Not said: that the shell counts them and calls this function for each. -/
def ExtensionsAreBounded : Prop :=
  ∀ before : Std.Usize, may_extend before ⦃ r =>
    (before.val < 16 → r = core.result.Result.Ok ()) ∧
    (16 ≤ before.val → r = core.result.Result.Err Refusal.TooManyExtensions) ⦄

/-- **`step` is the smaller of the two.**  The bytes the reader asks for are the smaller of `left`
and `room`, so never more than the buffer holds and never more than there is to read, and at least
one byte when there is both something to read and room.

Not said: that the loop it is part of ends (the shell's, and `ConsumeSubtractsWithoutUnderflow`
is the other half of that argument). -/
def StepIsTheSmallerOfTheTwo : Prop :=
  ∀ (left : Std.U64) (room : Std.Usize), step left room ⦃ r =>
    r.val = min left.val room.val ∧ (0 < left.val → 0 < room.val → 0 < r.val) ⦄

/-- **`consume` subtracts without underflow.**  What is left after `got` of `left` bytes were read
is `left - got`, or 0 when a reader says it gave more than were asked (which cannot make the count
go below zero or wrap around).

Not said: that `got` is true. -/
def ConsumeSubtractsWithoutUnderflow : Prop :=
  ∀ (left : Std.U64) (got : Std.Usize), consume left got ⦃ r => r.val = left.val - got.val ⦄

/-- **The permission bits are the low twelve bits of the mode.**  `mode_bits` is the mode field
modulo 4096 (the permission bits, setuid, setgid and sticky), whatever the field.

Not said: that the mode makes sense for the type of the entry. -/
def ModeBitsAreTheLow12Bits : Prop :=
  ∀ mode : Std.U64, mode_bits mode ⦃ r => r.val = mode.val % 4096 ⦄

/-- **An id or a device number fits 32 bits or is refused.**  `fits_u32 n` is the number when it
is at most 4294967295, and nothing otherwise: no number is cut.

Not said: what the shell does with the refusal. -/
def IdsFitOrAreRefused : Prop :=
  ∀ n : Std.U64, fits_u32 n ⦃ r =>
    (n.val ≤ 4294967295 → ∃ m : Std.U32, r = some m ∧ m.val = n.val) ∧
    (4294967295 < n.val → r = none) ⦄

/-- **A modification time is the number or 0.**  `mtime_secs n` is the number when it is at most
the largest `i64`, and 0 for a larger one (a time no tar writes), never a negative number.

Not said: that the time is the one of the file. -/
def MtimeIsTheNumberOrZero : Prop :=
  ∀ n : Std.U64, mtime_secs n ⦃ r =>
    (n.val ≤ 9223372036854775807 → r.val = n.val) ∧
    (9223372036854775807 < n.val → r.val = 0) ⦄

/-- **The magics are the bytes at their places.**  For any block, `is_posix` says yes exactly when
the bytes 257 to 262 are `ustar` and a NUL, and `is_v7` (a header with no device numbers) exactly
when the block has neither that nor the GNU magic.

Not said: anything of the rest of the header. -/
def MagicsAreTheBytesAtTheirPlaces : Prop :=
  ∀ block : Array Std.U8 512#usize,
    (is_posix block ⦃ r => (r = true ↔ PosixMagic block) ⦄) ∧
    (is_v7 block ⦃ r => (r = true ↔ ¬ PosixMagic block ∧ ¬ GnuMagic block) ⦄)

/-- **The prefix field is where the magic says.**  `prefix_field` gives the bytes of the block that
hold the prefix of the name: empty (345 to 345) unless the header has the POSIX magic; with it,
345 to 476 when the star magic is also there (the times take the end of the field), else 345 to
500.  Every one of them is inside the block.

Not said: that the bytes there are a name. -/
def PrefixFieldIsWhereTheMagicSays : Prop :=
  ∀ block : Array Std.U8 512#usize, prefix_field block ⦃ r =>
    (¬ PosixMagic block → r = (345#usize, 345#usize)) ∧
    (PosixMagic block → StarMagic block → r = (345#usize, 476#usize)) ∧
    (PosixMagic block → ¬ StarMagic block → r = (345#usize, 500#usize)) ⦄

/-- **Devices only of device types with a full header.**  `has_devices kind block` is true exactly
when the type is a character or block device and the header is not an old (V7) one, which has no
device numbers; the other types never have any.

Not said: what the device numbers are. -/
def DevicesOnlyOfDeviceTypesWithAFullHeader : Prop :=
  ∀ (kind : Kind) (block : Array Std.U8 512#usize), has_devices kind block ⦃ r =>
    (r = true ↔
      (kind = Kind.Char ∨ kind = Kind.Block) ∧ (PosixMagic block ∨ GnuMagic block)) ⦄

/-- **`depth` is the number of components.**  For any path, `depth` returns (no overflow, no index
outside the path) and is the number of components `components` counts: the pieces between `/`
that are neither empty nor exactly `.`.  It is never more than the number of bytes of the path.

Not said: that the components are good names (`..` counts as one). -/
def DepthIsTheNumberOfComponents : Prop :=
  ∀ path : Slice Std.U8, depth path ⦃ r =>
    r.val = components path.val ∧ r.val ≤ path.length ⦄

/-- **`too_deep` is "more than 512 components".**  For any path, `too_deep` says yes exactly when
the path has more than 512 components.

Not said: anything of the length of the path (`check_names` looks at it first). -/
def TooDeepIsDepthAboveTheLimit : Prop :=
  ∀ path : Slice Std.U8, too_deep path ⦃ r => (r = true ↔ 512 < components path.val) ⦄

/-- **`check_names` accepts exactly the good names.**  For any path and link target, `check_names`
accepts exactly when the path and the link are at most 4096 bytes, the path has at most 512
components and the path has no NUL byte.  When it refuses, it is `NameTooLong` if either is too
long, else `NameTooDeep` if the path is too deep, else `NulInName`.

Not said: that a name is UTF-8, that the link has no NUL, that a name is safe to unpack. -/
def CheckNamesAcceptsExactlyTheGoodNames : Prop :=
  ∀ path link : Slice Std.U8, check_names path link ⦃ r =>
    (r = core.result.Result.Ok () ↔
      path.length ≤ 4096 ∧ link.length ≤ 4096 ∧ components path.val ≤ 512 ∧
        0#u8 ∉ path.val) ∧
    ((4096 < path.length ∨ 4096 < link.length) → r = core.result.Result.Err Refusal.NameTooLong) ∧
    (path.length ≤ 4096 → link.length ≤ 4096 → 512 < components path.val →
      r = core.result.Result.Err Refusal.NameTooDeep) ∧
    (path.length ≤ 4096 → link.length ≤ 4096 → components path.val ≤ 512 → 0#u8 ∈ path.val →
      r = core.result.Result.Err Refusal.NulInName) ⦄

/-- A component of a name below the root: a range of the path, not empty, inside it, without
`/`, and neither `.` nor `..`. -/
def Component (path : List Std.U8) (range : Std.Usize × Std.Usize) : Prop :=
  range.1.val < range.2.val ∧ range.2.val ≤ path.length ∧
    47#u8 ∉ (path.take range.2.val).drop range.1.val ∧
    (path.take range.2.val).drop range.1.val ≠ [46#u8] ∧
    (path.take range.2.val).drop range.1.val ≠ [46#u8, 46#u8]

/-- **`confine` never leaves the root.**  For any path, `confine` returns (no overflow, no index
outside the path or the ranges), the count it gives is not above the ranges it gives, and each of the first `count` ranges
is a `Component`: the name made of them has no `..`, so it cannot name anything outside the
directory it is taken from.

Not said: which components are kept (the tests of the crate say). -/
def ConfineNeverLeavesTheRoot : Prop :=
  ∀ path : Slice Std.U8, confine path ⦃ r =>
    r.2.val ≤ r.1.val.length ∧ ∀ range ∈ r.1.val.take r.2.val, Component path.val range ⦄

end TarCore
