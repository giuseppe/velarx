-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of crates/copykey-core, the bytes a build hashes to key a COPY,
-- an ADD or the source of a `RUN --mount`, in words and in statements, with no proof.  The shell is
-- crates/build (copy): its confined worker walks the files, makes a `Record` of each node and hashes
-- the bytes the core writes.  This file is what a reviewer reads; Lean checks the rest (the proofs
-- are in the other files of CopykeyCore/, and Theorems.lean ties each claim below to its proof).
--
-- Why it is needed: two steps with the same key share their layer.  If the bytes of two different
-- steps could be the same, one would be given the files of the other, with no error.
--
-- What is hashed is `Key p rs`: the bytes of the parameters `p` of the step, then those of each
-- record of `rs` in turn.  `Key` is written below on plain lists of numbers (each byte a number from
-- 0 to 255), from the fields of `Params` and `Record` and nothing else: that is what goes into a key,
-- and no image digest or id is one of those fields.
--
-- The digest of the content of a file, which its record holds, is that of `Content bs`: each block
-- of the file that is not all zeros, with its offset.  The shell hashes the head of a block, which
-- the core writes, and then its bytes.
--
-- The encoding: a number of 4 or 8 bytes is written little end first; a string of bytes or a list is
-- its length in 8 bytes and then what it holds; a boolean is one byte; an optional value is a byte 0,
-- or a byte 1 and the value; a record starts with a byte that says which it is.
--
-- Total correctness: each claim about a function says that it RETURNS (no panic, no overflow, no
-- index outside a slice, every loop ends) and what it wrote.  The one condition: the `Vec` written
-- to can hold the result, so that its length does not pass `usize::MAX`, which every `Vec` in a
-- memory has (an allocation that fails ends the process before that).
--
-- Index.  What each claim is about:
--
--   Claimed (each for every input):
--     ParamsAreWritten          `encode_params` returns and appends exactly `EncParams p`
--     ARecordIsWritten          `encode_record` returns and appends exactly `EncRecord r`
--     ABlockHeadIsWritten       `encode_block_head` returns and appends the offset and the length
--     NoTwoContentsShareTheBytes
--                               two different lists of blocks are never hashed as the same bytes
--     NoTwoInputsShareTheBytes  `Key p rs = Key q ss` only if `p = q` and `rs = ss`: two different
--                               steps, or two different trees as recorded, are never hashed as the
--                               same bytes, so they share a key only by a collision of the hash
--     TheStepsAreWrittenInTurn  writing the parameters and then each record in turn gives `Key p rs`,
--                               a function of `p` and `rs` alone
--
--   Trusted: Charon and Aeneas (../../pins) and Lean; nothing else (the crate calls no function of
--   the standard library that has to be modelled by hand).
--
--   Not claimed:
--   - the hashing: SHA-256 of the sha2 crate, over these bytes and over the blocks of each file (the
--     record holds that digest, not the content);
--   - that the blocks are those of the file: each that is not all zeros, at its offset (the shell
--     reads the data extents only); with the size, which the record holds, they are the content;
--   - that the worker walks the right files: that it records every node a copy reads and no other,
--     in the order of the copy, with the names, owners, modes, xattrs, sizes, targets and hard links
--     the copy gives them (crates/build/src/copy.rs, `digest_walk`, against `copy_source`), and that
--     the files do not change between the digest and the copy;
--   - that the parameters are those of the job that copies (`params` there), and that what is left
--     out of them (the limits, the times of the files) does not change the layer: the times do, and
--     a step the cache has keeps the layer it has, as with BuildKit;
--   - that two walks with different trees give different lists of records (a directory's entries
--     end with `End`, which the shell writes);
--   - that the shell hashes the bytes in the order written, and puts the digest in the key of the step
--     (crates/build/src/cache.rs) with the parent image, which is looked up beside the key.
--
-- Notation (the logic symbols and `f x ⦃ r => P r ⦄` are in tools/verify/README.md), here the rest:
--   `v.val` is the list inside a `Vec`; `l.map f` applies `f` to each element, `l.flatten` joins a
--   list of lists; `x.val` of a machine integer is its number.
import Extracted.Funs

open Aeneas Aeneas.Std Result velarx_copykey_core

namespace CopykeyCore

/-- The bytes of a list of machine bytes as numbers. -/
def Bytes (l : List Std.U8) : List Nat := l.map (·.val)

/-! ### The encoding -/

/-- `v` in `width` bytes, the little end first. -/
def le : Nat → Nat → List Nat
  | 0, _ => []
  | width + 1, v => v % 256 :: le width (v / 256)

def EncBool (b : Bool) : List Nat := if b then [1] else [0]
def EncU32 (v : Std.U32) : List Nat := le 4 v.val
def EncU64 (v : Std.U64) : List Nat := le 8 v.val

/-- A string of bytes: its length, then the bytes. -/
def EncBytes (b : alloc.vec.Vec Std.U8) : List Nat := le 8 b.val.length ++ Bytes b.val

/-- A list: the number of its elements, then each. -/
def EncList {α : Type} (f : α → List Nat) (v : alloc.vec.Vec α) : List Nat :=
  le 8 v.val.length ++ (v.val.map f).flatten

/-- An optional value: a byte 0, or a byte 1 and the value. -/
def EncOpt {α : Type} (f : α → List Nat) : Option α → List Nat
  | none => [0]
  | some x => 1 :: f x

def EncOwner (o : Owner) : List Nat := EncU32 o.uid ++ EncU32 o.gid

def EncXattr (x : Xattr) : List Nat := EncBytes x.«name» ++ EncBytes x.value

def EncAttrs (a : Attrs) : List Nat :=
  EncU32 a.mode ++ (EncOpt EncOwner a.owner ++ EncList EncXattr a.xattrs)

def EncItem (i : Item) : List Nat :=
  EncBytes i.src ++ (EncBool i.literal ++ (EncBytes i.dst ++
    (EncBool i.dest_dir ++ EncOpt EncU64 i.pivot)))

def EncParent (p : ParentDir) : List Nat :=
  EncBytes p.path ++ (EncU32 p.mode ++ (EncU32 p.uid ++ (EncU32 p.gid ++ EncU64 p.mtime)))

/-- The bytes of the parameters of a step. -/
def EncParams (p : Params) : List Nat :=
  EncBool p.image ++ (EncBool p.add ++ (EncBool p.mounted ++ (EncOpt EncOwner p.chown ++
    (EncOpt EncU32 p.chmod ++ (EncList EncItem p.items ++ (EncList EncParent p.parents ++
    (EncList EncBytes p.ignore ++ EncList EncBytes p.exclude)))))))

/-- The bytes of one record: its number, then its fields. -/
def EncRecord : Record → List Nat
  | Record.Source found => 0 :: EncU64 found
  | Record.Parent nm attrs => 1 :: (EncBytes nm ++ EncAttrs attrs)
  | Record.File nm attrs size content =>
      2 :: (EncBytes nm ++ (EncAttrs attrs ++ (EncU64 size ++ EncBytes content)))
  | Record.HardLink nm first => 3 :: (EncBytes nm ++ EncU64 first)
  | Record.Symlink nm attrs target =>
      4 :: (EncBytes nm ++ (EncAttrs attrs ++ EncBytes target))
  | Record.Fifo nm attrs => 5 :: (EncBytes nm ++ EncAttrs attrs)
  | Record.Dir nm attrs taken_back =>
      6 :: (EncBytes nm ++ (EncOpt EncAttrs attrs ++ EncBool taken_back))
  | Record.End => [7]
  | Record.Other nm attrs rdev => 8 :: (EncBytes nm ++ (EncAttrs attrs ++ EncU64 rdev))

/-- What is hashed for a step with the parameters `p` that sees the records `rs`. -/
def Key (p : Params) (rs : List Record) : List Nat := EncParams p ++ (rs.map EncRecord).flatten

/-- A block of a file's content: the offset it starts at, then its bytes and before them their
number. -/
def EncBlock (b : Std.U64 × alloc.vec.Vec Std.U8) : List Nat := EncU64 b.1 ++ EncBytes b.2

/-- What is hashed for the content of a file with the blocks `bs` (those that are not all zeros). -/
def Content (bs : List (Std.U64 × alloc.vec.Vec Std.U8)) : List Nat := (bs.map EncBlock).flatten

/-! ### The claims -/

/-- `encode_params` returns and appends to `out` the bytes `EncParams p`, nothing more. -/
def ParamsAreWritten : Prop :=
  ∀ (p : Params) (out : alloc.vec.Vec Std.U8),
    out.val.length + (EncParams p).length ≤ Std.Usize.max →
    encode_params p out ⦃ r => Bytes r.val = Bytes out.val ++ EncParams p ⦄

/-- `encode_record` returns and appends to `out` the bytes `EncRecord r`, nothing more. -/
def ARecordIsWritten : Prop :=
  ∀ (rec : Record) (out : alloc.vec.Vec Std.U8),
    out.val.length + (EncRecord rec).length ≤ Std.Usize.max →
    encode_record rec out ⦃ r => Bytes r.val = Bytes out.val ++ EncRecord rec ⦄

/-- `encode_block_head` returns and appends to `out` the offset and the number of the bytes, which
the shell hashes after them: with those it is `EncBlock`. -/
def ABlockHeadIsWritten : Prop :=
  ∀ (offset len : Std.U64) (out : alloc.vec.Vec Std.U8),
    out.val.length + (EncU64 offset ++ EncU64 len).length ≤ Std.Usize.max →
    encode_block_head offset len out
    ⦃ r => Bytes r.val = Bytes out.val ++ (EncU64 offset ++ EncU64 len) ⦄

/-- The blocks of two contents are the same bytes only when they are the same blocks. -/
def NoTwoContentsShareTheBytes : Prop :=
  ∀ (bs cs : List (Std.U64 × alloc.vec.Vec Std.U8)), Content bs = Content cs → bs = cs

/-- Two keys are the same bytes only for the same parameters and the same records. -/
def NoTwoInputsShareTheBytes : Prop :=
  ∀ (p q : Params) (rs ss : List Record), Key p rs = Key q ss → p = q ∧ rs = ss

/-- The shell writes the parameters and then each record, one call each.  Into an empty `Vec` those
calls give `Key p rs`: what is hashed is a function of the parameters and records alone. -/
def TheStepsAreWrittenInTurn : Prop :=
  ∀ (p : Params) (rs : List Record) (out : alloc.vec.Vec Std.U8), out.val = [] →
    (Key p rs).length ≤ Std.Usize.max →
    (do
      let start ← encode_params p out
      rs.foldlM (fun buf rec => encode_record rec buf) start)
    ⦃ r => Bytes r.val = Key p rs ⦄

end CopykeyCore
