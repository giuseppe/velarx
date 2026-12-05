-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of crates/toc-core, the numbers of the metadata of a
-- zstd:chunked layer, in words and in statements, with no proof.  This file is what a reviewer
-- reads; Lean checks the rest (the proofs are in Position.lean, Spans.lean, Sums.lean,
-- Digits.lean, Batches.lean and Claims.lean).
--
-- Why it is needed: the positions of the annotations (`offset:length:uncompressed`), the sizes
-- of the files of the table and the ranges of the chunks come from an image nobody vouched for.
-- The pull turns them into requests to a registry and into memory it holds, so what it asks for
-- must be what the annotation vouches for, and no sum may wrap round.  The tests of the crate
-- (src/tests.rs) check these rules on small cases; each claim below is the same rule for EVERY
-- input, with numbers of 64 bits and slices of any length.  A proof is worth what its statement
-- says, so each claim has a comment of what it claims and of what it does NOT.
--
-- The statements are about plain natural numbers (`Nat`: 0, 1, 2, ... with no largest one, so no
-- overflow can happen in them).  The definitions below (`IsNumber`, `IsPosition`, `BytesBetween`,
-- ...) are small and say what the words mean; none of them is the code written again.
--
-- Total correctness: each claim says that the function RETURNS (no panic, no overflow, no index
-- outside a slice, every loop ends) on every input, and that its answer is as stated.
--
-- Read before this file: lib.rs of crates/toc-core.
--
-- Index.  What each claim is about, what is trusted and what is not claimed:
--
--   Claimed (each for every input; the function returns, and):
--     ParseNumbersIsTheGrammar    `parse_numbers` answers the numbers of the string exactly when
--                                 it is that many numbers of decimal digits joined by colons
--                                 (each a `u64`), and nothing else
--     MetadataSpanIsTheRange      `metadata_span` is the range `offset..offset + length` exactly
--                                 when it has a byte, is at most the cap, does not overflow and
--                                 ends inside the blob
--     MetadataFetchIsTheRule      `metadata_fetch` says `Overlap`, `Together` or `Apart` by the
--                                 rule of its comment
--     SumWithinIsTheSum           `sum_within` says yes exactly when the sum of the sizes is at
--                                 most the cap (a sum that does not fit in a `u64` is over it)
--     TotalBytesIsTheSum          `total_bytes` is the sum of the bytes of the ranges, cut at the
--                                 largest `u64`
--     BatchTargetIsInTheLimits    `batch_target` is the share of each request, between the least
--                                 and the most of a batch
--     BatchEndsCutTheRanges       `batch_ends` cuts the ranges, in order, into batches that are
--                                 not empty and each have at most `per_request` ranges
--     BatchesStayBelowTheTarget   a batch of two ranges or more has, but its last range, less
--                                 than `target` bytes
--     BatchHeadersStayWithinTheCap  a batch of two ranges or more has a `Range` header within
--                                 `header_cap` bytes
--
--   Trusted: Charon and Aeneas (../../pins) and the models of the standard library Aeneas itself
--   has (the integer operations on `u64`, `checked_add`, `saturating_add`, `saturating_sub`,
--   slice indexing, `Vec::push`); no model is written by hand.
--
--   Not claimed: anything of the shells (the annotations of `velarx-types`, the registry requests
--   of `velarx-registry-lib`, the pull of `velarx-content`): the claims are about the numbers
--   they give and what they do with the answers; that the numbers of the annotation are true
--   (they are what the descriptor says, and the table is checked against its digest); that the
--   ranges that `make_batches` gives `batch_ends` are the ones of the chunks, or merged right (the
--   merging by cost, `merge.rs`, is not in this crate); that a batch is cut at the maximum of
--   a batch: `batch_ends` closes a batch BEFORE a range once it has `target` bytes, so a batch
--   may have the bytes of its last range more than that, however large that range is (the ranges
--   are those of one chunk each, which `chunk-core` bounds); the total of a layer against its
--   cap (`chunk-core`).  The sums that only size a batch or a `Range` header saturate at the
--   largest number (`saturating_add`, `saturating_sub`) instead of wrapping: a table of absurd
--   offsets cuts its batches early, it never wraps a total; the sum of the sizes of the files
--   against the cap is a checked one that refuses on overflow.  `BatchHeadersStayWithinTheCap`
--   assumes `header_cap < Usize.max`: the shell passes `MAX_RANGE_HEADER` (4096).
--
-- Notation (the logic symbols and `f x ⦃ r => P r ⦄` are in tools/verify/README.md), here the rest:
--   - `s : Slice Std.U8` is a slice of bytes, `s.val` the list inside it; `x.val` is the natural
--     number a machine integer is; `58#u8` is the byte 58, the colon.
--   - `l.map f` is the list of the `f` of each element of `l`, `l.sum` the sum of a list of
--     numbers, `l.drop a` the list without its first `a` elements, `l.take b` its first `b`.
--   - `l ++ m` is `l` followed by `m`; `x :: l` is `l` with `x` before it; `l.zip m` is the list
--     of the pairs of the elements of the same place; `l.Pairwise (· < ·)` is "each element of
--     `l` is less than all those after it", so the list is strictly increasing.
import Extracted.Funs

open Aeneas Aeneas.Std Result velarx_toc_core

namespace TocCore

/-- A byte that is a decimal digit: `0` to `9` (48 to 57). -/
def IsDigit (b : Std.U8) : Prop :=
  48 ≤ b.val ∧ b.val ≤ 57

/-- The number that a string of digits writes, in decimal: `[1, 2]` writes 12 (the digit is the
byte less 48). -/
def NumberOf (digits : List Std.U8) : Nat :=
  digits.foldl (fun n d => 10 * n + (d.val - 48)) 0

/-- `digits` is the decimal number `n` of the grammar: at least one digit, all of them digits,
and `n` is what they write and is at most the largest `u64` (so it is a number `parse_numbers`
can hold). -/
def IsNumber (digits : List Std.U8) (n : Nat) : Prop :=
  digits ≠ [] ∧ (∀ d ∈ digits, IsDigit d) ∧ n = NumberOf digits ∧ n ≤ Std.U64.max

/-- The grammar of a position: `IsPosition s ns` says that the string `s` is the numbers `ns`
(each a decimal number), one after the other, with a colon between two of them and nothing
else.  `last`: a number alone is a position of one number; `more`: a number, a colon and a
position is a position of one number more. -/
inductive IsPosition : List Std.U8 → List Nat → Prop
  | last {f : List Std.U8} {v : Nat} : IsNumber f v → IsPosition f [v]
  | more {f r : List Std.U8} {v : Nat} {vs : List Nat} :
      IsNumber f v → IsPosition r vs → IsPosition (f ++ 58#u8 :: r) (v :: vs)

/-- **`parse_numbers` reads exactly the grammar.**  For every string of bytes `s` (any bytes) and
every `count`, `parse_numbers` returns, and it answers the numbers `ns` exactly when `s` is
`ns` in the grammar of a position (`IsPosition`) and `ns` has `count` numbers: decimal digits
only, at least one in each number, each at most the largest `u64`, joined by single colons,
nothing before the first or after the last.  A string of the grammar is always accepted, and
no other is (a sign, a space, a letter, a number of 20 digits that is more than the largest `u64`,
an empty field, a colon too many or too few are all refused).

Not said: which of the two numbers is the offset of a table and which is its length (the
caller's reading of the annotation); that the numbers are true. -/
def ParseNumbersIsTheGrammar : Prop :=
  ∀ (s : Slice Std.U8) (count : Std.Usize),
    parse_numbers s count ⦃ answer =>
      ∀ ns : List Nat,
        (∃ v, answer = some v ∧ v.val.map (fun x => x.val) = ns) ↔
          (IsPosition s.val ns ∧ ns.length = count.val) ⦄

/-- **`metadata_span` is the range of the annotation, if it can be fetched.**  For every offset,
length and size of the blob (`none`: not known), `metadata_span` returns, and it answers a range
exactly when the length is not 0 and at most the cap of a compressed table (64 MiB), the end
`offset + length` fits in a `u64`, and, if the size of the blob is known, the end is not past it.
The range is then `offset` to `offset + length`: no byte more than the annotation says.

Not said: that the blob has these bytes (the registry may answer less, the shell checks the
length of what it gets). -/
def MetadataSpanIsTheRange : Prop :=
  ∀ (offset length : Std.U64) (blob : Option Std.U64),
    metadata_span offset length blob ⦃ answer =>
      (∀ range, answer = some range →
        range.start.val = offset.val ∧ range.end.val = offset.val + length.val) ∧
      ((∃ range, answer = some range) ↔
        (0 < length.val ∧ length.val ≤ 64 * 1024 * 1024 ∧
         offset.val + length.val ≤ Std.U64.max ∧
         ∀ size, blob = some size → offset.val + length.val ≤ size.val)) ⦄

/-- **`metadata_fetch` decides by the rule.**  For two ranges, `first` and `second`, with the
`start` and `end` of each, `metadata_fetch` returns, and says `Overlap` exactly when `first` ends
after `second` begins; `Together` exactly when it does not, no more than 64 KiB lie between them
(`second.start` is at most `first.end` and 64 KiB) and one request from `first.start` to
`second.end` has at most 8 MiB; and `Apart` otherwise.  So the one request of `Together` begins
at the first byte and ends at the last, and what lies between the ranges is at most 64 KiB.

Not said: that `first` begins before `second` (the caller orders them), nor that a range is
well formed (it has a byte: `metadata_span` gives that). -/
def MetadataFetchIsTheRule : Prop :=
  ∀ first second : Span,
    metadata_fetch first second ⦃ how =>
      (how = Fetch.Overlap ↔ second.start.val < first.end.val) ∧
      (how = Fetch.Together ↔
        (first.end.val ≤ second.start.val ∧
         second.start.val ≤ first.end.val + 64 * 1024 ∧
         second.end.val ≤ first.start.val + 8 * 1024 * 1024)) ⦄

/-- **`sum_within` is the sum against the cap.**  For every sizes and cap, `sum_within` returns, and
says yes exactly when the sum of all the sizes (as natural numbers: it cannot wrap round) is at
most the cap.  A sum that does not fit in a `u64` is over every cap, so it is refused.

Not said: which sizes are put in (the shell gives those of the regular files of the table). -/
def SumWithinIsTheSum : Prop :=
  ∀ (sizes : Slice Std.U64) (cap : Std.U64),
    sum_within sizes cap ⦃ fits =>
      (fits = true ↔ (sizes.val.map (fun x => x.val)).sum ≤ cap.val) ⦄

/-- The bytes of a range of the blob: from its start to its end (none if it ends before it
begins). -/
def BytesOf (r : Span) : Nat :=
  r.end.val - r.start.val

/-- The bytes of the ranges `a` up to (not including) `b` of the list. -/
def BytesBetween (ranges : List Span) (a b : Nat) : Nat :=
  (((ranges.drop a).take (b - a)).map BytesOf).sum

/-- **`total_bytes` is the sum of the ranges.**  For every ranges, `total_bytes` returns, and its
answer is the sum of their bytes (`BytesOf`), or the largest `u64` if that is more: it does not
wrap round to a small number.

Not said: that the ranges do not overlap. -/
def TotalBytesIsTheSum : Prop :=
  ∀ ranges : Slice Span,
    total_bytes ranges ⦃ total =>
      total.val = min (BytesBetween ranges.val 0 ranges.val.length) Std.U64.max ⦄

/-- **`batch_target` is in the limits.**  For every total and number of requests at once,
`batch_target` returns, and its answer is the total shared by twice the requests (at least one),
but at least 2 MiB and at most 32 MiB.

Not said: that a batch has this many bytes (see `BatchesStayBelowTheTarget`). -/
def BatchTargetIsInTheLimits : Prop :=
  ∀ total concurrency : Std.U64,
    batch_target total concurrency ⦃ target =>
      target.val = max (2 * 1024 * 1024)
        (min (32 * 1024 * 1024) (total.val / (2 * max concurrency.val 1))) ⦄

/-- The cuts of `n` ranges: the places after the last range of each batch.  They are strictly
increasing from 0, so no batch is empty and none is before another, and the last is `n`, so
every range is in a batch, and in one only. -/
def Cuts (n : Nat) (ends : List Nat) : Prop :=
  (0 :: ends).Pairwise (· < ·) ∧ (0 :: ends).getLast? = some n

/-- The batches of the cuts `ends`: the pairs (first range, one past its last range) of
consecutive cuts. -/
def BatchesOf (ends : List Nat) : List (Nat × Nat) :=
  (0 :: ends).zip ends

/-- **`batch_ends` cuts the ranges into batches, in order.**  For every ranges, target, ranges a
request may have and cap of the header, `batch_ends` returns, and its answer is cuts of the
ranges (`Cuts`: every range is in one batch, in order, no batch is empty), and no batch has more
than `per_request` ranges (one, if `per_request` is 0).

Not said: how many batches there are, nor which are the best cuts. -/
def BatchEndsCutTheRanges : Prop :=
  ∀ (ranges : Slice Span) (target : Std.U64) (per_request header_cap : Std.Usize),
    batch_ends ranges target per_request header_cap ⦃ ends =>
      Cuts ranges.val.length (ends.val.map (fun x => x.val)) ∧
      ∀ batch ∈ BatchesOf (ends.val.map (fun x => x.val)),
        batch.2 - batch.1 ≤ max per_request.val 1 ⦄

/-- **A batch stays below the target but for its last range.**  For every ranges, target, ranges
a request may have and cap of the header, in the cuts that `batch_ends` returns each batch of two
ranges or more has, without its last range, less than `target` bytes: a batch is closed before a
range once it has `target` bytes.  So a batch has at most `target` bytes and the bytes of one
range more.

Not said: that a batch has at least `target` bytes unless it is the last. -/
def BatchesStayBelowTheTarget : Prop :=
  ∀ (ranges : Slice Span) (target : Std.U64) (per_request header_cap : Std.Usize),
    batch_ends ranges target per_request header_cap ⦃ ends =>
      ∀ batch ∈ BatchesOf (ends.val.map (fun x => x.val)),
        2 ≤ batch.2 - batch.1 →
          BytesBetween ranges.val batch.1 (batch.2 - 1) < target.val ⦄

/-- The digits of `v` in decimal (0 has one). -/
def DecimalDigits (v : Nat) : Nat :=
  Nat.log 10 v + 1

/-- The bytes a range adds to a `Range` header: `first-last,` with `first` the start and `last`
the last byte of the range (one before its end; 0 for a range that ends at 0). -/
def HeaderItem (r : Span) : Nat :=
  DecimalDigits r.start.val + DecimalDigits (r.end.val - 1) + 2

/-- The bytes of the header of the ranges `a` up to (not including) `b`: `bytes=` and the
`first-last,` of each. -/
def HeaderOf (ranges : List Span) (a b : Nat) : Nat :=
  6 + (((ranges.drop a).take (b - a)).map HeaderItem).sum

/-- **A batch of two ranges or more has a header within the cap.**  For every ranges, target,
ranges a request may have and cap of the header (less than the largest `usize`), each batch of
two ranges or more of the cuts has a `Range` header (`bytes=` and `first-last,` of each of its
ranges) of at most `header_cap` bytes.  A batch of one range has the header it has: the range is
not cut.

Not said: that the registry takes a header of that size (the cap is the caller's). -/
def BatchHeadersStayWithinTheCap : Prop :=
  ∀ (ranges : Slice Span) (target : Std.U64) (per_request header_cap : Std.Usize),
    header_cap.val < Std.Usize.max →
    batch_ends ranges target per_request header_cap ⦃ ends =>
      ∀ batch ∈ BatchesOf (ends.val.map (fun x => x.val)),
        2 ≤ batch.2 - batch.1 →
          HeaderOf ranges.val batch.1 batch.2 ≤ header_cap.val ⦄

end TocCore
