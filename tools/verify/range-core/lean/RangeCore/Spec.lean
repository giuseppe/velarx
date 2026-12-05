-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of crates/range-core, the checks a pull makes of the answer
-- to a request for several ranges of a blob (`Range: bytes=a-b,c-d`): the `Content-Range` of a
-- part, the boundary of a `multipart/byteranges` body, the `Range` header, and each decision of
-- the parser of the body, in words and in statements, with no proof.  This file is what a
-- reviewer reads; Lean checks the rest (the proofs are in the other files of RangeCore/, and
-- Theorems.lean ties each claim below to its proof).
--
-- Why it is needed: the answer comes from a server the pull does not trust, and its bytes decide
-- which bytes of the blob the pull keeps.  The server must not be able to make the pull accept
-- other bytes than the ones it asked for, nor to panic it, overflow a number or make it buffer
-- without a limit.  The unit tests of the crate check examples; each claim below is the rule for
-- EVERY list of bytes.  A proof is worth what its statement says, so each claim has a comment of
-- what it claims and of what it does NOT.
--
-- The statements are about lists of bytes and plain natural numbers (`Nat`: 0, 1, 2, ... with no
-- largest one, so no overflow can happen in them).  Where a claim says what a text is, it does so
-- with a small function on lists written here (`ContentRangeOf`, `BoundaryOf`): a second, plain
-- reading of the same rule, made of "drop the white space", "take the digits", "expect this
-- byte".  The claim is that the function of the crate answers exactly what that reading does.
--
-- Total correctness: each claim says that the function RETURNS (no panic, no overflow, no index
-- outside the slice, every loop ends), and what its answer is, for every input.  A claim that
-- needs a condition on its input names it.
--
-- Read before this file: the header of crates/range-core/src/lib.rs, and
-- crates/content/src/pull/ranges.rs, which calls it.
--
-- Index.  What each claim is about, what is trusted and what is not claimed:
--
--   Claimed (each for every input):
--     ContentRangeIsTheGrammar        `content_range` answers exactly what `ContentRangeOf` says:
--                                     `bytes A-B/T` or `bytes A-B/*` is the range A to B + 1, and
--                                     every other text is refused
--     ContentRangeIsNeverEmpty        an accepted range begins below where it ends
--     BoundaryIsTheValue              `boundary_of` answers the places of the value that
--                                     `BoundaryOf` says, or none, and the value is 1 to 200 bytes
--     AddRangeWritesTheRange          `add_range` appends `a-b` (decimal) for a range of at
--                                     least a byte, with a comma between two, and nothing else
--     TakeLenIsTheMinimum             `take_len` is the smaller of its two numbers
--     BodyStepStaysInTheRange         a step through the data of a part takes at most what is at
--                                     hand and what is left, and the end of the range stays
--     DelimiterTakeFillsTheDelimiter  the bytes taken after a part complete the delimiter and its
--                                     two bytes, and no more
--     DelimiterTailIsExact            `Done` is `delimiter--`, `Next` is `delimiter` and a
--                                     carriage return and a line feed, every other text is `Bad`
--     BlockStepIsTheFirstBlankLine    the header block of a part ends at the first blank line,
--                                     is at most 8 KiB, and a longer one is refused
--     PreambleStepIsTheFirstBoundary  the first boundary is the first `--boundary` at the
--                                     beginning or after a line end; the preamble is bounded
--     OpenPartAcceptsOnlyTheRangeAsked  a part is accepted exactly when its `Content-Range`
--                                     is the range asked at that place of the request
--     PartRangeAlwaysReturns          `part_range`, which reads the headers of a part, returns
--                                     for every list of bytes
--     PartRangeReadsItsLine           for the headers of a part that are one line,
--                                     `Content-Range:` and a text, `part_range` answers the range
--                                     `content_range` gives for the text
--
--   Trusted: Charon and Aeneas (../../pins) and the models of the standard library Aeneas itself
--   has (the integer operations, slices, `Vec`); no model is written by hand.
--
--   Not claimed: the shell (`pull/ranges.rs`: it holds the buffers, hands out the pieces, builds
--   the errors; the proofs speak of the numbers and slices it passes); that the headers of an
--   HTTP answer are read right before these functions see them, TLS, or that the registry is
--   the one asked; the digest check that follows a pull; that the bytes of a part are those of
--   the blob (a server may send the right range with wrong bytes: the digest of the layer says);
--   that a server sends the parts it was asked, only that the ones accepted are exactly the ones
--   asked, in order (the shell counts that all arrived); the Assembler (`pull/ranges.rs` splits
--   what a range carries among its members: only `take_len`, the one decision it shares, is
--   claimed); which line of the headers of a part is read when there are several (the last one
--   named `Content-Range`, in any case, white space around the name; `part_range` is claimed to
--   return, to read the range of a headers block that is one line `Content-Range:` and a text,
--   and `open_part` to judge the range it answers); the grammar of the media type beyond the
--   boundary (any parameter may come before it); that the headers of a part are text (they are
--   read as bytes); that a request has at most `MAX_RANGES_PER_REQUEST` ranges or a value of at
--   most `MAX_RANGE_HEADER` bytes (the constants live in the crate, the batching that obeys them
--   is the shell's); the order and number of the parts (the shell counts them).
--   Conditions the claims name: `AddRangeWritesTheRange` needs room in the buffer (a `Vec` holds
--   at most 2^63 bytes), `BodyStepStaysInTheRange` that the end of the range is a number (it is:
--   a range accepted by `content_range` ends below 2^64), `PreambleStepIsTheFirstBoundary` that
--   the probe is not empty (it is `--` and the boundary).
--
--   What the crate reads differently from the parser it replaced (each is a decision of the
--   crate's functions, tested there, and not claimed as a difference by any claim above): the
--   total of a `Content-Range` must be digits or `*` (any other text there is refused, it used
--   to be ignored); a `+` in a number is refused; white space is the ASCII one; an unquoted
--   boundary ends at the first white space or `;` (a boundary with a space in it is cut there);
--   the headers of a part are read as bytes, so a part header that is not UTF-8 is accepted (it
--   was refused); a block of part headers of more than 8 KiB is refused even when it comes whole in
--   one chunk (a block found after the 8192nd byte used to be accepted); the `Range` header
--   leaves out a range with no byte (`add_range` answers `false`), where the code before
--   subtracted 1 from its end and underflowed.
--
-- Notation (the logic symbols and `f x ⦃ r => P r ⦄` are in tools/verify/README.md), here the rest:
--   - `v : Slice Std.U8` is the Rust slice of bytes; `v.val` the list of bytes inside it;
--     `v.length` its length; `b.val` the number a byte is (65 is `A`, 48 is `0`, 13 and 10 are the
--     carriage return and line feed).
--   - `l.take n` and `l.drop n` are the first `n` bytes of the list `l` and what is after them;
--     `l.takeWhile p` the longest beginning of `l` whose bytes all satisfy `p`, `l.dropWhile p`
--     the rest; `l.map f` the list of the `f` of each; `a ++ b` the list `a` then `b`.
--   - `Win v i j` (below) is the bytes of `v` from the place `i` up to the place `j`.
import Extracted.Funs

open Aeneas Aeneas.Std Result velarx_range_core

namespace RangeCore

/-- White space as the code reads it: the space, and the bytes 9 to 13 (tab, line feed, vertical
tab, form feed, carriage return). -/
def IsSpace (b : Std.U8) : Bool := decide (b.val = 32 ∨ (9 ≤ b.val ∧ b.val ≤ 13))

/-- A decimal digit, `0` to `9`. -/
def IsDigit (b : Std.U8) : Bool := decide (48 ≤ b.val ∧ b.val ≤ 57)

/-- The number a list of decimal digits writes (`[1, 2]` as the bytes `12` is twelve). -/
def Dec (ds : List Std.U8) : Nat := ds.foldl (fun n b => 10 * n + (b.val - 48)) 0

/-- The byte as a small letter when it is a capital of the ASCII, as a number. -/
def Lower (b : Std.U8) : Nat := if 65 ≤ b.val ∧ b.val ≤ 90 then b.val + 32 else b.val

/-- The bytes of `v` from the place `i` up to (not including) the place `j`: what is left to read
of a text that is read up to `j`, when it has been read up to `i`. -/
def Win (v : Slice Std.U8) (i j : Nat) : List Std.U8 := (v.val.take j).drop i

/-- The text of `l` left to read after its white space (the first step of `ContentRangeOf`). -/
def CrL1 (l : List Std.U8) : List Std.U8 := l.dropWhile IsSpace

/-- What is left after `bytes` and the white space after it. -/
def CrL2 (l : List Std.U8) : List Std.U8 := ((CrL1 l).drop 5).dropWhile IsSpace

/-- The digits of the first number. -/
def CrA (l : List Std.U8) : List Std.U8 := (CrL2 l).takeWhile IsDigit

/-- What is left after the first number and the white space after it. -/
def CrL3 (l : List Std.U8) : List Std.U8 := ((CrL2 l).dropWhile IsDigit).dropWhile IsSpace

/-- What is left after the `-` and the white space after it. -/
def CrL4 (l : List Std.U8) : List Std.U8 := ((CrL3 l).drop 1).dropWhile IsSpace

/-- The digits of the second number. -/
def CrB (l : List Std.U8) : List Std.U8 := (CrL4 l).takeWhile IsDigit

/-- What is left after the second number and the white space after it. -/
def CrL5 (l : List Std.U8) : List Std.U8 := ((CrL4 l).dropWhile IsDigit).dropWhile IsSpace

/-- What is left after the `/` and the white space after it: the total. -/
def CrL6 (l : List Std.U8) : List Std.U8 := ((CrL5 l).drop 1).dropWhile IsSpace

/-- A total, read after the `/`: a `*`, or digits, and then only white space. -/
def TotalOk (t : List Std.U8) : Prop :=
  if t.head?.map (·.val) = some 42 then (t.drop 1).dropWhile IsSpace = []
  else t.takeWhile IsDigit ≠ [] ∧ (t.dropWhile IsDigit).dropWhile IsSpace = []

/-- (A total is judged by two tests on lists, so it is decidable.) -/
instance (t : List Std.U8) : Decidable (TotalOk t) := by unfold TotalOk; infer_instance

/-- What `bytes A-B/T` or `bytes A-B/*` says, read as a person would: drop the white space, the
word `bytes`, white space, the digits of `A`, white space, a `-`, white space, the digits of `B`,
white space, a `/`, white space, then `*` or the digits of `T`, and white space to the end (each
step is one of the `Cr...` above).  The answer is `A` and `B + 1` when there are digits where
digits are wanted and the number `B` is not below `A` and is below 2^64 - 1; any other text answers
none. -/
def ContentRangeOf (l : List Std.U8) : Option (Nat × Nat) :=
  if ((CrL1 l).take 5).map (·.val) ≠ [98, 121, 116, 101, 115] then none
  else if (CrL3 l).head?.map (·.val) ≠ some 45 then none
  else if (CrL5 l).head?.map (·.val) ≠ some 47 then none
  else if CrA l = [] ∨ CrB l = [] ∨ ¬ TotalOk (CrL6 l) ∨ Dec (CrB l) < Dec (CrA l) ∨
      2 ^ 64 ≤ Dec (CrB l) + 1 then none
  else some (Dec (CrA l), Dec (CrB l) + 1)

/-- Whether the byte ends an unquoted boundary: white space or a `;`. -/
def EndsToken (b : Std.U8) : Bool := IsSpace b || b.val = 59

/-- What follows the first `boundary=` (in any case) of a list, if there is one. -/
def AfterKey : List Std.U8 → Option (List Std.U8)
  | [] => none
  | x :: rest =>
    if ((x :: rest).take 9).map Lower = [98, 111, 117, 110, 100, 97, 114, 121, 61]
    then some ((x :: rest).drop 9) else AfterKey rest

/-- The value of the boundary that follows `boundary=` (`after` is the text after it): when a
double quote comes first, what is up to the next one (a quote that is never closed is no value);
else what is after the white space, up to the next white space or `;`.  It must have at least
one byte and at most 200. -/
def BoundaryValue (after : List Std.U8) : Option (List Std.U8) :=
  let value :=
    if (after.head?.map (·.val)) = some 34 then
      if (after.drop 1).dropWhile (fun b => b.val ≠ 34) = [] then []
      else (after.drop 1).takeWhile (fun b => b.val ≠ 34)
    else (after.dropWhile IsSpace).takeWhile (fun b => !(EndsToken b))
  if value ≠ [] ∧ value.length ≤ 200 then some value else none

/-- The value of the boundary of a `multipart/byteranges` content type, read as a person would:
drop the white space, the words `multipart/byteranges` (in any case), look for the first
`boundary=` (in any case) after them, and take the value that follows (`BoundaryValue`). -/
def BoundaryOf (l : List Std.U8) : Option (List Std.U8) :=
  let l1 := l.dropWhile IsSpace
  if (l1.take 20).map Lower ≠ [109, 117, 108, 116, 105, 112, 97, 114, 116, 47, 98, 121, 116, 101,
      114, 97, 110, 103, 101, 115] then none
  else match AfterKey (l1.drop 20) with
    | none => none
    | some after => BoundaryValue after

/-- The bytes of a blank line, carriage return and line feed twice, begin at the place `i` of the
list `l`. -/
def BlankAt (l : List Std.U8) (i : Nat) : Prop :=
  (l.drop i).take 4 = [13#u8, 10#u8, 13#u8, 10#u8]

/-- The `probe` (`--boundary`) is at the place `i` of the list `l`, and it is the beginning of the
list or follows a carriage return and a line feed. -/
def BoundaryAt (l probe : List Std.U8) (i : Nat) : Prop :=
  (l.drop i).take probe.length = probe ∧
    (i = 0 ∨ (2 ≤ i ∧ (l.drop (i - 2)).take 2 = [13#u8, 10#u8]))

/-- The list of bytes `ds` writes the number `n` in decimal: digits only, at least one, no zero in
front (except the number zero itself). -/
def WritesDecimal (ds : List Std.U8) (n : Nat) : Prop :=
  ds ≠ [] ∧ (∀ d ∈ ds, IsDigit d = true) ∧ Dec ds = n ∧
    (ds.length = 1 ∨ ∀ d, ds.head? = some d → d.val ≠ 48)

/-- **`content_range` answers exactly what `ContentRangeOf` says, for every list of bytes**: for
`bytes A-B/T` or `bytes A-B/*` (white space as written in `ContentRangeOf`, the numbers in decimal
digits with no sign, `T` digits or `*`, `B` not below `A`, `B + 1` a number) it answers the range
`A` to `B + 1`, with the numbers the digits write; for any other text it answers none.  Not
claimed: that the total `T` is right, or that `B` is inside the blob. -/
def ContentRangeIsTheGrammar : Prop :=
  ∀ v : Slice Std.U8, content_range v ⦃ r =>
    match r with
    | none => ContentRangeOf v.val = none
    | some (s, e) => ContentRangeOf v.val = some (s.val, e.val) ⦄

/-- **An accepted range has at least a byte**: `content_range` answers a range that begins below
where it ends.  So the length of an accepted part, its end minus its beginning, is a number that
is not zero. -/
def ContentRangeIsNeverEmpty : Prop :=
  ∀ v : Slice Std.U8, content_range v ⦃ r =>
    ∀ s e, r = some (s, e) → s.val < e.val ⦄

/-- **`boundary_of` answers the places of the value of the boundary**: when `BoundaryOf` finds a
value, the answer is the places `s` and `e` where it is in the content type (`Win ct s e` is that
value, `s` is below `e`, and `e` is in the text), else none.  So the value has 1 to 200 bytes.  Not
claimed: that the bytes of the value are the ones the RFC allows in a boundary. -/
def BoundaryIsTheValue : Prop :=
  ∀ ct : Slice Std.U8, boundary_of ct ⦃ r =>
    match r with
    | none => BoundaryOf ct.val = none
    | some (s, e) => s.val < e.val ∧ e.val ≤ ct.length ∧
        BoundaryOf ct.val = some (Win ct s.val e.val) ⦄

/-- **`add_range` writes the range as `a-b`**: for a range of at least a byte (`start` below
`end`) it answers `true` and appends to the header value so far a comma (when something follows
`bytes=`, that is, when the value is longer than 6 bytes), `start` in decimal, a `-`, and
`end - 1` (the last byte of the range) in decimal; for a range with no byte it answers `false` and
appends nothing.  Never panics (given room for 45 more bytes in the `Vec`, which holds at most
2^63 bytes): `end - 1` is not taken of an empty range.  Not claimed: that the
whole value is short enough (the shell counts, `MAX_RANGE_HEADER`). -/
def AddRangeWritesTheRange : Prop :=
  ∀ (out : alloc.vec.Vec Std.U8) (start stop : Std.U64), out.val.length + 45 ≤ Std.Usize.max →
    add_range out start stop ⦃ r =>
    (start.val < stop.val →
      r.1 = true ∧ ∃ first last,
        WritesDecimal first start.val ∧ WritesDecimal last (stop.val - 1) ∧
        r.2.val = out.val ++ (if 6 < out.val.length then [44#u8] else []) ++ first ++ [45#u8] ++
          last) ∧
    (¬ start.val < stop.val → r.1 = false ∧ r.2.val = out.val) ⦄

/-- **`take_len` is the smaller of `left` and `avail`.** -/
def TakeLenIsTheMinimum : Prop :=
  ∀ (left : Std.U64) (avail : Std.Usize), take_len left avail ⦃ n =>
    n.val = min left.val avail.val ⦄

/-- **A step through the data of a part stays in the range**: given that the end of the range of
the part, `offset + left`, is a number (it is: the range was accepted), `body_step` takes the
smaller of the bytes at hand and the bytes left, moves the offset by what it took, takes it from
`left`, and the end `offset + left` is the same after.  So the bytes handed out are at the places
`offset` to `offset + take`, inside the range, and a part that is read to its end has handed out
exactly the length of its range. -/
def BodyStepStaysInTheRange : Prop :=
  ∀ (offset left : Std.U64) (avail : Std.Usize), offset.val + left.val ≤ Std.U64.max →
    body_step offset left avail ⦃ b =>
      b.take.val = min left.val avail.val ∧ b.offset.val = offset.val + b.take.val ∧
      b.left.val = left.val - b.take.val ∧ b.offset.val + b.left.val = offset.val + left.val ⦄

/-- **The bytes taken after the data of a part complete the delimiter and its two bytes, and no
more**: with `have` bytes read of the `delimiter` (its length, `\r\n--boundary`) and the two that
follow, `delimiter_take` takes the smaller of the bytes at hand and what is missing, and nothing
when it is all read. -/
def DelimiterTakeFillsTheDelimiter : Prop :=
  ∀ (read delimiter avail : Std.Usize), delimiter_take read delimiter avail ⦃ n =>
    n.val = min avail.val (delimiter.val + 2 - read.val) ⦄

/-- **`delimiter_tail` judges the end of a delimiter exactly**: the text `delimiter` and `--` is
`Done`, the text `delimiter` and a carriage return and a line feed is `Next`, and every other
text (a different delimiter, other bytes after it, a text of another length) is `Bad`. -/
def DelimiterTailIsExact : Prop :=
  ∀ scratch delimiter : Slice Std.U8, delimiter_tail scratch delimiter ⦃ r =>
    (r = Tail.Done ↔ scratch.val = delimiter.val ++ [45#u8, 45#u8]) ∧
    (r = Tail.Next ↔ scratch.val = delimiter.val ++ [13#u8, 10#u8]) ∧
    (r = Tail.Bad ↔ scratch.val ≠ delimiter.val ++ [45#u8, 45#u8] ∧
      scratch.val ≠ delimiter.val ++ [13#u8, 10#u8]) ⦄

/-- **`block_step` ends the headers of a part at the first blank line, and bounds them**: it
answers `Found i` with the blank line at `i`, none before it, and `i` at most 8192 (the block, the
bytes before the blank line, is at most 8 KiB); `Need` when there is no blank line yet and what
was read is at most 8192 bytes; `TooLong` when what was read is longer than 8192 bytes and there
is no blank line at the place 8192 or before.  So a part cannot make the pull hold more than 8 KiB
of headers: after a `Need` it holds at most that. -/
def BlockStepIsTheFirstBlankLine : Prop :=
  ∀ scratch : Slice Std.U8, block_step scratch ⦃ r =>
    match r with
    | Block.Found i => i.val ≤ 8192 ∧ BlankAt scratch.val i.val ∧
        ∀ j, j < i.val → ¬ BlankAt scratch.val j
    | Block.Need => scratch.length ≤ 8192 ∧ ∀ j, ¬ BlankAt scratch.val j
    | Block.TooLong => 8192 < scratch.length ∧ ∀ j, j ≤ 8192 → ¬ BlankAt scratch.val j ⦄

/-- **`preamble_step` finds the first boundary, and bounds the preamble**: it answers `Found end`
when `probe` (`--boundary`) is first at the place `i` (at the beginning, or after a carriage
return and a line feed; `end` is `i` and the length of the probe); `Need` when there is none and
what was read is at most 4096 bytes and the probe; `TooLong` when there is none and it is longer.
So a body of no boundary makes the pull hold at most the preamble cap and one piece more.  The
probe is not empty (it is `--` and the boundary). -/
def PreambleStepIsTheFirstBoundary : Prop :=
  ∀ scratch probe : Slice Std.U8, 0 < probe.length → preamble_step scratch probe ⦃ r =>
    match r with
    | Preamble.Found e => ∃ i, e.val = i + probe.length ∧ BoundaryAt scratch.val probe.val i ∧
        ∀ j, j < i → ¬ BoundaryAt scratch.val probe.val j
    | Preamble.Need => scratch.length ≤ 4096 + probe.length ∧
        ∀ j, ¬ BoundaryAt scratch.val probe.val j
    | Preamble.TooLong => 4096 + probe.length < scratch.length ∧
        ∀ j, ¬ BoundaryAt scratch.val probe.val j ⦄

/-- **A part is accepted exactly when its range is the range asked**: `open_part` of the headers
`block` and the range `want` asked at this place of the request (none when all the ranges
were served) answers `NoRange` when the headers have no valid `Content-Range`, `Extra` when
they have one and nothing is asked any more, `Accepted` and the length of the range when it is
exactly `want` (and has a byte), and `Wrong` with the range it says otherwise.  So the server cannot make the pull
take bytes of another range than the one asked, in the order asked. -/
def OpenPartAcceptsOnlyTheRangeAsked : Prop :=
  ∀ (block : Slice Std.U8) (want : Option (Std.U64 × Std.U64)),
    part_range block ⦃ range =>
      open_part block want ⦃ r =>
        match range, want with
        | none, _ => r = Part.NoRange
        | some _, none => r = Part.Extra
        | some (s, e), some (ws, we) =>
            if s = ws ∧ e = we ∧ s.val < e.val then
              ∃ left, r = Part.Accepted left ∧ left.val = e.val - s.val
            else r = Part.Wrong s e ⦄ ⦄

/-- **`part_range` returns for every block of headers**: no panic, no index outside the block, no
overflow, and the loop over the lines ends, whatever the bytes are.  Not claimed: which line it
reads (the last one named `Content-Range`) or the range it answers (`PartRangeReadsItsLine` says it
for a block of one line); `OpenPartAcceptsOnlyTheRangeAsked` says what is done with the answer. -/
def PartRangeAlwaysReturns : Prop :=
  ∀ block : Slice Std.U8, part_range block ⦃ _ => True ⦄

/-- The thirteen bytes of the name `Content-Range` (as the numbers of the letters, in this case). -/
def ContentRangeName : List Std.U8 :=
  [67#u8, 111#u8, 110#u8, 116#u8, 101#u8, 110#u8, 116#u8, 45#u8, 82#u8, 97#u8, 110#u8, 103#u8, 101#u8]

/-- **`part_range` reads the range of a `Content-Range` line, exactly as `content_range` does**: for
the headers of a part that are one line, `Content-Range:` and then a text `value` (no carriage return in
it), `part_range` answers the range `content_range` gives for that text, and none when it gives none.
So a header `Content-Range: bytes 0-9/100` gives the range 0 to 10, and no text that is not of the form
of `ContentRangeIsTheGrammar` gives a range.  Not claimed: other lines before or after it, a name in
another case or with white space around it (the code reads them too: the tests check), which of two
lines wins (the last one). -/
def PartRangeReadsItsLine : Prop :=
  ∀ (block : Slice Std.U8) (value : List Std.U8), block.val = ContentRangeName ++ 58#u8 :: value →
    (∀ b ∈ value, b.val ≠ 13) → part_range block ⦃ r =>
      match r with
      | none => ContentRangeOf value = none
      | some (s, e) => ContentRangeOf value = some (s.val, e.val) ⦄

end RangeCore
