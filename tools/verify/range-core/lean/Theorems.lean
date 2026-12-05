-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the list of what is proved of crates/range-core.  The statements are in
-- RangeCore/Spec.lean, the proofs in the other files of RangeCore/ (the one-line ones in
-- RangeCore/Claims.lean).
-- ../../run ends on this file: it fails unless every line `#proved T` below
-- prints "proved: T".
--
-- Why it is needed: Lean checks a proof when it is read, but nothing
-- says that the theorem is the one of the statement or that no `sorry`
-- or new axiom is behind it.  `#proved T` (../../Proved.lean) prints the
-- axioms `T` rests on and fails unless they are the three of Lean and the
-- library functions the crate has no model of (the run prints none for this crate).
--
-- Read before this file: RangeCore/Spec.lean.
import Proved
import RangeCore.Claims

-- Each theorem is a proof of the statement of that name in Spec.lean: Lean
-- checks the type of each line below, so Theorems.lean and Spec.lean suffice.
example : RangeCore.ContentRangeIsTheGrammar :=
  RangeCore.content_range_is_the_grammar
example : RangeCore.ContentRangeIsNeverEmpty :=
  RangeCore.content_range_is_never_empty
example : RangeCore.BoundaryIsTheValue :=
  RangeCore.boundary_of_value
example : RangeCore.AddRangeWritesTheRange :=
  RangeCore.add_range_writes_the_range
example : RangeCore.TakeLenIsTheMinimum :=
  RangeCore.take_len_is_the_minimum
example : RangeCore.BodyStepStaysInTheRange :=
  RangeCore.body_step_stays_in_the_range
example : RangeCore.DelimiterTakeFillsTheDelimiter :=
  RangeCore.delimiter_take_fills_the_delimiter
example : RangeCore.DelimiterTailIsExact :=
  RangeCore.delimiter_tail_is_exact
example : RangeCore.BlockStepIsTheFirstBlankLine :=
  RangeCore.block_step_is_the_first_blank_line
example : RangeCore.PreambleStepIsTheFirstBoundary :=
  RangeCore.preamble_step_first_boundary
example : RangeCore.OpenPartAcceptsOnlyTheRangeAsked :=
  RangeCore.open_part_accepts_only_the_range_asked
example : RangeCore.PartRangeAlwaysReturns :=
  RangeCore.part_range_always_returns
example : RangeCore.PartRangeReadsItsLine :=
  RangeCore.part_range_reads_its_line

#proved RangeCore.content_range_is_the_grammar
#proved RangeCore.content_range_is_never_empty
#proved RangeCore.boundary_of_value
#proved RangeCore.add_range_writes_the_range
#proved RangeCore.take_len_is_the_minimum
#proved RangeCore.body_step_stays_in_the_range
#proved RangeCore.delimiter_take_fills_the_delimiter
#proved RangeCore.delimiter_tail_is_exact
#proved RangeCore.block_step_is_the_first_blank_line
#proved RangeCore.preamble_step_first_boundary
#proved RangeCore.open_part_accepts_only_the_range_asked
#proved RangeCore.part_range_always_returns
#proved RangeCore.part_range_reads_its_line
