-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the claims of Spec.lean that are one line, each the
-- theorem of another file under the name of the claim; the others are in Grammar.lean
-- (`content_range_is_the_grammar`, `content_range_is_never_empty`), Boundary.lean
-- (`boundary_of_value`), Header.lean (`add_range_writes_the_range`), Steps.lean
-- (`preamble_step_first_boundary`) and Lines.lean (`part_range_always_returns`,
-- `open_part_accepts_only_the_range_asked`).
--
-- Why it is needed: ../Theorems.lean names one theorem for each claim of Spec.lean, in the order
-- of Spec.lean; the claims about the small arithmetic and search steps are proved where the step
-- is read (Steps.lean), and these lines give them the name of the claim.
--
-- Read before this file: Spec.lean, then Steps.lean.
import RangeCore.Steps
import RangeCore.Grammar
import RangeCore.Header
import RangeCore.Boundary
import RangeCore.Lines

open Aeneas Aeneas.Std Result velarx_range_core

namespace RangeCore

/-- `take_len` is the smaller of its two numbers. -/
theorem take_len_is_the_minimum : TakeLenIsTheMinimum :=
  fun left avail => take_len_spec left avail

/-- A step through the data of a part stays in the range. -/
theorem body_step_stays_in_the_range : BodyStepStaysInTheRange :=
  fun offset left avail fits => body_step_stays offset left avail fits

/-- The bytes taken after a part complete the delimiter and its two bytes. -/
theorem delimiter_take_fills_the_delimiter : DelimiterTakeFillsTheDelimiter :=
  fun read delimiter avail => delimiter_take_fills read delimiter avail

/-- `delimiter_tail` judges the end of a delimiter exactly. -/
theorem delimiter_tail_is_exact : DelimiterTailIsExact :=
  fun scratch delimiter => delimiter_tail_exact scratch delimiter

/-- `block_step` ends the headers at the first blank line and bounds them. -/
theorem block_step_is_the_first_blank_line : BlockStepIsTheFirstBlankLine :=
  fun scratch => block_step_first_blank scratch

end RangeCore
