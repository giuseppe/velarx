-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the claims of Spec.lean, one theorem for each, in the order
-- of Spec.lean.
--
-- Why it is needed: ../Theorems.lean names what is proved; the proofs are here.  They are short
-- because the work is in the files before this one: Position.lean, Spans.lean, Sums.lean,
-- Digits.lean and Batches.lean.
--
-- Read before this file: Spec.lean, then the files above.
--
-- Notation: `WP.spec_mono h f` is "use what `h` says of the function, and `f` to show that it is
-- enough".
import TocCore.Batches
import TocCore.Position

open Aeneas Aeneas.Std Result velarx_toc_core

namespace TocCore

/-- `parse_numbers` reads exactly the grammar of a position. -/
theorem parse_numbers_is_the_grammar : ParseNumbersIsTheGrammar :=
  parse_numbers_val

/-- `metadata_span` is the range of the annotation, if it can be fetched. -/
theorem metadata_span_is_the_range : MetadataSpanIsTheRange :=
  fun offset length blob => metadata_span_val offset length blob

/-- `metadata_fetch` decides by the rule. -/
theorem metadata_fetch_is_the_rule : MetadataFetchIsTheRule :=
  fun first second => metadata_fetch_val first second

/-- `sum_within` is the sum against the cap. -/
theorem sum_within_is_the_sum : SumWithinIsTheSum :=
  sum_within_val

/-- `total_bytes` is the sum of the ranges, cut at the largest `u64`. -/
theorem total_bytes_is_the_sum : TotalBytesIsTheSum :=
  total_bytes_val

/-- `batch_target` is in the limits. -/
theorem batch_target_is_in_the_limits : BatchTargetIsInTheLimits :=
  batch_target_val

/-- The cuts of `batch_ends` are cuts of the ranges and no batch has more ranges than a request
may have. -/
theorem batch_ends_cut_the_ranges : BatchEndsCutTheRanges :=
  fun ranges target per_request header_cap =>
    WP.spec_mono (batch_ends_val ranges target per_request header_cap)
      (fun _ done => ⟨done.1, fun batch in_batches => (done.2 batch in_batches).1⟩)

/-- A batch of two ranges or more is below the target without its last range. -/
theorem batches_stay_below_the_target : BatchesStayBelowTheTarget :=
  fun ranges target per_request header_cap =>
    WP.spec_mono (batch_ends_val ranges target per_request header_cap)
      (fun _ done batch in_batches => (done.2 batch in_batches).2.1)

/-- A batch of two ranges or more has a header within the cap. -/
theorem batch_headers_stay_within_the_cap : BatchHeadersStayWithinTheCap :=
  fun ranges target per_request header_cap below =>
    WP.spec_mono (batch_ends_val ranges target per_request header_cap)
      (fun _ done batch in_batches => (done.2 batch in_batches).2.2 below)

end TocCore
