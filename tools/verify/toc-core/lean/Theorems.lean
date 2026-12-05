-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the list of what is proved of crates/toc-core.  The statements are in
-- TocCore/Spec.lean, the proofs in TocCore/Claims.lean (which uses the files before it in
-- TocCore/).
-- ../../run ends on this file: it fails unless every line `#proved T` below
-- prints "proved: T".
--
-- Why it is needed: Lean checks a proof when it is read, but nothing
-- says that the theorem is the one of the statement or that no `sorry`
-- or new axiom is behind it.  `#proved T` (../../Proved.lean) prints the
-- axioms `T` rests on and fails unless they are the three of Lean and the
-- library functions the crate has no model of (the run prints none for this crate).
--
-- Read before this file: TocCore/Spec.lean.
import Proved
import TocCore.Claims

-- Each theorem is a proof of the statement of that name in Spec.lean: Lean
-- checks the type of each line below, so Theorems.lean and Spec.lean suffice.
example : TocCore.ParseNumbersIsTheGrammar :=
  TocCore.parse_numbers_is_the_grammar
example : TocCore.MetadataSpanIsTheRange :=
  TocCore.metadata_span_is_the_range
example : TocCore.MetadataFetchIsTheRule :=
  TocCore.metadata_fetch_is_the_rule
example : TocCore.SumWithinIsTheSum :=
  TocCore.sum_within_is_the_sum
example : TocCore.TotalBytesIsTheSum :=
  TocCore.total_bytes_is_the_sum
example : TocCore.BatchTargetIsInTheLimits :=
  TocCore.batch_target_is_in_the_limits
example : TocCore.BatchEndsCutTheRanges :=
  TocCore.batch_ends_cut_the_ranges
example : TocCore.BatchesStayBelowTheTarget :=
  TocCore.batches_stay_below_the_target
example : TocCore.BatchHeadersStayWithinTheCap :=
  TocCore.batch_headers_stay_within_the_cap

#proved TocCore.parse_numbers_is_the_grammar
#proved TocCore.metadata_span_is_the_range
#proved TocCore.metadata_fetch_is_the_rule
#proved TocCore.sum_within_is_the_sum
#proved TocCore.total_bytes_is_the_sum
#proved TocCore.batch_target_is_in_the_limits
#proved TocCore.batch_ends_cut_the_ranges
#proved TocCore.batches_stay_below_the_target
#proved TocCore.batch_headers_stay_within_the_cap
