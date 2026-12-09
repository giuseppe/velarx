-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the corollaries that join a budget to the frames of an exchange: with the budget of the ranges (of the chunks) no exchange accepts more than their sum.
-- Why it is needed: the claims of the other files are about one function or one invariant; these two put them together.
-- Read before this file: Spec.lean, Frames.lean, Sums.lean.
-- Notation: `f x ⦃ r => P r ⦄` is "the Rust `f` returns on `x`, with no panic and no endless loop, and its answer `r` satisfies `P`"; `step as ⟨ x, hx ⟩` runs one line of a Rust function and names its result `x` and what is known of it `hx`; `scalar_tac` and `omega` prove facts about machine numbers by arithmetic; `x.val` is the number a machine integer holds.
import Steps
import XchgCore.Spec
import XchgCore.Frames
import XchgCore.Sums
import XchgCore.Streams
import XchgCore.Places
import XchgCore.Chunks
open Aeneas Aeneas.Std Result velarx_xchg_core
namespace XchgCore

theorem no_more_than_the_ranges_is_accepted : NoMoreThanTheRangesIsAccepted := by
  intro ranges b0 s evs hb h
  have := (no_more_is_accepted_than_asked b0 s evs h)
  have hv := the_budget_of_ranges ranges
  rw [hb, WP.spec_ok] at hv
  omega

theorem no_more_than_the_chunks_is_accepted : NoMoreThanTheChunksIsAccepted := by
  intro chunks b0 s evs hb h
  have := (no_more_is_accepted_than_asked b0 s evs h)
  have hv := the_budget_of_chunks chunks
  rw [hb, WP.spec_ok] at hv
  omega
end XchgCore
