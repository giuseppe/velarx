-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the list of what is proved of crates/inline-core.  The statement is in
-- InlineCore/Spec.lean, the proof in InlineCore/Claims.lean.
-- ../../run ends on this file: it fails unless every line `#proved T` below prints "proved: T".
--
-- Why it is needed: Lean checks a proof when it is read, but nothing says that the theorem is the
-- one of the statement or that no `sorry` or new axiom is behind it.  `#proved T`
-- (../../Proved.lean) prints the axioms `T` rests on and fails unless they are the three of Lean
-- and the library functions the crate has no model of (the run prints none for this crate).
--
-- Read before this file: InlineCore/Spec.lean.
import Proved
import InlineCore.Claims

example : InlineCore.TheInlineThreshold := InlineCore.inline_threshold

#proved InlineCore.inline_threshold
