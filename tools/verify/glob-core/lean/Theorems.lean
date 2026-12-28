-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the list of what is proved of crates/glob-core.  The statements are in
-- GlobCore/Spec.lean, the proofs in the other files of GlobCore/ (the end of them is
-- GlobCore/Claims.lean).
-- ../../run ends on this file: it fails unless every line `#proved T` below prints "proved: T".
--
-- Why it is needed: Lean checks a proof when it is read, but nothing says that a theorem is the
-- one of the statement or that no `sorry` or new axiom is behind it.  `#proved T`
-- (../../Proved.lean) prints the axioms `T` rests on and fails unless they are the three of Lean
-- and the library functions the crate has no model of (the run prints none for this crate).
--
-- Read before this file: GlobCore/Spec.lean.
import Proved
import GlobCore.Claims

example : GlobCore.ClassReturns := GlobCore.class_returns
example : GlobCore.GlobReturns := GlobCore.glob_returns
example : GlobCore.GlobIsTheReference := GlobCore.glob_is_the_reference
example : GlobCore.TheClassIsGos := GlobCore.the_class_is_gos
example : GlobCore.AnExclamationMarkIsAMember := GlobCore.an_exclamation_mark_is_a_member
example : GlobCore.AFirstBracketIsAMember := GlobCore.a_first_bracket_is_a_member
example : GlobCore.ACaretNegates := GlobCore.a_caret_negates
example : GlobCore.WithoutClassesABracketIsItself := GlobCore.without_classes_a_bracket_is_itself
example : GlobCore.MatchPartsIsTheReference := GlobCore.match_parts_is_the_reference
example : GlobCore.IgnoredIsTheReference := GlobCore.ignored_is_the_reference
example : GlobCore.MayTakeBackReturns := GlobCore.may_take_back_returns
example : GlobCore.NothingTakenBackIsMissed := GlobCore.nothing_taken_back_is_missed
example : GlobCore.ADotDotOnlyLeads := GlobCore.a_dot_dot_only_leads

#proved GlobCore.class_returns
#proved GlobCore.glob_returns
#proved GlobCore.glob_is_the_reference
#proved GlobCore.the_class_is_gos
#proved GlobCore.an_exclamation_mark_is_a_member
#proved GlobCore.a_first_bracket_is_a_member
#proved GlobCore.a_caret_negates
#proved GlobCore.without_classes_a_bracket_is_itself
#proved GlobCore.match_parts_is_the_reference
#proved GlobCore.ignored_is_the_reference
#proved GlobCore.may_take_back_returns
#proved GlobCore.nothing_taken_back_is_missed
#proved GlobCore.a_dot_dot_only_leads
