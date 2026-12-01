-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the list of what is proved of crates/notify-core.  The statements are in
-- NotifyCore/Spec.lean, the proofs in NotifyCore/Allows.lean and NotifyCore/Filters.lean (which
-- use the files before them in NotifyCore/).
-- ../../run ends on this file: it fails unless every line `#proved T` below prints "proved: T".
--
-- Why it is needed: Lean checks a proof when it is read, but nothing says that the theorem is the
-- one of the statement or that no `sorry` or new axiom is behind it.  `#proved T`
-- (../../Proved.lean) prints the axioms `T` rests on and fails unless they are the three of Lean
-- and the library functions the crate has no model of (the run prints none for this crate).
--
-- Read before this file: NotifyCore/Spec.lean.
import Proved
import NotifyCore.Filters

-- Each theorem is a proof of the statement of that name in Spec.lean: Lean checks the type of each
-- line below, so Theorems.lean and Spec.lean suffice.
example : NotifyCore.AllowedIsWhatItSays :=
  NotifyCore.allowed_is_what_it_says
example : NotifyCore.TheEnginesNamesAreNeverAllowed :=
  NotifyCore.the_engines_names_are_never_allowed
example : NotifyCore.FilterIsTheAllowedLines :=
  NotifyCore.filter_is_the_allowed_lines

#proved NotifyCore.allowed_is_what_it_says
#proved NotifyCore.the_engines_names_are_never_allowed
#proved NotifyCore.filter_is_the_allowed_lines
