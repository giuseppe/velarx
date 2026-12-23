-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the list of what is proved of crates/signed-core.  The statements are
-- in SignedCore/Spec.lean; the proofs are in SignedCore/ClaimsOf*.lean, which use what
-- Bytes.lean, Layout.lean and LayoutIfOk.lean say of the functions of the crate.
-- ../../run ends on this file: it fails unless every line `#proved T` below prints "proved: T".
--
-- Why it is needed: Lean checks a proof when it is read, but nothing says that the theorem is the
-- one of the statement or that no `sorry` or new axiom is behind it.  `#proved T`
-- (../../Proved.lean) prints the axioms `T` rests on and fails unless they are the three of Lean
-- and the library functions the crate has no model of (there are none).
--
-- Read before this file: SignedCore/Spec.lean.
import Proved
import SignedCore.ClaimsOfStatements
import SignedCore.ClaimsOfExamples

-- Each theorem is a proof of the statement of that name in Spec.lean: Lean checks the type of each
-- line below, so Theorems.lean and Spec.lean suffice.
example : SignedCore.EachKindIsInjective :=
  SignedCore.each_kind_is_injective
example : SignedCore.StatementsOfTwoKindsDiffer :=
  SignedCore.statements_of_two_kinds_differ
example : SignedCore.WorkedExamples :=
  SignedCore.worked_examples

#proved SignedCore.each_kind_is_injective
#proved SignedCore.statements_of_two_kinds_differ
#proved SignedCore.worked_examples
