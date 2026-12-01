-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the list of what is proved of the model of the rules of NRI written by
-- hand (not of the Rust code of crates/nri-core, which is not translated).  The statements are in
-- NriModel/Spec.lean, the proofs in NriModel/MergeClaims.lean and NriModel/PolicyClaims.lean.
-- ../../run ends on this file: it fails unless every line `#proved T` below prints "proved: T".
--
-- Why it is needed: Lean checks a proof when it is read, but nothing says that the theorem is the
-- one of the statement or that no `sorry` or new axiom is behind it.  `#proved T`
-- (../../Proved.lean) prints the axioms `T` rests on and fails unless they are the three of
-- Lean.
--
-- Read before this file: NriModel/Spec.lean.
import Proved
import NriModel.MergeClaims
import NriModel.PolicyClaims

example : NriModel.MergeCommutesWhenDisjoint :=
  NriModel.merge_commutes_when_disjoint
example : NriModel.AnOwnedKeyCannotBeSet :=
  NriModel.an_owned_key_cannot_be_set
example : NriModel.OnlyTheRemoverSetsAgain :=
  NriModel.only_the_remover_sets_again
example : NriModel.AKeyTwiceInOneAnswerConflicts :=
  NriModel.a_key_twice_in_one_answer_conflicts
example : NriModel.ARemovalTakesBack :=
  NriModel.a_removal_takes_back
example : NriModel.ARemovalOfWhatNobodyOwnsIsFree :=
  NriModel.a_removal_of_what_nobody_owns_is_free
example : NriModel.AReplacementTakesOver :=
  NriModel.a_replacement_takes_over
example : NriModel.PolicyKeepsInvariants :=
  NriModel.policy_keeps_invariants

#proved NriModel.merge_commutes_when_disjoint
#proved NriModel.an_owned_key_cannot_be_set
#proved NriModel.only_the_remover_sets_again
#proved NriModel.a_key_twice_in_one_answer_conflicts
#proved NriModel.a_removal_takes_back
#proved NriModel.a_removal_of_what_nobody_owns_is_free
#proved NriModel.a_replacement_takes_over
#proved NriModel.policy_keeps_invariants
