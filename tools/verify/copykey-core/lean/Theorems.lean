-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the list of what is proved of crates/copykey-core.  The statements are in
-- CopykeyCore/Spec.lean, the proofs in the other files of CopykeyCore/ (the end of them is
-- CopykeyCore/Claims.lean).
-- ../../run ends on this file: it fails unless every line `#proved T` below prints "proved: T".
--
-- Why it is needed: Lean checks a proof when it is read, but nothing says that the theorem is the
-- one of the statement or that no `sorry` or new axiom is behind it.  `#proved T`
-- (../../Proved.lean) prints the axioms `T` rests on and fails unless they are the three of Lean
-- and the library functions the crate has no model of (there are none).
--
-- Read before this file: CopykeyCore/Spec.lean.
import Proved
import CopykeyCore.Claims

example : CopykeyCore.ParamsAreWritten := CopykeyCore.params_are_written
example : CopykeyCore.ARecordIsWritten := CopykeyCore.a_record_is_written
example : CopykeyCore.ABlockHeadIsWritten := CopykeyCore.a_block_head_is_written
example : CopykeyCore.NoTwoContentsShareTheBytes := CopykeyCore.no_two_contents_share_the_bytes
example : CopykeyCore.NoTwoInputsShareTheBytes := CopykeyCore.no_two_inputs_share_the_bytes
example : CopykeyCore.TheStepsAreWrittenInTurn := CopykeyCore.the_steps_are_written_in_turn

#proved CopykeyCore.params_are_written
#proved CopykeyCore.a_record_is_written
#proved CopykeyCore.a_block_head_is_written
#proved CopykeyCore.no_two_contents_share_the_bytes
#proved CopykeyCore.no_two_inputs_share_the_bytes
#proved CopykeyCore.the_steps_are_written_in_turn
