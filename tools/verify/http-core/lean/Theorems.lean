-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the list of what is proved of crates/http-core.  The statements are in
-- HttpCore/Spec.lean, the proofs in the other files of HttpCore/ (Frame.lean, Head.lean,
-- FindParam.lean, Link.lean).
-- ../../run ends on this file: it fails unless every line `#proved T` below
-- prints "proved: T".
--
-- Why it is needed: Lean checks a proof when it is read, but nothing
-- says that the theorem is the one of the statement or that no `sorry`
-- or new axiom is behind it.  `#proved T` (../../Proved.lean) prints the
-- axioms `T` rests on and fails unless they are the three of Lean and the
-- library functions the crate has no model of (the run prints none for this crate).
--
-- Read before this file: HttpCore/Spec.lean.
import Proved
import HttpCore.Frame
import HttpCore.Head
import HttpCore.FindParam
import HttpCore.Link

-- Each theorem is a proof of the statement of that name in Spec.lean: Lean
-- checks the type of each line below, so Theorems.lean and Spec.lean suffice.
example : HttpCore.ParseHeaderIsTheGrammar :=
  HttpCore.parse_header_is_the_grammar
example : HttpCore.WouldExceedIsExact :=
  HttpCore.would_exceed_is_exact
example : HttpCore.AnswerOfIsExact :=
  HttpCore.answer_of_is_exact
example : HttpCore.ChallengeHeadIsTheGrammar :=
  HttpCore.challenge_head_is_the_grammar
example : HttpCore.FindParamIsTheLastMatch :=
  HttpCore.find_param_is_the_last_match
example : HttpCore.UnquoteIsTheUnescape :=
  HttpCore.unquote_is_the_unescape
example : HttpCore.NextPageNamesAPathOfTheList :=
  HttpCore.next_page_names_a_path_of_the_list
example : HttpCore.NextPageIsTheRelNextLinkOfAPart :=
  HttpCore.next_page_is_the_rel_next_link_of_a_part

#proved HttpCore.parse_header_is_the_grammar
#proved HttpCore.would_exceed_is_exact
#proved HttpCore.answer_of_is_exact
#proved HttpCore.challenge_head_is_the_grammar
#proved HttpCore.find_param_is_the_last_match
#proved HttpCore.unquote_is_the_unescape
#proved HttpCore.next_page_names_a_path_of_the_list
#proved HttpCore.next_page_is_the_rel_next_link_of_a_part
