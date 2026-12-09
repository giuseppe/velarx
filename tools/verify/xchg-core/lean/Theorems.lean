-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the list of what is proved of crates/xchg-core.  The statements are in
-- XchgCore/Spec.lean, the proofs in the other files of XchgCore/.
-- ../../run ends on this file: it fails unless every line `#proved T` below prints "proved: T".
--
-- Why it is needed: Lean checks a proof when it is read, but nothing says that a theorem is the
-- one of the statement or that no `sorry` or new axiom is behind it.  `#proved T`
-- (../../Proved.lean) prints the axioms `T` rests on and fails unless they are the three of Lean
-- and the library functions the crate has no model of (the run prints none for this crate).
--
-- Read before this file: XchgCore/Spec.lean.
import Proved
import XchgCore.Claims

example : XchgCore.DataIsTakenFromTheBudget := XchgCore.data_is_taken_from_the_budget
example : XchgCore.OnlyAnEmptyReplyOrErrorEnds := XchgCore.only_an_empty_reply_or_error_ends
example : XchgCore.AuthRequestsChangeNothing := XchgCore.auth_requests_change_nothing
example : XchgCore.OnlyTheDaemonSendsRequests := XchgCore.only_the_daemon_sends_requests
example : XchgCore.NothingIsReadAfterTheEnd := XchgCore.nothing_is_read_after_the_end
example : XchgCore.ARefusalChangesNothing := XchgCore.a_refusal_changes_nothing
example : XchgCore.APayloadIsReadOnce := XchgCore.a_payload_is_read_once
example : XchgCore.NoMoreIsAcceptedThanAsked := XchgCore.no_more_is_accepted_than_asked
example : XchgCore.TheFramesOfAnExchange := XchgCore.the_frames_of_an_exchange
example : XchgCore.EveryPayloadIsReadBeforeTheEnd := XchgCore.every_payload_is_read_before_the_end
example : XchgCore.TheNextPieceOfAStream := XchgCore.the_next_piece_of_a_stream
example : XchgCore.AStreamIsWholeOrNotDone := XchgCore.a_stream_is_whole_or_not_done
example : XchgCore.TheOneFrameAnswer := XchgCore.the_one_frame_answer
example : XchgCore.TheBudgetOfRanges := XchgCore.the_budget_of_ranges
example : XchgCore.TheRangesAreTheOnlyPlaces := XchgCore.the_ranges_are_the_only_places
example : XchgCore.NoMoreThanTheRangesIsAccepted := XchgCore.no_more_than_the_ranges_is_accepted
example : XchgCore.TheBudgetOfChunks := XchgCore.the_budget_of_chunks
example : XchgCore.ASlotIsTheChunk := XchgCore.a_slot_is_the_chunk
example : XchgCore.AChunkIsTakenOnceAtItsSize := XchgCore.chunk_frame_answers
example : XchgCore.AChunkComesOnce := XchgCore.a_chunk_comes_once
example : XchgCore.NoMoreThanTheChunksIsAccepted := XchgCore.no_more_than_the_chunks_is_accepted
example : XchgCore.ThePiecesOfAPush := XchgCore.the_pieces_of_a_push
example : XchgCore.OnlyPull := XchgCore.only_pull
example : XchgCore.TheAuthorizationAnswer := XchgCore.the_authorization_answer

#proved XchgCore.data_is_taken_from_the_budget
#proved XchgCore.only_an_empty_reply_or_error_ends
#proved XchgCore.auth_requests_change_nothing
#proved XchgCore.only_the_daemon_sends_requests
#proved XchgCore.nothing_is_read_after_the_end
#proved XchgCore.a_refusal_changes_nothing
#proved XchgCore.a_payload_is_read_once
#proved XchgCore.no_more_is_accepted_than_asked
#proved XchgCore.the_frames_of_an_exchange
#proved XchgCore.every_payload_is_read_before_the_end
#proved XchgCore.the_next_piece_of_a_stream
#proved XchgCore.a_stream_is_whole_or_not_done
#proved XchgCore.the_one_frame_answer
#proved XchgCore.the_budget_of_ranges
#proved XchgCore.the_ranges_are_the_only_places
#proved XchgCore.no_more_than_the_ranges_is_accepted
#proved XchgCore.the_budget_of_chunks
#proved XchgCore.a_slot_is_the_chunk
#proved XchgCore.chunk_frame_answers
#proved XchgCore.a_chunk_comes_once
#proved XchgCore.no_more_than_the_chunks_is_accepted
#proved XchgCore.the_pieces_of_a_push
#proved XchgCore.only_pull
#proved XchgCore.the_authorization_answer
