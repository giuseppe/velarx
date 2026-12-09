-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the list of what is proved of crates/fetchwalk-core.  The statements are in
-- FetchwalkCore/Spec.lean, the proofs in the other files of FetchwalkCore/.
-- ../../run ends on this file: it fails unless every line `#proved T` below prints "proved: T".
--
-- Why it is needed: Lean checks a proof when it is read, but nothing says that a theorem is the
-- one of the statement or that no `sorry` or new axiom is behind it.  `#proved T`
-- (../../Proved.lean) prints the axioms `T` rests on and fails unless they are the three of Lean
-- and the library functions the crate has no model of (the run prints none for this crate).
--
-- Read before this file: FetchwalkCore/Spec.lean.
import Proved
import FetchwalkCore.Claims

example : FetchwalkCore.TheFetchersAsked := FetchwalkCore.the_fetchers_asked
example : FetchwalkCore.TheFilesWanted := FetchwalkCore.the_files_wanted
example : FetchwalkCore.TheOffer := FetchwalkCore.the_offer
example : FetchwalkCore.AFileIsTakenOnce := FetchwalkCore.a_file_is_taken_once
example : FetchwalkCore.TheCountOfAnObject := FetchwalkCore.the_count_of_an_object
example : FetchwalkCore.TheHighestIsCounted := FetchwalkCore.the_highest_is_counted
example : FetchwalkCore.TheBytesLost := FetchwalkCore.the_bytes_lost
example : FetchwalkCore.TheTripping := FetchwalkCore.the_tripping
example : FetchwalkCore.TheEndOfACall := FetchwalkCore.the_end_of_a_call
example : FetchwalkCore.TheEndOfABatch := FetchwalkCore.the_end_of_a_batch
example : FetchwalkCore.TheFetchersTold := FetchwalkCore.the_fetchers_told
example : FetchwalkCore.ThePlaceOfALayer := FetchwalkCore.the_place_of_a_layer
example : FetchwalkCore.APutLayerIsThereOnce := FetchwalkCore.a_put_layer_is_there_once
example : FetchwalkCore.TheReplyOfAProbe := FetchwalkCore.the_reply_of_a_probe
example : FetchwalkCore.TheLayersWithout := FetchwalkCore.the_layers_without
example : FetchwalkCore.TheLayersAsked := FetchwalkCore.the_layers_asked
example : FetchwalkCore.TheMergeOfAReply := FetchwalkCore.the_merge_of_a_reply

#proved FetchwalkCore.the_fetchers_asked
#proved FetchwalkCore.the_files_wanted
#proved FetchwalkCore.the_offer
#proved FetchwalkCore.a_file_is_taken_once
#proved FetchwalkCore.the_count_of_an_object
#proved FetchwalkCore.the_highest_is_counted
#proved FetchwalkCore.the_bytes_lost
#proved FetchwalkCore.the_tripping
#proved FetchwalkCore.the_end_of_a_call
#proved FetchwalkCore.the_end_of_a_batch
#proved FetchwalkCore.the_fetchers_told
#proved FetchwalkCore.the_place_of_a_layer
#proved FetchwalkCore.a_put_layer_is_there_once
#proved FetchwalkCore.the_reply_of_a_probe
#proved FetchwalkCore.the_layers_without
#proved FetchwalkCore.the_layers_asked
#proved FetchwalkCore.the_merge_of_a_reply
