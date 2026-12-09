-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the name of the proof of each claim of Spec.lean.
-- Why it is needed: Theorems.lean ties each claim to a theorem by name.
-- Read before this file: Spec.lean.
-- Notation: as in Spec.lean.
import Steps
import FetchwalkCore.Spec
import FetchwalkCore.Tables
import FetchwalkCore.Wanted
import FetchwalkCore.Offer
import FetchwalkCore.Count
import FetchwalkCore.Layers
import FetchwalkCore.Finish
open Aeneas Aeneas.Std Result velarx_fetchwalk_core
namespace FetchwalkCore
theorem the_fetchers_asked : TheFetchersAsked := asks_says
theorem the_files_wanted : TheFilesWanted := wanted_says
theorem the_offer : TheOffer := offer_says
theorem a_file_is_taken_once : AFileIsTakenOnce := a_file_is_taken_once_proved
theorem the_count_of_an_object : TheCountOfAnObject := count_says
theorem the_highest_is_counted : TheHighestIsCounted := highest_counted_proved
theorem the_bytes_lost : TheBytesLost := lost_says
theorem the_tripping : TheTripping := tripped_says
theorem the_end_of_a_call : TheEndOfACall := after_call_says
theorem the_end_of_a_batch : TheEndOfABatch := finish_says
theorem the_fetchers_told : TheFetchersTold := tells_says
theorem the_place_of_a_layer : ThePlaceOfALayer := place_says
theorem a_put_layer_is_there_once : APutLayerIsThereOnce := put_says
theorem the_reply_of_a_probe : TheReplyOfAProbe := reply_place_says
theorem the_layers_without : TheLayersWithout := without_says
theorem the_layers_asked : TheLayersAsked := asked_says
theorem the_merge_of_a_reply : TheMergeOfAReply := merge_says
end FetchwalkCore
