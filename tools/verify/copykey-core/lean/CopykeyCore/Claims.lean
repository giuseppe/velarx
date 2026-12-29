-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the claims of Spec.lean.
-- Read before this file: Spec.lean, Written.lean, Unique.lean.
import CopykeyCore.Unique

open Aeneas Aeneas.Std Result velarx_copykey_core

namespace CopykeyCore

theorem params_are_written : ParamsAreWritten := fun p out room => encode_params_writes p out room

theorem a_record_is_written : ARecordIsWritten := fun r out room => encode_record_writes r out room

theorem a_block_head_is_written : ABlockHeadIsWritten :=
  fun offset len out room => encode_block_head_writes offset len out room

theorem no_two_contents_share_the_bytes : NoTwoContentsShareTheBytes :=
  fun bs cs same => blocks_read_one_way bs cs same

theorem no_two_inputs_share_the_bytes : NoTwoInputsShareTheBytes := by
  intro p q rs ss same
  obtain ⟨params, records⟩ := params_ends _ _ _ _ same
  exact ⟨params, records_read_one_way _ _ records⟩

theorem records_in_turn (rs : List Record) :
    Writes (fun o => rs.foldlM (fun buf rec => encode_record rec buf) o)
      (rs.map EncRecord).flatten := by
  induction rs with
  | nil =>
    intro o room
    simp [List.foldlM_nil, pure]
  | cons r rs ih =>
    have both := Writes.seq (encode_record_writes r) ih
    simpa only [List.foldlM_cons, List.map_cons, List.flatten_cons] using both

theorem the_steps_are_written_in_turn : TheStepsAreWrittenInTurn := by
  intro p rs out empty room
  have both := Writes.seq (encode_params_writes p) (records_in_turn rs)
  have run := both out (by simpa [empty, Key] using room)
  have nothing : Bytes out.val = [] := by rw [empty]; rfl
  rw [nothing, List.nil_append] at run
  exact run

end CopykeyCore
