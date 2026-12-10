-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the list of what is proved of crates/volspec-core.  The statements are in
-- VolspecCore/Spec.lean; the proofs are in the other files of VolspecCore/ (Names.lean, Writer.lean,
-- Reader.lean, Subpath.lean, CsvFacts.lean, ParseOptions.lean, Clean.lean, Validate.lean, FromValues.lean, Total.lean, which use Basics.lean and the others).
-- ../../run ends on this file: it fails unless every line `#proved T` below prints "proved: T".
--
-- Why it is needed: Lean checks a proof when it is read, but nothing says that the theorem is the
-- one of the statement or that no `sorry` or new axiom is behind it.  `#proved T`
-- (../../Proved.lean) prints the axioms `T` rests on and fails unless they are the three of Lean
-- and the library functions the crate has no model of (there are none).
--
-- Read before this file: VolspecCore/Spec.lean.
import Proved
import VolspecCore.Names
import VolspecCore.Writer
import VolspecCore.Reader
import VolspecCore.Subpath
import VolspecCore.ParseOptions
import VolspecCore.Clean
import VolspecCore.FromValues
import VolspecCore.Total
import VolspecCore.Propagation

-- Each theorem is a proof of the statement of that name in Spec.lean: Lean checks the type of each
-- line below, so Theorems.lean and Spec.lean suffice.
example : VolspecCore.WrittenFieldsAreRead :=
  VolspecCore.written_fields_are_read
example : VolspecCore.ARecordHasOneReading :=
  VolspecCore.a_record_has_one_reading
example : VolspecCore.PushFieldWritesTheField :=
  VolspecCore.push_field_writes_the_field
example : VolspecCore.PushingAFieldAddsThatField :=
  VolspecCore.pushing_a_field_adds_that_field
example : VolspecCore.FieldsReadTheRecord :=
  VolspecCore.fields_read_the_record
example : VolspecCore.ValidSubpathIsExact :=
  VolspecCore.valid_subpath_is_exact
example : VolspecCore.ASubpathHasOneCut :=
  VolspecCore.a_subpath_has_one_cut
example : VolspecCore.ValidVolumeNameIsExact :=
  VolspecCore.valid_volume_name_is_exact
example : VolspecCore.OptionsAreExactlyTheTable :=
  VolspecCore.options_are_exactly_the_table
example : VolspecCore.OptionsChangeOnlyWhatTheTableSays :=
  VolspecCore.options_change_only_what_the_table_says
example : VolspecCore.CleanTargetCleansAsGoDoes :=
  VolspecCore.clean_target_cleans_as_go_does
example : VolspecCore.AcceptedTargetIsClean :=
  VolspecCore.accepted_target_is_clean
example : VolspecCore.ValidateRefusesExactlyTheseMounts :=
  VolspecCore.validate_refuses_exactly_these_mounts
example : VolspecCore.FromValuesKeepsTheValues :=
  VolspecCore.from_values_keeps_the_values
example : VolspecCore.FromValuesBuildsOnlyAllowedMounts :=
  VolspecCore.from_values_builds_only_allowed_mounts
example : VolspecCore.ThePropagationWordsAreTheirNames :=
  VolspecCore.the_propagation_words_are_their_names
example : VolspecCore.TheVolumeIsCutAtItsColons :=
  VolspecCore.the_volume_is_cut_at_its_colons
example : VolspecCore.TheParsersAnswerOnlyAllowedMounts :=
  VolspecCore.the_parsers_answer_only_allowed_mounts

#proved VolspecCore.written_fields_are_read
#proved VolspecCore.a_record_has_one_reading
#proved VolspecCore.push_field_writes_the_field
#proved VolspecCore.pushing_a_field_adds_that_field
#proved VolspecCore.fields_read_the_record
#proved VolspecCore.valid_subpath_is_exact
#proved VolspecCore.a_subpath_has_one_cut
#proved VolspecCore.valid_volume_name_is_exact
#proved VolspecCore.options_are_exactly_the_table
#proved VolspecCore.options_change_only_what_the_table_says
#proved VolspecCore.clean_target_cleans_as_go_does
#proved VolspecCore.accepted_target_is_clean
#proved VolspecCore.validate_refuses_exactly_these_mounts
#proved VolspecCore.from_values_keeps_the_values
#proved VolspecCore.from_values_builds_only_allowed_mounts
#proved VolspecCore.the_parsers_answer_only_allowed_mounts
#proved VolspecCore.the_propagation_words_are_their_names
#proved VolspecCore.the_volume_is_cut_at_its_colons
