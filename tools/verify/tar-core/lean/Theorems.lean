-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the list of what is proved of crates/tar-core.  The statements are in
-- TarCore/Spec.lean, the proofs in TarCore/Flags.lean, Sizes.lean, Magics.lean, Names.lean and Confine.lean.
-- ../../run ends on this file: it fails unless every line `#proved T` below
-- prints "proved: T".
--
-- Why it is needed: Lean checks a proof when it is read, but nothing
-- says that the theorem is the one of the statement or that no `sorry`
-- or new axiom is behind it.  `#proved T` (../../Proved.lean) prints the
-- axioms `T` rests on and fails unless they are the three of Lean and the
-- library functions the crate has no model of (the run prints none for this crate).
--
-- Read before this file: TarCore/Spec.lean.
import Proved
import TarCore.Flags
import TarCore.Sizes
import TarCore.Magics
import TarCore.Names
import TarCore.Confine

-- Each theorem is a proof of the statement of that name in Spec.lean: Lean
-- checks the type of each line below, so Theorems.lean and Spec.lean suffice.
example : TarCore.ClassifyReadsTheTable :=
  TarCore.classify_reads_the_table
example : TarCore.ClassifyAcceptsExactlyTheListedFlags :=
  TarCore.classify_accepts_exactly_the_listed_flags
example : TarCore.SettleKindTurnsOnlyOldStyleNamesIntoDirectories :=
  TarCore.settle_kind_turns_only_old_style_names_into_directories
example : TarCore.OnlyARegularFileHasData :=
  TarCore.only_a_regular_file_has_data
example : TarCore.AnOldStyleDirectoryHasNoData :=
  TarCore.an_old_style_directory_has_no_data
example : TarCore.SourceIsGnuThenPaxThenHeader :=
  TarCore.source_is_gnu_then_pax_then_header
example : TarCore.ExtensionSizeCapAndPadding :=
  TarCore.extension_size_cap_and_padding
example : TarCore.ExtensionsAreBounded :=
  TarCore.extensions_are_bounded
example : TarCore.StepIsTheSmallerOfTheTwo :=
  TarCore.step_is_the_smaller_of_the_two
example : TarCore.ConsumeSubtractsWithoutUnderflow :=
  TarCore.consume_subtracts_without_underflow
example : TarCore.ModeBitsAreTheLow12Bits :=
  TarCore.mode_bits_are_the_low_12_bits
example : TarCore.IdsFitOrAreRefused :=
  TarCore.ids_fit_or_are_refused
example : TarCore.MtimeIsTheNumberOrZero :=
  TarCore.mtime_is_the_number_or_zero
example : TarCore.MagicsAreTheBytesAtTheirPlaces :=
  TarCore.magics_are_the_bytes_at_their_places
example : TarCore.PrefixFieldIsWhereTheMagicSays :=
  TarCore.prefix_field_is_where_the_magic_says
example : TarCore.DevicesOnlyOfDeviceTypesWithAFullHeader :=
  TarCore.devices_only_of_device_types_with_a_full_header
example : TarCore.DepthIsTheNumberOfComponents :=
  TarCore.depth_is_the_number_of_components
example : TarCore.TooDeepIsDepthAboveTheLimit :=
  TarCore.too_deep_is_depth_above_the_limit
example : TarCore.CheckNamesAcceptsExactlyTheGoodNames :=
  TarCore.check_names_accepts_exactly_the_good_names
example : TarCore.ConfineNeverLeavesTheRoot :=
  TarCore.confine_never_leaves_the_root

#proved TarCore.classify_reads_the_table
#proved TarCore.classify_accepts_exactly_the_listed_flags
#proved TarCore.settle_kind_turns_only_old_style_names_into_directories
#proved TarCore.only_a_regular_file_has_data
#proved TarCore.an_old_style_directory_has_no_data
#proved TarCore.source_is_gnu_then_pax_then_header
#proved TarCore.extension_size_cap_and_padding
#proved TarCore.extensions_are_bounded
#proved TarCore.step_is_the_smaller_of_the_two
#proved TarCore.consume_subtracts_without_underflow
#proved TarCore.mode_bits_are_the_low_12_bits
#proved TarCore.ids_fit_or_are_refused
#proved TarCore.mtime_is_the_number_or_zero
#proved TarCore.magics_are_the_bytes_at_their_places
#proved TarCore.prefix_field_is_where_the_magic_says
#proved TarCore.devices_only_of_device_types_with_a_full_header
#proved TarCore.depth_is_the_number_of_components
#proved TarCore.too_deep_is_depth_above_the_limit
#proved TarCore.check_names_accepts_exactly_the_good_names
#proved TarCore.confine_never_leaves_the_root
