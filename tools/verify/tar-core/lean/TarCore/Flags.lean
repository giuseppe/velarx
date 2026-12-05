-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the claims about the type flag of a header and what follows
-- from it: `ClassifyReadsTheTable`, `ClassifyAcceptsExactlyTheListedFlags`,
-- `SettleKindTurnsOnlyOldStyleNamesIntoDirectories`, `OnlyARegularFileHasData`,
-- `AnOldStyleDirectoryHasNoData` and `SourceIsGnuThenPaxThenHeader` (Spec.lean).
--
-- The functions are a `match` on the flag, on the type and on two booleans, so the proofs go
-- through the cases of the Rust one by one; only `settle_kind` reads a byte of the name (the last
-- one), and the argument there is that the index it computes, the length minus one, is the last
-- place of a name that is not empty.
--
-- Read before this file: the statements in Spec.lean.
--
-- Notation: `step as ⟨ x, hx ⟩` goes through one line of the Rust function, naming its result `x`
-- and what is known of it `hx`; `split` goes through the two sides of an `if` or a `match`;
-- `Std.WP.spec_mono` weakens what is proved of a function.
import TarCore.Spec

open Aeneas Aeneas.Std Result velarx_tar_core

namespace TarCore

/-- Every type flag of the table gives the entry type the table says (a check of each line). -/
theorem classify_reads_the_table : ClassifyReadsTheTable := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> rfl

/-- `classify` accepts exactly the 13 flags: the Rust is a `match` with one line for each flag and
one for the others, and the proof goes through the lines (the last one is the flags of no line). -/
theorem classify_accepts_exactly_the_listed_flags : ClassifyAcceptsExactlyTheListedFlags := by
  intro flag
  unfold classify
  split
  all_goals simp only [Std.WP.spec_ok]
  all_goals first
    | exact ⟨⟨fun _ => by decide, fun _ => ⟨_, rfl⟩⟩, fun h => (h (by decide)).elim⟩
    | exact ⟨⟨fun ⟨_, hc⟩ => (by cases hc), fun m => absurd m (by decide)⟩, fun h => (h (by decide)).elim⟩
    | (refine ⟨⟨fun ⟨_, hc⟩ => (by cases hc), ?_⟩, fun _ => trivial⟩
       intro hm; exfalso
       simp only [List.mem_cons, List.not_mem_nil, or_false] at hm
       rcases hm with h | h | h | h | h | h | h | h | h | h | h | h | h <;> (revert h; assumption))

/-- `source` is the GNU record, else the PAX one, else the header. -/
theorem source_is_gnu_then_pax_then_header : SourceIsGnuThenPaxThenHeader := by
  intro gnu pax
  unfold source
  cases gnu <;> cases pax <;> simp

/-- Only a regular file has data: `entry_size` is a `match` on the type, 0 on every line but one. -/
theorem only_a_regular_file_has_data : OnlyARegularFileHasData := by
  intro kind size_field pax_size
  unfold entry_size
  cases kind <;> cases pax_size <;> simp

/-- `settle_kind` turns a regular file into a directory only when the flag is NUL and the name is
not empty and ends in `/`.  The Rust reads the byte at `len - 1`; the proof says that this is the
last byte of the list (`getLast?`) when the list is not empty, and that the other types are
returned as they are. -/
theorem settle_kind_turns_only_old_style_names_into_directories : SettleKindTurnsOnlyOldStyleNamesIntoDirectories := by
  intro kind flag path
  unfold settle_kind
  cases kind <;> simp [core.slice.Slice.is_empty]
  by_cases hf : flag = 0#u8
  · simp only [hf, ite_true]
    by_cases hp : path.val = []
    · simp [hp]
    · simp only [hp, ite_false]
      have hlen : 0 < path.val.length := List.length_pos_of_ne_nil hp
      step as ⟨ i1, hi1 ⟩
      step as ⟨ b, hb ⟩
      have hlast : path.val.getLast? = some b := by
        rw [List.getLast?_eq_getElem?]
        have : i1.val = path.val.length - 1 := by scalar_tac
        rw [← this, List.getElem?_eq_getElem (by scalar_tac), hb]
      split
      · rename_i yes
        simp [hlast, yes]
      · rename_i no
        simp [hlast, no]
  · simp [hf]

/-- An old-style directory has no data: `settle_kind` turns it into a directory (the claim above),
and `entry_size` of a directory is 0. -/
theorem an_old_style_directory_has_no_data : AnOldStyleDirectoryHasNoData := by
  intro path size_field pax_size ends_in_slash
  refine Std.WP.spec_mono
    (settle_kind_turns_only_old_style_names_into_directories Kind.Regular 0#u8 path) ?_
  intro kind settled
  have is_dir : kind = Kind.Directory := settled.1.mpr (Or.inr ⟨rfl, rfl, ends_in_slash⟩)
  subst is_dir
  simp [entry_size]

end TarCore
