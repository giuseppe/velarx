-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `choose` answers, from what `best_of` answers for the whole index, and
-- the proofs of the claims of Spec.lean about it: that it returns, that what it names is an
-- acceptable image, the best and the first of the best, that it names nothing exactly when nothing
-- matches, and that it names the same entry when the platform of that entry is asked for.
-- Why it is needed: Theorems.lean ties each claim to its proof.
-- Read before this file: Spec.lean, BestOfAPart.lean.
-- Notation: `f x ⦃ r => P r ⦄` reads: the Rust function `f`, given `x`, returns and its answer `r`
-- satisfies `P r`.
import PlatformCore.ClaimsOfTable

open Aeneas Aeneas.Std Result velarx_platform_core

namespace PlatformCore

/-- **What `choose` answers**, in the words of `ImageMatches`: if it names the entry at `i`, that
entry matches some place `k` of the table, no image entry matches an earlier place, and every image
entry matching `k` is `i` or after it; and it names nothing exactly when no image entry matches. -/
theorem choose_answers (entries : Slice Entry) (want : Platform) :
    choose entries want ⦃ r =>
      (∀ i : Std.Usize, r = some i → ∃ k : Nat, ImageMatches entries want i.val k ∧
        ∀ j l : Nat, ImageMatches entries want j l → k ≤ l ∧ (l = k → i.val ≤ j)) ∧
      (r = none ↔ ∀ j l : Nat, ¬ ImageMatches entries want j l) ⦄ := by
  unfold choose
  step with best_of_answers entries want (Slice.len entries).val 0#usize (Slice.len entries)
    (by simp) (by simp) (by simp) as ⟨ best, answers ⟩
  obtain ⟨at_most_five, found, nothing⟩ := answers
  rw [most_is_five]
  by_cases below : best.rank < 5#usize
  · -- something matches: the entry named is the best
    simp only [below, ↓reduceIte]
    have below' : best.rank.val < 5 := by scalar_tac
    obtain ⟨from_start, in_index, matches_best, least⟩ := found below'
    refine (WP.spec_ok _).mpr ⟨fun i is_i => ?_, ?_⟩
    · injection is_i with is_i
      subst is_i
      exact ⟨best.rank.val, matches_best, fun j l matches_l =>
        least j l (Nat.zero_le j) (by
          obtain ⟨entry, at_j, _⟩ := matches_l
          exact (List.getElem?_eq_some_iff.mp at_j).1 |> fun h => by simpa [Slice.len_val] using h)
          matches_l⟩
    · exact ⟨fun is_none => by simp at is_none, fun none_match =>
        absurd matches_best (none_match _ _)⟩
  · -- nothing matches
    simp only [below, ↓reduceIte]
    have five : best.rank.val = 5 := by scalar_tac
    refine (WP.spec_ok _).mpr ⟨fun i is_i => by simp at is_i, ?_⟩
    · constructor
      · intro _ j l matches_l
        obtain ⟨entry, at_j, _⟩ := id matches_l
        have inside := (List.getElem?_eq_some_iff.mp at_j).1
        exact nothing five j l (Nat.zero_le j) (by simpa [Slice.len_val] using inside) matches_l
      · intro _; rfl

/-- Each function returns: its answer is what a claim about it says, so it is an answer. -/
theorem the_functions_always_return : TheFunctionsAlwaysReturn :=
  ⟨fun entries want => WP.spec_mono (choose_answers entries want) (fun _ _ => trivial),
   fun entry want => WP.spec_mono (rank_answers entry want) (fun _ _ => trivial),
   fun arch variant k room =>
     WP.spec_mono (wanted_variant_is_the_table arch variant k room) (fun _ _ => trivial)⟩

/-- The entry named matches a place of the table: so it is an image of the right operating system
and architecture, and its variant is in the table. -/
theorem the_chosen_entry_is_an_acceptable_image : TheChosenEntryIsAnAcceptableImage := by
  intro entries want
  refine WP.spec_mono (choose_answers entries want) ?_
  intro r ⟨named, _⟩ i is_i
  obtain ⟨k, ⟨entry, at_i, image, same_os, same_arch, at_k⟩, _⟩ := named i is_i
  exact ⟨entry, at_i, image, same_os, same_arch, List.mem_of_getElem? at_k⟩

/-- The entry named matches the place `kc` of the table and is the best and the first; if it also
matches the place `k`, then `k` is `kc` (an entry matches one place), so the claim says it. -/
theorem the_chosen_entry_is_the_best_and_the_first : TheChosenEntryIsTheBestAndTheFirst := by
  intro entries want
  refine WP.spec_mono (choose_answers entries want) ?_
  intro r ⟨named, _⟩ i k is_i matches_k j l matches_l
  obtain ⟨kc, matches_kc, best⟩ := named i is_i
  have same_place := an_entry_matches_one_place entries want _ _ _ matches_kc matches_k
  subst same_place
  exact best j l matches_l

/-- Nothing is named exactly when no image entry matches: the second half of `choose_answers`. -/
theorem nothing_is_chosen_exactly_when_nothing_matches :
    NothingIsChosenExactlyWhenNothingMatches := by
  intro entries want
  exact WP.spec_mono (choose_answers entries want) (fun _ ⟨_, nothing⟩ => nothing)

/-- **The entry that is best and first is the one chosen.**  If the entry at the place `i` of the
index is an image matching the place `k` of the table, and every image entry that matches some
place matches one that is not before `k`, and the ones that match `k` are not before `i`, then
`choose` names `i`.  (From the three claims about what is chosen.) -/
theorem the_best_and_first_entry_is_chosen (entries : Slice Entry) (want : Platform)
    (i : Std.Usize) (k : Nat) (matches_i : ImageMatches entries want i.val k)
    (best : ∀ j l : Nat, ImageMatches entries want j l → k ≤ l ∧ (l = k → i.val ≤ j)) :
    choose entries want ⦃ r => r = some i ⦄ := by
  have claims := WP.spec_and
    (WP.spec_and (the_chosen_entry_is_an_acceptable_image entries want)
      (the_chosen_entry_is_the_best_and_the_first entries want))
    (nothing_is_chosen_exactly_when_nothing_matches entries want)
  refine WP.spec_mono claims ?_
  rintro r ⟨⟨acceptable, first⟩, nothing⟩
  cases r with
  | none => exact absurd matches_i (nothing.mp rfl i.val k)
  | some chosen =>
    obtain ⟨entry, at_chosen, image, same_os, same_arch, variant_in⟩ := acceptable chosen rfl
    obtain ⟨k', at_k'⟩ := List.mem_iff_getElem?.mp variant_in
    have matches_chosen : ImageMatches entries want chosen.val k' :=
      ⟨entry, at_chosen, image, same_os, same_arch, at_k'⟩
    have not_after := first chosen k' rfl matches_chosen i.val k matches_i
    have chosen_best := best chosen.val k' matches_chosen
    have : chosen.val = i.val := by omega
    rw [Std.UScalar.eq_of_val_eq this]

/-- The variant asked for is the first of the acceptable ones. -/
theorem the_variant_asked_for_is_the_first (arch variant : List Std.U8) :
    (Acceptable arch variant)[0]? = some variant := by
  unfold Acceptable
  by_cases none_asked : variant = []
  · simp [none_asked]
  · by_cases known : variant ∈ Known arch
    · have inside : (Known arch).idxOf variant < (Known arch).length :=
        List.idxOf_lt_length_iff.mpr known
      simp only [none_asked, known, ↓reduceIte]
      rw [List.getElem?_append_left (by simp only [List.length_drop]; omega), List.getElem?_drop,
        Nat.add_zero, List.getElem?_eq_getElem inside, List.getElem_idxOf]
    · simp [none_asked, known]

/-- Asked for the platform of the entry named, that entry matches the first place of the table; and
an entry that matches the first place has the same platform, so it matched the first request as
well as the entry named, which is the first of those. -/
theorem what_a_pull_takes_the_start_accepts : WhatAPullTakesTheStartAccepts := by
  intro entries want
  refine WP.spec_mono (choose_answers entries want) ?_
  intro r ⟨named, _⟩ i is_i
  obtain ⟨k, ⟨entry, at_i, image, same_os, same_arch, at_k⟩, best⟩ := named i is_i
  refine ⟨entry, at_i, the_best_and_first_entry_is_chosen entries entry.platform i 0
    ⟨entry, at_i, image, rfl, rfl, the_variant_asked_for_is_the_first _ _⟩ ?_⟩
  intro j l ⟨other, at_j, other_image, other_os, other_arch, at_l⟩
  refine ⟨Nat.zero_le l, fun is_first => ?_⟩
  rw [is_first, the_variant_asked_for_is_the_first] at at_l
  have same_variant := Option.some.inj at_l
  exact (best j k ⟨other, at_j, other_image, other_os.trans same_os, other_arch.trans same_arch,
    by rw [← same_variant]; exact at_k⟩).2 rfl

end PlatformCore
