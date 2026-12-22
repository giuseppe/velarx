-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the claims of Spec.lean about which parts of a text are
-- checked: `ask_means_newer_and_few_asked`, `the_first_two_newer_heads_of_an_issuer_are_asked`,
-- `at_most_two_are_asked_of_an_issuer` and `a_genuine_list_is_asked_when_few_newer_parts_come_before`.
-- Why it is needed: Theorems.lean ties each claim of Spec.lean to a proof; these are short steps
-- from `ask_is_newer_and_few` and `asks_answer`.
-- Read before this file: Spec.lean, AskText.lean.
-- Notation: `WP.spec_mono h ?_` is "use the result `h` about the function, and show that what it
-- says is enough".
import RevokeCore.AskText

open Aeneas Aeneas.Std Result velarx_revoke_core

open Classical

namespace RevokeCore

theorem ask_means_newer_and_few_asked : AskMeansNewerAndFewAsked := by
  intro held asked issuer number
  exact ask_is_newer_and_few held asked issuer number

theorem count_of_nothing (k : Std.U64) : CountOf [] k = 0 := by
  simp [CountOf, CountFrom]

theorem the_first_two_newer_heads_of_an_issuer_are_asked :
    TheFirstTwoNewerHeadsOfAnIssuerAreAsked := by
  intro held heads fits
  refine WP.spec_mono (asks_answer held heads [] (fun k => by simp [count_of_nothing]) (by simpa using fits)) ?_
  intro r ⟨hlen, hj, _⟩
  refine ⟨hlen, fun j h at_j => ?_⟩
  rw [hj j h at_j, count_of_nothing]
  simp

theorem at_most_two_are_asked_of_an_issuer : AtMostTwoAreAskedOfAnIssuer := by
  intro held heads fits
  refine WP.spec_mono (asks_answer held heads [] (fun k => by simp [count_of_nothing]) (by simpa using fits)) ?_
  intro r ⟨_, _, hfin⟩
  exact hfin

theorem a_genuine_list_is_asked_when_few_newer_parts_come_before :
    AGenuineListIsAskedWhenFewNewerPartsComeBefore := by
  intro held heads fits
  refine WP.spec_mono (asks_answer held heads [] (fun k => by simp [count_of_nothing]) (by simpa using fits)) ?_
  intro r ⟨_, hj, _⟩ j h at_j newer few
  rw [hj j h at_j, count_of_nothing]
  simp only [zero_add]
  exact ⟨newer, few⟩

end RevokeCore
