-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the worked examples of Spec.lean: a few keys and hosts, the Hub under its one
-- name, a key in capitals, a path by whole components, and `s3://` that keeps its `://`.
-- Why it is needed: they show what the definitions of Spec.lean say on keys a reader knows.
-- Read before this file: Spec.lean.
-- Notation: `decide` checks a statement by computing it.
import AuthCore.Spec

namespace AuthCore

open Aeneas Aeneas.Std

/-- **`WorkedExamples`**. -/
theorem worked_examples : WorkedExamples := by
  unfold WorkedExamples
  have lits : Ascii "a" = [97#u8] ∧ Ascii "ab" = [97#u8, 98#u8] ∧
      Ascii "a/n" = [97#u8, Slash, 110#u8] ∧ Ascii "n/x" = [110#u8, Slash, 120#u8] ∧
      Ascii "nx" = [110#u8, 120#u8] ∧ Ascii "/v1/" = [Slash, 118#u8, 49#u8, Slash] ∧
      Ascii "HTTPS" = [72#u8, 84#u8, 84#u8, 80#u8, 83#u8] ∧ Ascii "a/b" = [97#u8, Slash, 98#u8] ∧
      Ascii "S3" = [83#u8, 51#u8] ∧ Ascii "s3" = [115#u8, 51#u8] ∧
      Ascii "B/K" = [66#u8, Slash, 75#u8] ∧ Ascii "b/K" = [98#u8, Slash, 75#u8] ∧
      Ascii "/" = [Slash] := by decide
  obtain ⟨a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13⟩ := lits
  simp only [a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13]
  have a_plain : HubOf [97#u8] = [97#u8] := by unfold HubOf; simp only [show ¬ ([97#u8] = HubIndex ∨ [97#u8] = HubRegistry) by decide, ↓reduceIte]
  have ab_plain : HubOf [97#u8, 98#u8] = [97#u8, 98#u8] := by unfold HubOf; simp only [show ¬ ([97#u8, 98#u8] = HubIndex ∨ [97#u8, 98#u8] = HubRegistry) by decide, ↓reduceIte]
  refine ⟨by decide, by decide, by decide, ?_, ?_, ?_, ?_, ?_, ?_, ?_, by decide, by decide, by decide,
    by decide⟩
  · exact Or.inl a_plain.symm
  · simp [Matches, ab_plain]
  · simp [Matches, a_plain]
  · exact Or.inr ⟨[110#u8], by rw [a_plain]; rfl, by simp, Or.inr ⟨[120#u8], by simp⟩⟩
  · simp [Matches, a_plain, Slash]
  · simp [Matches, a_plain]
  · exact Or.inl (by simp [HubOf, HubIndex, HubName])

end AuthCore
