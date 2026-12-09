-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the facts about the cut of a text at its `/` that the proofs use: a text has
-- one cut (and it has one), and a path cut after the components that were read is cut the same
-- way.
-- Why it is needed: the source of a COPY is read component by component, and the claims say what
-- the components are.
-- Read before this file: Spec.lean.
import ImgpathCore.Basics
open Aeneas Aeneas.Std Result velarx_imgpath_core
namespace ImgpathCore

/-- Without a `/` in front, the first `/` is the one. -/
theorem split_at_slash : ∀ (c c' r r' : List Nat), 47 ∉ c → 47 ∉ c' →
    c ++ 47 :: r = c' ++ 47 :: r' → c = c' ∧ r = r'
  | [], [], r, r', _, _, h => by simpa using h
  | [], d :: c', r, r', _, hc', h => by
    simp at h
    exact absurd (by simp [← h.1]) hc'
  | d :: c, [], r, r', hc, _, h => by
    simp at h
    exact absurd (by simp [h.1]) hc
  | d :: c, e :: c', r, r', hc, hc', h => by
    simp at h
    have := split_at_slash c c' r r' (fun m => hc (by simp [m])) (fun m => hc' (by simp [m])) h.2
    exact ⟨by rw [h.1, this.1], this.2⟩

/-- A text is cut at its `/` in one way at most. -/
theorem cuts_at_unique {l : List Nat} {cs cs' : List (List Nat)} (h : CutsAt l cs)
    (h' : CutsAt l cs') : cs = cs' := by
  induction h generalizing cs' with
  | last no =>
    cases h' with
    | last _ => rfl
    | @next c rest cs'' no' _ => exact absurd (by simp) no
  | @next c rest cs no _ ih =>
    generalize e : c ++ 47 :: rest = q at h'
    cases h' with
    | last no' => exact absurd (by rw [← e]; simp) no'
    | @next c' rest' cs'' no' h2 =>
      obtain ⟨rfl, rfl⟩ := split_at_slash c c' rest rest' no no' e
      rw [ih h2]

/-- Every text is cut. -/
theorem cuts_at_exists : ∀ (n : Nat) (l : List Nat), l.length ≤ n → ∃ cs, CutsAt l cs
  | 0, l, h => ⟨[l], CutsAt.last (by have : l = [] := List.length_eq_zero_iff.mp (by omega); simp [this])⟩
  | n + 1, l, h => by
    by_cases has : 47 ∈ l
    · obtain ⟨c, rest, hc, e⟩ : ∃ c rest, 47 ∉ c ∧ l = c ++ 47 :: rest := by
        induction l with
        | nil => simp at has
        | cons x xs ih =>
          by_cases hx : x = 47
          · exact ⟨[], xs, by simp, by simp [hx]⟩
          · have : 47 ∈ xs := by simpa [Ne.symm hx] using has
            obtain ⟨c, rest, hc, e⟩ := ih (by simp at h; omega) this
            exact ⟨x :: c, rest, by simp [hc, Ne.symm hx], by simp [e]⟩
      obtain ⟨cs, hcs⟩ := cuts_at_exists n rest (by rw [e] at h; simp at h; omega)
      exact ⟨c :: cs, e ▸ CutsAt.next hc hcs⟩
    · exact ⟨[l], CutsAt.last has⟩

/-- Components that were read and the cut of what follows are the cut of the whole. -/
theorem cuts_after_all {p r : List Nat} {gs : List (List Nat)} (hp : CutsAtAll p gs)
    {cs : List (List Nat)} (h : CutsAt (p ++ r) cs) : ∃ cs2, CutsAt r cs2 ∧ cs = gs ++ cs2 := by
  induction hp generalizing cs with
  | nil => exact ⟨cs, by simpa using h, by simp⟩
  | @cons c rest gs no _ ih =>
    simp only [List.append_assoc, List.cons_append] at h
    generalize e : c ++ 47 :: (rest ++ r) = q at h
    cases h with
    | last no' => exact absurd (by rw [← e]; simp) no'
    | @next c' rest' cs' no' h2 =>
      obtain ⟨rfl, rfl⟩ := split_at_slash c c' _ _ no no' e
      obtain ⟨cs2, h3, same⟩ := ih h2
      exact ⟨cs2, h3, by rw [same]; rfl⟩

/-- Components that were read, then the last one, are the cut of the whole. -/
theorem cuts_after_all_last {p r : List Nat} {gs : List (List Nat)} (hp : CutsAtAll p gs)
    (no : 47 ∉ r) : CutsAt (p ++ r) (gs ++ [r]) := by
  induction hp with
  | nil => simpa using CutsAt.last no
  | cons no' _ ih =>
    simp only [List.append_assoc, List.cons_append, List.cons_append]
    exact CutsAt.next no' ih

/-- One more component, then its `/`. -/
theorem cuts_all_snoc {p c : List Nat} {gs : List (List Nat)} (hp : CutsAtAll p gs) (no : 47 ∉ c) :
    CutsAtAll (p ++ c ++ [47]) (gs ++ [c]) := by
  induction hp with
  | nil => simpa using CutsAtAll.cons no CutsAtAll.nil
  | cons no' _ ih =>
    simp only [List.append_assoc, List.cons_append] at ih ⊢
    exact CutsAtAll.cons no' ih



end ImgpathCore
