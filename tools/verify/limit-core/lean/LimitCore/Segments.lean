-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: facts about the numbers and the pieces of a list of bytes that the proofs about `cpuset_mask` use (`NumberOf`, `Seg`, the bits of a byte).
-- Why it is needed: the loops of `cpuset_mask` read digits and set bits one place at a time; the claim is about the pieces and the numbers they write, so the one-place steps are connected to them here, with no Rust in sight.
-- Read before this file: Search.lean.
-- Notation: `l[k]?` is the element `k` of a list, if there is one; `l.take n` and `l.drop n` are the first `n` elements and the others; `l ++ l'` is `l` and then `l'`.
import LimitCore.Search
open Aeneas Aeneas.Std Aeneas.Data.Coinductive Result velarx_limit_core
namespace LimitCore

/-- One more digit written at the end multiplies the number by ten and adds the digit. -/
theorem number_of_snoc (d : List Std.U8) (c : Std.U8) :
    NumberOf (d ++ [c]) = NumberOf d * 10 + (c.val - 48) := by
  simp [NumberOf, List.foldl_append]

/-- Nothing written is the number 0. -/
theorem number_of_nil : NumberOf [] = 0 := rfl

/-- Writing more digits never makes the number smaller. -/
theorem number_of_append_ge (d e : List Std.U8) : NumberOf d ≤ NumberOf (d ++ e) := by
  induction e using List.reverseRecOn with
  | nil => simp
  | append_singleton e c ih =>
    rw [← List.append_assoc, number_of_snoc]
    omega

/-- The length of a piece. -/
theorem seg_length (list : List Std.U8) (i j : Nat) (h : j ≤ list.length) :
    (Seg list i j).length = j - i := by
  simp only [Seg, List.length_take, List.length_drop]
  omega

/-- The byte `k` of a piece is the byte `i + k` of the list. -/
theorem seg_getElem? (list : List Std.U8) (i j k : Nat) :
    (Seg list i j)[k]? = if k < j - i then list[i + k]? else none := by
  simp only [Seg, List.getElem?_take, List.getElem?_drop]

/-- A piece that ends one place further is the piece and that byte. -/
theorem seg_snoc (list : List Std.U8) (i j : Nat) (c : Std.U8) (hij : i ≤ j)
    (hc : list[j]? = some c) : Seg list i (j + 1) = Seg list i j ++ [c] := by
  apply List.ext_getElem?
  intro k
  have hj : j < list.length := by
    have := List.getElem?_eq_some_iff.mp hc
    exact this.1
  have hlen : (Seg list i j).length = j - i := seg_length list i j (by omega)
  rw [seg_getElem?]
  by_cases lt : k < j + 1 - i
  · simp only [lt, ↓reduceIte]
    by_cases lt2 : k < j - i
    · rw [List.getElem?_append_left (by omega), seg_getElem?]
      simp [lt2]
    · have : k = j - i := by omega
      subst this
      rw [List.getElem?_append_right (by omega)]
      simp [hlen]
      have : i + (j - i) = j := by omega
      rw [this]; exact hc
  · simp only [lt, ↓reduceIte]
    rw [List.getElem?_append_right (by omega)]
    simp [hlen]
    omega

/-- A piece with a byte in it is the piece before the byte, the byte, and the piece after. -/
theorem seg_split (list : List Std.U8) (i k j : Nat) (c : Std.U8) (hik : i ≤ k) (hkj : k < j)
    (hj : j ≤ list.length) (hc : list[k]? = some c) :
    Seg list i j = Seg list i k ++ c :: Seg list (k + 1) j := by
  apply List.ext_getElem?
  intro m
  have hlen : (Seg list i k).length = k - i := seg_length list i k (by omega)
  rw [seg_getElem?]
  by_cases lt : m < k - i
  · rw [List.getElem?_append_left (by omega), seg_getElem?]
    simp only [lt, ↓reduceIte, show m < j - i by omega]
  · rw [List.getElem?_append_right (by omega)]
    rw [hlen]
    by_cases eq : m = k - i
    · subst eq
      have : i + (k - i) = k := by omega
      simp [this, hc]
      omega
    · have : m - (k - i) = (m - (k - i) - 1) + 1 := by omega
      rw [this]
      simp only [List.getElem?_cons_succ, seg_getElem?]
      by_cases lt2 : m < j - i
      · have : m - (k - i) - 1 < j - (k + 1) := by omega
        simp only [lt2, ↓reduceIte, this]
        congr 1
        omega
      · have : ¬ (m - (k - i) - 1 < j - (k + 1)) := by omega
        simp only [lt2, ↓reduceIte, this]

/-- A byte of a piece is a byte of the list, from the place it starts to the place it ends. -/
theorem seg_mem (list : List Std.U8) (i j : Nat) (c : Std.U8) (h : c ∈ Seg list i j) :
    ∃ k, i ≤ k ∧ k < j ∧ list[k]? = some c := by
  obtain ⟨m, hm⟩ := List.getElem?_of_mem h
  rw [seg_getElem?] at hm
  split at hm
  · exact ⟨i + m, by omega, by omega, hm⟩
  · simp at hm

/-- An empty piece. -/
theorem seg_nil (list : List Std.U8) (i : Nat) : Seg list i i = [] := by
  simp [Seg]

/-- Whole piece: from 0 to the length of the list. -/
theorem seg_all (list : List Std.U8) : Seg list 0 list.length = list := by
  simp [Seg]

end LimitCore
