-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: facts about the walk of the additional records that `OptSizeAt` of Spec.lean describes (where a name ends, where the next record starts, which size fields the first `K` records have), with no Rust in sight.
-- Why it is needed: the loop of `clamp_edns` goes one record at a time; its proof keeps true what the first `k` records are, and these facts say how that grows by one record.
-- Read before this file: Spec.lean (`NameEnd`, `RecordAt`, `NextRecord`, `RecordStart`, `OptSizeAt`).
-- Notation: `l[k]?` is the byte `k` of a list, if there is one; `x.bind f` is `f` of what `x` holds, or `none`.
import DnsCore.Words

namespace DnsCore

/-- A name ends after the place where it starts. -/
theorem name_end_after (b : List Nat) : ∀ n pos e, b.length - pos = n → NameEnd b pos = some e →
    pos < e := by
  intro n
  induction n using Nat.strong_induction_on with
  | _ n ih =>
    intro pos e hn h
    rw [NameEnd] at h
    split_ifs at h with h1 h2 h3 h4 h5
    · simp at h; omega
    · simp at h; omega
    · have := ih (b.length - (pos + 1 + b[pos])) (by omega) (pos + 1 + b[pos]) e rfl h
      omega

/-- The record at `pos` has its type after `pos`. -/
theorem record_at_after (b : List Nat) (pos ne : Nat) (h : RecordAt b pos = some ne) : pos < ne := by
  unfold RecordAt at h
  cases hn : NameEnd b pos with
  | none => simp [hn] at h
  | some e =>
    simp only [hn, Option.bind_some] at h
    split at h
    · cases h; exact name_end_after b _ pos _ rfl hn
    · cases h

/-- A name that starts past the end of the message does not end. -/
theorem name_end_out (b : List Nat) (p : Nat) (h : b.length ≤ p) : NameEnd b p = none := by
  rw [NameEnd]; simp [show ¬ p < b.length by omega]

/-- A name that starts with a pointer (a byte of 192 or more) ends two bytes on, if they are there. -/
theorem name_end_pointer (b : List Nat) (p v : Nat) (hv : b[p]? = some v) (h : 192 ≤ v) :
    NameEnd b p = if p + 2 ≤ b.length then some (p + 2) else none := by
  obtain ⟨hp, hb⟩ := List.getElem?_eq_some_iff.mp hv
  rw [NameEnd]; simp [hp, hb, h]

/-- A name that starts with the empty label ends there. -/
theorem name_end_root (b : List Nat) (p v : Nat) (hv : b[p]? = some v) (_h : ¬ 192 ≤ v) (h0 : v = 0) :
    NameEnd b p = some (p + 1) := by
  obtain ⟨hp, hb⟩ := List.getElem?_eq_some_iff.mp hv
  rw [NameEnd]; simp [hp, hb, h0]

/-- A name that starts with a label goes on after the label, if it is there. -/
theorem name_end_label (b : List Nat) (p v : Nat) (hv : b[p]? = some v) (h : ¬ 192 ≤ v) (h0 : v ≠ 0) :
    NameEnd b p = if p + 1 + v ≤ b.length then NameEnd b (p + 1 + v) else none := by
  obtain ⟨hp, hb⟩ := List.getElem?_eq_some_iff.mp hv
  rw [NameEnd]; simp only [hp, hb, h, h0, dite_true, ↓reduceIte]
  split_ifs <;> rfl

set_option maxRecDepth 100000 in
/-- Of a byte below 256, the two high bits are set exactly when it is 192 or more. -/
theorem and_192 (n : Nat) (h : n < 256) : (n &&& 192 = 192) ↔ 192 ≤ n := by
  have : ∀ m : Fin 256, ((m : Nat) &&& 192 = 192) ↔ 192 ≤ (m : Nat) := by decide
  exact this ⟨n, h⟩

/-- A name is read from the bytes at and after its start: two messages of the same length that agree
from there on have the same name end. -/
theorem name_end_congr (b1 b2 : List Nat) (hl : b1.length = b2.length) :
    ∀ n pos, b1.length - pos = n → (∀ i, pos ≤ i → b1[i]? = b2[i]?) →
      NameEnd b1 pos = NameEnd b2 pos := by
  intro n
  induction n using Nat.strong_induction_on with
  | _ n ih =>
    intro pos hn hsame
    by_cases hp : pos < b1.length
    · obtain ⟨v, hv⟩ : ∃ v, b1[pos]? = some v := ⟨b1[pos], List.getElem?_eq_getElem hp⟩
      have hv2 : b2[pos]? = some v := by rw [← hsame pos (le_refl _)]; exact hv
      by_cases h192 : 192 ≤ v
      · rw [name_end_pointer b1 pos v hv h192, name_end_pointer b2 pos v hv2 h192, hl]
      · by_cases h0 : v = 0
        · rw [name_end_root b1 pos v hv h192 h0, name_end_root b2 pos v hv2 h192 h0]
        · rw [name_end_label b1 pos v hv h192 h0, name_end_label b2 pos v hv2 h192 h0, hl]
          by_cases hc : pos + 1 + v ≤ b2.length
          · rw [if_pos hc, if_pos hc]
            exact ih (b1.length - (pos + 1 + v)) (by omega) _ rfl (fun i hi => hsame i (by omega))
          · rw [if_neg hc, if_neg hc]
    · rw [name_end_out b1 pos (by omega), name_end_out b2 pos (by omega)]

/-- The OPT size fields of the first `K` records of the walk. -/
def OptK (b : List Nat) (qe K p : Nat) : Prop :=
  ∃ k pos ne, k < K ∧ RecordStart b qe k = some pos ∧ RecordAt b pos = some ne ∧
    Word b ne = 41 ∧ p = ne + 2

/-- `OptSizeAt` is `OptK` for all the records, with the header facts. -/
theorem opt_size_at_iff (b : List Nat) (qe p : Nat) :
    OptSizeAt b qe p ↔ 12 ≤ b.length ∧ Word b 6 = 0 ∧ Word b 8 = 0 ∧ OptK b qe (Word b 10) p :=
  Iff.rfl

/-- The record that follows starts further on. -/
theorem next_record_after (b : List Nat) (pos pos' : Nat) (h : NextRecord b pos = some pos') :
    ∃ ne, RecordAt b pos = some ne ∧ ne + 10 ≤ pos' := by
  unfold NextRecord at h
  cases hr : RecordAt b pos with
  | none => simp [hr] at h
  | some ne =>
    simp only [hr, Option.bind_some] at h
    split at h
    · cases h; exact ⟨ne, rfl, by omega⟩
    · cases h

/-- Once the walk has stopped it stays stopped. -/
theorem record_start_none (b : List Nat) (qe k : Nat) (h : RecordStart b qe k = none) :
    ∀ j, k ≤ j → RecordStart b qe j = none := by
  intro j hj
  induction j, hj using Nat.le_induction with
  | base => exact h
  | succ j _ ih => simp [RecordStart, ih]

/-- The OPT sizes of the first `K` records are those of the first `k + 1` when the walk stops at the
record `k`. -/
theorem opt_k_stopped (b : List Nat) (qe k K p : Nat) (h : RecordStart b qe (k + 1) = none)
    (hK : k + 1 ≤ K) : OptK b qe K p ↔ OptK b qe (k + 1) p := by
  constructor
  · rintro ⟨j, pos, ne, hj, hs, hr, h41, hp⟩
    refine ⟨j, pos, ne, ?_, hs, hr, h41, hp⟩
    by_contra hnot
    have := record_start_none b qe (k + 1) h j (by omega)
    rw [this] at hs; cases hs
  · rintro ⟨j, pos, ne, hj, hs, hr, h41, hp⟩
    exact ⟨j, pos, ne, by omega, hs, hr, h41, hp⟩

/-- What one more record adds to the OPT sizes: its size field, when it is an OPT record. -/
theorem opt_k_succ (b : List Nat) (qe k pos p : Nat) (hs : RecordStart b qe k = some pos) :
    OptK b qe (k + 1) p ↔ OptK b qe k p ∨ ∃ ne, RecordAt b pos = some ne ∧ Word b ne = 41 ∧ p = ne + 2 := by
  constructor
  · rintro ⟨j, pos', ne', hj, hs', hr', h41', hp⟩
    by_cases hjk : j < k
    · exact Or.inl ⟨j, pos', ne', hjk, hs', hr', h41', hp⟩
    · have : j = k := by omega
      subst this
      rw [hs] at hs'; cases hs'
      exact Or.inr ⟨ne', hr', h41', hp⟩
  · rintro (⟨j, pos', ne', hj, hs', hr', h41', hp⟩ | ⟨ne, hr, h41, hp⟩)
    · exact ⟨j, pos', ne', by omega, hs', hr', h41', hp⟩
    · exact ⟨k, pos, ne, by omega, hs, hr, h41, hp⟩

/-- The size fields of the records met so far are before the place the walk is at. -/
theorem opt_k_before (b : List Nat) (qe : Nat) : ∀ k pos p, RecordStart b qe k = some pos →
    OptK b qe k p → p + 2 ≤ pos := by
  intro k
  induction k with
  | zero => rintro pos p _ ⟨j, _, _, hj, _⟩; omega
  | succ k ih =>
    intro pos p hs hopt
    simp only [RecordStart] at hs
    cases hk : RecordStart b qe k with
    | none => simp [hk] at hs
    | some pos0 =>
      simp only [hk, Option.bind_some] at hs
      obtain ⟨ne, hr, hle⟩ := next_record_after b pos0 pos hs
      have hgt := record_at_after b pos0 ne hr
      rcases (opt_k_succ b qe k pos0 p hk).mp hopt with h | ⟨ne', hr', _, hp⟩
      · have := ih pos0 p hk h; omega
      · rw [hr] at hr'; cases hr'; omega

end DnsCore
