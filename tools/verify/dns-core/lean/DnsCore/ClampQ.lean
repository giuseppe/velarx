-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what the loop of `clamp_edns` keeps true (`Qq`): the query is as long as it was, the walk is where the count of records says, and the size fields of the OPT records met so far are lowered, are the only bytes changed, and give the size taken; and how that grows by one record, whether the record is written, is another, or stops the walk.
-- Why it is needed: the claim `ClampedFrom` of Spec.lean says all this of the whole walk; the loop proof (ClampEdns.lean) shows each turn keeps it, with the Rust in view, and these steps are the plain list facts of each turn.
-- Read before this file: Walk.lean, Spec.lean (`ClampedFrom`).
-- Notation: `Put bytes p v` is the bytes with the 16-bit number `v` written at `p`; `Word b k` is the number at `k` of `b`.
import DnsCore.Walk

namespace DnsCore

/-- The bytes after the number `v` has been written at the place `p`, as `put16` writes it. -/
def Put (bytes : List Nat) (p v : Nat) : List Nat :=
  bytes.take p ++ [v / 256, v % 256] ++ bytes.drop (p + 2)

/-- In plain words: writing two bytes in place does not change the length. -/
theorem put_keeps_the_length (bytes : List Nat) (p v : Nat) (inside : p + 2 ≤ bytes.length) :
    (Put bytes p v).length = bytes.length := by
  simp [Put]
  omega

/-- In plain words: the bytes that are not the two written are the same. -/
theorem put_keeps_the_others (bytes : List Nat) (p v i : Nat) (inside : p + 2 ≤ bytes.length)
    (outside : i < p ∨ p + 2 ≤ i) : (Put bytes p v)[i]? = bytes[i]? := by
  have len_take : (bytes.take p).length = p := by simp; omega
  simp only [Put, List.append_assoc]
  rcases outside with before | after
  · rw [List.getElem?_append_left (by omega), List.getElem?_take_of_lt before]
  · rw [List.getElem?_append_right (by omega)]
    simp only [len_take]
    have : i - p = 2 + (i - p - 2) := by omega
    rw [this]
    simp [List.getElem?_drop]
    congr 1
    omega

/-- In plain words: the two bytes written are the number: `v` read back at `p` is `v`. -/
theorem put_writes_the_number (bytes : List Nat) (p v : Nat) (inside : p + 2 ≤ bytes.length)
    (_small : v < 65536) : Word (Put bytes p v) p = v := by
  have len_take : (bytes.take p).length = p := by simp; omega
  have length_is := put_keeps_the_length bytes p v inside
  have first : (Put bytes p v)[p]? = some (v / 256) := by
    simp only [Put, List.append_assoc]
    rw [List.getElem?_append_right (by omega)]
    simp [len_take]
  have second : (Put bytes p v)[p + 1]? = some (v % 256) := by
    simp only [Put, List.append_assoc]
    rw [List.getElem?_append_right (by omega)]
    simp [len_take]
  simp only [Word, length_is, inside, ite_true, List.getD_eq_getElem?_getD, first, second]
  simp
  omega

/-- In plain words: a number that does not touch the two bytes written is the same. -/
theorem put_keeps_the_other_numbers (bytes : List Nat) (p v q : Nat) (inside : p + 2 ≤ bytes.length)
    (apart : q + 2 ≤ p ∨ p + 2 ≤ q) : Word (Put bytes p v) q = Word bytes q := by
  have length_is := put_keeps_the_length bytes p v inside
  simp only [Word, length_is, List.getD_eq_getElem?_getD]
  rw [put_keeps_the_others bytes p v q inside (by omega),
    put_keeps_the_others bytes p v (q + 1) inside (by omega)]

/-- In plain words: if two messages of the same length have the same two bytes at `k`, the number at
`k` is the same. -/
theorem same_bytes_same_number (q b : List Nat) (k : Nat) (same_length : q.length = b.length)
    (first : q[k]? = b[k]?) (second : q[k + 1]? = b[k + 1]?) : Word q k = Word b k := by
  simp only [Word, same_length, List.getD_eq_getElem?_getD, first, second]

/-- Which records count: the first `k` of the walk when it goes on (`ok`), and one more when it has
stopped at the record `k` (whose size field may have been written before the stop). -/
def Kof (ok : Bool) (k : Nat) : Nat := if ok then k else k + 1

/-- What is true of the query `q` and the size `takes` once the first `K` records of the walk are
done: their size fields are lowered to `max`, no other byte is changed, and `takes` is 512 when none is
an OPT record, else the last one's size, held at 512 or more. -/
def Lowered (b : List Nat) (qe max : Nat) (q : List Nat) (takes K : Nat) : Prop :=
  (∀ p, OptK b qe K p → Word q p = min (Word b p) max) ∧
  (∀ i, q[i]? ≠ b[i]? → ∃ p, p ≤ i ∧ i ≤ p + 1 ∧ OptK b qe K p) ∧
  (((∀ p, ¬ OptK b qe K p) ∧ takes = 512) ∨
    ∃ p, OptK b qe K p ∧ (∀ p', OptK b qe K p' → p' ≤ p) ∧ takes = Nat.max 512 (Word q p))

/-- What the loop keeps true at the place `pos`, with `k` records done (`ok`), or stopped at the record
`k` (not `ok`). -/
def Qq (b : List Nat) (qe max : Nat) (q : List Nat) (takes pos k : Nat) (ok : Bool) : Prop :=
  q.length = b.length ∧ k ≤ Word b 10 ∧ (ok = false → k < Word b 10) ∧
  (ok = true → RecordStart b qe k = some pos) ∧ (ok = false → RecordStart b qe (k + 1) = none) ∧
  Lowered b qe max q takes (Kof ok k)

/-- At the start nothing is read, nothing is changed. -/
theorem qq_start (b : List Nat) (qe max : Nat) : Qq b qe max b 512 qe 0 true := by
  refine ⟨rfl, Nat.zero_le _, fun h => by simp at h, fun _ => rfl, fun h => by simp at h, ?_⟩
  simp only [Kof, ite_true]
  refine ⟨fun p ⟨j, _, _, hj, _⟩ => by omega, fun i h => absurd rfl h, Or.inl ⟨fun p ⟨j, _, _, hj, _⟩ => by omega, rfl⟩⟩

/-- The bytes from the place the walk is at are as they were. -/
theorem qq_same_from (b : List Nat) (qe max : Nat) (q : List Nat) (takes pos k : Nat)
    (h : Qq b qe max q takes pos k true) : ∀ i, pos ≤ i → q[i]? = b[i]? := by
  obtain ⟨_, _, _, hs, _, _, hchanged, _⟩ := h
  intro i hi
  by_contra hne
  obtain ⟨p, hp1, hp2, hopt⟩ := hchanged i hne
  have := opt_k_before b qe k pos p (hs rfl) hopt
  omega

/-- The walk is never before the end of the question, and a size field is after it. -/
theorem record_start_from (b : List Nat) (qe : Nat) : ∀ k pos, RecordStart b qe k = some pos → qe ≤ pos := by
  intro k
  induction k with
  | zero => intro pos h; simp [RecordStart] at h; omega
  | succ k ih =>
    intro pos h
    simp only [RecordStart] at h
    cases hk : RecordStart b qe k with
    | none => simp [hk] at h
    | some pos0 =>
      simp only [hk, Option.bind_some] at h
      obtain ⟨ne, hr, hle⟩ := next_record_after b pos0 pos h
      have := ih pos0 hk
      have := record_at_after b pos0 ne hr
      omega

theorem opt_k_after_question (b : List Nat) (qe K p : Nat) (h : OptK b qe K p) : qe < p := by
  obtain ⟨k, pos, ne, _, hs, hr, _, hp⟩ := h
  have := record_start_from b qe k pos hs
  have := record_at_after b pos ne hr
  omega

/-- The next record is not an OPT record: the size fields stay. -/
theorem rr_succ_other (b : List Nat) (qe max : Nat) (q : List Nat) (takes k pos : Nat)
    (hs : RecordStart b qe k = some pos)
    (hother : ∀ ne, RecordAt b pos = some ne → Word b ne ≠ 41)
    (h : Lowered b qe max q takes k) : Lowered b qe max q takes (k + 1) := by
  have iff : ∀ p, OptK b qe (k + 1) p ↔ OptK b qe k p := by
    intro p
    rw [opt_k_succ b qe k pos p hs]
    constructor
    · rintro (h | ⟨ne, hr, h41, _⟩)
      · exact h
      · exact absurd h41 (hother ne hr)
    · exact Or.inl
  simpa only [Lowered, iff] using h

/-- A record that stops the walk (or goes on) changes nothing more than the record gave. -/
theorem qq_stop (b : List Nat) (qe max : Nat) (q q' : List Nat) (takes takes' pos pos' k : Nat)
    (h : Qq b qe max q takes pos k true) (hk : k < Word b 10) (hnext : NextRecord b pos = none)
    (hlen : q'.length = b.length) (hR : Lowered b qe max q' takes' (k + 1)) :
    Qq b qe max q' takes' pos' k false := by
  obtain ⟨_, _, _, hs, _, _⟩ := h
  refine ⟨hlen, hk.le, fun _ => hk, fun h => by simp at h, fun _ => ?_, ?_⟩
  · simp [RecordStart, hs rfl, hnext]
  · simpa [Kof] using hR

theorem qq_cont (b : List Nat) (qe max : Nat) (q q' : List Nat) (takes takes' pos pos2 k : Nat)
    (h : Qq b qe max q takes pos k true) (hk : k < Word b 10) (hnext : NextRecord b pos = some pos2)
    (hlen : q'.length = b.length) (hR : Lowered b qe max q' takes' (k + 1)) :
    Qq b qe max q' takes' pos2 (k + 1) true := by
  obtain ⟨_, _, _, hs, _, _⟩ := h
  refine ⟨hlen, hk, fun h => by simp at h, fun _ => ?_, fun h => by simp at h, ?_⟩
  · simp [RecordStart, hs rfl, hnext]
  · simpa [Kof] using hR

/-- An OPT record is written with its size lowered to the limit: the size fields of the first `k + 1`
records are lowered, the only bytes changed, and the size taken is the new one. -/
theorem rr_succ_write (b : List Nat) (qe max : Nat) (q : List Nat) (takes k pos ne v : Nat)
    (h : Qq b qe max q takes pos k true) (hr : RecordAt b pos = some ne) (h41 : Word b ne = 41)
    (hv : v = min (Word b (ne + 2)) max) (hfits : v < 65536) :
    Lowered b qe max (Put q (ne + 2) v) (Nat.max 512 v) (k + 1) := by
  have hfrom := qq_same_from b qe max q takes pos k h
  obtain ⟨hlen, _, _, hs, _, hR⟩ := h
  have hs := hs rfl
  simp only [Kof, ite_true] at hR
  obtain ⟨hA, hB, hC⟩ := hR
  have hgt := record_at_after b pos ne hr
  have hne10 : ne + 10 ≤ b.length := by
    unfold RecordAt at hr
    cases hn : NameEnd b pos with
    | none => simp [hn] at hr
    | some e => simp only [hn, Option.bind_some] at hr; split at hr <;> simp_all
  have inside : ne + 2 + 2 ≤ q.length := by omega
  have hsame : q[ne + 2]? = b[ne + 2]? ∧ q[ne + 3]? = b[ne + 3]? :=
    ⟨hfrom _ (by omega), hfrom _ (by omega)⟩
  have hword : Word q (ne + 2) = Word b (ne + 2) := same_bytes_same_number q b _ hlen hsame.1 hsame.2
  have hbefore : ∀ p, OptK b qe k p → p + 2 ≤ ne + 2 := fun p hp => by
    have := opt_k_before b qe k pos p hs hp; omega
  have ext := opt_k_succ b qe k pos
  refine ⟨?_, ?_, ?_⟩
  · intro p hp
    rcases (ext p hs).mp hp with hp | ⟨ne', hr', _, hp⟩
    · rw [put_keeps_the_other_numbers _ _ _ _ inside (Or.inl (hbefore p hp))]
      exact hA p hp
    · rw [hr] at hr'; cases hr'
      rw [hp, put_writes_the_number _ _ _ inside hfits]
      rw [hv]
  · intro i hi
    by_cases hw : ne + 2 ≤ i ∧ i ≤ ne + 3
    · exact ⟨ne + 2, hw.1, hw.2, (ext _ hs).mpr (Or.inr ⟨ne, hr, h41, rfl⟩)⟩
    · rw [put_keeps_the_others _ _ _ _ inside (by omega)] at hi
      obtain ⟨p, hp1, hp2, hp⟩ := hB i hi
      exact ⟨p, hp1, hp2, (ext _ hs).mpr (Or.inl hp)⟩
  · right
    refine ⟨ne + 2, (ext _ hs).mpr (Or.inr ⟨ne, hr, h41, rfl⟩), fun p' hp' => ?_, ?_⟩
    · rcases (ext p' hs).mp hp' with hp | ⟨ne', hr', _, hp⟩
      · have := hbefore p' hp; omega
      · rw [hr] at hr'; cases hr'; omega
    · rw [put_writes_the_number _ _ _ inside hfits]

/-- When the loop has ended (the count is reached, or the walk stopped), all the records are done. -/
theorem rr_final (b : List Nat) (qe max : Nat) (q : List Nat) (takes pos k : Nat) (ok : Bool)
    (h : Qq b qe max q takes pos k ok) (hend : ok = false ∨ Word b 10 ≤ k) :
    Lowered b qe max q takes (Word b 10) := by
  obtain ⟨_, hk, hlt, _, hstop, hR⟩ := h
  rcases hend with hf | hge
  · subst hf
    have := hlt rfl
    have iff := fun p => opt_k_stopped b qe k (Word b 10) p (hstop rfl) (by omega)
    simp only [Kof, Bool.false_eq_true, ite_false] at hR
    simpa only [Lowered, iff] using hR
  · have : k = Word b 10 := by omega
    subst this
    cases ok <;> simp_all [Kof]

/-- The claim of the specification, from what the loop keeps true at its end. -/
theorem clamped_from_loop (b q : List Nat) (qe max takes : Nat) (hmax : 512 ≤ max)
    (hhead : 12 ≤ b.length ∧ Word b 6 = 0 ∧ Word b 8 = 0) (hlen : q.length = b.length)
    (hR : Lowered b qe max q takes (Word b 10)) : ClampedFrom b q qe max takes := by
  obtain ⟨hA, hB, hC⟩ := hR
  have iff : ∀ p, OptSizeAt b qe p ↔ OptK b qe (Word b 10) p := fun p =>
    ⟨fun h => h.2.2.2, fun h => ⟨hhead.1, hhead.2.1, hhead.2.2, h⟩⟩
  refine ⟨?_, ?_, hlen, ?_, ?_, ?_, ?_⟩
  · rcases hC with ⟨_, h⟩ | ⟨p, _, _, h⟩
    · omega
    · rw [h]; exact Nat.le_max_left _ _
  · rcases hC with ⟨_, h⟩ | ⟨p, hp, _, h⟩
    · omega
    · rw [h]; exact Nat.max_le.mpr ⟨hmax, by have := hA p hp; omega⟩
  · intro i hi
    by_contra hne
    obtain ⟨p, hp1, _, hp⟩ := hB i hne
    have := opt_k_after_question b qe _ p hp
    omega
  · intro i hi
    obtain ⟨p, hp1, hp2, hp⟩ := hB i hi
    exact ⟨p, hp1, hp2, (iff p).mpr hp⟩
  · intro p hp
    exact hA p ((iff p).mp hp)
  · simp only [iff]
    exact hC

/-- A query that the walk does not start on is left as it is. -/
theorem clamped_from_nothing (b : List Nat) (qe max : Nat) (hmax : 512 ≤ max)
    (hhead : ¬ (12 ≤ b.length ∧ Word b 6 = 0 ∧ Word b 8 = 0)) : ClampedFrom b b qe max 512 := by
  refine ⟨le_refl _, hmax, rfl, fun _ _ => rfl, fun i h => absurd rfl h, fun p hp => absurd ⟨hp.1, hp.2.1, hp.2.2.1⟩ hhead, Or.inl ⟨fun p hp => hhead ⟨hp.1, hp.2.1, hp.2.2.1⟩, rfl⟩⟩

end DnsCore
