-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `chunk_slot` (a binary search) and `chunk_frame` answer, for chunks in increasing order of index, and that a chunk comes once.
-- Why it is needed: a worker names the chunks it sends by index: only the chunks asked, once, at their size.
-- Read before this file: Spec.lean, Basics.lean.
-- Notation: `f x ⦃ r => P r ⦄` is "the Rust `f` returns on `x`, with no panic and no endless loop, and its answer `r` satisfies `P`"; `step as ⟨ x, hx ⟩` runs one line of a Rust function and names its result `x` and what is known of it `hx`; `scalar_tac` and `omega` prove facts about machine numbers by arithmetic; `x.val` is the number a machine integer holds. `Increasing chunks` is in Spec.lean.
import Steps
import XchgCore.Spec
import XchgCore.Basics
open Aeneas Aeneas.Std Result velarx_xchg_core
namespace XchgCore

/-- What the binary search keeps true: what is left of `low` is smaller than `idx`, what is from
`high` on is larger. -/
def SearchState (chunks : Slice Chunk) (idx : Std.Usize) (low high : Nat) : Prop :=
  low ≤ high ∧ high ≤ chunks.length ∧
  (∀ (p : Nat) (c : Chunk), chunks.val[p]? = some c → p < low → c.idx.val < idx.val) ∧
  (∀ (p : Nat) (c : Chunk), chunks.val[p]? = some c → high ≤ p → idx.val < c.idx.val)

theorem chunk_slot_loop_finds (chunks : Slice Chunk) (idx : Std.Usize) (low high : Std.Usize)
    (sorted : Increasing chunks.val) (start : SearchState chunks idx low.val high.val) :
    chunk_slot_loop chunks idx low high ⦃ r =>
      (∀ p, r = some p → ∃ (c : Chunk), chunks.val[p.val]? = some c ∧ c.idx = idx) ∧
      (r = none → ∀ (p : Nat) (c : Chunk), chunks.val[p]? = some c → c.idx ≠ idx) ⦄ := by
  unfold chunk_slot_loop
  apply loop.spec_decr_nat (fun (q : Std.Usize × Std.Usize) => q.2.val - q.1.val)
    (fun (q : Std.Usize × Std.Usize) => SearchState chunks idx q.1.val q.2.val)
  · rintro ⟨low, high⟩ state
    simp only at state ⊢
    obtain ⟨lh, hl, below, above⟩ := state
    unfold chunk_slot_loop.body
    have s_len : chunks.val.length = chunks.length := rfl
    by_cases open_ : low < high
    · simp only [open_, ite_true]
      step as ⟨ gap, hgap ⟩
      step as ⟨ half, hhalf ⟩
      step as ⟨ mid, hmid ⟩
      have mid_in : mid.val < chunks.val.length := by scalar_tac
      step as ⟨ c ⟩
      rename_i hc
      have at_mid : chunks.val[mid.val]? = some c := by
        rw [List.getElem?_eq_getElem mid_in]; simp [← hc]
      by_cases found : c.idx = idx
      · simp only [found, ite_true]
        refine (WP.spec_ok _).mpr ?_
        simp only
        refine ⟨fun p hp => ?_, fun h => ?_⟩
        · cases hp; exact ⟨c, at_mid, found⟩
        · cases h
      · simp only [found, ite_false]
        by_cases smaller : c.idx < idx
        · simp only [smaller, ite_true]
          step as ⟨ low1, hlow1 ⟩
          have small : c.idx.val < idx.val := by scalar_tac
          refine ⟨⟨by scalar_tac, by scalar_tac, ?_, ?_⟩, by scalar_tac⟩
          · intro p d hd hp
            by_cases old : p < low.val
            · exact below p d hd old
            · by_cases same : p = mid.val
              · subst same; rw [at_mid] at hd; cases hd; exact small
              · have lt : p < mid.val := by omega
                have := sorted p mid.val d c lt hd at_mid
                omega
          · intro p d hd hp
            exact above p d hd (by omega)
        · simp only [smaller, ite_false]
          have large : idx.val < c.idx.val := by
            have : c.idx.val ≠ idx.val := fun h => found (by scalar_tac)
            have : ¬ c.idx.val < idx.val := fun h => smaller (by scalar_tac)
            omega
          refine (WP.spec_ok _).mpr ?_
          simp only
          refine ⟨⟨by scalar_tac, by scalar_tac, ?_, ?_⟩, by scalar_tac⟩
          · intro p d hd hp
            exact below p d hd hp
          · intro p d hd hp
            by_cases same : p = mid.val
            · subst same; rw [at_mid] at hd; cases hd; exact large
            · have lt : mid.val < p := by omega
              have := sorted mid.val p c d lt at_mid hd
              omega
    · simp only [open_, ite_false]
      refine (WP.spec_ok _).mpr ?_
      simp only
      have same : low.val = high.val := by scalar_tac
      refine ⟨fun p hp => (by cases hp), fun _ p c hc => ?_⟩
      intro h
      have h' : c.idx.val = idx.val := by rw [h]
      by_cases lt : p < low.val
      · have := below p c hc lt; omega
      · have := above p c hc (by omega); omega
  · exact start

theorem a_slot_is_the_chunk : ASlotIsTheChunk := by
  intro chunks idx sorted
  unfold chunk_slot
  apply chunk_slot_loop_finds chunks idx 0#usize chunks.len sorted
  refine ⟨by simp, by simp [Slice.len], ?_, ?_⟩
  · intro p c _ hp; simp at hp
  · intro p c hc hp
    have := (List.getElem?_eq_some_iff.mp hc).1
    exfalso
    have : (chunks.len).val = chunks.val.length := rfl
    omega

/-- In chunks in increasing order of index, two with the same index are the same. -/
theorem same_index_same_place {chunks : List Chunk} (sorted : Increasing chunks) {p q : Nat}
    {c d : Chunk} (hc : chunks[p]? = some c) (hd : chunks[q]? = some d)
    (same : c.idx.val = d.idx.val) : p = q := by
  rcases Nat.lt_trichotomy p q with lt | eq | gt
  · have := sorted p q c d lt hc hd; omega
  · exact eq
  · have := sorted q p d c gt hd hc; omega

theorem chunk_frame_answers : AChunkIsTakenOnceAtItsSize := by
  intro chunks tag len sorted
  unfold chunk_frame
  obtain ⟨o, ho, P⟩ := spec_ok_eq (a_slot_is_the_chunk chunks tag sorted)
  rw [ho]
  simp only [Std.bind_ok]
  rcases o with _ | slot
  · simp only
    refine (WP.spec_ok _).mpr ?_
    simp only
    obtain ⟨_, none_says⟩ := P
    have none_says := none_says rfl
    refine ⟨?_, ?_, ?_, ?_⟩
    · constructor
      · intro h; cases h
      · rintro ⟨p, c, hc, hidx, _⟩
        exact absurd hidx (none_says p c hc)
    · exact ⟨fun _ => none_says, fun _ => trivial⟩
    · intro h; cases h
    · intro _; trivial
  · simp only
    obtain ⟨some_says, _⟩ := P
    obtain ⟨c, at_slot, c_idx⟩ := some_says slot rfl
    step as ⟨ l, hl ⟩
    have hl' : l.val = len.val := by rw [hl, cast_usize_u64]
    obtain ⟨hlt, hget⟩ := List.getElem?_eq_some_iff.mp at_slot
    have slot_in : slot.val < chunks.val.length := hlt
    step as ⟨ cs, hcs ⟩
    have hcc : cs = c := hcs.trans hget
    subst hcc
    have c_idx' : cs.idx.val = tag.val := by rw [c_idx]
    have there : ∀ (p : Nat) (d : Chunk), chunks.val[p]? = some d → d.idx = tag → p = slot.val := by
      intro p d hd hidx
      exact same_index_same_place sorted hd at_slot (by rw [hidx, c_idx])
    have wrong : (¬ ∃ (p : Nat) (d : Chunk), chunks.val[p]? = some d ∧ d.idx = tag ∧
        d.size.val = len.val ∧ d.seen = false) →
        (ok (Got.Wrong, chunks) : Result (Got × Slice Chunk)) ⦃ r =>
      (r.1 = Got.Chunk ↔ ∃ (p : Nat) (d : Chunk), chunks.val[p]? = some d ∧ d.idx = tag ∧
        d.size.val = len.val ∧ d.seen = false) ∧
      (r.1 = Got.NotAsked ↔ ∀ (p : Nat) (d : Chunk), chunks.val[p]? = some d → d.idx ≠ tag) ∧
      (r.1 = Got.Chunk → ∃ (p : Nat) (d : Chunk), chunks.val[p]? = some d ∧ d.idx = tag ∧
        r.2.val = chunks.val.set p { d with seen := true }) ∧
      (r.1 ≠ Got.Chunk → r.2.val = chunks.val) ⦄ := by
      intro no
      refine (WP.spec_ok _).mpr ?_
      simp only
      refine ⟨⟨fun h => (by cases h), fun h => absurd h no⟩, ⟨fun h => (by cases h),
        fun h => absurd c_idx (h slot.val cs at_slot)⟩, fun h => (by cases h), (by simp)⟩
    by_cases hs : l = cs.size
    · have hsz : cs.size.val = len.val := by rw [← hs, hl']
      by_cases seen : cs.seen = true
      · have : (l != cs.size) = false := by simp [hs]
        simp only [this, seen, Bool.false_eq_true, ite_false, ite_true]
        apply wrong
        rintro ⟨p, d, hd, hi, _, hdn⟩
        have := there p d hd hi
        have hpd : d = cs := by
          have : chunks.val[slot.val]? = some d := by rw [← this]; exact hd
          rw [at_slot] at this; exact (Option.some.inj this).symm
        rw [hpd] at hdn; simp [seen] at hdn
      · have : (l != cs.size) = false := by simp [hs]
        simp only [this, Bool.false_eq_true, ite_false]
        have seen' : cs.seen = false := by simpa using seen
        simp only [seen, Bool.false_eq_true, ite_false]
        step as ⟨ c1, back, hc1, hback ⟩
        have hc1' : c1 = cs := hc1.trans hget
        subst hc1'
        subst hback
        refine ⟨⟨fun _ => ⟨slot.val, c1, at_slot, c_idx, hsz, seen'⟩, fun _ => trivial⟩,
          ⟨fun h => (by cases h), fun h => absurd c_idx (h slot.val c1 at_slot)⟩,
          fun _ => ⟨slot.val, c1, at_slot, c_idx, ?_⟩, fun h => absurd rfl h⟩
        rw [Slice.set_val_eq]
    · have : (l != cs.size) = true := by simpa using hs
      simp only [this, ite_true]
      apply wrong
      rintro ⟨p, d, hd, hi, hdsz, _⟩
      have := there p d hd hi
      have hpd : d = cs := by
        have : chunks.val[slot.val]? = some d := by rw [← this]; exact hd
        rw [at_slot] at this; exact (Option.some.inj this).symm
      rw [hpd] at hdsz
      exact hs (UScalar.eq_of_val_eq (by rw [hl', ← hdsz]))
theorem idx_of_set {l : List Chunk} {p : Nat} {c x : Chunk} (hc : l[p]? = some c)
    (hx : x.idx = c.idx) {i : Nat} {ci : Chunk} (h : (l.set p x)[i]? = some ci) :
    ∃ d, l[i]? = some d ∧ d.idx.val = ci.idx.val := by
  rw [List.getElem?_set] at h
  by_cases e : p = i
  · subst e
    simp [(List.getElem?_eq_some_iff.mp hc).1] at h
    exact ⟨c, hc, by rw [← h, hx]⟩
  · simp [e] at h
    exact ⟨ci, h, rfl⟩

theorem increasing_set {l : List Chunk} (sorted : Increasing l) {p : Nat} {c x : Chunk}
    (hc : l[p]? = some c) (hx : x.idx = c.idx) : Increasing (l.set p x) := by
  intro i j ci cj hij hi hj
  obtain ⟨d, hd, hdi⟩ := idx_of_set hc hx hi
  obtain ⟨e, he, hej⟩ := idx_of_set hc hx hj
  have := sorted i j d e hij hd he
  omega

theorem a_chunk_comes_once : AChunkComesOnce := by
  intro chunks tag len len' sorted
  obtain ⟨r, hr, P⟩ := spec_ok_eq (chunk_frame_answers chunks tag len sorted)
  rw [hr, WP.spec_ok]
  intro hchunk
  obtain ⟨_, _, h3, _⟩ := P
  obtain ⟨p, c, hc, hidx, hset⟩ := h3 hchunk
  have sorted' : Increasing r.2.val := by
    rw [hset]; exact increasing_set sorted hc rfl
  have there : r.2.val[p]? = some { c with seen := true } := by
    rw [hset, List.getElem?_set_self (List.getElem?_eq_some_iff.mp hc).1]
  obtain ⟨r', hr', P'⟩ := spec_ok_eq (chunk_frame_answers r.2 tag len' sorted')
  rw [hr', WP.spec_ok]
  intro hchunk2
  obtain ⟨p', c', hc', hidx', _, hseen⟩ := (P'.1).mp hchunk2
  have same := same_index_same_place sorted' hc' there (by simp [hidx', hidx])
  subst same
  rw [there] at hc'
  cases hc'
  simp at hseen
end XchgCore
