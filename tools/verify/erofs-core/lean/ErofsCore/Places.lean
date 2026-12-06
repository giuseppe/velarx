-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof about `place`, where the record of an inode goes
-- (`PlaceIsTheFirstSlotWhereTheRecordFits`, Spec.lean).
--
-- Why it is needed: an inode that crossed the end of its block could not be read, and an offset
-- that wrapped would put it over another.  The proof follows the Rust: the next slot (a multiple
-- of 32), then, if the record can be in one block and would not, the next block; `Chosen` says what
-- is known of that choice, and `place_end` of the checked sum with the record.  From these, the
-- slots below the answer were all bad ones, and the answer is nothing only when no good slot is
-- a number.
--
-- Read before this file: the statements in Spec.lean and Sums.lean.
--
-- Notation: as in Sums.lean; `Std.WP.spec_bind` runs a line and then the rest.
import ErofsCore.Sums

open Aeneas Aeneas.Std Result velarx_erofs_core

namespace ErofsCore

/-- The end of `place`: the checked sum of the offset and the record, if there is an offset. -/
theorem place_end (record : Std.Usize) (at_ : Option Std.Usize) :
    (match at_ with
     | none => ok none
     | some offset =>
       do let o1 ← lift (Usize.checked_add offset record)
          match o1 with
          | none => ok none
          | some «end» => ok (some ({ offset, «end» } : Spot)) : Result (Option Spot)) ⦃ r =>
    (at_ = none → r = none) ∧
    (∀ y, at_ = some y → (r = none ↔ Std.Usize.max < y.val + record.val) ∧
      ∀ spot, r = some spot → spot.offset = y ∧ spot.«end».val = y.val + record.val) ⦄ := by
  cases at_ with
  | none => simp only [Std.WP.spec_ok]; simp
  | some y =>
    simp only [lift, bind_ok]
    have key := Usize.checked_add_bv_spec y record
    cases hc : Usize.checked_add y record with
    | none =>
      rw [hc] at key
      simp only [Std.WP.spec_ok]
      refine ⟨by simp, fun y' hy' => ?_⟩
      cases hy'
      exact ⟨by simp; exact key, by simp⟩
    | some z =>
      rw [hc] at key
      obtain ⟨hle, hz, -⟩ := key
      simp only [Std.WP.spec_ok]
      refine ⟨by simp, fun y' hy' => ?_⟩
      cases hy'
      refine ⟨by simp; omega, fun spot hs => ?_⟩
      cases hs
      exact ⟨rfl, hz⟩

/-- What `place` finds before it adds the record: the slot, or, for a record that would cross the
end of a block, the next block (if there is one). -/
def Chosen (slot record : Std.Usize) (at_ : Option Std.Usize) : Prop :=
  (record.val ≤ 4096 → 4096 < slot.val % 4096 + record.val →
    (at_ = none → ∀ y, slot.val ≤ y → y % 4096 = 0 → Std.Usize.max < y) ∧
    ∀ y, at_ = some y → slot.val ≤ y.val ∧ y.val % 4096 = 0 ∧ y.val < slot.val + 4096) ∧
  (¬ (record.val ≤ 4096 ∧ 4096 < slot.val % 4096 + record.val) → at_ = some slot)

/-- `place` goes to the next slot, then, for a record that would cross a block and can fit one, to the next block, and adds the record with a checked sum (the statement of `PlaceIsTheFirstSlotWhereTheRecordFits`). -/
@[step]
theorem place_spec (cursor record : Std.Usize) : place cursor record ⦃ r =>
    (∀ spot, r = some spot →
      cursor.val ≤ spot.offset.val ∧ spot.offset.val % 32 = 0 ∧
      spot.«end».val = spot.offset.val + record.val ∧
      (record.val ≤ 4096 → spot.offset.val % 4096 + record.val ≤ 4096) ∧
      (∀ o, cursor.val ≤ o → o < spot.offset.val → o % 32 = 0 →
        record.val ≤ 4096 ∧ 4096 < o % 4096 + record.val)) ∧
    (r = none ↔ ∀ o : Nat, cursor.val ≤ o → o % 32 = 0 →
      (record.val ≤ 4096 → o % 4096 + record.val ≤ 4096) → Std.Usize.max < o + record.val) ⦄ := by
  unfold place
  have hs := slot_const
  have hb := blocks_const
  step as ⟨ o, h0, h1, h2 ⟩
  rw [hs] at h0 h1 h2
  cases o with
  | none =>
    simp only [Std.WP.spec_ok]
    have hn := (h2 (by omega)).mp rfl
    exact ⟨fun spot h => by simp at h, ⟨fun _ o hc hm _ => by have := hn o hc hm; omega, fun _ => trivial⟩⟩
  | some slot =>
    obtain ⟨hpos, hslot1, hslot2, hslot3⟩ := h1 slot rfl
    refine Std.WP.spec_bind (Pₘ := Chosen slot record) ?_ ?_
    · split
      · rename_i small
        have hrec : record.val ≤ 4096 := by scalar_tac
        step as ⟨ i, hi ⟩
        step as ⟨ i1, hi1 ⟩
        split
        · rename_i cross
          step as ⟨ o', g0, g1, g2 ⟩
          rw [hb] at g0 g1 g2
          have hcross : 4096 < slot.val % 4096 + record.val := by scalar_tac
          refine ⟨fun _ _ => ⟨fun hn y h1 h2 => ((g2 (by omega)).mp hn) y h1 h2, fun y hy => ?_⟩,
            fun hnot => absurd ⟨hrec, hcross⟩ hnot⟩
          obtain ⟨-, a, b, c⟩ := g1 y hy
          exact ⟨a, b, c⟩
        · rename_i nocross
          simp only [Std.WP.spec_ok]
          have : slot.val % 4096 + record.val ≤ 4096 := by scalar_tac
          refine ⟨fun _ h => by omega, fun _ => rfl⟩
      · rename_i big
        simp only [Std.WP.spec_ok]
        have : 4096 < record.val := by scalar_tac
        refine ⟨fun h => by omega, fun _ => rfl⟩
    · intro at_ hch
      apply Std.WP.spec_mono (place_end record at_)
      intro r ⟨hn, hr⟩
      by_cases bad : record.val ≤ 4096 ∧ 4096 < slot.val % 4096 + record.val
      · obtain ⟨hrec, hcross⟩ := bad
        obtain ⟨hnone, hsome⟩ := hch.1 hrec hcross
        cases at_ with
        | none =>
          have hrn := hn rfl
          refine ⟨fun spot h => by simp [hrn] at h, ⟨fun _ o hc hm hgood => ?_, fun _ => hrn⟩⟩
          have := hnone rfl ((slot.val / 4096 + 1) * 4096) (by omega) (by omega)
          have := hgood hrec
          omega
        | some y =>
          obtain ⟨hy1, hy2, hy3⟩ := hsome y rfl
          obtain ⟨hrn, hspot⟩ := hr y rfl
          refine ⟨fun spot hs => ?_, ⟨fun hnn o hc hm hgood => ?_, fun hP => ?_⟩⟩
          · obtain ⟨e1, e2⟩ := hspot spot hs
            rw [e1]
            refine ⟨by omega, by omega, e2, fun _ => by omega, fun o ho1 ho2 ho3 => ⟨hrec, by omega⟩⟩
          · have := hgood hrec
            have := hrn.mp hnn
            omega
          · apply hrn.mpr
            exact hP y.val (by omega) (by omega) (fun _ => by omega)
      · have hat := hch.2 bad
        subst hat
        obtain ⟨hrn, hspot⟩ := hr slot rfl
        refine ⟨fun spot hs => ?_, ⟨fun hnn o hc hm hgood => ?_, fun hP => ?_⟩⟩
        · obtain ⟨e1, e2⟩ := hspot spot hs
          rw [e1]
          refine ⟨by omega, by omega, e2, fun h => by omega, fun o ho1 ho2 ho3 => by omega⟩
        · have := hrn.mp hnn
          omega
        · apply hrn.mpr
          exact hP slot.val (by omega) (by omega) (fun h => by omega)
end ErofsCore
