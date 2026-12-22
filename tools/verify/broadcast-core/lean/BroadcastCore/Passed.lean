-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: of the messages of one origin at any times that do not decrease, the
-- number that pass is at most what the cap and the time allow.  The proof keeps one sum along the
-- messages: what the bucket holds, plus a message for each that passed, plus what the origin may
-- have had at the first time, is at most the cap plus `rate` units for each nanosecond since.
-- Why it is needed: `NoMoreThanTheRateWhateverTheTimes` of Spec.lean is read from it.
-- Read before this file: Spec.lean, Bucket.lean.
-- Notation: `l.Pairwise (· ≤ ·)` reads: the elements of `l` do not decrease; `x ∈ l` that `x` is
-- an element of `l`.
import BroadcastCore.ClaimsOfBucket

open Aeneas Aeneas.Std Result velarx_broadcast_core

namespace BroadcastCore

/-- **The sum that does not grow**: with `level + Message * n + rate * t0 ≤ Cap + rate * last` at
the last write, it holds at every later write, and at the end `n * Message + rate * t0` is at
most `Cap + rate * top`, for any `top` that is not lower than a time of the list. -/
theorem passed_bound (rate : Std.U32) (top : Std.U64) :
    ∀ (ts : List Std.U64) (b : Bucket) (last t0 : Std.U64) (n : Nat),
      WellFormed b rate → (last :: ts).Pairwise (· ≤ ·) → (∀ x ∈ last :: ts, x.val ≤ top.val) →
      b.level.val + Message * n + rate.val * t0.val ≤ Cap rate + rate.val * last.val →
      Passed rate b last ts n ⦃ m => m * Message + rate.val * t0.val ≤ Cap rate + rate.val * top.val ⦄ := by
  intro ts
  induction ts with
  | nil =>
    intro b last t0 n wf _ below inv
    unfold Passed
    refine (WP.spec_ok _).mpr ?_
    have := below last (by simp)
    have := Nat.mul_le_mul_left rate.val this
    rw [Nat.mul_comm n Message]
    omega
  | cons t ts ih =>
    intro b last t0 n wf sorted below inv
    unfold Passed
    have hle : last.val ≤ t.val := by
      have := (List.pairwise_cons.mp sorted).1 t (by simp)
      exact this
    step as ⟨ elapsed, helapsed ⟩
    have hsorted_t : (t :: ts).Pairwise (· ≤ ·) := (List.pairwise_cons.mp sorted).2
    have hsorted_last : (last :: ts).Pairwise (· ≤ ·) := by
      refine List.pairwise_cons.mpr ⟨fun x hx => ?_, (List.pairwise_cons.mp hsorted_t).2⟩
      exact le_trans ((List.pairwise_cons.mp sorted).1 t (by simp)) ((List.pairwise_cons.mp hsorted_t).1 x hx)
    obtain ⟨r, hr, ⟨none_iff, some_eq⟩⟩ := spec_ok_exists (spend_is_exact b rate elapsed wf)
    rw [hr]
    simp only [bind_ok]
    cases r with
    | none =>
      simp only
      refine ih b last t0 n wf hsorted_last (fun x hx => ?_) inv
      rcases List.mem_cons.mp hx with rfl | hx
      · exact below _ (by simp)
      · exact below x (by simp [hx])
    | some b' =>
      simp only
      obtain ⟨hlevel, hwf'⟩ := some_eq b' rfl
      have hholds : Holds b.level.val rate elapsed.val ≤ b.level.val + elapsed.val * rate.val := by
        unfold Holds
        refine le_trans (Nat.min_le_right _ _) ?_
        have : min elapsed.val Message * rate.val ≤ elapsed.val * rate.val :=
          Nat.mul_le_mul_right _ (Nat.min_le_left _ _)
        omega
      have he : elapsed.val = t.val - last.val := helapsed
      refine ih b' t t0 (n + 1) hwf' hsorted_t (fun x hx => below x (by simp [hx])) ?_
      have h1 : elapsed.val * rate.val = rate.val * (t.val - last.val) := by
        rw [he, Nat.mul_comm]
      have h2 : rate.val * t.val = rate.val * last.val + rate.val * (t.val - last.val) := by
        rw [← Nat.mul_add]; congr 1; omega
      rw [Nat.mul_add]
      omega

end BroadcastCore
