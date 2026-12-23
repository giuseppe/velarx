-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the claims of Spec.lean about the bucket of an origin:
-- `new_bucket_is_full`, `after_a_second_idle_the_rate_passes` and
-- `forgetting_a_full_bucket_changes_nothing`.
-- Why it is needed: Theorems.lean ties each claim of Spec.lean to a proof; these are short steps
-- from `spend_is_exact` and `full_is_holds` (Bucket.lean).
-- Read before this file: Spec.lean, Bucket.lean.
-- Notation: `WP.spec_mono h ?_` is "use the result `h` about the function, and show that what it
-- says is enough"; `spec_ok_exists` turns `f ⦃ P ⦄` into a result `r` with `f = ok r` and `P r`.
import BroadcastCore.Bucket

open Aeneas Aeneas.Std Result velarx_broadcast_core

namespace BroadcastCore

theorem new_bucket_is_full : NewBucketIsFull := by
  intro rate
  unfold Bucket.new
  step with cap_is_cap rate as ⟨ c, hc ⟩
  exact hc

theorem new_bucket_is_well_formed (rate : Std.U32) :
    Bucket.new rate ⦃ b => WellFormed b rate ⦄ := by
  refine WP.spec_mono (new_bucket_is_full rate) ?_
  intro b hb
  unfold WellFormed
  omega

theorem after_a_second_idle_the_rate_passes : AfterASecondIdleTheRatePasses := by
  intro b rate elapsed wf one second
  refine WP.spec_mono (spend_is_exact b rate elapsed wf) ?_
  intro r ⟨none_iff, some_eq⟩
  have hholds : Holds b.level.val rate elapsed.val = Cap rate := by
    unfold Holds
    have : Message ≤ min elapsed.val Message := Nat.le_min.mpr ⟨second, le_refl _⟩
    have : Message * rate.val ≤ min elapsed.val Message * rate.val := Nat.mul_le_mul_right _ this
    unfold WellFormed at wf
    unfold Cap at *
    have : rate.val * Message = Message * rate.val := Nat.mul_comm _ _
    exact Nat.min_eq_left (by omega)
  have hcap : Message ≤ Cap rate := by unfold Cap; nlinarith
  cases r with
  | none => exact absurd (none_iff.mp rfl) (by omega)
  | some b' =>
    refine ⟨b', rfl, ?_⟩
    have := (some_eq b' rfl).1
    omega

theorem forgetting_a_full_bucket_changes_nothing : ForgettingAFullBucketChangesNothing := by
  refine ⟨fun b rate gap wf => full_is_holds b rate gap wf, ?_⟩
  intro b rate gap more total wf isfull sum
  have hfull : Holds b.level.val rate gap.val = Cap rate := by
    obtain ⟨r, hr, post⟩ := spec_ok_exists (full_is_holds b rate gap wf)
    rw [isfull] at hr
    have : true = r := by simpa using hr
    subst this
    exact post.mp rfl
  have htotal : total.val = gap.val + more.val := by
    have := UScalar.add_equiv (x := gap) (y := more)
    simp only [sum] at this
    exact this.2.1
  -- the bucket b at the time `total` and a new one at the time `more` both hold the cap
  have h1 : Holds b.level.val rate total.val = Cap rate := by
    unfold Holds at hfull ⊢
    have : min gap.val Message ≤ min total.val Message := Nat.le_min.mpr ⟨le_trans (Nat.min_le_left _ _) (by omega), Nat.min_le_right _ _⟩
    have := Nat.mul_le_mul_right rate.val this
    omega
  obtain ⟨nb, hnb, hnb_post⟩ := spec_ok_exists (new_bucket_is_full rate)
  have hnbwf : WellFormed nb rate := by unfold WellFormed; omega
  have h2 : Holds nb.level.val rate more.val = Cap rate := by
    unfold Holds
    exact Nat.min_eq_left (by omega)
  obtain ⟨r1, hr1, p1⟩ := spec_ok_exists (spend_is_exact b rate total wf)
  obtain ⟨r2, hr2, p2⟩ := spec_ok_exists (spend_is_exact nb rate more hnbwf)
  refine ⟨r1, hr1, ?_⟩
  rw [hnb]
  simp only [bind_ok]
  rw [hr2]
  congr 1
  obtain ⟨n1, s1⟩ := p1
  obtain ⟨n2, s2⟩ := p2
  rw [h1] at n1
  rw [h2] at n2
  cases r1 with
  | none =>
    cases r2 with
    | none => rfl
    | some b2 => exact absurd (n1.mp rfl) (by have := (s2 b2 rfl).1; rw [h2] at this; omega)
  | some b1 =>
    cases r2 with
    | none => exact absurd (n2.mp rfl) (by have := (s1 b1 rfl).1; rw [h1] at this; omega)
    | some b2 =>
      have e1 := (s1 b1 rfl).1
      have e2 := (s2 b2 rfl).1
      rw [h1] at e1
      rw [h2] at e2
      have hl : b1.level = b2.level := UScalar.eq_of_val_eq (by omega)
      have : b1 = b2 := by
        cases b1; cases b2
        simp only at hl
        simp [hl]
      rw [this]

end BroadcastCore
