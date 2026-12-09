-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what every loop of the form `while i < n && !stop(i) { i += 1 }` of the
-- crate does, proved once: it returns the first place from `i` on where `stop` holds, or `n`.
-- Why it is needed: `eq_ignore_ascii_case`, `has_byte`, `any_has_byte`, `stage_before`,
-- `deps_done`, `next_start` and `speaker` are all such loops; each proves its body, and this file
-- the loop.
-- Read before this file: nothing.
-- Notation: `loop body i` is what Aeneas makes of a loop, `body` being one turn of it (it answers
-- `cont j` to go on at `j` and `done j` to stop); `f x ⦃ r => P r ⦄` is as in tools/verify/README.md.
import Aeneas
open Aeneas Aeneas.Std Result ControlFlow
namespace StageCore

/-- A loop whose turn at the place `i` below `n` goes on at `i + 1` when `stop i` is false and stops
at `i` when it is true, and stops at `i` from `n` on, returns the first place from `i` where `stop`
holds, or `n` if there is none: `r ≤ n`, `stop` holds at no place from `i` to `r`, and at `r` unless
`r = n`. -/
theorem scan_says (n : Nat) (stop : Nat → Prop)
    (body : Std.Usize → Result (ControlFlow Std.Usize Std.Usize))
    (turn : ∀ i : Std.Usize, i.val ≤ n → body i ⦃ c =>
      match c with
      | .cont j => i.val < n ∧ ¬ stop i.val ∧ j.val = i.val + 1
      | .done j => j = i ∧ (n ≤ i.val ∨ stop i.val) ⦄)
    (i : Std.Usize) (inside : i.val ≤ n) :
    loop body i ⦃ r =>
      i.val ≤ r.val ∧ r.val ≤ n ∧ (∀ k, i.val ≤ k → k < r.val → ¬ stop k) ∧
      (r.val < n → stop r.val) ⦄ := by
  apply loop.spec_decr_nat (fun (j : Std.Usize) => n - j.val)
    (fun (j : Std.Usize) => i.val ≤ j.val ∧ j.val ≤ n ∧ ∀ k, i.val ≤ k → k < j.val → ¬ stop k)
    (fun (r : Std.Usize) => i.val ≤ r.val ∧ r.val ≤ n ∧ (∀ k, i.val ≤ k → k < r.val → ¬ stop k) ∧
      (r.val < n → stop r.val))
  · rintro j ⟨from_i, j_inside, before⟩
    apply WP.spec_mono (turn j j_inside)
    intro c hc
    cases c with
    | cont next =>
      obtain ⟨below, not_stop, hnext⟩ := hc
      refine ⟨⟨by omega, by omega, fun k from_k below_next => ?_⟩, by omega⟩
      rcases Nat.lt_or_ge k j.val with earlier | here
      · exact before k from_k earlier
      · have : k = j.val := by omega
        rw [this]; exact not_stop
    | done stopped =>
      obtain ⟨rfl, stops⟩ := hc
      refine ⟨from_i, j_inside, before, fun below => ?_⟩
      rcases stops with past | at_stop
      · omega
      · exact at_stop
  · exact ⟨le_refl _, inside, fun k h1 h2 => by omega⟩

end StageCore
