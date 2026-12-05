-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the claims of MountCore/Spec.lean.  `decide_answers` follows
-- `decide` of crates/mount-core line by line and says everything about its answer at once; each
-- claim is then one part of it.
--
-- Why it is needed: the claims are about the answer of one function, so they are proved from one
-- statement of what it answers rather than by going through the code eight times.
--
-- Read before this file: MountCore/Spec.lean and MountCore/LoopAnswers.lean.
--
-- Notation: `f x ⦃ r => P r ⦄` reads: the Rust function `f`, given `x`, returns and its answer `r`
-- satisfies `P r`.  `step as ⟨ a, b ⟩` goes through one line of the Rust function that calls a
-- function proved before, and names what it says; `by_cases c` goes through the two cases of a
-- test.
import MountCore.LoopAnswers

open Aeneas Aeneas.Std Result velarx_mount_core

namespace MountCore

/-- The test `decide` makes of the digests: what enforces them, from the flags and the number of
lowers. -/
theorem the_test_of_the_digests (lowers : Slice Layer) (measured lowest_stubs : Bool) :
    ∃ verity : Verity,
      (if measured = true then
          if lowest_stubs = true then
            if Slice.len lowers > 1#usize then ok Verity.OnOpen else ok Verity.Kernel
          else ok Verity.Kernel
        else ok Verity.None : Result Verity) = ok verity ∧
      (verity ≠ Verity.None ↔ measured = true) ∧
      (verity = Verity.OnOpen ↔ measured = true ∧ lowest_stubs = true ∧ 1 < lowers.length) := by
  by_cases m : measured = true
  · by_cases s : lowest_stubs = true
    · by_cases many : 1 < lowers.length
      · exact ⟨Verity.OnOpen, by simp_all, by simp_all, by simp_all⟩
      · exact ⟨Verity.Kernel, by simp_all, by simp_all, by simp_all⟩
    · exact ⟨Verity.Kernel, by simp_all, by simp_all, by simp_all⟩
  · exact ⟨Verity.None, by simp_all, by simp_all, by simp_all⟩

/-- **What `decide` answers, all of it.**  `decide` returns, and its answer is either a refusal that
names a layer that leaves its mount, or a decision with every directory beneath its mount and
`idmapped`, `verity` and `require` as the claims say; and it is a refusal exactly when a layer
leaves its mount. -/
theorem decide_answers (lowers datas : Slice Layer) (measured lowest_stubs : Bool) :
    decide lowers datas measured lowest_stubs ⦃ r =>
      (∀ e, r = core.result.Result.Err e →
        ∃ l, (if e.data then datas.val else lowers.val)[e.index.val]? = some l ∧
          ¬ Beneath l.sub.val) ∧
      (∀ d, r = core.result.Result.Ok d →
        ((∀ l ∈ lowers.val, Beneath l.sub.val) ∧ (∀ l ∈ datas.val, Beneath l.sub.val)) ∧
        (d.idmapped = true ↔ lowers.val ≠ [] ∧ ∀ l ∈ lowers.val, l.mapped = true) ∧
        (d.verity ≠ Verity.None ↔ measured = true) ∧
        (d.verity = Verity.OnOpen ↔ measured = true ∧ lowest_stubs = true ∧ 1 < lowers.length) ∧
        (d.require = true ↔ d.verity ≠ Verity.None)) ∧
      ((∃ e, r = core.result.Result.Err e) ↔
        ((∃ l ∈ lowers.val, ¬ Beneath l.sub.val) ∨ (∃ l ∈ datas.val, ¬ Beneath l.sub.val))) ⦄ := by
  unfold velarx_mount_core.decide
  -- the first layer of each list that leaves its mount
  step as ⟨ lower, lower_fits, lower_before, lower_here ⟩
  step as ⟨ data, data_fits, data_before, data_here ⟩
  -- a list of layers has every directory beneath its mount when its first escape is its end
  have all_beneath : ∀ (layers : Slice Layer) (r : Std.Usize), ¬ r.val < layers.length →
      (∀ k, k < r.val → ∀ l, layers.val[k]? = some l → Beneath l.sub.val) →
      r.val ≤ layers.length → ∀ l ∈ layers.val, Beneath l.sub.val := by
    intro layers r not_below before fits l is_in
    obtain ⟨k, is_l⟩ := List.mem_iff_getElem?.mp is_in
    have in_layers : k < layers.length := (List.getElem?_eq_some_iff.mp is_l).1
    exact before k (by omega) l is_l
  -- a layer is somewhere exactly when it is at a place
  have a_place : ∀ (layers : Slice Layer) (r : Std.Usize), r.val < layers.length →
      ∀ l, layers.val[r.val]? = some l → l ∈ layers.val := by
    intro layers r below l is_l
    exact List.mem_of_getElem? is_l
  by_cases lower_leaves : lower.val < lowers.length
  · -- a lower leaves its mount: the answer names it
    have lower_leaves' : lower < Slice.len lowers := by scalar_tac
    simp only [lower_leaves', ite_true]
    refine (WP.spec_ok _).mpr ?_
    obtain ⟨l, is_l⟩ : ∃ l, lowers.val[lower.val]? = some l :=
      ⟨_, List.getElem?_eq_getElem (by simpa using lower_leaves)⟩
    refine ⟨?_, by simp, ?_⟩
    · rintro e ⟨⟩
      exact ⟨l, by simpa using is_l, lower_here lower_leaves l is_l⟩
    · simp only [core.result.Result.Err.injEq, exists_eq', true_iff]
      exact Or.inl ⟨l, a_place lowers lower lower_leaves l is_l, lower_here lower_leaves l is_l⟩
  · have lowers_beneath := all_beneath lowers lower lower_leaves lower_before lower_fits
    have lower_leaves' : ¬ lower < Slice.len lowers := by scalar_tac
    simp only [lower_leaves', ite_false]
    by_cases data_leaves : data.val < datas.length
    · -- a data-only layer leaves its mount: the answer names it
      have data_leaves' : data < Slice.len datas := by scalar_tac
      simp only [data_leaves', ite_true]
      refine (WP.spec_ok _).mpr ?_
      obtain ⟨l, is_l⟩ : ∃ l, datas.val[data.val]? = some l :=
        ⟨_, List.getElem?_eq_getElem (by simpa using data_leaves)⟩
      refine ⟨?_, by simp, ?_⟩
      · rintro e ⟨⟩
        exact ⟨l, by simpa using is_l, data_here data_leaves l is_l⟩
      · simp only [core.result.Result.Err.injEq, exists_eq', true_iff]
        exact Or.inr ⟨l, a_place datas data data_leaves l is_l, data_here data_leaves l is_l⟩
    · -- no layer leaves its mount: the answer is a decision
      have datas_beneath := all_beneath datas data data_leaves data_before data_fits
      have data_leaves' : ¬ data < Slice.len datas := by scalar_tac
      simp only [data_leaves', ite_false]
      obtain ⟨verity, is_verity, verity_measured, verity_on_open⟩ :=
        the_test_of_the_digests lowers measured lowest_stubs
      rw [is_verity]
      simp only [Std.bind_ok]
      step as ⟨ mapped, mapped_iff ⟩
      refine ⟨by simp, ?_, ?_⟩
      · rintro d ⟨⟩
        refine ⟨lowers_beneath, datas_beneath, mapped_iff, verity_measured, verity_on_open, ?_⟩
        simpa using verity_measured.symm
      · simp only [reduceCtorEq, exists_false, false_iff, not_or, not_exists, not_and]
        exact ⟨fun l is_in not_beneath => not_beneath (lowers_beneath l is_in),
          fun l is_in not_beneath => not_beneath (datas_beneath l is_in)⟩

/-- The proof of `BeneathIsWhatItSays`: the loop of `beneath`, read as a statement about lists. -/
theorem beneath_is_what_it_says : BeneathIsWhatItSays :=
  fun sub => beneath_answers sub

/-- The proof of `DecideNeverPanics`: `decide_answers` says it returns. -/
theorem decide_never_panics : DecideNeverPanics := by
  intro lowers datas measured lowest_stubs
  exact WP.spec_mono (decide_answers lowers datas measured lowest_stubs) (fun _ _ => trivial)

/-- The proof of `NoLayerLeavesItsMount`: the part of `decide_answers` about a decision. -/
theorem no_layer_leaves_its_mount : NoLayerLeavesItsMount := by
  intro lowers datas measured lowest_stubs
  refine WP.spec_mono (decide_answers lowers datas measured lowest_stubs) ?_
  intro r answer d is_d
  exact (answer.2.1 d is_d).1

/-- The proof of `ARefusalIsExactlyAnEscape`: the last part of `decide_answers`. -/
theorem a_refusal_is_exactly_an_escape : ARefusalIsExactlyAnEscape := by
  intro lowers datas measured lowest_stubs
  exact WP.spec_mono (decide_answers lowers datas measured lowest_stubs) (fun _ answer => answer.2.2)

/-- The proof of `TheRefusalNamesALayerThatLeaves`: the first part of `decide_answers`. -/
theorem the_refusal_names_a_layer_that_leaves : TheRefusalNamesALayerThatLeaves := by
  intro lowers datas measured lowest_stubs
  exact WP.spec_mono (decide_answers lowers datas measured lowest_stubs) (fun _ answer => answer.1)

/-- The proof of `MappedExactlyWhenEveryLowerIs`: the part of `decide_answers` about `idmapped`. -/
theorem mapped_exactly_when_every_lower_is : MappedExactlyWhenEveryLowerIs := by
  intro lowers datas measured lowest_stubs
  refine WP.spec_mono (decide_answers lowers datas measured lowest_stubs) ?_
  intro r answer d is_d
  exact (answer.2.1 d is_d).2.1

/-- The proof of `DigestsAreEnforcedExactlyWhenMeasured`: the part of `decide_answers` about
`verity`. -/
theorem digests_are_enforced_exactly_when_measured : DigestsAreEnforcedExactlyWhenMeasured := by
  intro lowers datas measured lowest_stubs
  refine WP.spec_mono (decide_answers lowers datas measured lowest_stubs) ?_
  intro r answer d is_d
  exact (answer.2.1 d is_d).2.2.1

/-- The proof of `ServerEnforcesExactlyWhenMeasuredStubsLowestAndTwoLowers`: the part of `decide_answers` about `OnOpen`. -/
theorem server_enforces_exactly_when_measured_stubs_lowest_and_two_lowers : ServerEnforcesExactlyWhenMeasuredStubsLowestAndTwoLowers := by
  intro lowers datas measured lowest_stubs
  refine WP.spec_mono (decide_answers lowers datas measured lowest_stubs) ?_
  intro r answer d is_d
  exact (answer.2.1 d is_d).2.2.2.1

/-- The proof of `TheOverlayRequiresWhatIsEnforced`: the part of `decide_answers` about `require`. -/
theorem the_overlay_requires_what_is_enforced : TheOverlayRequiresWhatIsEnforced := by
  intro lowers datas measured lowest_stubs
  refine WP.spec_mono (decide_answers lowers datas measured lowest_stubs) ?_
  intro r answer d is_d
  exact (answer.2.1 d is_d).2.2.2.2

end MountCore
