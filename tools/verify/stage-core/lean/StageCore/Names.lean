-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the claims about which stage a name is (`stage_before`) and
-- which stages a stage uses (`dependencies`), with the loops they are made of (`has_byte`,
-- `any_has_byte`).
-- Why it is needed: Claims.lean ties each claim of Spec.lean to its proof.
-- Read before this file: Spec.lean, Scan.lean, Text.lean, Number.lean.
-- Notation: as in Spec.lean.
import Steps
import Lists
import StageCore.Scan
import StageCore.Text
import StageCore.Number
import StageCore.Spec
open Aeneas Aeneas.Std Result ControlFlow velarx_stage_core
namespace StageCore

/-- A number below a `usize` is a `usize`. -/
theorem usize_of_lt (before : Std.Usize) (i : Nat) (h : i < before.val) : ∃ v : Std.Usize, v.val = i :=
  ⟨UScalar.ofNatCore i (by scalar_tac), by simp⟩

/-- `is_named` says whether the stage has a name that is the label, whatever the case. -/
@[step] theorem is_named_says (stage : Option (alloc.vec.Vec Std.U8)) (label : Slice Std.U8) :
    is_named stage label ⦃ r => (r = true ↔ ∃ n, stage = some n ∧ SameText n.val label.val) ⦄ := by
  unfold is_named
  cases stage with
  | none => simp [WP.spec_ok]
  | some n =>
    dsimp only
    apply WP.spec_mono (eq_ignore_ascii_case_says _ _)
    intro r hr
    rw [hr]
    simp [alloc.vec.Vec.deref]

/-- A turn of the loop of `stage_before`. -/
theorem stage_turn (names : Slice (Option (alloc.vec.Vec Std.U8))) (label : Slice Std.U8)
    (before : Std.Usize) (inside : before.val ≤ names.length) (i : Std.Usize)
    (le : i.val ≤ before.val) :
    stage_before_loop.body names label before i ⦃ c =>
      match c with
      | .cont j => i.val < before.val ∧ ¬ Named names.val label.val i.val ∧ j.val = i.val + 1
      | .done j => j = i ∧ (before.val ≤ i.val ∨ Named names.val label.val i.val) ⦄ := by
  unfold stage_before_loop.body
  split
  · rename_i below
    have below : i.val < before.val := by scalar_tac
    have in_names : i.val < names.length := by omega
    step as ⟨ o, ho ⟩
    step as ⟨ b, hb ⟩
    have named_iff : Named names.val label.val i.val ↔ b = true := by
      rw [hb]
      unfold Named
      rw [List.getElem?_eq_getElem in_names, ← ho]
      simp
    split
    · rename_i named
      simp only [WP.spec_ok]
      exact ⟨trivial, Or.inr (named_iff.mpr named)⟩
    · rename_i not_named
      step as ⟨ j, hj ⟩
      exact ⟨below, fun h => not_named (named_iff.mp h), hj⟩
  · rename_i past
    simp only [WP.spec_ok]
    exact ⟨trivial, Or.inl (by scalar_tac)⟩

/-- The loop of `stage_before` stops at the first stage that is named so, or at `before`. -/
theorem stage_loop_says (names : Slice (Option (alloc.vec.Vec Std.U8))) (label : Slice Std.U8)
    (before : Std.Usize) (inside : before.val ≤ names.length) (i : Std.Usize)
    (le : i.val ≤ before.val) :
    stage_before_loop names label before i ⦃ r =>
      i.val ≤ r.val ∧ r.val ≤ before.val ∧
      (∀ k, i.val ≤ k → k < r.val → ¬ Named names.val label.val k) ∧
      (r.val < before.val → Named names.val label.val r.val) ⦄ := by
  unfold stage_before_loop
  exact scan_says before.val (fun k => Named names.val label.val k)
    (fun j => stage_before_loop.body names label before j) (fun j hj => stage_turn names label before inside j hj)
    i le

/-- **Which stage a name is** (`TheNameRule`). -/
theorem stage_before_says : TheNameRule := by
  intro names label before inside
  unfold stage_before
  step with stage_loop_says names label before inside 0#usize (by simp) as
    ⟨ stop, from_zero, stop_le, before_stop, at_stop ⟩
  split
  · rename_i found
    simp only [WP.spec_ok]
    have named := at_stop found
    have first : ∀ j, j < stop.val → ¬ Named names.val label.val j := fun j h => before_stop j (by omega) h
    refine ⟨fun i => ?_, ?_⟩
    · constructor
      · intro same
        have : stop = i := Option.some.inj same
        subst this
        exact Or.inl ⟨found, named, first⟩
      · rintro (⟨below, is_named, firsts⟩ | ⟨none_named, _, _⟩)
        · have : i = stop := by
            apply UScalar.eq_of_val_eq
            rcases Nat.lt_trichotomy i.val stop.val with lt | eq | gt
            · exact absurd is_named (first _ lt)
            · exact eq
            · exact absurd named (firsts _ gt)
          rw [this]
        · exact absurd named (none_named _ found)
    · simp only [reduceCtorEq, false_iff, not_forall, not_not]
      exact ⟨stop.val, Or.inl ⟨found, named, first⟩⟩
  · rename_i not_found
    have all_before : stop.val = before.val := by scalar_tac
    have none_named : ∀ j, j < before.val → ¬ Named names.val label.val j :=
      fun j h => before_stop j (by omega) (by omega)
    have only_second : ∀ i, Chosen names.val label.val before.val i ↔ i < before.val ∧ Reads label.val i := by
      intro i
      constructor
      · rintro (⟨below, is_named, _⟩ | ⟨_, below, reads⟩)
        · exact absurd is_named (none_named _ below)
        · exact ⟨below, reads⟩
      · rintro ⟨below, reads⟩
        exact Or.inr ⟨none_named, below, reads⟩
    have number := parse_index_says label
    apply WP.spec_bind number
    intro o ⟨some_iff, none_iff⟩
    cases o with
    | none =>
      simp only [WP.spec_ok]
      have no_chosen : ∀ i : Nat, ¬ Chosen names.val label.val before.val i := by
        intro i
        rw [only_second]
        rintro ⟨below, reads⟩
        obtain ⟨v, hv⟩ := usize_of_lt before i below
        exact (none_iff.mp rfl) v (by rw [hv]; exact reads)
      refine ⟨fun i => ?_, ⟨fun _ => no_chosen, fun _ => trivial⟩⟩
      simp only [reduceCtorEq, false_iff]
      exact no_chosen _
    | some k =>
      have reads_k := (some_iff k).mp rfl
      dsimp only
      by_cases lt : k < before
      · simp only [lt, ite_true, WP.spec_ok]
        have chosen_k : Chosen names.val label.val before.val k.val :=
          (only_second _).mpr ⟨by scalar_tac, reads_k⟩
        refine ⟨fun i => ?_, ?_⟩
        · constructor
          · intro same
            have : k = i := Option.some.inj same
            subst this
            exact chosen_k
          · intro ch
            rw [only_second] at ch
            have : some k = some i := (some_iff i).mpr ch.2
            rw [this]
        · simp only [reduceCtorEq, false_iff, not_forall, not_not]
          exact ⟨k.val, chosen_k⟩
      · simp only [lt, ite_false, WP.spec_ok]
        have no_chosen : ∀ i : Nat, ¬ Chosen names.val label.val before.val i := by
          intro i
          rw [only_second]
          rintro ⟨below, reads⟩
          obtain ⟨v, hv⟩ := usize_of_lt before i below
          have same : some k = some v := (some_iff v).mpr (by rw [hv]; exact reads)
          have : k = v := Option.some.inj same
          subst this
          apply lt
          scalar_tac
        refine ⟨fun i => ?_, ⟨fun _ => no_chosen, fun _ => trivial⟩⟩
        simp only [reduceCtorEq, false_iff]
        exact no_chosen _

/-- A turn of the loop of `has_byte`. -/
theorem has_byte_turn (text : Slice Std.U8) (b : Std.U8) (i : Std.Usize)
    (le : i.val ≤ text.length) :
    has_byte_loop.body text b i ⦃ c =>
      match c with
      | .cont j => i.val < text.length ∧ ¬ text.val[i.val]? = some b ∧ j.val = i.val + 1
      | .done j => j = i ∧ (text.length ≤ i.val ∨ text.val[i.val]? = some b) ⦄ := by
  unfold has_byte_loop.body
  dsimp only
  split
  · rename_i below
    have below : i.val < text.length := by scalar_tac
    step as ⟨ x, hx ⟩
    have at_i : text.val[i.val]? = some x := by rw [List.getElem?_eq_getElem below, hx]
    split
    · rename_i different
      step as ⟨ j, hj ⟩
      refine ⟨below, ?_, hj⟩
      rw [at_i, Option.some.injEq]
      intro same
      subst same
      simp at different
    · rename_i same
      simp only [WP.spec_ok]
      refine ⟨trivial, Or.inr ?_⟩
      rw [at_i]
      simp at same
      rw [UScalar.eq_of_val_eq same]
  · rename_i past
    simp only [WP.spec_ok]
    exact ⟨trivial, Or.inl (by scalar_tac)⟩

/-- `has_byte` says whether the byte is in the text. -/
@[step] theorem has_byte_says (text : Slice Std.U8) (b : Std.U8) :
    has_byte text b ⦃ r => (r = true ↔ b ∈ text.val) ⦄ := by
  unfold has_byte
  have loop : has_byte_loop text b 0#usize ⦃ r =>
      0 ≤ r.val ∧ r.val ≤ text.length ∧
      (∀ k, 0 ≤ k → k < r.val → ¬ text.val[k]? = some b) ∧
      (r.val < text.length → text.val[r.val]? = some b) ⦄ := by
    unfold has_byte_loop
    exact scan_says text.length (fun k => text.val[k]? = some b)
      (fun j => has_byte_loop.body text b j) (fun j hj => has_byte_turn text b j hj) 0#usize (by simp)
  apply WP.spec_bind loop
  intro stop ⟨_, stop_le, before_stop, at_stop⟩
  simp only [WP.spec_ok, decide_eq_true_eq]
  constructor
  · intro below
    have := at_stop (by scalar_tac)
    exact List.mem_of_getElem? this
  · intro mem
    obtain ⟨k, hk⟩ := List.mem_iff_getElem?.mp mem
    by_contra not_below
    have : stop.val = text.length := by scalar_tac
    have k_inside : k < text.length := (List.getElem?_eq_some_iff.mp hk).1
    exact before_stop k (by omega) (by omega) hk

/-- A turn of the loop of `any_has_byte`. -/
theorem any_turn (refs : Slice (alloc.vec.Vec Std.U8)) (b : Std.U8) (r : Std.Usize)
    (le : r.val ≤ refs.length) :
    any_has_byte_loop.body refs b r ⦃ c =>
      match c with
      | .cont j => r.val < refs.length ∧ ¬ (∃ ref, refs.val[r.val]? = some ref ∧ b ∈ ref.val) ∧
          j.val = r.val + 1
      | .done j => j = r ∧ (refs.length ≤ r.val ∨ ∃ ref, refs.val[r.val]? = some ref ∧ b ∈ ref.val) ⦄ := by
  unfold any_has_byte_loop.body
  dsimp only
  split
  · rename_i below
    have below : r.val < refs.length := by scalar_tac
    step as ⟨ v, hv ⟩
    have at_r : refs.val[r.val]? = some v := by rw [List.getElem?_eq_getElem below, hv]
    step as ⟨ has, hhas ⟩
    split
    · rename_i found
      simp only [WP.spec_ok]
      refine ⟨trivial, Or.inr ⟨v, at_r, ?_⟩⟩
      simpa [alloc.vec.Vec.deref] using hhas.mp found
    · rename_i not_found
      step as ⟨ j, hj ⟩
      refine ⟨below, ?_, hj⟩
      rintro ⟨ref, hr, mem⟩
      rw [at_r, Option.some.injEq] at hr
      subst hr
      exact not_found (hhas.mpr (by simpa [alloc.vec.Vec.deref] using mem))
  · rename_i past
    simp only [WP.spec_ok]
    exact ⟨trivial, Or.inl (by scalar_tac)⟩

/-- `any_has_byte` says whether the byte is in one of the texts. -/
@[step] theorem any_has_byte_says (refs : Slice (alloc.vec.Vec Std.U8)) (b : Std.U8) :
    any_has_byte refs b ⦃ r => (r = true ↔ ∃ ref ∈ refs.val, b ∈ ref.val) ⦄ := by
  unfold any_has_byte
  have loop : any_has_byte_loop refs b 0#usize ⦃ r =>
      0 ≤ r.val ∧ r.val ≤ refs.length ∧
      (∀ k, 0 ≤ k → k < r.val → ¬ (∃ ref, refs.val[k]? = some ref ∧ b ∈ ref.val)) ∧
      (r.val < refs.length → ∃ ref, refs.val[r.val]? = some ref ∧ b ∈ ref.val) ⦄ := by
    unfold any_has_byte_loop
    exact scan_says refs.length (fun k => ∃ ref, refs.val[k]? = some ref ∧ b ∈ ref.val)
      (fun j => any_has_byte_loop.body refs b j) (fun j hj => any_turn refs b j hj) 0#usize (by simp)
  apply WP.spec_bind loop
  intro stop ⟨_, stop_le, before_stop, at_stop⟩
  simp only [WP.spec_ok, decide_eq_true_eq]
  constructor
  · intro below
    obtain ⟨ref, hr, mem⟩ := at_stop (by scalar_tac)
    exact ⟨ref, List.mem_of_getElem? hr, mem⟩
  · rintro ⟨ref, hr, mem⟩
    obtain ⟨k, hk⟩ := List.mem_iff_getElem?.mp hr
    by_contra not_below
    have : stop.val = refs.length := by scalar_tac
    have k_inside : k < refs.length := (List.getElem?_eq_some_iff.mp hk).1
    exact before_stop k (by omega) (by omega) ⟨ref, hk, mem⟩

/-- The loop that makes the list of all the stages before `index`. -/
theorem range_loop_says (index : Std.Usize) :
    dependencies_loop0 index (alloc.vec.Vec.new Std.Usize) 0#usize ⦃ r =>
      r.val.map (·.val) = List.range index.val ⦄ := by
  unfold dependencies_loop0
  apply loop.spec_decr_nat
    (fun (q : alloc.vec.Vec Std.Usize × Std.Usize) => index.val - q.2.val)
    (fun (q : alloc.vec.Vec Std.Usize × Std.Usize) =>
      q.2.val ≤ index.val ∧ q.1.val.map (·.val) = List.range q.2.val)
    (fun (r : alloc.vec.Vec Std.Usize) => r.val.map (·.val) = List.range index.val)
  · rintro ⟨found, i⟩ ⟨le, mapped⟩
    simp only at le mapped ⊢
    unfold dependencies_loop0.body
    split
    · rename_i below
      have below : i.val < index.val := by scalar_tac
      have found_length : found.val.length = i.val := by
        have := congrArg List.length mapped
        simpa using this
      have room : found.val.length < Std.Usize.max := by scalar_tac
      step as ⟨ found1, hfound1 ⟩
      step as ⟨ j, hj ⟩
      refine ⟨by omega, ?_, by omega⟩
      rw [hfound1, List.map_append, mapped, hj, List.range_succ]
      simp
    · rename_i past
      simp only [WP.spec_ok]
      have : i.val = index.val := by scalar_tac
      rw [mapped, this]
  · simp

/-- The loop that goes over the names: what it has found so far are the stages the names before
`r` say, all below `index`. -/
theorem uses_loop_says (names : Slice (Option (alloc.vec.Vec Std.U8)))
    (refs : Slice (alloc.vec.Vec Std.U8)) (index : Std.Usize) (inside : index.val ≤ names.length) :
    dependencies_loop1 names refs index (alloc.vec.Vec.new Std.Usize) 0#usize ⦃ r =>
      Uses names.val index.val (refs.val.map (·.val)) (r.val.map (·.val)) ∧
      ∀ x ∈ r.val, x.val < index.val ⦄ := by
  unfold dependencies_loop1
  apply loop.spec_decr_nat
    (fun (q : alloc.vec.Vec Std.Usize × Std.Usize) => refs.length - q.2.val)
    (fun (q : alloc.vec.Vec Std.Usize × Std.Usize) =>
      q.2.val ≤ refs.length ∧ q.1.val.length ≤ q.2.val ∧
      Uses names.val index.val ((refs.val.take q.2.val).map (·.val)) (q.1.val.map (·.val)) ∧
      ∀ x ∈ q.1.val, x.val < index.val)
    (fun (r : alloc.vec.Vec Std.Usize) =>
      Uses names.val index.val (refs.val.map (·.val)) (r.val.map (·.val)) ∧
      ∀ x ∈ r.val, x.val < index.val)
  · rintro ⟨found, r⟩ ⟨le, short, uses, below_index⟩
    simp only at le short uses below_index ⊢
    unfold dependencies_loop1.body
    dsimp only
    split
    · rename_i below
      have below : r.val < refs.length := by scalar_tac
      step as ⟨ v, hv ⟩
      have take_next : (refs.val.take (r.val + 1)).map (·.val) =
          (refs.val.take r.val).map (·.val) ++ [v.val] := by
        rw [take_one_more refs.val r.val below, List.map_append, ← hv]
        simp
      have named := stage_before_says names (alloc.vec.Vec.deref v) index inside
      apply WP.spec_bind named
      intro o ⟨some_iff, none_iff⟩
      cases o with
      | none =>
        dsimp only
        step as ⟨ j, hj ⟩
        refine ⟨by omega, by omega, ?_, below_index, by omega⟩
        rw [hj, take_next]
        exact Uses.miss uses (by simpa [alloc.vec.Vec.deref] using none_iff.mp rfl)
      | some i1 =>
        dsimp only
        have chosen := (some_iff i1).mp rfl
        have room : found.val.length < Std.Usize.max := by scalar_tac
        step as ⟨ found1, hfound1 ⟩
        step as ⟨ j, hj ⟩
        have i1_below : i1.val < index.val := by
          rcases chosen with ⟨b, _, _⟩ | ⟨_, b, _⟩ <;> exact b
        have found1_length : found1.val.length = found.val.length + 1 := by
          rw [hfound1]; simp
        refine ⟨by omega, by omega, ?_, ?_, by omega⟩
        · rw [hj, take_next, hfound1, List.map_append]
          exact Uses.hit uses (by simpa [alloc.vec.Vec.deref] using chosen)
        · intro x hx
          rw [hfound1] at hx
          rcases List.mem_append.mp hx with old | new
          · exact below_index x old
          · rw [List.mem_singleton.mp new]; exact i1_below
    · rename_i past
      simp only [WP.spec_ok]
      have : r.val = refs.length := by scalar_tac
      rw [this] at uses
      simp only [List.take_length] at uses
      exact ⟨uses, below_index⟩
  · refine ⟨by simp, by simp, ?_, fun x hx => by simp at hx⟩
    simp only [List.take_zero, List.map_nil, alloc.vec.Vec.new, List.map]
    exact Uses.nil

/-- **What a stage uses** (`TheDependencies`). -/
theorem dependencies_says : TheDependencies := by
  intro names refs index inside
  unfold dependencies
  apply WP.spec_bind (any_has_byte_says refs 36#u8)
  intro b hb
  split
  · rename_i dollar
    apply WP.spec_mono (range_loop_says index)
    intro r hr
    refine ⟨fun _ => hr, fun no => ?_, fun x hx => ?_⟩
    · exfalso
      obtain ⟨ref, mem, d⟩ := hb.mp dollar
      exact no ref mem d
    · have : x.val ∈ r.val.map (·.val) := List.mem_map_of_mem hx
      rw [hr, List.mem_range] at this
      exact this
  · rename_i no_dollar
    apply WP.spec_mono (uses_loop_says names refs index inside)
    intro r ⟨uses, below⟩
    refine ⟨fun yes => ?_, fun _ => uses, below⟩
    exfalso
    exact no_dollar (hb.mpr yes)

end StageCore
