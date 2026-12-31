-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof of `ConfineNeverLeavesTheRoot` (Spec.lean): what `confine` of
-- crates/tar-core keeps of the name of an entry of a layer has no `..`.
--
-- Why it is needed: the names come from archives that are not trusted, and a name that kept a
-- `..` would be a way out of the root of the image.
--
-- The invariant of the loop (`Kept`) is that the first `count` ranges are components; `keep`
-- puts one more after them, `confine_one` gives it only a piece that is one, and `..` takes the
-- last one off.
--
-- Read before this file: the statements in Spec.lean (`Component`).
import TarCore.Spec

open Aeneas Aeneas.Std Result velarx_tar_core

namespace TarCore

/-- What the loop knows of the ranges: the first `count` are components, and there are no more
than `bound` ranges. -/
def Kept (path : List Std.U8) (bound : Nat) (kept : List (Std.Usize × Std.Usize))
    (count : Nat) : Prop :=
  count ≤ kept.length ∧ kept.length ≤ bound ∧ ∀ range ∈ kept.take count, Component path range

/-- `keep` puts the range after the first `count`. -/
theorem keep_spec (kept : alloc.vec.Vec (Std.Usize × Std.Usize)) (count : Std.Usize)
    (range : Std.Usize × Std.Usize) (below : count.val ≤ kept.val.length)
    (room : kept.val.length < Std.Usize.max) :
    keep kept count range ⦃ n kept' =>
      n.val = count.val + 1 ∧ n.val ≤ kept'.val.length ∧
        kept'.val.length ≤ kept.val.length + 1 ∧
        kept'.val.take n.val = kept.val.take count.val ++ [range] ⦄ := by
  unfold keep
  simp only [alloc.vec.Vec.len]
  split
  · rename_i inside
    have inside : count.val < kept.val.length := by scalar_tac
    simp only [alloc.vec.Vec.index_mut_slice_index]
    step with alloc.vec.Vec.index_mut_usize_spec as ⟨ slot, _, hback ⟩
    obtain ⟨old, back⟩ := slot
    simp only at hback ⊢
    subst hback
    step as ⟨ n, hn ⟩
    have length : (kept.set count range).val.length = kept.val.length := by simp
    have value : (kept.set count range).val = kept.val.set count.val range := by simp
    refine ⟨hn, by omega, by omega, ?_⟩
    rw [hn, value, List.take_add_one, List.getElem?_set_self inside,
      List.take_set_of_le (Nat.le_refl _)]
    rfl
  · rename_i outside
    have full : count.val = kept.val.length := by scalar_tac
    step with alloc.vec.Vec.push_spec as ⟨ more, hmore ⟩
    step as ⟨ n, hn ⟩
    refine ⟨hn, by simp [hmore]; omega, by simp [hmore], ?_⟩
    rw [hn, hmore, full, List.take_length, List.take_of_length_le (by simp)]

/-- A piece between two `/` that is neither empty, `.` nor `..` is a component. -/
theorem component_of (path : List Std.U8) (start stop : Std.Usize)
    (nonempty : start.val < stop.val) (inside : stop.val ≤ path.length)
    (no_slash : 47#u8 ∉ (path.take stop.val).drop start.val)
    (not_dot : ¬ (stop.val = start.val + 1 ∧ path[start.val]? = some 46#u8))
    (not_dots : ¬ (stop.val = start.val + 2 ∧ path[start.val]? = some 46#u8 ∧
      path[start.val + 1]? = some 46#u8)) :
    Component path (start, stop) := by
  refine ⟨nonempty, inside, no_slash, ?_, ?_⟩
  · intro h
    have size := congrArg List.length h
    simp at size
    have one : stop.val = start.val + 1 := by omega
    apply not_dot
    refine ⟨one, ?_⟩
    have first := congrArg (fun l => l[0]?) h
    simpa [List.getElem?_drop, List.getElem?_take, nonempty] using first
  · intro h
    have size := congrArg List.length h
    simp at size
    have two : stop.val = start.val + 2 := by omega
    apply not_dots
    have first := congrArg (fun l => l[0]?) h
    have second := congrArg (fun l => l[1]?) h
    refine ⟨two, ?_, ?_⟩
    · simpa [List.getElem?_drop, List.getElem?_take, nonempty] using first
    · simpa [List.getElem?_drop, List.getElem?_take, two] using second

/-- What the piece between two `/` does keeps the invariant, up to its end. -/
theorem confine_one_spec (path : Slice Std.U8) (start stop : Std.Usize)
    (kept : alloc.vec.Vec (Std.Usize × Std.Usize)) (count : Std.Usize)
    (ordered : start.val ≤ stop.val) (inside : stop.val ≤ path.length)
    (no_slash : 47#u8 ∉ (path.val.take stop.val).drop start.val)
    (before : Kept path.val start.val kept.val count.val) :
    confine_one path start stop kept count ⦃ n kept' =>
      Kept path.val stop.val kept'.val n.val ⦄ := by
  obtain ⟨below, bounded, good⟩ := before
  have same : Kept path.val stop.val kept.val count.val :=
    ⟨below, Nat.le_trans bounded ordered, good⟩
  have popped : ∀ n : Nat, n ≤ count.val → Kept path.val stop.val kept.val n := by
    intro n hn
    refine ⟨by omega, by omega, fun range h => good range ?_⟩
    exact (List.take_sublist_take_left hn).subset h
  have added : start.val < stop.val → Component path.val (start, stop) →
      keep kept count (start, stop) ⦃ n kept' => Kept path.val stop.val kept'.val n.val ⦄ := by
    intro nonempty component
    have room : kept.val.length < Std.Usize.max := by
      have : stop.val ≤ Std.Usize.max := by scalar_tac
      omega
    apply Std.WP.spec_mono (keep_spec kept count (start, stop) below room)
    rintro ⟨n, kept'⟩ ⟨_, covered, grown, taken⟩
    refine ⟨covered, Nat.le_trans grown (by omega), fun range h => ?_⟩
    rw [taken, List.mem_append, List.mem_singleton] at h
    rcases h with h | h
    · exact good range h
    · exact h ▸ component
  unfold confine_one
  step as ⟨ len, hlen ⟩
  split
  · simp only [Std.WP.spec_ok]
    exact same
  rename_i not_empty
  have nonempty : start.val < stop.val := by scalar_tac
  have component := component_of path.val start stop nonempty inside no_slash
  split
  · rename_i is_one
    have one : stop.val = start.val + 1 := by scalar_tac
    step as ⟨ c, hc ⟩
    split
    · simp only [Std.WP.spec_ok]
      exact same
    rename_i not_dot
    have other : path.val[start.val]? ≠ some 46#u8 := by
      intro h
      apply not_dot
      have : start.val < path.val.length := by scalar_tac
      rw [List.getElem?_eq_getElem this] at h
      rw [hc]
      exact Option.some.inj h
    split
    · exfalso
      scalar_tac
    exact added nonempty (component (fun h => other h.2) (fun h => by omega))
  rename_i not_one
  split
  · rename_i is_two
    have two : stop.val = start.val + 2 := by scalar_tac
    step as ⟨ c, hc ⟩
    have at_start : path.val[start.val]? = some c := by
      have : start.val < path.val.length := by scalar_tac
      rw [List.getElem?_eq_getElem this, hc]
    split
    · step as ⟨ next, hnext ⟩
      step as ⟨ d, hd ⟩
      have at_next : path.val[start.val + 1]? = some d := by
        have : start.val + 1 < path.val.length := by scalar_tac
        rw [List.getElem?_eq_getElem this, hd]
        simp [hnext]
      split
      · simp only [lift, Std.bind_ok, Std.WP.spec_ok]
        apply popped
        simp only [core.num.Usize.saturating_sub, UScalar.saturating_sub]
        show (BitVec.ofNat _ (count.val - 1)).toNat ≤ count.val
        rw [BitVec.toNat_ofNat]
        exact Nat.le_trans (Nat.mod_le _ _) (Nat.sub_le _ _)
      · rename_i other
        refine added nonempty (component (fun h => by omega) (fun h => other ?_))
        exact Option.some.inj (at_next.symm.trans h.2.2)
    · rename_i other
      refine added nonempty (component (fun h => by omega) (fun h => other ?_))
      exact Option.some.inj (at_start.symm.trans h.2.1)
  · rename_i not_two
    refine added nonempty (component (fun h => not_one ?_) (fun h => not_two ?_))
    · scalar_tac
    · scalar_tac

/-- As Spec.lean says. -/
theorem confine_never_leaves_the_root : ConfineNeverLeavesTheRoot := by
  intro path
  unfold confine confine_loop
  apply Std.WP.spec_bind (Pₘ := fun (r : alloc.vec.Vec (Std.Usize × Std.Usize) ×
    Std.Usize × Std.Usize) => r.2.2.val ≤ path.length ∧ 47#u8 ∉ path.val.drop r.2.2.val ∧
      Kept path.val r.2.2.val r.1.val r.2.1.val)
  · apply loop.spec_decr_nat (fun s => path.length - s.2.2.2.val)
      (fun s => s.2.2.2.val ≤ path.length ∧ s.2.2.1.val ≤ s.2.2.2.val ∧
        47#u8 ∉ (path.val.take s.2.2.2.val).drop s.2.2.1.val ∧
        Kept path.val s.2.2.1.val s.1.val s.2.1.val)
    · rintro ⟨kept, count, start, i⟩ ⟨hi, hstart, no_slash, inv⟩
      simp only at hi hstart no_slash inv
      simp only [confine_loop.body]
      split
      · rename_i inside
        have hlt : i.val < path.val.length := by scalar_tac
        step as ⟨ b, hb ⟩
        have grown : path.val.take (i.val + 1) = path.val.take i.val ++ [b] := by
          rw [List.take_add_one, List.getElem?_eq_getElem hlt, hb]
          rfl
        split
        · step with confine_one_spec path start i kept count hstart (by scalar_tac) no_slash inv
            as ⟨ result, inv' ⟩
          obtain ⟨n, kept'⟩ := result
          replace inv' : Kept path.val i.val kept'.val n.val := inv'
          step as ⟨ next, hnext ⟩
          step as ⟨ j, hj ⟩
          refine ⟨by scalar_tac, by scalar_tac, ?_, ?_, by scalar_tac⟩
          · rw [hj, hnext]
            simp
          · rw [hnext]
            exact ⟨inv'.1, by have := inv'.2.1; omega, inv'.2.2⟩
        · rename_i not_slash
          simp only [Std.bind_ok]
          step as ⟨ j, hj ⟩
          refine ⟨by scalar_tac, by scalar_tac, ?_, inv, by scalar_tac⟩
          rw [hj, grown, List.drop_append_of_le_length (by simp; omega), List.mem_append,
            List.mem_singleton]
          rintro (h | h)
          · exact no_slash h
          · exact not_slash h.symm
      · rename_i outside
        have : i.val = path.val.length := by scalar_tac
        simp only [Std.WP.spec_ok]
        rw [this, List.take_length] at no_slash
        exact ⟨by scalar_tac, no_slash, inv⟩
    · exact ⟨Nat.zero_le _, Nat.le_refl _, by simp, by simp [Kept]⟩
  · rintro ⟨kept, count, start⟩ ⟨hstart, no_slash, inv⟩
    simp only at hstart no_slash inv ⊢
    step with confine_one_spec path start (Slice.len path) kept count (by scalar_tac)
      (by scalar_tac) (by simpa using no_slash) inv as ⟨ n, kept' ⟩
    have inv' : Kept path.val (Slice.len path).val kept'.val n.val := by assumption
    replace inv' : Kept path.val path.length kept'.val n.val := by simpa using inv'
    exact ⟨inv'.1, inv'.2.2⟩

end TarCore
