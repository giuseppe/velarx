-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the claims about the lists of layers of a probe: `place`,
-- `put`, `reply_place`, `without` and `asked`.
-- Why it is needed: a layer must be answered once, and a reply outside the call must be dropped.
-- Read before this file: Spec.lean, Wanted.lean.
-- Notation: as in Spec.lean and Wanted.lean.
import Steps
import Lists
import FetchwalkCore.Spec
import FetchwalkCore.Wanted
open Aeneas Aeneas.Std Result ControlFlow velarx_fetchwalk_core
namespace FetchwalkCore

/-- A `u32` cast to a `usize` is the same number. -/
theorem cast_u32_usize (x : Std.U32) : (UScalar.cast .Usize x).val = x.val := by
  simp only [UScalar.cast_val_eq]
  apply Nat.mod_eq_of_lt
  have h32 : x.val < 2 ^ 32 := by
    have := x.hBounds
    simpa [UScalarTy.numBits] using this
  have wide : 32 ≤ UScalarTy.Usize.numBits := by
    rcases System.Platform.numBits_eq with h | h <;> simp [UScalarTy.numBits, h]
  calc x.val < 2 ^ 32 := h32
    _ ≤ 2 ^ UScalarTy.Usize.numBits := Nat.pow_le_pow_right (by omega) wide

/-! ### place -/

theorem place_loop_says (layers : Slice Std.U32) (layer : Std.U32) :
    place_loop layers layer 0#usize ⦃ r =>
      r.val ≤ layers.length ∧ (∀ k, k < r.val → layers.val[k]? ≠ some layer) ∧
      (r.val < layers.length → layers.val[r.val]? = some layer) ⦄ := by
  unfold place_loop
  apply loop.spec_decr_nat
    (fun (i : Std.Usize) => layers.length - i.val)
    (fun (i : Std.Usize) => i.val ≤ layers.length ∧ ∀ k, k < i.val → layers.val[k]? ≠ some layer)
    (fun (r : Std.Usize) =>
      r.val ≤ layers.length ∧ (∀ k, k < r.val → layers.val[k]? ≠ some layer) ∧
      (r.val < layers.length → layers.val[r.val]? = some layer))
  · intro i ⟨le, inv⟩
    unfold place_loop.body
    dsimp only
    split
    · rename_i below
      have below : i.val < layers.length := by scalar_tac
      step as ⟨ x, hx ⟩
      have at_i : layers.val[i.val]? = some x := by
        rw [List.getElem?_eq_getElem below]; simp [hx]
      split
      · rename_i differs
        have differs : x ≠ layer := bne_iff_ne.mp differs
        step as ⟨ j, hj ⟩
        refine ⟨by omega, ?_, by omega⟩
        intro k hk
        by_cases e : k = i.val
        · subst e; rw [at_i]; intro h; exact differs (Option.some.inj h)
        · exact inv k (by omega)
      · rename_i same
        have same : x = layer := by
          by_contra h
          exact same (bne_iff_ne.mpr h)
        simp only [WP.spec_ok]
        exact ⟨le, inv, fun _ => by rw [at_i, same]⟩
    · rename_i past
      simp only [WP.spec_ok]
      have : i.val = layers.length := by scalar_tac
      exact ⟨le, inv, fun h => by omega⟩
  · simp

theorem place_says : ThePlaceOfALayer := by
  intro layers layer
  unfold place
  apply WP.spec_bind (place_loop_says layers layer)
  intro i ⟨le, before, at_i⟩
  dsimp only
  split
  · rename_i inside
    have inside : i.val < layers.length := by scalar_tac
    simp only [WP.spec_ok]
    have found := at_i inside
    refine ⟨fun p => ?_, ?_⟩
    · constructor
      · intro h
        have : i = p := Option.some.inj h
        subst this
        exact ⟨found, before⟩
      · rintro ⟨hp, hk⟩
        have e : i.val = p.val := by
          rcases Nat.lt_trichotomy i.val p.val with lt | eq | gt
          · exact absurd found (hk i.val lt)
          · exact eq
          · exact absurd hp (before p.val gt)
        rw [UScalar.val_eq_imp _ _ e]
    · constructor
      · intro h; cases h
      · intro h
        exact absurd (List.mem_of_getElem? found) h
  · rename_i past
    have past : layers.length ≤ i.val := by scalar_tac
    have wl : layers.length = layers.val.length := rfl
    simp only [WP.spec_ok]
    refine ⟨fun p => ?_, ?_⟩
    · constructor
      · intro h; cases h
      · rintro ⟨hp, _⟩
        have : p.val < layers.length := (List.getElem?_eq_some_iff.mp hp).1
        exact absurd (before p.val (by omega)) (by simp [hp])
    · constructor
      · intro _ mem
        obtain ⟨k, hk, e⟩ := List.getElem_of_mem mem
        exact before k (by omega) (by rw [List.getElem?_eq_getElem hk, e])
      · intro _; trivial

/-! ### put and reply_place -/

theorem deref_val {α : Type} (v : alloc.vec.Vec α) : (alloc.vec.Vec.deref v).val = v.val := by
  unfold alloc.vec.Vec.deref
  exact Slice.from_val _ _

theorem put_says : APutLayerIsThereOnce := by
  intro layers layer room
  unfold put
  dsimp only
  have hp := place_says (alloc.vec.Vec.deref layers) layer
  rw [deref_val] at hp
  apply WP.spec_bind hp
  intro o ⟨hsome, hnone⟩
  rcases o with _ | p
  · have notin : layer ∉ layers.val := hnone.mp rfl
    step as ⟨ l1, hl1 ⟩
    refine ⟨fun p => ?_, by simp [notin], fun _ => hl1, fun h => absurd rfl h, fun nd => ?_⟩
    · constructor
      · intro h; cases h
      · intro h'
        exact absurd (List.mem_of_getElem? h'.1) notin
    · rw [hl1]
      refine ⟨?_, by simp⟩
      first
        | exact List.Nodup.concat notin nd
        | (simp [List.nodup_append, nd]; intro a ha h; exact notin (by rw [UScalar.val_eq_imp _ _ h] at ha; exact ha))
        | grind
  · simp only [WP.spec_ok]
    have found : layer ∈ layers.val := by
      by_contra h
      have := hnone.mpr h
      cases this
    refine ⟨fun q => hsome q, ?_, fun h => absurd h (by simp), fun _ => trivial, fun nd => ⟨nd, found⟩⟩
    simp [found]

theorem reply_place_says : TheReplyOfAProbe := by
  intro call seen reply room
  unfold reply_place
  step as ⟨ r1, hr1 ⟩
  have hv : r1.val = reply.val := by rw [hr1, cast_u32_usize]
  try dsimp only
  split
  · rename_i past
    have past : call.length ≤ reply.val := by scalar_tac
    simp only [WP.spec_ok]
    refine ⟨fun _ => by simp, ?_, ?_⟩
    · intro layer h
      rw [List.getElem?_eq_none (by omega)] at h
      simp at h
    · intro layer h
      rw [List.getElem?_eq_none (by omega)] at h
      simp at h
  · rename_i inside
    have below : reply.val < call.length := by scalar_tac
    have wl : call.length = call.val.length := rfl
    step as ⟨ layer, hl ⟩
    have at_k : call.val[reply.val]? = some layer := by
      rw [← hv, List.getElem?_eq_getElem (by omega : r1.val < call.val.length)]
      simp [hl]
    have same : ∀ l : Std.U32, call.val[reply.val]? = some l → l = layer := fun l h => by
      rw [at_k] at h; exact (Option.some.inj h).symm
    have hp := put_says seen layer room
    apply WP.spec_bind hp
    rintro ⟨o, seen1⟩ ⟨hsome, hnone, hadd, hsame, _⟩
    dsimp only at hsome hnone hadd hsame
    rcases o with _ | p
    · have notin : layer ∉ seen.val := hnone.mp rfl
      have hs := hadd rfl
      refine (WP.spec_ok _).mpr ?_
      refine ⟨fun h => by omega, ?_, ?_⟩
      · intro l hl' hin
        have := same l hl'
        subst this
        exact absurd hin notin
      · intro l hl' _
        have := same l hl'
        subst this
        exact ⟨rfl, hs⟩
    · have hin : layer ∈ seen.val := by
        by_contra h
        have := hnone.mpr h
        cases this
      have hs := hsame (by simp)
      refine (WP.spec_ok _).mpr ?_
      refine ⟨fun h => by omega, ?_, ?_⟩
      · intro l hl' _
        have := same l hl'
        subst this
        exact ⟨rfl, hs⟩
      · intro l hl' nin
        have := same l hl'
        subst this
        exact absurd hin nin

/-! ### without and asked -/

/-- One more element of a list, filtered. -/
theorem filter_step {α : Type} (l : List α) (p : α → Bool) (i : Nat) (inside : i < l.length) :
    (l.take (i + 1)).filter p =
      (l.take i).filter p ++ (if p l[i] = true then [l[i]] else []) := by
  rw [take_one_more l i inside, List.filter_append]
  by_cases h : p l[i] = true
  · simp [List.filter_cons, h]
  · simp [List.filter_cons, h]

theorem without_loop_says (layers : Slice Std.U32) (layer : Std.U32) :
    without_loop layers layer (alloc.vec.Vec.new Std.U32) 0#usize ⦃ r =>
      r.val = layers.val.filter (fun l => decide (l ≠ layer)) ⦄ := by
  unfold without_loop
  apply loop.spec_decr_nat
    (fun (q : alloc.vec.Vec Std.U32 × Std.Usize) => layers.length - q.2.val)
    (fun (q : alloc.vec.Vec Std.U32 × Std.Usize) =>
      q.2.val ≤ layers.length ∧
      q.1.val = (layers.val.take q.2.val).filter (fun l => decide (l ≠ layer)))
    (fun (r : alloc.vec.Vec Std.U32) =>
      r.val = layers.val.filter (fun l => decide (l ≠ layer)))
  · rintro ⟨kept, i⟩ ⟨le, inv⟩
    simp only at le inv ⊢
    unfold without_loop.body
    dsimp only
    split
    · rename_i below
      have below : i.val < layers.length := by scalar_tac
      have hlen : kept.val.length ≤ i.val := by
        rw [inv]
        exact (List.length_filter_le _ _).trans (by simp)
      have room : kept.val.length < Std.Usize.max := by scalar_tac
      have wl : layers.length = layers.val.length := rfl
      step as ⟨ x, hx ⟩
      have step_eq := filter_step layers.val (fun l => decide (l ≠ layer)) i.val (by omega)
      split
      · rename_i differs
        have differs : x ≠ layer := bne_iff_ne.mp differs
        step as ⟨ kept1, hkept1 ⟩
        step as ⟨ j, hj ⟩
        refine ⟨by omega, ?_, by omega⟩
        rw [hkept1, hj, step_eq, inv]
        simp [← hx, differs]
      · rename_i same
        have same : x = layer := by
          by_contra h
          exact same (bne_iff_ne.mpr h)
        step as ⟨ j, hj ⟩
        refine ⟨by omega, ?_, by omega⟩
        rw [hj, step_eq, inv]
        simp [← hx, same]
    · rename_i past
      simp only [WP.spec_ok]
      have : i.val = layers.length := by scalar_tac
      rw [inv, this]
      simp
  · simp

theorem without_says : TheLayersWithout := by
  intro layers layer
  unfold without
  exact without_loop_says layers layer

/-- The layer has a binary table. -/
@[step]
theorem binary_says (has_table : Slice Bool) (layer : Std.U32) :
    binary has_table layer ⦃ r => (r = true ↔ Binary has_table.val layer) ⦄ := by
  unfold binary
  step as ⟨ index, hindex ⟩
  have hv : index.val = layer.val := by rw [hindex, cast_u32_usize]
  split
  · rename_i inside
    have inside : index.val < has_table.length := by scalar_tac
    step as ⟨ b, hb ⟩
    have flag := flag_is has_table index.val inside b hb
    unfold Binary On
    rw [← hv]
    exact flag.2
  · rename_i past
    simp only [WP.spec_ok]
    have past : has_table.length ≤ index.val := by scalar_tac
    unfold Binary On
    rw [← hv, List.getElem?_eq_none (by omega)]
    simp

theorem asked_loop_says (layers : Slice Std.U32) (has_table : Slice Bool) (reads_table : Bool) :
    asked_loop layers has_table reads_table (alloc.vec.Vec.new Std.U32) 0#usize ⦃ r =>
      r.val = layers.val.filter
        (fun l => decide (reads_table = true ∨ ¬ Binary has_table.val l)) ⦄ := by
  unfold asked_loop
  apply loop.spec_decr_nat
    (fun (q : alloc.vec.Vec Std.U32 × Std.Usize) => layers.length - q.2.val)
    (fun (q : alloc.vec.Vec Std.U32 × Std.Usize) =>
      q.2.val ≤ layers.length ∧
      q.1.val = (layers.val.take q.2.val).filter
        (fun l => decide (reads_table = true ∨ ¬ Binary has_table.val l)))
    (fun (r : alloc.vec.Vec Std.U32) =>
      r.val = layers.val.filter
        (fun l => decide (reads_table = true ∨ ¬ Binary has_table.val l)))
  · rintro ⟨acc, i⟩ ⟨le, inv⟩
    simp only at le inv ⊢
    unfold asked_loop.body
    dsimp only
    split
    · rename_i below
      have below : i.val < layers.length := by scalar_tac
      have hlen : acc.val.length ≤ i.val := by
        rw [inv]
        exact (List.length_filter_le _ _).trans (by simp)
      have room : acc.val.length < Std.Usize.max := by scalar_tac
      have wl : layers.length = layers.val.length := rfl
      step as ⟨ layer, hx ⟩
      have step_eq := filter_step layers.val
        (fun l => decide (reads_table = true ∨ ¬ Binary has_table.val l)) i.val (by omega)
      have at_i : layers.val[i.val] = layer := hx.symm
      split
      · rename_i reads
        step as ⟨ acc1, hacc1 ⟩
        step as ⟨ j, hj ⟩
        refine ⟨by omega, ?_, by omega⟩
        rw [hacc1, hj, step_eq, inv]
        simp [at_i, reads]
      · rename_i reads
        step as ⟨ b, hb ⟩
        split
        · rename_i listed
          step as ⟨ j, hj ⟩
          refine ⟨by omega, ?_, by omega⟩
          rw [hj, step_eq, inv]
          have : Binary has_table.val layer := hb.mp listed
          simp [at_i, reads, this]
        · rename_i unlisted
          step as ⟨ acc1, hacc1 ⟩
          step as ⟨ j, hj ⟩
          refine ⟨by omega, ?_, by omega⟩
          have : ¬ Binary has_table.val layer := fun h => unlisted (hb.mpr h)
          rw [hacc1, hj, step_eq, inv]
          simp [at_i, reads, this]
    · rename_i past
      simp only [WP.spec_ok]
      have : i.val = layers.length := by scalar_tac
      rw [inv, this]
      simp
  · simp

theorem asked_says : TheLayersAsked := by
  intro layers has_table reads_table
  unfold asked
  exact asked_loop_says layers has_table reads_table

end FetchwalkCore
