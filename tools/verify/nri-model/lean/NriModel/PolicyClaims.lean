-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof of `PolicyKeepsInvariants` of Spec.lean, for the model of
-- Policy.lean.
--
-- Why it is needed: the mounts are the one invariant that is not a line.  `apply` changes the
-- mounts one edit after another, so the proof is by induction on the list of edits, with an
-- invariant of the mounts at every step (`MountsInv`): every mount is one of the original or is
-- at a place where a mount may be, and every protected mount of the original is still there.  An
-- edit the check lets through keeps it (`step_inv`).  The other fields are a line each: the
-- check says the adjustment has no namespace and no path of the cgroups, so `apply` leaves them;
-- and an annotation or a file that the adjustment does not name is not changed
-- (`fold_upd_untouched`).
--
-- Read before this file: NriModel/Spec.lean and Policy.lean.
--
-- Notation: `l.filter p` is the elements of `l` that satisfy `p`; `foldl` applies an edit after
-- another to a container; `generalizing` says that the induction is for every starting container.
import NriModel.Spec
namespace NriModel

/-- The invariant of the mounts after some of the edits: every mount is one the container had or
is at a place where a mount may be, and every guarded mount it had is still there. -/
def MountsInv (f : Facts) (before ms : List Mount) : Prop :=
  (∀ m ∈ ms, m ∈ before ∨ Placed f m.dest) ∧
  (∀ b ∈ before, Guarded f b.dest → b ∈ ms)

/-- A place the check lets a mount be added at is a place where a mount may be. -/
theorem good_placed (f : Facts) (d : Path) (h : GoodMount f d = true) : Placed f d := by
  simp only [GoodMount, OverImage, System, Bool.and_eq_true, Bool.not_eq_true', List.any_eq_false,
    bne_iff_ne] at h
  obtain ⟨⟨hd, hover⟩, hsys⟩ := h
  refine ⟨hd, fun t ht => ?_, ?_⟩
  · have := hover t ht
    simpa [Bool.or_eq_false_iff] using this
  · simpa [System] using hsys

/-- A guarded place is not a place where a mount may be. -/
theorem guarded_not_placed (f : Facts) (d : Path) (g : Guarded f d) : ¬ Placed f d := by
  rintro ⟨_, hi, hs⟩
  rcases g with ⟨t, ht, hu⟩ | h
  · exact absurd hu (by simp [(hi t ht).1])
  · rw [hs] at h; exact absurd h (by simp)

/-- An edit that the check lets through keeps the invariant of the mounts. -/
theorem step_inv (f : Facts) (before ms : List Mount) (e : MountEdit)
    (he : checkMount f e = true) (inv : MountsInv f before ms) :
    MountsInv f before (stepMount ms e) := by
  obtain ⟨i1, i2⟩ := inv
  cases e with
  | set m =>
    simp only [checkMount] at he
    have placed := good_placed f m.dest he
    constructor
    · intro x hx
      simp only [stepMount, List.mem_append, List.mem_filter, List.mem_singleton] at hx
      rcases hx with ⟨hx, _⟩ | rfl
      · exact i1 x hx
      · exact Or.inr placed
    · intro b hb hg
      simp only [stepMount, List.mem_append, List.mem_filter, List.mem_singleton]
      left
      refine ⟨i2 b hb hg, ?_⟩
      simp only [bne_iff_ne, ne_eq]
      intro heq
      rw [heq] at hg
      exact guarded_not_placed f m.dest hg placed
  | remove d =>
    simp only [checkMount, Bool.and_eq_true, Bool.not_eq_true'] at he
    constructor
    · intro x hx
      simp only [stepMount, List.mem_filter] at hx
      exact i1 x hx.1
    · intro b hb hg
      simp only [stepMount, List.mem_filter]
      refine ⟨i2 b hb hg, ?_⟩
      simp only [bne_iff_ne, ne_eq]
      intro heq
      rw [heq] at hg
      rcases hg with ⟨t, ht, hu⟩ | h
      · have : InImage f d = true := by simp only [InImage, List.any_eq_true]; exact ⟨t, ht, hu⟩
        rw [he.1] at this; exact absurd this (by simp)
      · rw [he.2] at h; exact absurd h (by simp)

/-- So does a list of them, one after the other. -/
theorem fold_inv (f : Facts) (before : List Mount) (es : List MountEdit) (ms : List Mount)
    (he : es.all (checkMount f) = true) (inv : MountsInv f before ms) :
    MountsInv f before (es.foldl stepMount ms) := by
  induction es generalizing ms with
  | nil => exact inv
  | cons e es ih =>
    simp only [List.all_cons, Bool.and_eq_true] at he
    exact ih _ he.2 (step_inv f before ms e he.1 inv)

/-- A map that is changed at other keys only has the same value at `k`. -/
theorem fold_upd_untouched {α : Type} (es : List α) (key : α → Nat) (val : α → Option Nat)
    (g : Nat → Option Nat) (k : Nat) (h : ∀ e ∈ es, key e ≠ k) :
    (es.foldl (fun g e => upd g (key e) (val e)) g) k = g k := by
  induction es generalizing g with
  | nil => rfl
  | cons e es ih =>
    simp only [List.foldl_cons]
    rw [ih (upd g (key e) (val e)) (fun x hx => h x (by simp [hx]))]
    have := h e (by simp)
    simp [upd, Ne.symm this]

/-- `PolicyKeepsInvariants`: the pieces of `Keeps`, one after the other. -/
theorem policy_keeps_invariants : PolicyKeepsInvariants := by
  intro pol f c a ok
  simp only [check, Bool.and_eq_true, List.isEmpty_iff, Option.isNone_iff_eq_none] at ok
  obtain ⟨⟨⟨⟨⟨hm, hs⟩, hn⟩, hc⟩, ha⟩, hf⟩ := ok
  have mounts := fold_inv f c.mounts a.mounts c.mounts hm
    ⟨fun m hm => Or.inl hm, fun b hb _ => hb⟩
  refine ⟨mounts.1, mounts.2, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · refine ⟨a.devices.map fun d => { allow := true, major := some d.1, minor := some d.2 }, rfl, ?_⟩
    intro r hr
    simp only [List.mem_map] at hr
    obtain ⟨d, _, rfl⟩ := hr
    simp
  · intro _ hb
    cases hsa : a.seccomp <;> simp only [apply, hsa] <;> intro h <;> simp_all
  · intro hne
    cases hsa : a.seccomp with
    | none => simp [apply, hsa] at hne
    | some e =>
      simp only [hsa, Bool.and_eq_true, Bool.or_eq_true, Bool.not_eq_true'] at hs
      refine ⟨e, by simp [apply, hsa], hs.1, ?_⟩
      exact hs.2
  · simp [apply, hn]
  · simp [apply, hc]
  · intro k hk
    simp only [apply]
    apply fold_upd_untouched
    intro e he
    have := List.all_eq_true.mp ha e he
    intro heq
    rw [heq] at this
    simp [hk] at this
  · intro k hk
    by_cases hok : f.fileOk k = true
    · exact hok
    · exfalso
      apply hk
      simp only [apply]
      apply fold_upd_untouched
      intro e he heq
      have := List.all_eq_true.mp hf e he
      rw [heq] at this
      exact hok this

end NriModel
