-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the claims about every state of a build: what is true at the
-- start and kept by each move the shell makes (`Reach`), so it is true everywhere.
-- Why it is needed: Claims.lean ties each claim of Spec.lean to its proof.
-- Read before this file: Spec.lean, Sched.lean.
-- Notation: as in Spec.lean; `Inv` is what the proofs keep true in every state.
import Steps
import StageCore.Sched
open Aeneas Aeneas.Std Result ControlFlow velarx_stage_core
namespace StageCore

/-- What the answer of a call is, when the call is known to return it. -/
theorem of_ok {α : Type} {m : Result α} {x : α} {P : α → Prop} (h : m = ok x) (spec : m ⦃ r => P r ⦄) :
    P x := by
  rw [h] at spec
  exact (WP.spec_ok x).mp spec

/-- A flag of a list with a flag set: the one set, or what it was. -/
theorem on_set (l : List Bool) (i k : Nat) :
    On (l.set i true) k ↔ (i = k ∧ i < l.length) ∨ On l k := by
  unfold On
  rw [List.getElem?_set]
  by_cases same : i = k
  · subst same
    by_cases inside : i < l.length
    · simp [inside]
    · have : l[i]? = none := List.getElem?_eq_none (by omega)
      simp [inside, this]
  · simp [same]

/-- What no list of `false` has. -/
theorem not_on_replicate (n k : Nat) : ¬ On (List.replicate n false) k := by
  unfold On
  rw [List.getElem?_replicate]
  split <;> simp

/-- What is true of every state of a build. -/
structure Inv (needed : Slice Bool) (deps : Slice (alloc.vec.Vec Std.Usize)) (jobs : Std.Usize)
    (s : Sched) : Prop where
  shape : Shape needed.length s
  started_needed : ∀ i, On s.started.val i → On needed.val i
  done_started : ∀ i, On s.done.val i → On s.started.val i
  flushed_done : ∀ i, On s.flushed.val i → On s.done.val i
  deps_first : ∀ i, On s.started.val i → ∀ d : alloc.vec.Vec Std.Usize, deps.val[i]? = some d →
    ∀ u ∈ d.val, ¬ On needed.val u.val ∨ On s.done.val u.val
  flush_order : ∀ i, On s.flushed.val i → ∀ j, j < i → On needed.val j → On s.flushed.val j
  at_most : NumRunning s ≤ jobs.val

/-- Counting one more: when the flag of the place `i` is made true, and it was not, the count of the
places that satisfy the test is one more. -/
theorem count_one_more (p p' : Nat → Bool) (i : Nat) (hp : p i = false) (hp' : p' i = true)
    (others : ∀ k, k ≠ i → p' k = p k) (m : Nat) (hi : i < m) :
    (List.range m).countP p' = (List.range m).countP p + 1 := by
  induction m with
  | zero => omega
  | succ m ih =>
    rw [List.range_succ, List.countP_append, List.countP_append]
    rcases Nat.lt_or_ge i m with below | here
    · have e : p' m = p m := others m (by omega)
      rw [ih below]
      simp [e]
      omega
    · have : i = m := by omega
      subst this
      have same : (List.range i).countP p' = (List.range i).countP p := by
        apply List.countP_congr
        intro k hk
        rw [List.mem_range] at hk
        rw [others k (by omega)]
      rw [same]
      simp [hp, hp']

/-- A build begins in a state that keeps everything. -/
theorem init_inv (needed : Slice Bool) (deps : Slice (alloc.vec.Vec Std.Usize)) (jobs : Std.Usize)
    {s : Sched} (h : sched (Slice.len needed) = ok s) : Inv needed deps jobs s := by
  have made := of_ok h (sched_says (Slice.len needed))
  obtain ⟨hs, hd, hf, _⟩ := made
  have len : (Slice.len needed).val = needed.length := rfl
  rw [len] at hs hd hf
  refine ⟨⟨by simp [Slice.length, alloc.vec.Vec.length, hs], by simp [alloc.vec.Vec.length, hd],
    by simp [alloc.vec.Vec.length, hf]⟩, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro i h; rw [hs] at h; exact absurd h (not_on_replicate _ _)
  · intro i h; rw [hd] at h; exact absurd h (not_on_replicate _ _)
  · intro i h; rw [hf] at h; exact absurd h (not_on_replicate _ _)
  · intro i h; rw [hs] at h; exact absurd h (not_on_replicate _ _)
  · intro i h; rw [hf] at h; exact absurd h (not_on_replicate _ _)
  · unfold NumRunning
    have : (List.range s.started.length).countP
        (fun i => decide (On s.started.val i ∧ ¬ On s.done.val i)) = 0 := by
      apply List.countP_eq_zero.mpr
      intro k _
      simp [hs, not_on_replicate]
    rw [this]
    exact Nat.zero_le _

/-- Starting what `next_start` offers keeps everything. -/
theorem start_inv (needed : Slice Bool) (deps : Slice (alloc.vec.Vec Std.Usize))
    (jobs : Std.Usize) (wf : Wf needed deps) {s t : Sched} {i : Std.Usize}
    (inv : Inv needed deps jobs s) (hn : next_start s needed deps jobs = ok (some i))
    (hs : start s i = ok t) : Inv needed deps jobs t := by
  obtain ⟨hdl, wfd⟩ := wf
  have ns := of_ok hn (next_start_says needed.length s needed deps jobs inv.shape rfl hdl wfd)
  obtain ⟨open_, may, first⟩ := (ns.1 i).mp rfl
  have hi : i.val < needed.length := may_start_inside rfl may
  have mv := of_ok hs (moves_say needed.length s i inv.shape hi).1
  obtain ⟨tstarted, tdone, tflushed, tfailed⟩ := mv
  obtain ⟨on_needed, not_started, deps_ok⟩ := may
  have s_len := inv.shape
  obtain ⟨ls, ld, lf⟩ := s_len
  have ls' : s.started.val.length = needed.length := ls
  have started_iff : ∀ k, On t.started.val k ↔ k = i.val ∨ On s.started.val k := by
    intro k
    rw [tstarted, on_set]
    constructor
    · rintro (⟨h, _⟩ | h)
      · exact Or.inl h.symm
      · exact Or.inr h
    · rintro (h | h)
      · exact Or.inl ⟨h.symm, by omega⟩
      · exact Or.inr h
  have done_eq : ∀ k, On t.done.val k ↔ On s.done.val k := by
    intro k; rw [tdone]
  have flushed_eq : ∀ k, On t.flushed.val k ↔ On s.flushed.val k := by
    intro k; rw [tflushed]
  refine ⟨⟨?_, ?_, ?_⟩, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · exact (show t.started.val.length = needed.length by rw [tstarted, List.length_set]; exact ls')
  · rw [tdone]; exact ld
  · rw [tflushed]; exact lf
  · intro k hk
    rcases (started_iff k).mp hk with rfl | old
    · exact on_needed
    · exact inv.started_needed k old
  · intro k hk
    exact (started_iff k).mpr (Or.inr (inv.done_started k ((done_eq k).mp hk)))
  · intro k hk
    exact (done_eq k).mpr (inv.flushed_done k ((flushed_eq k).mp hk))
  · intro k hk d hd u mem
    rw [tdone]
    rcases (started_iff k).mp hk with rfl | old
    · exact deps_ok d hd u mem
    · exact inv.deps_first k old d hd u mem
  · intro k hk j hj nj
    exact (flushed_eq j).mpr (inv.flush_order k ((flushed_eq k).mp hk) j hj nj)
  · have not_done : ¬ On s.done.val i.val := fun h => not_started (inv.done_started _ h)
    have counted : NumRunning t = NumRunning s + 1 := by
      unfold NumRunning
      have tl : t.started.val.length = s.started.val.length := by
        rw [tstarted, List.length_set]
      rw [show t.started.length = s.started.length from tl]
      apply count_one_more _ _ i.val
      · simp [not_started]
      · exact decide_eq_true ⟨(started_iff i.val).mpr (Or.inl rfl), fun h => not_done ((done_eq _).mp h)⟩
      · intro k hk
        simp only [decide_eq_decide, started_iff k, done_eq k]
        constructor
        · rintro ⟨h1, h2⟩
          exact ⟨h1.resolve_left hk, h2⟩
        · rintro ⟨h1, h2⟩
          exact ⟨Or.inr h1, h2⟩
      · omega
    have := open_.2
    unfold Open at open_
    rw [counted]
    omega

/-- Finishing a stage that runs keeps everything. -/
theorem finish_inv (needed : Slice Bool) (deps : Slice (alloc.vec.Vec Std.Usize))
    (jobs : Std.Usize) {s t : Sched} {i : Std.Usize} {b : Bool}
    (inv : Inv needed deps jobs s) (started : On s.started.val i.val)
    (not_done : ¬ On s.done.val i.val) (hf : finish s i b = ok t) : Inv needed deps jobs t := by
  have on_needed := inv.started_needed _ started
  have hi : i.val < needed.length := (List.getElem?_eq_some_iff.mp on_needed).1
  have mv := of_ok hf ((moves_say needed.length s i inv.shape hi).2.1 b)
  obtain ⟨tdone, tstarted, tflushed, tfailed⟩ := mv
  obtain ⟨ls, ld, lf⟩ := inv.shape
  have ld' : s.done.val.length = needed.length := ld
  have done_iff : ∀ k, On t.done.val k ↔ k = i.val ∨ On s.done.val k := by
    intro k
    rw [tdone, on_set]
    constructor
    · rintro (⟨h, _⟩ | h)
      · exact Or.inl h.symm
      · exact Or.inr h
    · rintro (h | h)
      · exact Or.inl ⟨h.symm, by omega⟩
      · exact Or.inr h
  have started_eq : ∀ k, On t.started.val k ↔ On s.started.val k := by
    intro k; rw [tstarted]
  have flushed_eq : ∀ k, On t.flushed.val k ↔ On s.flushed.val k := by
    intro k; rw [tflushed]
  refine ⟨⟨?_, ?_, ?_⟩, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · rw [tstarted]; exact ls
  · exact (show t.done.val.length = needed.length by rw [tdone, List.length_set]; exact ld')
  · rw [tflushed]; exact lf
  · intro k hk
    exact inv.started_needed k ((started_eq k).mp hk)
  · intro k hk
    rcases (done_iff k).mp hk with rfl | old
    · exact (started_eq _).mpr started
    · exact (started_eq k).mpr (inv.done_started k old)
  · intro k hk
    exact (done_iff k).mpr (Or.inr (inv.flushed_done k ((flushed_eq k).mp hk)))
  · intro k hk d hd u mem
    rcases inv.deps_first k ((started_eq k).mp hk) d hd u mem with no | yes
    · exact Or.inl no
    · exact Or.inr ((done_iff u.val).mpr (Or.inr yes))
  · intro k hk j hj nj
    exact (flushed_eq j).mpr (inv.flush_order k ((flushed_eq k).mp hk) j hj nj)
  · refine le_trans ?_ inv.at_most
    unfold NumRunning
    have tl : t.started.length = s.started.length := by rw [tstarted]
    rw [tl]
    apply List.countP_mono_left
    intro k _ hk
    simp only [decide_eq_true_eq] at hk ⊢
    exact ⟨(started_eq k).mp hk.1, fun h => hk.2 ((done_iff k).mpr (Or.inr h))⟩

/-- Flushing what `next_flush` offers keeps everything. -/
theorem flush_inv (needed : Slice Bool) (deps : Slice (alloc.vec.Vec Std.Usize))
    (jobs : Std.Usize) {s t : Sched} {i : Std.Usize}
    (inv : Inv needed deps jobs s) (hn : next_flush s needed = ok (some i))
    (hf : flush s i = ok t) : Inv needed deps jobs t := by
  have nf := of_ok hn (next_flush_says needed.length s needed inv.shape rfl)
  obtain ⟨speaks, is_done⟩ := (nf.1 i).mp rfl
  have hi : i.val < needed.length := speaks_inside rfl speaks
  have mv := of_ok hf (moves_say needed.length s i inv.shape hi).2.2
  obtain ⟨tflushed, tstarted, tdone, tfailed⟩ := mv
  obtain ⟨ls, ld, lf⟩ := inv.shape
  have lf' : s.flushed.val.length = needed.length := lf
  have flushed_iff : ∀ k, On t.flushed.val k ↔ k = i.val ∨ On s.flushed.val k := by
    intro k
    rw [tflushed, on_set]
    constructor
    · rintro (⟨h, _⟩ | h)
      · exact Or.inl h.symm
      · exact Or.inr h
    · rintro (h | h)
      · exact Or.inl ⟨h.symm, by omega⟩
      · exact Or.inr h
  have started_eq : ∀ k, On t.started.val k ↔ On s.started.val k := by
    intro k; rw [tstarted]
  have done_eq : ∀ k, On t.done.val k ↔ On s.done.val k := by
    intro k; rw [tdone]
  refine ⟨⟨?_, ?_, ?_⟩, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · rw [tstarted]; exact ls
  · rw [tdone]; exact ld
  · exact (show t.flushed.val.length = needed.length by rw [tflushed, List.length_set]; exact lf')
  · intro k hk
    exact inv.started_needed k ((started_eq k).mp hk)
  · intro k hk
    exact (started_eq k).mpr (inv.done_started k ((done_eq k).mp hk))
  · intro k hk
    rcases (flushed_iff k).mp hk with rfl | old
    · exact (done_eq _).mpr is_done
    · exact (done_eq k).mpr (inv.flushed_done k old)
  · intro k hk d hd u mem
    rcases inv.deps_first k ((started_eq k).mp hk) d hd u mem with no | yes
    · exact Or.inl no
    · exact Or.inr ((done_eq u.val).mpr yes)
  · intro k hk j hj nj
    rcases (flushed_iff k).mp hk with rfl | old
    · exact (flushed_iff j).mpr (Or.inr (speaks.2.2 j hj nj))
    · exact (flushed_iff j).mpr (Or.inr (inv.flush_order k old j hj nj))
  · have : NumRunning t = NumRunning s := by
      unfold NumRunning
      rw [tstarted, tdone]
    rw [this]
    exact inv.at_most

/-- **Every state of a build keeps everything.** -/
theorem reach_inv (needed : Slice Bool) (deps : Slice (alloc.vec.Vec Std.Usize))
    (jobs : Std.Usize) (wf : Wf needed deps) {s : Sched} (h : Reach needed deps jobs s) :
    Inv needed deps jobs s := by
  induction h with
  | init hs => exact init_inv needed deps jobs hs
  | start _ hn hs ih => exact start_inv needed deps jobs wf ih hn hs
  | finish _ started not_done hf ih => exact finish_inv needed deps jobs ih started not_done hf
  | flush _ hn hf ih => exact flush_inv needed deps jobs ih hn hf

end StageCore
