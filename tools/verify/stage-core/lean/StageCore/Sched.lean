-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the claims about the schedule that are about one function:
-- `sched`, `running`, `deps_done`, `startable`, `next_start`, the moves, `speaker` and `next_flush`.
-- Why it is needed: Claims.lean ties each claim of Spec.lean to its proof; Reach.lean proves what
-- holds in every state of a build from these.
-- Read before this file: Spec.lean, Scan.lean.
-- Notation: as in Spec.lean.
import Steps
import Lists
import StageCore.Scan
import StageCore.Spec
open Aeneas Aeneas.Std Result ControlFlow velarx_stage_core
namespace StageCore

/-- The loop of `sched` makes three lists of `n` flags that are not set. -/
theorem sched_loop_says (n : Std.Usize) :
    sched_loop n (alloc.vec.Vec.new Bool) (alloc.vec.Vec.new Bool) (alloc.vec.Vec.new Bool) 0#usize ⦃ r =>
      r.1.val = List.replicate n.val false ∧ r.2.1.val = List.replicate n.val false ∧
      r.2.2.val = List.replicate n.val false ⦄ := by
  unfold sched_loop
  apply loop.spec_decr_nat
    (fun (q : alloc.vec.Vec Bool × alloc.vec.Vec Bool × alloc.vec.Vec Bool × Std.Usize) => n.val - q.2.2.2.val)
    (fun (q : alloc.vec.Vec Bool × alloc.vec.Vec Bool × alloc.vec.Vec Bool × Std.Usize) =>
      q.2.2.2.val ≤ n.val ∧ q.1.val = List.replicate q.2.2.2.val false ∧
      q.2.1.val = List.replicate q.2.2.2.val false ∧ q.2.2.1.val = List.replicate q.2.2.2.val false)
    (fun (r : alloc.vec.Vec Bool × alloc.vec.Vec Bool × alloc.vec.Vec Bool) =>
      r.1.val = List.replicate n.val false ∧ r.2.1.val = List.replicate n.val false ∧
      r.2.2.val = List.replicate n.val false)
  · rintro ⟨a, b, c, i⟩ ⟨le, ha, hb, hc⟩
    simp only at le ha hb hc ⊢
    unfold sched_loop.body
    split
    · rename_i below
      have below : i.val < n.val := by scalar_tac
      have room_a : a.val.length < Std.Usize.max := by simp [ha]; scalar_tac
      have room_b : b.val.length < Std.Usize.max := by simp [hb]; scalar_tac
      have room_c : c.val.length < Std.Usize.max := by simp [hc]; scalar_tac
      step as ⟨ a1, ha1 ⟩
      step as ⟨ b1, hb1 ⟩
      step as ⟨ c1, hc1 ⟩
      step as ⟨ j, hj ⟩
      refine ⟨by omega, ?_, ?_, ?_, by omega⟩
      · rw [ha1, ha, hj, List.replicate_succ']
      · rw [hb1, hb, hj, List.replicate_succ']
      · rw [hc1, hc, hj, List.replicate_succ']
    · rename_i past
      simp only [WP.spec_ok]
      have : i.val = n.val := by scalar_tac
      rw [← this]
      exact ⟨ha, hb, hc⟩
  · simp

/-- **A new build** (`TheNewSchedule`). -/
theorem sched_says : TheNewSchedule := by
  intro n
  unfold sched
  apply WP.spec_bind (sched_loop_says n)
  rintro ⟨a, b, c⟩ ⟨ha, hb, hc⟩
  dsimp only at ha hb hc ⊢
  exact (WP.spec_ok _).mpr ⟨ha, hb, hc, rfl⟩

/-- The count of what runs, up to the stage `i`. -/
def RunningBelow (s : Sched) (i : Nat) : Nat :=
  (List.range i).countP (fun i => decide (On s.started.val i ∧ ¬ On s.done.val i))

/-- The loop of `running` counts the stages that run. -/
theorem running_loop_says (s : Sched) (n : Nat) (shape : Shape n s) :
    running_loop s 0#usize 0#usize ⦃ r => r.val = NumRunning s ⦄ := by
  obtain ⟨hs, hd, hf⟩ := shape
  unfold running_loop
  apply loop.spec_decr_nat
    (fun (q : Std.Usize × Std.Usize) => n - q.2.val)
    (fun (q : Std.Usize × Std.Usize) => q.2.val ≤ n ∧ q.1.val = RunningBelow s q.2.val)
    (fun (r : Std.Usize) => r.val = NumRunning s)
  · rintro ⟨count, i⟩ ⟨le, counted⟩
    simp only at le counted ⊢
    unfold running_loop.body
    dsimp only
    split
    · rename_i below
      have below : i.val < n := by
        have : (alloc.vec.Vec.len s.started).val = n := by simp [hs]
        scalar_tac
      have bound_i : i.val < s.done.length := by omega
      have bound_s : i.val < s.started.length := by omega
      have count_le : count.val ≤ i.val := by
        rw [counted]
        unfold RunningBelow
        exact List.countP_le_length.trans (by simp)
      step as ⟨ b, hb ⟩
      have on_started : b = true ↔ On s.started.val i.val := by
        rw [hb]; unfold On; rw [List.getElem?_eq_getElem bound_s]; simp
      split
      · rename_i started
        step as ⟨ b1, hb1 ⟩
        have on_done : b1 = true ↔ On s.done.val i.val := by
          rw [hb1]; unfold On; rw [List.getElem?_eq_getElem bound_i]; simp
        split
        · rename_i is_done
          step as ⟨ j, hj ⟩
          refine ⟨by omega, ?_, by omega⟩
          rw [hj, counted]
          unfold RunningBelow
          rw [List.range_succ, List.countP_append]
          simp [on_done.mp is_done]
        · rename_i not_done
          step as ⟨ count1, hcount1 ⟩
          step as ⟨ j, hj ⟩
          refine ⟨by omega, ?_, by omega⟩
          rw [hj, hcount1, counted]
          unfold RunningBelow
          rw [List.range_succ, List.countP_append]
          have : ¬ On s.done.val i.val := fun h => not_done (on_done.mpr h)
          simp [on_started.mp started, this]
      · rename_i not_started
        step as ⟨ j, hj ⟩
        refine ⟨by omega, ?_, by omega⟩
        rw [hj, counted]
        unfold RunningBelow
        rw [List.range_succ, List.countP_append]
        have : ¬ On s.started.val i.val := fun h => not_started (on_started.mpr h)
        simp [this]
    · rename_i past
      simp only [WP.spec_ok]
      have : i.val = n := by
        have : (alloc.vec.Vec.len s.started).val = n := by simp [hs]
        scalar_tac
      rw [counted, this]
      unfold RunningBelow NumRunning
      rw [hs]
  · simp [RunningBelow]

/-- **How many run** (`TheRunningCount`). -/
theorem running_says : TheRunningCount := by
  intro n s shape
  unfold running
  exact running_loop_says s n shape

/-- The slice a `Vec` dereferences to has the length of the `Vec`. -/
theorem deref_length {α : Type} (v : alloc.vec.Vec α) :
    (alloc.vec.Vec.deref v).length = v.val.length := by
  unfold alloc.vec.Vec.deref
  simp only [Slice.length, Slice.from_val]

/-- A turn of the loop of `deps_done`. -/
theorem deps_done_turn (deps : Slice Std.Usize) (needed done : Slice Bool)
    (bound : ∀ u ∈ deps.val, u.val < needed.length ∧ u.val < done.length) (k : Std.Usize)
    (le : k.val ≤ deps.length) :
    deps_done_loop.body deps needed done k ⦃ c =>
      match c with
      | .cont j => k.val < deps.length ∧
          ¬ (∃ u, deps.val[k.val]? = some u ∧ On needed.val u.val ∧ ¬ On done.val u.val) ∧
          j.val = k.val + 1
      | .done j => j = k ∧ (deps.length ≤ k.val ∨
          ∃ u, deps.val[k.val]? = some u ∧ On needed.val u.val ∧ ¬ On done.val u.val) ⦄ := by
  unfold deps_done_loop.body
  dsimp only
  split
  · rename_i below
    have below : k.val < deps.length := by scalar_tac
    step as ⟨ u, hu ⟩
    have at_k : deps.val[k.val]? = some u := by rw [List.getElem?_eq_getElem below, hu]
    have ⟨u_needed, u_done⟩ := bound u (by rw [hu]; exact List.getElem_mem below)
    step as ⟨ b, hb ⟩
    have on_needed : b = true ↔ On needed.val u.val := by
      rw [hb]; unfold On; rw [List.getElem?_eq_getElem u_needed]; simp
    split
    · rename_i needed_yes
      step as ⟨ b1, hb1 ⟩
      have on_done : b1 = true ↔ On done.val u.val := by
        rw [hb1]; unfold On; rw [List.getElem?_eq_getElem u_done]; simp
      split
      · rename_i done_yes
        step as ⟨ j, hj ⟩
        refine ⟨below, ?_, hj⟩
        rintro ⟨u', hu', _, not_done⟩
        rw [at_k, Option.some.injEq] at hu'
        subst hu'
        exact not_done (on_done.mp done_yes)
      · rename_i done_no
        simp only [WP.spec_ok]
        refine ⟨trivial, Or.inr ⟨u, at_k, on_needed.mp needed_yes, fun h => done_no (on_done.mpr h)⟩⟩
    · rename_i needed_no
      step as ⟨ j, hj ⟩
      refine ⟨below, ?_, hj⟩
      rintro ⟨u', hu', is_needed, _⟩
      rw [at_k, Option.some.injEq] at hu'
      subst hu'
      exact needed_no (on_needed.mpr is_needed)
  · rename_i past
    simp only [WP.spec_ok]
    exact ⟨trivial, Or.inl (by scalar_tac)⟩

/-- The loop of `deps_done` stops at the first needed stage of the list that is not done. -/
theorem deps_done_loop_says (deps : Slice Std.Usize) (needed done : Slice Bool)
    (bound : ∀ u ∈ deps.val, u.val < needed.length ∧ u.val < done.length) :
    deps_done_loop deps needed done 0#usize ⦃ r =>
      0 ≤ r.val ∧ r.val ≤ deps.length ∧
      (∀ k, 0 ≤ k → k < r.val →
        ¬ (∃ u, deps.val[k]? = some u ∧ On needed.val u.val ∧ ¬ On done.val u.val)) ∧
      (r.val < deps.length →
        ∃ u, deps.val[r.val]? = some u ∧ On needed.val u.val ∧ ¬ On done.val u.val) ⦄ := by
  unfold deps_done_loop
  have turn : ∀ i : Std.Usize, i.val ≤ deps.length → deps_done_loop.body deps needed done i ⦃ c =>
      match c with
      | .cont j => i.val < deps.length ∧
          ¬ (∃ u, deps.val[i.val]? = some u ∧ On needed.val u.val ∧ ¬ On done.val u.val) ∧
          j.val = i.val + 1
      | .done j => j = i ∧ (deps.length ≤ i.val ∨
          ∃ u, deps.val[i.val]? = some u ∧ On needed.val u.val ∧ ¬ On done.val u.val) ⦄ :=
    fun i hi => deps_done_turn deps needed done bound i hi
  exact scan_says deps.length
    (fun k => ∃ u, deps.val[k]? = some u ∧ On needed.val u.val ∧ ¬ On done.val u.val)
    (fun j => deps_done_loop.body deps needed done j) turn 0#usize (by simp)

/-- `deps_done` says whether every needed stage of the list is done. -/
theorem deps_done_says (deps : Slice Std.Usize) (needed done : Slice Bool)
    (bound : ∀ u ∈ deps.val, u.val < needed.length ∧ u.val < done.length) :
    deps_done deps needed done ⦃ r =>
      (r = true ↔ ∀ u ∈ deps.val, ¬ On needed.val u.val ∨ On done.val u.val) ⦄ := by
  unfold deps_done
  have loop := deps_done_loop_says deps needed done bound
  apply WP.spec_bind loop
  intro stop ⟨_, stop_le, before_stop, at_stop⟩
  simp only [WP.spec_ok, decide_eq_true_eq]
  constructor
  · intro past u mem
    obtain ⟨k, hk⟩ := List.mem_iff_getElem?.mp mem
    have k_inside : k < deps.length := (List.getElem?_eq_some_iff.mp hk).1
    have k_below : k < stop.val := by scalar_tac
    have no := before_stop k (by omega) k_below
    by_cases n : On needed.val u.val
    · exact Or.inr (by_contra fun d => no ⟨u, hk, n, d⟩)
    · exact Or.inl n
  · intro all
    by_contra not_past
    have below : stop.val < deps.length := by scalar_tac
    obtain ⟨u, hu, is_needed, not_done⟩ := at_stop below
    rcases all u (List.mem_of_getElem? hu) with no | yes
    · exact no is_needed
    · exact not_done yes

/-- `startable` says whether the stage `i` may start. -/
theorem startable_says (n : Nat) (s : Sched) (needed : Slice Bool)
    (deps : Slice (alloc.vec.Vec Std.Usize)) (shape : Shape n s) (hn : needed.length = n)
    (hd : deps.length = n) (wf : WfDeps deps) (i : Std.Usize) (hi : i.val < n) :
    startable s i needed deps ⦃ r => (r = true ↔ MayStart s needed deps i.val) ⦄ := by
  obtain ⟨hs, hdn, hf⟩ := shape
  have hn' : needed.val.length = n := hn
  have hs' : s.started.val.length = n := hs
  have hd' : deps.val.length = n := hd
  have hdn' : s.done.val.length = n := hdn
  unfold startable
  simp only [alloc.vec.Vec.index_slice_index]
  step as ⟨ b, hb ⟩
  have on_needed : b = true ↔ On needed.val i.val := by
    rw [hb]; unfold On; rw [List.getElem?_eq_getElem (by omega)]; simp
  split
  · rename_i needed_yes
    step as ⟨ b1, hb1 ⟩
    have on_started : b1 = true ↔ On s.started.val i.val := by
      rw [hb1]; unfold On; rw [List.getElem?_eq_getElem (by omega)]; simp
    split
    · rename_i started_yes
      simp only [WP.spec_ok, Bool.false_eq_true, false_iff]
      rintro ⟨_, not_started, _⟩
      exact not_started (on_started.mp started_yes)
    · rename_i started_no
      step as ⟨ v, hv ⟩
      have hd_i : deps.val[i.val]? = some v := by
        rw [List.getElem?_eq_getElem (by omega), hv]
      have bound : ∀ u ∈ (alloc.vec.Vec.deref v).val, u.val < needed.length ∧
          u.val < (alloc.vec.Vec.deref s.done).length := by
        intro u mem
        have := wf i.val v hd_i u (by simpa [alloc.vec.Vec.deref] using mem)
        constructor
        · omega
        · rw [deref_length]
          omega
      apply WP.spec_mono (deps_done_says (alloc.vec.Vec.deref v) needed (alloc.vec.Vec.deref s.done) bound)
      intro r hr
      rw [hr]
      constructor
      · intro all
        refine ⟨on_needed.mp needed_yes, fun h => started_no (on_started.mpr h), fun d hd' u mem => ?_⟩
        rw [hd_i, Option.some.injEq] at hd'
        subst hd'
        simpa [alloc.vec.Vec.deref] using all u (by simpa [alloc.vec.Vec.deref] using mem)
      · rintro ⟨_, _, all⟩ u mem
        simpa [alloc.vec.Vec.deref] using all v hd_i u (by simpa [alloc.vec.Vec.deref] using mem)
  · rename_i needed_no
    simp only [WP.spec_ok, Bool.false_eq_true, false_iff]
    rintro ⟨is_needed, _⟩
    exact needed_no (on_needed.mpr is_needed)

/-- A turn of the loop of `next_start`. -/
theorem start_turn (n : Nat) (s : Sched) (needed : Slice Bool)
    (deps : Slice (alloc.vec.Vec Std.Usize)) (shape : Shape n s) (hn : needed.length = n)
    (hd : deps.length = n) (wf : WfDeps deps) (i : Std.Usize) (le : i.val ≤ n) :
    next_start_loop.body s.started s.done s.flushed s.failed needed deps i ⦃ c =>
      match c with
      | .cont j => i.val < n ∧ ¬ MayStart s needed deps i.val ∧ j.val = i.val + 1
      | .done j => j = i ∧ (n ≤ i.val ∨ MayStart s needed deps i.val) ⦄ := by
  unfold next_start_loop.body
  dsimp only
  split
  · rename_i below
    have below : i.val < n := by scalar_tac
    apply WP.spec_bind (startable_says n s needed deps shape hn hd wf i below)
    intro b hb
    split
    · rename_i yes
      simp only [WP.spec_ok]
      exact ⟨trivial, Or.inr (hb.mp yes)⟩
    · rename_i no
      step as ⟨ j, hj ⟩
      exact ⟨below, fun h => no (hb.mpr h), hj⟩
  · rename_i past
    simp only [WP.spec_ok]
    exact ⟨trivial, Or.inl (by scalar_tac)⟩

/-- The loop of `next_start` stops at the first stage that may start, or at the end. -/
theorem start_loop_says (n : Nat) (s : Sched) (needed : Slice Bool)
    (deps : Slice (alloc.vec.Vec Std.Usize)) (shape : Shape n s) (hn : needed.length = n)
    (hd : deps.length = n) (wf : WfDeps deps) :
    next_start_loop s.started s.done s.flushed s.failed needed deps 0#usize ⦃ r =>
      0 ≤ r.val ∧ r.val ≤ n ∧ (∀ k, 0 ≤ k → k < r.val → ¬ MayStart s needed deps k) ∧
      (r.val < n → MayStart s needed deps r.val) ⦄ := by
  unfold next_start_loop
  have turn : ∀ i : Std.Usize, i.val ≤ n → next_start_loop.body s.started s.done s.flushed s.failed
      needed deps i ⦃ c =>
      match c with
      | .cont j => i.val < n ∧ ¬ MayStart s needed deps i.val ∧ j.val = i.val + 1
      | .done j => j = i ∧ (n ≤ i.val ∨ MayStart s needed deps i.val) ⦄ :=
    fun i hi => start_turn n s needed deps shape hn hd wf i hi
  exact scan_says n (fun k => MayStart s needed deps k)
    (fun j => next_start_loop.body s.started s.done s.flushed s.failed needed deps j) turn 0#usize
    (by simp)

/-- `MayStart` holds only of a stage of the file. -/
theorem may_start_inside {s : Sched} {needed : Slice Bool} {deps : Slice (alloc.vec.Vec Std.Usize)}
    {n i : Nat} (hn : needed.length = n) (h : MayStart s needed deps i) : i < n := by
  obtain ⟨on_needed, _⟩ := h
  have := (List.getElem?_eq_some_iff.mp on_needed).1
  have h2 : needed.val.length = n := hn
  omega

/-- **What starts next** (`TheNextStart`). -/
theorem next_start_says : TheNextStart := by
  intro n s needed deps jobs shape hn hd wf
  unfold next_start
  split
  · rename_i failed
    simp only [WP.spec_ok]
    have closed : ¬ Open s jobs.val := fun h => by simp [h.1] at failed
    exact ⟨fun i => by simp [closed], by simp [closed]⟩
  · rename_i not_failed
    apply WP.spec_bind (running_says n s shape)
    intro run hrun
    split
    · rename_i full
      simp only [WP.spec_ok]
      have closed : ¬ Open s jobs.val := fun h => by
        have := h.2
        scalar_tac
      exact ⟨fun i => by simp [closed], by simp [closed]⟩
    · rename_i room
      have open_ : Open s jobs.val := ⟨by simpa using not_failed, by scalar_tac⟩
      apply WP.spec_bind (start_loop_says n s needed deps shape hn hd wf)
      intro stop ⟨_, stop_le, before_stop, at_stop⟩
      dsimp only
      split
      · rename_i found
        simp only [WP.spec_ok]
        have may := at_stop (by scalar_tac)
        refine ⟨fun i => ?_, ?_⟩
        · constructor
          · intro same
            have : stop = i := Option.some.inj same
            subst this
            exact ⟨open_, may, fun j hj => before_stop j (by omega) hj⟩
          · rintro ⟨_, may_i, first⟩
            have : i = stop := by
              apply UScalar.eq_of_val_eq
              rcases Nat.lt_trichotomy i.val stop.val with lt | eq | gt
              · exact absurd may_i (before_stop _ (by omega) lt)
              · exact eq
              · exact absurd may (first _ gt)
            rw [this]
        · simp only [reduceCtorEq, false_iff, not_or, not_not, not_forall]
          exact ⟨open_, stop.val, by scalar_tac, may⟩
      · rename_i not_found
        simp only [WP.spec_ok]
        have at_end : stop.val = n := by scalar_tac
        have none_may : ∀ j, j < n → ¬ MayStart s needed deps j := fun j hj =>
          before_stop j (by omega) (by omega)
        refine ⟨fun i => ?_, ?_⟩
        · simp only [reduceCtorEq, false_iff, not_and]
          intro _ may_i
          exact absurd may_i (none_may _ (may_start_inside hn may_i))
        · simp only [true_iff]
          exact Or.inr none_may

/-- **A failure stops the starts** (`NothingStartsAfterAFailure`). -/
theorem nothing_starts_after_a_failure_says : NothingStartsAfterAFailure := by
  intro s needed deps jobs failed
  unfold next_start
  simp [failed]

/-- The moves (`TheMoves`). -/
theorem moves_say : TheMoves := by
  intro n s i shape hi
  obtain ⟨hs, hd, hf⟩ := shape
  refine ⟨?_, fun ok1 => ?_, ?_⟩
  · unfold start
    simp only [alloc.vec.Vec.index_mut_slice_index]
    step as ⟨ x, back, hx, hback ⟩
    simp only [hback, alloc.vec.Vec.set_val_eq]
  · unfold finish
    simp only [alloc.vec.Vec.index_mut_slice_index]
    step as ⟨ x, back, hx, hback ⟩
    cases ok1
    · simp only [Bool.false_eq_true, ite_false]
      exact (WP.spec_ok _).mpr ⟨by simp only [hback, alloc.vec.Vec.set_val_eq], rfl, rfl, by simp⟩
    · simp only [ite_true]
      exact (WP.spec_ok _).mpr ⟨by simp only [hback, alloc.vec.Vec.set_val_eq], rfl, rfl, by simp⟩
  · unfold flush
    simp only [alloc.vec.Vec.index_mut_slice_index]
    step as ⟨ x, back, hx, hback ⟩
    simp only [hback, alloc.vec.Vec.set_val_eq]

/-- A turn of the loop of `speaker`. -/
theorem speaker_turn (n : Nat) (s : Sched) (needed : Slice Bool) (shape : Shape n s)
    (hn : needed.length = n) (i : Std.Usize) (le : i.val ≤ n) :
    speaker_loop.body s needed i ⦃ c =>
      match c with
      | .cont j => i.val < n ∧ ¬ (On needed.val i.val ∧ ¬ On s.flushed.val i.val) ∧
          j.val = i.val + 1
      | .done j => j = i ∧ (n ≤ i.val ∨ (On needed.val i.val ∧ ¬ On s.flushed.val i.val)) ⦄ := by
  obtain ⟨hs, hd, hf⟩ := shape
  have hn' : needed.val.length = n := hn
  have hf' : s.flushed.val.length = n := hf
  unfold speaker_loop.body
  simp only [alloc.vec.Vec.index_slice_index]
  split
  · rename_i below
    have below : i.val < n := by scalar_tac
    step as ⟨ b, hb ⟩
    have on_needed : b = true ↔ On needed.val i.val := by
      rw [hb]; unfold On; rw [List.getElem?_eq_getElem (by omega)]; simp
    split
    · rename_i needed_yes
      step as ⟨ b1, hb1 ⟩
      have on_flushed : b1 = true ↔ On s.flushed.val i.val := by
        rw [hb1]; unfold On; rw [List.getElem?_eq_getElem (by omega)]; simp
      split
      · rename_i flushed_yes
        step as ⟨ j, hj ⟩
        exact ⟨below, fun ⟨_, h⟩ => h (on_flushed.mp flushed_yes), hj⟩
      · rename_i flushed_no
        simp only [WP.spec_ok]
        exact ⟨trivial, Or.inr ⟨on_needed.mp needed_yes, fun h => flushed_no (on_flushed.mpr h)⟩⟩
    · rename_i needed_no
      step as ⟨ j, hj ⟩
      exact ⟨below, fun ⟨h, _⟩ => needed_no (on_needed.mpr h), hj⟩
  · rename_i past
    simp only [WP.spec_ok]
    exact ⟨trivial, Or.inl (by scalar_tac)⟩

/-- The loop of `speaker` stops at the first needed stage that is not flushed, or at the end. -/
theorem speaker_loop_says (n : Nat) (s : Sched) (needed : Slice Bool) (shape : Shape n s)
    (hn : needed.length = n) :
    speaker_loop s needed 0#usize ⦃ r =>
      0 ≤ r.val ∧ r.val ≤ n ∧
      (∀ k, 0 ≤ k → k < r.val → ¬ (On needed.val k ∧ ¬ On s.flushed.val k)) ∧
      (r.val < n → On needed.val r.val ∧ ¬ On s.flushed.val r.val) ⦄ := by
  unfold speaker_loop
  have turn : ∀ i : Std.Usize, i.val ≤ n → speaker_loop.body s needed i ⦃ c =>
      match c with
      | .cont j => i.val < n ∧ ¬ (On needed.val i.val ∧ ¬ On s.flushed.val i.val) ∧
          j.val = i.val + 1
      | .done j => j = i ∧ (n ≤ i.val ∨ (On needed.val i.val ∧ ¬ On s.flushed.val i.val)) ⦄ :=
    fun i hi => speaker_turn n s needed shape hn i hi
  exact scan_says n (fun k => On needed.val k ∧ ¬ On s.flushed.val k)
    (fun j => speaker_loop.body s needed j) turn 0#usize (by simp)

/-- At most one stage speaks. -/
theorem speaks_unique {s : Sched} {needed : Slice Bool} {i j : Nat} (hi : Speaks s needed i)
    (hj : Speaks s needed j) : i = j := by
  obtain ⟨ni, fi, ei⟩ := hi
  obtain ⟨nj, fj, ej⟩ := hj
  rcases Nat.lt_trichotomy i j with lt | eq | gt
  · exact absurd (ej i lt ni) fi
  · exact eq
  · exact absurd (ei j gt nj) fj

/-- **Who speaks** (`TheSpeaker`). -/
theorem speaker_says : TheSpeaker := by
  intro n s needed shape hn
  unfold speaker
  apply WP.spec_bind (speaker_loop_says n s needed shape hn)
  intro stop ⟨_, stop_le, before_stop, at_stop⟩
  dsimp only
  have hn' : needed.val.length = n := hn
  split
  · rename_i found
    simp only [WP.spec_ok]
    have found_n : stop.val < n := by scalar_tac
    have speaks : Speaks s needed stop.val := by
      refine ⟨(at_stop found_n).1, (at_stop found_n).2, fun j hj nj => ?_⟩
      by_contra not_flushed
      exact before_stop j (by omega) hj ⟨nj, not_flushed⟩
    refine ⟨fun i => ?_, ?_⟩
    · constructor
      · intro same
        have : stop = i := Option.some.inj same
        subst this
        exact speaks
      · intro sp
        have := speaks_unique sp speaks
        have e : i = stop := UScalar.eq_of_val_eq this
        rw [e]
    · simp only [reduceCtorEq, false_iff, not_forall]
      exact ⟨stop.val, found_n, (at_stop found_n).1, (at_stop found_n).2⟩
  · rename_i not_found
    simp only [WP.spec_ok]
    have at_end : stop.val = n := by scalar_tac
    have all_flushed : ∀ j, j < n → On needed.val j → On s.flushed.val j := by
      intro j hj nj
      by_contra not_flushed
      exact before_stop j (by omega) (by omega) ⟨nj, not_flushed⟩
    refine ⟨fun i => ?_, ?_⟩
    · simp only [reduceCtorEq, false_iff]
      rintro ⟨ni, fi, _⟩
      have := (List.getElem?_eq_some_iff.mp ni).1
      exact fi (all_flushed i.val (by omega) ni)
    · simp only [true_iff]
      exact all_flushed

/-- A stage that speaks is a stage of the file. -/
theorem speaks_inside {s : Sched} {needed : Slice Bool} {n i : Nat} (hn : needed.length = n)
    (h : Speaks s needed i) : i < n := by
  have := (List.getElem?_eq_some_iff.mp h.1).1
  have h2 : needed.val.length = n := hn
  omega

/-- **What is flushed next** (`TheNextFlush`). -/
theorem next_flush_says : TheNextFlush := by
  intro n s needed shape hn
  have shape' := shape
  obtain ⟨hs, hd, hf⟩ := shape
  have hd' : s.done.val.length = n := hd
  unfold next_flush
  apply WP.spec_bind (speaker_says n s needed shape' hn)
  intro o ⟨some_iff, none_iff⟩
  cases o with
  | none =>
    simp only [WP.spec_ok]
    have no_speaker : ∀ j, j < n → ¬ (Speaks s needed j ∧ On s.done.val j) := by
      intro j hj ⟨sp, _⟩
      exact sp.2.1 (none_iff.mp rfl j hj sp.1)
    refine ⟨fun i => ?_, ⟨fun _ => no_speaker, fun _ => trivial⟩⟩
    simp only [reduceCtorEq, false_iff]
    intro ⟨sp, d⟩
    exact no_speaker i.val (speaks_inside hn sp) ⟨sp, d⟩
  | some k =>
    have sp := (some_iff k).mp rfl
    have k_lt : k.val < n := speaks_inside hn sp
    simp only [alloc.vec.Vec.index_slice_index]
    step as ⟨ b, hb ⟩
    have on_done : b = true ↔ On s.done.val k.val := by
      rw [hb]; unfold On; rw [List.getElem?_eq_getElem (by omega)]; simp
    split
    · rename_i done_yes
      simp only [WP.spec_ok]
      refine ⟨fun i => ?_, ?_⟩
      · constructor
        · intro same
          have : k = i := Option.some.inj same
          subst this
          exact ⟨sp, on_done.mp done_yes⟩
        · rintro ⟨sp', _⟩
          have : k.val = i.val := speaks_unique sp sp'
          have e : k = i := UScalar.eq_of_val_eq this
          rw [e]
      · simp only [reduceCtorEq, false_iff, not_forall, not_not]
        exact ⟨k.val, k_lt, sp, on_done.mp done_yes⟩
    · rename_i done_no
      simp only [WP.spec_ok]
      have no_done : ∀ j, j < n → ¬ (Speaks s needed j ∧ On s.done.val j) := by
        intro j hj ⟨sp', d⟩
        have : k.val = j := speaks_unique sp sp'
        rw [← this] at d
        exact done_no (on_done.mpr d)
      refine ⟨fun i => ?_, ⟨fun _ => no_done, fun _ => trivial⟩⟩
      simp only [reduceCtorEq, false_iff]
      intro ⟨sp', d⟩
      exact no_done i.val (speaks_inside hn sp') ⟨sp', d⟩

end StageCore
