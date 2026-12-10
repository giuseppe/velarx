-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof of `PastFetchingStaysDone`, `ANewCoreHasNothingPastFetching` and
-- `APullIsCompleteOnlyWhenNothingIsLeftToFetch` (Spec.lean).  The functions that end a try, begin
-- a try, answer a work that ended, and the walk of the events of `step` (Step.lean) keep
-- `PastFetchingMeansDone`; with `AnImageIsCommittedAfterItsLayers` it gives the last claim.
--
-- Why it is needed: NothingLeft.lean and NothingLeftPrepared.lean have the functions that change
-- the table of the layers or of the groups by more than a state that is already known; here are the
-- functions that only call them (`leave`, `try_failed`, `cancel`, `add`, the loops), and the two that
-- change one state: `succeeded` (a group is `Done`, a layer is `Stored`) and `failed` (a group goes
-- back to `Todo` and a layer back to `Fetching`, both only when they were in flight).
--
-- The argument is the one of NothingLeft.lean, one fact per function from the inside out:
--     PastFetchingMeansDone c   gives   Ok (f c ...) (fun r => PastFetchingMeansDone r.1)
-- A function that touches the pulls only (`begin_try`, `add`, the loop of `leave`, the loop of a
-- `Tick`) leaves the two tables as they were.
--
-- Read before this file: NothingLeft.lean, NothingLeftPrepared.lean, Names.lean (the same walk, for
-- the names of the pulls), Tables.lean, Step.lean, Image.lean, and the statements in Spec.lean.
--
-- Notation: besides the notations of NothingLeft.lean, `Ok m P` is "if `m` returns, its result
-- satisfies `P`" and `StepFacts.holds` is the walk of the events of `step` (Step.lean).
import LazyCore.NothingLeftPrepared
import LazyCore.Image

open Aeneas Aeneas.Std Result velarx_lazy_core

namespace LazyCore

attribute [local irreducible] begin_try let_go_loop0 let_go_loop1 let_go leave_loop leave
  cancel_loop cancel advance_loop2 advance_loop3 advance_loop4_loop0 advance_loop4 advance
  Core.pull_at Core.layer_at Core.lacking slots_held goes wanting in_flight Core.starting
  Pull.has_all Pull.working Pull.wants Pull.lacks

/-! ### Beginning and ending a try -/

/-- `begin_try` follows: it changes one pull. -/
theorem begin_try_grounded (c : Core) (at_ : Std.Usize) (out : alloc.vec.Vec Action)
    (inv : PastFetchingMeansDone c) :
    Ok (begin_try c at_ out) (fun r => Grounded Nothing Nothing c r.1) :=
  (begin_try_prepares c at_ out).mono fun _ ⟨_, same_layers, same_groups, _⟩ =>
    Grounded.of_same_tables inv same_layers same_groups

/-- The loop of `leave` that gives the freed place to the pulls that wait (it calls `begin_try`)
follows. -/
theorem leave_loop_grounded (iter : core.ops.range.Range Std.Usize) (c : Core)
    (out : alloc.vec.Vec Action) (inv : PastFetchingMeansDone c) :
    Ok (leave_loop iter c out) (fun r => Grounded Nothing Nothing c r.1) := by
  unfold leave_loop
  refine Ok.loop (I := fun x => Grounded Nothing Nothing c x.2.1) ?_ (Grounded.refl inv)
  rintro ⟨iter, c1, out1⟩ so_far
  dsimp only at so_far
  unfold leave_loop.body
  refine Ok.bind (Ok.any _) ?_; rintro ⟨o, iter1⟩ _
  simp only [uncurry_eq]
  cases o with
  | none => exact Ok.ok.mpr so_far
  | some at_ =>
    simp only []
    refine Ok.bind (Ok.any _) ?_; intro i _
    split
    · exact Ok.ok.mpr so_far
    · refine Ok.bind (Ok.any _) ?_; intro p _
      refine Ok.bind (Ok.any _) ?_; intro queued _
      split
      · -- it is queued: it gets the place, and `begin_try` runs for it
        refine Ok.bind (Ok.any _) ?_; rintro ⟨p1, back⟩ _
        simp only [uncurry_eq]
        refine Ok.bind (begin_try_grounded _ _ _ (so_far.1.of_same_tables rfl rfl)) ?_
        rintro ⟨c2, out2⟩ followed
        exact Ok.ok.mpr (so_far.then (Grounded.same_start rfl rfl followed))
      · exact Ok.ok.mpr so_far

/-- `leave` follows: the pull lets go of its layers (`let_go`), then goes, and the loop gives its
place away. -/
theorem leave_grounded (c : Core) (at_ : Std.Usize) (out : alloc.vec.Vec Action)
    (inv : PastFetchingMeansDone c) :
    Ok (leave c at_ out) (fun r => Grounded Nothing Nothing c r.1) := by
  unfold leave
  refine Ok.bind (let_go_grounded c at_ out inv) ?_
  rintro ⟨c1, out1⟩ followed1
  simp only [uncurry_eq]
  refine Ok.bind (Ok.any _) ?_; rintro ⟨pull, v⟩ _
  simp only [uncurry_eq]
  refine Ok.bind (push_appends _ _) ?_; intro out2 _
  refine (leave_loop_grounded _ { c1 with pulls := v } out2
    (followed1.1.of_same_tables rfl rfl)).mono fun _ followed2 => ?_
  exact followed1.then (Grounded.same_start rfl rfl followed2)

/-- `try_failed` follows: the pull is put back in the phase it waits in and lets go of its layers,
or it is over and `leave`s. -/
theorem try_failed_grounded (c : Core) (now : Std.U64) (at_ : Std.Usize) (cl : Class)
    (out : alloc.vec.Vec Action) (inv : PastFetchingMeansDone c) :
    Ok (try_failed c now at_ cl out) (fun r => Grounded Nothing Nothing c r.1) := by
  unfold try_failed
  refine Ok.bind (Ok.any _) ?_; rintro ⟨pull, back⟩ _
  simp only [uncurry_eq]
  refine Ok.bind (Ok.any _) ?_; intro failures _
  refine Ok.bind (Ok.any _) ?_; rintro ⟨cfg, failures1, state⟩ _
  refine Ok.bind (push_appends _ _) ?_; intro out1 _
  -- the try is over (`_ => leave`)
  have over : ∀ v : alloc.vec.Vec Pull,
      Ok (leave { c with cfg := cfg, pulls := v } at_ out1)
        (fun r => Grounded Nothing Nothing c r.1) := fun v =>
    (leave_grounded { c with cfg := cfg, pulls := v } at_ out1
      (inv.of_same_tables rfl rfl)).mono fun _ f => Grounded.same_start rfl rfl f
  -- the try waits (`Backoff | NoSpace`): `let_go`, then `Wake`
  have waits : ∀ (wake : Std.U64) (v : alloc.vec.Vec Pull),
      Ok (do
        let (c2, out2) ← let_go { c with cfg := cfg, pulls := v } at_ out1
        let out3 ← alloc.vec.Vec.push out2 (Action.Wake wake)
        ok (c2, out3)) (fun r => Grounded Nothing Nothing c r.1) := by
    intro wake v
    refine Ok.bind (let_go_grounded _ _ _ (inv.of_same_tables rfl rfl)) ?_
    rintro ⟨c2, out2⟩ followed2
    refine Ok.bind (push_appends _ _) ?_; intro out3 _
    exact Ok.ok.mpr (Grounded.same_start rfl rfl followed2)
  rcases state with _ | _ | wait | wait | _ | _
  all_goals first
    | exact over _
    | exact waits wait _

/-- `add` follows: a pull is pushed to the pulls, and its try begins. -/
theorem add_grounded (c : Core) (pull : Std.U32) (containers : Bool)
    (out : alloc.vec.Vec Action) (inv : PastFetchingMeansDone c) :
    Ok (add c pull containers out) (fun r => Grounded Nothing Nothing c r.1) := by
  unfold add
  refine Ok.bind (Ok.any _) ?_; intro o _
  by_cases found : o.isSome = true
  · simp only [core.option.Option.is_some, found, ↓reduceIte]
    exact Ok.ok.mpr (Grounded.refl inv)
  · simp only [core.option.Option.is_some, found, Bool.false_eq_true, ↓reduceIte]
    -- the try begins (`begin_try` of the last pull), or the pull is recorded as queued
    have began : ∀ v : alloc.vec.Vec Pull,
        Ok (do let i2 ← (alloc.vec.Vec.len v - 1#usize)
               begin_try { c with pulls := v } i2 out) (fun r => Grounded Nothing Nothing c r.1) := by
      intro v
      refine Ok.bind (Ok.any _) ?_; intro i2 _
      exact (begin_try_grounded { c with pulls := v } _ out (inv.of_same_tables rfl rfl)).mono
        fun _ f => Grounded.same_start rfl rfl f
    refine Ok.bind (Ok.any _) ?_; intro i _
    by_cases free : i < c.cfg.completers
    · simp only [free, ↓reduceIte]
      refine Ok.bind (Ok.any _) ?_; intro v _
      exact began v
    · simp only [free, ↓reduceIte]
      refine Ok.bind (Ok.any _) ?_; intro v _
      cases containers
      · simp only [Bool.false_eq_true, ↓reduceIte]
        refine Ok.bind (push_appends _ _) ?_; intro out1 _
        exact Ok.ok.mpr (Grounded.of_same_tables inv rfl rfl)
      · simp only [↓reduceIte]
        exact began v

/-- The loop of `cancel` over the other pulls that lacked a layer of the cancelled one follows: each
lets go of its layers, then begins its try again. -/
theorem cancel_loop_grounded (iter : alloc.vec.into_iter.IntoIter Std.U32)
    (c : Core) (out : alloc.vec.Vec Action) (inv : PastFetchingMeansDone c) :
    Ok (cancel_loop iter c out) (fun r => Grounded Nothing Nothing c r.1) := by
  unfold cancel_loop
  refine Ok.loop (I := fun x => Grounded Nothing Nothing c x.2.1) ?_ (Grounded.refl inv)
  rintro ⟨it, c1, out1⟩ so_far
  dsimp only at so_far
  unfold cancel_loop.body
  refine Ok.bind (into_iter_next _) ?_
  rintro ⟨o, it1⟩ (⟨rfl, _⟩ | ⟨other, rest, rfl, cons, is_rest⟩)
  · exact Ok.ok.mpr so_far
  · refine Ok.bind (Ok.any _) ?_; intro o1 _
    cases o1 with
    | none => exact Ok.ok.mpr so_far
    | some at_ =>
      simp only []
      refine Ok.bind (let_go_grounded c1 at_ out1 so_far.1) ?_
      rintro ⟨c2, out2⟩ followed2
      refine Ok.bind (begin_try_grounded c2 at_ out2 followed2.1) ?_
      rintro ⟨c3, out3⟩ followed3
      exact Ok.ok.mpr ((so_far.then followed2).then followed3)

/-- `cancel` follows. -/
theorem cancel_grounded (c : Core) (pull : Std.U32) (out : alloc.vec.Vec Action)
    (inv : PastFetchingMeansDone c) :
    Ok (cancel c pull out) (fun r => Grounded Nothing Nothing c r.1) := by
  unfold cancel
  refine Ok.bind (Ok.any _) ?_; intro o _
  cases o with
  | none => exact Ok.ok.mpr (Grounded.refl inv)
  | some at_ =>
  simp only []
  refine Ok.bind (Ok.any _) ?_; intro p _
  split
  · exact leave_grounded c at_ out inv
  · -- it runs: its phase becomes `Cancelling`, it lets go of its layers
    refine Ok.bind (Ok.any _) ?_; intro mine _
    refine Ok.bind (Ok.any _) ?_; rintro ⟨p1, back⟩ _
    simp only [uncurry_eq]
    refine Ok.bind (let_go_grounded _ _ _ (inv.of_same_tables rfl rfl)) ?_
    rintro ⟨c1, out1⟩ followed1
    simp only [uncurry_eq]
    refine Ok.bind (push_appends _ _) ?_; intro out2 _
    -- the other pulls that lacked a layer of it let go and begin their try again
    refine Ok.bind (Ok.any _) ?_; intro v1 _
    refine Ok.bind (Ok.any _) ?_; intro it _
    exact (cancel_loop_grounded it c1 out2 followed1.1).mono fun _ f =>
      (Grounded.same_start rfl rfl followed1).then f
  · exact leave_grounded c at_ out inv
  · exact Ok.ok.mpr (Grounded.refl inv)

/-! ### What ended -/

/-- `succeeded` follows.  A pull that ended is `leave`d.  A group that ended is `Done`, and it was
`Sent`: only the answer `Done (Group g, Ok)` makes it so.  A layer that ended its commit is `Stored`
and it was `Committing`, so it was past `Fetching` already: only `Done (Layer l, Ok)` does it. -/
theorem succeeded_grounded (c : Core) (work : Work) (out : alloc.vec.Vec Action)
    (inv : PastFetchingMeansDone c) :
    Ok (succeeded c work out)
      (fun r => Grounded (fun g => work = Work.Group g) (fun l => work = Work.Layer l) c r.1) := by
  unfold succeeded
  cases work with
  | Pull pull =>
    refine Ok.bind (Ok.any _) ?_; intro o _
    cases o with
    | none => exact Ok.ok.mpr (Grounded.refl inv)
    | some at_ =>
      simp only []
      refine Ok.bind (Ok.any _) ?_; intro p _
      split
      · exact Ok.ok.mpr (Grounded.refl inv)
      · split
        · exact Ok.ok.mpr (Grounded.refl inv)
        · exact Ok.ok.mpr (Grounded.refl inv)
        · exact (leave_grounded c at_ out inv).mono fun _ f => f.allow
      · exact Ok.ok.mpr (Grounded.refl inv)
      · exact (leave_grounded c at_ out inv).mono fun _ f => f.allow
  | Layer layer =>
    refine Ok.bind (layer_at_found c layer) ?_; intro o found
    cases o with
    | none => exact Ok.ok.mpr (Grounded.refl inv)
    | some l =>
      obtain ⟨in_range0, named⟩ := found l rfl
      simp only []
      refine Ok.bind (index_result _ _) ?_; rintro l1 ⟨in_range0', is_l1⟩
      refine Ok.bind (layer_eq_committing l1.state) ?_; intro committing is_committing
      split
      · -- the commit of the layer ended: the layer is stored, the pulls that lack it progress
        have was_committing : (c.layers.val[l.val]).state = LayerState.Committing := by
          rw [← is_l1]; exact is_committing.mp ‹_›
        refine Ok.bind (index_mut_result _ _) ?_
        rintro _ ⟨in_range, rfl⟩
        simp only [uncurry_eq]
        refine Ok.bind (Ok.any _) ?_; intro one _
        refine Ok.bind (progress_keeps_pulls _ _) ?_
        rintro c1 ⟨_, same_layers, same_groups, _⟩
        refine Ok.ok.mpr (Grounded.same_end same_layers same_groups ?_)
        exact Grounded.of_layer_set inv in_range _ (set_val _ _ _) rfl
          (fun _ => by rw [was_committing]; simp)
          (fun _ => Or.inr ⟨by rw [named], was_committing⟩)
      · exact Ok.ok.mpr (Grounded.refl inv)
  | Group group =>
    refine Ok.bind (group_at_found c group) ?_; intro o found
    cases o with
    | none => exact Ok.ok.mpr (Grounded.refl inv)
    | some g =>
      obtain ⟨in_range0, named⟩ := found g rfl
      simp only []
      refine Ok.bind (index_result _ _) ?_; rintro g1 ⟨in_range0', is_g1⟩
      cases is_state : g1.state with
      | Todo => exact Ok.ok.mpr (Grounded.refl inv)
      | Done => exact Ok.ok.mpr (Grounded.refl inv)
      | Sent sender =>
        -- the fetch of the group ended: it is done, the pulls that lack its layers progress
        have was_sent : (c.groups.val[g.val]).state = GroupState.Sent sender := by
          rw [← is_g1, is_state]
        refine Ok.bind (index_mut_result _ _) ?_
        rintro _ ⟨in_range, rfl⟩
        simp only [uncurry_eq]
        refine Ok.bind (Ok.any _) ?_; intro g3 _
        refine Ok.bind (Ok.any _) ?_; intro needed_by _
        refine Ok.bind (progress_keeps_pulls _ _) ?_
        rintro c1 ⟨_, same_layers, same_groups, _⟩
        refine Ok.ok.mpr (Grounded.same_end same_layers same_groups ?_)
        exact Grounded.of_group_set inv in_range _ (set_val _ _ _) rfl rfl
          (Or.inr (by rw [was_sent]; simp)) (fun _ => Or.inr ⟨by rw [named], sender, was_sent⟩)

/-- The loop of `failed` over the pulls whose try fails (`try_failed` for each) follows. -/
theorem failed_loop0_grounded (iter : alloc.vec.into_iter.IntoIter Std.U32)
    (c : Core) (now : Std.U64) (cl : Class) (out : alloc.vec.Vec Action)
    (inv : PastFetchingMeansDone c) :
    Ok (failed_loop0 iter c now cl out) (fun r => Grounded Nothing Nothing c r.1) := by
  unfold failed_loop0
  refine Ok.loop (I := fun x => Grounded Nothing Nothing c x.2.1) ?_ (Grounded.refl inv)
  rintro ⟨it, c1, out1⟩ so_far
  dsimp only at so_far
  unfold failed_loop0.body
  refine Ok.bind (into_iter_next _) ?_
  rintro ⟨o, it1⟩ (⟨rfl, _⟩ | ⟨other, rest, rfl, cons, is_rest⟩)
  · exact Ok.ok.mpr so_far
  · refine Ok.bind (Ok.any _) ?_; intro o1 _
    cases o1 with
    | none => exact Ok.ok.mpr so_far
    | some at_ =>
      simp only []
      refine Ok.bind (try_failed_grounded c1 now at_ cl out1 so_far.1) ?_
      rintro ⟨c2, out2⟩ followed2
      exact Ok.ok.mpr (so_far.then followed2)

/-- `failed` follows.  The pulls whose try fails are `try_failed`, a stopped pull is `leave`d.  A
layer whose commit failed goes back to `Fetching`, which has no claim on it.  A group whose fetch
failed goes back to `Todo` after being `Sent`: no layer past `Fetching` names a group that is
`Sent`, for it would not be done. -/
theorem failed_grounded (c : Core) (now : Std.U64) (work : Work) (cl : Class)
    (out : alloc.vec.Vec Action) (inv : PastFetchingMeansDone c) :
    Ok (failed c now work cl out) (fun r => Grounded Nothing Nothing c r.1) := by
  unfold failed
  cases work with
  | Pull pull =>
    refine Ok.bind (Ok.any _) ?_; intro o _
    cases o with
    | none => exact Ok.ok.mpr (Grounded.refl inv)
    | some at_ =>
      simp only []
      refine Ok.bind (Ok.any _) ?_; intro p _
      split
      · exact Ok.ok.mpr (Grounded.refl inv)
      · -- the try of the pull fails
        simp only [lift, bind_ok]
        refine Ok.bind (Ok.any _) ?_; intro it _
        exact failed_loop0_grounded it _ now cl out inv
      · exact Ok.ok.mpr (Grounded.refl inv)
      · exact leave_grounded c at_ out inv
  | Layer layer =>
    refine Ok.bind (Ok.any _) ?_; intro o _
    cases o with
    | none => exact Ok.ok.mpr (Grounded.refl inv)
    | some l =>
      simp only []
      refine Ok.bind (Ok.any _) ?_; intro l1 _
      refine Ok.bind (Ok.any _) ?_; intro b _
      split
      · exact Ok.ok.mpr (Grounded.refl inv)
      · -- the commit of the layer failed: it is fetched again, the pulls that lack it fail
        refine Ok.bind (index_mut_result _ _) ?_
        rintro _ ⟨in_range, rfl⟩
        simp only [uncurry_eq]
        refine Ok.bind (Ok.any _) ?_; intro s _
        refine Ok.bind (Ok.any _) ?_; intro failing _
        refine Ok.bind (Ok.any _) ?_; intro it _
        rw [failed_loops_are_the_same.1]
        have set_grounded := Grounded.of_layer_set (gd := Nothing) (ld := Nothing) inv in_range
          { c.layers.val[l.val] with state := LayerState.Fetching }
          (set_val _ _ _) rfl (fun h => absurd rfl h) (fun h => by cases h)
        exact (failed_loop0_grounded it _ now cl out set_grounded.1).mono fun _ f =>
          set_grounded.then f
  | Group group =>
    refine Ok.bind (Ok.any _) ?_; intro o _
    cases o with
    | none => exact Ok.ok.mpr (Grounded.refl inv)
    | some g =>
      simp only []
      refine Ok.bind (index_result _ _) ?_; rintro g1 ⟨in_range0, is_g1⟩
      -- `match g1.state { Sent => true, _ => false }`
      cases is_state : g1.state with
      | Todo =>
        simp only [bind_ok, Bool.false_eq_true, ↓reduceIte]
        exact Ok.ok.mpr (Grounded.refl inv)
      | Done =>
        simp only [bind_ok, Bool.false_eq_true, ↓reduceIte]
        exact Ok.ok.mpr (Grounded.refl inv)
      | Sent sender =>
        simp only [bind_ok, ↓reduceIte]
        -- the fetch of the group failed: it is to be fetched again, the pulls that wait for it fail
        have was_sent : (c.groups.val[g.val]).state ≠ GroupState.Done := by
          rw [← is_g1, is_state]; simp
        refine Ok.bind (index_mut_result _ _) ?_
        rintro _ ⟨in_range, rfl⟩
        simp only [uncurry_eq]
        refine Ok.bind (Ok.any _) ?_; intro g3 _
        refine Ok.bind (Ok.any _) ?_; intro failing _
        refine Ok.bind (Ok.any _) ?_; intro it _
        rw [failed_loops_are_the_same.2]
        have set_grounded := Grounded.of_group_set (gd := Nothing) (ld := Nothing) inv in_range
          { c.groups.val[g.val] with state := GroupState.Todo }
          (set_val _ _ _) rfl rfl (Or.inr was_sent) (fun h => by cases h)
        exact (failed_loop0_grounded it _ now cl out set_grounded.1).mono fun _ f =>
          set_grounded.then f

/-! ### The events -/

/-- The loop of a `Tick` over the pulls begins the try of those whose wait is over: it follows. -/
theorem step_loop_grounded (iter : core.ops.range.Range Std.Usize) (c : Core)
    (now : Std.U64) (out : alloc.vec.Vec Action) (inv : PastFetchingMeansDone c) :
    Ok (step_loop iter c now out) (fun r => Grounded Nothing Nothing c r.1) := by
  unfold step_loop
  refine Ok.loop (I := fun x => Grounded Nothing Nothing c x.2.1) ?_ (Grounded.refl inv)
  rintro ⟨iter, c1, out1⟩ so_far
  dsimp only at so_far
  unfold step_loop.body
  refine Ok.bind (Ok.any _) ?_; rintro ⟨o, iter1⟩ _
  simp only [uncurry_eq]
  cases o with
  | none => exact Ok.ok.mpr so_far
  | some at_ =>
    simp only []
    refine Ok.bind (Ok.any _) ?_; intro p _
    split
    all_goals try exact Ok.ok.mpr so_far
    split
    · -- the wait is over: the try begins
      refine Ok.bind (begin_try_grounded c1 at_ out1 so_far.1) ?_
      rintro ⟨c2, out2⟩ followed2
      exact Ok.ok.mpr (so_far.then followed2)
    · exact Ok.ok.mpr so_far

/-- **What the step finishes, the answer finished.**  Whatever the event, the core `step` leaves
`Grounded` the core it was given: no layer past `Fetching` has a group that is not done, a group
is `Done` only if it was or the event is `Done (Group g, Ok)` for a group that was `Sent`, and a
layer is `Stored` only if it was or the event is `Done (Layer l, Ok)` for a layer that was
`Committing`.  Each event is a call of one function of lib.rs (then `advance`), or code of `step`
itself (`Step.lean`), and each piece follows. -/
theorem step_grounded (c : Core) (now : Std.U64) (ev : Event) (out : alloc.vec.Vec Action)
    (inv : PastFetchingMeansDone c) :
    Ok (step c now ev out) (fun r => Grounded
      (fun g => ev = Event.Done (Work.Group g) (core.result.Result.Ok ()))
      (fun l => ev = Event.Done (Work.Layer l) (core.result.Result.Ok ())) c r.1) := by
  have boosted : ∀ (at_ : Std.Usize) (in_range : at_.val < c.pulls.val.length),
      Grounded (fun g => ev = Event.Done (Work.Group g) (core.result.Result.Ok ()))
        (fun l => ev = Event.Done (Work.Layer l) (core.result.Result.Ok ())) c
        (hurried c at_ in_range) := fun _ _ => Grounded.of_same_tables inv rfl rfl
  exact StepFacts.holds (told := fun e => e = ev)
    (A := fun r => Grounded (fun g => ev = Event.Done (Work.Group g) (core.result.Result.Ok ()))
      (fun l => ev = Event.Done (Work.Layer l) (core.result.Result.Ok ())) c r.1)
    (Q := fun r => Grounded (fun g => ev = Event.Done (Work.Group g) (core.result.Result.Ok ()))
      (fun l => ev = Event.Done (Work.Layer l) (core.result.Result.Ok ())) c r.1)
    { advance_ok := fun r followed =>
        (advance_grounded r.1 now r.2 followed.1).mono fun _ f => followed.then f
      add_ok := fun pull containers =>
        (add_grounded c pull containers out inv).mono fun _ f => f.allow
      cancel_ok := fun pull => (cancel_grounded c pull out inv).mono fun _ f => f.allow
      prepared_ok := fun pull layers groups _ =>
        (prepared_grounded c pull layers groups out inv).mono fun _ f => f.allow
      succeeded_ok := fun work told =>
        (succeeded_grounded c work out inv).mono fun _ f => f.mono
          (fun g (is_work : work = Work.Group g) => by subst is_work; exact told.symm)
          (fun l (is_work : work = Work.Layer l) => by subst is_work; exact told.symm)
      failed_ok := fun work cl =>
        (failed_grounded c now work cl out inv).mono fun _ f => f.allow
      hurry_of_none := Grounded.refl inv
      hurry_boosts := boosted
      hurry_begins := fun at_ in_range _ =>
        (begin_try_grounded _ _ _ (boosted at_ in_range).1).mono fun _ f =>
          (boosted at_ in_range).then f
      start_of_a_layer := fun layer => (start_at_keeps_pulls c layer now).mono
        fun _ same cs => Grounded.of_same_tables inv (same cs).2.1 (same cs).2.2.1
      wake := fun _ followed _ _ _ => followed
      tick_loop := fun iter =>
        (step_loop_grounded iter c now out inv).mono fun _ f => f.allow } ev rfl

/-- **The layers past `Fetching` stay done** (the statement of Spec.lean): `step_grounded` says it. -/
theorem past_fetching_stays_done : PastFetchingStaysDone := by
  intro c now ev out c' out' inv returns
  exact ((step_grounded c now ev out inv).eq returns).1

/-- **A group is `Done` only after its fetch** (the statement of Spec.lean): `step_grounded`. -/
theorem a_group_is_done_only_after_its_fetch : AGroupIsDoneOnlyAfterItsFetch := by
  intro c now ev out c' out' inv returns g' in_g' done
  obtain ⟨g, in_g, same, from_g⟩ := ((step_grounded c now ev out inv).eq returns).2.1 g' in_g' done
  refine ⟨g, in_g, same, from_g.imp_right fun ⟨told, sent⟩ => ⟨sent, told⟩⟩

/-- **A layer is `Stored` only after its commit** (the statement of Spec.lean): `step_grounded`. -/
theorem a_layer_is_stored_only_after_its_commit : ALayerIsStoredOnlyAfterItsCommit := by
  intro c now ev out c' out' inv returns x' in_x' stored
  obtain ⟨x, in_x, same, from_x⟩ := ((step_grounded c now ev out inv).eq returns).2.2 x' in_x' stored
  exact ⟨x, in_x, same, from_x.imp_right fun ⟨told, committing⟩ => ⟨committing, told⟩⟩

/-- **A new core has nothing past `Fetching`** (the statement of Spec.lean): it has no layer. -/
theorem a_new_core_has_nothing_past_fetching : ANewCoreHasNothingPastFetching := by
  intro cfg c made
  have empty : Ok (Core.new cfg) (fun c => c.layers.val = []) := by
    unfold Core.new
    exact Ok.ok.mpr rfl
  intro x in_x
  simp [empty.eq made] at in_x

/-- **A pull is complete only when nothing is left to fetch** (the statement of Spec.lean): the step
asks for `CommitImage p` only if `advance` did, and then the pull is at `Image` with every layer it
lacks in the table and `Stored` (`an_image_is_committed_after_its_layers`).  The core the step leaves
has nothing past `Fetching` (`past_fetching_stays_done`), so a stored layer has only done groups. -/
theorem a_pull_is_complete_only_when_nothing_is_left_to_fetch :
    APullIsCompleteOnlyWhenNothingIsLeftToFetch := by
  intro c now ev out c' out' p wf told inv returns asked_p
  obtain ⟨held_p, image⟩ := an_image_is_committed_after_its_layers c now ev out c' out' p wf told
    returns asked_p
  have done := past_fetching_stays_done c now ev out c' out' inv returns
  refine ⟨held_p, fun q in_q named => ?_⟩
  obtain ⟨at_image, layers_stored⟩ := image q in_q named
  refine ⟨at_image, fun l in_l => ?_⟩
  obtain ⟨x, in_x, same, stored⟩ := layers_stored l in_l
  refine ⟨x, in_x, same, stored, fun g in_g named_g => ?_⟩
  exact done x in_x (by rw [stored]; simp) g in_g (same ▸ named_g)

/-- **Every reachable core has nothing past `Fetching`** (the statement of Spec.lean): by induction
on how the core was reached, from `a_new_core_has_nothing_past_fetching` and
`past_fetching_stays_done`. -/
theorem every_reachable_core_has_nothing_past_fetching :
    EveryReachableCoreHasNothingPastFetching := by
  intro c reached
  induction reached with
  | first cfg c made => exact a_new_core_has_nothing_past_fetching cfg c made
  | next c now ev out c' out' _ _ _ returned inv =>
    exact past_fetching_stays_done c now ev out c' out' inv returned

end LazyCore
