-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the first half of the proof of `PastFetchingStaysDone`,
-- `AGroupIsDoneOnlyAfterItsFetch` and `ALayerIsStoredOnlyAfterItsCommit` (Spec.lean): the
-- functions of crates/lazy-core that change the table of the layers or of the groups, and keep
-- "a layer that is no longer `Fetching` has only `Done` groups" (`PastFetchingMeansDone`) and
-- "a group is `Done` and a layer is `Stored` only if it was, or an answer said it was fetched or
-- committed" (`Origins`): `let_go`, `advance` (with its loop over the layers) and, in
-- NothingLeftPrepared.lean, `prepared`.  NothingLeftEvents.lean has the others and the walk of
-- `step`.
--
-- Why it is needed: "a pull is complete only if nothing is left to fetch" is the claim that the
-- commit of an image is never asked while a group of one of its layers is not done.  The two halves
-- that were proved, `AnImageIsCommittedAfterItsLayers` (every layer the pull lacks is `Stored`) and
-- `ALayerIsCommittedAfterItsGroups` (the groups of a layer are done when `advance` commits it), say
-- nothing of what happens to the groups AFTER the commit.  A group sent again, or a group added
-- for a layer that is already committed, would make a stored layer lack a file.  This invariant is
-- what excludes it, in every state the machine reaches.
--
-- The argument is an induction on the steps, one fact per function, each of the shape
--
--     PastFetchingMeansDone c   gives   Ok (f c ...) (fun r => Grounded gd ld c r.1)
--
-- read "if the layers past `Fetching` of `c` have only done groups and `f` returns, so have the
-- layers of the core it leaves, and what is `Done` or `Stored` in it comes from `c`" (`Grounded`,
-- below; `gd` and `ld` say which group and which layer an answer may have just finished).  What
-- each function does to the tables:
--   - `let_go` drops layers and groups, and changes a group that is `Sent` to `Sent` of another pull
--     (never to or from `Done`);
--   - `advance` makes a layer `Committing` only after `waits_for_groups` said no (no group that names
--     it is not done), and sends groups (`Todo` to `Sent`, never a `Done`);
--   - `prepared` adds groups that name only layers the table did not hold, and adds those layers as
--     `Fetching`.
--
-- Read before this file: Ok.lean, Verdict.lean (`Walked`), Commits.lean (`GroupsDone`,
-- `advance_loop4_groups`), Limits.lean (`group_eq_sent`), Held.lean (the loop of `prepared`),
-- and `PastFetchingMeansDone` in Spec.lean.
--
-- Notation: `Ok m P` is "if `m` returns, its result satisfies `P`"; `GroupsDone groups x` is
-- "every group of `groups` that names the layer `x` is `Done`"; `List.Forall₂ R l l'` is "the
-- elements of `l` and `l'` are related by `R`, place by place"; `r.1`, `r.2` are the parts of a pair.
import LazyCore.Tables
import LazyCore.Commits
import LazyCore.Limits

open Aeneas Aeneas.Std Result velarx_lazy_core

namespace LazyCore

attribute [local irreducible] begin_try let_go_loop0 let_go_loop1 let_go leave_loop leave
  cancel_loop cancel advance_loop2 advance_loop3 advance_loop4_loop0 advance_loop4 advance
  Core.pull_at Core.layer_at Core.lacking slots_held goes wanting in_flight Core.starting
  Pull.has_all Pull.working Pull.wants Pull.lacks

/-- No group, no layer: the allowance of a function that finishes nothing. -/
def Nothing (_ : Std.U32) : Prop := False

/-- `Origins gd ld c c'`: nothing is finished out of nothing between the cores `c` and `c'`.  A group
that is `Done` in `c'` was `Done` in `c`, or was in flight (`Sent`) and `gd` allows it (the answer
`Done (Group g, Ok)` has just come); a layer that is `Stored` in `c'` was `Stored` in `c`, or was
`Committing` and `ld` allows it.  Groups and layers are found by name. -/
def Origins (gd ld : Std.U32 → Prop) (c c' : Core) : Prop :=
  (∀ g' ∈ c'.groups.val, g'.state = GroupState.Done → ∃ g ∈ c.groups.val, g.id = g'.id ∧
    (g.state = GroupState.Done ∨ (gd g.id ∧ ∃ s, g.state = GroupState.Sent s))) ∧
  (∀ x' ∈ c'.layers.val, x'.state = LayerState.Stored → ∃ x ∈ c.layers.val, x.id = x'.id ∧
    (x.state = LayerState.Stored ∨ (ld x.id ∧ x.state = LayerState.Committing)))

/-- `Grounded gd ld c c'`: what the claims keep from the core `c` to the core `c'` that a function
leaves: no layer past `Fetching` has a group that is not done (`PastFetchingMeansDone`), and
`Origins`. -/
def Grounded (gd ld : Std.U32 → Prop) (c c' : Core) : Prop :=
  PastFetchingMeansDone c' ∧ Origins gd ld c c'

/-- A core with the tables of `c` follows `c`, whatever its pulls. -/
theorem Grounded.of_same_tables {gd ld : Std.U32 → Prop} {c c' : Core}
    (inv : PastFetchingMeansDone c) (layers : c'.layers = c.layers) (groups : c'.groups = c.groups) :
    Grounded gd ld c c' := by
  unfold Grounded Origins PastFetchingMeansDone
  rw [layers, groups]
  exact ⟨inv, fun g' in_g' _ => ⟨g', in_g', rfl, Or.inl ‹_›⟩,
    fun x' in_x' _ => ⟨x', in_x', rfl, Or.inl ‹_›⟩⟩

/-- A core follows itself. -/
theorem Grounded.refl {gd ld : Std.U32 → Prop} {c : Core} (inv : PastFetchingMeansDone c) :
    Grounded gd ld c c :=
  Grounded.of_same_tables inv rfl rfl

/-- A function that finishes nothing may be used where one that finishes the group and the layer
`gd` and `ld` allow is. -/
theorem Grounded.allow {gd ld : Std.U32 → Prop} {c c' : Core} (f : Grounded Nothing Nothing c c') :
    Grounded gd ld c c' :=
  ⟨f.1, fun g' in_g' done => by
      obtain ⟨g, in_g, same, from_g⟩ := f.2.1 g' in_g' done
      exact ⟨g, in_g, same, from_g.imp_right fun ⟨no, _⟩ => absurd no id⟩,
    fun x' in_x' stored => by
      obtain ⟨x, in_x, same, from_x⟩ := f.2.2 x' in_x' stored
      exact ⟨x, in_x, same, from_x.imp_right fun ⟨no, _⟩ => absurd no id⟩⟩

/-- A claim that allows what another allows follows from it. -/
theorem Grounded.mono {gd ld gd' ld' : Std.U32 → Prop} {c c' : Core} (f : Grounded gd ld c c')
    (gd_sub : ∀ g, gd g → gd' g) (ld_sub : ∀ l, ld l → ld' l) : Grounded gd' ld' c c' :=
  ⟨f.1, fun g' in_g' done => by
      obtain ⟨g, in_g, same, from_g⟩ := f.2.1 g' in_g' done
      exact ⟨g, in_g, same, from_g.imp_right fun ⟨a, b⟩ => ⟨gd_sub _ a, b⟩⟩,
    fun x' in_x' stored => by
      obtain ⟨x, in_x, same, from_x⟩ := f.2.2 x' in_x' stored
      exact ⟨x, in_x, same, from_x.imp_right fun ⟨a, b⟩ => ⟨ld_sub _ a, b⟩⟩⟩

/-- A function that finishes something, then one that finishes nothing (`advance`, a loop): what is
`Done` or `Stored` at the end was before the first, or was allowed by it. -/
theorem Grounded.then {gd ld : Std.U32 → Prop} {c c1 c2 : Core} (first : Grounded gd ld c c1)
    (second : Grounded Nothing Nothing c1 c2) : Grounded gd ld c c2 :=
  ⟨second.1, fun g' in_g' done => by
      obtain ⟨g1, in_g1, same1, from_g1⟩ := second.2.1 g' in_g' done
      rcases from_g1 with done1 | ⟨no, _⟩
      · obtain ⟨g, in_g, same, from_g⟩ := first.2.1 g1 in_g1 done1
        exact ⟨g, in_g, same.trans same1, from_g⟩
      · exact absurd no id,
    fun x' in_x' stored => by
      obtain ⟨x1, in_x1, same1, from_x1⟩ := second.2.2 x' in_x' stored
      rcases from_x1 with stored1 | ⟨no, _⟩
      · obtain ⟨x, in_x, same, from_x⟩ := first.2.2 x1 in_x1 stored1
        exact ⟨x, in_x, same.trans same1, from_x⟩
      · exact absurd no id⟩

/-- `layer_at` returns only a place whose layer is named as asked. -/
theorem layer_at_found (c : Core) (l : Std.U32) :
    Ok (Core.layer_at c l) (fun o => ∀ n, o = some n →
      ∃ h : n.val < c.layers.val.length, (c.layers.val[n.val]).id = l) := by
  obtain ⟨o, it, found, result⟩ := position_pure
    Core.layer_at.closure.Insts.CoreOpsFunctionFnMutTupleShared0LayerBool
    (fun x : Layer => x.id = l) (alloc.vec.Vec.deref c.layers) l (fun _ => rfl)
  unfold Core.layer_at
  simp only [core.slice.Slice.iter, found, bind_ok]
  cases o with
  | none => exact Ok.ok.mpr fun n h => by cases h
  | some n =>
    obtain ⟨hn, named, _⟩ := result
    refine Ok.ok.mpr fun m h => ?_
    cases h
    exact ⟨by simpa [alloc.vec.Vec.deref] using hn, by simpa [alloc.vec.Vec.deref] using named⟩

/-- `group_at` returns only a place whose group is named as asked. -/
theorem group_at_found (c : Core) (g : Std.U32) :
    Ok (Core.group_at c g) (fun o => ∀ n, o = some n →
      ∃ h : n.val < c.groups.val.length, (c.groups.val[n.val]).id = g) := by
  obtain ⟨o, it, found, result⟩ := position_pure
    Core.group_at.closure.Insts.CoreOpsFunctionFnMutTupleShared0GroupBool
    (fun x : Group => x.id = g) (alloc.vec.Vec.deref c.groups) g (fun _ => rfl)
  unfold Core.group_at
  simp only [core.slice.Slice.iter, found, bind_ok]
  cases o with
  | none => exact Ok.ok.mpr fun n h => by cases h
  | some n =>
    obtain ⟨hn, named, _⟩ := result
    refine Ok.ok.mpr fun m h => ?_
    cases h
    exact ⟨by simpa [alloc.vec.Vec.deref] using hn, by simpa [alloc.vec.Vec.deref] using named⟩

/-- A core with the layers and the groups of a core that satisfies `PastFetchingMeansDone` satisfies
it too (the pulls are not spoken of). -/
theorem PastFetchingMeansDone.of_same_tables {c c' : Core} (inv : PastFetchingMeansDone c)
    (layers : c'.layers = c.layers) (groups : c'.groups = c.groups) :
    PastFetchingMeansDone c' := by
  unfold PastFetchingMeansDone
  rw [layers, groups]
  exact inv

/-- Putting a layer of the same name at a place of the table keeps `PastFetchingMeansDone`, when the
new layer is past `Fetching` only if the one it replaces was (the Rust `layers[l].state = ...` of
`succeeded` and of `failed`). -/
theorem PastFetchingMeansDone.of_layer_set {c : Core} (inv : PastFetchingMeansDone c)
    {v : alloc.vec.Vec Layer} {i : Nat} (in_range : i < c.layers.val.length) (y : Layer)
    (v_is : v.val = c.layers.val.set i y) (same_id : y.id = (c.layers.val[i]).id)
    (past : y.state ≠ LayerState.Fetching → (c.layers.val[i]).state ≠ LayerState.Fetching) :
    PastFetchingMeansDone { c with layers := v } := by
  intro x in_x not_fetching g in_g named
  rcases List.mem_or_eq_of_mem_set (v_is ▸ in_x) with old | new
  · exact inv x old not_fetching g in_g named
  · subst new
    exact inv _ (List.getElem_mem in_range) (past not_fetching) g in_g (same_id ▸ named)

/-- Putting a group with the same layers at a place of the group table keeps
`PastFetchingMeansDone`, when the new group is `Done` or the one it replaces was not (the Rust
`groups[g].state = ...` of `succeeded` and of `failed`): in the second case no layer past `Fetching`
names it, for it would be `Done`. -/
theorem PastFetchingMeansDone.of_group_set {c : Core} (inv : PastFetchingMeansDone c)
    {v : alloc.vec.Vec Group} {i : Nat} (in_range : i < c.groups.val.length) (y : Group)
    (v_is : v.val = c.groups.val.set i y) (same_layers : y.needed_by = (c.groups.val[i]).needed_by)
    (state : y.state = GroupState.Done ∨ (c.groups.val[i]).state ≠ GroupState.Done) :
    PastFetchingMeansDone { c with groups := v } := by
  intro x in_x not_fetching g in_g named
  rcases List.mem_or_eq_of_mem_set (v_is ▸ in_g) with old | new
  · exact inv x in_x not_fetching g old named
  · subst new
    rcases state with done | not_done
    · exact done
    · exact absurd (inv x in_x not_fetching _ (List.getElem_mem in_range) (same_layers ▸ named))
        not_done

/-- What follows from a core `c'` that has the tables of `c`, that follows from `c`: the pulls are not
spoken of. -/
theorem Grounded.same_start {gd ld : Std.U32 → Prop} {c c' c2 : Core}
    (layers : c'.layers = c.layers) (groups : c'.groups = c.groups) (f : Grounded gd ld c' c2) :
    Grounded gd ld c c2 := by
  unfold Grounded Origins at *
  rw [layers, groups] at f
  exact f

/-- What a core `c2` that has the tables of `mid` follows, it follows from `c` if `mid` does. -/
theorem Grounded.same_end {gd ld : Std.U32 → Prop} {c mid c2 : Core}
    (layers : c2.layers = mid.layers) (groups : c2.groups = mid.groups) (f : Grounded gd ld c mid) :
    Grounded gd ld c c2 := by
  unfold Grounded Origins PastFetchingMeansDone at *
  rw [layers, groups]
  exact f

/-- Putting a layer of the same name at a place of the table follows from the core, when the new
layer is `Stored` only if the one it replaces was or `ld` allows it (it was `Committing`), and is
past `Fetching` only if the one it replaces was. -/
theorem Grounded.of_layer_set {gd ld : Std.U32 → Prop} {c : Core}
    (inv : PastFetchingMeansDone c) {v : alloc.vec.Vec Layer} {i : Nat}
    (in_range : i < c.layers.val.length) (y : Layer) (v_is : v.val = c.layers.val.set i y)
    (same_id : y.id = (c.layers.val[i]).id)
    (past : y.state ≠ LayerState.Fetching → (c.layers.val[i]).state ≠ LayerState.Fetching)
    (stored : y.state = LayerState.Stored → (c.layers.val[i]).state = LayerState.Stored ∨
      (ld (c.layers.val[i]).id ∧ (c.layers.val[i]).state = LayerState.Committing)) :
    Grounded gd ld c { c with layers := v } := by
  refine ⟨inv.of_layer_set in_range y v_is same_id past, fun g' in_g' done => ⟨g', in_g', rfl,
    Or.inl done⟩, fun x' in_x' is_stored => ?_⟩
  rcases List.mem_or_eq_of_mem_set (v_is ▸ in_x') with old | new
  · exact ⟨x', old, rfl, Or.inl is_stored⟩
  · subst new
    exact ⟨_, List.getElem_mem in_range, same_id.symm, stored is_stored⟩

/-- Putting a group of the same layers at a place of the group table follows from the core, when the
new group is `Done` only if the one it replaces was or `gd` allows it (it was `Sent`), and either is
`Done` or the one it replaces is not. -/
theorem Grounded.of_group_set {gd ld : Std.U32 → Prop} {c : Core}
    (inv : PastFetchingMeansDone c) {v : alloc.vec.Vec Group} {i : Nat}
    (in_range : i < c.groups.val.length) (y : Group) (v_is : v.val = c.groups.val.set i y)
    (same_id : y.id = (c.groups.val[i]).id)
    (same_layers : y.needed_by = (c.groups.val[i]).needed_by)
    (state : y.state = GroupState.Done ∨ (c.groups.val[i]).state ≠ GroupState.Done)
    (done : y.state = GroupState.Done → (c.groups.val[i]).state = GroupState.Done ∨
      (gd (c.groups.val[i]).id ∧ ∃ s, (c.groups.val[i]).state = GroupState.Sent s)) :
    Grounded gd ld c { c with groups := v } := by
  refine ⟨inv.of_group_set in_range y v_is same_layers state, fun g' in_g' is_done => ?_,
    fun x' in_x' stored => ⟨x', in_x', rfl, Or.inl stored⟩⟩
  rcases List.mem_or_eq_of_mem_set (v_is ▸ in_g') with old | new
  · exact ⟨g', old, rfl, Or.inl is_done⟩
  · subst new
    exact ⟨_, List.getElem_mem in_range, same_id.symm, done is_done⟩

/-! ### `let_go` -/

/-- `Moved a b`: what a loop over the groups (`let_go`, the sends of `advance`) leaves of a group `a`
is `b`: the same name, the same layers, and `Done` exactly when `a` was (the only change is a group
in flight for the pull that goes, which is in flight for another, or a group `Todo` that is sent). -/
def Moved (a b : Group) : Prop :=
  b.id = a.id ∧ b.needed_by = a.needed_by ∧ (a.state = GroupState.Done ↔ b.state = GroupState.Done)

/-- A group is `Moved` as it is. -/
theorem Moved.refl (a : Group) : Moved a a := ⟨rfl, rfl, Iff.rfl⟩

/-- A group `Moved` twice is `Moved`. -/
theorem Moved.trans {a b c : Group} (first : Moved a b) (second : Moved b c) : Moved a c :=
  ⟨second.1.trans first.1, second.2.1.trans first.2.1, first.2.2.trans second.2.2⟩

/-- The loop of `let_go` over the groups (`for g in groups.iter_mut()`) leaves every group `Moved`:
a group that no pull wants is left in the table to be dropped (`Forget` is asked), one that a pull
wants and was in flight for the pull that goes is in flight for the pull that wants it. -/
theorem let_go_loop1_moves_groups (l : List Group) (iter : core.slice.iter.IterMut Group)
    (back : core.slice.iter.IterMut Group → core.slice.iter.IterMut Group)
    (out : alloc.vec.Vec Action) (me : Std.U32) (pulls : alloc.vec.Vec Pull)
    (walked : Walked Moved l iter back) :
    Ok (let_go_loop1 iter back out me pulls) (fun r =>
      List.Forall₂ Moved l (r.2.2 r.2.1).slice.val) := by
  unfold let_go_loop1
  refine Ok.loop (I := fun x => Walked Moved l x.1 x.2.1) ?_ walked
  rintro ⟨it, back, out1⟩ walked
  dsimp only at walked
  unfold let_go_loop1.body core.slice.iter.IteratorIterMut.next
  dsimp only
  by_cases more : it.i < it.slice.len
  · have more' : it.i < it.slice.val.length := by simpa using more
    simp only [more, ↓reduceDIte, bind_ok]
    generalize hg : it.slice[it.i] = g
    have current : it.slice.val[it.i] = g := hg
    refine Ok.bind (Ok.any _) ?_; intro wanted _
    cases wanted with
    | none =>
      -- no pull wants the group: it is told to be forgotten, and stays in the table for now
      cases hs : g.state <;> simp only [bind_ok, Std.bind_assoc, uncurry_eq]
      all_goals first
        | (refine Ok.bind (push_appends _ _) ?_; intro out2 _
           exact Ok.ok.mpr (walked.next more' _ (by rw [current]; exact ⟨rfl, rfl, by simp_all⟩)))
        | (refine Ok.bind (push_appends _ _) ?_; intro out2 _
           refine Ok.bind (push_appends _ _) ?_; intro out3 _
           exact Ok.ok.mpr (walked.next more' _ (by rw [current]; exact ⟨rfl, rfl, by simp_all⟩)))
    | some other =>
      -- a pull wants it: what it had in flight counts against another
      simp only []
      refine Ok.bind (group_eq_sent _ _) ?_; intro in_flight_for_me is_in_flight
      split
      · -- it was in flight for the pull that goes, so it is not `Done`
        have in_flight := is_in_flight.mp ‹in_flight_for_me = true›
        exact Ok.ok.mpr (walked.next more' _ (by
          rw [current]
          exact ⟨rfl, rfl, by rw [in_flight]; simp⟩))
      · exact Ok.ok.mpr (walked.next more' _ (by rw [current]; exact Moved.refl _))
  · have at_end : ¬ it.i < it.slice.val.length := by simpa using more
    simp only [more, ↓reduceDIte, bind_ok]
    exact Ok.ok.mpr (walked.done at_end)

/-- **`let_go` follows.**  The layers that go are the pull's own that no other pull lacks, and the
groups that go are those no working pull wants; the layers that stay keep their state, and the
groups that stay are `Moved`: so the layers past `Fetching` have only done groups still, and nothing
is `Done` or `Stored` that was not. -/
theorem let_go_grounded (c : Core) (at_ : Std.Usize) (out : alloc.vec.Vec Action)
    (inv : PastFetchingMeansDone c) :
    Ok (let_go c at_ out) (fun r => Grounded Nothing Nothing c r.1) := by
  unfold let_go
  by_cases in_range : at_.val < c.pulls.val.length
  swap
  · refine Ok.bind (index_mut_result _ _) ?_
    rintro _ ⟨h, _⟩
    exact absurd h in_range
  rw [index_mut_in_range _ _ in_range]
  simp only [bind_ok, uncurry_eq, core.mem.take,
    alloc.vec.Vec.Insts.CoreDefaultDefault.default]
  refine Ok.bind (Ok.any _) ?_; intro p1 _
  refine Ok.bind (Ok.any _) ?_; intro iter _
  refine Ok.bind (Ok.any _) ?_; intro out1 _
  -- the layers: those that stay are some of those that were, in the same state
  refine Ok.bind (retain_filter _ _ _ _ (fun l => let_go_keeps _ _ l) _) ?_
  intro layers is_filter
  simp only [lift, bind_ok, alloc.vec.Vec.deref_mut, core.slice.Slice.iter_mut, uncurry_eq]
  -- the groups: each is `Moved`, then some are dropped
  refine Ok.bind (let_go_loop1_moves_groups c.groups.val _ _ _ _ _
    ⟨rfl, fun it' _ => ⟨[], by simp, by simp⟩⟩) ?_
  intro r moved
  refine Ok.bind (retain_sublist _ _ _ _) ?_
  intro groups1 sub
  apply Ok.ok.mpr
  refine ⟨?_, ?_, ?_⟩
  · intro x in_x not_fetching g in_g named
    have in_old : x ∈ c.layers.val := List.mem_of_mem_filter (is_filter ▸ in_x)
    obtain ⟨g0, in_g0, same_id, same_layers, same_done⟩ :=
      forall₂_mem_right moved (sub.subset in_g)
    exact same_done.mp (inv x in_old not_fetching g0 in_g0 (same_layers ▸ named))
  · intro g' in_g' done
    obtain ⟨g0, in_g0, same_id, _, same_done⟩ := forall₂_mem_right moved (sub.subset in_g')
    exact ⟨g0, in_g0, same_id.symm, Or.inl (same_done.mpr done)⟩
  · intro x' in_x' stored
    exact ⟨x', List.mem_of_mem_filter (is_filter ▸ in_x'), rfl, Or.inl stored⟩

/-! ### `advance` -/

/-- `CommitsWhenDone groups a b`: what the loop of `advance` over the layers leaves of a layer `a` is
`b`: the same name, `b` is past `Fetching` only if `a` was or every group of `groups` that names it
is `Done` (the layer is put to `Committing` after `waits_for_groups` said no), and `b` is `Stored`
only if `a` was. -/
def CommitsWhenDone (groups : List Group) (a b : Layer) : Prop :=
  b.id = a.id ∧ (b.state ≠ LayerState.Fetching →
    a.state ≠ LayerState.Fetching ∨ GroupsDone groups a.id) ∧
  (b.state = LayerState.Stored → a.state = LayerState.Stored)

/-- A layer is `CommitsWhenDone` as it is. -/
theorem CommitsWhenDone.refl (groups : List Group) (a : Layer) : CommitsWhenDone groups a a :=
  ⟨rfl, Or.inl, id⟩

/-- The loop of `advance` over the layers (`for l in layers.iter_mut()`) leaves every layer
`CommitsWhenDone`: a layer that is `Fetching` is changed only after the test of its groups said that
none is left that is not done. -/
theorem advance_loop2_commits_when_done (l : List Layer)
    (iter : core.slice.iter.IterMut Layer)
    (back : core.slice.iter.IterMut Layer → core.slice.iter.IterMut Layer)
    (out : alloc.vec.Vec Action) (working committing : Std.Usize) (groups : alloc.vec.Vec Group)
    (walked : Walked (CommitsWhenDone groups.val) l iter back) :
    Ok (advance_loop2 iter back out working committing groups) (fun r =>
      List.Forall₂ (CommitsWhenDone groups.val) l (r.2.2 r.2.1).slice.val) := by
  unfold advance_loop2
  refine Ok.loop (I := fun x => Walked (CommitsWhenDone groups.val) l x.1 x.2.1) ?_ walked
  rintro ⟨it, back, out1, committing1⟩ walked
  dsimp only at walked
  unfold advance_loop2.body core.slice.iter.IteratorIterMut.next
  dsimp only
  by_cases more : it.i < it.slice.len
  · have more' : it.i < it.slice.val.length := by simpa using more
    simp only [more, ↓reduceDIte, bind_ok]
    generalize hg : it.slice[it.i] = x
    have current : it.slice.val[it.i] = x := hg
    -- `if l.state != Fetching { continue }`
    refine Ok.bind (layer_ne_fetching x.state) ?_; intro b is_b
    split
    · exact Ok.ok.mpr (walked.next more' _ (by rw [current]; exact CommitsWhenDone.refl _ _))
    · -- `|| a group that names the layer is not done { continue }`
      refine Ok.bind (waits_for_groups_no _ _) ?_; intro b1 is_b1
      split
      · exact Ok.ok.mpr (walked.next more' _ (by rw [current]; exact CommitsWhenDone.refl _ _))
      · have done : GroupsDone groups.val x.id := by
          simpa [alloc.vec.Vec.deref] using is_b1 (by simpa using ‹¬ b1 = true›)
        split
        · -- `if committing < working`: the layer is `Committing`, its groups are done
          refine Ok.bind (Ok.any _) ?_; intro committing2 _
          refine Ok.bind (push_appends _ _) ?_; intro out2 _
          exact Ok.ok.mpr (walked.next more' _ (by
            rw [current]
            exact ⟨rfl, fun _ => Or.inr done, fun stored => by cases stored⟩))
        · exact Ok.ok.mpr (walked.next more' _ (by rw [current]; exact CommitsWhenDone.refl _ _))
  · have at_end : ¬ it.i < it.slice.val.length := by simpa using more
    simp only [more, ↓reduceDIte, bind_ok]
    exact Ok.ok.mpr (walked.done at_end)

/-- The loop of `advance` over the groups of one pull (`for g in 0..groups.len()`) leaves every group
`Moved` from one of those it was given: the only change is a group `Todo` that is `Sent`. -/
theorem advance_loop4_loop0_moves (iter : core.ops.range.Range Std.Usize)
    (pulls : alloc.vec.Vec Pull) (v : alloc.vec.Vec Group) (out : alloc.vec.Vec Action)
    (p : Std.Usize) (limit id sent : Std.U32) :
    Ok (advance_loop4_loop0 iter pulls v out p limit id sent)
      (fun r => ∀ g' ∈ r.1.val, ∃ g ∈ v.val, Moved g g') := by
  unfold advance_loop4_loop0
  refine Ok.loop (I := fun x => ∀ g' ∈ x.2.1.val, ∃ g ∈ v.val, Moved g g') ?_
    fun g' in_g' => ⟨g', in_g', Moved.refl _⟩
  rintro ⟨iter, v1, out1, sent1⟩ kept
  dsimp only at kept
  unfold advance_loop4_loop0.body
  refine Ok.bind (Ok.any _) ?_; rintro ⟨o, iter1⟩ _
  cases o with
  | none => exact Ok.ok.mpr kept
  | some g =>
    dsimp only
    split
    · -- `if state == Todo && the pull wants it`: the group is sent
      refine Ok.bind (index_result _ _) ?_; rintro g1 ⟨in_range1, is_g1⟩
      refine Ok.bind (group_eq_todo g1.state) ?_; intro todo is_todo
      split
      · refine Ok.bind (Ok.any _) ?_; intro _ _
        refine Ok.bind (Ok.any _) ?_; intro _ _
        split
        · refine Ok.bind (index_mut_result _ _) ?_; rintro _ ⟨in_range, rfl⟩
          simp only [uncurry_eq]
          refine Ok.bind (Ok.any _) ?_; intro _ _
          refine Ok.bind (Ok.any _) ?_; intro _ _
          refine Ok.bind (Ok.any _) ?_; intro _ _
          refine Ok.ok.mpr fun g' in_g' => ?_
          rw [set_val] at in_g'
          rcases List.mem_or_eq_of_mem_set in_g' with old | new
          · exact kept g' old
          · -- the group that is sent was `Todo`: not done before, not done now
            subst new
            have is_todo' := is_todo.mp ‹todo = true›
            rw [is_g1] at is_todo'
            obtain ⟨g0, in_g0, moved⟩ := kept _ (List.getElem_mem in_range)
            refine ⟨g0, in_g0, moved.trans ⟨rfl, rfl, ?_⟩⟩
            rw [is_todo']
            simp
        · exact Ok.ok.mpr kept
      · exact Ok.ok.mpr kept
    · exact Ok.ok.mpr kept

/-- The loop of `advance` over the pulls that fetch leaves every group `Moved` from one it was
given. -/
theorem advance_loop4_moves (iter : core.ops.range.Range Std.Usize) (cfg : Cfg)
    (pulls : alloc.vec.Vec Pull) (layers : alloc.vec.Vec Layer) (groups : alloc.vec.Vec Group)
    (starts : alloc.vec.Vec ContainerStart) (now : Std.U64) (out : alloc.vec.Vec Action) :
    Ok (advance_loop4 iter cfg pulls layers groups starts now out)
      (fun r => ∀ g' ∈ r.2.1.val, ∃ g ∈ groups.val, Moved g g') := by
  unfold advance_loop4
  refine Ok.loop (I := fun x => ∀ g' ∈ x.2.1.val, ∃ g ∈ groups.val, Moved g g') ?_
    fun g' in_g' => ⟨g', in_g', Moved.refl _⟩
  rintro ⟨iter, v1, out1⟩ kept
  dsimp only at kept
  unfold advance_loop4.body
  repeat (first
    | exact Ok.ok.mpr kept
    | -- the inner loop sends the groups the pull wants
      (refine Ok.bind (advance_loop4_loop0_moves _ _ _ _ _ _ _ _) ?_
       rintro ⟨v2, out2⟩ moved2
       exact Ok.ok.mpr fun g' in_g' => by
         obtain ⟨g1, in_g1, m1⟩ := moved2 g' in_g'
         obtain ⟨g0, in_g0, m0⟩ := kept g1 in_g1
         exact ⟨g0, in_g0, m0.trans m1⟩)
    | (refine Ok.bind (Ok.any _) ?_; intro _ _)
    | simp only [uncurry_eq]
    | split)

/-- **`advance` follows.**  The loop over the layers makes a layer `Committing` only when its groups
are done (`advance_loop2_commits_when_done`) and `Stored` never; the loop over the pulls touches
neither table; the loop over the groups sends a group `Todo` and keeps done what was done
(`advance_loop4_groups`, `advance_loop4_moves`). -/
theorem advance_grounded (c : Core) (now : Std.U64) (out : alloc.vec.Vec Action)
    (inv : PastFetchingMeansDone c) :
    Ok (advance c now out) (fun r => Grounded Nothing Nothing c r.1) := by
  unfold advance
  simp only [lift, bind_ok, alloc.vec.Vec.deref_mut, core.slice.Slice.iter_mut,
    core.slice.Slice.iter, uncurry_eq]
  refine Ok.bind (Ok.any _) ?_; intro working _
  refine Ok.bind (Ok.any _) ?_; intro committing _
  -- the loop over the layers
  refine Ok.bind (advance_loop2_commits_when_done c.layers.val _ _ _ _ _ _
    ⟨rfl, fun it' _ => ⟨[], by simp, by simp⟩⟩) ?_
  intro r0 layers_commit
  simp only [uncurry_eq]
  -- the loop over the pulls
  refine Ok.bind (Ok.any _) ?_; intro r1 _
  simp only [uncurry_eq]
  -- the loop over the groups
  refine Ok.bind ((advance_loop4_groups _ _ _ _ _ _ _ _).and
    (advance_loop4_moves _ _ _ _ _ _ _ _)) ?_
  rintro ⟨c2, v, out3⟩ ⟨groups_done, groups_moved⟩
  apply Ok.ok.mpr
  refine ⟨?_, ?_, ?_⟩
  · intro x in_x not_fetching
    obtain ⟨a, in_a, same_id, past, _⟩ := forall₂_mem_right layers_commit in_x
    have done : GroupsDone c.groups.val a.id := by
      rcases past not_fetching with was_past | done
      · exact inv a in_a was_past
      · exact done
    rw [same_id]
    exact groups_done _ done
  · intro g' in_g' done
    obtain ⟨g0, in_g0, moved⟩ := groups_moved g' in_g'
    exact ⟨g0, in_g0, moved.1.symm, Or.inl (moved.2.2.mpr done)⟩
  · intro x' in_x' stored
    obtain ⟨a, in_a, same_id, _, was_stored⟩ := forall₂_mem_right layers_commit in_x'
    exact ⟨a, in_a, same_id.symm, Or.inl (was_stored stored)⟩

end LazyCore
