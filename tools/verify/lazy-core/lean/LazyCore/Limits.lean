-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of `OneCommitForEachWorkingPull` and `TheFetchWindowIsKept`
-- (Spec.lean): `advance` asks for at most as many commits of layers as there are working pulls
-- beyond the layers already `Committing`, and sends groups to a pull only up to its window.
--
-- The places of the completers (`slot`) are counted the same way: `slots_held` counts them
-- (`slots_held_count`), `add` gives one only when the count is below `completers`
-- (`add_places`), and `leave` gives the freed place away only while it is (`leave_places`).
--
-- Why it is needed: these are the counts that bound what the lazy pull has going at once (the
-- layers in commit, the groups in flight of a pull); a guard written `<=` for `<` would let one
-- more through, and nothing else says it does not.
--
-- The argument follows the Rust, from the inside out.  `advance` counts the working pulls and the
-- layers `Committing` (`advance_loop0_count`, `advance_loop1_count`); the loop over the layers asks
-- for a commit only when `committing < working` and adds one to `committing` each time, so it asks
-- for at most `working - committing` (`advance_loop2_limit`); the other two loops ask for no commit
-- of a layer (`advance_limits`).  For the window, `in_flight` counts the groups of a pull that are
-- `Sent` (`in_flight_count`), and the loop over its groups sends one only when `sent < limit`
-- (`advance_loop4_loop0_window`): the count never goes above the greater of what it was and `limit`;
-- the loop over the pulls does this for each pull in turn, and a pull of another name does not
-- change the count of this one (`advance_loop4_window`).
--
-- Read before this file: Commits.lean, Verdict.lean, and the two statements in Spec.lean.
--
-- Notation: `Ok m P` is "if `m` returns, its result satisfies `P`"; `count P l` is how many elements
-- of `l` satisfy `P`; `l.set i x` is the list `l` with `x` at `i`.
import LazyCore.Commits
import LazyCore.Verdict
import LazyCore.Names

open Aeneas Aeneas.Std Result velarx_lazy_core

namespace LazyCore

theorem count_nil {α : Type} (P : α → Prop) : count P ([] : List α) = 0 := by simp [count]

open Classical in
theorem count_cons {α : Type} (P : α → Prop) (a : α) (l : List α) :
    count P (a :: l) = count P l + if P a then 1 else 0 := by
  unfold count
  simp only [List.filter_cons]
  by_cases h : P a <;> simp [h]

/-- `x + 1` returns `x.val + 1` when it returns. -/
theorem usize_add_one (x : Std.Usize) : Ok (x + 1#usize) (fun z => z.val = x.val + 1) := by
  show Ok (UScalar.add x 1#usize) _
  unfold UScalar.add UScalar.tryMk UScalar.tryMkOpt
  by_cases h : UScalar.check_bounds UScalarTy.Usize (x.val + (1#usize).val)
  · simp only [h, ↓reduceDIte, Result.ofOption]
    apply Ok.ok.mpr
    simp
  · simp only [h, ↓reduceDIte, Result.ofOption]
    exact Ok.fail

/-- `x + 1` returns `x.val + 1` when it returns. -/
theorem u32_add_one (x : Std.U32) : Ok (x + 1#u32) (fun z => z.val = x.val + 1) := by
  show Ok (UScalar.add x 1#u32) _
  unfold UScalar.add UScalar.tryMk UScalar.tryMkOpt
  by_cases h : UScalar.check_bounds UScalarTy.U32 (x.val + (1#u32).val)
  · simp only [h, ↓reduceDIte, Result.ofOption]
    apply Ok.ok.mpr
    simp
  · simp only [h, ↓reduceDIte, Result.ofOption]
    exact Ok.fail


/-- `LayerState::eq` with `Committing` says yes exactly when the state is `Committing`. -/
theorem layer_eq_committing (s : LayerState) :
    Ok (LayerState.Insts.CoreCmpPartialEqLayerState.eq s LayerState.Committing)
      (fun b => b = true ↔ s = LayerState.Committing) := by
  unfold LayerState.Insts.CoreCmpPartialEqLayerState.eq
  cases s <;> simp [LayerState.read_discriminant] <;> exact Ok.ok.mpr (by simp)

theorem advance_loop0_count (iter : core.slice.iter.Iter Pull) (working : Std.Usize) :
    Ok (advance_loop0 iter working) (fun r =>
      r.val = working.val + count (fun p => p.phase = Phase.Running Step.Working)
        (iter.slice.val.drop iter.i)) := by
  unfold advance_loop0
  refine Ok.loop (I := fun x : core.slice.iter.Iter Pull × Std.Usize =>
    x.1.slice = iter.slice ∧ x.2.val + count (fun p => p.phase = Phase.Running Step.Working)
      (x.1.slice.val.drop x.1.i) = working.val + count (fun p => p.phase = Phase.Running Step.Working)
        (iter.slice.val.drop iter.i)) ?_ ⟨rfl, rfl⟩
  rintro ⟨it, w⟩ ⟨same, eqn⟩
  dsimp only at same eqn
  unfold advance_loop0.body core.slice.iter.IteratorSliceIter.next
  dsimp only
  by_cases more : it.i < it.slice.len
  · have more' : it.i < it.slice.val.length := by simpa using more
    simp only [more, ↓reduceDIte, bind_ok]
    generalize hp : it.slice[it.i] = p
    have current : it.slice.val[it.i] = p := hp
    have rest : it.slice.val.drop it.i = p :: it.slice.val.drop (it.i + 1) := by
      rw [List.drop_eq_getElem_cons more', current]
    rw [rest, count_cons] at eqn
    refine Ok.bind (working_iff p) ?_; intro b hb
    by_cases isw : p.phase = Phase.Running Step.Working
    · have : b = true := hb.mpr isw
      simp only [this, ↓reduceIte]
      refine Ok.bind (usize_add_one w) ?_; intro w1 hw1
      refine Ok.ok.mpr ⟨same, ?_⟩
      show w1.val + count _ (it.slice.val.drop (it.i + 1)) = _
      simp only [isw, ↓reduceIte] at eqn
      omega
    · have : b = false := by simpa [isw] using hb
      simp only [this, Bool.false_eq_true, ↓reduceIte]
      refine Ok.ok.mpr ⟨same, ?_⟩
      show w.val + count _ (it.slice.val.drop (it.i + 1)) = _
      simp only [isw, ↓reduceIte] at eqn
      omega
  · simp only [more, ↓reduceDIte, bind_ok]
    refine Ok.ok.mpr ?_
    have : it.slice.val.length ≤ it.i := by simpa using more
    rw [List.drop_of_length_le this, count_nil] at eqn
    omega

theorem advance_loop1_count (iter : core.slice.iter.Iter Layer) (committing : Std.Usize) :
    Ok (advance_loop1 iter committing) (fun r =>
      r.val = committing.val + count (fun l => l.state = LayerState.Committing)
        (iter.slice.val.drop iter.i)) := by
  unfold advance_loop1
  refine Ok.loop (I := fun x : core.slice.iter.Iter Layer × Std.Usize =>
    x.1.slice = iter.slice ∧ x.2.val + count (fun l => l.state = LayerState.Committing)
      (x.1.slice.val.drop x.1.i) = committing.val + count (fun l => l.state = LayerState.Committing)
        (iter.slice.val.drop iter.i)) ?_ ⟨rfl, rfl⟩
  rintro ⟨it, w⟩ ⟨same, eqn⟩
  dsimp only at same eqn
  unfold advance_loop1.body core.slice.iter.IteratorSliceIter.next
  dsimp only
  by_cases more : it.i < it.slice.len
  · have more' : it.i < it.slice.val.length := by simpa using more
    simp only [more, ↓reduceDIte, bind_ok]
    generalize hp : it.slice[it.i] = l
    have current : it.slice.val[it.i] = l := hp
    have rest : it.slice.val.drop it.i = l :: it.slice.val.drop (it.i + 1) := by
      rw [List.drop_eq_getElem_cons more', current]
    rw [rest, count_cons] at eqn
    refine Ok.bind (layer_eq_committing l.state) ?_; intro b hb
    by_cases isc : l.state = LayerState.Committing
    · have : b = true := hb.mpr isc
      simp only [this, ↓reduceIte]
      refine Ok.bind (usize_add_one w) ?_; intro w1 hw1
      refine Ok.ok.mpr ⟨same, ?_⟩
      show w1.val + count _ (it.slice.val.drop (it.i + 1)) = _
      simp only [isc, ↓reduceIte] at eqn
      omega
    · have : b = false := by simpa [isc] using hb
      simp only [this, Bool.false_eq_true, ↓reduceIte]
      refine Ok.ok.mpr ⟨same, ?_⟩
      show w.val + count _ (it.slice.val.drop (it.i + 1)) = _
      simp only [isc, ↓reduceIte] at eqn
      omega
  · simp only [more, ↓reduceDIte, bind_ok]
    refine Ok.ok.mpr ?_
    have : it.slice.val.length ≤ it.i := by simpa using more
    rw [List.drop_of_length_le this, count_nil] at eqn
    omega

open Classical in
theorem count_append {α : Type} (P : α → Prop) (l l' : List α) :
    count P (l ++ l') = count P l + count P l' := by
  unfold count
  simp [List.filter_append]

open Classical in
theorem count_zero {α : Type} {P : α → Prop} {l : List α} (h : ∀ a ∈ l, ¬ P a) : count P l = 0 := by
  unfold count
  rw [List.length_eq_zero_iff, List.filter_eq_nil_iff]
  intro a ha
  simpa using h a ha


theorem advance_loop2_limit (iter : core.slice.iter.IterMut Layer)
    (back : core.slice.iter.IterMut Layer → core.slice.iter.IterMut Layer)
    (out : alloc.vec.Vec Action) (working committing : Std.Usize) (groups : alloc.vec.Vec Group) :
    Ok (advance_loop2 iter back out working committing groups) (fun r =>
      ∃ t, r.1.val = out.val ++ t ∧ count IsCommitLayer t ≤ working.val - committing.val) := by
  unfold advance_loop2
  refine Ok.loop (I := fun x : core.slice.iter.IterMut Layer × _ × alloc.vec.Vec Action × Std.Usize =>
    ∃ t, x.2.2.1.val = out.val ++ t ∧ x.2.2.2.val = committing.val + count IsCommitLayer t ∧
      (0 < count IsCommitLayer t → x.2.2.2.val ≤ working.val)) ?_
    ⟨[], by simp, by simp [count_nil], by simp [count_nil]⟩
  rintro ⟨it, bk, out1, committing1⟩ ⟨t, grown, cnt, within⟩
  dsimp only at grown cnt within
  unfold advance_loop2.body core.slice.iter.IteratorIterMut.next
  dsimp only
  by_cases more : it.i < it.slice.len
  · simp only [more, ↓reduceDIte, bind_ok]
    generalize hg : it.slice[it.i] = x
    refine Ok.bind (layer_ne_fetching x.state) ?_; intro b is_b
    split
    · exact Ok.ok.mpr ⟨t, grown, cnt, within⟩
    · refine Ok.bind (waits_for_groups_no _ _) ?_; intro b1 is_b1
      split
      · exact Ok.ok.mpr ⟨t, grown, cnt, within⟩
      · split
        · rename_i lt
          refine Ok.bind (usize_add_one committing1) ?_; intro committing2 hc2
          refine Ok.bind (push_appends _ _) ?_; intro out2 pushed
          refine Ok.ok.mpr ⟨t ++ [Action.CommitLayer x.id], by simp [pushed, grown], ?_, ?_⟩
          · rw [count_append, hc2, cnt]
            have : count IsCommitLayer [Action.CommitLayer x.id] = 1 := by
              simp [count, IsCommitLayer]
            omega
          · intro _
            rw [hc2]
            scalar_tac
        · exact Ok.ok.mpr ⟨t, grown, cnt, within⟩
  · simp only [more, ↓reduceDIte, bind_ok]
    refine Ok.ok.mpr ⟨t, grown, ?_⟩
    by_cases z : count IsCommitLayer t = 0
    · omega
    · have := within (by omega)
      omega

/-- Of what `advance` pushes, the commits of layers are at most as many as the working pulls the core
holds beyond the layers it holds `Committing`. -/
theorem advance_limits (c : Core) (now : Std.U64) (out : alloc.vec.Vec Action) :
    Ok (advance c now out) (fun r =>
      count IsCommitLayer (r.2.val.drop out.val.length) ≤
        count (fun p => p.phase = Phase.Running Step.Working) c.pulls.val -
        count (fun l => l.state = LayerState.Committing) c.layers.val) := by
  unfold advance
  simp only [lift, bind_ok, alloc.vec.Vec.deref_mut, core.slice.Slice.iter_mut,
    core.slice.Slice.iter, uncurry_eq]
  refine Ok.bind (advance_loop0_count _ _) ?_; intro working hw
  refine Ok.bind (advance_loop1_count _ _) ?_; intro committing hc
  refine Ok.bind (advance_loop2_limit _ _ _ _ _ _) ?_
  rintro ⟨out1, im, back⟩ ⟨t0, pushed0, limit0⟩
  simp only [uncurry_eq]
  refine Ok.bind ((advance_loop3_kinds _ _ _ _).appends) ?_
  rintro ⟨out2, im1, back1⟩ kinds1
  simp only [uncurry_eq]
  refine Ok.bind ((advance_loop4_kinds _ _ _ _ _ _ _ _).appends) ?_
  rintro ⟨c2, v, out3⟩ kinds2
  obtain ⟨t1, pushed1, in_t1⟩ := kinds1.appended
  obtain ⟨t2, pushed2, in_t2⟩ := kinds2.appended
  refine Ok.ok.mpr ?_
  have drop_is : out3.val.drop out.val.length = t0 ++ t1 ++ t2 := by
    rw [pushed2, pushed1, pushed0]; simp
  have none1 : count IsCommitLayer t1 = 0 := count_zero (fun a ha => by
    rintro ⟨l, rfl⟩
    have := in_t1 _ ha
    simp [OfKinds, kindOf] at this)
  have none2 : count IsCommitLayer t2 = 0 := count_zero (fun a ha => by
    rintro ⟨l, rfl⟩
    have := in_t2 _ ha
    simp [OfKinds, kindOf] at this)
  show count IsCommitLayer (out3.val.drop out.val.length) ≤ _
  rw [drop_is, count_append, count_append, none1, none2]
  have hw' : working.val = count (fun p => p.phase = Phase.Running Step.Working) c.pulls.val := by
    simpa [alloc.vec.Vec.deref] using hw
  have hc' : committing.val = count (fun l => l.state = LayerState.Committing) c.layers.val := by
    simpa [alloc.vec.Vec.deref] using hc
  omega

/-- `GroupState::eq` with `Sent p` says yes exactly when the state is `Sent p`. -/
theorem group_eq_sent (s : GroupState) (p : Std.U32) :
    Ok (GroupState.Insts.CoreCmpPartialEqGroupState.eq s (GroupState.Sent p))
      (fun b => b = true ↔ s = GroupState.Sent p) := by
  unfold GroupState.Insts.CoreCmpPartialEqGroupState.eq
  cases s with
  | Todo => simp [GroupState.read_discriminant]; exact Ok.ok.mpr rfl
  | Done => simp [GroupState.read_discriminant]; exact Ok.ok.mpr rfl
  | Sent q =>
    simp only [GroupState.read_discriminant, lift, core.cmp.impls.PartialEqU32.eq, ↓reduceIte]
    apply Ok.ok.mpr
    simp [UScalar.eq_equiv]

/-- `saturating_add` of two counts is their sum, or the greatest count there is. -/
theorem saturating_add_u32 (x y : Std.U32) :
    (core.num.U32.saturating_add x y).val = min (x.val + y.val) Std.U32.max := by
  unfold core.num.U32.saturating_add UScalar.saturating_add
  simp only [UScalar.val, BitVec.toNat_ofNat]
  rw [Nat.mod_eq_of_lt (by scalar_tac), Nat.min_comm]
  congr 1
  scalar_tac

open Classical in
/-- Putting `x` where the list has `y` changes the count by what `x` and `y` are worth. -/
theorem count_set {α : Type} (P : α → Prop) (l : List α) (i : Nat) (h : i < l.length) (x : α) :
    count P (l.set i x) + (if P l[i] then 1 else 0) = count P l + (if P x then 1 else 0) := by
  induction l generalizing i with
  | nil => simp at h
  | cons a t ih =>
    cases i with
    | zero => simp [count_cons]; omega
    | succ j =>
      have := ih j (by simpa using h)
      simp only [List.set_cons_succ, count_cons, List.getElem_cons_succ]
      omega

theorem advance_loop4_loop0_window (iter : core.ops.range.Range Std.Usize)
    (pulls : alloc.vec.Vec Pull) (v : alloc.vec.Vec Group) (out : alloc.vec.Vec Action)
    (p : Std.Usize) (limit id sent : Std.U32)
    (start : sent.val = min (count (fun g => g.state = GroupState.Sent id) v.val) Std.U32.max) :
    Ok (advance_loop4_loop0 iter pulls v out p limit id sent) (fun r =>
      count (fun g => g.state = GroupState.Sent id) r.1.val ≤
        max (count (fun g => g.state = GroupState.Sent id) v.val) limit.val ∧
      ∀ other, other ≠ id → count (fun g => g.state = GroupState.Sent other) r.1.val =
        count (fun g => g.state = GroupState.Sent other) v.val) := by
  have hlimit : limit.val ≤ Std.U32.max := by scalar_tac
  unfold advance_loop4_loop0
  refine Ok.loop (I := fun x : core.ops.range.Range Std.Usize × alloc.vec.Vec Group ×
      alloc.vec.Vec Action × Std.U32 =>
    count (fun g => g.state = GroupState.Sent id) x.2.1.val ≤
      max (count (fun g => g.state = GroupState.Sent id) v.val) limit.val ∧
    (x.2.2.2.val < limit.val → count (fun g => g.state = GroupState.Sent id) x.2.1.val ≤ x.2.2.2.val) ∧
    (∀ other, other ≠ id → count (fun g => g.state = GroupState.Sent other) x.2.1.val =
        count (fun g => g.state = GroupState.Sent other) v.val) ∧
    x.2.1.val.length = v.val.length) ?_
    ⟨le_max_left _ _, fun lt => by dsimp only at lt ⊢; rw [start] at lt ⊢; omega, fun _ _ => rfl, rfl⟩
  rintro ⟨iter, v1, out1, sent1⟩ ⟨bound, tight, others, same_len⟩
  dsimp only at bound tight others same_len
  unfold advance_loop4_loop0.body
  refine Ok.bind (Ok.any _) ?_; rintro ⟨o, iter1⟩ _
  cases o with
  | none => exact Ok.ok.mpr ⟨bound, others⟩
  | some g =>
    dsimp only
    split
    · rename_i lt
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
          refine Ok.bind (u32_add_one sent1) ?_; intro sent2 hs2
          refine Ok.ok.mpr ?_
          have is_todo' : (v1.val[g.val]).state = GroupState.Todo := by
            have := is_todo.mp ‹todo = true›
            rw [← this, is_g1]
          have lt' : sent1.val < limit.val := lt
          have cset := count_set (fun x : Group => x.state = GroupState.Sent id) v1.val g.val in_range
            { v1.val[g.val] with state := GroupState.Sent id }
          have ctodo : ¬ (v1.val[g.val]).state = GroupState.Sent id := by rw [is_todo']; simp
          simp only [set_val, ctodo, ↓reduceIte] at cset ⊢
          refine ⟨?_, fun _ => ?_, fun other ne => ?_, by simpa using same_len⟩
          · have := tight lt'
            omega
          · have := tight lt'
            omega
          · have cs := count_set (fun x : Group => x.state = GroupState.Sent other) v1.val g.val in_range
              { v1.val[g.val] with state := GroupState.Sent id }
            have c1 : ¬ (v1.val[g.val]).state = GroupState.Sent other := by rw [is_todo']; simp
            have c2 : ¬ (GroupState.Sent id = GroupState.Sent other) := fun h => ne (by cases h; rfl) |>.elim
            simp only [c1, c2, ↓reduceIte] at cs
            have := others other ne
            omega
        · exact Ok.ok.mpr ⟨bound, tight, others, same_len⟩
      · exact Ok.ok.mpr ⟨bound, tight, others, same_len⟩
    · exact Ok.ok.mpr ⟨bound, tight, others, same_len⟩

theorem in_flight_loop_count (iter : core.slice.iter.Iter Group) (pull : Std.U32) (sent : Std.U32) :
    Ok (in_flight_loop iter pull sent) (fun r =>
      r.val = min (sent.val + count (fun g => g.state = GroupState.Sent pull)
        (iter.slice.val.drop iter.i)) Std.U32.max) := by
  unfold in_flight_loop
  refine Ok.loop (I := fun x : core.slice.iter.Iter Group × Std.U32 =>
    x.1.slice = iter.slice ∧ min (x.2.val + count (fun g => g.state = GroupState.Sent pull)
      (x.1.slice.val.drop x.1.i)) Std.U32.max = min (sent.val + count (fun g => g.state = GroupState.Sent pull)
        (iter.slice.val.drop iter.i)) Std.U32.max) ?_ ⟨rfl, rfl⟩
  rintro ⟨it, w⟩ ⟨same, eqn⟩
  dsimp only at same eqn
  unfold in_flight_loop.body core.slice.iter.IteratorSliceIter.next
  dsimp only
  by_cases more : it.i < it.slice.len
  · have more' : it.i < it.slice.val.length := by simpa using more
    simp only [more, ↓reduceDIte, bind_ok]
    generalize hp : it.slice[it.i] = g
    have current : it.slice.val[it.i] = g := hp
    have rest : it.slice.val.drop it.i = g :: it.slice.val.drop (it.i + 1) := by
      rw [List.drop_eq_getElem_cons more', current]
    rw [rest, count_cons] at eqn
    refine Ok.bind (group_eq_sent g.state pull) ?_; intro b hb
    by_cases iss : g.state = GroupState.Sent pull
    · have : b = true := hb.mpr iss
      simp only [this, ↓reduceIte, lift, bind_ok]
      refine Ok.ok.mpr ⟨same, ?_⟩
      show min ((core.num.U32.saturating_add w 1#u32).val + count _ (it.slice.val.drop (it.i + 1))) _ = _
      rw [saturating_add_u32]
      simp only [iss, ↓reduceIte] at eqn
      have : (1#u32).val = 1 := rfl
      omega
    · have : b = false := by simpa [iss] using hb
      simp only [this, Bool.false_eq_true, ↓reduceIte]
      refine Ok.ok.mpr ⟨same, ?_⟩
      show min (w.val + count _ (it.slice.val.drop (it.i + 1))) _ = _
      simp only [iss, ↓reduceIte] at eqn
      omega
  · simp only [more, ↓reduceDIte, bind_ok]
    refine Ok.ok.mpr ?_
    have : it.slice.val.length ≤ it.i := by simpa using more
    rw [List.drop_of_length_le this, count_nil] at eqn
    have : w.val ≤ Std.U32.max := by scalar_tac
    omega

theorem in_flight_count (c : Core) (pull : Std.U32) :
    Ok (in_flight c pull) (fun r =>
      r.val = min (count (fun g => g.state = GroupState.Sent pull) c.groups.val) Std.U32.max) := by
  unfold in_flight
  simp only [core.slice.Slice.iter, bind_ok]
  refine (in_flight_loop_count _ _ _).mono ?_
  intro r hr
  simpa [alloc.vec.Vec.deref] using hr


theorem limit_is (c : Cfg) (pull : Pull) :
    Ok (if pull.boosted = true then ok c.boosted_fetches else ok c.fetches)
      (fun l => l.val = window c pull) := by
  unfold window
  by_cases h : pull.boosted = true <;> simp [h] <;> exact Ok.ok.mpr rfl

theorem advance_loop4_window (iter : core.ops.range.Range Std.Usize) (c : Cfg)
    (pulls : alloc.vec.Vec Pull) (v : alloc.vec.Vec Layer) (groups : alloc.vec.Vec Group)
    (starts : alloc.vec.Vec ContainerStart) (now : Std.U64) (out : alloc.vec.Vec Action)
    (q : Pull) (in_pulls : q ∈ pulls.val) (names : (pulls.val.map (·.id)).Nodup) :
    Ok (advance_loop4 iter c pulls v groups starts now out) (fun r => r.1 = c ∧
      count (fun g => g.state = GroupState.Sent q.id) r.2.1.val ≤
        max (count (fun g => g.state = GroupState.Sent q.id) groups.val) (window c q)) := by
  unfold advance_loop4
  refine Ok.loop (I := fun x : core.ops.range.Range Std.Usize × alloc.vec.Vec Group ×
      alloc.vec.Vec Action =>
    count (fun g => g.state = GroupState.Sent q.id) x.2.1.val ≤
      max (count (fun g => g.state = GroupState.Sent q.id) groups.val) (window c q)) ?_
    (le_max_left _ _)
  rintro ⟨iter, v2, out1⟩ bound
  dsimp only at bound
  unfold advance_loop4.body
  refine Ok.bind (Ok.any _) ?_; rintro ⟨o, iter1⟩ _
  cases o with
  | none => exact Ok.ok.mpr ⟨rfl, bound⟩
  | some p =>
    dsimp only
    refine Ok.bind (index_result _ _) ?_; rintro pull ⟨in_range, is_pull⟩
    refine Ok.bind (working_iff pull) ?_; intro b hb
    split
    · refine Ok.bind (Ok.any _) ?_; intro b1 _
      split
      · exact Ok.ok.mpr bound
      · refine Ok.bind (limit_is c pull) ?_; intro limit hlimit
        refine Ok.bind (in_flight_count _ _) ?_; intro sent hsent
        refine Ok.bind (advance_loop4_loop0_window _ pulls v2 out1 p limit pull.id sent
          (by simpa using hsent)) ?_
        rintro ⟨v3, out2⟩ ⟨cnt, others⟩
        refine Ok.ok.mpr ?_
        dsimp only
        by_cases same : pull.id = q.id
        · have pq : pull = q := by
            have mem : pull ∈ pulls.val := by rw [is_pull]; exact List.getElem_mem _
            exact List.inj_on_of_nodup_map names mem in_pulls same
          subst pq
          rw [hlimit] at cnt
          exact le_trans cnt (max_le bound (le_max_right _ _))
        · rw [others q.id (Ne.symm same)]
          exact bound
    · exact Ok.ok.mpr bound

/-- What `advance` leaves in flight for a pull of the core it leaves: at most what was in flight before, or
its window, whichever is more. -/
theorem advance_window (c : Core) (now : Std.U64) (out : alloc.vec.Vec Action) (q : Pull) :
    Ok (advance c now out) (fun r => q ∈ r.1.pulls.val → (r.1.pulls.val.map (·.id)).Nodup →
      count (fun g => g.state = GroupState.Sent q.id) r.1.groups.val ≤
        max (count (fun g => g.state = GroupState.Sent q.id) c.groups.val) (window r.1.cfg q)) := by
  unfold advance
  simp only [lift, bind_ok, alloc.vec.Vec.deref_mut, core.slice.Slice.iter_mut,
    core.slice.Slice.iter, uncurry_eq]
  refine Ok.bind (Ok.any _) ?_; intro working _
  refine Ok.bind (Ok.any _) ?_; intro committing _
  refine Ok.bind (Ok.any _) ?_; rintro ⟨out1, im, back⟩ _
  simp only [uncurry_eq]
  refine Ok.bind (Ok.any _) ?_; rintro ⟨out2, im1, back1⟩ _
  simp only [uncurry_eq]
  by_cases hq : q ∈ ({ slice := (back1 im1).slice } : alloc.vec.Vec Pull).val ∧
      (List.map (fun x => x.id) ({ slice := (back1 im1).slice } : alloc.vec.Vec Pull).val).Nodup
  · refine Ok.bind (advance_loop4_window _ _ _ _ _ _ _ _ q hq.1 hq.2) ?_
    rintro ⟨c1, v, out3⟩ ⟨hc1, cnt⟩
    refine Ok.ok.mpr ?_
    dsimp only at hc1 cnt ⊢
    subst hc1
    exact fun _ _ => cnt
  · refine Ok.bind (Ok.any _) ?_
    rintro ⟨c1, v, out3⟩ _
    refine Ok.ok.mpr ?_
    intro h1 h2
    exact absurd ⟨h1, h2⟩ hq

theorem slots_held_loop_count (iter : core.slice.iter.Iter Pull) (held : Std.U32) :
    Ok (slots_held_loop iter held) (fun r =>
      r.val = min (held.val + count (fun p => p.slot = true) (iter.slice.val.drop iter.i))
        Std.U32.max) := by
  unfold slots_held_loop
  refine Ok.loop (I := fun x : core.slice.iter.Iter Pull × Std.U32 =>
    x.1.slice = iter.slice ∧ min (x.2.val + count (fun p => p.slot = true)
      (x.1.slice.val.drop x.1.i)) Std.U32.max = min (held.val + count (fun p => p.slot = true)
        (iter.slice.val.drop iter.i)) Std.U32.max) ?_ ⟨rfl, rfl⟩
  rintro ⟨it, w⟩ ⟨same, eqn⟩
  dsimp only at same eqn
  unfold slots_held_loop.body core.slice.iter.IteratorSliceIter.next
  dsimp only
  by_cases more : it.i < it.slice.len
  · have more' : it.i < it.slice.val.length := by simpa using more
    simp only [more, ↓reduceDIte, bind_ok]
    generalize hp : it.slice[it.i] = p
    have current : it.slice.val[it.i] = p := hp
    have rest : it.slice.val.drop it.i = p :: it.slice.val.drop (it.i + 1) := by
      rw [List.drop_eq_getElem_cons more', current]
    rw [rest, count_cons] at eqn
    show Ok (if p.slot = true then _ else _) _
    by_cases hs : p.slot = true
    · simp only [hs, ↓reduceIte, lift, bind_ok]
      refine Ok.ok.mpr ⟨same, ?_⟩
      show min ((core.num.U32.saturating_add w 1#u32).val + count _ (it.slice.val.drop (it.i + 1))) _ = _
      rw [saturating_add_u32]
      simp only [hs, ↓reduceIte] at eqn
      have : (1#u32).val = 1 := rfl
      omega
    · simp only [hs, Bool.false_eq_true, ↓reduceIte]
      refine Ok.ok.mpr ⟨same, ?_⟩
      show min (w.val + count _ (it.slice.val.drop (it.i + 1))) _ = _
      have hs' : p.slot = false := by simpa using hs
      simp only [hs', Bool.false_eq_true, ↓reduceIte] at eqn
      omega
  · simp only [more, ↓reduceDIte, bind_ok]
    refine Ok.ok.mpr ?_
    have : it.slice.val.length ≤ it.i := by simpa using more
    rw [List.drop_of_length_le this, count_nil] at eqn
    have : w.val ≤ Std.U32.max := by scalar_tac
    omega

theorem slots_held_count (c : Core) :
    Ok (slots_held c) (fun r =>
      r.val = min (count (fun p => p.slot = true) c.pulls.val) Std.U32.max) := by
  unfold slots_held
  simp only [core.slice.Slice.iter, bind_ok]
  refine (slots_held_loop_count _ _).mono ?_
  intro r hr
  simpa [alloc.vec.Vec.deref] using hr

/-- A list with an element put at `i` that is as `P` as the one it replaces has the same count. -/
theorem count_set_same {α : Type} (P : α → Prop) (l : List α) (i : Nat) (h : i < l.length) (x : α)
    (same : P l[i] ↔ P x) : count P (l.set i x) = count P l := by
  have := count_set P l i h x
  classical
  by_cases hp : P x
  · have : P l[i] := same.mpr hp
    simp [*] at *
    omega
  · have : ¬ P l[i] := fun h' => hp (same.mp h')
    simp [*] at *
    omega

/-- A list with one element erased has no more of what `P` says than the list. -/
theorem count_eraseIdx_le {α : Type} (P : α → Prop) (l : List α) (i : Nat) :
    count P (l.eraseIdx i) ≤ count P l := by
  induction l generalizing i with
  | nil => simp [count_nil]
  | cons a t ih =>
    cases i with
    | zero => simp [count_cons]
    | succ j =>
      simp only [List.eraseIdx_cons_succ, count_cons]
      have := ih j
      omega

/-- `begin_try` keeps the number of places the pulls hold, and the settings. -/
theorem begin_try_keeps_places (c : Core) (at_ : Std.Usize) (out : alloc.vec.Vec Action) :
    Ok (begin_try c at_ out) (fun r => r.1.cfg = c.cfg ∧
      count (fun p => p.slot = true) r.1.pulls.val = count (fun p => p.slot = true) c.pulls.val) := by
  refine (begin_try_prepares c at_ out).mono ?_
  rintro r ⟨same_cfg, _, _, in_range, _, pulls⟩
  refine ⟨same_cfg, ?_⟩
  rw [pulls]
  exact count_set_same _ _ _ in_range _ Iff.rfl

theorem leave_loop_places (iter : core.ops.range.Range Std.Usize) (c : Core)
    (out : alloc.vec.Vec Action)
    (within : count (fun p => p.slot = true) c.pulls.val ≤ c.cfg.completers.val) :
    Ok (leave_loop iter c out) (fun r =>
      count (fun p => p.slot = true) r.1.pulls.val ≤ c.cfg.completers.val) := by
  unfold leave_loop
  refine Ok.loop (I := fun x : core.ops.range.Range Std.Usize × Core × alloc.vec.Vec Action =>
    x.2.1.cfg = c.cfg ∧ count (fun p => p.slot = true) x.2.1.pulls.val ≤ c.cfg.completers.val) ?_
    ⟨rfl, within⟩
  rintro ⟨iter, c1, out1⟩ ⟨same_cfg, within1⟩
  dsimp only at same_cfg within1
  unfold leave_loop.body
  refine Ok.bind (Ok.any _) ?_; rintro ⟨o, iter1⟩ _
  cases o with
  | none => exact Ok.ok.mpr within1
  | some at_ =>
    dsimp only
    refine Ok.bind (slots_held_count c1) ?_; intro held hheld
    split
    · exact Ok.ok.mpr within1
    · rename_i lt
      have hcom : c.cfg.completers.val ≤ Std.U32.max := by scalar_tac
      have lt' : held.val < c1.cfg.completers.val := by scalar_tac
      have below : count (fun p => p.slot = true) c1.pulls.val < c.cfg.completers.val := by
        rw [same_cfg] at lt'
        omega
      refine Ok.bind (index_result _ _) ?_; rintro p ⟨in_range, is_p⟩
      refine Ok.bind (Ok.any _) ?_; intro b _
      split
      · refine Ok.bind (index_mut_result _ _) ?_; rintro _ ⟨in_range', rfl⟩
        simp only [uncurry_eq]
        refine Ok.bind (begin_try_keeps_places _ _ _) ?_; rintro ⟨c2, out2⟩ ⟨cfg2, cnt2⟩
        refine Ok.ok.mpr ⟨by simpa using cfg2.trans same_cfg, ?_⟩
        dsimp only at cnt2 ⊢
        rw [cnt2]
        have cs := count_set (fun p : Pull => p.slot = true) c1.pulls.val at_.val in_range
          { c1.pulls.val[at_.val] with slot := true }
        simp only [alloc.vec.Vec.set, set_val] at cnt2 ⊢
        simp at cs ⊢
        by_cases hh : (c1.pulls.val[at_.val]).slot = true <;> simp only [hh, ↓reduceIte] at cs <;> omega
      · exact Ok.ok.mpr ⟨same_cfg, within1⟩

theorem leave_places (c : Core) (at_ : Std.Usize) (out : alloc.vec.Vec Action)
    (within : count (fun p => p.slot = true) c.pulls.val ≤ c.cfg.completers.val) :
    Ok (leave c at_ out) (fun r =>
      count (fun p => p.slot = true) r.1.pulls.val ≤ c.cfg.completers.val) := by
  unfold leave
  refine Ok.bind (let_go_changes_layers c at_ out) ?_
  rintro ⟨c1, out1⟩ ⟨_, cfg1, in_range, ls, pulls1⟩
  dsimp only at cfg1 pulls1
  simp only [uncurry_eq]
  have in_range1 : at_.val < c1.pulls.val.length := by
    rw [pulls1]; simpa [alloc.vec.Vec.set] using in_range
  have same_count : count (fun p => p.slot = true) c1.pulls.val =
      count (fun p => p.slot = true) c.pulls.val := by
    rw [pulls1]
    simp only [alloc.vec.Vec.set]
    have h := count_set_same (fun p : Pull => p.slot = true) _ _ in_range
      { c.pulls.val[at_.val] with layers := ls } Iff.rfl
    simpa using h
  obtain ⟨rest, removed, rest_is⟩ := remove_returns_and_erases c1.pulls at_ in_range1
  rw [removed]
  simp only [bind_ok, uncurry_eq]
  refine Ok.bind (push_appends _ _) ?_; intro out2 _
  have rest_le : count (fun p => p.slot = true) rest.val ≤ c.cfg.completers.val := by
    rw [rest_is]
    exact le_trans (count_eraseIdx_le _ _ _) (by omega)
  refine (leave_loop_places _ { c1 with pulls := rest } out2 (by simpa [cfg1] using rest_le)).mono ?_
  intro r hr
  simpa [cfg1] using hr

/-- What `add` does after it has pushed the new pull and began its try: nothing that changes the number
of places the pulls hold. -/
theorem add_begin_places (c : Core) (out : alloc.vec.Vec Action) (v : alloc.vec.Vec Pull)
    (within : count (fun p => p.slot = true) v.val ≤ c.cfg.completers.val) :
    Ok (do
      let i2 ← v.len - 1#usize
      begin_try { cfg := c.cfg, pulls := v, layers := c.layers, groups := c.groups, starts := c.starts } i2 out)
      (fun r => count (fun p => p.slot = true) r.1.pulls.val ≤ c.cfg.completers.val) := by
  refine Ok.bind (Ok.any _) ?_; intro i2 _
  refine (begin_try_keeps_places _ _ _).mono ?_
  rintro r ⟨_, cnt⟩
  rw [cnt]; exact within

open Classical in
theorem count_single_le {α : Type} (P : α → Prop) (x : α) : count P [x] ≤ 1 := by
  simp only [count, List.filter_cons, List.filter_nil]
  split <;> simp

theorem count_single_zero {α : Type} (P : α → Prop) (x : α) (h : ¬ P x) : count P [x] = 0 := by
  classical
  simp [count, h]

theorem add_places (c : Core) (pull : Std.U32) (containers : Bool) (out : alloc.vec.Vec Action)
    (within : count (fun p => p.slot = true) c.pulls.val ≤ c.cfg.completers.val) :
    Ok (add c pull containers out) (fun r =>
      count (fun p => p.slot = true) r.1.pulls.val ≤ c.cfg.completers.val) := by
  unfold add
  refine Ok.bind (Ok.any _) ?_; intro o _
  dsimp only
  split
  · exact Ok.ok.mpr within
  · refine Ok.bind (slots_held_count c) ?_; intro held hheld
    have hcom : c.cfg.completers.val ≤ Std.U32.max := by scalar_tac
    by_cases lt : held < c.cfg.completers
    · simp only [lt, ↓reduceIte]
      have below : count (fun p => p.slot = true) c.pulls.val < c.cfg.completers.val := by
        have : held.val < c.cfg.completers.val := lt
        omega
      refine Ok.bind (push_appends _ _) ?_; intro v hv
      refine add_begin_places c out v ?_
      rw [hv, count_append]
      refine le_trans (Nat.add_le_add_left (count_single_le _ _) _) ?_
      omega
    · simp only [lt, ↓reduceIte]
      refine Ok.bind (push_appends _ _) ?_; intro v hv
      have within' : count (fun p => p.slot = true) v.val ≤ c.cfg.completers.val := by
        rw [hv, count_append, count_single_zero _ _ (by simp)]
        omega
      split
      · exact add_begin_places c out v within'
      · refine Ok.bind (push_appends _ _) ?_; intro out1 _
        exact Ok.ok.mpr within'

/-- Proof of `OneCommitForEachWorkingPull`. -/
theorem one_commit_for_each_working_pull : OneCommitForEachWorkingPull :=
  fun c now out _ _ returns => (advance_limits c now out).eq returns

/-- Proof of `TheFetchWindowIsKept`. -/
theorem the_fetch_window_is_kept : TheFetchWindowIsKept := by
  intro c now out c' out' q distinct_c returns in_c'
  obtain ⟨window_kept, distinct_c'⟩ :=
    ((advance_window c now out q).and (advance_distinct c now out distinct_c)).eq returns
  exact window_kept in_c' distinct_c'

/-- Proof of `TheCompleterPlacesAreNotOverGiven`. -/
theorem the_completer_places_are_not_over_given : TheCompleterPlacesAreNotOverGiven :=
  ⟨fun c pull containers out _ _ returns within =>
      (add_places c pull containers out within).eq returns,
    fun c at_ out _ _ returns within => (leave_places c at_ out within).eq returns⟩

end LazyCore
