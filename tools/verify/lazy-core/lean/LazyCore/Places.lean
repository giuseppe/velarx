-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof of `TheCompleterPlacesAreNotOverGiven` (Spec.lean) for the whole of
-- `step`: no more pulls hold a place of a completer (`slot`) than `completers`, if that was so
-- before the step.  Limits.lean has the two functions that give a place, `add` and `leave`; here
-- is every other function `step` calls, each shown to leave the settings as they were and the number of
-- places no greater than `completers`, and `StepFacts.holds` (Step.lean) walks the events.
--
-- Why it is needed: a place is what lets a pull of the completer fetch; if a step could give one more
-- than `completers`, the engine would run more pulls at once than it was set to.  `slot` is written
-- only by `add` and `leave`; this file shows that the rest of `step` (`cancel`, `succeeded`,
-- `failed`, `try_failed`, `prepared`, `advance`, `begin_try`, `let_go`, `Hurry`, `Tick`, the starts of
-- containers) never writes it, and that the pulls they remove go by `leave`.
--
-- Read before this file: Limits.lean (`leave_places`, `add_places`), Names.lean (the same walk,
-- for the names), Verdict.lean (`Kept` now says the place of a pull stays), Step.lean.
--
-- Notation: `Inv c` is "`c` holds no more places than its `completers`"; `Within c c'` is "`c'` has
-- the settings of `c` and `Inv c'`"; `count P l` is how many elements of `l` satisfy `P`;
-- `Ok m P` is "if `m` returns, its result satisfies `P`".
import LazyCore.Limits
import LazyCore.Names

open Aeneas Aeneas.Std Result velarx_lazy_core

namespace LazyCore

attribute [local irreducible] begin_try let_go_loop0 let_go_loop1 let_go leave_loop leave
  cancel_loop cancel advance_loop2 advance_loop3 advance_loop4_loop0 advance_loop4 advance
  Core.pull_at Core.lacking slots_held goes wanting in_flight Core.starting Pull.has_all
  Pull.working Pull.wants Pull.lacks

/-- The core holds no more places than its settings give. -/
def Inv (c : Core) : Prop :=
  count (fun p => p.slot = true) c.pulls.val ≤ c.cfg.completers.val

/-- `c'` has the settings of `c` and holds no more places than they give. -/
def Within (c c' : Core) : Prop := c'.cfg = c.cfg ∧ Inv c'

theorem Within.mk' {c c' : Core} (cfg : c'.cfg = c.cfg)
    (count_le : count (fun p => p.slot = true) c'.pulls.val ≤ c.cfg.completers.val) : Within c c' :=
  ⟨cfg, by unfold Inv; rw [cfg]; exact count_le⟩

theorem Within.count_le {c c' : Core} (w : Within c c') :
    count (fun p => p.slot = true) c'.pulls.val ≤ c.cfg.completers.val := by
  have := w.2; unfold Inv at this; rw [w.1] at this; exact this

theorem Within.trans {c c1 c2 : Core} (w1 : Within c c1) (w2 : Within c1 c2) : Within c c2 :=
  Within.mk' (w2.1.trans w1.1) (by have h := w2.count_le; rw [w1.1] at h; exact h)

theorem Within.refl' {c : Core} (inv : Inv c) : Within c c := ⟨rfl, inv⟩

/-- A list of pulls each `Kept` has as many places as it had. -/
theorem kept_count {l l' : List Pull} (kept : List.Forall₂ Kept l l') :
    count (fun p => p.slot = true) l' = count (fun p => p.slot = true) l := by
  induction kept with
  | nil => rfl
  | @cons a b l1 l2 head _ ih =>
    have hs : b.slot = a.slot := head.2.2.2.2
    rw [count_cons, count_cons, ih]
    by_cases h : a.slot = true <;> simp [h, hs]

/-- A core `c'` that is `c` with one pull put back with the same place has the settings of `c` and
holds the places `c` holds. -/
theorem within_of_set {c c' : Core} (inv : Inv c) (i : Nat) (q : Pull)
    (in_range : i < c.pulls.val.length) (same : q.slot = (c.pulls.val[i]).slot)
    (cfg' : c'.cfg = c.cfg) (pulls' : c'.pulls.val = c.pulls.val.set i q) : Within c c' := by
  refine ⟨cfg', ?_⟩
  unfold Inv at inv ⊢
  rw [cfg', pulls']
  have h := count_set_same (fun p : Pull => p.slot = true) c.pulls.val i in_range q
    (by simp only [same])
  rw [h]; exact inv

/-- `begin_try` keeps the places. -/
theorem begin_try_within (c : Core) (at_ : Std.Usize) (out : alloc.vec.Vec Action) (inv : Inv c) :
    Ok (begin_try c at_ out) (fun r => Within c r.1) :=
  (begin_try_keeps_places c at_ out).mono fun _ ⟨cfg, cnt⟩ =>
    Within.mk' cfg (by rw [cnt]; exact inv)

/-- `let_go` keeps the places: it changes the layers of one pull. -/
theorem let_go_within (c : Core) (at_ : Std.Usize) (out : alloc.vec.Vec Action) (inv : Inv c) :
    Ok (let_go c at_ out) (fun r => Within c r.1) := by
  refine (let_go_changes_layers c at_ out).mono ?_
  rintro r ⟨_, cfg1, in_range, ls, pulls1⟩
  exact within_of_set inv at_.val { c.pulls.val[at_.val] with layers := ls } in_range rfl cfg1
    (by rw [pulls1]; simp [alloc.vec.Vec.set])

/-- `leave` keeps the places (`leave_places`). -/
theorem leave_within (c : Core) (at_ : Std.Usize) (out : alloc.vec.Vec Action) (inv : Inv c) :
    Ok (leave c at_ out) (fun r => Within c r.1) :=
  (leave_places c at_ out inv).mono fun _ ⟨cfg, cnt⟩ => Within.mk' cfg cnt

/-- `add` keeps the places (`add_places`). -/
theorem add_within (c : Core) (pull : Std.U32) (containers : Bool) (out : alloc.vec.Vec Action)
    (inv : Inv c) : Ok (add c pull containers out) (fun r => Within c r.1) :=
  (add_places c pull containers out inv).mono fun _ ⟨cfg, cnt⟩ => Within.mk' cfg cnt

/-- The loop of `advance` over the groups of the pulls gives back the settings it was given. -/
theorem advance_loop4_cfg (iter : core.ops.range.Range Std.Usize) (cfg : Cfg)
    (pulls : alloc.vec.Vec Pull) (layers : alloc.vec.Vec Layer) (groups : alloc.vec.Vec Group)
    (starts : alloc.vec.Vec ContainerStart) (now : Std.U64) (out : alloc.vec.Vec Action) :
    Ok (advance_loop4 iter cfg pulls layers groups starts now out) (fun r => r.1 = cfg) := by
  unfold advance_loop4
  refine Ok.loop (I := fun _ => True) ?_ trivial
  rintro ⟨iter, v1, out1⟩ _
  unfold advance_loop4.body
  repeat (first
    | (apply Ok.ok.mpr; first | rfl | trivial)
    | (refine Ok.bind (Ok.any _) ?_; intro _ _)
    | simp only [uncurry_eq]
    | split)

/-- `advance` leaves the settings as they were. -/
theorem advance_cfg (c : Core) (now : Std.U64) (out : alloc.vec.Vec Action) :
    Ok (advance c now out) (fun r => r.1.cfg = c.cfg) := by
  unfold advance
  simp only [lift, bind_ok, alloc.vec.Vec.deref_mut, core.slice.Slice.iter_mut,
    core.slice.Slice.iter, uncurry_eq]
  refine Ok.bind (Ok.any _) ?_; intro working _
  refine Ok.bind (Ok.any _) ?_; intro committing _
  refine Ok.bind (Ok.any _) ?_; intro r0 _
  simp only [uncurry_eq]
  refine Ok.bind (Ok.any _) ?_; intro r1 _
  simp only [uncurry_eq]
  refine Ok.bind (advance_loop4_cfg _ _ _ _ _ _ _ _) ?_
  rintro ⟨c2, v, out3⟩ same
  exact Ok.ok.mpr same

/-- `advance` keeps the places: each pull is `Kept`, its place too. -/
theorem advance_within (c : Core) (now : Std.U64) (out : alloc.vec.Vec Action) (inv : Inv c) :
    Ok (advance c now out) (fun r => Within c r.1) :=
  ((advance_keeps_pulls c now out).and (advance_cfg c now out)).mono
    fun _ ⟨⟨_, kept, _⟩, cfg⟩ => Within.mk' cfg (by rw [kept_count kept]; exact inv)

/-- `progress` keeps the places. -/
theorem progress_within (c : Core) (layers : Slice Std.U32) (inv : Inv c) :
    Ok (progress c layers) (fun r => Within c r) :=
  (progress_keeps_pulls c layers).mono fun _ ⟨kept, _, _, cfg⟩ =>
    Within.mk' cfg (by rw [kept_count kept]; exact inv)

/-- The loop of `cancel` over the other pulls that lack a layer keeps the places. -/
theorem cancel_loop_within (iter : alloc.vec.into_iter.IntoIter Std.U32) (c : Core)
    (out : alloc.vec.Vec Action) (inv : Inv c) :
    Ok (cancel_loop iter c out) (fun r => Within c r.1) := by
  unfold cancel_loop
  refine Ok.loop (I := fun x => Within c x.2.1) ?_ (Within.refl' inv)
  rintro ⟨it, c1, out1⟩ so_far
  dsimp only at so_far
  unfold cancel_loop.body
  refine Ok.bind (into_iter_next _) ?_
  rintro ⟨o, it1⟩ (⟨rfl, _⟩ | ⟨other, rest, rfl, cons, is_rest⟩)
  · exact Ok.ok.mpr so_far
  · refine Ok.bind (pull_at_sound c1 other) ?_
    intro o1 found
    cases o1 with
    | none => exact Ok.ok.mpr so_far
    | some at_ =>
      simp only []
      refine Ok.bind (let_go_within c1 at_ out1 so_far.2) ?_
      rintro ⟨c2, out2⟩ w2
      refine Ok.bind (begin_try_within c2 at_ out2 w2.2) ?_
      rintro ⟨c3, out3⟩ w3
      exact Ok.ok.mpr (so_far.trans (w2.trans w3))

/-- `cancel` keeps the places. -/
theorem cancel_within (c : Core) (pull : Std.U32) (out : alloc.vec.Vec Action) (inv : Inv c) :
    Ok (cancel c pull out) (fun r => Within c r.1) := by
  unfold cancel
  refine Ok.bind (pull_at_sound c pull) ?_
  intro o found
  cases o with
  | none => exact Ok.ok.mpr (Within.refl' inv)
  | some at_ =>
  obtain ⟨in_range, named⟩ := found at_ rfl
  simp only []
  rw [index_in_range _ _ in_range]
  simp only [bind_ok]
  split
  · exact leave_within c at_ out inv
  · refine Ok.bind (Ok.any _) ?_; intro mine _
    rw [index_mut_in_range _ _ in_range]
    simp only [bind_ok, uncurry_eq]
    have marked : ∀ q : Pull, q = { c.pulls.val[at_.val] with phase := Phase.Cancelling } →
        Within c { c with pulls := alloc.vec.Vec.set c.pulls at_ q } := fun q is_q =>
      within_of_set inv at_.val q in_range (by rw [is_q]) rfl (by simp [alloc.vec.Vec.set])
    refine Ok.bind (let_go_within _ _ _ (marked _ rfl).2) ?_
    rintro ⟨c1, out1⟩ w1
    simp only [uncurry_eq]
    refine Ok.bind (push_appends _ _) ?_; intro out2 _
    refine Ok.bind (Ok.any _) ?_; intro v1 _
    refine Ok.bind (Ok.any _) ?_; intro it _
    exact (cancel_loop_within it c1 out2 w1.2).mono fun _ w => (marked _ rfl).trans (w1.trans w)
  · exact leave_within c at_ out inv
  · exact Ok.ok.mpr (Within.refl' inv)

/-- `succeeded` keeps the places. -/
theorem succeeded_within (c : Core) (work : Work) (out : alloc.vec.Vec Action) (inv : Inv c) :
    Ok (succeeded c work out) (fun r => Within c r.1) := by
  have same : Within c c := Within.refl' inv
  unfold succeeded
  cases work with
  | Pull pull =>
    refine Ok.bind (pull_at_sound c pull) ?_
    intro o found
    cases o with
    | none => exact Ok.ok.mpr same
    | some at_ =>
      obtain ⟨in_range, named⟩ := found at_ rfl
      simp only []
      rw [index_in_range _ _ in_range]
      simp only [bind_ok]
      split
      · exact Ok.ok.mpr same
      · split
        · exact Ok.ok.mpr same
        · exact Ok.ok.mpr same
        · exact leave_within c at_ out inv
      · exact Ok.ok.mpr same
      · exact leave_within c at_ out inv
  | Layer layer =>
    refine Ok.bind (Ok.any _) ?_; intro o _
    cases o with
    | none => exact Ok.ok.mpr same
    | some l =>
      simp only []
      refine Ok.bind (Ok.any _) ?_; intro l1 _
      refine Ok.bind (Ok.any _) ?_; intro committing _
      split
      · refine Ok.bind (Ok.any _) ?_; rintro ⟨l2, back⟩ _
        simp only [uncurry_eq]
        refine Ok.bind (Ok.any _) ?_; intro one _
        refine Ok.bind (progress_within _ _ inv) ?_; intro c1 w
        exact Ok.ok.mpr w
      · exact Ok.ok.mpr same
  | Group group =>
    refine Ok.bind (Ok.any _) ?_; intro o _
    cases o with
    | none => exact Ok.ok.mpr same
    | some g =>
      simp only []
      refine Ok.bind (Ok.any _) ?_; intro g1 _
      split
      · exact Ok.ok.mpr same
      · refine Ok.bind (Ok.any _) ?_; rintro ⟨g2, back⟩ _
        simp only [uncurry_eq]
        refine Ok.bind (Ok.any _) ?_; intro g3 _
        refine Ok.bind (Ok.any _) ?_; intro needed_by _
        refine Ok.bind (progress_within _ _ inv) ?_; intro c1 w
        exact Ok.ok.mpr w
      · exact Ok.ok.mpr same

/-- `try_failed` keeps the places: it changes the pull at `at_` (not its place), then `leave`s it or
lets go of its layers. -/
theorem try_failed_within (c : Core) (now : Std.U64) (at_ : Std.Usize) (cl : Class)
    (out : alloc.vec.Vec Action) (inv : Inv c) :
    Ok (try_failed c now at_ cl out) (fun r => Within c r.1) := by
  unfold try_failed
  refine Ok.bind (index_mut_result _ _) ?_
  rintro _ ⟨in_range, rfl⟩
  simp only [uncurry_eq]
  refine Ok.bind (Ok.any _) ?_; intro failures _
  -- the settings are read back unchanged, whatever the class
  refine Ok.bind (Q := fun t => t.1 = c.cfg) ?_ ?_
  · cases cl <;>
    · repeat (first
        | (apply Ok.ok.mpr; rfl)
        | (refine Ok.bind (Ok.any _) ?_; intro _ _)
        | simp only [uncurry_eq]
        | split)
  rintro ⟨cfg, failures1, state⟩ is_cfg
  dsimp only at is_cfg
  subst is_cfg
  refine Ok.bind (push_appends _ _) ?_; intro out1 pushed_record
  have put : ∀ q : Pull, q.slot = (c.pulls.val[at_.val]).slot →
      Within c { c with pulls := alloc.vec.Vec.set c.pulls at_ q } := fun q same =>
    within_of_set inv at_.val q in_range same rfl (by simp [alloc.vec.Vec.set])
  have over : ∀ q : Pull, q.slot = (c.pulls.val[at_.val]).slot →
      Ok (leave { c with pulls := alloc.vec.Vec.set c.pulls at_ q } at_ out1)
        (fun r => Within c r.1) := fun q same =>
    (leave_within _ _ _ (put q same).2).mono fun _ w => (put q same).trans w
  have waits : ∀ (wake : Std.U64) (q : Pull), q.slot = (c.pulls.val[at_.val]).slot →
      Ok (do
        let (c2, out2) ← let_go { c with pulls := alloc.vec.Vec.set c.pulls at_ q } at_ out1
        let out3 ← alloc.vec.Vec.push out2 (Action.Wake wake)
        ok (c2, out3)) (fun r => Within c r.1) := by
    intro wake q same
    refine Ok.bind (let_go_within _ _ _ (put q same).2) ?_
    rintro ⟨c2, out2⟩ w2
    refine Ok.bind (push_appends _ _) ?_; intro out3 _
    exact Ok.ok.mpr ((put q same).trans w2)
  rcases state with _ | _ | wait | wait | _ | _
  · exact over _ rfl
  · exact over _ rfl
  · exact waits wait _ rfl
  · exact waits wait _ rfl
  · exact over _ rfl
  · exact over _ rfl

/-- The loop of `failed` over the pulls whose try fails keeps the places. -/
theorem failed_loop0_within (iter : alloc.vec.into_iter.IntoIter Std.U32) (c : Core)
    (now : Std.U64) (cl : Class) (out : alloc.vec.Vec Action) (inv : Inv c) :
    Ok (failed_loop0 iter c now cl out) (fun r => Within c r.1) := by
  unfold failed_loop0
  refine Ok.loop (I := fun x => Within c x.2.1) ?_ (Within.refl' inv)
  rintro ⟨it, c1, out1⟩ so_far
  dsimp only at so_far
  unfold failed_loop0.body
  refine Ok.bind (into_iter_next _) ?_
  rintro ⟨o, it1⟩ (⟨rfl, _⟩ | ⟨other, rest, rfl, cons, is_rest⟩)
  · exact Ok.ok.mpr so_far
  · refine Ok.bind (pull_at_sound c1 other) ?_
    intro o1 found
    cases o1 with
    | none => exact Ok.ok.mpr so_far
    | some at_ =>
      simp only []
      refine Ok.bind (try_failed_within c1 now at_ cl out1 so_far.2) ?_
      rintro ⟨c2, out2⟩ w2
      exact Ok.ok.mpr (so_far.trans w2)

/-- `failed` keeps the places. -/
theorem failed_within (c : Core) (now : Std.U64) (work : Work) (cl : Class)
    (out : alloc.vec.Vec Action) (inv : Inv c) :
    Ok (failed c now work cl out) (fun r => Within c r.1) := by
  have same : Within c c := Within.refl' inv
  unfold failed
  cases work with
  | Pull pull =>
    refine Ok.bind (pull_at_sound c pull) ?_
    intro o found
    cases o with
    | none => exact Ok.ok.mpr same
    | some at_ =>
      obtain ⟨in_range, named⟩ := found at_ rfl
      simp only []
      rw [index_in_range _ _ in_range]
      simp only [bind_ok]
      split
      · exact Ok.ok.mpr same
      · simp only [lift, bind_ok]
        refine Ok.bind (Ok.any _) ?_; intro it _
        exact failed_loop0_within it _ now cl out inv
      · exact Ok.ok.mpr same
      · exact leave_within c at_ out inv
  | Layer layer =>
    refine Ok.bind (Ok.any _) ?_; intro o _
    cases o with
    | none => exact Ok.ok.mpr same
    | some l =>
      simp only []
      refine Ok.bind (Ok.any _) ?_; intro l1 _
      refine Ok.bind (Ok.any _) ?_; intro b _
      split
      · exact Ok.ok.mpr same
      · refine Ok.bind (Ok.any _) ?_; rintro ⟨l2, back⟩ _
        simp only [uncurry_eq]
        refine Ok.bind (Ok.any _) ?_; intro s _
        refine Ok.bind (Ok.any _) ?_; intro failing _
        refine Ok.bind (Ok.any _) ?_; intro it _
        rw [failed_loops_are_the_same.1]
        exact failed_loop0_within it _ now cl out inv
  | Group group =>
    refine Ok.bind (Ok.any _) ?_; intro o _
    cases o with
    | none => exact Ok.ok.mpr same
    | some g =>
      simp only []
      refine Ok.bind (Ok.any _) ?_; intro g1 _
      refine Ok.bind (Ok.any _) ?_; intro b _
      split
      · refine Ok.bind (Ok.any _) ?_; rintro ⟨g2, back⟩ _
        simp only [uncurry_eq]
        refine Ok.bind (Ok.any _) ?_; intro g3 _
        refine Ok.bind (Ok.any _) ?_; intro failing _
        refine Ok.bind (Ok.any _) ?_; intro it _
        rw [failed_loops_are_the_same.2]
        exact failed_loop0_within it _ now cl out inv
      · exact Ok.ok.mpr same

/-- `prepared` keeps the places: it changes the layers and the phase of one pull. -/
theorem prepared_within (c : Core) (pull : Std.U32) (layers : alloc.vec.Vec Std.U32)
    (groups : alloc.vec.Vec GroupFact) (out : alloc.vec.Vec Action) (inv : Inv c) :
    Ok (prepared c pull layers groups out) (fun r => Within c r.1) := by
  unfold prepared
  refine Ok.bind (Ok.any _) ?_; intro o _
  refine Ok.bind (filter_preparing c o) ?_; intro at1 preparing
  refine Ok.bind (Ok.any _) ?_; intro fresh _
  refine Ok.bind (Ok.any _) ?_; intro fresh1 _
  cases at1 with
  | none =>
    refine Ok.bind (Ok.any _) ?_; intro iter _
    refine Ok.bind (Ok.any _) ?_; intro out1 _
    refine Ok.bind (Ok.any _) ?_; intro iter1 _
    refine Ok.bind (Ok.any _) ?_; intro out2 _
    exact Ok.ok.mpr (Within.refl' inv)
  | some at2 =>
    obtain ⟨in_range, is_preparing⟩ := preparing at2 rfl
    refine Ok.bind (Ok.any _) ?_; intro iter _
    refine Ok.bind (Ok.any _) ?_; rintro ⟨v, out1⟩ _
    simp only [uncurry_eq]
    refine Ok.bind (Ok.any _) ?_; intro iter1 _
    refine Ok.bind (Ok.any _) ?_; intro v1 _
    refine Ok.bind (index_mut_result _ _) ?_
    rintro _ ⟨in_range1, rfl⟩
    simp only [uncurry_eq]
    refine Ok.bind (index_mut_result _ _) ?_
    rintro _ ⟨in_range2, rfl⟩
    simp only [uncurry_eq]
    exact Ok.ok.mpr (within_of_set inv at2.val
      { c.pulls.val[at2.val] with layers := layers, phase := Phase.Running Step.Working }
      in_range rfl rfl (by simp [alloc.vec.Vec.set]))

/-- The loop of a `Tick` over the pulls begins the try of the pulls that wait: it keeps the places. -/
theorem step_loop_within (iter : core.ops.range.Range Std.Usize) (c : Core) (now : Std.U64)
    (out : alloc.vec.Vec Action) (inv : Inv c) :
    Ok (step_loop iter c now out) (fun r => Within c r.1) := by
  unfold step_loop
  refine Ok.loop (I := fun x => Within c x.2.1) ?_ (Within.refl' inv)
  rintro ⟨iter, c1, out1⟩ so_far
  dsimp only at so_far
  unfold step_loop.body
  refine Ok.bind (Ok.any _) ?_; rintro ⟨o, iter1⟩ _
  simp only [uncurry_eq]
  cases o with
  | none => exact Ok.ok.mpr so_far
  | some at_ =>
    simp only []
    refine Ok.bind (index_result _ _) ?_; rintro _ ⟨in_range, rfl⟩
    split
    · exact Ok.ok.mpr so_far
    · exact Ok.ok.mpr so_far
    · split
      · refine Ok.bind (begin_try_within c1 at_ out1 so_far.2) ?_
        rintro ⟨c2, out2⟩ w2
        exact Ok.ok.mpr (so_far.trans w2)
      · exact Ok.ok.mpr so_far
    · exact Ok.ok.mpr so_far

/-- **No step gives more places than there are** (the statement of Spec.lean): each event is a call
of one function of lib.rs (then `advance`), or code of `step` itself (`Step.lean`), and each piece
keeps the settings and the number of places below `completers`. -/
theorem the_completer_places_are_not_over_given : TheCompleterPlacesAreNotOverGiven := by
  intro c now ev out c' out' returns within
  have inv : Inv c := within
  have boosted : ∀ (at_ : Std.Usize) (in_range : at_.val < c.pulls.val.length),
      Within c (hurried c at_ in_range) := fun at_ in_range =>
    within_of_set inv at_.val { c.pulls.val[at_.val] with boosted := true } in_range rfl rfl
      (set_val _ _ _)
  have kept : Ok (step c now ev out) (fun r => Within c r.1) :=
    StepFacts.holds (told := fun _ => True) (A := fun r => Within c r.1) (Q := fun r => Within c r.1)
      { advance_ok := fun r w => (advance_within r.1 now r.2 w.2).mono fun _ w' => w.trans w'
        add_ok := fun pull containers => add_within c pull containers out inv
        cancel_ok := fun pull => cancel_within c pull out inv
        prepared_ok := fun pull layers groups _ => prepared_within c pull layers groups out inv
        succeeded_ok := fun work _ => succeeded_within c work out inv
        failed_ok := fun work cl => failed_within c now work cl out inv
        hurry_of_none := Within.refl' inv
        hurry_boosts := boosted
        hurry_begins := fun at_ in_range _ =>
          (begin_try_within _ _ _ (boosted at_ in_range).2).mono fun _ w =>
            (boosted at_ in_range).trans w
        start_of_a_layer := fun layer => (start_at_keeps_pulls c layer now).mono
          fun _ same cs => Within.mk' (same cs).2.2.2 (by rw [(same cs).1]; exact inv)
        wake := fun _ w _ _ _ => w
        tick_loop := fun iter => step_loop_within iter c now out inv } ev trivial
  exact (kept.eq returns).count_le

end LazyCore
