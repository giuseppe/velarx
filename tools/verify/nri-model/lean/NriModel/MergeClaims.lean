-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the claims of Spec.lean about the merge (the model of
-- Merge.lean).
--
-- Why it is needed: the claims are statements; this is what makes Lean accept them.  The
-- one that is not a case of the table is `MergeCommutesWhenDisjoint`: a step of a merge changes
-- the slot of its own key, and reads no other, so two steps of different keys commute
-- (`act_comm`); a step commutes with a list of steps of other keys (`run_comm_act`), and a list
-- with a list (`run_comm`).  The other claims are the cases of the table: the step is unfolded and
-- the slot read.
--
-- Read before this file: NriModel/Spec.lean.
--
-- Notation: `simp [f, g]` unfolds `f` and `g` and simplifies; `rfl` is "both sides are the same
-- by unfolding"; `induction r` is a proof by the cases "the list is empty" and "the list is a
-- step and a shorter list".
import NriModel.Spec
namespace NriModel

/-- Two steps of different keys commute: either order fails, or makes the same table. -/
theorem act_comm (x y : Act) (hk : x.1 ≠ y.1) (t : Table) :
    (act x t).bind (act y) = (act y t).bind (act x) := by
  obtain ⟨kx, gx⟩ := x
  obtain ⟨ky, gy⟩ := y
  simp only at hk
  unfold act
  simp only []
  cases hx : gx (t kx) <;> cases hy : gy (t ky) <;> simp [hx, hy, hk, Ne.symm hk]
  funext k'
  by_cases h1 : k' = kx
  · simp [h1, hk]
  · by_cases h2 : k' = ky
    · simp [h2, Ne.symm hk]
    · simp [h1, h2]

/-- A step commutes with a list of steps of other keys. -/
theorem run_comm_act (x : Act) (r : List Act) (hk : ∀ y ∈ r, x.1 ≠ y.1) (t : Table) :
    (act x t).bind (run r) = (run r t).bind (act x) := by
  induction r generalizing t with
  | nil => simp [run]
  | cons y r ih =>
    have hy : x.1 ≠ y.1 := hk y (by simp)
    have hr : ∀ z ∈ r, x.1 ≠ z.1 := fun z hz => hk z (by simp [hz])
    simp only [run]
    rw [← Option.bind_assoc, act_comm x y hy t, Option.bind_assoc, Option.bind_assoc]
    congr 1
    funext t2
    exact ih hr t2

/-- Two lists of steps of different keys commute. -/
theorem run_comm (xs ys : List Act) (hk : ∀ x ∈ xs, ∀ y ∈ ys, x.1 ≠ y.1) (t : Table) :
    (run xs t).bind (run ys) = (run ys t).bind (run xs) := by
  induction xs generalizing t with
  | nil => simp [run]
  | cons x xs ih =>
    have hx : ∀ y ∈ ys, x.1 ≠ y.1 := fun y hy => hk x (by simp) y hy
    have hxs : ∀ z ∈ xs, ∀ y ∈ ys, z.1 ≠ y.1 := fun z hz y hy => hk z (by simp [hz]) y hy
    simp only [run]
    rw [Option.bind_assoc]
    have : ∀ t1, (run xs t1).bind (run ys) = (run ys t1).bind (run xs) := fun t1 => ih hxs t1
    calc ((act x t).bind fun t1 => (run xs t1).bind (run ys))
        = (act x t).bind fun t1 => (run ys t1).bind (run xs) := by
          congr 1; funext t1; exact this t1
      _ = ((act x t).bind (run ys)).bind (run xs) := by rw [Option.bind_assoc]
      _ = ((run ys t).bind (act x)).bind (run xs) := by rw [run_comm_act x ys hx t]
      _ = (run ys t).bind fun t1 => (act x t1).bind (run xs) := by rw [Option.bind_assoc]

/-- Every step of an answer is about the key of an edit of the answer. -/
theorem mem_acts {p : Plugin} {a : List Edit} {x : Act} (h : x ∈ acts p a) :
    ∃ e ∈ a, e.key = x.1 := by
  simp only [acts, List.mem_append, List.mem_filterMap] at h
  rcases h with ⟨e, he, hx⟩ | ⟨e, he, hx⟩ <;> refine ⟨e, he, ?_⟩ <;>
    cases e <;> simp at hx <;> simp [Edit.key, ← hx]

/-- Two answers of different keys merge the same in either order. -/
theorem merge_commutes (p q : Plugin) (a b : List Edit)
    (hd : ∀ e ∈ a, ∀ f ∈ b, e.key ≠ f.key) (t : Table) :
    (merge p a t).bind (merge q b) = (merge q b t).bind (merge p a) := by
  apply run_comm
  intro x hx y hy
  obtain ⟨e, he, hex⟩ := mem_acts hx
  obtain ⟨f, hf, hfy⟩ := mem_acts hy
  rw [← hex, ← hfy]
  exact hd e he f hf

/-- A key that is set cannot be set. -/
theorem set_of_owned (p q : Plugin) (k : Key) (t : Table) (h : t k = some (.set p)) :
    merge q [.set k] t = none := by
  simp [merge, acts, run, act, setSlot, Blocks, h]

/-- A key removed by `r` is closed to a plugin that is not `r`. -/
theorem set_after_removal (r q : Plugin) (k : Key) (t : Table) (h : t k = some (.removed (some r)))
    (hne : q ≠ r) : merge q [.set k] t = none := by
  simp [merge, acts, run, act, setSlot, Blocks, h, Ne.symm hne]

/-- The remover takes the key again. -/
theorem remover_sets_again (r : Plugin) (k : Key) (t : Table) (h : t k = some (.removed (some r))) :
    merge r [.set k] t = some (put t k (.set r)) := by
  simp [merge, acts, run, act, setSlot, Blocks, h]
  rfl

/-- A key set twice in one answer conflicts. -/
theorem set_twice (q : Plugin) (k : Key) (t : Table) : merge q [.set k, .set k] t = none := by
  have again : Blocks q (some (Slot.set q)) = true := rfl
  by_cases h : Blocks q (t k) = true
  · simp [merge, acts, run, act, setSlot, h]
  · simp only [Bool.not_eq_true] at h
    simp [merge, acts, run, act, setSlot, h, again]

/-- The removal of a key that was set takes it back. -/
theorem removal_takes_back (p q : Plugin) (k : Key) (t : Table) (h : t k = some (.set p)) :
    merge q [.remove k] t = some (put t k (.removed (some q))) := by
  simp [merge, acts, run, act, removeSlot, h]
  rfl

/-- The removal of a key nobody touched has no owner. -/
theorem removal_of_generated (q : Plugin) (k : Key) (t : Table) (h : t k = none) :
    merge q [.remove k] t = some (put t k (.removed none)) := by
  simp [merge, acts, run, act, removeSlot, h]
  rfl

/-- After the removal of a key nobody touched, anyone sets it. -/
theorem anyone_sets_after_unowned_removal (q s : Plugin) (k : Key) (t : Table) (h : t k = none) :
    (merge q [.remove k] t).bind (merge s [.set k]) = some (put (put t k (.removed none)) k (.set s)) := by
  rw [removal_of_generated q k t h]
  simp [merge, acts, run, act, setSlot, Blocks, put]
  rfl

/-- A removal and a setting in one answer replace what another set. -/
theorem replace_takes_over (p q : Plugin) (k : Key) (t : Table) (h : t k = some (.set p)) :
    merge q [.remove k, .set k] t = some (put (put t k (.removed (some q))) k (.set q)) := by
  simp [merge, acts, run, act, removeSlot, setSlot, Blocks, h]
  rfl

/-! ## The claims -/

/-- The claim `MergeCommutesWhenDisjoint`. -/
theorem merge_commutes_when_disjoint : MergeCommutesWhenDisjoint := merge_commutes

/-- The claim `AnOwnedKeyCannotBeSet`. -/
theorem an_owned_key_cannot_be_set : AnOwnedKeyCannotBeSet := set_of_owned

/-- The claim `OnlyTheRemoverSetsAgain`. -/
theorem only_the_remover_sets_again : OnlyTheRemoverSetsAgain :=
  ⟨set_after_removal, remover_sets_again⟩

/-- The claim `AKeyTwiceInOneAnswerConflicts`. -/
theorem a_key_twice_in_one_answer_conflicts : AKeyTwiceInOneAnswerConflicts := set_twice

/-- The claim `ARemovalTakesBack`. -/
theorem a_removal_takes_back : ARemovalTakesBack := removal_takes_back

/-- The claim `ARemovalOfWhatNobodyOwnsIsFree`. -/
theorem a_removal_of_what_nobody_owns_is_free : ARemovalOfWhatNobodyOwnsIsFree :=
  anyone_sets_after_unowned_removal

/-- The claim `AReplacementTakesOver`. -/
theorem a_replacement_takes_over : AReplacementTakesOver := replace_takes_over

end NriModel
