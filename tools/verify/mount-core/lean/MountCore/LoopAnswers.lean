-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what the three loops of crates/mount-core answer, as plain statements
-- about lists: `beneath` (is a directory beneath its mount), `first_escape` (the place of the
-- first layer whose directory is not) and `all_mapped` (is there a layer, and does every layer
-- say its ids are the container's).
--
-- Why it is needed: `decide` is built from these three, so what `decide` says of a list of layers
-- is read from what they say of lists: each is proved, once, to answer as a statement of
-- Spec.lean.
--
-- Read before this file: MountCore/Spec.lean and MountCore/PathFacts.lean.
--
-- Notation: `f x ⦃ r => P r ⦄` reads: the Rust function `f`, given `x`, returns and its answer `r`
-- satisfies `P r`.  `s.drop i` is the list `s` without its first `i` elements.  `step` goes
-- through one line of the Rust function; `scalar_tac` and `omega` prove facts about numbers by
-- arithmetic.  A loop is proved with an INVARIANT, a statement true at every round (here: what
-- the loop has read so far, and what is left to read, still give the answer asked for), and a
-- MEASURE, a number that falls at every round (the places left), which is why the loop ends.
import MountCore.PathFacts

open Aeneas Aeneas.Std Result velarx_mount_core

namespace MountCore

/-- What `beneath` keeps while it reads a path: the part of the component it is in, `cur` (no
slash in it), its length `len`, and `dots`, whether it is only dots. -/
def Pending (cur : List Std.U8) (len : Std.Usize) (dots : Bool) : Prop :=
  slash ∉ cur ∧ cur.length = len.val ∧ (dots = true ↔ ∀ x ∈ cur, x = 46#u8)

/-- The component being read is a name exactly when it is not empty and is not two dots: the test
`beneath` makes at a slash and at the end. -/
theorem pending_is_a_name {cur : List Std.U8} {len : Std.Usize} {dots : Bool}
    (pending : Pending cur len dots) :
    Name cur ↔ 0 < len.val ∧ ¬ (len.val = 2 ∧ dots = true) := by
  obtain ⟨no_slash, is_len, is_dots⟩ := pending
  unfold Name
  rw [← is_len]
  simp only [ne_eq, two_dots_iff, is_dots, no_slash, not_false_eq_true, true_and]
  rw [List.length_pos_iff, ne_eq]

/-- The test `beneath` makes on the component it has read, at a slash and at the end: the answer is
whether the component is a name (not empty, not two dots), which is what `pending_is_a_name` says
of it. -/
theorem the_test_of_a_component (len : Std.Usize) (dots : Bool) :
    ∃ accepted : Bool,
      (if len > 0#usize then do
          let dots2 ← if len = 2#usize then ok dots else ok false
          ok (Decidable.decide ¬dots2 = true)
        else ok false : Result Bool) = ok accepted ∧
      (accepted = true ↔ 0 < len.val ∧ ¬ (len.val = 2 ∧ dots = true)) := by
  by_cases positive : len > 0#usize <;> by_cases two : len = 2#usize <;> by_cases d : dots = true <;>
    simp_all [Std.bind_ok]

/-- **The loop of `beneath`** from the place `i`, with the component `cur` read so far: it ends with
a state `(ok, len, dots)` that is the end of a path that is accepted (`ok`, and the last component is a
name) exactly when the part already read is a path so far (`ok0`) and what is left, after `cur`, makes
a path of it. -/
theorem beneath_loop_answers (s : Slice Std.U8) (ok0 : Bool) (len0 : Std.Usize) (dots0 : Bool)
    (i0 : Std.Usize) (cur0 : List Std.U8) (pending : Pending cur0 len0 dots0)
    (read : len0.val ≤ i0.val) (inside : i0.val ≤ s.length) :
    beneath_loop s ok0 len0 dots0 i0 ⦃ r =>
      (r.1 = true ∧ 0 < r.2.1.val ∧ ¬ (r.2.1.val = 2 ∧ r.2.2 = true)) ↔
        (ok0 = true ∧ Path (cur0 ++ s.val.drop i0.val)) ⦄ := by
  unfold beneath_loop
  -- the loop ends because the places left are fewer at each round; what stays true at every round
  -- is that the component read, with what is left, gives the same answer as at the start
  apply loop.spec_decr_nat (fun (q : Bool × Std.Usize × Bool × Std.Usize) => s.length - q.2.2.2.val)
    (fun (q : Bool × Std.Usize × Bool × Std.Usize) =>
      ∃ cur, Pending cur q.2.1 q.2.2.1 ∧ q.2.1.val ≤ q.2.2.2.val ∧ q.2.2.2.val ≤ s.length ∧
        ((q.1 = true ∧ Path (cur ++ s.val.drop q.2.2.2.val)) ↔
          (ok0 = true ∧ Path (cur0 ++ s.val.drop i0.val))))
  · rintro ⟨ok1, len1, dots1, i1⟩ ⟨cur, pending1, read1, inside1, same_answer⟩
    simp only at pending1 read1 inside1 same_answer ⊢
    unfold beneath_loop.body
    by_cases still : ok1 = true
    · simp only [still, ite_true]
      by_cases below : i1.val < s.length
      · have below' : i1 < Slice.len s := by scalar_tac
        simp only [below', ite_true]
        step as ⟨ b, is_b ⟩
        -- the byte at the place `i1` is `b`, and what is left is it, then the rest
        have left : s.val.drop i1.val = b :: s.val.drop (i1.val + 1) := by
          rw [List.drop_eq_getElem_cons (by simpa using below), is_b]
        by_cases slash_b : b = 47#u8
        · -- a slash ends the component: it must be a name; the next one starts empty
          simp only [slash_b, ite_true]
          obtain ⟨accepted, is_accepted, accepted_iff⟩ := the_test_of_a_component len1 dots1
          rw [is_accepted]
          simp only [Std.bind_ok]
          step as ⟨ i3, is_i3 ⟩
          refine ⟨⟨[], ⟨by simp, by simp, by simp⟩, by simp, by scalar_tac, ?_⟩, by scalar_tac⟩
          rw [← same_answer, left, slash_b, List.nil_append, is_i3, path_iff_name_then_path pending1.1,
            pending_is_a_name pending1, accepted_iff]
          simp only [still, true_and]
        · -- any other byte makes the component longer; it stays only dots while all of it is
          simp only [slash_b, ite_false]
          obtain ⟨not_slash, no_slash⟩ : b ≠ slash ∧ slash ∉ cur ++ [b] := by
            refine ⟨slash_b, ?_⟩
            simp only [List.mem_append, List.mem_singleton, not_or]
            exact ⟨pending1.1, fun h => slash_b h.symm⟩
          have is_dots_b : (if dots1 = true then ok (decide (b = 46#u8)) else ok false : Result Bool) =
              ok (dots1 && decide (b = 46#u8)) := by
            by_cases d : dots1 = true <;> simp [d]
          step as ⟨ len2, is_len2 ⟩
          rw [is_dots_b]
          simp only [Std.bind_ok]
          step as ⟨ i3, is_i3 ⟩
          refine ⟨⟨cur ++ [b], ⟨no_slash, ?_, ?_⟩, by scalar_tac, by scalar_tac, ?_⟩, by scalar_tac⟩
          · simp [pending1.2.1, is_len2]
          · rw [Bool.and_eq_true, pending1.2.2]
            simp only [decide_eq_true_eq, List.mem_append, List.mem_singleton]
            constructor
            · rintro ⟨dots, is_dot⟩ x (in_cur | is_b)
              · exact dots x in_cur
              · rw [is_b]; exact is_dot
            · intro dots
              exact ⟨fun x in_cur => dots x (Or.inl in_cur), dots b (Or.inr rfl)⟩
          · rw [← same_answer, left, is_i3, List.append_assoc]
            simp [still]
      · -- the end of the bytes: the component read last is the last one of the path
        have below' : ¬ i1 < Slice.len s := by scalar_tac
        simp only [below', ite_false]
        refine (WP.spec_ok _).mpr ?_
        simp only
        rw [← same_answer, List.drop_eq_nil_of_le (by have : s.val.length = s.length := rfl; omega),
          List.append_nil, path_iff_name pending1.1, pending_is_a_name pending1]
        simp [still]
    · -- an earlier component was not a name: the loop ends with the flag false
      simp only [still]
      refine (WP.spec_ok _).mpr ?_
      simp only
      have was_false : ok1 = false := by simpa using still
      subst was_false
      simpa using same_answer
  · exact ⟨cur0, pending, read, inside, Iff.rfl⟩

/-- **`beneath` answers true exactly when the bytes are beneath their mount** (`Beneath`): empty, or
names joined by single slashes; it always returns. -/
@[step]
theorem beneath_answers (sub : Slice Std.U8) :
    beneath sub ⦃ r => r = true ↔ Beneath sub.val ⦄ := by
  unfold beneath
  simp only [core.slice.Slice.is_empty, Std.bind_ok]
  by_cases empty : sub.length = 0
  · -- nothing to read: the mount itself
    have is_nil : sub.val = [] := List.length_eq_zero_iff.mp empty
    simp [Beneath, is_nil]
  · -- the loop reads the path, and the last component is judged at the end
    simp only [empty, decide_false, Bool.false_eq_true, ↓reduceIte]
    refine WP.spec_bind (beneath_loop_answers sub true 0#usize true 0#usize []
      ⟨by simp, by simp, by simp⟩ (by simp) (by simp)) ?_
    rintro ⟨ok1, len, dots⟩ answer
    show (if ok1 = true then _ else _ : Result Bool) ⦃ r => r = true ↔ Beneath sub.val ⦄
    have answer : (ok1 = true ∧ 0 < len.val ∧ ¬ (len.val = 2 ∧ dots = true)) ↔ Path sub.val := by
      simpa using answer
    have not_nil : sub.val ≠ [] := fun is_nil => empty (by simp [is_nil, Slice.length])
    simp only [Beneath, not_nil, false_or]
    by_cases still : ok1 = true
    · simp only [still]
      obtain ⟨accepted, is_accepted, accepted_iff⟩ := the_test_of_a_component len dots
      rw [is_accepted]
      refine (WP.spec_ok _).mpr ?_
      rw [accepted_iff, ← answer]
      simp [still]
    · simp only [still]
      refine (WP.spec_ok _).mpr ?_
      have was_false : ok1 = false := by simpa using still
      subst was_false
      simpa using answer.not

/-- **The loop of `first_escape`** from the place `i`: it ends at a place `r` from `i` on, with a
directory beneath its mount at every place from `i` up to `r`, and either `r` is the number of
layers or the layer at `r` has a directory that is not beneath its mount. -/
theorem first_escape_loop_answers (layers : Slice Layer) (i0 : Std.Usize)
    (inside : i0.val ≤ layers.length) :
    first_escape_loop layers i0 ⦃ r =>
      i0.val ≤ r.val ∧ r.val ≤ layers.length ∧
      (∀ k, i0.val ≤ k → k < r.val → ∀ l, layers.val[k]? = some l → Beneath l.sub.val) ∧
      (r.val < layers.length → ∀ l, layers.val[r.val]? = some l → ¬ Beneath l.sub.val) ⦄ := by
  unfold first_escape_loop
  -- the loop ends because the places left are fewer at each round; what stays true at every round
  -- is that every layer read so far is beneath its mount
  apply loop.spec_decr_nat (fun (i : Std.Usize) => layers.length - i.val)
    (fun (i : Std.Usize) =>
      i0.val ≤ i.val ∧ i.val ≤ layers.length ∧
        ∀ k, i0.val ≤ k → k < i.val → ∀ l, layers.val[k]? = some l → Beneath l.sub.val)
  · rintro i ⟨from_start, inside_i, read⟩
    unfold first_escape_loop.body
    by_cases below : i.val < layers.length
    · -- a layer is left: its directory is judged
      have below' : i < Slice.len layers := by scalar_tac
      simp only [below', ite_true]
      step as ⟨ l, is_l ⟩
      have at_i : layers.val[i.val]? = some l := by rw [is_l]; simp [below]
      simp only [alloc.vec.Vec.deref]
      step as ⟨ answer, answer_iff' ⟩
      have answer_iff : answer = true ↔ Beneath l.sub.val := by simpa using answer_iff'
      by_cases beneath_l : Beneath l.sub.val
      · have answer_true : answer = true := by
          rw [answer_iff]; exact beneath_l
        simp only [answer_true, ite_true]
        step as ⟨ next, is_next ⟩
        refine ⟨by scalar_tac, by scalar_tac, ?_, by scalar_tac⟩
        intro k from_start_k before_next m is_m
        rcases Nat.eq_or_lt_of_le (show k ≤ i.val by scalar_tac) with same_place | before
        · rw [same_place, at_i] at is_m
          cases is_m
          exact beneath_l
        · exact read k from_start_k before m is_m
      · have answer_false : ¬ answer = true := by
          rw [answer_iff]; exact beneath_l
        simp only [answer_false]
        refine (WP.spec_ok _).mpr ?_
        simp only
        refine ⟨from_start, inside_i, read, ?_⟩
        intro _ m is_m
        rw [at_i] at is_m
        cases is_m
        exact beneath_l
    · -- no layer is left: the loop ends at the number of layers
      have below' : ¬ i < Slice.len layers := by scalar_tac
      simp only [below', ite_false]
      refine (WP.spec_ok _).mpr ?_
      simp only
      exact ⟨from_start, inside_i, read, fun small => absurd small below⟩
  · exact ⟨le_refl _, inside, fun k from_start before => absurd before (by omega)⟩

/-- **`first_escape` answers the place of the first layer whose directory is not beneath its mount**,
or the number of layers when there is none; it always returns. -/
@[step]
theorem first_escape_answers (layers : Slice Layer) :
    first_escape layers ⦃ r =>
      r.val ≤ layers.length ∧
      (∀ k, k < r.val → ∀ l, layers.val[k]? = some l → Beneath l.sub.val) ∧
      (r.val < layers.length → ∀ l, layers.val[r.val]? = some l → ¬ Beneath l.sub.val) ⦄ := by
  unfold first_escape
  refine WP.spec_mono (first_escape_loop_answers layers 0#usize (by simp)) ?_
  rintro r ⟨_, fits, before, here⟩
  exact ⟨fits, fun k below => before k (by simp) below, here⟩

/-- **The loop of `all_mapped`** from the place `i`, with the flag `ok`: it answers true exactly when
the flag is true and every layer from `i` on says its ids are the container's. -/
theorem all_mapped_loop_answers (layers : Slice Layer) (ok0 : Bool) (i0 : Std.Usize) :
    all_mapped_loop layers ok0 i0 ⦃ r =>
      r = true ↔ ok0 = true ∧ ∀ k, i0.val ≤ k → k < layers.length →
        ∀ l, layers.val[k]? = some l → l.mapped = true ⦄ := by
  unfold all_mapped_loop
  -- the loop ends because the places left are fewer at each round; what stays true at every round
  -- is that the flag, with the layers left, gives the answer asked for
  apply loop.spec_decr_nat (fun (q : Bool × Std.Usize) => layers.length - q.2.val)
    (fun (q : Bool × Std.Usize) =>
      (q.1 = true ∧ ∀ k, q.2.val ≤ k → k < layers.length →
          ∀ l, layers.val[k]? = some l → l.mapped = true) ↔
        (ok0 = true ∧ ∀ k, i0.val ≤ k → k < layers.length →
          ∀ l, layers.val[k]? = some l → l.mapped = true))
  · rintro ⟨ok1, i⟩ same_answer
    simp only at same_answer ⊢
    unfold all_mapped_loop.body
    by_cases still : ok1 = true
    · simp only [still, ite_true]
      by_cases below : i.val < layers.length
      · -- a layer is left: the flag becomes its flag
        have below' : i < Slice.len layers := by scalar_tac
        simp only [below', ite_true]
        step as ⟨ l, is_l ⟩
        step as ⟨ next, is_next ⟩
        have at_i : layers.val[i.val]? = some l := by rw [is_l]; simp [below]
        refine ⟨?_, by scalar_tac⟩
        rw [← same_answer]
        constructor
        · rintro ⟨mapped, rest⟩
          refine ⟨still, fun k from_next in_layers m is_m => ?_⟩
          rcases Nat.eq_or_lt_of_le (show i.val ≤ k by scalar_tac) with same_place | after
          · rw [← same_place, at_i] at is_m; cases is_m; exact mapped
          · exact rest k (by scalar_tac) in_layers m is_m
        · rintro ⟨_, all⟩
          refine ⟨?_, fun k from_next in_layers m is_m => all k (by scalar_tac) in_layers m is_m⟩
          exact all i.val (le_refl _) below l at_i
      · -- no layer is left: the loop ends with the flag
        have below' : ¬ i < Slice.len layers := by scalar_tac
        simp only [below', ite_false]
        refine (WP.spec_ok _).mpr ?_
        rw [← same_answer]
        exact ⟨fun _ => ⟨still, fun k from_i in_layers => absurd in_layers (by omega)⟩, fun _ => rfl⟩
    · simp only [still]
      refine (WP.spec_ok _).mpr ?_
      rw [← same_answer]
      simp [still]
  · exact Iff.rfl

/-- **`all_mapped` answers true exactly when there is a layer and every layer says its ids are the
container's**; it always returns. -/
@[step]
theorem all_mapped_answers (layers : Slice Layer) :
    all_mapped layers ⦃ r =>
      r = true ↔ layers.val ≠ [] ∧ ∀ l ∈ layers.val, l.mapped = true ⦄ := by
  unfold all_mapped
  simp only [core.slice.Slice.is_empty, Std.bind_ok]
  refine WP.spec_mono (all_mapped_loop_answers layers _ 0#usize) ?_
  intro r answer
  rw [answer]
  have empty_iff : layers.length = 0 ↔ layers.val = [] := List.length_eq_zero_iff
  simp only [decide_eq_true_eq, empty_iff, List.mem_iff_getElem?]
  constructor
  · rintro ⟨not_empty, all⟩
    refine ⟨not_empty, ?_⟩
    rintro l ⟨k, is_l⟩
    exact all k (by simp) (by have := (List.getElem?_eq_some_iff.mp is_l).1; exact this) l is_l
  · rintro ⟨not_empty, all⟩
    refine ⟨not_empty, fun k _ _ l is_l => all l ⟨k, is_l⟩⟩

end MountCore
