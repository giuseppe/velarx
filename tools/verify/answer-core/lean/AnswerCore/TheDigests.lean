-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what the loops of `check_verity` answer (is a digest the same bytes as another, is it one of a
-- list, which is the first layer whose digest is not accepted) and, from them, all that
-- `check_verity` answers.
--
-- Why it is needed: the claims about the digests are about one function made of these loops, so each loop is proved
-- once, as a plain statement about lists, and the function is then read from them.
--
-- Read before this file: AnswerCore/Spec.lean.
--
-- Notation: `f x ⦃ r => P r ⦄` reads: the Rust function `f`, given `x`, returns (it does not panic)
-- and its answer `r` satisfies `P r`.  `step as ⟨ a, h ⟩` goes through one line of the Rust function
-- that calls a function proved before, and names what it says; `scalar_tac` and `omega` prove facts
-- about numbers by arithmetic.  A loop is proved with an INVARIANT, a statement true at every round,
-- and a MEASURE, a number that falls at every round, which is why the loop ends.
import AnswerCore.Spec
open Aeneas Aeneas.Std Result velarx_answer_core
namespace AnswerCore

theorem same_loop_answers (a b : Slice Std.U8) (ok0 : Bool) (i0 : Std.Usize)
    (same_len : ok0 = true → a.length = b.length) :
    same_loop a b ok0 i0 ⦃ r =>
      r = true ↔ ok0 = true ∧ ∀ k, i0.val ≤ k → k < a.length → a.val[k]? = b.val[k]? ⦄ := by
  unfold same_loop
  apply loop.spec_decr_nat (fun (q : Bool × Std.Usize) => a.length - q.2.val)
    (fun (q : Bool × Std.Usize) =>
      (q.1 = true → a.length = b.length) ∧
      ((q.1 = true ∧ ∀ k, q.2.val ≤ k → k < a.length → a.val[k]? = b.val[k]?) ↔
        (ok0 = true ∧ ∀ k, i0.val ≤ k → k < a.length → a.val[k]? = b.val[k]?)))
  · rintro ⟨ok1, i⟩ ⟨len1, same_answer⟩
    simp only at len1 same_answer ⊢
    unfold same_loop.body
    by_cases still : ok1 = true
    · simp only [still, ite_true]
      by_cases below : i.val < a.length
      · have below' : i < Slice.len a := by scalar_tac
        simp only [below', ite_true]
        have lens := len1 still
        step as ⟨ x, is_x ⟩
        step as ⟨ y, is_y ⟩
        step as ⟨ next, is_next ⟩
        have ax : a.val[i.val]? = some x := by rw [is_x]; simp [below]
        have by_ : b.val[i.val]? = some y := by
          rw [is_y]; have : i.val < b.val.length := by simp [Slice.length] at *; omega
          simp [this]
        refine ⟨fun _ => lens, ?_, by scalar_tac⟩
        rw [← same_answer]
        simp only [decide_eq_true_eq, still, true_and]
        constructor
        · rintro ⟨e, rest⟩
          intro k from_i in_a
          rcases Nat.eq_or_lt_of_le from_i with same_place | after
          · rw [← same_place, ax, by_, e]
          · exact rest k (by scalar_tac) in_a
        · intro all
          refine ⟨?_, fun k from_next in_a => all k (by scalar_tac) in_a⟩
          have := all i.val (le_refl _) below
          rw [ax, by_] at this
          exact Option.some.inj this
      · -- no place is left: the loop ends with the flag
        have below' : ¬ i < Slice.len a := by scalar_tac
        simp only [below', ite_false]
        refine (WP.spec_ok _).mpr ?_
        rw [← same_answer]
        exact ⟨fun _ => ⟨still, fun k from_i in_a => absurd in_a (by omega)⟩, fun _ => rfl⟩
    · simp only [still]
      refine (WP.spec_ok _).mpr ?_
      rw [← same_answer]
      simp [still]
  · exact ⟨same_len, Iff.rfl⟩

/-- **`same` answers true exactly when two digests are the same bytes**; it always returns. -/
@[step]
theorem same_answers (a b : Slice Std.U8) :
    same a b ⦃ r => r = true ↔ a.val = b.val ⦄ := by
  unfold same
  refine WP.spec_mono (same_loop_answers a b (decide (Slice.len a = Slice.len b)) 0#usize (by
    intro h; simp at h; scalar_tac)) ?_
  intro r answer
  rw [answer]
  simp only [decide_eq_true_eq]
  constructor
  · rintro ⟨same_len, all⟩
    apply List.ext_getElem?
    intro k
    by_cases below : k < a.length
    · exact all k (Nat.zero_le _) below
    · have : k ≥ a.val.length := by simp [Slice.length] at below; omega
      have : k ≥ b.val.length := by scalar_tac
      simp [*]
  · intro same_val
    refine ⟨by scalar_tac, fun k _ _ => by rw [same_val]⟩

/-- **The loop of `accepts`** from the place `i`: it answers true exactly when the flag is true or
a digest from the place `i` on is the one asked. -/
theorem accepts_loop_answers (accepted : Slice (alloc.vec.Vec Std.U8)) (digest : Slice Std.U8)
    (found0 : Bool) (i0 : Std.Usize) :
    accepts_loop accepted digest found0 i0 ⦃ r =>
      r = true ↔ found0 = true ∨ ∃ k, i0.val ≤ k ∧ ∃ d, accepted.val[k]? = some d ∧ d.val = digest.val ⦄ := by
  unfold accepts_loop
  apply loop.spec_decr_nat (fun (q : Bool × Std.Usize) => accepted.length - q.2.val)
    (fun (q : Bool × Std.Usize) =>
      (q.1 = true ∨ ∃ k, q.2.val ≤ k ∧ ∃ d, accepted.val[k]? = some d ∧ d.val = digest.val) ↔
        (found0 = true ∨ ∃ k, i0.val ≤ k ∧ ∃ d, accepted.val[k]? = some d ∧ d.val = digest.val))
  · rintro ⟨found1, i⟩ same_answer
    simp only at same_answer ⊢
    unfold accepts_loop.body
    by_cases still : found1 = true
    · simp only [still, ite_true]
      refine (WP.spec_ok _).mpr ?_
      rw [← same_answer]
      simp [still]
    · obtain rfl : found1 = false := by simpa using still
      simp only [Bool.false_eq_true, ↓reduceIte]
      by_cases below : i.val < accepted.length
      · have below' : i < Slice.len accepted := by scalar_tac
        simp only [below', ite_true]
        step as ⟨ v, is_v ⟩
        simp only [alloc.vec.Vec.deref]
        step as ⟨ found2, is_found2 ⟩
        step as ⟨ next, is_next ⟩
        have at_i : accepted.val[i.val]? = some v := by rw [is_v]; simp [below]
        refine ⟨?_, by scalar_tac⟩
        rw [← same_answer]
        simp only [Bool.false_eq_true, false_or, is_found2]
        constructor
        · rintro (h | ⟨k, from_next, d, is_d, same⟩)
          · exact ⟨i.val, le_refl _, v, at_i, by simpa using h⟩
          · exact ⟨k, by scalar_tac, d, is_d, same⟩
        · rintro ⟨k, from_i, d, is_d, same⟩
          rcases Nat.eq_or_lt_of_le from_i with same_place | after
          · rw [← same_place, at_i] at is_d
            cases is_d
            exact Or.inl (by simpa using same)
          · exact Or.inr ⟨k, by scalar_tac, d, is_d, same⟩
      · have below' : ¬ i < Slice.len accepted := by scalar_tac
        simp only [below', ite_false]
        refine (WP.spec_ok _).mpr ?_
        rw [← same_answer]
        simp only [Bool.false_eq_true, false_or]
        constructor
        · intro h; exact absurd h (by simp)
        · rintro ⟨k, from_i, d, is_d, _⟩
          have := (List.getElem?_eq_some_iff.mp is_d).1
          simp [Slice.length] at below; omega
  · exact Iff.rfl

/-- **`accepts` answers true exactly when the digest is one of the list**; it always returns. -/
@[step]
theorem accepts_answers (accepted : Slice (alloc.vec.Vec Std.U8)) (digest : Slice Std.U8) :
    accepts accepted digest ⦃ r => r = true ↔ ∃ d ∈ accepted.val, d.val = digest.val ⦄ := by
  unfold accepts
  refine WP.spec_mono (accepts_loop_answers accepted digest false 0#usize) ?_
  intro r answer
  rw [answer]
  simp only [Bool.false_eq_true, false_or]
  constructor
  · rintro ⟨k, _, d, is_d, same⟩
    exact ⟨d, List.mem_of_getElem? is_d, same⟩
  · rintro ⟨d, in_list, same⟩
    obtain ⟨k, is_d⟩ := List.mem_iff_getElem?.mp in_list
    exact ⟨k, Nat.zero_le _, d, is_d, same⟩

/-- **The loop of `first_unaccepted`** from the place `i`: it ends at a place `r` from `i` on, where
every layer from `i` up to `r` accepts its digest, and either `r` is the number of digests or the
layer at `r` does not accept its digest. -/
theorem first_unaccepted_loop_answers (accepted : Slice (alloc.vec.Vec (alloc.vec.Vec Std.U8)))
    (measured : Slice (alloc.vec.Vec Std.U8)) (i0 : Std.Usize)
    (as_many : measured.length ≤ accepted.length) (inside : i0.val ≤ measured.length) :
    first_unaccepted_loop accepted measured i0 ⦃ r =>
      i0.val ≤ r.val ∧ r.val ≤ measured.length ∧
      (∀ k (a : alloc.vec.Vec (alloc.vec.Vec Std.U8)) (m : alloc.vec.Vec Std.U8),
        i0.val ≤ k → k < r.val → accepted.val[k]? = some a → measured.val[k]? = some m →
          Accepts a.val m) ∧
      (r.val < measured.length → ∃ (a : alloc.vec.Vec (alloc.vec.Vec Std.U8)) (m : alloc.vec.Vec Std.U8),
        accepted.val[r.val]? = some a ∧ measured.val[r.val]? = some m ∧ ¬ Accepts a.val m) ⦄ := by
  unfold first_unaccepted_loop
  apply loop.spec_decr_nat (fun (i : Std.Usize) => measured.length - i.val)
    (fun (i : Std.Usize) =>
      i0.val ≤ i.val ∧ i.val ≤ measured.length ∧
        ∀ k (a : alloc.vec.Vec (alloc.vec.Vec Std.U8)) (m : alloc.vec.Vec Std.U8),
          i0.val ≤ k → k < i.val → accepted.val[k]? = some a → measured.val[k]? = some m →
            Accepts a.val m)
  · rintro i ⟨from_start, inside_i, read⟩
    unfold first_unaccepted_loop.body
    by_cases below : i.val < measured.length
    · have below' : i < Slice.len measured := by scalar_tac
      simp only [below', ite_true]
      step as ⟨ a, is_a ⟩
      simp only [alloc.vec.Vec.deref]
      step as ⟨ m, is_m ⟩
      step as ⟨ answer, answer_iff ⟩
      have at_a : accepted.val[i.val]? = some a := by
        rw [is_a]; have : i.val < accepted.val.length := by scalar_tac
        simp [this]
      have at_m : measured.val[i.val]? = some m := by rw [is_m]; simp [below]
      have answer_iff' : answer = true ↔ Accepts a.val m := by simpa [Accepts] using answer_iff
      by_cases accepted_here : answer = true
      · simp only [accepted_here, ite_true]
        step as ⟨ next, is_next ⟩
        refine ⟨by scalar_tac, by scalar_tac, ?_, by scalar_tac⟩
        intro k a' m' from_start_k before_next is_a' is_m'
        rcases Nat.eq_or_lt_of_le (show k ≤ i.val by scalar_tac) with same_place | before
        · rw [same_place, at_a] at is_a'
          rw [same_place, at_m] at is_m'
          cases is_a'; cases is_m'
          exact answer_iff'.mp accepted_here
        · exact read k a' m' from_start_k before is_a' is_m'
      · simp only [accepted_here]
        refine (WP.spec_ok _).mpr ?_
        simp only
        refine ⟨from_start, inside_i, read, fun _ => ⟨a, m, at_a, at_m, ?_⟩⟩
        exact fun h => accepted_here (answer_iff'.mpr h)
    · have below' : ¬ i < Slice.len measured := by scalar_tac
      simp only [below', ite_false]
      refine (WP.spec_ok _).mpr ?_
      simp only
      exact ⟨from_start, inside_i, read, fun small => absurd small below⟩
  · exact ⟨le_refl _, inside, fun k a m from_start before => absurd before (by omega)⟩

/-- **`first_unaccepted` answers the place of the first layer that does not accept its digest**, or
the number of digests; it always returns when there are no more digests than layers. -/
@[step]
theorem first_unaccepted_answers (accepted : Slice (alloc.vec.Vec (alloc.vec.Vec Std.U8)))
    (measured : Slice (alloc.vec.Vec Std.U8)) (as_many : measured.length ≤ accepted.length) :
    first_unaccepted accepted measured ⦃ r =>
      r.val ≤ measured.length ∧
      (∀ k (a : alloc.vec.Vec (alloc.vec.Vec Std.U8)) (m : alloc.vec.Vec Std.U8),
        k < r.val → accepted.val[k]? = some a → measured.val[k]? = some m → Accepts a.val m) ∧
      (r.val < measured.length → ∃ (a : alloc.vec.Vec (alloc.vec.Vec Std.U8)) (m : alloc.vec.Vec Std.U8),
        accepted.val[r.val]? = some a ∧ measured.val[r.val]? = some m ∧ ¬ Accepts a.val m) ⦄ := by
  unfold first_unaccepted
  refine WP.spec_mono (first_unaccepted_loop_answers accepted measured 0#usize as_many (by simp)) ?_
  rintro r ⟨_, fits, before, here⟩
  exact ⟨fits, fun k a m below => before k a m (by simp) below, here⟩

/-- What `check_verity` answers, all of it: its answer is `Ok` exactly when the rules say, and it
names the first layer when it is `Unaccepted`. -/
def VerityAnswer (enforce : Bool) (accepted : Slice (alloc.vec.Vec (alloc.vec.Vec Std.U8)))
    (done : Verity) (measured : Slice (alloc.vec.Vec Std.U8)) (fd server lease : Bool)
    (r : core.result.Result Unit VerityRefused) : Prop :=
  (r = core.result.Result.Ok () ↔
        (¬ ((server = true ∨ lease = true) ∧ fd = false)) ∧
        (enforce = false → done = Verity.None ∧ measured.val = []) ∧
        (enforce = true → done ≠ Verity.None ∧ (done = Verity.OnOpen → server = true) ∧
          Positions accepted.val measured.val)) ∧
  ∀ n, r = core.result.Result.Err (VerityRefused.Unaccepted n) →
        (∃ (a : alloc.vec.Vec (alloc.vec.Vec Std.U8)) (m : alloc.vec.Vec Std.U8),
          accepted.val[n.val]? = some a ∧ measured.val[n.val]? = some m ∧
          ¬ Accepts a.val m) ∧
        ∀ (k : Nat) (a : alloc.vec.Vec (alloc.vec.Vec Std.U8)) (m : alloc.vec.Vec Std.U8),
          k < n.val → accepted.val[k]? = some a → measured.val[k]? = some m → Accepts a.val m

/-- The test of `check_verity` for digests that were not asked to be enforced: nothing may have
been measured. -/
theorem the_test_of_nothing_measured (accepted : Slice (alloc.vec.Vec (alloc.vec.Vec Std.U8)))
    (measured : Slice (alloc.vec.Vec Std.U8)) :
    (if measured.val = [] then ok (core.result.Result.Ok ())
      else ok (core.result.Result.Err VerityRefused.NotAsked) :
        Result (core.result.Result Unit VerityRefused)) ⦃ r =>
      (r = core.result.Result.Ok () ↔ measured.val = []) ∧
      ∀ n, r = core.result.Result.Err (VerityRefused.Unaccepted n) →
        (∃ (a : alloc.vec.Vec (alloc.vec.Vec Std.U8)) (m : alloc.vec.Vec Std.U8),
          accepted.val[n.val]? = some a ∧ measured.val[n.val]? = some m ∧ ¬ Accepts a.val m) ∧
        ∀ (k : Nat) (a : alloc.vec.Vec (alloc.vec.Vec Std.U8)) (m : alloc.vec.Vec Std.U8),
          k < n.val → accepted.val[k]? = some a → measured.val[k]? = some m → Accepts a.val m ⦄ := by
  split
  next empty =>
    refine (WP.spec_ok _).mpr ⟨by simp [empty], fun n is_n => (by cases is_n)⟩
  next empty =>
    refine (WP.spec_ok _).mpr ⟨by simp [empty], fun n is_n => (by cases is_n)⟩

/-- The last tests of `check_verity`, once something enforces the digests: there are as many
measured digests as layers, and each is accepted by its layer; else the first that is not is named. -/
theorem the_test_of_the_positions (accepted : Slice (alloc.vec.Vec (alloc.vec.Vec Std.U8)))
    (measured : Slice (alloc.vec.Vec Std.U8)) :
    (if measured.val.length = accepted.val.length then do
        let n ← first_unaccepted accepted measured
        if n.val < measured.val.length then ok (core.result.Result.Err (VerityRefused.Unaccepted n))
        else ok (core.result.Result.Ok ())
      else ok (core.result.Result.Err VerityRefused.Count) :
        Result (core.result.Result Unit VerityRefused)) ⦃ r =>
      (r = core.result.Result.Ok () ↔ Positions accepted.val measured.val) ∧
      ∀ n, r = core.result.Result.Err (VerityRefused.Unaccepted n) →
        (∃ (a : alloc.vec.Vec (alloc.vec.Vec Std.U8)) (m : alloc.vec.Vec Std.U8),
          accepted.val[n.val]? = some a ∧ measured.val[n.val]? = some m ∧ ¬ Accepts a.val m) ∧
        ∀ (k : Nat) (a : alloc.vec.Vec (alloc.vec.Vec Std.U8)) (m : alloc.vec.Vec Std.U8),
          k < n.val → accepted.val[k]? = some a → measured.val[k]? = some m → Accepts a.val m ⦄ := by
  split
  next same_len =>
    have as_many : measured.length ≤ accepted.length := by simp [Slice.length]; omega
    step as ⟨ n, fits, before, here ⟩
    by_cases found : n.val < measured.val.length
    · simp only [found, ite_true]
      refine (WP.spec_ok _).mpr ⟨?_, ?_⟩
      · refine ⟨fun h => (by cases h), ?_⟩
        rintro ⟨_, all⟩
        obtain ⟨a, m, ha, hm, bad⟩ := here (by simpa [Slice.length] using found)
        exact absurd (all n.val a m ha hm) bad
      · intro n' is_n'
        cases is_n'
        exact ⟨here (by simpa [Slice.length] using found), fun k a m lt => before k a m lt⟩
    · simp only [found, ite_false]
      refine (WP.spec_ok _).mpr ⟨?_, ?_⟩
      · refine ⟨fun _ => ⟨same_len, fun i a m ha hm => ?_⟩, fun _ => rfl⟩
        have := (List.getElem?_eq_some_iff.mp hm).1
        exact before i a m (by simp [Slice.length] at fits; omega) ha hm
      · intro n' is_n'; cases is_n'
  next same_len =>
    refine (WP.spec_ok _).mpr ⟨?_, ?_⟩
    · exact ⟨fun h => (by cases h), fun ⟨same, _⟩ => absurd same same_len⟩
    · intro n' is_n'; cases is_n'

theorem check_verity_answers (enforce : Bool)
    (accepted : Slice (alloc.vec.Vec (alloc.vec.Vec Std.U8))) (done : Verity)
    (measured : Slice (alloc.vec.Vec Std.U8)) (fd server lease : Bool) :
    check_verity enforce accepted done measured (fd, server, lease) ⦃ r =>
      VerityAnswer enforce accepted done measured fd server lease r ⦄ := by
  unfold check_verity
  cases enforce <;> cases fd <;> cases server <;> cases lease <;> cases done <;>
    simp [Verity.Insts.CoreCmpPartialEqVerity.eq, Verity.read_discriminant, VerityAnswer]
  all_goals first
    | refine WP.spec_mono (the_test_of_nothing_measured accepted measured) ?_
    | refine WP.spec_mono (the_test_of_the_positions accepted measured) ?_
  all_goals intro r answer; simpa using answer

end AnswerCore
