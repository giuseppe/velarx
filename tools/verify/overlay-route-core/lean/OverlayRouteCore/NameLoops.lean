-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what the loops of `routes` and `settle` answer, and from it the claims of
-- Spec.lean about the routes the names are read from and about which record answers a name.
-- Why it is needed: a name that answers from a record without a route points a container at an
-- address no packet of its peer reaches, and a name that changes hands when its owner is unrouted
-- lets a member take a name from the node that had it.
-- Read before this file: Spec.lean, HolderLoop.lean.
-- Notation: `loop body x ⦃ post ⦄` reads: the loop returns and its answer satisfies `post`;
-- `step as ⟨ x ⟩` goes through one line of the Rust function; `l.take i` is the first `i` elements of
-- `l`; `c ∈ l` reads: `c` is an element of `l`.
import OverlayRouteCore.Spec
import OverlayRouteCore.ReturnedAnswers
import OverlayRouteCore.HolderLoop

open Aeneas Aeneas.Std Result velarx_overlay_route_core

namespace OverlayRouteCore

noncomputable section

/-- **The loop of `routes`**, from the first claim with nothing kept, answers the claims of the table
that are `RoutedTo` their peer; it always returns. -/
theorem routes_answers (claims : Slice Claim) (node : Std.U64) :
    routes claims node ⦃ r => ∀ c, c ∈ r.val ↔
      (c ∈ claims.val ∧ RoutedTo claims.val node c.subnet.val c.peer) ⦄ := by
  unfold routes routes_loop
  apply loop.spec_decr_nat
    (fun (q : alloc.vec.Vec Claim × Std.Usize) => claims.length - q.2.val)
    (fun (q : alloc.vec.Vec Claim × Std.Usize) =>
      q.2.val ≤ claims.length ∧ q.1.length ≤ q.2.val ∧
      ∀ c, c ∈ q.1.val ↔
        (c ∈ claims.val.take q.2.val ∧ RoutedTo claims.val node c.subnet.val c.peer))
  · rintro ⟨kept, i⟩ ⟨le, short, kept_is⟩
    simp only at le short kept_is ⊢
    unfold routes_loop.body
    have len : claims.length = claims.val.length := rfl
    by_cases below : i.val < claims.length
    · have below' : i < Slice.len claims := by scalar_tac
      simp only [below', ite_true]
      step as ⟨ c, is_c ⟩
      have at_i : claims.val[i.val]? = some c := by
        rw [is_c]; exact List.getElem?_eq_getElem below
      have next : claims.val.take (i.val + 1) = claims.val.take i.val ++ [c] := by
        rw [List.take_add_one, at_i]; rfl
      obtain ⟨o, is_o, o_is⟩ :=
        returned_answer (a_subnet_is_routed_to_its_only_claimant claims node c.subnet)
      rw [is_o]
      simp only [bind_ok]
      have same : (o = some c.peer) ↔ RoutedTo claims.val node c.subnet.val c.peer := o_is c.peer
      -- the claims kept after this one: those before it, and this one when it is routed
      have grown : ∀ (out : alloc.vec.Vec Claim) (kept_now : Prop),
          (kept_now ↔ RoutedTo claims.val node c.subnet.val c.peer) →
          (∀ c', c' ∈ out.val ↔ (c' ∈ claims.val.take i.val ∧
            RoutedTo claims.val node c'.subnet.val c'.peer)) →
          ∀ c', (c' ∈ out.val ∨ (kept_now ∧ c' = c)) ↔
            (c' ∈ claims.val.take (i.val + 1) ∧
              RoutedTo claims.val node c'.subnet.val c'.peer) := by
        intro out kept_now now before c'
        rw [before c', next]
        by_cases is_c' : c' = c
        · subst is_c'
          simp [now] <;> tauto
        · simp [is_c']
      cases o with
      | none =>
        simp only [bind_ok, Bool.false_eq_true, ite_false]
        step as ⟨ i2, is_i2 ⟩
        have not_routed : ¬ RoutedTo claims.val node c.subnet.val c.peer := by
          rw [← same]; simp
        refine ⟨by scalar_tac, by scalar_tac, ?_, by scalar_tac⟩
        intro c'
        rw [is_i2, ← grown kept (RoutedTo claims.val node c.subnet.val c.peer) Iff.rfl kept_is c']
        simp [not_routed]
      | some p =>
        by_cases mine : p = c.peer
        · have routed : RoutedTo claims.val node c.subnet.val c.peer := by
            rw [← same]; simp [mine]
          have room : kept.length < Std.Usize.max := by scalar_tac
          simp only [mine, bind_ok, decide_true, ite_true]
          step as ⟨ kept1, is_kept1 ⟩
          step as ⟨ i2, is_i2 ⟩
          refine ⟨by scalar_tac, by scalar_tac, ?_, by scalar_tac⟩
          intro c'
          rw [is_i2, ← grown kept _ Iff.rfl kept_is c', is_kept1]
          simp [routed]
        · have not_routed : ¬ RoutedTo claims.val node c.subnet.val c.peer := by
            rw [← same]; simp [mine]
          simp only [mine, decide_false, Bool.false_eq_true, ite_false, bind_ok]
          step as ⟨ i2, is_i2 ⟩
          refine ⟨by scalar_tac, by scalar_tac, ?_, by scalar_tac⟩
          intro c'
          rw [is_i2, ← grown kept _ Iff.rfl kept_is c']
          simp [not_routed]
    · have below' : ¬ i < Slice.len claims := by scalar_tac
      simp only [below', ite_false]
      refine (WP.spec_ok _).mpr ?_
      intro c
      rw [kept_is c, List.take_of_length_le (by omega)]
  · simp [alloc.vec.Vec.new]

/-- **The routes are the claims nobody contests** (`TheRoutesAreTheClaimsNobodyContests`). -/
theorem the_routes_are_the_claims_nobody_contests : TheRoutesAreTheClaimsNobodyContests :=
  routes_answers

/-- **The loop of `settle`** that looks for an owner answers whether some record is the owner's. -/
theorem settle_owned_answers (records : Slice NameClaim) :
    settle_loop0 records false 0#usize ⦃ r => r = true ↔ HasOwner records.val ⦄ := by
  unfold settle_loop0
  apply loop.spec_decr_nat
    (fun (q : Bool × Std.Usize) => records.length - q.2.val)
    (fun (q : Bool × Std.Usize) =>
      q.2.val ≤ records.length ∧
      (q.1 = true ↔ ∃ r ∈ records.val.take q.2.val, r.owners = true))
  · rintro ⟨owned, i⟩ ⟨le, owned_is⟩
    simp only at le owned_is ⊢
    unfold settle_loop0.body
    have len : records.length = records.val.length := rfl
    by_cases below : i.val < records.length
    · have below' : i < Slice.len records := by scalar_tac
      simp only [below', ite_true]
      step as ⟨ c, is_c ⟩
      have at_i : records.val[i.val]? = some c := by
        rw [is_c]; exact List.getElem?_eq_getElem below
      have next : records.val.take (i.val + 1) = records.val.take i.val ++ [c] := by
        rw [List.take_add_one, at_i]; rfl
      by_cases owns : c.owners = true
      · simp only [owns, ite_true, bind_ok]
        step as ⟨ i2, is_i2 ⟩
        refine ⟨by scalar_tac, ?_, by scalar_tac⟩
        rw [is_i2, next]
        simp [owns]
      · simp only [owns, Bool.false_eq_true, ite_false, bind_ok]
        step as ⟨ i2, is_i2 ⟩
        refine ⟨by scalar_tac, ?_, by scalar_tac⟩
        rw [is_i2, next, owned_is]
        simp [owns]
    · have below' : ¬ i < Slice.len records := by scalar_tac
      simp only [below', ite_false]
      refine (WP.spec_ok _).mpr ?_
      simp only
      rw [owned_is, List.take_of_length_le (by omega)]
      simp [HasOwner]
  · simp

/-- A place that may answer, with none before it that may, is the one `settle` stops at: it is the first. -/
theorem stops_at_the_first (records : List NameClaim) (i : Std.Usize)
    (here : MayAnswer records i.val) (before : ∀ j, j < i.val → ¬ MayAnswer records j) :
    ∀ j : Std.Usize, some i = some j ↔
      (MayAnswer records j.val ∧ ∀ k, k < j.val → ¬ MayAnswer records k) := by
  intro j
  constructor
  · intro h
    have : i = j := by simpa using h
    subst this
    exact ⟨here, before⟩
  · rintro ⟨may_j, first_j⟩
    have : i = j := by
      apply UScalar.eq_of_val_eq
      by_contra differ
      rcases Nat.lt_or_gt_of_ne differ with less | more
      · exact first_j i.val less here
      · exact before j.val more may_j
    rw [this]

/-- **The loop of `settle`** that looks for the record, given whether the owner has one, answers
the first record that may answer. -/
theorem settle_record_answers (records : Slice NameClaim) (owned : Bool)
    (owned_is : owned = true ↔ HasOwner records.val) :
    settle_loop1 records owned 0#usize ⦃ r => ∀ i : Std.Usize,
      r = some i ↔ (MayAnswer records.val i.val ∧ ∀ j, j < i.val → ¬ MayAnswer records.val j) ⦄ := by
  unfold settle_loop1
  apply loop.spec_decr_nat
    (fun (i : Std.Usize) => records.length - i.val)
    (fun (i : Std.Usize) => i.val ≤ records.length ∧ ∀ j, j < i.val → ¬ MayAnswer records.val j)
  · intro i ⟨le, before⟩
    unfold settle_loop1.body
    have len : records.length = records.val.length := rfl
    by_cases below : i.val < records.length
    · have below' : i < Slice.len records := by scalar_tac
      simp only [below', ite_true]
      step as ⟨ c, is_c ⟩
      have at_i : records.val[i.val]? = some c := by
        rw [is_c]; exact List.getElem?_eq_getElem below
      -- the record here may answer exactly when it answers and is the owner's or there is no owner
      have may : MayAnswer records.val i.val ↔
          (c.answers = true ∧ (c.owners = true ∨ owned = false)) := by
        unfold MayAnswer
        rw [at_i]
        have : ¬ HasOwner records.val ↔ owned = false := by
          rw [← owned_is]; simp
        simp [this]
      by_cases answers : c.answers = true
      · by_cases owns : c.owners = true
        · simp only [answers, owns, ite_true]
          exact (WP.spec_ok _).mpr (stops_at_the_first _ i (may.mpr ⟨answers, Or.inl owns⟩) before)
        · by_cases alone : owned = true
          · simp only [answers, owns, alone, Bool.false_eq_true, ite_true, ite_false]
            step as ⟨ i2, is_i2 ⟩
            refine ⟨by scalar_tac, ?_, by scalar_tac⟩
            intro j below_j
            by_cases same : j = i.val
            · subst same
              intro h
              rcases may.mp h with ⟨_, h | h⟩ <;> simp_all
            · exact before j (by scalar_tac)
          · have no_owner : owned = false := by simpa using alone
            simp only [answers, owns, alone, Bool.false_eq_true, ite_true, ite_false]
            exact (WP.spec_ok _).mpr
              (stops_at_the_first _ i (may.mpr ⟨answers, Or.inr no_owner⟩) before)
      · simp only [answers, Bool.false_eq_true, ite_false, bind_ok]
        step as ⟨ i2, is_i2 ⟩
        refine ⟨by scalar_tac, ?_, by scalar_tac⟩
        intro j below_j
        by_cases same : j = i.val
        · subst same
          intro h
          exact answers (may.mp h).1
        · exact before j (by scalar_tac)
    · -- no record left: none may answer, for each place is before the end
      have below' : ¬ i < Slice.len records := by scalar_tac
      simp only [below', ite_false]
      refine (WP.spec_ok _).mpr ?_
      intro j
      simp only [reduceCtorEq, false_iff, not_and]
      intro may_j _
      obtain ⟨r, is_r, _⟩ := may_j
      have inside := (List.getElem?_eq_some_iff.mp is_r).1
      have ge : records.val.length ≤ i.val := by scalar_tac
      exact before j.val (by omega) ⟨r, is_r, ‹_›⟩
  · exact ⟨by scalar_tac, fun j h => absurd h (by simp)⟩

/-- **`settle` answers the first record that may answer** (`TheNameAnswersFromTheFirstRecordThatMay`):
the two loops, the first finds out whether the owner has a record, the second takes the first record that answers and is the owner's, or any when there is no owner. -/
theorem the_name_answers_from_the_first_record_that_may :
    TheNameAnswersFromTheFirstRecordThatMay := by
  intro records
  unfold settle
  obtain ⟨owned, is_owned, owned_is⟩ := returned_answer (settle_owned_answers records)
  rw [is_owned]
  simp only [bind_ok]
  exact settle_record_answers records owned owned_is

/-- **A name answers only from a record that answers** (`ANameAnswersOnlyFromARecordThatAnswers`). -/
theorem a_name_answers_only_from_a_record_that_answers :
    ANameAnswersOnlyFromARecordThatAnswers := by
  intro records
  refine WP.spec_mono (the_name_answers_from_the_first_record_that_may records) ?_
  intro r first i is_i
  obtain ⟨c, at_i, answers, _⟩ := ((first i).mp is_i).1
  exact ⟨c, at_i, answers⟩

/-- **A name is not taken from its owner** (`ANameIsNotTakenFromItsOwner`): the record that answers is the owner's, since there is an owner's. -/
theorem a_name_is_not_taken_from_its_owner : ANameIsNotTakenFromItsOwner := by
  intro records
  refine WP.spec_mono (the_name_answers_from_the_first_record_that_may records) ?_
  intro r first has_owner i is_i
  obtain ⟨c, at_i, _, owner_or_alone⟩ := ((first i).mp is_i).1
  rcases owner_or_alone with owns | alone
  · exact ⟨c, at_i, owns⟩
  · exact absurd has_owner alone

end

end OverlayRouteCore
