-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what the loop of `holder` answers, and from it that `holder` answers the
-- one peer that claims a subnet, unless it is the node (`ASubnetIsRoutedToItsOnlyClaimant`).  The
-- loop goes through the claims, remembers the last claimant it saw and whether it saw a second one.
-- Why it is needed: the claims about `inbound` and about the routes read `holder` as `RoutedTo`.
-- Read before this file: Spec.lean.
-- Notation: `loop body x ⦃ post ⦄` reads: the loop returns and its answer satisfies `post`.
-- `step as ⟨ x, is_x ⟩` goes through one line of the Rust function; `scalar_tac` proves a fact about
-- the numbers of the machine by arithmetic; `l.take i` is the first `i` elements of `l`;
-- `l.getLast?` is the last element of `l`, if there is one.
import OverlayRouteCore.Spec
import OverlayRouteCore.ReturnedAnswers

open Aeneas Aeneas.Std Result velarx_overlay_route_core

namespace OverlayRouteCore

noncomputable section

/-- The claimants among the first `i` claims. -/
def ClaimantsBefore (claims : List Claim) (subnet : Nat) (i : Nat) : List Std.U64 :=
  Claimants (claims.take i) subnet

/-- The claimants among the first `i + 1` claims are those among the first `i` and, if the claim at `i` is on the subnet, its peer. -/
theorem claimants_before_next (claims : List Claim) (subnet i : Nat) (c : Claim)
    (at_i : claims[i]? = some c) :
    ClaimantsBefore claims subnet (i + 1) =
      ClaimantsBefore claims subnet i ++ (if c.subnet.val = subnet then [c.peer] else []) := by
  unfold ClaimantsBefore Claimants
  rw [List.take_add_one, at_i]
  simp only [Option.toList, List.filter_append, List.map_append]
  by_cases h : c.subnet.val = subnet <;> simp [h]

/-- From the end of the claims on, the claimants are all of them. -/
theorem claimants_before_all (claims : List Claim) (subnet i : Nat) (all : claims.length ≤ i) :
    ClaimantsBefore claims subnet i = Claimants claims subnet := by
  unfold ClaimantsBefore
  rw [List.take_of_length_le all]

/-- **The loop of `holder`**, from the first claim with nothing seen, answers the last claimant of the subnet and whether there are two or more; it always returns. -/
theorem holder_loop_answers (claims : Slice Claim) (subnet : Std.U32) :
    holder_loop claims subnet none false 0#usize ⦃ r =>
      r.1 = (Claimants claims.val subnet.val).getLast? ∧
      r.2 = decide (2 ≤ (Claimants claims.val subnet.val).length) ⦄ := by
  unfold holder_loop
  apply loop.spec_decr_nat
    (fun (q : Option Std.U64 × Bool × Std.Usize) => claims.length - q.2.2.val)
    (fun (q : Option Std.U64 × Bool × Std.Usize) =>
      q.2.2.val ≤ claims.length ∧
      q.1 = (ClaimantsBefore claims.val subnet.val q.2.2.val).getLast? ∧
      q.2.1 = decide (2 ≤ (ClaimantsBefore claims.val subnet.val q.2.2.val).length))
  · rintro ⟨found, many, i⟩ ⟨le, found_is, many_is⟩
    simp only at le found_is many_is ⊢
    unfold holder_loop.body
    have len : claims.length = claims.val.length := rfl
    by_cases below : i.val < claims.length
    · have below' : i < Slice.len claims := by scalar_tac
      simp only [below', ite_true]
      step as ⟨ c, is_c ⟩
      have at_i : claims.val[i.val]? = some c := by
        rw [is_c]; exact List.getElem?_eq_getElem below
      have next := claimants_before_next claims.val subnet.val i.val c at_i
      by_cases same : c.subnet = subnet
      · -- the claim is on the subnet: its peer is the last claimant, and a second one if any came before
        have same' : c.subnet.val = subnet.val := by rw [same]
        simp only [same, ite_true]
        have found_some :
            found.isSome = true ↔ ClaimantsBefore claims.val subnet.val i.val ≠ [] := by
          rw [found_is]; cases h : ClaimantsBefore claims.val subnet.val i.val <;> simp
        by_cases some_before : found.isSome = true
        · simp only [some_before, ite_true, bind_ok]
          step as ⟨ i2, is_i2 ⟩
          refine ⟨by scalar_tac, ?_, ?_, by scalar_tac⟩
          · rw [is_i2, next]; simp [same']
          · have not_empty := found_some.mp some_before
            have long : 1 ≤ (ClaimantsBefore claims.val subnet.val i.val).length :=
              List.length_pos_iff.mpr not_empty
            rw [is_i2, next]
            simp [same']
            omega
        · simp only [some_before, Bool.false_eq_true, ite_false, bind_ok]
          step as ⟨ i2, is_i2 ⟩
          have empty : ClaimantsBefore claims.val subnet.val i.val = [] := by
            by_contra not_empty
            exact some_before (found_some.mpr not_empty)
          refine ⟨by scalar_tac, ?_, ?_, by scalar_tac⟩
          · rw [is_i2, next]; simp [same']
          · rw [is_i2, next]
            simp [same', empty]
            simpa [empty] using many_is
      · -- another subnet: nothing changes
        have same' : ¬ c.subnet.val = subnet.val := fun h => same (UScalar.eq_of_val_eq h)
        simp only [same, ite_false, bind_ok]
        step as ⟨ i2, is_i2 ⟩
        refine ⟨by scalar_tac, ?_, ?_, by scalar_tac⟩
        · rw [is_i2, next]; simp [same', found_is]
        · rw [is_i2, next]; simp [same', many_is]
    · -- no claim left: the answer is what the loop holds
      have below' : ¬ i < Slice.len claims := by scalar_tac
      simp only [below', ite_false]
      refine (WP.spec_ok _).mpr ?_
      have all : claims.val.length ≤ i.val := by omega
      rw [claimants_before_all claims.val subnet.val i.val all] at found_is many_is
      exact ⟨found_is, many_is⟩
  · simp [ClaimantsBefore, Claimants]

/-- A list whose last element is `peer` and that is not longer than one is `[peer]`. -/
theorem single_of_last (l : List Std.U64) (peer : Std.U64) (last : l.getLast? = some peer)
    (short : ¬ 2 ≤ l.length) : l = [peer] := by
  match l, last, short with
  | [], last, _ => simp at last
  | [x], last, _ => simpa using last
  | _ :: _ :: _, _, short => simp at short

/-- **`holder` answers the only peer that claims the subnet**, unless it is the node (`ASubnetIsRoutedToItsOnlyClaimant`): the last claimant is the only one when there is no second, and the node's own subnet is routed to nobody. -/
theorem a_subnet_is_routed_to_its_only_claimant : ASubnetIsRoutedToItsOnlyClaimant := by
  intro claims node subnet
  unfold holder
  obtain ⟨⟨found, many⟩, is_loop, found_is, many_is⟩ :=
    returned_answer (holder_loop_answers claims subnet)
  simp only at found_is many_is
  rw [is_loop]
  simp only [bind_ok]
  cases found with
  | none =>
    refine (WP.spec_ok _).mpr ?_
    intro p
    have empty : Claimants claims.val subnet.val = [] := by
      exact List.getLast?_eq_none_iff.mp found_is.symm
    simp [RoutedTo, empty]
  | some peer =>
    by_cases several : many = true
    · have long : 2 ≤ (Claimants claims.val subnet.val).length := by simpa [several] using many_is
      simp only [several]
      refine (WP.spec_ok _).mpr ?_
      intro p
      simp only [reduceCtorEq, false_iff, RoutedTo]
      rintro ⟨is_one, _⟩
      simp [is_one] at long
    · have no_many : many = false := by simpa using several
      rw [no_many] at many_is
      have short : ¬ 2 ≤ (Claimants claims.val subnet.val).length := by simpa using many_is.symm
      have single : Claimants claims.val subnet.val = [peer] :=
        single_of_last _ peer found_is.symm short
      subst no_many
      show (if (peer != node) = true then ok (some peer) else ok none) ⦃ _ ⦄
      by_cases is_node : peer = node
      · subst is_node
        simp only [bne_self_eq_false, Bool.false_eq_true, ite_false]
        refine (WP.spec_ok _).mpr ?_
        intro p
        simp [RoutedTo, single]
        intro h; simp [← h]
      · simp only [bne_iff_ne, ne_eq, is_node, not_false_eq_true, ite_true]
        refine (WP.spec_ok _).mpr ?_
        intro p
        simp [RoutedTo, single, eq_comm]
        rintro rfl h
        exact is_node (UScalar.eq_of_val_eq h).symm

end

end OverlayRouteCore
