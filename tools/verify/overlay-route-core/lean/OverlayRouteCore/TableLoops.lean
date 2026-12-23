-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `without` answers (the claims that are not a peer's), and from it the
-- claims of Spec.lean about `claim` and `remove`: they change the entries of their peer only, so a
-- peer never has two claims and the claim of the node never changes.
-- Why it is needed: the routes are read from the claims; a table in which a peer could take two
-- subnets, or take the node's, would route packets of a victim to the wrong peer.
-- Read before this file: Spec.lean, HolderLoop.lean.
-- Notation: `loop body x ⦃ post ⦄` reads: the loop returns and its answer satisfies `post`;
-- `step as ⟨ x ⟩` goes through one line of the Rust function; `l.filter p` keeps the elements of `l`
-- that satisfy `p`; `l.Nodup` reads: no element of `l` twice.
import OverlayRouteCore.Spec
import OverlayRouteCore.ReturnedAnswers
import OverlayRouteCore.HolderLoop

open Aeneas Aeneas.Std Result velarx_overlay_route_core

namespace OverlayRouteCore

noncomputable section

/-- **`without`** answers the claims that are not `peer`'s, in order. -/
@[step]
theorem without_loop_answers (claims : Slice Claim) (peer : Std.U64) :
    without claims peer ⦃ r =>
      r.val = claims.val.filter fun c => decide (c.peer ≠ peer) ⦄ := by
  unfold without without_loop
  apply loop.spec_decr_nat
    (fun (q : alloc.vec.Vec Claim × Std.Usize) => claims.length - q.2.val)
    (fun (q : alloc.vec.Vec Claim × Std.Usize) =>
      q.2.val ≤ claims.length ∧
      q.1.val = (claims.val.take q.2.val).filter fun c => decide (c.peer ≠ peer))
  · rintro ⟨kept, i⟩ ⟨le, kept_is⟩
    simp only at le kept_is ⊢
    unfold without_loop.body
    have len : claims.length = claims.val.length := rfl
    by_cases below : i.val < claims.length
    · have below' : i < Slice.len claims := by scalar_tac
      simp only [below', ite_true]
      step as ⟨ c, is_c ⟩
      have at_i : claims.val[i.val]? = some c := by
        rw [is_c]; exact List.getElem?_eq_getElem below
      have next : (claims.val.take (i.val + 1)).filter (fun c => decide (c.peer ≠ peer)) =
          (claims.val.take i.val).filter (fun c => decide (c.peer ≠ peer)) ++
            (if c.peer ≠ peer then [c] else []) := by
        rw [List.take_add_one, at_i]
        simp only [Option.toList, List.filter_append, List.filter_cons, List.filter_nil]
        by_cases h : c.peer = peer <;> simp [h]
      by_cases mine : c.peer = peer
      · have not_kept : ¬ c.peer ≠ peer := fun h => h mine
        have differ : ¬ (c.peer != peer) = true := by simp [mine]
        simp only [differ, Bool.false_eq_true, ite_false, bind_ok]
        step as ⟨ i2, is_i2 ⟩
        refine ⟨by scalar_tac, ?_, by scalar_tac⟩
        rw [is_i2, next, kept_is]; simp [not_kept]
      · have differ : (c.peer != peer) = true := by simp [mine]
        have room : kept.length < Std.Usize.max := by
          have : kept.val.length ≤ i.val := by
            rw [kept_is]
            exact (List.length_filter_le _ _).trans (List.length_take_le _ _)
          scalar_tac
        simp only [differ, ite_true]
        step as ⟨ kept1, is_kept1 ⟩
        step as ⟨ i2, is_i2 ⟩
        refine ⟨by scalar_tac, ?_, by scalar_tac⟩
        rw [is_i2, next, is_kept1, kept_is]; simp [mine]
    · have below' : ¬ i < Slice.len claims := by scalar_tac
      simp only [below', ite_false]
      refine (WP.spec_ok _).mpr ?_
      simp only
      rw [kept_is, List.take_of_length_le (by omega)]
  · simp [alloc.vec.Vec.new]

/-- A vector and what `deref` makes of it (a slice) hold the same list. -/
@[simp]
theorem deref_val {α : Type} (v : alloc.vec.Vec α) : (alloc.vec.Vec.deref v).val = v.val := by
  simp [alloc.vec.Vec.deref]

/-- **`claim` and `remove` change only the entries of their peer** (`AChangeTouchesOnlyItsPeer`): what the claim of the node itself and the entries of the other peers are is the same list. -/
theorem a_change_touches_only_its_peer : AChangeTouchesOnlyItsPeer := by
  constructor
  · intro claims node peer subnet room
    unfold claim
    by_cases mine : peer = node
    · simp only [mine, ite_true]
      exact (WP.spec_ok _).mpr rfl
    · simp only [mine, ite_false]
      step as ⟨ next, next_is ⟩
      have next_room : next.length < Std.Usize.max := by
        have : next.val.length ≤ claims.val.length := by
          rw [next_is, deref_val]; exact List.length_filter_le _ (claims.val)
        scalar_tac
      step as ⟨ next1, next1_is ⟩
      simp only [next1_is, next_is, WithoutPeer, deref_val]
  · intro claims node peer
    unfold remove
    by_cases mine : peer = node
    · simp only [mine, ite_true]
      exact (WP.spec_ok _).mpr rfl
    · simp only [mine, ite_false]
      step as ⟨ next, next_is ⟩
      simp only [next_is, WithoutPeer, deref_val]

/-- Without the entries of `peer`, a list of claims still has no peer twice. -/
theorem without_peer_nodup (claims : List Claim) (peer : Std.U64)
    (nodup : (claims.map fun c => c.peer).Nodup) :
    ((WithoutPeer claims peer).map fun c => c.peer).Nodup :=
  nodup.sublist ((List.filter_sublist).map _)

/-- **A peer has one claim at most** after `claim` and `remove` (`APeerHasOneClaimAtMost`): what is left of the table has none twice, and the new entry is of a peer that is not in it. -/
theorem a_peer_has_one_claim_at_most : APeerHasOneClaimAtMost := by
  constructor
  · intro claims node peer subnet room nodup
    refine WP.spec_mono (a_change_touches_only_its_peer.1 claims node peer subnet room) ?_
    intro r shape
    rw [shape]
    by_cases mine : peer = node
    · simpa [mine] using nodup
    · simp only [mine, ite_false, List.map_append, List.map_cons, List.map_nil]
      refine List.nodup_append.mpr ⟨without_peer_nodup _ _ nodup, List.nodup_singleton _, ?_⟩
      intro p listed q is_q
      simp only [List.mem_singleton] at is_q
      subst is_q
      simp only [WithoutPeer, List.mem_map, List.mem_filter, decide_eq_true_eq] at listed
      obtain ⟨c, ⟨_, differs⟩, is_p⟩ := listed
      rintro rfl
      exact differs is_p
  · intro claims node peer nodup
    refine WP.spec_mono (a_change_touches_only_its_peer.2 claims node peer) ?_
    intro r shape
    rw [shape]
    by_cases mine : peer = node
    · simpa [mine] using nodup
    · simpa [mine] using without_peer_nodup _ _ nodup

/-- **The claim of the node never changes** (`TheNodesOwnClaimNeverChanges`): a change about another peer keeps the entries of the node, and one about the node itself changes nothing. -/
theorem the_nodes_own_claim_never_changes : TheNodesOwnClaimNeverChanges := by
  have kept : ∀ (claims : List Claim) (node peer : Std.U64), peer ≠ node →
      (WithoutPeer claims peer).filter (fun c => decide (c.peer = node)) =
        claims.filter fun c => decide (c.peer = node) := by
    intro claims node peer differ
    simp only [WithoutPeer, List.filter_filter]
    apply List.filter_congr
    intro c _
    by_cases is_node : c.peer = node
    · have this' : ¬ node.val = peer.val := fun h => differ (UScalar.eq_of_val_eq h).symm
      simp [is_node, this']
    · simp [is_node]
  constructor
  · intro claims node peer subnet room
    refine WP.spec_mono (a_change_touches_only_its_peer.1 claims node peer subnet room) ?_
    intro r shape
    rw [shape]
    by_cases mine : peer = node
    · simp [mine]
    · simp only [mine, ite_false, List.filter_append, kept _ _ _ mine]
      simp [mine]
  · intro claims node peer
    refine WP.spec_mono (a_change_touches_only_its_peer.2 claims node peer) ?_
    intro r shape
    rw [shape]
    by_cases mine : peer = node
    · simp [mine]
    · simp only [mine, ite_false, kept _ _ _ mine]

end

end OverlayRouteCore
