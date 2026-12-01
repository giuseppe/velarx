-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: that the loops of the table of the claims return (`claimed`, `contains`,
-- `missing`, `holders`), what `without` answers (the claims that are not a peer's), and from it the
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

/-- **The loop of `claimed`** returns, whatever the claims. -/
@[step]
theorem claimed_returns (claims : Slice Claim) (peer : Std.U64) :
    claimed claims peer ⦃ _ => True ⦄ := by
  unfold claimed claimed_loop
  apply loop.spec_decr_nat (fun (i : Std.Usize) => claims.length - i.val) (fun _ => True)
  · intro i _
    unfold claimed_loop.body
    by_cases below : i.val < claims.length
    · have below' : i < Slice.len claims := by scalar_tac
      simp only [below', ite_true]
      step as ⟨ c, _ ⟩
      by_cases mine : c.peer = peer
      · simp only [mine, ite_true]
        exact (WP.spec_ok _).mpr trivial
      · simp only [mine, ite_false]
        step as ⟨ i2, is_i2 ⟩
        scalar_tac
    · have below' : ¬ i < Slice.len claims := by scalar_tac
      simp only [below', ite_false]
      exact (WP.spec_ok _).mpr trivial
  · trivial

/-- **The loop of `contains`** returns, whatever the peers. -/
@[step]
theorem contains_returns (peers : Slice Std.U64) (peer : Std.U64) :
    contains peers peer ⦃ _ => True ⦄ := by
  unfold contains contains_loop
  apply loop.spec_decr_nat (fun (i : Std.Usize) => peers.length - i.val) (fun _ => True)
  · intro i _
    unfold contains_loop.body
    by_cases below : i.val < peers.length
    · have below' : i < Slice.len peers := by scalar_tac
      simp only [below', ite_true]
      step as ⟨ c, _ ⟩
      by_cases same : c = peer
      · simp only [same, ite_true]
        exact (WP.spec_ok _).mpr trivial
      · simp only [same, ite_false]
        step as ⟨ i3, is_i3 ⟩
        scalar_tac
    · have below' : ¬ i < Slice.len peers := by scalar_tac
      simp only [below', ite_false]
      exact (WP.spec_ok _).mpr trivial
  · trivial

/-- **The loop of `missing`** returns, whatever the peers.  (What it holds never grows past the place it has read to, so the vector is never full.) -/
@[step]
theorem missing_returns (peers others : Slice Std.U64) :
    missing peers others ⦃ _ => True ⦄ := by
  unfold missing missing_loop
  apply loop.spec_decr_nat
    (fun (q : alloc.vec.Vec Std.U64 × Std.Usize) => peers.length - q.2.val)
    (fun (q : alloc.vec.Vec Std.U64 × Std.Usize) => q.1.length ≤ q.2.val)
  · rintro ⟨out, i⟩ room
    simp only at room ⊢
    unfold missing_loop.body
    by_cases below : i.val < peers.length
    · have below' : i < Slice.len peers := by scalar_tac
      simp only [below', ite_true]
      step as ⟨ p, _ ⟩
      obtain ⟨found, is_found, _⟩ := returned_answer (contains_returns others p)
      rw [is_found]
      simp only [bind_ok]
      have : out.length < Std.Usize.max := by scalar_tac
      by_cases listed : found = true
      · simp only [listed, ite_true, bind_ok]
        step as ⟨ i3, is_i3 ⟩
        exact ⟨by scalar_tac, by scalar_tac⟩
      · simp only [listed, Bool.false_eq_true, ite_false]
        step as ⟨ out1, is_out1 ⟩
        step as ⟨ i3, is_i3 ⟩
        refine ⟨by scalar_tac, by scalar_tac⟩
    · have below' : ¬ i < Slice.len peers := by scalar_tac
      simp only [below', ite_false]
      exact (WP.spec_ok _).mpr trivial
  · simp [alloc.vec.Vec.new]

/-- **The loop of `holders`** returns, whatever the claims. -/
@[step]
theorem holders_returns (claims : Slice Claim) (node : Std.U64) (subnets : Slice Std.U32) :
    holders claims node subnets ⦃ _ => True ⦄ := by
  unfold holders holders_loop
  apply loop.spec_decr_nat
    (fun (q : alloc.vec.Vec Std.U64 × Std.Usize) => subnets.length - q.2.val)
    (fun (q : alloc.vec.Vec Std.U64 × Std.Usize) => q.1.length ≤ q.2.val)
  · rintro ⟨out, i⟩ room
    simp only at room ⊢
    unfold holders_loop.body
    by_cases below : i.val < subnets.length
    · have below' : i < Slice.len subnets := by scalar_tac
      simp only [below', ite_true]
      step as ⟨ s, _ ⟩
      obtain ⟨o, is_o, _⟩ := returned_answer (a_subnet_is_routed_to_its_only_claimant claims node s)
      rw [is_o]
      simp only [bind_ok]
      have : out.length < Std.Usize.max := by scalar_tac
      cases o with
      | none =>
        simp only
        step as ⟨ i3, is_i3 ⟩
        exact ⟨by scalar_tac, by scalar_tac⟩
      | some peer =>
        simp only
        step as ⟨ out1, is_out1 ⟩
        step as ⟨ i3, is_i3 ⟩
        exact ⟨by scalar_tac, by scalar_tac⟩
    · have below' : ¬ i < Slice.len subnets := by scalar_tac
      simp only [below', ite_false]
      exact (WP.spec_ok _).mpr trivial
  · simp [alloc.vec.Vec.new]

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

/-- **`claim` and `remove` change only the entries of their peer** (`AChangeTouchesOnlyItsPeer`): what the claim of the node itself and the entries of the other peers are is the same list; the answer about the routes is not read here. -/
theorem a_change_touches_only_its_peer : AChangeTouchesOnlyItsPeer := by
  constructor
  · intro claims node peer subnet room
    unfold claim
    by_cases mine : peer = node
    · simp only [mine, ite_true, nothing, bind_ok]
      exact (WP.spec_ok _).mpr rfl
    · simp only [mine, ite_false]
      step as ⟨ y, y_is ⟩
      step as ⟨ o ⟩
      have tail : ∀ touched : alloc.vec.Vec Std.U32,
          (do
            let before ← holders claims.deref node touched.deref
            let next ← without claims.deref peer
            let next1 ← next.push { peer := peer, subnet := subnet }
            let after ← holders next1.deref node touched.deref
            let v ← missing before.deref after.deref
            let v1 ← missing after.deref before.deref
            ok (({ withdrawn := v, restored := v1 } : Routed), next1)) ⦃ r =>
          r.2.val = WithoutPeer claims.val peer ++ [{ peer := peer, subnet := subnet }] ⦄ := by
        intro touched
        step as ⟨ before ⟩
        step as ⟨ next, next_is ⟩
        have next_room : next.length < Std.Usize.max := by
          have : next.val.length ≤ claims.val.length := by
            rw [next_is, deref_val]; exact List.length_filter_le _ (claims.val)
          scalar_tac
        step as ⟨ next1, next1_is ⟩
        step as ⟨ after ⟩
        step as ⟨ v ⟩
        step as ⟨ v1 ⟩
        simp only [next1_is, next_is, WithoutPeer, deref_val]
      cases o with
      | none =>
        simp only [bind_ok]
        exact tail _
      | some old =>
        simp only
        by_cases same : (old != subnet) = true
        · simp only [same, ite_true]
          have room : (alloc.slice.Slice.into_vec y).length < Std.Usize.max := by
            have : (alloc.slice.Slice.into_vec y).length = 1 := by
              show y.length = 1
              simp [y_is]
            scalar_tac
          step as ⟨ touched, _ ⟩
          exact tail _
        · simp only [same, Bool.false_eq_true, ite_false, bind_ok]
          exact tail _
  · intro claims node peer
    unfold remove
    by_cases mine : peer = node
    · simp only [mine, ite_true, nothing, bind_ok]
      exact (WP.spec_ok _).mpr rfl
    · simp only [mine, ite_false]
      step as ⟨ o ⟩
      have tail : ∀ touched : alloc.vec.Vec Std.U32,
          (do
            let before ← holders claims.deref node touched.deref
            let next ← without claims.deref peer
            let after ← holders next.deref node touched.deref
            let v ← missing before.deref after.deref
            let v1 ← missing after.deref before.deref
            ok (({ withdrawn := v, restored := v1 } : Routed), next)) ⦃ r =>
          r.2.val = WithoutPeer claims.val peer ⦄ := by
        intro touched
        step as ⟨ before ⟩
        step as ⟨ next, next_is ⟩
        step as ⟨ after ⟩
        step as ⟨ v ⟩
        step as ⟨ v1 ⟩
        simp only [next_is, WithoutPeer, deref_val]
      cases o with
      | none =>
        simp only [bind_ok]
        exact tail _
      | some old =>
        simp only
        step as ⟨ touched ⟩
        exact tail _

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
