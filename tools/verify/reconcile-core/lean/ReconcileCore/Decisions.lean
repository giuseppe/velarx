-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of what a collection, a sweep and a removal hand the store's
-- driver (`ACollectionKeepsWhatEveryOtherTenantRetains`, `ASweepKeepsWhatEveryOtherTenantRetains`
-- and `ARemovalFreesWhatNoTenantRetains` of Spec.lean).
--
-- Why it is needed: the driver removes what it is not told to keep.  `collection` and `sweeping`
-- make the tenant `at` declare, put it back in the list of the tenants and join what every tenant
-- retains; `forgetting` takes the files asked for from the tenant and keeps those no tenant
-- retains.  The claims about each part (Retained.lean, Removable.lean, Tenants.lean) say nothing
-- of how they are put together: a loop of the tenants that began at the second one, or one that
-- left out the declaring tenant, is what these show to be absent.  The proof follows the three
-- calls: the declaration (Tenants.lean), `replace` (the tenant at `at` is the declared one, all
-- the others are as they were), and the join or the removal over that list.
--
-- Read before this file: ReconcileCore/Spec.lean, ReconcileCore/Retained.lean,
-- ReconcileCore/Removable.lean and ReconcileCore/Sets.lean.
--
-- Notation: as in Retained.lean; `l[i]?` is the element of `l` at the place `i`, if there is one.
import ReconcileCore.Sets
import ReconcileCore.Removable
open Aeneas Aeneas.Std Result velarx_reconcile_core
namespace ReconcileCore

/-- What is at a place of a list is in the list. -/
theorem mem_of_get {α : Type} {l : List α} {i : Nat} {x : α} (h : l[i]? = some x) : x ∈ l := by
  obtain ⟨small, is_x⟩ := List.getElem?_eq_some_iff.mp h
  rw [← is_x]
  exact List.getElem_mem small

/-- A list that has the new tenant `d` where the old one `t0` was, and the others as they were,
has some tenant with a property exactly when `d` has it, or one of the others, at another place. -/
theorem exists_replaced (tenants : Slice Tenant) («at» : Std.Usize) (d : Tenant)
    (r : alloc.vec.Vec Tenant) (len : r.val.length = tenants.val.length)
    (copied : ∀ u, u < tenants.val.length → u ≠ «at».val → r.val[u]? = tenants.val[u]?)
    (replaced : ∀ u, u < tenants.val.length → u = «at».val → r.val[u]? = some d)
    (inside : «at».val < tenants.val.length) (P : Tenant → Prop) :
    (∃ u ∈ r.val, P u) ↔ P d ∨ ∃ i, i ≠ «at».val ∧ ∃ u, tenants.val[i]? = some u ∧ P u := by
  constructor
  · rintro ⟨u, hu, p⟩
    obtain ⟨m, small, is_u⟩ := List.mem_iff_getElem.mp hu
    by_cases is_at : m = «at».val
    · have e := replaced m (by omega) is_at
      rw [List.getElem?_eq_getElem small, is_u] at e
      have same : u = d := Option.some.inj e
      left
      rw [← same]
      exact p
    · right
      have e := copied m (by omega) is_at
      rw [List.getElem?_eq_getElem small, is_u] at e
      exact ⟨m, is_at, u, e.symm, p⟩
  · rintro (p | ⟨i, is_i, u, hu, p⟩)
    · exact ⟨d, mem_of_get (replaced «at».val inside rfl), p⟩
    · obtain ⟨small, _⟩ := List.getElem?_eq_some_iff.mp hu
      have e := copied i small is_i
      rw [hu] at e
      exact ⟨u, mem_of_get e, p⟩

/-- The tenants put in a new list as they were but for the one at `i`, which `d` replaces, are
together as large as the old ones, less the old one at `i`, plus `d`. -/
theorem sum_replaced (d t0 : Tenant) :
    ∀ (a b : List Tenant) (i : Nat), a.length = b.length → a[i]? = some t0 →
      (∀ j, j ≠ i → b[j]? = a[j]?) → b[i]? = some d →
      (b.map Size).sum + Size t0 ≤ (a.map Size).sum + Size d
  | [], _, _, _, ha, _, _ => by simp at ha
  | _ :: _, [], _, hl, _, _, _ => by simp at hl
  | x :: xs, y :: ys, 0, hl, ha, hc, hd => by
    have hx : x = t0 := by simpa using ha
    have hy : y = d := by simpa using hd
    have hys : ys = xs := by
      apply List.ext_getElem?
      intro n
      simpa using hc (n + 1) (by omega)
    rw [hx, hy, hys]
    simp only [List.map_cons, List.sum_cons]
    omega
  | x :: xs, y :: ys, i + 1, hl, ha, hc, hd => by
    have hx : y = x := by simpa using hc 0 (by omega)
    have tail := sum_replaced d t0 xs ys i (by simpa using hl) (by simpa using ha)
      (fun j hj => by simpa using hc (j + 1) (by omega)) (by simpa using hd)
    rw [hx]
    simp only [List.map_cons, List.sum_cons]
    omega

/-- What `replace` answers, as the lists the claims about it give, makes a list whose tenants have
at most as many keys together as the old ones less the old tenant at `at` plus the new one. -/
theorem replaced_size (tenants : Slice Tenant) («at» : Std.Usize) (d t0 : Tenant)
    (r : alloc.vec.Vec Tenant) (len : r.val.length = tenants.val.length)
    (copied : ∀ u, u < tenants.val.length → u ≠ «at».val → r.val[u]? = tenants.val[u]?)
    (replaced : ∀ u, u < tenants.val.length → u = «at».val → r.val[u]? = some d)
    (is_t0 : tenants.val[«at».val]? = some t0) :
    (r.val.map Size).sum + Size t0 ≤ (tenants.val.map Size).sum + Size d := by
  obtain ⟨inside, _⟩ := List.getElem?_eq_some_iff.mp is_t0
  refine sum_replaced d t0 tenants.val r.val «at».val (by omega) is_t0 ?_
    (replaced «at».val inside rfl)
  intro j hj
  by_cases small : j < tenants.val.length
  · exact copied j small hj
  · have h1 : r.val.length ≤ j := by omega
    have h2 : tenants.val.length ≤ j := by omega
    rw [List.getElem?_eq_none h1, List.getElem?_eq_none h2]

/-- What a join over the list `replace` made answers: the tenants of the list are those of
`tenants`, but the one at `at`, which is `d`; so the join is what `d` retains and what the tenants
at the other places do.  `extra` is by how much `d` has more keys than the tenant it replaces. -/
theorem join_after_replace (tenants : Slice Tenant) («at» : Std.Usize) (t0 d : Tenant)
    (extra : Nat) (is_t0 : tenants.val[«at».val]? = some t0) (small : Size d ≤ Size t0 + extra)
    (room : (tenants.val.map Size).sum + extra ≤ Usize.max) (v : alloc.vec.Vec Tenant)
    (len : v.val.length = tenants.val.length)
    (copied : ∀ u, u < tenants.val.length → u ≠ «at».val → v.val[u]? = tenants.val[u]?)
    (replaced : ∀ u, u < tenants.val.length → u = «at».val → v.val[u]? = some d) :
    retained_by_any (alloc.vec.Vec.deref v) ⦃ kept =>
      ∀ k, Has kept.val k ↔ Retains d k ∨
        ∃ i, i ≠ «at».val ∧ ∃ u, tenants.val[i]? = some u ∧ Retains u k ⦄ := by
  obtain ⟨inside, _⟩ := List.getElem?_eq_some_iff.mp is_t0
  have hv : (alloc.vec.Vec.deref v).val = v.val := by simp [alloc.vec.Vec.deref]
  have size := replaced_size tenants «at» d t0 v len copied replaced is_t0
  refine WP.spec_mono (retained_by_any_answers (alloc.vec.Vec.deref v) (by rw [hv]; omega)) ?_
  intro kept ⟨answered, _⟩ k
  rw [answered k, hv]
  exact exists_replaced tenants «at» d v len copied replaced inside (fun w => Retains w k)

/-- **A collection hands the driver what every tenant retains, the declaring one as it declared**
(`ACollectionKeepsWhatEveryOtherTenantRetains` of Spec.lean). -/
theorem a_collection_keeps_what_every_other_tenant_retains :
    ACollectionKeepsWhatEveryOtherTenantRetains := by
  intro tenants «at» keep t0 is_t0 room
  obtain ⟨inside, is_t0'⟩ := List.getElem?_eq_some_iff.mp is_t0
  have inside' : «at».val < tenants.length := inside
  have len_t : tenants.val.length = tenants.length := rfl
  unfold collection
  refine WP.spec_bind (Slice.index_usize_spec tenants «at» inside') ?_
  intro u is_u
  have is_u' : u = t0 := by rw [is_u]; exact is_t0'
  subst is_u'
  refine WP.spec_bind (declare_keep_is_about_its_tenant u keep) ?_
  intro d ⟨dk, dl, dj⟩
  have size_d : Size d = keep.val.length + u.live.val.length := by
    unfold Size; rw [dk, dl, dj]; simp
  have size_u : Size u = u.keep.val.length + u.live.val.length + u.journal.val.length := rfl
  refine WP.spec_bind (clone_tenant d) ?_
  intro d1 is_d1
  have is_d1' : d = d1 := is_d1.symm
  subst is_d1'
  refine WP.spec_bind (a_declaration_touches_only_its_tenant.2.2 tenants «at» d) ?_
  intro v ⟨len, copied, replaced⟩
  refine WP.spec_bind (join_after_replace tenants «at» u d keep.val.length is_t0 (by omega) room v
    (by omega) (fun w h hw => copied w (by omega) hw) (fun w h hw => replaced w (by omega) hw)) ?_
  intro kept answered
  refine (WP.spec_ok _).mpr ⟨dk, dl, dj, fun k => ?_⟩
  have hd : Retains d k ↔ Has keep.val k ∨ Has u.live.val k := by
    simp [Retains, Has, dk, dl, dj]
  rw [answered k, hd]
  tauto

/-- **A sweep hands the driver what every tenant retains, the declaring one as it declared**
(`ASweepKeepsWhatEveryOtherTenantRetains` of Spec.lean). -/
theorem a_sweep_keeps_what_every_other_tenant_retains :
    ASweepKeepsWhatEveryOtherTenantRetains := by
  intro tenants «at» live t0 is_t0 room
  obtain ⟨inside, is_t0'⟩ := List.getElem?_eq_some_iff.mp is_t0
  have inside' : «at».val < tenants.length := inside
  have len_t : tenants.val.length = tenants.length := rfl
  unfold sweeping
  refine WP.spec_bind (Slice.index_usize_spec tenants «at» inside') ?_
  intro u is_u
  have is_u' : u = t0 := by rw [is_u]; exact is_t0'
  subst is_u'
  refine WP.spec_bind (declare_live_is_about_its_tenant u live) ?_
  intro d ⟨dk, dl, dj⟩
  have size_d : Size d = u.keep.val.length + live.val.length := by
    unfold Size; rw [dk, dl, dj]; simp
  have size_u : Size u = u.keep.val.length + u.live.val.length + u.journal.val.length := rfl
  refine WP.spec_bind (clone_tenant d) ?_
  intro d1 is_d1
  have is_d1' : d = d1 := is_d1.symm
  subst is_d1'
  refine WP.spec_bind (a_declaration_touches_only_its_tenant.2.2 tenants «at» d) ?_
  intro v ⟨len, copied, replaced⟩
  refine WP.spec_bind (join_after_replace tenants «at» u d live.val.length is_t0 (by omega) room v
    (by omega) (fun w h hw => copied w (by omega) hw) (fun w h hw => replaced w (by omega) hw)) ?_
  intro kept answered
  refine (WP.spec_ok _).mpr ⟨dk, dl, dj, fun k => ?_⟩
  have hd : Retains d k ↔ Has u.keep.val k ∨ Has live.val k := by
    simp [Retains, Has, dk, dl, dj]
  rw [answered k, hd]
  tauto

/-- What `forgetting` answers when the lists are sets: the tenant it leaves, and the files freed. -/
theorem forgetting_answers_sets (tenants : Slice Tenant) («at» : Std.Usize)
    (asked : Slice (alloc.vec.Vec Std.U8)) (t0 : Tenant) (is_t0 : tenants.val[«at».val]? = some t0)
    (sets : ∀ u ∈ tenants.val, Sets u) (sa : IsSet asked.val) :
    (do let declared ← forget t0 asked
        let t1 ← Tenant.Insts.CoreCloneClone.clone declared
        let v ← replace tenants «at» t1
        let free ← removable asked (alloc.vec.Vec.deref v)
        ok (some (declared, free))) ⦃ r =>
      ∃ p, r = some p ∧ p.1.keep = t0.keep ∧
      (∀ k, Has p.1.live.val k ↔ Has t0.live.val k ∧ ¬ Has asked.val k) ∧
      (∀ k, Has p.1.journal.val k ↔ Has t0.journal.val k ∧ ¬ Has asked.val k) ∧
      ∀ k, Has p.2.val k ↔ Has asked.val k ∧ ¬ Has t0.keep.val k ∧
        ∀ i, i ≠ «at».val → ∀ u, tenants.val[i]? = some u → ¬ Retains u k ⦄ := by
  obtain ⟨inside, _⟩ := List.getElem?_eq_some_iff.mp is_t0
  have len_t : tenants.val.length = tenants.length := rfl
  obtain ⟨sk, sl, sj⟩ := sets t0 (mem_of_get is_t0)
  refine WP.spec_bind (forget_answers t0 asked sl sj sa) ?_
  intro d ⟨dk, dl, dj, set_l, set_j⟩
  have set_d : Sets d := ⟨by rw [dk]; exact sk, set_l, set_j⟩
  refine WP.spec_bind (clone_tenant d) ?_
  intro d1 is_d1
  have is_d1' : d = d1 := is_d1.symm
  subst is_d1'
  refine WP.spec_bind (a_declaration_touches_only_its_tenant.2.2 tenants «at» d) ?_
  intro v ⟨len, copied, replaced⟩
  have hv : (alloc.vec.Vec.deref v).val = v.val := by simp [alloc.vec.Vec.deref]
  have copied' : ∀ w, w < tenants.val.length → w ≠ «at».val → v.val[w]? = tenants.val[w]? :=
    fun w h hw => copied w (by omega) hw
  have replaced' : ∀ w, w < tenants.val.length → w = «at».val → v.val[w]? = some d :=
    fun w h hw => replaced w (by omega) hw
  have hex : ∀ k, (∃ w ∈ v.val, Retains w k) ↔ Retains d k ∨
      ∃ i, i ≠ «at».val ∧ ∃ w, tenants.val[i]? = some w ∧ Retains w k :=
    fun k => exists_replaced tenants «at» d v (by omega) copied' replaced' inside
      (fun w => Retains w k)
  have set_v : ∀ w ∈ v.val, Sets w := by
    intro w hw
    by_contra no
    rcases (exists_replaced tenants «at» d v (by omega) copied' replaced' inside
      (fun w => ¬ Sets w)).mp ⟨w, hw, no⟩ with bad | ⟨i, _, x, hx, bad⟩
    · exact bad set_d
    · exact bad (sets x (mem_of_get hx))
  refine WP.spec_bind (nothing_retained_is_removed.2 asked (alloc.vec.Vec.deref v) sa
    (by rw [hv]; exact set_v)) ?_
  intro free answered
  refine (WP.spec_ok _).mpr ⟨(d, free), rfl, dk, dl, dj, fun k => ?_⟩
  rw [answered k, hv]
  have unfree : (∀ w ∈ v.val, ¬ Retains w k) ↔ ¬ Retains d k ∧
      ∀ i, i ≠ «at».val → ∀ w, tenants.val[i]? = some w → ¬ Retains w k := by
    have := not_congr (hex k)
    simp only [not_exists, not_and, not_or] at this
    exact this
  rw [unfree]
  constructor
  · rintro ⟨asked_k, no_d, others⟩
    refine ⟨asked_k, fun keeps => no_d ?_, others⟩
    exact Or.inl (by rw [dk]; exact keeps)
  · rintro ⟨asked_k, no_keep, others⟩
    refine ⟨asked_k, ?_, others⟩
    rintro (h | h | h)
    · exact no_keep (by rw [dk] at h; exact h)
    · exact ((dl k).mp h).2 asked_k
    · exact ((dj k).mp h).2 asked_k

/-- **A removal frees exactly the files asked for that no tenant retains**
(`ARemovalFreesWhatNoTenantRetains` of Spec.lean). -/
theorem a_removal_frees_what_no_tenant_retains : ARemovalFreesWhatNoTenantRetains := by
  intro tenants «at» asked t0 is_t0
  obtain ⟨inside, is_t0'⟩ := List.getElem?_eq_some_iff.mp is_t0
  have inside' : «at».val < tenants.length := inside
  unfold forgetting
  step as ⟨ b, is_b ⟩
  split_ifs with hb
  · obtain ⟨sa, sets⟩ := is_b.mp hb
    refine WP.spec_bind (Slice.index_usize_spec tenants «at» inside') ?_
    intro u is_u
    have is_u' : u = t0 := by rw [is_u]; exact is_t0'
    subst is_u'
    refine WP.spec_mono (forgetting_answers_sets tenants «at» asked u is_t0 sets sa) ?_
    rintro r ⟨p, is_p, answer⟩
    exact ⟨fun q hq => by rw [is_p] at hq; cases hq; exact answer, fun _ _ => ⟨p, is_p⟩⟩
  · refine (WP.spec_ok _).mpr ⟨fun q hq => (by cases hq), fun sets sa => ?_⟩
    exact absurd (is_b.mpr ⟨sa, sets⟩) hb

end ReconcileCore
