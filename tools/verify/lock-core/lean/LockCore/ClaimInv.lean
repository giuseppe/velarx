-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the invariant of the claim protocol, kept by every step of every create,
-- and the facts of Spec.lean about every order of the steps of N creates, proved from it.
-- Why it is needed: Theorems.lean ties each claim to its proof here.
-- Read before this file: Spec.lean, ClaimModel.lean, crates/lock-core/src/claim.rs.
import LockCore.ClaimModel
open Aeneas Aeneas.Std Result velarx_lock_core
namespace LockCore.Claim

/-- Every step returns. -/
theorem step_returns (pc : claim.Pc) (obs : claim.Obs) : ∃ r, claim.step pc obs = ok r := by
  rcases obs with ⟨b, nf, idf⟩
  cases pc <;> cases b <;> cases nf <;> cases idf <;>
    simp [claim.step, claim.go, claim.insert_verdict]

/-- What a step is, from the program alone. -/
structure Shape (pc : claim.Pc) (obs : claim.Obs) (r : claim.Step) : Prop where
  claim_ : r.op = claim.Op.ClaimBundle → obs.bundle_free = true ∧ pc = claim.Pc.Start ∧ ownsB r.next = true
  files : r.op = claim.Op.MakeFiles → ownsB pc = true ∧ ownsB r.next = true
  insert : r.op = claim.Op.InsertRow →
    obs.name_free = true ∧ obs.id_free = true ∧ ownsB pc = true ∧ r.next = claim.Pc.Committed
  remove : r.op = claim.Op.RemoveBundle → ownsB pc = true ∧ ownsB r.next = false ∧ r.next = claim.Pc.Failed
  owns_next : ownsB r.next = true → ownsB pc = true ∨ r.op = claim.Op.ClaimBundle
  owns_pc : ownsB pc = true → ownsB r.next = true ∨ r.op = claim.Op.RemoveBundle
  committed_next : r.next = claim.Pc.Committed → pc = claim.Pc.Committed ∨ r.op = claim.Op.InsertRow
  committed_pc : pc = claim.Pc.Committed → r.next = claim.Pc.Committed
  refused_next : r.next = claim.Pc.Refused → pc = claim.Pc.Refused ∨
    (pc = claim.Pc.Start ∧ obs.bundle_free = false)
  failed_next : r.next = claim.Pc.Failed → pc = claim.Pc.Failed ∨ pc = claim.Pc.Undo
  undo_next : r.next = claim.Pc.Undo → pc = claim.Pc.Undo ∨
    (pc = claim.Pc.Made ∧ (obs.name_free = false ∨ obs.id_free = false))
  refused_stays : pc = claim.Pc.Refused → r.next = claim.Pc.Refused
  failed_stays : pc = claim.Pc.Failed → r.next = claim.Pc.Failed
  nop : r.op = claim.Op.Nop ∨ r.op = claim.Op.MakeFiles ∨ r.op = claim.Op.ClaimBundle ∨
    r.op = claim.Op.InsertRow ∨ r.op = claim.Op.RemoveBundle

theorem shape (pc : claim.Pc) (obs : claim.Obs) (r : claim.Step)
    (h : claim.step pc obs = ok r) : Shape pc obs r := by
  rcases obs with ⟨b, nf, idf⟩
  cases pc <;> cases b <;> cases nf <;> cases idf <;>
    simp [claim.step, claim.go, claim.insert_verdict] at h <;> subst h <;>
    constructor <;> simp [ownsB, claim.owns]

/-- The create `i` has the row of a name or an id. -/
structure Inv {n : Nat} (a : Ask n) (g : G n) : Prop where
  own : ∀ i, ownsB (g.pc i) = true → g.w.bundle (a.idOf i) = some i
  bundle : ∀ k o, g.w.bundle k = some o → ownsB (g.pc o) = true ∧ a.idOf o = k
  name_row : ∀ k o, g.w.nameRow k = some o → g.pc o = claim.Pc.Committed ∧ a.nameOf o = k
  id_row : ∀ k o, g.w.idRow k = some o → g.pc o = claim.Pc.Committed ∧ a.idOf o = k
  committed : ∀ i, g.pc i = claim.Pc.Committed →
    g.w.nameRow (a.nameOf i) = some i ∧ g.w.idRow (a.idOf i) = some i
  failed : ∀ i, (g.pc i = claim.Pc.Undo ∨ g.pc i = claim.Pc.Failed) →
    ∃ k, g.pc k = claim.Pc.Committed ∧ (a.nameOf k = a.nameOf i ∨ a.idOf k = a.idOf i)
  refused : ∀ i, g.pc i = claim.Pc.Refused →
    ∃ j, a.idOf j = a.idOf i ∧ (ownsB (g.pc j) = true ∨ g.pc j = claim.Pc.Failed)

theorem inv_init {n : Nat} (a : Ask n) (g : G n) (h : Init g) : Inv a g := by
  obtain ⟨hs, hb, hi, hn⟩ := h
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro i h; simp [hs i, ownsB, claim.owns] at h
  · intro k o h; simp [hb] at h
  · intro k o h; simp [hn] at h
  · intro k o h; simp [hi] at h
  · intro i h; simp [hs i] at h
  · intro i h; simp [hs i] at h
  · intro i h; simp [hs i] at h

theorem inv_move {n : Nat} {a : Ask n} {g g' : G n} (hI : Inv a g) (hm : Move a g g') :
    Inv a g' := by
  obtain ⟨i, r, hs⟩ := hm
  obtain ⟨sClaim, sFiles, sInsert, sRemove, sOwnsNext, sOwnsPc, sComNext, sComPc, sRefNext,
    sFailNext, sUndoNext, sRefStays, sFailStays, sNop⟩ := shape _ _ _ hs
  obtain ⟨hown, hbundle, hname, hid, hcom, hfail, href⟩ := hI
  have hpc : ∀ j, (g.after a i r).pc j = if j = i then r.next else g.pc j := fun _ => rfl
  have hobs : g.w.obs a i = ⟨(g.w.bundle (a.idOf i)).isNone, (g.w.nameRow (a.nameOf i)).isNone,
    (g.w.idRow (a.idOf i)).isNone⟩ := rfl
  rw [hobs] at sClaim sInsert sRefNext sUndoNext
  simp only [Option.isNone_iff_eq_none] at sClaim sInsert sRefNext sUndoNext
  have hsome : ∀ o : Option (Fin n), o.isNone = false → ∃ x, o = some x := by
    intro o h; cases o <;> simp_all
  have hw : (g.after a i r).w = g.w.apply a i r.op := rfl
  have hbd : ∀ k, (g.after a i r).w.bundle k = (g.w.apply a i r.op).bundle k := fun _ => rfl
  have hnr : ∀ k, (g.after a i r).w.nameRow k = (g.w.apply a i r.op).nameRow k := fun _ => rfl
  have hir : ∀ k, (g.after a i r).w.idRow k = (g.w.apply a i r.op).idRow k := fun _ => rfl
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro j hj
    simp only [hpc, hbd, hnr, hir] at hj ⊢
    rcases sNop with hop | hop | hop | hop | hop <;> simp only [W.apply, hop, Function.update_apply] at * <;> grind
  · intro k o hk
    simp only [hpc, hbd, hnr, hir] at hk ⊢
    rcases sNop with hop | hop | hop | hop | hop <;> simp only [W.apply, hop, Function.update_apply] at * <;> grind
  · intro k o hk
    simp only [hpc, hbd, hnr, hir] at hk ⊢
    rcases sNop with hop | hop | hop | hop | hop <;> simp only [W.apply, hop, Function.update_apply] at * <;> grind
  · intro k o hk
    simp only [hpc, hbd, hnr, hir] at hk ⊢
    rcases sNop with hop | hop | hop | hop | hop <;> simp only [W.apply, hop, Function.update_apply] at * <;> grind
  · intro j hj
    simp only [hpc, hbd, hnr, hir] at hj ⊢
    rcases sNop with hop | hop | hop | hop | hop <;> simp only [W.apply, hop, Function.update_apply] at * <;> grind
  · intro j hj
    simp only [hpc, hbd, hnr, hir] at hj ⊢
    rcases sNop with hop | hop | hop | hop | hop <;> simp only [W.apply, hop, Function.update_apply] at * <;> grind
  · intro j hj
    simp only [hpc, hbd, hnr, hir] at hj ⊢
    rcases sNop with hop | hop | hop | hop | hop <;> simp only [W.apply, hop, Function.update_apply] at * <;> grind

theorem reach_inv {n : Nat} {a : Ask n} {g : G n} (h : Reach a g) : Inv a g := by
  induction h with
  | init g h => exact inv_init a g h
  | step _ hm ih => exact inv_move ih hm

end LockCore.Claim
