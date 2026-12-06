-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof that `find_param` answers the value of the last parameter of the
-- name asked (`FindParamIsTheLastMatch`, Spec.lean): the loop reads one parameter after the other
-- with `entry_at` (Params.lean), keeps the last one whose name matches, and ends because each
-- round moves on by at least a byte.
--
-- Why it is needed: the value of `realm` and `service` of a challenge says where the client goes to
-- ask for a token, and it comes from the registry.  The proof is that what the client takes is the
-- last `realm=...` of the header as the parameters read one after the other say, never bytes
-- outside the header.
--
-- Read before this file: Spec.lean and Params.lean, and `find_param` in crates/http-core/src/lib.rs.
--
-- Notation: as in Params.lean.  The loop is proved with an INVARIANT true at each round (written
-- below as `Inv`) and a MEASURE, the places left to read, which falls at each round.  `full` is
-- the list of the parameters that match, for the whole header; the invariant says it is what has
-- been passed over (`D`) and what the reference still finds in the text left (with `f` rounds to
-- go).
import HttpCore.Params

open Aeneas Aeneas.Std Result velarx_http_core

namespace HttpCore

/-- The state of the loop of `find_param` is right: `D` is the matches already passed over, the
text left to read from `cur` has `f` rounds to go (enough: one for each place left), the matches
of the whole header are `D` and then those of the text left, and what the state holds is the last
of `D`. -/
def LoopInv (h key : Slice Std.U8) (full : List RefParam) (x : Bool × Bool × Std.Usize × Std.Usize × Std.Usize) :
    Prop :=
  ∃ (f : Nat) (D : List RefParam), h.length ≤ f + x.2.2.2.2.val ∧
    full = D ++ (ParamsOf f (Win h x.2.2.2.2.val h.length)).filter (Matches key) ∧
    (x.1 = true ↔ D ≠ []) ∧
    ∀ p, D.getLast? = some p → x.2.1 = p.quoted ∧ x.2.2.1.val ≤ x.2.2.2.1.val ∧
      x.2.2.2.1.val ≤ h.length ∧ Win h x.2.2.1.val x.2.2.2.1.val = p.value

/-- **The loop of `find_param`** from a state that satisfies the invariant answers the last match
of the whole header. -/
theorem find_param_loop_spec (h key : Slice Std.U8) (room : h.length < Std.Usize.max)
    (full : List RefParam) (st : Bool × Bool × Std.Usize × Std.Usize × Std.Usize)
    (inv : LoopInv h key full st) :
    find_param_loop h key (Slice.len h) st.1 st.2.1 st.2.2.1 st.2.2.2.1 st.2.2.2.2 ⦃ r =>
      match full.getLast? with
      | none => r.1 = false
      | some p => r.1 = true ∧ r.2.1 = p.quoted ∧ r.2.2.1.val ≤ r.2.2.2.val ∧
          r.2.2.2.val ≤ h.length ∧ Win h r.2.2.1.val r.2.2.2.val = p.value ⦄ := by
  have len_h : (Slice.len h).val = h.length := by simp [Slice.len, Slice.length]
  have hl : h.length = h.val.length := rfl
  unfold find_param_loop
  apply loop.spec_decr_nat (fun (x : Bool × Bool × Std.Usize × Std.Usize × Std.Usize) =>
      h.length - x.2.2.2.2.val) (LoopInv h key full)
  · rintro ⟨b, b1, s, e, cur⟩ inv
    obtain ⟨f, D, fuel, split, found, last⟩ := inv
    simp only at fuel split found last
    unfold find_param_loop.body
    by_cases below : cur < Slice.len h
    · have below' : cur.val < h.length := by scalar_tac
      simp only [below, ite_true]
      have nonempty : Win h cur.val h.length ≠ [] := by
        intro hnil
        have := win_length h cur.val h.length (by omega)
        rw [hnil] at this
        simp at this; omega
      obtain ⟨f', rfl⟩ : ∃ f', f = f' + 1 := ⟨f - 1, by omega⟩
      rw [params_of_succ f' _ nonempty] at split
      step as ⟨ ent, facts ⟩
      obtain ⟨c1, c2, c3, hasv, pfacts, restf⟩ := facts
      have shorter := next_param_shorter _ nonempty
      rw [← restf] at shorter
      have hnext : cur.val < ent.next.val := by
        by_cases within : ent.next.val ≤ h.length
        · rw [win_length h _ _ (by omega), win_length h _ _ (by omega)] at shorter
          omega
        · omega
      rw [← restf] at split
      have fuel' : h.length ≤ f' + ent.next.val := by omega
      have measure : h.length - ent.next.val < h.length - cur.val := by omega
      have compare_true : Compare true = Lower := by funext b; simp [Compare]
      by_cases hv : ent.has_value = true
      · simp only [hv, ite_true]
        step as ⟨ sm, hsm ⟩
        obtain ⟨p0, hp0⟩ := Option.isSome_iff_exists.mp (hasv.mp hv)
        have pf := pfacts p0 hp0
        rw [hp0] at split
        simp only [List.singleton_append] at split
        have window : (Win h ent.name_start.val ent.name_end.val).map (Compare true) =
            p0.label.map Lower := by rw [pf.1, compare_true]
        by_cases sm_true : sm = true
        · have same_name : p0.label.map Lower = key.val.map (·.val) := by
            rw [← window]; exact (hsm.mp sm_true).2.2
          have matched : Matches key p0 = true := by simp [Matches, same_name]
          simp only [sm_true, ite_true]
          refine (WP.spec_ok _).mpr ⟨⟨f', D ++ [p0], fuel', ?_, by simp, ?_⟩, measure⟩
          · rw [split, List.filter_cons_of_pos matched]; simp
          · intro p hp
            simp only [List.getLast?_append, List.getLast?_singleton, Option.some_or,
              Option.some.injEq] at hp
            subst hp
            exact ⟨pf.2.1, pf.2.2.1, pf.2.2.2.1, pf.2.2.2.2⟩
        · have sm_false : sm = false := by simpa using sm_true
          have not_same : ¬ (p0.label.map Lower = key.val.map (·.val)) := by
            intro same_name
            have := hsm.mpr ⟨by omega, c2, by rw [window]; exact same_name⟩
            exact sm_true this
          have unmatched : ¬ Matches key p0 = true := by simp [Matches, not_same]
          simp only [sm_false, Bool.false_eq_true, ite_false]
          refine (WP.spec_ok _).mpr ⟨⟨f', D, fuel', ?_, found, last⟩, measure⟩
          rw [split, List.filter_cons_of_neg unmatched]
      · have hv' : ent.has_value = false := by simpa using hv
        have hnone : (NextParam (Win h cur.val h.length)).1 = none := by
          cases h1 : (NextParam (Win h cur.val h.length)).1 with
          | none => rfl
          | some p => exact absurd (hasv.mpr (by simp [h1])) hv
        rw [hnone] at split
        simp only [hv', Bool.false_eq_true, ite_false]
        refine (WP.spec_ok _).mpr ⟨⟨f', D, fuel', ?_, found, last⟩, measure⟩
        simpa using split
    · have above : ¬ cur.val < h.length := by scalar_tac
      simp only [below, ite_false]
      refine (WP.spec_ok _).mpr ?_
      have empty : Win h cur.val h.length = [] := win_end h _ _ (by omega)
      rw [empty, params_of_nil] at split
      simp only [List.filter_nil, List.append_nil] at split
      subst split
      show match full.getLast? with
        | none => b = false
        | some p => b = true ∧ b1 = p.quoted ∧ s.val ≤ e.val ∧ e.val ≤ h.length ∧
            Win h s.val e.val = p.value
      cases hD : full.getLast? with
      | none =>
        have : full = [] := List.getLast?_eq_none_iff.mp hD
        simp [this] at found
        simpa using found
      | some p =>
        have ne : full ≠ [] := by
          intro hnil; simp [hnil] at hD
        exact ⟨found.mpr ne, last p hD⟩
  · exact inv

/-- **`FindParamIsTheLastMatch`**: `find_param` answers the value of the last parameter that matches
the key. -/
theorem find_param_is_the_last_match : FindParamIsTheLastMatch := by
  intro h from_ key room
  have len_h : (Slice.len h).val = h.length := by simp [Slice.len, Slice.length]
  let full := (ParamsOf h.length (Win h from_.val h.length)).filter (Matches key)
  have inv : LoopInv h key full (false, false, 0#usize, 0#usize, from_) := by
    refine ⟨h.length, [], by omega, by simp [full], by simp, ?_⟩
    intro p hp; simp at hp
  have loop := find_param_loop_spec h key room full _ inv
  unfold find_param
  refine WP.spec_bind loop ?_
  rintro ⟨b, b1, s, e⟩ post
  refine (WP.spec_ok _).mpr ?_
  show match full.getLast? with
    | none => b = false
    | some p => b = true ∧ b1 = p.quoted ∧ s.val ≤ e.val ∧ e.val ≤ h.length ∧
        Win h s.val e.val = p.value
  exact post

end HttpCore
