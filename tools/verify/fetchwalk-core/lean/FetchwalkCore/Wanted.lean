-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof of the claim about `wanted`, the places of the files not handed.
-- Why it is needed: `offer`, `lost` and `finish` rest on it, and so does every call of the walk.
-- Read before this file: Spec.lean.
-- Notation: as in Spec.lean; `step as ⟨ x, hx ⟩` runs one line of a Rust function and names its
-- result `x` and what is known of it `hx`; `scalar_tac` and `omega` prove facts about machine
-- numbers by arithmetic; `x.val` is the number a machine integer holds.
import Steps
import Lists
import FetchwalkCore.Spec
open Aeneas Aeneas.Std Result ControlFlow velarx_fetchwalk_core
namespace FetchwalkCore

/-- The places below `i` that are not handed. -/
def Below (handed : List Bool) (i : Nat) : List Nat :=
  (List.range i).filter (fun k => decide (Off handed k))

theorem below_succ (handed : List Bool) (i : Nat) :
    Below handed (i + 1) = Below handed i ++ (if Off handed i then [i] else []) := by
  unfold Below
  rw [List.range_succ, List.filter_append]
  by_cases hi : Off handed i
  · rw [if_pos hi]
    simp only [List.filter_cons, List.filter_nil, decide_eq_true hi, ↓reduceIte]
  · rw [if_neg hi]
    simp only [List.filter_cons, List.filter_nil, decide_eq_false hi, Bool.false_eq_true,
      ↓reduceIte, List.append_nil]

theorem not_handed_is_below (handed : List Bool) : NotHanded handed = Below handed handed.length :=
  rfl

/-- The flag of the place `i` is what the list says. -/
theorem flag_is (handed : Slice Bool) (i : Nat) (bound : i < handed.val.length) (b : Bool)
    (hb : b = handed.val[i]) : (b = false ↔ Off handed.val i) ∧ (b = true ↔ On handed.val i) := by
  subst hb
  unfold Off On
  rw [List.getElem?_eq_getElem bound]
  simp

theorem wanted_loop_says (handed : Slice Bool) :
    wanted_loop handed (alloc.vec.Vec.new Std.Usize) 0#usize ⦃ r =>
      r.val.map (fun i => i.val) = NotHanded handed.val ⦄ := by
  unfold wanted_loop
  apply loop.spec_decr_nat
    (fun (q : alloc.vec.Vec Std.Usize × Std.Usize) => handed.length - q.2.val)
    (fun (q : alloc.vec.Vec Std.Usize × Std.Usize) =>
      q.2.val ≤ handed.length ∧ q.1.val.map (fun i => i.val) = Below handed.val q.2.val)
    (fun (r : alloc.vec.Vec Std.Usize) => r.val.map (fun i => i.val) = NotHanded handed.val)
  · rintro ⟨acc, i⟩ ⟨le, inv⟩
    simp only at le inv ⊢
    unfold wanted_loop.body
    dsimp only
    split
    · rename_i below
      have below : i.val < handed.length := by scalar_tac
      have hlen : acc.val.length ≤ i.val := by
        have h := congrArg List.length inv
        rw [List.length_map] at h
        rw [h]
        unfold Below
        exact (List.length_filter_le _ _).trans (by simp)
      have room : acc.val.length < Std.Usize.max := by scalar_tac
      step as ⟨ b, hb ⟩
      have flags := flag_is handed i.val below b hb
      split
      · rename_i handed_yes
        step as ⟨ j, hj ⟩
        refine ⟨by omega, ?_, by omega⟩
        rw [inv, hj, below_succ]
        have : ¬ Off handed.val i.val := fun h => by
          have := flags.1.mpr h
          simp_all
        simp [this]
      · rename_i handed_no
        step as ⟨ acc1, hacc1 ⟩
        step as ⟨ j, hj ⟩
        refine ⟨by omega, ?_, by omega⟩
        have : Off handed.val i.val := flags.1.mp (by simpa using handed_no)
        rw [hacc1, hj, below_succ, List.map_append, inv]
        simp [this]
    · rename_i past
      simp only [WP.spec_ok]
      have : i.val = handed.length := by scalar_tac
      rw [inv, this]
      rfl
  · simp [Below]

theorem wanted_says : TheFilesWanted := by
  intro handed
  unfold wanted
  exact wanted_loop_says handed

end FetchwalkCore
