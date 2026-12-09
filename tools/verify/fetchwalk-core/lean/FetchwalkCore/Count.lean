-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the claims about the bytes counted for the objects of a
-- call: `count` for one total told, the sum of any sequence of totals (the highest, never counted
-- twice), and `lost`, what is taken back for the files not handed.
-- Why it is needed: the progress of a pull and what each fetcher is credited with rest on it.
-- Read before this file: Spec.lean, Wanted.lean.
-- Notation: as in Spec.lean and Wanted.lean; `saturating_add_val` is in ../../Steps.lean.
import Steps
import FetchwalkCore.Spec
import FetchwalkCore.Wanted
open Aeneas Aeneas.Std Result ControlFlow velarx_fetchwalk_core
namespace FetchwalkCore

/-- Putting back the number a place holds changes nothing. -/
theorem set_same_map (seen : List Std.U64) (j : Nat) (before : Std.U64)
    (h : seen[j]? = some before) :
    (seen.map (fun x => x.val)).set j before.val = seen.map (fun x => x.val) := by
  apply List.ext_getElem?
  intro k
  rw [List.getElem?_set]
  by_cases hk : j = k
  · subst hk
    have : j < seen.length := (List.getElem?_eq_some_iff.mp h).1
    have e : seen[j] = before := by
      have := List.getElem?_eq_getElem this
      rw [h] at this
      exact (Option.some.inj this).symm
    simp [this, e]
  · simp [hk]

theorem count_says : TheCountOfAnObject := by
  intro seen object so_far
  unfold count
  dsimp only
  split
  · rename_i past
    simp only [WP.spec_ok]
    have past : seen.length ≤ object.val := by scalar_tac
    refine ⟨fun _ => by simp, ?_⟩
    intro before hb
    rw [List.getElem?_eq_none (by omega)] at hb
    simp at hb
  · rename_i inside
    have below : object.val < seen.length := by scalar_tac
    step as ⟨ before, hbefore ⟩
    have at_k : seen.val[object.val]? = some before := by
      rw [List.getElem?_eq_getElem below]; simp [hbefore]
    split
    · rename_i bigger
      step as ⟨ seen1, hseen1 ⟩
      step as ⟨ n, hn ⟩
      refine ⟨fun h => by omega, ?_⟩
      intro b0 hb0
      rw [at_k] at hb0
      have := Option.some.inj hb0
      subst this
      have h1 : max before.val so_far.val = so_far.val := by scalar_tac
      refine ⟨?_, by rw [hn, h1]⟩
      rw [hseen1, Slice.set_val_eq, List.map_set, h1]
    · rename_i smaller
      simp only [WP.spec_ok]
      refine ⟨fun h => by omega, ?_⟩
      intro b0 hb0
      rw [at_k] at hb0
      have := Option.some.inj hb0
      subst this
      have h1 : max before.val so_far.val = before.val := by scalar_tac
      refine ⟨?_, by rw [h1]; simp⟩
      rw [h1]
      exact (set_same_map seen.val object.val before at_k).symm

/-- A higher total stays higher: the highest of a start and some totals is at least the start. -/
theorem le_highest (told : List Std.U64) : ∀ start : Nat, start ≤ Highest start told := by
  induction told with
  | nil => intro start; simp [Highest]
  | cons t ts ih =>
    intro start
    have := ih (max start t.val)
    simp only [Highest, List.foldl_cons] at this ⊢
    omega

theorem highest_counted_proved : TheHighestIsCounted := by
  intro seen seen' j told added before hb h
  induction h generalizing before with
  | nil => exact ⟨by simp [Highest], ⟨before, hb, by simp [Highest]⟩, rfl⟩
  | @step s s1 s2 t ts n m hc rest ih =>
    have inside : j.val < s.length := (List.getElem?_eq_some_iff.mp hb).1
    have spec := count_says s j t
    rw [hc, WP.spec_ok] at spec
    obtain ⟨_, c2⟩ := spec
    obtain ⟨cmap, cn⟩ := c2 before hb
    have hlen : s1.length = s.length := by
      have := congrArg List.length cmap
      simpa using this
    obtain ⟨b', hb', hv⟩ : ∃ b', s1.val[j.val]? = some b' ∧ b'.val = max before.val t.val := by
      have key := congrArg (fun l => l[j.val]?) cmap
      dsimp only at key
      simp only [List.getElem?_map] at key
      have hset : ((s.val.map (fun x => x.val)).set j.val (max before.val t.val))[j.val]? =
          some (max before.val t.val) := by
        apply List.getElem?_set_self
        simpa using inside
      rw [hset] at key
      cases hs : s1.val[j.val]? with
      | none => rw [hs] at key; simp at key
      | some b' => rw [hs] at key; simp at key; exact ⟨b', rfl, key⟩
    obtain ⟨e1, ⟨after, ha, hv2⟩, e3⟩ := ih b' hb'
    have hh : Highest before.val (t :: ts) = Highest (max before.val t.val) ts := rfl
    have le := le_highest ts (max before.val t.val)
    rw [hv] at e1 hv2
    refine ⟨?_, ⟨after, ha, ?_⟩, e3.trans hlen⟩
    · have cn' : n.val = max before.val t.val - before.val := cn
      rw [hh]; omega
    · rw [hh]; exact hv2


theorem lost_loop_says (seen : Slice Std.U64) (wanted : Slice Std.Usize) (handed : Slice Bool)
    (same : seen.length = wanted.length) (bound : ∀ i ∈ wanted.val, i.val < handed.length) :
    lost_loop seen wanted handed 0#u64 0#usize ⦃ r =>
      r.val = min Std.U64.max (LostBelow seen.val wanted.val handed.val seen.length) ⦄ := by
  unfold lost_loop
  apply loop.spec_decr_nat
    (fun (q : Std.U64 × Std.Usize) => seen.length - q.2.val)
    (fun (q : Std.U64 × Std.Usize) =>
      q.2.val ≤ seen.length ∧
      q.1.val = min Std.U64.max (LostBelow seen.val wanted.val handed.val q.2.val))
    (fun (r : Std.U64) =>
      r.val = min Std.U64.max (LostBelow seen.val wanted.val handed.val seen.length))
  · rintro ⟨total, j⟩ ⟨le, inv⟩
    simp only at le inv ⊢
    unfold lost_loop.body
    dsimp only
    split
    · rename_i below
      have below : j.val < seen.length := by scalar_tac
      have wl : wanted.length = wanted.val.length := rfl
      step as ⟨ i1, hi1 ⟩
      have w_j : wanted.val[j.val]? = some i1 := by
        rw [List.getElem?_eq_getElem (by omega)]; simp [hi1]
      have bh := bound i1 (by rw [hi1]; exact List.getElem_mem (by omega))
      step as ⟨ b, hb ⟩
      have flag := flag_is handed i1.val bh b hb
      split
      · rename_i handed_yes
        step as ⟨ j1, hj1 ⟩
        refine ⟨by omega, ?_, by omega⟩
        rw [inv, hj1]
        have s_j : seen.val[j.val]?.isSome := by simp [List.getElem?_eq_getElem below]
        obtain ⟨x, hx⟩ := Option.isSome_iff_exists.mp s_j
        have : handed.val[i1.val]? = some true := flag.2.mp handed_yes
        simp [LostBelow, w_j, hx, this]
      · rename_i handed_no
        step as ⟨ x, hx ⟩
        step as ⟨ j1, hj1 ⟩
        refine ⟨by omega, ?_, by omega⟩
        have s_j : seen.val[j.val]? = some x := by
          rw [List.getElem?_eq_getElem below]; simp [hx]
        have no : ¬ handed.val[i1.val]? = some true := fun h => handed_no (by simpa using flag.2.mpr h)
        have add := saturating_add_val total x
        rw [hj1]
        simp only [LostBelow, w_j, s_j, no, ite_false]
        rw [add, inv]
        have : x.val ≤ Std.U64.max := by scalar_tac
        omega
    · rename_i past
      simp only [WP.spec_ok]
      have : j.val = seen.length := by scalar_tac
      rw [inv, this]
  · simp [LostBelow]

theorem lost_says : TheBytesLost := by
  intro seen wanted handed same bound
  unfold lost
  exact lost_loop_says seen wanted handed same bound

end FetchwalkCore
