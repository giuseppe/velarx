-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof that `unmask` xors byte `i` of the payload with byte `i mod 4`
-- of the key, and keeps the length.
--
-- Why it is needed: it is the second claim of Spec.lean.
--
-- Read before this file: WsCore/Spec.lean.
--
-- Notation: `f x ⦃ r => P r ⦄` reads: the Rust function `f`, given `x`, returns and its answer `r`
-- satisfies `P r`.  `s.drop i` and `s.take i` are the list `s` without its first `i` elements and its
-- first `i` elements.  `step` goes through one line of the Rust function; `scalar_tac` and `omega`
-- prove facts about numbers by arithmetic.  A loop is proved with an INVARIANT, a statement true at
-- every round, and a MEASURE, a number that falls at every round (the places left), which is why the
-- loop ends.
import WsCore.Head
open Aeneas Aeneas.Std Result velarx_ws_core
namespace WsCore

/-- The loop of `unmask` from the place `i`: the bytes before `i` are xored, the others are as they
were. -/
theorem unmask_loop_answers (orig : Slice Std.U8) (mask : Array Std.U8 4#usize)
    (payload : Slice Std.U8) (i0 : Std.Usize)
    (same_len : payload.val.length = orig.val.length) (from_start : i0.val ≤ orig.val.length)
    (so_far : ∀ k b m, orig.val[k]? = some b → mask.val[k % 4]? = some m →
      payload.val[k]? = if k < i0.val then some (b ^^^ m) else some b) :
    unmask_loop payload mask i0 ⦃ r =>
      r.val.length = orig.val.length ∧
      ∀ k b m, orig.val[k]? = some b → mask.val[k % 4]? = some m → r.val[k]? = some (b ^^^ m) ⦄ := by
  unfold unmask_loop
  apply loop.spec_decr_nat (fun (q : Slice Std.U8 × Std.Usize) => orig.val.length - q.2.val)
    (fun (q : Slice Std.U8 × Std.Usize) =>
      q.1.val.length = orig.val.length ∧ q.2.val ≤ orig.val.length ∧
      ∀ k b m, orig.val[k]? = some b → mask.val[k % 4]? = some m →
        q.1.val[k]? = if k < q.2.val then some (b ^^^ m) else some b)
  · rintro ⟨p, i⟩ ⟨len_p, from_i, is_p⟩
    simp only at len_p from_i is_p ⊢
    unfold unmask_loop.body
    by_cases below : i.val < orig.val.length
    · have below' : i < Slice.len p := by
        have : (Slice.len p).val = p.length := Slice.len_val _
        have h : p.length = p.val.length := rfl
        scalar_tac
      simp only [below', ite_true]
      step as ⟨ i2, is_i2 ⟩
      step as ⟨ i3, is_i3 ⟩
      step as ⟨ i4, is_i4 ⟩
      simp only [lift, Std.bind_ok]
      step as ⟨ s, is_s ⟩
      step as ⟨ next, is_next ⟩
      have s_val : s.val = p.val.set i.val (i4 ^^^ i3) := by rw [is_s, Slice.set_val_eq]
      refine ⟨?_, by omega, ?_, by omega⟩
      · rw [s_val, List.length_set]; exact len_p
      · intro k b m hb hm
        rw [s_val]
        by_cases hk : k = i.val
        · rw [hk] at hb hm ⊢
          have pb := is_p i.val b m hb hm
          simp only [lt_irrefl, ite_false] at pb
          obtain ⟨lt_p, p_k⟩ := List.getElem?_eq_some_iff.mp pb
          obtain ⟨lt_m, m_k⟩ := List.getElem?_eq_some_iff.mp hm
          have i3_m : i3 = m := by rw [is_i3]; simp only [is_i2]; exact m_k
          have i4_b : i4 = b := by rw [is_i4]; exact p_k
          rw [i3_m, i4_b, List.getElem?_set_self lt_p, is_next]
          simp
        · rw [List.getElem?_set_ne (Ne.symm hk), is_p k b m hb hm, is_next]
          have : (k < i.val + 1) = (k < i.val) := by
            apply propext; omega
          simp [this]
    · have below' : ¬ i < Slice.len p := by
        have : (Slice.len p).val = p.length := Slice.len_val _
        have h : p.length = p.val.length := rfl
        scalar_tac
      simp only [below', ite_false]
      refine (WP.spec_ok _).mpr ?_
      have i_end : i.val = orig.val.length := by omega
      refine ⟨len_p, ?_⟩
      intro k b m hb hm
      rw [is_p k b m hb hm]
      have : k < orig.val.length := by
        by_contra big
        simp [List.getElem?_eq_none (by omega : orig.val.length ≤ k)] at hb
      simp [this, i_end]
  · exact ⟨same_len, from_start, so_far⟩

/-- **`unmask` xors the payload with the key.** -/
theorem unmask_is_xor : UnmaskIsXor := by
  intro payload key
  unfold unmask
  refine WP.spec_mono (unmask_loop_answers payload key payload 0#usize rfl (by simp) ?_) ?_
  · intro k b m hb _
    simp [hb]
  · rintro r ⟨len_r, is_r⟩
    exact ⟨len_r, fun k b m hb hm => is_r k b m hb hm⟩

end WsCore
