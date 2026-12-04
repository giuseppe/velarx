-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs about `cpuset_mask`: the loops that read the parts of the list, their digits and set the bits do what `TheCpusetMask` of Spec.lean says (the parts are good, the bits are those of the CPUs named, `used` is the top CPU's byte plus one, the other bytes are as they were), and every number and index stays in its type.
-- Why it is needed: the list of CPUs is a text of a client, and a mask is written at a place it computes.
-- How: what the loop over the parts keeps true at each place is `Inv` (below); each turn is shown to keep it (`body_post`), a part that is refused makes the answer `None` and so needs nothing, and a part that is read names the CPUs the digits write (`part_names_dash`, `part_names_plain`) and sets exactly their bits (`set_bits3_spec`).
-- A good list is always answered: each refusal of a part (a number that is cut, a missing digit, a wrong order, a number too large) is shown, by Fine.lean, to be one a fine part does not have (`body_post` carries it, `cpuset_mask_answers` uses it).
-- Read before this file: Segments.lean and Fine.lean.
-- Notation: `f x ⦃ r => P r ⦄` is "the Rust `f` returns on `x`, with no panic and no endless loop,
--    and its answer `r` satisfies `P`"; `step` goes through one line of the Rust function and
--    `scalar_tac` proves a fact about machine numbers by arithmetic; `↑x` (or `x.val`) is the number
--    a machine integer is.
import LimitCore.Segments
import LimitCore.Fine
open Aeneas Aeneas.Std Aeneas.Data.Coinductive Result velarx_limit_core
namespace LimitCore


@[step] theorem digit_spec (b : Std.U8) : digit b ⦃ r => (r = true ↔ 48 ≤ b.val ∧ b.val ≤ 57) ⦄ := by
  unfold digit
  split <;> simp only [WP.spec_ok] <;> scalar_tac


/-- The comma that ends the part starting at `e`: not before it, not after the end, no comma between,
and it is a comma or the end of the list. -/
theorem find_comma_spec (list : Slice Std.U8) (e : Std.Usize) (h : e.val ≤ list.length) :
    cpuset_mask_loop0_loop0 list e ⦃ r => e.val ≤ r.val ∧ r.val ≤ list.length ∧
      (∀ k, e.val ≤ k → k < r.val → list.val[k]? ≠ some 44#u8) ∧
      (r.val = list.length ∨ list.val[r.val]? = some 44#u8) ⦄ := by
  unfold cpuset_mask_loop0_loop0
  apply loop.spec_decr_nat (fun (q : Std.Usize) => list.length - q.val)
    (fun (q : Std.Usize) => e.val ≤ q.val ∧ q.val ≤ list.length ∧
      ∀ k, e.val ≤ k → k < q.val → list.val[k]? ≠ some 44#u8)
    (fun (r : Std.Usize) => e.val ≤ r.val ∧ r.val ≤ list.length ∧
      (∀ k, e.val ≤ k → k < r.val → list.val[k]? ≠ some 44#u8) ∧
      (r.val = list.length ∨ list.val[r.val]? = some 44#u8))
  · intro q ⟨h1, h2, h3⟩
    unfold cpuset_mask_loop0_loop0.body
    dsimp only
    split
    · rename_i lt
      step as ⟨c, hc⟩
      have hcq : list.val[q.val]? = some c := by
        rw [hc]; exact List.getElem?_eq_getElem (by scalar_tac)
      split
      · rename_i ne
        step as ⟨q1, hq1⟩
        refine ⟨by scalar_tac, by scalar_tac, fun k hk1 hk2 => ?_, by scalar_tac⟩
        by_cases hk : k < q.val
        · exact h3 k hk1 hk
        · have : k = q.val := by scalar_tac
          subst this
          rw [hcq]
          intro eq
          have hne : c ≠ 44#u8 := by simpa using ne
          exact hne (Option.some.inj eq)
      · rename_i eq
        simp only [WP.spec_ok]
        refine ⟨h1, h2, h3, Or.inr ?_⟩
        have : c = 44#u8 := by simp at eq; scalar_tac
        rw [hcq, this]
    · rename_i ge
      simp only [WP.spec_ok]
      exact ⟨h1, h2, h3, Or.inl (by scalar_tac)⟩
  · exact ⟨le_refl _, h, fun k hk1 hk2 => by omega⟩

theorem digits_loop1_spec (list : Slice Std.U8) (e i0 : Std.Usize)
    (h : i0.val ≤ e.val ∧ e.val ≤ list.length) :
    cpuset_mask_loop0_loop1 list e i0 0#usize 0#usize ⦃ r =>
      i0.val ≤ r.1.val ∧ r.1.val ≤ e.val ∧ r.2.2.val = r.1.val - i0.val ∧
      (∀ k, i0.val ≤ k → k < r.1.val → ∃ c, list.val[k]? = some c ∧ IsDigit c) ∧
      r.2.1.val = NumberOf (Seg list.val i0.val r.1.val) ∧ r.2.1.val ≤ 81919 ∧
      (r.1.val = e.val ∨ 8192 ≤ r.2.1.val ∨ ∃ c, list.val[r.1.val]? = some c ∧ ¬ IsDigit c) ⦄ := by
  unfold cpuset_mask_loop0_loop1
  apply loop.spec_decr_nat (fun (q : Std.Usize × Std.Usize × Std.Usize) => e.val - q.1.val)
    (fun (q : Std.Usize × Std.Usize × Std.Usize) => i0.val ≤ q.1.val ∧ q.1.val ≤ e.val ∧
      q.2.2.val = q.1.val - i0.val ∧
      (∀ k, i0.val ≤ k → k < q.1.val → ∃ c, list.val[k]? = some c ∧ IsDigit c) ∧
      q.2.1.val = NumberOf (Seg list.val i0.val q.1.val) ∧ q.2.1.val ≤ 81919)
    (fun (r : Std.Usize × Std.Usize × Std.Usize) =>
      i0.val ≤ r.1.val ∧ r.1.val ≤ e.val ∧ r.2.2.val = r.1.val - i0.val ∧
      (∀ k, i0.val ≤ k → k < r.1.val → ∃ c, list.val[k]? = some c ∧ IsDigit c) ∧
      r.2.1.val = NumberOf (Seg list.val i0.val r.1.val) ∧ r.2.1.val ≤ 81919 ∧
      (r.1.val = e.val ∨ 8192 ≤ r.2.1.val ∨ ∃ c, list.val[r.1.val]? = some c ∧ ¬ IsDigit c))
  · rintro ⟨i1, a1, d1⟩ ⟨h1, h2, h3, h4, h5, h6⟩
    simp only at h1 h2 h3 h4 h5 h6 ⊢
    have hm : MAX_CPUS.val = 8192 := by simp [MAX_CPUS]
    unfold cpuset_mask_loop0_loop1.body
    split
    · rename_i lt
      step as ⟨c, hc⟩
      have hcq : list.val[i1.val]? = some c := by
        rw [hc]; exact List.getElem?_eq_getElem (by scalar_tac)
      step as ⟨isd, hisd⟩
      split
      · rename_i isdig
        split
        · rename_i capok
          step*
          have hi4 : i4.val = c.val - 48 := by
            rw [i4_post]; simp [UScalar.cast_val_eq]
            have h3b := i3.hBounds
            simp only [UScalarTy.numBits] at h3b
            rcases System.Platform.numBits_eq with hp | hp <;> rw [hp] <;> scalar_tac
          have hcd := hisd.mp isdig
          refine ⟨by scalar_tac, by scalar_tac, by scalar_tac, fun k hk1 hk2 => ?_, ?_, by scalar_tac, by scalar_tac⟩
          · by_cases hk : k < i1.val
            · exact h4 k hk1 hk
            · have : k = i1.val := by scalar_tac
              subst this
              exact ⟨c, hcq, hcd⟩
          · rw [i5_post, seg_snoc list.val i0.val i1.val c h1 hcq, number_of_snoc, a1_post, i2_post, hi4, h5]
        · simp only [WP.spec_ok]
          exact ⟨h1, h2, h3, h4, h5, h6, Or.inr (Or.inl (by scalar_tac))⟩
      · rename_i notdig
        simp only [WP.spec_ok]
        refine ⟨h1, h2, h3, h4, h5, h6, Or.inr (Or.inr ⟨c, hcq, fun hd => notdig (hisd.mpr hd)⟩)⟩
    · simp only [WP.spec_ok]
      exact ⟨h1, h2, h3, h4, h5, h6, Or.inl (by scalar_tac)⟩
  · exact ⟨le_refl _, h.1, by simp, fun k h1 h2 => by simp only at h2; omega, by simp [seg_nil, number_of_nil], by simp⟩

theorem digits_loop2_spec (list : Slice Std.U8) (e i0 : Std.Usize)
    (h : i0.val ≤ e.val ∧ e.val ≤ list.length) :
    cpuset_mask_loop0_loop2 list e i0 0#usize 0#usize ⦃ r =>
      i0.val ≤ r.1.val ∧ r.1.val ≤ e.val ∧ r.2.2.val = r.1.val - i0.val ∧
      (∀ k, i0.val ≤ k → k < r.1.val → ∃ c, list.val[k]? = some c ∧ IsDigit c) ∧
      r.2.1.val = NumberOf (Seg list.val i0.val r.1.val) ∧ r.2.1.val ≤ 81919 ∧
      (r.1.val = e.val ∨ 8192 ≤ r.2.1.val ∨ ∃ c, list.val[r.1.val]? = some c ∧ ¬ IsDigit c) ⦄ := by
  unfold cpuset_mask_loop0_loop2
  apply loop.spec_decr_nat (fun (q : Std.Usize × Std.Usize × Std.Usize) => e.val - q.1.val)
    (fun (q : Std.Usize × Std.Usize × Std.Usize) => i0.val ≤ q.1.val ∧ q.1.val ≤ e.val ∧
      q.2.2.val = q.1.val - i0.val ∧
      (∀ k, i0.val ≤ k → k < q.1.val → ∃ c, list.val[k]? = some c ∧ IsDigit c) ∧
      q.2.1.val = NumberOf (Seg list.val i0.val q.1.val) ∧ q.2.1.val ≤ 81919)
    (fun (r : Std.Usize × Std.Usize × Std.Usize) =>
      i0.val ≤ r.1.val ∧ r.1.val ≤ e.val ∧ r.2.2.val = r.1.val - i0.val ∧
      (∀ k, i0.val ≤ k → k < r.1.val → ∃ c, list.val[k]? = some c ∧ IsDigit c) ∧
      r.2.1.val = NumberOf (Seg list.val i0.val r.1.val) ∧ r.2.1.val ≤ 81919 ∧
      (r.1.val = e.val ∨ 8192 ≤ r.2.1.val ∨ ∃ c, list.val[r.1.val]? = some c ∧ ¬ IsDigit c))
  · rintro ⟨i1, a1, d1⟩ ⟨h1, h2, h3, h4, h5, h6⟩
    simp only at h1 h2 h3 h4 h5 h6 ⊢
    have hm : MAX_CPUS.val = 8192 := by simp [MAX_CPUS]
    unfold cpuset_mask_loop0_loop2.body
    split
    · rename_i lt
      step as ⟨c, hc⟩
      have hcq : list.val[i1.val]? = some c := by
        rw [hc]; exact List.getElem?_eq_getElem (by scalar_tac)
      step as ⟨isd, hisd⟩
      split
      · rename_i isdig
        split
        · rename_i capok
          step*
          have hi4 : i4.val = c.val - 48 := by
            rw [i4_post]; simp [UScalar.cast_val_eq]
            have h3b := i3.hBounds
            simp only [UScalarTy.numBits] at h3b
            rcases System.Platform.numBits_eq with hp | hp <;> rw [hp] <;> scalar_tac
          have hcd := hisd.mp isdig
          refine ⟨by scalar_tac, by scalar_tac, by scalar_tac, fun k hk1 hk2 => ?_, ?_, by scalar_tac, by scalar_tac⟩
          · by_cases hk : k < i1.val
            · exact h4 k hk1 hk
            · have : k = i1.val := by scalar_tac
              subst this
              exact ⟨c, hcq, hcd⟩
          · rw [i5_post, seg_snoc list.val i0.val i1.val c h1 hcq, number_of_snoc, b2_post, i2_post, hi4, h5]
        · simp only [WP.spec_ok]
          exact ⟨h1, h2, h3, h4, h5, h6, Or.inr (Or.inl (by scalar_tac))⟩
      · rename_i notdig
        simp only [WP.spec_ok]
        refine ⟨h1, h2, h3, h4, h5, h6, Or.inr (Or.inr ⟨c, hcq, fun hd => notdig (hisd.mpr hd)⟩)⟩
    · simp only [WP.spec_ok]
      exact ⟨h1, h2, h3, h4, h5, h6, Or.inl (by scalar_tac)⟩
  · exact ⟨le_refl _, h.1, by simp, fun k h1 h2 => by simp only at h2; omega, by simp [seg_nil, number_of_nil], by simp⟩

/-- Setting the bit `k` of a number sets that bit and no other. -/
theorem bit_or_pow (c k j : Nat) : ((c ||| 2 ^ k) / 2 ^ j % 2 = 1) ↔ (c / 2 ^ j % 2 = 1 ∨ j = k) := by
  have e1 := Nat.testBit_eq_decide_div_mod_eq (x := c ||| 2 ^ k) (i := j)
  have e2 := Nat.testBit_eq_decide_div_mod_eq (x := c) (i := j)
  rw [Nat.testBit_or, Nat.testBit_two_pow] at e1
  constructor
  · intro h
    have : (c.testBit j || decide (k = j)) = true := by rw [e1]; simpa using h
    simp only [Bool.or_eq_true, decide_eq_true_eq] at this
    rcases this with h1 | h1
    · left; rw [e2] at h1; simpa using h1
    · right; omega
  · rintro (h | h)
    · have : c.testBit j = true := by rw [e2]; simpa using h
      have : (c.testBit j || decide (k = j)) = true := by simp [this]
      have h2 := e1; rw [this] at h2; simpa using h2.symm
    · have : (c.testBit j || decide (k = j)) = true := by simp [h]
      have h2 := e1; rw [this] at h2; simpa using h2.symm

/-- The bits of a list of bytes in which one byte is replaced. -/
theorem bit_of_set (l : List Std.U8) (p : Nat) (v c : Std.U8) (hc : l[p]? = some c) (x : Nat) :
    BitOf (l.set p v) x ↔ (if x / 8 = p then v.val / 2 ^ (x % 8) % 2 = 1 else BitOf l x) := by
  have hp : p < l.length := (List.getElem?_eq_some_iff.mp hc).1
  unfold BitOf
  rw [List.getElem?_set]
  by_cases eq : p = x / 8
  · subst eq
    simp [hp]
  · simp [eq, Ne.symm eq]

theorem set_bits3_spec (b a : Std.Usize) (mask : Std.Array Std.U8 1024#usize)
    (hab : a.val ≤ b.val) (hb : b.val < 8192) :
    cpuset_mask_loop0_loop3 mask b a ⦃ r =>
      (∀ n, n < 8192 → (BitOf r.val n ↔ BitOf mask.val n ∨ (a.val ≤ n ∧ n ≤ b.val))) ∧
      (∀ k, b.val / 8 < k → r.val[k]? = mask.val[k]?) ⦄ := by
  unfold cpuset_mask_loop0_loop3
  apply loop.spec_decr_nat (fun (q : Std.Array Std.U8 1024#usize × Std.Usize) => b.val + 1 - q.2.val)
    (fun (q : Std.Array Std.U8 1024#usize × Std.Usize) => a.val ≤ q.2.val ∧ q.2.val ≤ b.val + 1 ∧
      (∀ n, n < 8192 → (BitOf q.1.val n ↔ BitOf mask.val n ∨ (a.val ≤ n ∧ n < q.2.val))) ∧
      (∀ k, b.val / 8 < k → q.1.val[k]? = mask.val[k]?))
    (fun (r : Std.Array Std.U8 1024#usize) =>
      (∀ n, n < 8192 → (BitOf r.val n ↔ BitOf mask.val n ∨ (a.val ≤ n ∧ n ≤ b.val))) ∧
      (∀ k, b.val / 8 < k → r.val[k]? = mask.val[k]?))
  · rintro ⟨m1, n0⟩ ⟨h1, h2, h3, h4⟩
    simp only at h1 h2 h3 h4 ⊢
    unfold cpuset_mask_loop0_loop3.body
    split
    · rename_i le
      step*
      have hi : i.val < 8 := by scalar_tac
      have hi1 : i1.val = 2 ^ i.val := by
        rw [i1_post, Nat.shiftLeft_eq, one_mul]
        have : 2 ^ i.val ≤ 2 ^ 7 := Nat.pow_le_pow_right (by norm_num) (by omega)
        have hs : U8.size = 256 := by rw [U8.size]; simp [U8.numBits]
        rw [hs]; exact Nat.mod_eq_of_lt (by omega)
      have hi4 : i4.val = i3.val ||| 2 ^ i.val := by rw [i4_post, UScalar.val_or, hi1]
      have hn8 : n0.val / 8 < 1024 := by scalar_tac
      have hget : m1.val[n0.val / 8]? = some i3 := by
        rw [← i2_post, i3_post]; exact List.getElem?_eq_getElem (by scalar_tac)
      have hmem : (a.val) = m1.val.set (n0.val / 8) i4 := by
        rw [a_post, Std.Array.set_val_eq, i2_post]
      refine ⟨by scalar_tac, by scalar_tac, fun x hx => ?_, fun k hk => ?_, by scalar_tac⟩
      · rw [hmem, bit_of_set _ _ _ _ hget]
        by_cases same : x / 8 = n0.val / 8
        · simp only [same, ite_true]
          have hold := h3 x hx
          have hbit : BitOf m1.val x ↔ i3.val / 2 ^ (x % 8) % 2 = 1 := by
            unfold BitOf; rw [same, hget]; simp
          rw [hi4, bit_or_pow, ← hbit, hold]
          by_cases hx2 : x % 8 = i.val
          · have : x = n0.val := by omega
            subst this
            simp only [or_true, true_iff, hx2]
            right; constructor <;> scalar_tac
          · have : x ≠ n0.val := fun h => hx2 (by rw [h, i_post])
            simp only [hx2, or_false]
            constructor <;> rintro (h | ⟨p, q⟩)
            · exact Or.inl h
            · exact Or.inr ⟨p, by omega⟩
            · exact Or.inl h
            · exact Or.inr ⟨p, by omega⟩
        · simp only [same, ite_false]
          have hne : x ≠ n0.val := fun h => same (by rw [h])
          rw [h3 x hx]
          constructor <;> rintro (h | ⟨p, q⟩)
          · exact Or.inl h
          · exact Or.inr ⟨p, by omega⟩
          · exact Or.inl h
          · exact Or.inr ⟨p, by omega⟩
      · rw [hmem, List.getElem?_set_ne (by scalar_tac)]
        exact h4 k hk
    · simp only [WP.spec_ok]
      refine ⟨fun n hn => ?_, h4⟩
      rw [h3 n hn]
      have : n0.val = b.val + 1 := by scalar_tac
      constructor <;> rintro (h | ⟨x, y⟩) <;> first | exact Or.inl h | (right; constructor <;> omega)
  · refine ⟨le_refl _, by scalar_tac, fun n hn => ?_, fun _ _ => rfl⟩
    simp only
    constructor
    · exact Or.inl
    · rintro (h | ⟨_, h⟩)
      · exact h
      · omega

theorem set_bits4_spec (b a : Std.Usize) (mask : Std.Array Std.U8 1024#usize)
    (hab : a.val ≤ b.val) (hb : b.val < 8192) :
    cpuset_mask_loop0_loop4 mask b a ⦃ r =>
      (∀ n, n < 8192 → (BitOf r.val n ↔ BitOf mask.val n ∨ (a.val ≤ n ∧ n ≤ b.val))) ∧
      (∀ k, b.val / 8 < k → r.val[k]? = mask.val[k]?) ⦄ := by
  unfold cpuset_mask_loop0_loop4
  apply loop.spec_decr_nat (fun (q : Std.Array Std.U8 1024#usize × Std.Usize) => b.val + 1 - q.2.val)
    (fun (q : Std.Array Std.U8 1024#usize × Std.Usize) => a.val ≤ q.2.val ∧ q.2.val ≤ b.val + 1 ∧
      (∀ n, n < 8192 → (BitOf q.1.val n ↔ BitOf mask.val n ∨ (a.val ≤ n ∧ n < q.2.val))) ∧
      (∀ k, b.val / 8 < k → q.1.val[k]? = mask.val[k]?))
    (fun (r : Std.Array Std.U8 1024#usize) =>
      (∀ n, n < 8192 → (BitOf r.val n ↔ BitOf mask.val n ∨ (a.val ≤ n ∧ n ≤ b.val))) ∧
      (∀ k, b.val / 8 < k → r.val[k]? = mask.val[k]?))
  · rintro ⟨m1, n0⟩ ⟨h1, h2, h3, h4⟩
    simp only at h1 h2 h3 h4 ⊢
    unfold cpuset_mask_loop0_loop4.body
    split
    · rename_i le
      step*
      have hi : i.val < 8 := by scalar_tac
      have hi1 : i1.val = 2 ^ i.val := by
        rw [i1_post, Nat.shiftLeft_eq, one_mul]
        have : 2 ^ i.val ≤ 2 ^ 7 := Nat.pow_le_pow_right (by norm_num) (by omega)
        have hs : U8.size = 256 := by rw [U8.size]; simp [U8.numBits]
        rw [hs]; exact Nat.mod_eq_of_lt (by omega)
      have hi4 : i4.val = i3.val ||| 2 ^ i.val := by rw [i4_post, UScalar.val_or, hi1]
      have hn8 : n0.val / 8 < 1024 := by scalar_tac
      have hget : m1.val[n0.val / 8]? = some i3 := by
        rw [← i2_post, i3_post]; exact List.getElem?_eq_getElem (by scalar_tac)
      have hmem : (a.val) = m1.val.set (n0.val / 8) i4 := by
        rw [a_post, Std.Array.set_val_eq, i2_post]
      refine ⟨by scalar_tac, by scalar_tac, fun x hx => ?_, fun k hk => ?_, by scalar_tac⟩
      · rw [hmem, bit_of_set _ _ _ _ hget]
        by_cases same : x / 8 = n0.val / 8
        · simp only [same, ite_true]
          have hold := h3 x hx
          have hbit : BitOf m1.val x ↔ i3.val / 2 ^ (x % 8) % 2 = 1 := by
            unfold BitOf; rw [same, hget]; simp
          rw [hi4, bit_or_pow, ← hbit, hold]
          by_cases hx2 : x % 8 = i.val
          · have : x = n0.val := by omega
            subst this
            simp only [or_true, true_iff, hx2]
            right; constructor <;> scalar_tac
          · have : x ≠ n0.val := fun h => hx2 (by rw [h, i_post])
            simp only [hx2, or_false]
            constructor <;> rintro (h | ⟨p, q⟩)
            · exact Or.inl h
            · exact Or.inr ⟨p, by omega⟩
            · exact Or.inl h
            · exact Or.inr ⟨p, by omega⟩
        · simp only [same, ite_false]
          have hne : x ≠ n0.val := fun h => same (by rw [h])
          rw [h3 x hx]
          constructor <;> rintro (h | ⟨p, q⟩)
          · exact Or.inl h
          · exact Or.inr ⟨p, by omega⟩
          · exact Or.inl h
          · exact Or.inr ⟨p, by omega⟩
      · rw [hmem, List.getElem?_set_ne (by scalar_tac)]
        exact h4 k hk
    · simp only [WP.spec_ok]
      refine ⟨fun n hn => ?_, h4⟩
      rw [h3 n hn]
      have : n0.val = b.val + 1 := by scalar_tac
      constructor <;> rintro (h | ⟨x, y⟩) <;> first | exact Or.inl h | (right; constructor <;> omega)
  · refine ⟨le_refl _, by scalar_tac, fun n hn => ?_, fun _ _ => rfl⟩
    simp only
    constructor
    · exact Or.inl
    · rintro (h | ⟨_, h⟩)
      · exact h
      · omega

theorem set_bits5_spec (b a : Std.Usize) (mask : Std.Array Std.U8 1024#usize)
    (hab : a.val ≤ b.val) (hb : b.val < 8192) :
    cpuset_mask_loop0_loop5 mask b a ⦃ r =>
      (∀ n, n < 8192 → (BitOf r.val n ↔ BitOf mask.val n ∨ (a.val ≤ n ∧ n ≤ b.val))) ∧
      (∀ k, b.val / 8 < k → r.val[k]? = mask.val[k]?) ⦄ := by
  unfold cpuset_mask_loop0_loop5
  apply loop.spec_decr_nat (fun (q : Std.Array Std.U8 1024#usize × Std.Usize) => b.val + 1 - q.2.val)
    (fun (q : Std.Array Std.U8 1024#usize × Std.Usize) => a.val ≤ q.2.val ∧ q.2.val ≤ b.val + 1 ∧
      (∀ n, n < 8192 → (BitOf q.1.val n ↔ BitOf mask.val n ∨ (a.val ≤ n ∧ n < q.2.val))) ∧
      (∀ k, b.val / 8 < k → q.1.val[k]? = mask.val[k]?))
    (fun (r : Std.Array Std.U8 1024#usize) =>
      (∀ n, n < 8192 → (BitOf r.val n ↔ BitOf mask.val n ∨ (a.val ≤ n ∧ n ≤ b.val))) ∧
      (∀ k, b.val / 8 < k → r.val[k]? = mask.val[k]?))
  · rintro ⟨m1, n0⟩ ⟨h1, h2, h3, h4⟩
    simp only at h1 h2 h3 h4 ⊢
    unfold cpuset_mask_loop0_loop5.body
    split
    · rename_i le
      step*
      have hi : i.val < 8 := by scalar_tac
      have hi1 : i1.val = 2 ^ i.val := by
        rw [i1_post, Nat.shiftLeft_eq, one_mul]
        have : 2 ^ i.val ≤ 2 ^ 7 := Nat.pow_le_pow_right (by norm_num) (by omega)
        have hs : U8.size = 256 := by rw [U8.size]; simp [U8.numBits]
        rw [hs]; exact Nat.mod_eq_of_lt (by omega)
      have hi4 : i4.val = i3.val ||| 2 ^ i.val := by rw [i4_post, UScalar.val_or, hi1]
      have hn8 : n0.val / 8 < 1024 := by scalar_tac
      have hget : m1.val[n0.val / 8]? = some i3 := by
        rw [← i2_post, i3_post]; exact List.getElem?_eq_getElem (by scalar_tac)
      have hmem : (a.val) = m1.val.set (n0.val / 8) i4 := by
        rw [a_post, Std.Array.set_val_eq, i2_post]
      refine ⟨by scalar_tac, by scalar_tac, fun x hx => ?_, fun k hk => ?_, by scalar_tac⟩
      · rw [hmem, bit_of_set _ _ _ _ hget]
        by_cases same : x / 8 = n0.val / 8
        · simp only [same, ite_true]
          have hold := h3 x hx
          have hbit : BitOf m1.val x ↔ i3.val / 2 ^ (x % 8) % 2 = 1 := by
            unfold BitOf; rw [same, hget]; simp
          rw [hi4, bit_or_pow, ← hbit, hold]
          by_cases hx2 : x % 8 = i.val
          · have : x = n0.val := by omega
            subst this
            simp only [or_true, true_iff, hx2]
            right; constructor <;> scalar_tac
          · have : x ≠ n0.val := fun h => hx2 (by rw [h, i_post])
            simp only [hx2, or_false]
            constructor <;> rintro (h | ⟨p, q⟩)
            · exact Or.inl h
            · exact Or.inr ⟨p, by omega⟩
            · exact Or.inl h
            · exact Or.inr ⟨p, by omega⟩
        · simp only [same, ite_false]
          have hne : x ≠ n0.val := fun h => same (by rw [h])
          rw [h3 x hx]
          constructor <;> rintro (h | ⟨p, q⟩)
          · exact Or.inl h
          · exact Or.inr ⟨p, by omega⟩
          · exact Or.inl h
          · exact Or.inr ⟨p, by omega⟩
      · rw [hmem, List.getElem?_set_ne (by scalar_tac)]
        exact h4 k hk
    · simp only [WP.spec_ok]
      refine ⟨fun n hn => ?_, h4⟩
      rw [h3 n hn]
      have : n0.val = b.val + 1 := by scalar_tac
      constructor <;> rintro (h | ⟨x, y⟩) <;> first | exact Or.inl h | (right; constructor <;> omega)
  · refine ⟨le_refl _, by scalar_tac, fun n hn => ?_, fun _ _ => rfl⟩
    simp only
    constructor
    · exact Or.inl
    · rintro (h | ⟨_, h⟩)
      · exact h
      · omega



/-- A digit is not a dash. -/
theorem digit_not_dash (c : Std.U8) (h : IsDigit c) : c ≠ 45#u8 := by
  intro e; subst e; unfold IsDigit at h; simp at h

/-- What is before the first dash is the same in two ways of reading a list as `x - y`, when the
bytes before it are not dashes. -/
theorem split_at_dash (x x' y y' : List Std.U8) (hx : ∀ c ∈ x, c ≠ 45#u8) (hx' : ∀ c ∈ x', c ≠ 45#u8)
    (h : x ++ 45#u8 :: y = x' ++ 45#u8 :: y') : x = x' ∧ y = y' := by
  induction x generalizing x' with
  | nil =>
    cases x' with
    | nil => simpa using h
    | cons c t => simp at h; exact absurd h.1.symm (hx' c (by simp))
  | cons c t ih =>
    cases x' with
    | nil => simp at h; exact absurd h.1 (hx c (by simp))
    | cons c' t' =>
      simp only [List.cons_append, List.cons.injEq] at h
      obtain ⟨hc, ht⟩ := h
      have := ih t' (fun d hd => hx d (by simp [hd])) (fun d hd => hx' d (by simp [hd])) ht
      exact ⟨by rw [hc, this.1], this.2⟩

/-- A part names one pair of numbers, not two. -/
theorem part_names_unique {p : List Std.U8} {a b a' b' : Nat} (h : PartNames p a b)
    (h' : PartNames p a' b') : a = a' ∧ b = b' := by
  rcases h with ⟨⟨_, hd⟩, ha, hb⟩ | ⟨x, y, hp, hx, hy, ha, hb⟩ <;>
    rcases h' with ⟨⟨_, hd'⟩, ha', hb'⟩ | ⟨x', y', hp', hx', hy', ha', hb'⟩
  · omega
  · exfalso
    exact digit_not_dash 45#u8 (hd _ (by rw [hp']; simp)) rfl
  · exfalso
    exact digit_not_dash 45#u8 (hd' _ (by rw [hp]; simp)) rfl
  · have := split_at_dash x x' y y' (fun c hc => digit_not_dash c (hx.2 c hc))
      (fun c hc => digit_not_dash c (hx'.2 c hc)) (hp.symm.trans hp')
    rw [ha, hb, ha', hb', this.1, this.2]
    exact ⟨rfl, rfl⟩

/-- Nothing is named by nothing. -/
theorem part_names_nil {a b : Nat} : ¬ PartNames [] a b := by
  rintro (⟨⟨h, _⟩, _⟩ | ⟨x, y, h, _⟩)
  · exact h rfl
  · simp at h

/-- A part that starts and ends where the walk is. -/
theorem part_ends_here (list : List Std.U8) (pos e i j : Nat) (hpos : pos = 0 ∨ list[pos - 1]? = some 44#u8)
    (hpart : IsPart list pos e) (hother : IsPart list i j) (h1 : pos ≤ j) (h2 : j ≤ e) :
    i = pos ∧ j = e := by
  have hel : e ≤ list.length := hpart.2.1
  obtain ⟨_, _, _, _, hfree⟩ := hpart
  obtain ⟨hij, hjl, hi, hj, hfree'⟩ := hother
  have hje : j = e := by
    by_contra ne
    rcases hj with hj | hj
    · omega
    · exact hfree j h1 (by omega) hj
  subst hje
  refine ⟨?_, rfl⟩
  by_contra ne
  rcases Nat.lt_or_gt_of_ne ne with lt | gt
  · rcases hpos with hz | hc
    · omega
    · exact hfree' (pos - 1) (by omega) (by omega) hc
  · rcases hi with hz | hc
    · omega
    · exact hfree (i - 1) (by omega) (by omega) hc



/-- The CPUs the parts of the list that end before the place `pos` name. -/
def NamedBy (list : List Std.U8) (pos n : Nat) : Prop :=
  ∃ i j, IsPart list i j ∧ j < pos ∧ ∃ a b, PartNames (Seg list i j) a b ∧ a ≤ n ∧ n ≤ b

/-- What the loop over the parts keeps true when it is at the place `pos` (just after a comma, or at
the start) with the mask `mask`, made from the mask `mask0` it was given. -/
def Inv (list mask0 mask : List Std.U8) (used pos : Nat) : Prop :=
  pos ≤ list.length + 1 ∧ (pos = 0 ∨ list[pos - 1]? = some 44#u8 ∨ pos = list.length + 1) ∧
  used ≤ 1024 ∧ (∀ i j, IsPart list i j → j < pos → PartIsFine (Seg list i j)) ∧
  (∀ n, n < 8192 → (BitOf mask n ↔ BitOf mask0 n ∨ NamedBy list pos n)) ∧
  ((used = 0 ∧ ∀ n, ¬ NamedBy list pos n) ∨
    ∃ top, NamedBy list pos top ∧ (∀ n, NamedBy list pos n → n ≤ top) ∧ used = top / 8 + 1) ∧
  (∀ k, used ≤ k → k < 1024 → mask[k]? = mask0[k]?)

/-- At the start nothing is read and nothing is set. -/
theorem inv_start (list mask : List Std.U8) : Inv list mask mask 0 0 := by
  refine ⟨by omega, Or.inl rfl, by omega, fun i j _ h => by omega, fun n _ => ?_, Or.inl ⟨rfl, ?_⟩,
    fun _ _ _ => rfl⟩
  · constructor
    · exact Or.inl
    · rintro (h | ⟨i, j, _, h, _⟩)
      · exact h
      · omega
  · rintro n ⟨i, j, _, h, _⟩; omega

/-- The new CPUs named once the part from `pos` to `e` is read. -/
theorem named_by_extend (list : List Std.U8) (pos e a b n : Nat)
    (hpos : pos = 0 ∨ list[pos - 1]? = some 44#u8) (hpart : IsPart list pos e)
    (hnames : PartNames (Seg list pos e) a b) :
    NamedBy list (e + 1) n ↔ NamedBy list pos n ∨ (a ≤ n ∧ n ≤ b) := by
  constructor
  · rintro ⟨i, j, ip, jlt, a', b', pn, h1, h2⟩
    by_cases before : j < pos
    · exact Or.inl ⟨i, j, ip, before, a', b', pn, h1, h2⟩
    · obtain ⟨hi, hj⟩ := part_ends_here list pos e i j hpos hpart ip (by omega) (by omega)
      subst hi; subst hj
      have := part_names_unique pn hnames
      right
      omega
  · rintro (⟨i, j, ip, jlt, rest⟩ | ⟨h1, h2⟩)
    · exact ⟨i, j, ip, by have := hpart.1; omega, rest⟩
    · exact ⟨pos, e, hpart, by omega, a, b, hnames, h1, h2⟩

/-- The place after a part is at the start of another one, or past the end. -/
theorem boundary_after_part (list : List Std.U8) (pos e : Nat) (hpart : IsPart list pos e) :
    e + 1 ≤ list.length + 1 ∧ (e + 1 = 0 ∨ list[e + 1 - 1]? = some 44#u8 ∨ e + 1 = list.length + 1) := by
  obtain ⟨_, hl, _, hj, _⟩ := hpart
  refine ⟨by omega, ?_⟩
  rcases hj with h | h
  · exact Or.inr (Or.inr (by omega))
  · exact Or.inr (Or.inl (by simpa using h))

/-- Reading an empty part changes nothing. -/
theorem inv_after_empty_part (list mask0 mask : List Std.U8) (used pos e : Nat)
    (hinv : Inv list mask0 mask used pos) (hpart : IsPart list pos e) (hempty : Seg list pos e = []) :
    Inv list mask0 mask used (e + 1) := by
  obtain ⟨hp1, hp2, hu, hfine, hbits, hused, hrest⟩ := hinv
  have hpos : pos = 0 ∨ list[pos - 1]? = some 44#u8 := by
    have : e ≤ list.length := hpart.2.1
    have : pos ≤ e := hpart.1
    rcases hp2 with h | h | h
    · exact Or.inl h
    · exact Or.inr h
    · omega
  have ext : ∀ n, NamedBy list (e + 1) n ↔ NamedBy list pos n := by
    intro n
    constructor
    · rintro ⟨i, j, ip, jlt, a', b', pn, h1, h2⟩
      by_cases before : j < pos
      · exact ⟨i, j, ip, before, a', b', pn, h1, h2⟩
      · obtain ⟨hi, hj⟩ := part_ends_here list pos e i j hpos hpart ip (by omega) (by omega)
        subst hi; subst hj
        rw [hempty] at pn
        exact (part_names_nil pn).elim
    · rintro ⟨i, j, ip, jlt, rest⟩
      exact ⟨i, j, ip, by have := hpart.1; omega, rest⟩
  obtain ⟨hb1, hb2⟩ := boundary_after_part list pos e hpart
  refine ⟨hb1, hb2, hu, fun i j ip jlt => ?_, fun n hn => ?_, ?_, hrest⟩
  · by_cases before : j < pos
    · exact hfine i j ip before
    · obtain ⟨hi, hj⟩ := part_ends_here list pos e i j hpos hpart ip (by omega) (by omega)
      subst hi; subst hj
      rw [hempty]; exact Or.inl rfl
  · rw [hbits n hn, ext n]
  · simp only [ext]; exact hused

/-- Reading a part that names the CPUs `a` to `b`, with the bits set and the length updated, keeps
what the loop keeps. -/
theorem inv_after_named_part (list mask0 mask mask1 : List Std.U8) (used used1 pos e a b : Nat)
    (hinv : Inv list mask0 mask used pos) (hpart : IsPart list pos e)
    (hnames : PartNames (Seg list pos e) a b) (hab : a ≤ b) (hb : b < 8192)
    (hbits : ∀ n, n < 8192 → (BitOf mask1 n ↔ BitOf mask n ∨ (a ≤ n ∧ n ≤ b)))
    (hrest : ∀ k, b / 8 < k → mask1[k]? = mask[k]?)
    (hused : used1 = if used < b / 8 + 1 then b / 8 + 1 else used) :
    Inv list mask0 mask1 used1 (e + 1) := by
  obtain ⟨hp1, hp2, hu, hfine, hbits0, hused0, hrest0⟩ := hinv
  have hpos : pos = 0 ∨ list[pos - 1]? = some 44#u8 := by
    have : e ≤ list.length := hpart.2.1
    have : pos ≤ e := hpart.1
    rcases hp2 with h | h | h
    · exact Or.inl h
    · exact Or.inr h
    · omega
  have ext := fun n => named_by_extend list pos e a b n hpos hpart hnames
  obtain ⟨hb1, hb2⟩ := boundary_after_part list pos e hpart
  refine ⟨hb1, hb2, by split at hused <;> omega, fun i j ip jlt => ?_, fun n hn => ?_, ?_, ?_⟩
  · by_cases before : j < pos
    · exact hfine i j ip before
    · obtain ⟨hi, hj⟩ := part_ends_here list pos e i j hpos hpart ip (by omega) (by omega)
      subst hi; subst hj
      exact Or.inr ⟨a, b, hnames, hab, hb⟩
  · rw [hbits n hn, hbits0 n hn, ext n]
    constructor
    · rintro ((h | h) | h)
      · exact Or.inl h
      · exact Or.inr (Or.inl h)
      · exact Or.inr (Or.inr h)
    · rintro (h | h | h)
      · exact Or.inl (Or.inl h)
      · exact Or.inl (Or.inr h)
      · exact Or.inr h
  · rcases hused0 with ⟨hz, hnone⟩ | ⟨top, htop, hmax, hu⟩
    · right
      refine ⟨b, (ext b).mpr (Or.inr ⟨hab, le_refl _⟩), fun n hn => ?_, ?_⟩
      · rcases (ext n).mp hn with h | h
        · exact absurd h (hnone n)
        · exact h.2
      · rw [hused]; split <;> omega
    · right
      by_cases hbt : b ≤ top
      · refine ⟨top, (ext top).mpr (Or.inl htop), fun n hn => ?_, ?_⟩
        · rcases (ext n).mp hn with h | h
          · exact hmax n h
          · exact le_trans h.2 hbt
        · rw [hused]; split <;> omega
      · refine ⟨b, (ext b).mpr (Or.inr ⟨hab, le_refl _⟩), fun n hn => ?_, ?_⟩
        · rcases (ext n).mp hn with h | h
          · have := hmax n h; omega
          · exact h.2
        · rw [hused]; split <;> omega
  · intro k hk1 hk2
    have hk1' : used ≤ k := by split at hused <;> omega
    have hk1'' : b / 8 < k := by split at hused <;> omega
    rw [hrest k hk1'', hrest0 k hk1' hk2]


/-- A run of digits from `pos` to `j` is the piece `Digits`. -/
theorem digits_of_run (list : List Std.U8) (pos j : Nat) (hj : j ≤ list.length) (hn : pos < j)
    (hdig : ∀ k, pos ≤ k → k < j → ∃ c, list[k]? = some c ∧ IsDigit c) : Digits (Seg list pos j) := by
  constructor
  · intro h
    have := seg_length list pos j hj
    rw [h] at this
    simp at this
    omega
  · intro c hc
    obtain ⟨k, hk1, hk2, hk⟩ := seg_mem list pos j c hc
    obtain ⟨c', hc', hd⟩ := hdig k hk1 hk2
    rw [hk] at hc'
    cases hc'
    exact hd

/-- The part is one number: the digits up to its end. -/
theorem part_names_plain (list : List Std.U8) (pos e a : Nat) (hpart : IsPart list pos e) (hlt : pos < e)
    (hdig : ∀ k, pos ≤ k → k < e → ∃ c, list[k]? = some c ∧ IsDigit c)
    (ha : a = NumberOf (Seg list pos e)) : PartNames (Seg list pos e) a a :=
  Or.inl ⟨digits_of_run list pos e hpart.2.1 hlt hdig, ha, rfl⟩

/-- The part is two numbers and a dash. -/
theorem part_names_dash (list : List Std.U8) (pos i1 e a b : Nat) (hpart : IsPart list pos e)
    (h1 : pos < i1) (h2 : i1 < e)
    (hdig : ∀ k, pos ≤ k → k < i1 → ∃ c, list[k]? = some c ∧ IsDigit c)
    (ha : a = NumberOf (Seg list pos i1)) (hdash : list[i1]? = some 45#u8)
    (h3 : i1 + 1 < e) (hdig2 : ∀ k, i1 + 1 ≤ k → k < e → ∃ c, list[k]? = some c ∧ IsDigit c)
    (hb : b = NumberOf (Seg list (i1 + 1) e)) : PartNames (Seg list pos e) a b := by
  refine Or.inr ⟨Seg list pos i1, Seg list (i1 + 1) e, seg_split list pos i1 e 45#u8 h1.le h2 hpart.2.1 hdash,
    digits_of_run list pos i1 (by have := hpart.2.1; omega) h1 hdig,
    digits_of_run list (i1 + 1) e hpart.2.1 h3 hdig2, ha, hb⟩


/-- What one turn of the loop over the parts gives: it stops, or goes on with what the loop keeps
and a place that is further. -/
def BodyPost (list : Slice Std.U8) (mask0 : Std.Array Std.U8 1024#usize) (pos : Std.Usize) (ok1 : Bool)
    (r : ControlFlow (Std.Array Std.U8 1024#usize × Std.Usize × Std.Usize × Bool)
      (Std.Array Std.U8 1024#usize × Std.Usize × Bool)) : Prop :=
  match r with
  | ControlFlow.done y =>
      (y.2.2 = true → list.length ≤ pos.val ∧ Inv list.val mask0.val y.1.val y.2.1.val pos.val) ∧
      (ListIsFine list.val → ok1 = true → y.2.2 = true)
  | ControlFlow.cont x' =>
      ((x'.2.2.2 = true → Inv list.val mask0.val x'.1.val x'.2.1.val x'.2.2.1.val) ∧
        (if x'.2.2.2 = true then list.length + 1 - x'.2.2.1.val else 0) <
          (if ok1 = true then list.length + 1 - pos.val else 0)) ∧
      (ListIsFine list.val → ok1 = true → x'.2.2.2 = true)

/-- The end of a turn that read a good part that names the CPUs `a` to `b`: the bits are set (the
mask `mask1` is the one `cpuset_mask_loop0_loop3` gave), the length is updated, the place moves on. -/
theorem accept_tail (list : Slice Std.U8) (mask0 mask mask1 : Std.Array Std.U8 1024#usize)
    (used pos e a b : Std.Usize) (hlen : list.length < Std.Usize.max)
    (hinv : Inv list.val mask0.val mask.val used.val pos.val)
    (hpos : pos.val < list.length) (hgt : pos.val < e.val) (hpart : IsPart list.val pos.val e.val)
    (hnames : PartNames (Seg list.val pos.val e.val) a.val b.val) (hab : a.val ≤ b.val)
    (hb : b.val < 8192)
    (hbits : ∀ n, n < 8192 → (BitOf mask1.val n ↔ BitOf mask.val n ∨ (a.val ≤ n ∧ n ≤ b.val)))
    (hrest : ∀ k, b.val / 8 < k → mask1.val[k]? = mask.val[k]?) :
    (do
      let i5 ← b / 8#usize
      let i6 ← i5 + 1#usize
      let used1 ← if used < i6 then i5 + 1#usize else ok used
      let at1 ← e + 1#usize
      ok (ControlFlow.cont (mask1, used1, at1, true))) ⦃ r => BodyPost list mask0 pos true r ⦄ := by
  have hele : e.val ≤ list.length := hpart.2.1
  step as ⟨i5, hi5⟩
  step as ⟨i6, hi6⟩
  have hu : ∃ used1 : Std.Usize, (if used < i6 then i5 + 1#usize else ok used) = ok used1 ∧
      used1.val = if used.val < b.val / 8 + 1 then b.val / 8 + 1 else used.val := by
    by_cases lt : used < i6
    · simp only [lt, ↓reduceIte]
      have := Std.Usize.add_spec (x := i5) (y := 1#usize) (by scalar_tac)
      obtain ⟨w, hw, hwv⟩ := spec_ok_eq this
      exact ⟨w, hw, by simp only [show used.val < b.val / 8 + 1 by scalar_tac, ↓reduceIte]; scalar_tac⟩
    · simp only [lt, ↓reduceIte]
      exact ⟨used, rfl, by simp only [show ¬ used.val < b.val / 8 + 1 by scalar_tac, ↓reduceIte]⟩
  obtain ⟨used1, hu1, hu2⟩ := hu
  rw [hu1]
  simp only [bind_ok]
  step as ⟨at1, hat1⟩
  · simp only [BodyPost, ite_true]
    refine ⟨⟨fun _ => ?_, by scalar_tac⟩, fun _ _ => trivial⟩
    rw [hat1]
    exact inv_after_named_part list.val mask0.val mask.val mask1.val used.val used1.val pos.val e.val
      a.val b.val hinv hpart hnames hab hb hbits hrest hu2

local macro "reject_part " bad:term : tactic => `(tactic| (
  step as ⟨ at1, hat1 ⟩
  all_goals first
    | scalar_tac
    | exact fun hf _ => absurd hf $bad
    | (simp only [BodyPost, Bool.false_eq_true, ↓reduceIte, false_implies, true_and, ite_true]
       refine ⟨by scalar_tac, fun hf _ => absurd hf $bad⟩)))

/-- A part that the arithmetic of the places alone refuses (it cannot happen). -/
local macro "reject_arith" : tactic => `(tactic| (
  step as ⟨ at1, hat1 ⟩
  all_goals scalar_tac))

attribute [local step] find_comma_spec digits_loop1_spec digits_loop2_spec

set_option maxHeartbeats 1000000 in
theorem body_post (list : Slice Std.U8) (mask0 mask : Std.Array Std.U8 1024#usize)
    (used pos : Std.Usize) (ok1 : Bool) (hlen : list.length < Std.Usize.max)
    (hinv : ok1 = true → Inv list.val mask0.val mask.val used.val pos.val) :
    cpuset_mask_loop0.body list mask used pos ok1 ⦃ r => BodyPost list mask0 pos ok1 r ⦄ := by
  by_cases yes : ok1 = true
  · have hi := hinv yes
    subst yes
    unfold cpuset_mask_loop0.body
    simp only [↓reduceIte]
    by_cases lt : pos < list.len
    · simp only [lt, ↓reduceIte]
      have hlt : pos.val < list.length := by scalar_tac
      have hpos : pos.val = 0 ∨ list.val[pos.val - 1]? = some 44#u8 := by
        rcases hi.2.1 with h | h | h
        · exact Or.inl h
        · exact Or.inr h
        · scalar_tac
      step with find_comma_spec list pos (by scalar_tac) as ⟨e, he1, he2, he3, he4⟩
      have hpart : IsPart list.val pos.val e.val := ⟨he1, he2, hpos, he4, he3⟩
      by_cases gt : e > pos
      · simp only [gt, ↓reduceIte]
        step with digits_loop1_spec list e pos (by scalar_tac) as ⟨i1, a, d, r1, r2, r3, r4, r5, r6, r7⟩
        have hdpos : d = 0#usize ∨ pos.val < i1.val := by scalar_tac
        by_cases lt1 : i1 < e
        · simp only [lt1, ↓reduceIte]
          step as ⟨i2, hi2⟩
          have hi2q : list.val[i1.val]? = some i2 := by
            rw [hi2]; exact List.getElem?_eq_getElem (by scalar_tac)
          by_cases dash : i2 = 45#u8
          · simp only [dash, ↓reduceIte]
            step as ⟨i3, hi3⟩
            step with digits_loop2_spec list e i3 (by scalar_tac) as ⟨i4, b, db, q1, q2, q3, q4, q5, q6, q7⟩
            have hi3v : i3.val = i1.val + 1 := by scalar_tac
            have hD := fun hf : ListIsFine list.val =>
              fine_dash list.val pos.val i1.val e.val hpart.2.1 r1 (by scalar_tac)
                (by rw [hi2q, show i2 = 45#u8 from dash]) (fun k hk1 hk2 => r4 k hk1 hk2) (hf _ _ hpart)
            have q5' : b.val = NumberOf (Seg list.val (i1.val + 1) i4.val) := by rw [← hi3v]; exact q5
            by_cases ne : (i4 != e) = true
            · simp only [ne, ↓reduceIte]
              have ne' : i4.val < e.val := by simp at ne; scalar_tac
              reject_part (fun hf => second_number_runs_to_the_end list.val (i1.val + 1) i4.val e.val b.val
                hpart.2.1 (by scalar_tac) ne' (hD hf).2.1 (hD hf).2.2.2 q5' q7)
            · simp only [ne, Bool.false_eq_true, ↓reduceIte]
              have hi4 : i4.val = e.val := by simp at ne; scalar_tac
              have q5'' : b.val = NumberOf (Seg list.val (i1.val + 1) e.val) := by rw [← hi4]; exact q5'
              by_cases d0 : d = 0#usize
              · simp only [d0, ↓reduceIte]
                reject_part (fun hf => (hD hf).1.1 (by
                  have : i1.val = pos.val := by scalar_tac
                  rw [this]; exact seg_nil _ _))
              · simp only [d0, ↓reduceIte]
                by_cases db0 : db = 0#usize
                · simp only [db0, ↓reduceIte]
                  reject_part (fun hf => (hD hf).2.1.1 (by
                    have : i1.val + 1 = e.val := by scalar_tac
                    rw [this]; exact seg_nil _ _))
                · simp only [db0, ↓reduceIte]
                  by_cases ab : a > b
                  · simp only [ab, ↓reduceIte]
                    reject_part (fun hf => by have := (hD hf).2.2.1; scalar_tac)
                  · simp only [ab, ↓reduceIte]
                    by_cases bm : b ≥ MAX_CPUS
                    · simp only [bm, ↓reduceIte]
                      reject_part (fun hf => by
                        have := (hD hf).2.2.2
                        simp [MAX_CPUS] at bm
                        scalar_tac)
                    · simp only [bm, ↓reduceIte]
                      have hbm : b.val < 8192 := by simp [MAX_CPUS] at bm; scalar_tac
                      have hab : a.val ≤ b.val := by scalar_tac
                      have hp1 : pos.val < i1.val := by
                        rcases hdpos with h | h
                        · exact absurd h d0
                        · exact h
                      have hnames : PartNames (Seg list.val pos.val e.val) a.val b.val :=
                        part_names_dash list.val pos.val i1.val e.val a.val b.val hpart hp1
                          (by scalar_tac) r4 r5 (by rw [hi2q, show i2 = 45#u8 from dash])
                          (by scalar_tac) (fun k hk1 hk2 => q4 k (by scalar_tac) (by scalar_tac))
                          (by have hi3v : i3.val = i1.val + 1 := by scalar_tac
                              have q5' := q5
                              rw [hi3v, hi4] at q5'
                              exact q5')
                      step with set_bits3_spec b a mask (by scalar_tac) hbm as ⟨mask1, m1, m2⟩
                      exact accept_tail list mask0 mask mask1 used pos e a b hlen hi hlt (by scalar_tac)
                        hpart hnames hab hbm m1 m2
          · simp only [dash, ↓reduceIte]
            by_cases ne : (i1 != e) = true
            · simp only [ne, ↓reduceIte]
              reject_part (fun hf : ListIsFine list.val => by
                have hN := fine_nondash list.val pos.val i1.val e.val i2 hpart.2.1 r1 (by scalar_tac)
                  hi2q dash r4 (hf _ _ hpart)
                rcases r7 with h | h | ⟨c, hc, hnd⟩
                · scalar_tac
                · have := hN.2; scalar_tac
                · rw [hi2q] at hc; cases hc; exact hnd hN.1)
            · exfalso; simp at ne; scalar_tac
        · simp only [lt1, ↓reduceIte]
          by_cases ne : (i1 != e) = true
          · simp only [ne, ↓reduceIte]
            simp at ne
            reject_arith
          · simp only [ne, Bool.false_eq_true, ↓reduceIte]
            have hi1e : i1.val = e.val := by simp at ne; scalar_tac
            by_cases d0 : d = 0#usize
            · simp only [d0, ↓reduceIte]
              reject_arith
            · simp only [d0, ↓reduceIte]
              by_cases aa : a > a
              · simp only [aa, ↓reduceIte]
                reject_arith
              · simp only [aa, ↓reduceIte]
                by_cases am : a ≥ MAX_CPUS
                · simp only [am, ↓reduceIte]
                  reject_part (fun hf : ListIsFine list.val => by
                    have hbelow := plain_fine_below list.val pos.val e.val hpart.2.1 (by scalar_tac)
                      (fun k h1 h2 => r4 k h1 (by scalar_tac)) (hf _ _ hpart)
                    have ha : a.val = NumberOf (Seg list.val pos.val e.val) := by rw [← hi1e]; exact r5
                    simp [MAX_CPUS] at am
                    scalar_tac)
                · simp only [am, ↓reduceIte]
                  have ham : a.val < 8192 := by simp [MAX_CPUS] at am; scalar_tac
                  have hp1 : pos.val < i1.val := by
                    rcases hdpos with h | h
                    · exact absurd h d0
                    · exact h
                  have hnames : PartNames (Seg list.val pos.val e.val) a.val a.val :=
                    part_names_plain list.val pos.val e.val a.val hpart gt
                      (fun k hk1 hk2 => r4 k hk1 (by scalar_tac))
                      (by rw [← hi1e]; exact r5)
                  step with set_bits5_spec a a mask (by scalar_tac) ham as ⟨mask1, m1, m2⟩
                  exact accept_tail list mask0 mask mask1 used pos e a a hlen hi hlt (by scalar_tac)
                    hpart hnames (le_refl _) ham m1 m2
      · simp only [gt, ↓reduceIte]
        have heq : e.val = pos.val := by scalar_tac
        step as ⟨at1, hat1⟩
        simp only [BodyPost, ite_true]
        refine ⟨⟨fun _ => ?_, by scalar_tac⟩, fun _ _ => trivial⟩
        have hempty : Seg list.val pos.val e.val = [] := by rw [heq]; exact seg_nil _ _
        rw [hat1]
        exact inv_after_empty_part list.val mask0.val mask.val used.val pos.val e.val hi hpart hempty
    · simp only [lt, ↓reduceIte, WP.spec_ok, BodyPost]
      exact ⟨fun _ => ⟨by scalar_tac, hi⟩, fun _ _ => trivial⟩
  · unfold cpuset_mask_loop0.body
    simp only [yes, Bool.false_eq_true, ↓reduceIte, WP.spec_ok, BodyPost]
    exact ⟨fun h => h.elim, fun _ h => h.elim⟩

theorem parts_loop_post (list : Slice Std.U8) (mask0 mask : Std.Array Std.U8 1024#usize)
    (used pos : Std.Usize) (ok1 : Bool) (hlen : list.length < Std.Usize.max)
    (hinv : ok1 = true → Inv list.val mask0.val mask.val used.val pos.val)
    (hok : ListIsFine list.val → ok1 = true) :
    cpuset_mask_loop0 list mask used pos ok1 ⦃ r =>
      (r.2.2 = true → ∃ p, list.length ≤ p ∧ Inv list.val mask0.val r.1.val r.2.1.val p) ∧
      (ListIsFine list.val → r.2.2 = true) ⦄ := by
  unfold cpuset_mask_loop0
  apply loop.spec_decr_nat
    (fun (q : Std.Array Std.U8 1024#usize × Std.Usize × Std.Usize × Bool) =>
      if q.2.2.2 = true then list.length + 1 - q.2.2.1.val else 0)
    (fun (q : Std.Array Std.U8 1024#usize × Std.Usize × Std.Usize × Bool) =>
      (q.2.2.2 = true → Inv list.val mask0.val q.1.val q.2.1.val q.2.2.1.val) ∧
      (ListIsFine list.val → q.2.2.2 = true))
    (fun (r : Std.Array Std.U8 1024#usize × Std.Usize × Bool) =>
      (r.2.2 = true → ∃ p, list.length ≤ p ∧ Inv list.val mask0.val r.1.val r.2.1.val p) ∧
      (ListIsFine list.val → r.2.2 = true))
  · rintro ⟨m1, u1, a1, o1⟩ ⟨h, hf⟩
    simp only at h hf ⊢
    refine WP.spec_mono (body_post list mask0 m1 u1 a1 o1 hlen h) (fun r hr => ?_)
    rcases r with c | d
    · exact ⟨⟨hr.1.1, fun hfine => hr.2 hfine (hf hfine)⟩, hr.1.2⟩
    · refine ⟨fun ok => ?_, fun hfine => hr.2 hfine (hf hfine)⟩
      obtain ⟨hl, hI⟩ := hr.1 ok
      exact ⟨a1.val, hl, hI⟩
  · exact ⟨hinv, hok⟩

/-- The pieces of the list that end where the list does are empty, once the loop has gone past its
end: they name nothing, and are as they should be. -/
theorem last_part_is_empty (list : List Std.U8) (p i j : Nat) (hl : list.length ≤ p)
    (hb : p = 0 ∨ list[p - 1]? = some 44#u8 ∨ p = list.length + 1) (hp : IsPart list i j)
    (hj : ¬ j < p) : Seg list i j = [] := by
  obtain ⟨hij, hjl, _, _, hfree⟩ := hp
  have hjp : j = list.length := by omega
  have hi : i = j := by
    by_contra ne
    rcases hb with h | h | h
    · omega
    · by_cases hpl : p = list.length
      · exact hfree (list.length - 1) (by omega) (by omega) (by rw [← h]; congr 1; omega)
      · omega
    · omega
  subst hi
  exact seg_nil _ _

/-- The CPUs the list names are those the loop named once it was past the end. -/
theorem list_names_iff (list : List Std.U8) (p : Nat) (hl : list.length ≤ p)
    (hb : p = 0 ∨ list[p - 1]? = some 44#u8 ∨ p = list.length + 1) (n : Nat) :
    ListNames list n ↔ NamedBy list p n := by
  constructor
  · rintro ⟨i, j, hp, a, b, hn, h1, h2⟩
    by_cases hj : j < p
    · exact ⟨i, j, hp, hj, a, b, hn, h1, h2⟩
    · rw [last_part_is_empty list p i j hl hb hp hj] at hn
      exact (part_names_nil hn).elim
  · rintro ⟨i, j, hp, _, a, b, hn, h1, h2⟩
    exact ⟨i, j, hp, a, b, hn, h1, h2⟩

/-- Proof of `TheCpusetMask`. -/
theorem cpuset_mask_post (list : Slice Std.U8) (mask : Std.Array Std.U8 1024#usize)
    (short : Short list.val) : cpuset_mask list mask ⦃ r =>
      ∀ used, r.1 = some used → ListIsFine list.val ∧ used.val ≤ 1024 ∧
        (∀ i, used.val ≤ i → i < 1024 → r.2.val[i]? = mask.val[i]?) ∧
        (∀ n, n < 8192 → (BitOf r.2.val n ↔ BitOf mask.val n ∨ ListNames list.val n)) ∧
        ((used.val = 0 ∧ ∀ n, ¬ ListNames list.val n) ∨
          ∃ top, ListNames list.val top ∧ (∀ n, ListNames list.val n → n ≤ top) ∧
            used.val = top / 8 + 1) ⦄ := by
  unfold cpuset_mask
  have hlen : list.length < Std.Usize.max := short.2
  step with parts_loop_post list mask mask 0#usize 0#usize true hlen
    (fun _ => inv_start list.val mask.val) (fun _ => rfl) as ⟨m1, used, ok1, hr, _⟩
  split
  · rename_i yes
    simp only [WP.spec_ok]
    intro u hu
    cases hu
    obtain ⟨p, hp, hI⟩ := hr yes
    obtain ⟨hp1, hb, hu1, hfine, hbits, hused, hrest⟩ := hI
    have hLN := list_names_iff list.val p hp hb
    refine ⟨fun i j hpart => ?_, hu1, hrest, fun n hn => ?_, ?_⟩
    · by_cases hj : j < p
      · exact hfine i j hpart hj
      · rw [last_part_is_empty list.val p i j hp hb hpart hj]; exact Or.inl rfl
    · rw [hbits n hn, hLN n]
    · simp only [hLN]; exact hused
  · simp only [WP.spec_ok]
    intro u hu
    cases hu

/-- Proof of `TheCpusetIsAnswered`. -/
theorem cpuset_mask_answers (list : Slice Std.U8) (mask : Std.Array Std.U8 1024#usize)
    (short : Short list.val) (fine : ListIsFine list.val) :
    cpuset_mask list mask ⦃ r => ∃ used, r.1 = some used ⦄ := by
  unfold cpuset_mask
  have hlen : list.length < Std.Usize.max := short.2
  step with parts_loop_post list mask mask 0#usize 0#usize true hlen
    (fun _ => inv_start list.val mask.val) (fun _ => rfl) as ⟨m1, used, ok1, _, hr⟩
  have yes := hr fine
  simp only [yes, ↓reduceIte, WP.spec_ok]
  exact ⟨used, rfl⟩

end LimitCore
