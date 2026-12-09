-- SPDX-License-Identifier: Apache-2.0
import VolspecCore.Spec
open Aeneas Aeneas.Std Result velarx_volspec_core
namespace VolspecCore

@[step] theorem is_name_byte_says (b : Std.U8) (after : Bool) :
    is_name_byte b after ⦃ r => r = true ↔ (IsAlnum b.val ∨ (after = true ∧ (b.val = 95 ∨ b.val = 46 ∨ b.val = 45))) ⦄ := by
  unfold is_name_byte
  have hb : b.val < 256 := b.hBounds
  have h95 : ((95#8#uscalar : Std.U8) : Nat) = 95 := by decide
  have h46 : ((46#8#uscalar : Std.U8) : Nat) = 46 := by decide
  have h45 : ((45#8#uscalar : Std.U8) : Nat) = 45 := by decide
  split_ifs <;> (try split) <;> simp_all [UScalar.le_equiv, IsAlnum, UScalar.eq_equiv]


/-- The byte `x` that Rust reads at the place `i` of a slice is the number at that place of
`Bytes`. -/
theorem bytes_at (s : Slice Std.U8) (i : Std.Usize) (x : Std.U8) (inside : i.val < s.length)
    (read : x = s.val[i.val]) : (Bytes s.val)[i.val]? = some x.val := by
  simp [Bytes, read, inside]

/-- What a byte of a name must be, at the place `k` (the first byte takes no `_`, `.` or `-`). -/
def NameByte (b : Nat) (after : Bool) : Prop := IsAlnum b ∨ (after = true ∧ (b = 95 ∨ b = 46 ∨ b = 45))

/-- Every byte of the list is a name byte at its place. -/
def NameBytes (l : List Nat) (k : Nat) : Prop :=
  ∀ j (h : j < k), ∀ x, l[j]? = some x → NameByte x (decide (0 < j))

theorem volume_name_loop (nm : Slice Std.U8) (n : Std.Usize) (hn : n.val = nm.length) (ok1 : Bool) (i : Std.Usize)
    (le : i.val ≤ n.val)
    (inv : ok1 = true ↔ (0 < n.val ∧ n.val ≤ 255 ∧ ∀ j, j < i.val → ∀ x, (Bytes nm.val)[j]? = some x → NameByte x (decide (0 < j)))) :
    valid_volume_name_loop nm n ok1 i ⦃ r => r = true ↔ (0 < n.val ∧ n.val ≤ 255 ∧ ∀ j, j < n.val → ∀ x, (Bytes nm.val)[j]? = some x → NameByte x (decide (0 < j))) ⦄ := by
  unfold valid_volume_name_loop
  apply loop.spec_decr_nat (fun (q : Bool × Std.Usize) => if q.1 = true then n.val + 1 - q.2.val else 0)
    (fun (q : Bool × Std.Usize) => q.2.val ≤ n.val ∧ (q.1 = true ↔ (0 < n.val ∧ n.val ≤ 255 ∧ ∀ j, j < q.2.val → ∀ x, (Bytes nm.val)[j]? = some x → NameByte x (decide (0 < j)))))
  · rintro ⟨ok, i⟩ ⟨i_le, inv_i⟩
    simp only at i_le inv_i
    unfold valid_volume_name_loop.body
    dsimp only
    split
    · rename_i going
      split
      · rename_i below
        step as ⟨ x, x_post ⟩
        step as ⟨ ok2, ok2_post ⟩
        step as ⟨ next, next_post ⟩
        have below' : i.val < n.val := by scalar_tac
        have x_at := bytes_at nm i x (by scalar_tac) x_post
        obtain ⟨pre1, pre2, so_far⟩ := inv_i.mp going
        have gt : (decide (i > 0#usize) = true) ↔ 0 < i.val := by simp [UScalar.lt_equiv]
        have place : NameByte x.val (decide (0 < i.val)) ↔ ok2 = true := by
          rw [ok2_post, NameByte]
          simp only [gt, decide_eq_true_eq]
        refine ⟨by scalar_tac, ?_, ?_⟩
        · constructor
          · intro h2
            refine ⟨pre1, pre2, fun j hj y hy => ?_⟩
            by_cases same : j = i.val
            · subst same
              rw [x_at] at hy
              cases hy
              exact place.mpr h2
            · exact so_far j (by scalar_tac) y hy
          · rintro ⟨_, _, all⟩
            exact place.mp (all i.val (by scalar_tac) x.val x_at)
        · split <;> scalar_tac
      · rename_i at_end
        simp only [WP.spec_ok]
        have : i.val = n.val := by scalar_tac
        rw [this] at inv_i
        exact inv_i
    · rename_i stopped
      simp only [WP.spec_ok]
      constructor
      · intro h; exact absurd h stopped
      · intro h
        exact absurd (inv_i.mpr (by
          obtain ⟨a, b, c⟩ := h
          exact ⟨a, b, fun j hj => c j (by scalar_tac)⟩)) stopped
  · exact ⟨le, inv⟩


theorem is_volume_name_iff (l : List Nat) :
    IsVolumeName l ↔ 0 < l.length ∧ l.length ≤ 255 ∧
      ∀ j, j < l.length → ∀ x, l[j]? = some x → NameByte x (decide (0 < j)) := by
  cases l with
  | nil => simp [IsVolumeName]
  | cons b rest =>
    constructor
    · rintro ⟨_, short, b', rest', same, alnum, others⟩
      simp only [List.cons.injEq] at same
      obtain ⟨rfl, rfl⟩ := same
      refine ⟨by simp, short, fun j hj x hx => ?_⟩
      cases j with
      | zero => simp at hx; subst hx; simp [NameByte, alnum]
      | succ k =>
        simp only [List.getElem?_cons_succ] at hx
        have mem : x ∈ rest := List.mem_of_getElem? hx
        have := others x mem
        simp only [NameByte]
        rcases this with a | a | a | a <;> simp [a]
    · rintro ⟨pos, short, all⟩
      refine ⟨pos, short, b, rest, rfl, ?_, fun c hc => ?_⟩
      · have := all 0 (by simp) b (by simp)
        simpa [NameByte] using this
      · obtain ⟨k, hk⟩ := List.getElem?_of_mem hc
        have := all (k + 1) (by
          have : k < rest.length := by
            by_contra h
            simp [List.getElem?_eq_none (by omega : rest.length ≤ k)] at hk
          simp; omega) c (by simpa using hk)
        simp only [NameByte] at this
        rcases this with a | ⟨_, a⟩
        · exact Or.inl a
        · exact Or.inr a

theorem valid_volume_name_is_exact : ValidVolumeNameIsExact := by
  intro nm
  unfold valid_volume_name
  have hn : (Slice.len nm).val = nm.length := by simp [Slice.len, Slice.length]
  dsimp only
  have blen : (Bytes nm.val).length = nm.length := by simp [Bytes, Slice.length]
  have posv : nm.len > 0#usize ↔ 0 < nm.length := by
    simp [UScalar.lt_equiv, hn]
  have le255 : nm.len ≤ 255#usize ↔ nm.length ≤ 255 := by
    simp [UScalar.le_equiv, hn]
  have done : ∀ ok1 : Bool, (ok1 = true ↔ 0 < nm.length ∧ nm.length ≤ 255) →
      valid_volume_name_loop nm nm.len ok1 0#usize ⦃ r => r = true ↔ IsVolumeName (Bytes nm.val) ⦄ := by
    intro ok1 h
    have := volume_name_loop nm nm.len hn ok1 0#usize (by simp) (by
      simp only [hn]
      simpa using h)
    apply Std.WP.spec_mono this
    intro r hr
    rw [is_volume_name_iff, blen]
    simpa [hn] using hr
  by_cases pos : nm.len > 0#usize
  · simp only [pos, ↓reduceIte, Std.bind_ok]
    apply done
    simp [posv.mp pos, le255]
  · simp only [pos, ↓reduceIte, Std.bind_ok]
    apply done
    simp [posv] at pos
    simp [pos]

end VolspecCore
