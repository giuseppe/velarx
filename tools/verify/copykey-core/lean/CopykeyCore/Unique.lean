-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: no two different parameters and records give the same bytes.  Each encoding
-- says where it ends (`Ends`), so bytes are read one way only.
-- Read before this file: Spec.lean.
-- Notation: `Ends f`: if `f a` followed by something is `f b` followed by something, then `a` is `b`
-- and the two somethings are the same.
import CopykeyCore.Written

open Aeneas Aeneas.Std Result velarx_copykey_core

namespace CopykeyCore

set_option linter.unusedSimpArgs false
set_option linter.unusedVariables false

def Ends {α : Type} (f : α → List Nat) : Prop :=
  ∀ a b s t, f a ++ s = f b ++ t → a = b ∧ s = t

theorem le_ends (w v v' : Nat) (s t : List Nat) (hv : v < 256 ^ w) (hv' : v' < 256 ^ w)
    (same : le w v ++ s = le w v' ++ t) : v = v' ∧ s = t := by
  induction w generalizing v v' with
  | zero =>
    simp at hv hv'
    exact ⟨by omega, by simpa [le] using same⟩
  | succ w ih =>
    simp only [le, List.cons_append, List.cons.injEq] at same
    obtain ⟨low, rest⟩ := same
    have bound : ∀ x, x < 256 ^ (w + 1) → x / 256 < 256 ^ w := by
      intro x hx
      rw [Nat.div_lt_iff_lt_mul (by omega)]
      rwa [Nat.pow_succ] at hx
    obtain ⟨high, tail⟩ := ih _ _ (bound v hv) (bound v' hv') rest
    exact ⟨by omega, tail⟩

theorem bytes_inj (a b : List Std.U8) (same : Bytes a = Bytes b) : a = b := by
  unfold Bytes at same
  exact (List.map_injective_iff.2 (fun x y h => by scalar_tac)) same

theorem u32_ends : Ends EncU32 := by
  intro a b s t same
  have ha : a.val < 256 ^ 4 := by scalar_tac
  have hb : b.val < 256 ^ 4 := by scalar_tac
  obtain ⟨v, rest⟩ := le_ends 4 _ _ s t ha hb same
  exact ⟨by scalar_tac, rest⟩

theorem u64_ends : Ends EncU64 := by
  intro a b s t same
  have ha : a.val < 256 ^ 8 := by scalar_tac
  have hb : b.val < 256 ^ 8 := by scalar_tac
  obtain ⟨v, rest⟩ := le_ends 8 _ _ s t ha hb same
  exact ⟨by scalar_tac, rest⟩

theorem vec_eq {α : Type} (v w : alloc.vec.Vec α) (same : v.val = w.val) : v = w :=
  alloc.vec.Vec.ext _ _ same

theorem length_fits {α : Type} (v : alloc.vec.Vec α) : v.val.length < 256 ^ 8 := by
  have h : v.val.length ≤ Std.Usize.max := v.property
  have : Std.Usize.max < 256 ^ 8 := by
    have := usize_max_bound
    omega
  omega

theorem bool_ends : Ends EncBool := by
  intro a b s t same
  cases a <;> cases b <;> simp [EncBool] at same ⊢ <;> exact same

theorem bytes_ends : Ends EncBytes := by
  intro a b s t same
  unfold EncBytes at same
  rw [List.append_assoc, List.append_assoc] at same
  obtain ⟨len, rest⟩ := le_ends 8 _ _ _ _ (length_fits a) (length_fits b) same
  obtain ⟨content, tail⟩ := List.append_inj rest (by simpa [Bytes] using len)
  exact ⟨vec_eq _ _ (bytes_inj _ _ content), tail⟩

theorem each_ends {α : Type} {f : α → List Nat} (hf : Ends f) (a b : List α) (s t : List Nat)
    (len : a.length = b.length) (same : (a.map f).flatten ++ s = (b.map f).flatten ++ t) :
    a = b ∧ s = t := by
  induction a generalizing b with
  | nil =>
    cases b with
    | nil => simpa using same
    | cons y ys => simp at len
  | cons x xs ih =>
    cases b with
    | nil => simp at len
    | cons y ys =>
      simp only [List.map_cons, List.flatten_cons, List.append_assoc] at same
      obtain ⟨first, rest⟩ := hf _ _ _ _ same
      obtain ⟨others, tail⟩ := ih ys (by simpa using len) rest
      exact ⟨by rw [first, others], tail⟩

theorem list_ends {α : Type} {f : α → List Nat} (hf : Ends f) : Ends (EncList f) := by
  intro a b s t same
  unfold EncList at same
  rw [List.append_assoc, List.append_assoc] at same
  obtain ⟨len, rest⟩ := le_ends 8 _ _ _ _ (length_fits a) (length_fits b) same
  obtain ⟨content, tail⟩ := each_ends hf _ _ _ _ len rest
  exact ⟨vec_eq _ _ content, tail⟩

theorem opt_ends {α : Type} {f : α → List Nat} (hf : Ends f) : Ends (EncOpt f) := by
  intro a b s t same
  cases a with
  | none => cases b <;> simp [EncOpt] at same ⊢; exact same
  | some x =>
    cases b with
    | none => simp [EncOpt] at same
    | some y =>
      simp only [EncOpt, List.cons_append, List.cons.injEq, true_and] at same
      obtain ⟨v, tail⟩ := hf _ _ _ _ same
      exact ⟨by rw [v], tail⟩

theorem owner_ends : Ends EncOwner := by
  intro a b s t same
  simp only [EncOwner, List.append_assoc] at same
  obtain ⟨h1, same⟩ := u32_ends _ _ _ _ same
  obtain ⟨h2, same⟩ := u32_ends _ _ _ _ same
  cases a; cases b
  simp_all

theorem xattr_ends : Ends EncXattr := by
  intro a b s t same
  simp only [EncXattr, List.append_assoc] at same
  obtain ⟨h1, same⟩ := bytes_ends _ _ _ _ same
  obtain ⟨h2, same⟩ := bytes_ends _ _ _ _ same
  cases a; cases b
  simp_all

theorem attrs_ends : Ends EncAttrs := by
  intro a b s t same
  simp only [EncAttrs, List.append_assoc] at same
  obtain ⟨h1, same⟩ := u32_ends _ _ _ _ same
  obtain ⟨h2, same⟩ := opt_ends owner_ends _ _ _ _ same
  obtain ⟨h3, same⟩ := list_ends xattr_ends _ _ _ _ same
  cases a; cases b
  simp_all

theorem item_ends : Ends EncItem := by
  intro a b s t same
  simp only [EncItem, List.append_assoc] at same
  obtain ⟨h1, same⟩ := bytes_ends _ _ _ _ same
  obtain ⟨h2, same⟩ := bool_ends _ _ _ _ same
  obtain ⟨h3, same⟩ := bytes_ends _ _ _ _ same
  obtain ⟨h4, same⟩ := bool_ends _ _ _ _ same
  obtain ⟨h5, same⟩ := opt_ends u64_ends _ _ _ _ same
  cases a; cases b
  simp_all

theorem parent_ends : Ends EncParent := by
  intro a b s t same
  simp only [EncParent, List.append_assoc] at same
  obtain ⟨h1, same⟩ := bytes_ends _ _ _ _ same
  obtain ⟨h2, same⟩ := u32_ends _ _ _ _ same
  obtain ⟨h3, same⟩ := u32_ends _ _ _ _ same
  obtain ⟨h4, same⟩ := u32_ends _ _ _ _ same
  obtain ⟨h5, same⟩ := u64_ends _ _ _ _ same
  cases a; cases b
  simp_all

theorem params_ends : Ends EncParams := by
  intro a b s t same
  simp only [EncParams, List.append_assoc] at same
  obtain ⟨h1, same⟩ := bool_ends _ _ _ _ same
  obtain ⟨h2, same⟩ := bool_ends _ _ _ _ same
  obtain ⟨h3, same⟩ := bool_ends _ _ _ _ same
  obtain ⟨h4, same⟩ := opt_ends owner_ends _ _ _ _ same
  obtain ⟨h5, same⟩ := opt_ends u32_ends _ _ _ _ same
  obtain ⟨h6, same⟩ := list_ends item_ends _ _ _ _ same
  obtain ⟨h7, same⟩ := list_ends parent_ends _ _ _ _ same
  obtain ⟨h8, same⟩ := list_ends bytes_ends _ _ _ _ same
  obtain ⟨h9, same⟩ := list_ends bytes_ends _ _ _ _ same
  cases a; cases b
  simp_all

theorem record_ends : Ends EncRecord := by
  intro a b s t same
  cases a <;> cases b <;>
    simp only [EncRecord, List.cons_append, List.nil_append, List.cons.injEq, Nat.reduceEqDiff,
      reduceCtorEq, false_and, true_and, List.append_assoc] at same ⊢
  · obtain ⟨h1, same⟩ := u64_ends _ _ _ _ same
    exact ⟨by rw [h1], same⟩
  · obtain ⟨h1, same⟩ := bytes_ends _ _ _ _ same
    obtain ⟨h2, same⟩ := attrs_ends _ _ _ _ same
    exact ⟨by rw [h1, h2], same⟩
  · obtain ⟨h1, same⟩ := bytes_ends _ _ _ _ same
    obtain ⟨h2, same⟩ := attrs_ends _ _ _ _ same
    obtain ⟨h3, same⟩ := u64_ends _ _ _ _ same
    obtain ⟨h4, same⟩ := bytes_ends _ _ _ _ same
    exact ⟨by rw [h1, h2, h3, h4], same⟩
  · obtain ⟨h1, same⟩ := bytes_ends _ _ _ _ same
    obtain ⟨h2, same⟩ := u64_ends _ _ _ _ same
    exact ⟨by rw [h1, h2], same⟩
  · obtain ⟨h1, same⟩ := bytes_ends _ _ _ _ same
    obtain ⟨h2, same⟩ := attrs_ends _ _ _ _ same
    obtain ⟨h3, same⟩ := bytes_ends _ _ _ _ same
    exact ⟨by rw [h1, h2, h3], same⟩
  · obtain ⟨h1, same⟩ := bytes_ends _ _ _ _ same
    obtain ⟨h2, same⟩ := attrs_ends _ _ _ _ same
    exact ⟨by rw [h1, h2], same⟩
  · obtain ⟨h1, same⟩ := bytes_ends _ _ _ _ same
    obtain ⟨h2, same⟩ := opt_ends attrs_ends _ _ _ _ same
    obtain ⟨h3, same⟩ := bool_ends _ _ _ _ same
    exact ⟨by rw [h1, h2, h3], same⟩
  · exact same
  · obtain ⟨h1, same⟩ := bytes_ends _ _ _ _ same
    obtain ⟨h2, same⟩ := attrs_ends _ _ _ _ same
    obtain ⟨h3, same⟩ := u64_ends _ _ _ _ same
    exact ⟨by rw [h1, h2, h3], same⟩

theorem record_not_empty (r : Record) : EncRecord r ≠ [] := by
  cases r <;> simp [EncRecord]

theorem records_read_one_way (rs ss : List Record)
    (same : (rs.map EncRecord).flatten = (ss.map EncRecord).flatten) : rs = ss := by
  induction rs generalizing ss with
  | nil =>
    cases ss with
    | nil => rfl
    | cons y ys => simp [record_not_empty] at same
  | cons x xs ih =>
    cases ss with
    | nil => simp [record_not_empty] at same
    | cons y ys =>
      simp only [List.map_cons, List.flatten_cons] at same
      obtain ⟨first, rest⟩ := record_ends _ _ _ _ same
      rw [first, ih ys rest]

theorem block_ends : Ends EncBlock := by
  intro a b s t same
  simp only [EncBlock, List.append_assoc] at same
  obtain ⟨h1, same⟩ := u64_ends _ _ _ _ same
  obtain ⟨h2, same⟩ := bytes_ends _ _ _ _ same
  cases a; cases b
  simp_all

theorem block_not_empty (b : Std.U64 × alloc.vec.Vec Std.U8) : EncBlock b ≠ [] := by
  simp [EncBlock, EncU64, le]

theorem blocks_read_one_way (bs cs : List (Std.U64 × alloc.vec.Vec Std.U8))
    (same : (bs.map EncBlock).flatten = (cs.map EncBlock).flatten) : bs = cs := by
  induction bs generalizing cs with
  | nil =>
    cases cs with
    | nil => rfl
    | cons y ys => simp [block_not_empty] at same
  | cons x xs ih =>
    cases cs with
    | nil => simp [block_not_empty] at same
    | cons y ys =>
      simp only [List.map_cons, List.flatten_cons] at same
      obtain ⟨first, rest⟩ := block_ends _ _ _ _ same
      rw [first, ih ys rest]

end CopykeyCore
