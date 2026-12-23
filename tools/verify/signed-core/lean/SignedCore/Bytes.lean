-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the bytes of a number written big end first (`Be8`) are 8, and two numbers
-- are equal exactly when their bytes are.
-- Why it is needed: a statement holds its numbers in these bytes, so that the claims of Spec.lean
-- about what a statement tells of its fields read from them.
-- Read before this file: Spec.lean.
import Extracted.Funs
open Aeneas Aeneas.Std Result velarx_signed_core
namespace SignedCore

/-- The 8 bytes of a number, the big end first (what Aeneas's model of `u64::to_be_bytes` gives). -/
def Be8 (n : Std.U64) : List Std.U8 := (core.num.U64.to_be_bytes n).val

theorem be8_length (n : Std.U64) : (Be8 n).length = 8 := by
  simp [Be8, core.num.U64.to_be_bytes]

theorem be8_def (n : Std.U64) : Be8 n = n.bv.toBEBytes.map (@UScalar.mk UScalarTy.U8) := by
  simp [Be8, core.num.U64.to_be_bytes]

theorem be8_inj {a b : Std.U64} (h : Be8 a = Be8 b) : a = b := by
  rw [be8_def, be8_def] at h
  have h1 : a.bv.toBEBytes = b.bv.toBEBytes := by
    have hinj : Function.Injective (@UScalar.mk UScalarTy.U8) := fun x y hxy => by
      simpa using hxy
    exact List.map_injective_iff.mpr hinj h
  have h2 : a.bv.toLEBytes = b.bv.toLEBytes := by
    unfold BitVec.toBEBytes at h1
    exact List.reverse_injective h1
  have h3 : a.bv = b.bv := by
    rw [BitVec.eq_iff]
    intro i hi
    have e1 := BitVec.toLEBytes_getElem!_testBit a.bv (i / 8) (i % 8) (by omega)
    have e2 := BitVec.toLEBytes_getElem!_testBit b.bv (i / 8) (i % 8) (by omega)
    have hi8 : 8 * (i / 8) + i % 8 = i := by omega
    rw [hi8] at e1 e2
    rw [← e1, ← e2, h2]
  cases a; cases b; simpa using h3

/-- `extend_from_slice` of bytes appends them, when the vector it makes fits in a `usize`. -/
theorem extend_appends (v : alloc.vec.Vec Std.U8) (s : Slice Std.U8)
    (room : v.length + s.length ≤ Std.Usize.max) :
    alloc.vec.Vec.extend_from_slice core.clone.CloneU8 v s ⦃ r => r.val = v.val ++ s.val ⦄ := by
  unfold alloc.vec.Vec.extend_from_slice
  simp only [room, ↓reduceDIte]
  step as ⟨ s', is_s', _ ⟩
  rw [alloc.vec.Vec.from_val, is_s']

theorem cast_len_val (i : Std.Usize) : (UScalar.cast .U64 i).val = i.val := by
  have hn : UScalarTy.Usize.numBits ≤ UScalarTy.U64.numBits := by
    simp only [UScalarTy.numBits]
    rcases System.Platform.numBits_eq with h | h <;> simp [h]
  exact UScalar.cast_val_mod_pow_greater_numBits_eq .U64 i hn

theorem extend_be8 (v : alloc.vec.Vec Std.U8) (x : Std.U64) (room : v.length + 8 ≤ Std.Usize.max) :
    alloc.vec.Vec.extend_from_slice core.clone.CloneU8 v (core.num.U64.to_be_bytes x).to_slice
      ⦃ r => r.val = v.val ++ Be8 x ⦄ := by
  have := extend_appends v (core.num.U64.to_be_bytes x).to_slice (by
    simp [core.num.U64.to_be_bytes, Array.to_slice, alloc.vec.Vec.length] at *; omega)
  simpa [Be8, Array.to_slice] using this

end SignedCore
