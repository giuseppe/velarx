-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the three claims of Spec.lean.  The
-- argument is, in order: a byte of the mask keeps the first `bits` bits of a
-- byte (`byte_and_eq`); a prefix is the same on two addresses when every
-- byte is the same under its mask (`same_prefix_iff`); the rule of
-- `in_subnet` compares exactly those masked bytes, whole bytes branch or
-- bitwise branch; and the sizes are lengths of lists the code builds.
--
-- Why it is needed: Spec.lean has the statements and no proof.
--
-- Read before this file: Spec.lean and Model.lean.
--
-- Notation: `intro x` takes the "for every x" of the goal as a given;
-- `omega` solves goals of whole-number arithmetic; `simp` rewrites with the
-- facts it knows; `rw [h]` replaces with the equation h; `∃ x, P` is shown by
-- giving x with `refine ⟨x, ?_⟩`; `h ▸ e` rewrites e with h.
import NftSubnetModel.Spec

namespace NftSubnetModel

/-- Two bytes are the same exactly when their 8 bits are the same, counting from
the most significant. -/
theorem byte_eq_iff (a b : Byte) :
    a = b ↔ ∀ j, j < 8 → a.getLsbD (7 - j) = b.getLsbD (7 - j) := by
  constructor
  · intro h j _
    rw [h]
  · intro h
    apply BitVec.eq_of_getLsbD_eq
    intro i hi
    have := h (7 - i) (by omega)
    rwa [show 7 - (7 - i) = i by omega] at this

/-- Bit `i` of `maskByte bits` is set exactly when `i` is among the last `bits`
bits of the byte. -/
theorem mask_bit : ∀ bits, bits ≤ 8 → ∀ i, i < 8 →
    (maskByte bits).getLsbD i = decide (8 - bits ≤ i) := by
  decide

/-- Under the mask of `bits` bits, two bytes are the same exactly when their
first `bits` bits are. -/
theorem byte_and_eq (a b : Byte) (bits : Nat) (hb : bits ≤ 8) :
    a &&& maskByte bits = b &&& maskByte bits ↔
      ∀ j, j < bits → a.getLsbD (7 - j) = b.getLsbD (7 - j) := by
  constructor
  · intro h j hj
    have := congrArg (fun x : Byte => x.getLsbD (7 - j)) h
    simp only [BitVec.getLsbD_and, mask_bit bits hb (7 - j) (by omega)] at this
    have c : decide (8 - bits ≤ 7 - j) = true := decide_eq_true (by omega)
    simpa only [c, Bool.and_true] using this
  · intro h
    apply BitVec.eq_of_getLsbD_eq
    intro i hi
    simp only [BitVec.getLsbD_and, mask_bit bits hb i hi]
    by_cases c : 8 - bits ≤ i
    · have := h (7 - i) (by omega)
      rw [show 7 - (7 - i) = i by omega] at this
      simp [c, this]
    · simp [c]

/-- `SamePrefix`, byte by byte: for each byte `i`, its first `min 8 (len - 8i)`
bits are the same (none, when `i` is past the prefix). -/
theorem same_prefix_iff (len : Nat) (a b : Bytes) :
    SamePrefix len a b ↔ ∀ i j, j < min 8 (len - i * 8) →
      (a.getD i 0).getLsbD (7 - j) = (b.getD i 0).getLsbD (7 - j) := by
  constructor
  · intro h i j hj
    have := h (8 * i + j) (by omega)
    have e1 : (8 * i + j) / 8 = i := by omega
    have e2 : (8 * i + j) % 8 = j := by omega
    simpa only [bit, e1, e2] using this
  · intro h k hk
    exact h (k / 8) (k % 8) (by omega)

/-- Two lists of `n` bytes, each masked by the mask of the prefix, are the same
exactly when each byte is the same under its mask. -/
theorem masked_eq_iff (len n : Nat) (a b : Bytes) (ha : a.length = n) (hb : b.length = n) :
    List.zipWith (· &&& ·) a (prefixMask len n) = List.zipWith (· &&& ·) b (prefixMask len n) ↔
      ∀ i, i < n → a.getD i 0 &&& maskByte (min 8 (len - i * 8)) =
        b.getD i 0 &&& maskByte (min 8 (len - i * 8)) := by
  constructor
  · intro h i hi
    have := congrArg (fun l => l[i]?) h
    simpa [List.getElem?_zipWith, prefixMask, List.getElem?_map, List.getElem?_range, hi,
      ha, hb, List.getD_eq_getElem?_getD] using this
  · intro h
    apply List.ext_getElem?
    intro i
    by_cases hi : i < n
    · have := h i hi
      simpa [List.getElem?_zipWith, prefixMask, List.getElem?_map, List.getElem?_range, hi,
        ha, hb, List.getD_eq_getElem?_getD] using this
    · simp [prefixMask, hi, ha, hb]

/-- The bitwise branch of `in_subnet` accepts exactly the addresses of the
prefix (or the others, when `ne`). -/
theorem bitwise_branch (net addr : Bytes) (len : Nat) (ne : Bool)
    (hn : addr.length = net.length) (hl : len ≤ 8 * net.length) :
    accepts [.load net.length, .bitwise (prefixMask len net.length),
      .cmp ne (List.zipWith (· &&& ·) net (prefixMask len net.length))] addr = true ↔
      (SamePrefix len net addr ↔ ne = false) := by
  have load : addr.take net.length = addr := by
    rw [← hn]; exact List.take_length
  have key : List.zipWith (· &&& ·) addr (prefixMask len net.length) =
      List.zipWith (· &&& ·) net (prefixMask len net.length) ↔ SamePrefix len net addr := by
    rw [masked_eq_iff len net.length addr net hn rfl, same_prefix_iff]
    constructor
    · intro h i j hj
      have hi : i < net.length := by omega
      have := (byte_and_eq _ _ _ (by omega)).1 (h i hi |>.symm) j hj
      exact this
    · intro h i hi
      exact ((byte_and_eq _ _ _ (by omega)).2 fun j hj => (h i j hj).symm)
  simp only [accepts, run, load]
  cases ne <;> simp [key]

/-- The whole bytes branch accepts exactly the addresses of the prefix. -/
theorem whole_branch (net addr : Bytes) (k : Nat) (ne : Bool)
    (hn : addr.length = net.length) (hk : k ≤ net.length) :
    accepts [.load k, .cmp ne (net.take k)] addr = true ↔
      (SamePrefix (8 * k) net addr ↔ ne = false) := by
  have key : addr.take k = net.take k ↔ SamePrefix (8 * k) net addr := by
    rw [same_prefix_iff]
    constructor
    · intro h i j hj
      have hik : i < k := by omega
      have := congrArg (fun l => l[i]?) h
      have e : net[i]? = addr[i]? := by
        simpa [List.getElem?_take, hik] using this.symm
      simp [List.getD_eq_getElem?_getD, e]
    · intro h
      apply List.ext_getElem?
      intro i
      by_cases hik : i < k
      · have e : net.getD i 0 = addr.getD i 0 :=
          (byte_eq_iff _ _).2 fun j hj => h i j (by omega)
        have hi1 : i < net.length := by omega
        have hi2 : i < addr.length := by omega
        simp [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem hi1,
          List.getElem?_eq_getElem hi2] at e
        simp [hik, List.getElem?_eq_getElem hi1,
          List.getElem?_eq_getElem hi2, e]
      · simp [List.getElem?_take, hik]
  simp only [accepts, run]
  cases ne <;> simp [key]

/-- Claim `SubnetIsThePrefix`. -/
theorem subnet_is_the_prefix : SubnetIsThePrefix := by
  intro w net addr len ne hw ha hl
  have hn : addr.length = net.length := by omega
  have cut : min len (8 * net.length) = len := by omega
  unfold inSubnet
  simp only [cut]
  by_cases m : len ≠ 0 ∧ len % 8 = 0
  · -- the whole bytes branch
    have hk : len / 8 ≤ net.length := by omega
    rw [ite_eq_left m]
    have := whole_branch net addr (len / 8) ne hn hk
    rwa [show 8 * (len / 8) = len by omega] at this
  · -- the bitwise branch (a prefix inside a byte, or none)
    rw [ite_eq_right m]
    rw [← hw]
    exact bitwise_branch net addr len ne hn hl

/-- Claim `SizesAgree`. -/
theorem sizes_agree : SizesAgree := by
  intro w net len ne hw hpos
  subst hw
  unfold inSubnet
  -- the length after the cut is at most the bits of the net
  have cut : min len (8 * net.length) ≤ 8 * net.length := Nat.min_le_right _ _
  generalize min len (8 * net.length) = c at *
  by_cases m : c ≠ 0 ∧ c % 8 = 0
  · -- the whole bytes branch: a load of 1 to w bytes, as many compared
    rw [ite_eq_left m]
    simp [sized]
    omega
  · -- the bitwise branch: the mask and the data have the bytes of the load
    rw [ite_eq_right m]
    simp [sized, prefixMask, List.length_zipWith]
    omega

/-- Claim `TooLongIsTheWholeAddress`. -/
theorem too_long_is_the_whole_address : TooLongIsTheWholeAddress := by
  intro w net len ne hl
  unfold inSubnet
  -- both lengths are cut to the bits of the net
  have a : min len (8 * net.length) = 8 * net.length := by omega
  have b : min (8 * net.length) (8 * net.length) = 8 * net.length := by omega
  simp only [a, b]

end NftSubnetModel
