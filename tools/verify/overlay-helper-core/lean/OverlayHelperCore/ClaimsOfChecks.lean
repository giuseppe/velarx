-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of `TheNodeAddress`, `TheContainerAddress` and
-- `TheContainersMade` (Spec.lean): what each check answers, for every input.
-- Why it is needed: Theorems.lean ties each claim to its proof.
-- Read before this file: Spec.lean, Blocks.lean.
-- Notation: `f x ⦃ r => P r ⦄` is "the Rust `f` returns on `x`, with no panic, and its answer `r`
-- satisfies `P`"; `step as ⟨ r, h ⟩` goes through one line of the Rust function; `scalar_tac`
-- proves a fact about machine numbers by arithmetic, `omega` one about whole numbers.
import OverlayHelperCore.Blocks

open Aeneas Aeneas.Std Result velarx_overlay_helper_core

namespace OverlayHelperCore

/-- The block of a net ends below `2 ^ 32`: no address of a block is past the last address. -/
theorem block_ends_below (n : Net) (hn : n.bits.val ≤ 32) :
    FirstOf n + BlockSize n.bits.val ≤ 2 ^ 32 := by
  have hlt : n.address.val < 2 ^ 32 := by scalar_tac
  -- 2 ^ 32 is a whole number of blocks, and the block of the address is not past the last
  have whole : 2 ^ 32 = 2 ^ n.bits.val * BlockSize n.bits.val := by
    unfold BlockSize; rw [← pow_add]; congr 1; omega
  have pos := (block_size_bounds n.bits.val).1
  have below : n.address.val / BlockSize n.bits.val < 2 ^ n.bits.val :=
    Nat.div_lt_of_lt_mul (by rw [Nat.mul_comm, ← whole]; exact hlt)
  have next : (n.address.val / BlockSize n.bits.val + 1) * BlockSize n.bits.val
      ≤ 2 ^ n.bits.val * BlockSize n.bits.val :=
    Nat.mul_le_mul_right _ below
  rw [← whole, Nat.add_mul] at next
  unfold FirstOf
  omega

/-- Proof of `TheNodeAddress`. -/
theorem node_address_answers : TheNodeAddress := by
  intro all node ha hn
  unfold node_address
  by_cases c1 : all.bits ≤ node.bits
  · simp only [c1, ↓reduceIte]
    by_cases c2 : node.bits ≤ 30#u32
    · simp only [c2, ↓reduceIte]
      refine WP.spec_bind (first_is_first_of node) ?_
      intro i hi
      refine WP.spec_bind (holds_is_in_net all i) ?_
      intro b hb
      by_cases c3 : b = true
      · have inside : InNet all (FirstOf node) := by rw [← hi]; exact hb.mp c3
        have ⟨pos, le⟩ := block_size_bounds node.bits.val
        have nb : node.bits.val ≤ 30 := by scalar_tac
        -- the first address of a /30 or larger leaves room for the one after
        have room : FirstOf node + 1 < 2 ^ 32 := by
          have h4 : 4 ≤ BlockSize node.bits.val := by
            unfold BlockSize
            calc 4 = 2 ^ 2 := by norm_num
              _ ≤ 2 ^ (32 - node.bits.val) := Nat.pow_le_pow_right (by omega) (by omega)
          have := block_ends_below node hn
          omega
        simp only [c3, ↓reduceIte]
        step as ⟨ i1, hi1 ⟩
        step as ⟨ i2, hi2 ⟩
        refine ⟨fun _ => ⟨i2, rfl, ?_⟩, fun h => absurd ⟨by scalar_tac, nb, inside⟩ h⟩
        scalar_tac
      · simp only [c3, Bool.false_eq_true, ↓reduceIte, WP.spec_ok]
        refine ⟨fun h => ?_, fun _ => trivial⟩
        exact absurd (by rw [hi] at hb; exact hb.mpr h.2.2) c3
    · simp only [c2, ↓reduceIte, WP.spec_ok]
      refine ⟨fun h => ?_, fun _ => trivial⟩
      have := h.2.1
      exact absurd (by scalar_tac) c2
  · simp only [c1, ↓reduceIte, WP.spec_ok]
    refine ⟨fun h => ?_, fun _ => trivial⟩
    have := h.1
    exact absurd (by scalar_tac) c1

/-- Proof of `TheContainerAddress`. -/
theorem container_address_answers : TheContainerAddress := by
  intro node ip hn
  unfold container_address
  step as ⟨ a, ha ⟩
  have ha' : a.val = ip.val := by scalar_tac
  refine WP.spec_bind (first_is_first_of node) ?_
  intro f hf
  refine WP.spec_bind (holds_is_in_net node a) ?_
  intro b hb
  rw [ha'] at hb
  have ends := block_ends_below node hn
  have pos := (block_size_bounds node.bits.val).1
  by_cases c0 : b = true
  · have inside := hb.mp c0
    simp only [c0, ↓reduceIte]
    by_cases c1 : a = f
    · have e : a.val = f.val := by rw [c1]
      simp only [c1, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte, WP.spec_ok]
      refine ⟨fun h => by simp at h, fun h => ?_⟩
      obtain ⟨_, h2, _⟩ := h
      omega
    · simp only [bne_iff_ne, ne_eq, c1, not_false_eq_true, ↓reduceIte]
      step as ⟨ i, hi ⟩
      by_cases c2 : a = i
      · have e : a.val = i.val := by rw [c2]
        simp only [c2, not_true_eq_false, ↓reduceIte, WP.spec_ok]
        refine ⟨fun h => by simp at h, fun h => ?_⟩
        obtain ⟨_, _, h3, _⟩ := h
        omega
      · simp only [bne_iff_ne, ne_eq, c2, not_false_eq_true, ↓reduceIte]
        refine WP.spec_bind (size_is_the_block_size node.bits) ?_
        intro i1 hi1
        step as ⟨ i2, hi2 ⟩
        step as ⟨ i3, hi3 ⟩
        simp only [bne_iff_ne, ne_eq, WP.spec_ok, decide_eq_true_eq, UScalar.eq_equiv]
        have : a.val ≠ f.val := fun h => c1 (by scalar_tac)
        have : a.val ≠ i.val := fun h => c2 (by scalar_tac)
        constructor
        · intro h
          refine ⟨inside, by omega, by omega, ?_⟩
          unfold LastOf
          omega
        · rintro ⟨_, _, _, h⟩
          unfold LastOf at h
          omega
  · simp only [c0, Bool.false_eq_true, ↓reduceIte, WP.spec_ok, false_iff]
    rintro ⟨inside, _⟩
    exact c0 (hb.mpr inside)

/-- No entry from the place `i` on has the name `nm` or the address `ip`. -/
def NoClashFrom (made : List Made) (nm ip : Std.U32) (i : Nat) : Prop :=
  ∀ m ∈ made.drop i, m.«name» ≠ nm ∧ m.ip ≠ ip

/-- The loop of `may_make` from the place `i`, with the flag it was given: it returns, and answers
yes exactly when the flag is true and no entry from `i` on clashes. -/
theorem may_make_loop_answers (made : Slice Made) (nm ip : Std.U32) (flag : Bool)
    (i : Std.Usize) :
    may_make_loop made nm ip flag i ⦃ r =>
      (r = true ↔ flag = true ∧ NoClashFrom made.val nm ip i.val) ⦄ := by
  unfold may_make_loop
  apply loop.spec_decr_nat (fun (q : Bool × Std.Usize) => made.length - q.2.val)
    (fun (q : Bool × Std.Usize) =>
      (q.1 = true ∧ NoClashFrom made.val nm ip q.2.val ↔
        flag = true ∧ NoClashFrom made.val nm ip i.val))
  · rintro ⟨flag', i'⟩ same_answer
    simp only at same_answer ⊢
    unfold may_make_loop.body
    by_cases below : i'.val < made.length
    · have below' : i' < Slice.len made := by scalar_tac
      simp only [below', ↓reduceIte]
      step as ⟨ m, is_m ⟩
      have at_i' : made.val[i'.val]? = some m := by
        rw [is_m]; exact List.getElem?_eq_getElem below
      have length_eq : made.length = made.val.length := rfl
      have next : NoClashFrom made.val nm ip i'.val ↔
          (m.«name» ≠ nm ∧ m.ip ≠ ip) ∧ NoClashFrom made.val nm ip (i'.val + 1) := by
        unfold NoClashFrom
        rw [List.drop_eq_getElem_cons (by omega)]
        simp only [← is_m, List.mem_cons, forall_eq_or_imp]
      by_cases same_name : m.«name» = nm
      · simp only [same_name, ↓reduceIte]
        step as ⟨ i2, is_i2 ⟩
        refine ⟨?_, by scalar_tac⟩
        rw [← same_answer, is_i2]
        simp only [Bool.false_eq_true, false_and, false_iff, not_and]
        intro _ none_clash
        exact ((next.mp none_clash).1.1) same_name
      · by_cases same_ip : m.ip = ip
        · simp only [same_name, same_ip, ↓reduceIte]
          step as ⟨ i2, is_i2 ⟩
          refine ⟨?_, by scalar_tac⟩
          rw [← same_answer, is_i2]
          simp only [Bool.false_eq_true, false_and, false_iff, not_and]
          intro _ none_clash
          exact ((next.mp none_clash).1.2) same_ip
        · simp only [same_name, same_ip, ↓reduceIte]
          step as ⟨ i2, is_i2 ⟩
          refine ⟨?_, by scalar_tac⟩
          rw [← same_answer, is_i2, next]
          constructor
          · rintro ⟨f, rest⟩; exact ⟨f, ⟨same_name, same_ip⟩, rest⟩
          · rintro ⟨f, _, rest⟩; exact ⟨f, rest⟩
    · have below' : ¬ i' < Slice.len made := by scalar_tac
      simp only [below', ↓reduceIte]
      refine (WP.spec_ok _).mpr ?_
      rw [← same_answer]
      have length_eq : made.length = made.val.length := rfl
      have none_left : NoClashFrom made.val nm ip i'.val := by
        unfold NoClashFrom
        rw [List.drop_of_length_le (by omega)]
        simp
      simp only [none_left, and_true]
  · exact Iff.rfl

/-- Proof of `TheContainersMade`. -/
theorem may_make_answers : TheContainersMade := by
  intro made nm ip
  unfold may_make
  refine WP.spec_mono (may_make_loop_answers made nm ip true 0#usize) ?_
  intro r answer
  rw [answer]
  simp [NoClashFrom, show (0#usize).val = 0 from rfl]

end OverlayHelperCore
