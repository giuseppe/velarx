-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what the small functions of `zone_answer` that work on names do: `same`
-- compares two names, `holds` says whether a name is one of a list, `take` copies the first bytes
-- of a name, and `domain_cut` says whether a name is under the domain and where `X.domain` has its `X`.
--
-- Why it is needed: they are the only places where `zone_answer` looks at the bytes of a name.
-- After this file the proofs of the zone speak of names that are equal, in a list, under a domain.
--
-- Read before this file: Spec.lean (`UnderTheDomain`), SameAt.lean, and the functions in lib.rs.
--
-- Notation: `x ∈ l` is "x is an element of l"; `l.map f` is the list of the `f` of each element;
-- `x :: l` is the list `l` with `x` before it; `a ++ b` is `a` and then `b`.
import DnsCore.SameAt

open Aeneas Aeneas.Std Result velarx_dns_core

namespace DnsCore

/-- `same` says whether two names are the same bytes. -/
theorem same_compares (a b : Slice Std.U8) :
    same a b ⦃ r => (r = true ↔ Bytes a.val = Bytes b.val) ⦄ := by
  unfold same
  dsimp only
  split
  · rename_i same_length
    step with same_at_compares a b 0#usize 0#usize a.len as ⟨ r, post ⟩
    have length_is : a.len.val = a.length := rfl
    have b_length : b.length = a.length := by
      have := congrArg UScalar.val same_length
      simpa using this.symm
    simp only [post, Part, length_is, b_length, List.drop_zero, Nat.zero_add]
    constructor
    · rintro ⟨_, _, h⟩
      have a_len : (Bytes a.val).length = a.length := by simp
      have b_len : (Bytes b.val).length = a.length := by simp [b_length]
      rw [List.take_of_length_le (by omega), List.take_of_length_le (by omega)] at h
      exact h
    · intro h
      refine ⟨by simp, by simp, ?_⟩
      have a_len : (Bytes a.val).length = a.length := by simp
      have b_len : (Bytes b.val).length = a.length := by simp [b_length]
      rw [List.take_of_length_le (by omega), List.take_of_length_le (by omega)]
      exact h
  · rename_i different_length
    simp only [WP.spec_ok, Bool.false_eq_true, false_iff]
    intro h
    apply different_length
    apply UScalar.eq_of_val_eq
    have := congrArg List.length h
    simpa [Bytes] using this

/-- The bytes of the name inside a vector are the bytes of the slice that `deref` gives. -/
theorem deref_has_the_bytes {α : Type} (v : alloc.vec.Vec α) :
    (alloc.vec.Vec.deref v).val = v.val := by
  simp [alloc.vec.Vec.deref]

/-- The names of a list of vectors, as bytes. -/
def NamesIn (list : List (alloc.vec.Vec Std.U8)) : List (List Nat) :=
  list.map fun v => Bytes v.val

/-- A name in the first `k` names of a list is in the list. -/
theorem name_in_the_first_names (list : List (alloc.vec.Vec Std.U8)) (k : Nat) (x : List Nat)
    (inside : x ∈ NamesIn (list.take k)) : x ∈ NamesIn list := by
  simp only [NamesIn, List.mem_map] at inside ⊢
  obtain ⟨v, in_take, same⟩ := inside
  exact ⟨v, List.mem_of_mem_take in_take, same⟩

/-- `holds` says whether a name is one of the names of a list: it gives `true` exactly when the
bytes of the name are the bytes of one of the names. -/
theorem holds_finds_the_name (list : Slice (alloc.vec.Vec Std.U8)) (x : Slice Std.U8) :
    holds list x ⦃ r => (r = true ↔ Bytes x.val ∈ NamesIn list.val) ⦄ := by
  unfold holds holds_loop
  apply loop.spec_decr_nat (fun q => if q.1 = true then 0 else list.length + 1 - q.2.val)
    (fun q => q.2.val ≤ list.length ∧
      (q.1 = true ↔ Bytes x.val ∈ NamesIn (list.val.take q.2.val)))
  · rintro ⟨found, k⟩ ⟨k_le, found_is⟩
    simp only at k_le found_is ⊢
    unfold holds_loop.body
    split
    · rename_i has_found
      subst has_found
      simp only [WP.spec_ok]
      exact ⟨fun _ => name_in_the_first_names _ _ _ (found_is.mp rfl), fun _ => trivial⟩
    · rename_i not_found
      simp only [Bool.not_eq_true] at not_found
      subst not_found
      dsimp only
      split
      · rename_i below
        step as ⟨ v, v_post ⟩
        step with same_compares (alloc.vec.Vec.deref v) x as ⟨ is_same, same_post ⟩
        step as ⟨ k1, k1_post ⟩
        have v_is : list.val[k.val]'(by scalar_tac) = v := v_post.symm
        have taken : list.val.take (k.val + 1) = list.val.take k.val ++ [v] := by
          rw [List.take_add_one, List.getElem?_eq_getElem (by scalar_tac)]
          simp [v_is]
        refine ⟨by scalar_tac, ?_, ?_⟩
        · rw [k1_post, taken]
          simp only [NamesIn, List.map_append, List.mem_append, List.map_cons, List.map_nil,
            List.mem_singleton, same_post, deref_has_the_bytes]
          have : ¬ Bytes x.val ∈ NamesIn (list.val.take k.val) := by
            intro inside
            have := found_is.mpr inside
            simp at this
          simp only [NamesIn] at this
          simp only [this, false_or]
          constructor <;> intro h <;> exact h.symm
        · by_cases found_now : is_same = true
          · simp [found_now]
            scalar_tac
          · simp only [found_now]
            scalar_tac
      · rename_i past_the_end
        simp only [WP.spec_ok]
        have : k.val = list.length := by scalar_tac
        rw [this, List.take_length] at found_is
        exact found_is
  · refine ⟨by simp, by simp [NamesIn]⟩

/-- `take` copies the first `n` bytes of a name (all of them if it has fewer). -/
theorem take_copies_the_first_bytes (v : Slice Std.U8) (n : Std.Usize) :
    take v n ⦃ r => Bytes r.val = (Bytes v.val).take n.val ⦄ := by
  unfold take take_loop
  apply loop.spec_decr_nat (fun q => n.val - q.2.val)
    (fun q => q.2.val ≤ n.val ∧ q.2.val ≤ v.length ∧ q.1.length = q.2.val ∧
      Bytes q.1.val = (Bytes v.val).take q.2.val)
  · rintro ⟨out, i⟩ ⟨i_le_n, i_le_len, out_length, copied⟩
    simp only at i_le_n i_le_len out_length copied ⊢
    unfold take_loop.body
    split
    · rename_i below_n
      dsimp only
      split
      · rename_i below_len
        step as ⟨ byte, byte_post ⟩
        step as ⟨ out1, out1_post ⟩
        step as ⟨ i1, i1_post ⟩
        have byte_is : (Bytes v.val)[i.val]? = some byte.val := by
          simp [Bytes, byte_post, List.getElem?_eq_getElem (by scalar_tac : i.val < v.val.length)]
        refine ⟨by scalar_tac, by scalar_tac, ?_, ?_, by scalar_tac⟩
        · have : out1.length = out1.val.length := rfl
          simp [out1_post, i1_post, ← out_length]
        · rw [i1_post, List.take_add_one, byte_is]
          simp [Bytes, out1_post] at copied ⊢
          rw [copied]
      · rename_i at_the_end
        simp only [WP.spec_ok]
        have : i.val = v.length := by scalar_tac
        rw [copied, this, List.take_of_length_le (l := Bytes v.val) (by simp),
          List.take_of_length_le (l := Bytes v.val) (by simp; scalar_tac)]
    · rename_i not_below
      simp only [WP.spec_ok]
      have : i.val = n.val := by scalar_tac
      rw [copied, this]
  · refine ⟨by scalar_tac, by simp, by simp [alloc.vec.Vec.new], by simp [Bytes, alloc.vec.Vec.new]⟩

/-- In plain words: a name is under the domain exactly when it has at least two bytes more than the
domain, the byte before the last bytes that are as many as the domain is a dot, and those last
bytes are the domain. -/
theorem under_the_domain_is_a_dot_and_the_domain (full domain : List Nat) :
    UnderTheDomain full domain ↔ domain.length + 2 ≤ full.length ∧
      full[full.length - domain.length - 1]? = some 46 ∧
      full.drop (full.length - domain.length) = domain := by
  constructor
  · rintro ⟨x, not_empty, rfl⟩
    have x_long : 1 ≤ x.length := List.length_pos_iff.mpr not_empty
    simp only [List.length_append, List.length_cons]
    have at_dot : x.length + (domain.length + 1) - domain.length - 1 = x.length := by omega
    have at_domain : x.length + (domain.length + 1) - domain.length = x.length + 1 := by omega
    refine ⟨by omega, ?_, ?_⟩
    · rw [at_dot, List.getElem?_append_right (by omega)]
      simp
    · rw [at_domain]
      simp [List.drop_append]
  · rintro ⟨long, dot, rest⟩
    refine ⟨full.take (full.length - domain.length - 1), ?_, ?_⟩
    · intro empty
      have := congrArg List.length empty
      simp only [List.length_take, List.length_nil] at this
      omega
    · have is_dot : full[full.length - domain.length - 1]'(by omega) = 46 := by
        simpa [List.getElem?_eq_getElem (by omega : full.length - domain.length - 1 < full.length)]
          using dot
      conv_lhs => rw [← List.take_append_drop (full.length - domain.length - 1) full]
      rw [List.drop_eq_getElem_cons (by omega), is_dot]
      have : full.length - domain.length - 1 + 1 = full.length - domain.length := by omega
      rw [this, rest]

/-- In plain words: the last bytes of a name, as many as the domain has, are the domain exactly
when `same_at` finds them the same as the domain. -/
theorem the_end_is_the_domain (full domain : List Nat) (long : domain.length ≤ full.length) :
    Part full (full.length - domain.length) domain.length = Part domain 0 domain.length ↔
      full.drop (full.length - domain.length) = domain := by
  have dropped : (full.drop (full.length - domain.length)).length = domain.length := by
    simp only [List.length_drop]
    omega
  simp only [Part, List.drop_zero, List.take_of_length_le (Nat.le_refl domain.length),
    List.take_of_length_le dropped.le]

/-- `domain_cut` gives 0 exactly when the name is not under the domain, and, when the name is
`X.domain` with an `X` that is not empty, it gives the length of `X`. -/
theorem domain_cut_finds_the_domain (full domain : Slice Std.U8) :
    domain_cut full domain ⦃ r =>
      (r.val = 0 ↔ ¬ UnderTheDomain (Bytes full.val) (Bytes domain.val)) ∧
      (∀ x, x ≠ [] → Bytes full.val = x ++ 46 :: Bytes domain.val → r.val = x.length) ⦄ := by
  have key := under_the_domain_is_a_dot_and_the_domain (Bytes full.val) (Bytes domain.val)
  have full_length : (Bytes full.val).length = full.length := by simp
  have domain_length : (Bytes domain.val).length = domain.length := by simp
  have never : ∀ x, x ≠ [] → Bytes full.val = x ++ 46 :: Bytes domain.val →
      domain.length + 2 ≤ full.length ∧ full.length = x.length + domain.length + 1 := by
    intro x not_empty is_full
    have := congrArg List.length is_full
    simp only [List.length_append, List.length_cons, full_length, domain_length] at this
    have : 1 ≤ x.length := List.length_pos_iff.mpr not_empty
    omega
  -- (what a refusal of the name gives: 0, and the name is not under the domain)
  have refused : ¬ UnderTheDomain (Bytes full.val) (Bytes domain.val) →
      ((0#usize).val = 0 ↔ ¬ UnderTheDomain (Bytes full.val) (Bytes domain.val)) ∧
      (∀ x, x ≠ [] → Bytes full.val = x ++ 46 :: Bytes domain.val → (0#usize).val = x.length) :=
    fun no_under => ⟨⟨fun _ => no_under, fun _ => by simp⟩,
      fun x not_empty is_full => absurd ⟨x, not_empty, is_full⟩ no_under⟩
  unfold domain_cut
  dsimp only
  split
  · rename_i longer
    step as ⟨ i2, i2_post ⟩
    split
    · rename_i more_than_a_byte
      step as ⟨ i4, i4_post ⟩
      step as ⟨ i5, i5_post ⟩
      step as ⟨ byte, byte_post ⟩
      have lens : domain.length + 2 ≤ full.length := by scalar_tac
      have byte_at : (Bytes full.val)[(Bytes full.val).length - (Bytes domain.val).length - 1]? =
          some byte.val := by
        have idx : i5.val = full.length - domain.length - 1 := by scalar_tac
        have at_i5 : full.val[i5.val]? = some byte := by
          simp [byte_post, List.getElem?_eq_getElem (by scalar_tac : i5.val < full.val.length)]
        rw [full_length, domain_length, ← idx]
        simp only [Bytes, List.getElem?_map]
        rw [at_i5]
        rfl
      split
      · rename_i is_dot
        have byte_is : byte.val = 46 := by simpa using congrArg UScalar.val is_dot
        step as ⟨ i8, i8_post ⟩
        step with same_at_compares full domain i8 0#usize domain.len as ⟨ same, same_post ⟩
        have i8_is : i8.val = (Bytes full.val).length - (Bytes domain.val).length := by
          rw [full_length, domain_length]
          scalar_tac
        have dlen : domain.len.val = (Bytes domain.val).length := by
          rw [domain_length]
          rfl
        have long : (Bytes domain.val).length ≤ (Bytes full.val).length := by
          rw [full_length, domain_length]
          omega
        have the_end := the_end_is_the_domain _ _ long
        split
        · rename_i is_same
          step as ⟨ i10, i10_post ⟩
          step as ⟨ r, r_post ⟩
          obtain ⟨_, _, parts⟩ := same_post.mp is_same
          rw [i8_is, dlen] at parts
          have under : UnderTheDomain (Bytes full.val) (Bytes domain.val) :=
            key.mpr ⟨by rw [full_length, domain_length]; exact lens,
              by rw [byte_at, byte_is], the_end.mp parts⟩
          refine ⟨⟨fun h => ?_, fun h => absurd under h⟩, fun x not_empty is_full => ?_⟩
          · exfalso
            have fl : full.len.val = full.length := rfl
            have dl : domain.len.val = domain.length := rfl
            omega
          · have := never x not_empty is_full
            have fl : full.len.val = full.length := rfl
            have dl : domain.len.val = domain.length := rfl
            omega
        · rename_i not_same
          simp only [WP.spec_ok]
          refine refused fun under => not_same ?_
          obtain ⟨_, _, ends⟩ := key.mp under
          refine same_post.mpr ⟨?_, ?_, ?_⟩
          · rw [i8_is, dlen, domain_length, full_length]
            omega
          · rw [dlen, domain_length]
            omega
          · rw [i8_is, dlen]
            exact the_end.mpr ends
      · rename_i not_dot
        simp only [WP.spec_ok]
        refine refused fun under => not_dot ?_
        obtain ⟨_, dot, _⟩ := key.mp under
        rw [byte_at] at dot
        have : byte.val = 46 := by simpa using dot
        exact UScalar.eq_of_val_eq this
    · rename_i one_byte
      simp only [WP.spec_ok]
      refine refused fun under => ?_
      have := (key.mp under).1
      scalar_tac
  · rename_i not_longer
    simp only [WP.spec_ok]
    refine refused fun under => ?_
    have := (key.mp under).1
    scalar_tac

end DnsCore
