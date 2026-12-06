-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `parse_named` of crates/digest-core says (the one function the four readers
-- of a whole text are made of): it accepts a text exactly when it is a name written with the algorithm,
-- a `:` and the digits, decodes the digits, and names the first fault of a refusal.  `from_hex` and
-- `from_id` are said from `read_digits` the same way.
-- Why it is needed: Spec.lean says the same of `parse`, `parse_fsverity`, `parse_toc_fsverity`,
-- `parse_key`, `from_hex` and `from_id`; each is a call of the functions here with the names they
-- use.
-- Read before this file: Spec.lean and ReadDigits.lean.
-- Notation: as in Pieces.lean.
import DigestCore.ReadDigits
open Aeneas Aeneas.Std Result velarx_digest_core
namespace DigestCore

/-- A list that holds a `:` at the place `c` and none before it has no other first `:`. -/
theorem colon_unique {l : List Nat} {c c' : Nat} (h : ColonAt l c) (h' : ColonAt l c') : c = c' := by
  obtain ⟨at_c, before_c⟩ := h
  obtain ⟨at_c', before_c'⟩ := h'
  by_contra different
  rcases Nat.lt_or_gt_of_ne different with less | more
  · have in_take : 58 ∈ l.take c' := by
      have := List.getElem?_eq_some_iff.1 at_c
      obtain ⟨lt, eq⟩ := this
      exact List.mem_iff_getElem.2 ⟨c, by simp [List.length_take]; omega, by simp [eq]⟩
    exact before_c' 58 in_take rfl
  · have in_take : 58 ∈ l.take c := by
      have := List.getElem?_eq_some_iff.1 at_c'
      obtain ⟨lt, eq⟩ := this
      exact List.mem_iff_getElem.2 ⟨c', by simp [List.length_take]; omega, by simp [eq]⟩
    exact before_c 58 in_take rfl

/-- A list with a first `:` has a `:` in it. -/
theorem colon_mem {l : List Nat} {c : Nat} (h : ColonAt l c) : 58 ∈ l :=
  List.mem_iff_getElem?.2 ⟨c, h.1⟩

/-- The text is what is before its first `:`, the `:`, and what is after. -/
theorem colon_split {l : List Nat} {c : Nat} (h : ColonAt l c) :
    l = l.take c ++ 58 :: l.drop (c + 1) := by
  obtain ⟨at_c, _⟩ := h
  have lt : c < l.length := (List.getElem?_eq_some_iff.1 at_c).1
  have eq : l[c] = 58 := (List.getElem?_eq_some_iff.1 at_c).2
  conv_lhs => rw [← List.take_append_drop c l]
  rw [List.drop_eq_getElem_cons lt, eq]

/-- A text written as a name that has no `:`, a `:` and the rest has its first `:` after the name. -/
theorem colon_of_spelled {nm ds : List Nat} (no_colon : 58 ∉ nm) :
    ColonAt (nm ++ 58 :: ds) nm.length ∧ (nm ++ 58 :: ds).take nm.length = nm ∧
      (nm ++ 58 :: ds).drop (nm.length + 1) = ds := by
  refine ⟨⟨by simp, fun b mem => ?_⟩, by simp, by simp [List.drop_append]⟩
  rw [List.take_left] at mem
  exact fun h => no_colon (h ▸ mem)

/-- The bytes of what remains after `n` bytes are what remains of the bytes. -/
theorem bytes_drop (n : Nat) (l : List Std.U8) : Bytes (l.drop n) = (Bytes l).drop n := by
  unfold Bytes; rw [List.map_drop]

/-- What `parse_named` answers (Spec.lean says it of each reader that is made of it): it accepts
exactly the texts written with `named`, a `:` and the digits, with the kind it was given; it refuses
with the fault of `NamedRefusal`; it writes the decoded digits. -/
theorem parse_named_says (text pre suf : Slice Std.U8) (kind : Kind) (out : Array Std.U8 64#usize)
    (named : Alg → List Nat) (unknown : Std.Usize → velarx_digest_core.Error)
    (hnamed : ∀ a, Bytes pre.val ++ AlgName a ++ Bytes suf.val = named a)
    (no_colon : ∀ a, 58 ∉ named a)
    (hunk : ∀ c, unknown_name kind c = ok (unknown c)) :
    parse_named text pre suf kind out ⦃ q =>
      (∀ k a, q.1 = core.result.Result.Ok ⟨k, a⟩ ↔ (k = kind ∧ Spells named a (Bytes text.val))) ∧
      (∀ e, q.1 = core.result.Result.Err e ↔ NamedRefusal named unknown (Bytes text.val) e) ∧
      (∀ k a ds, q.1 = core.result.Result.Ok ⟨k, a⟩ → Bytes text.val = named a ++ 58 :: ds →
        DecodedBytes a ds (Bytes out.val) (Bytes q.2.val)) ⦄ := by
  have named_inj : ∀ a a', named a = named a' → a = a' := by
    intro a a' h
    rw [← hnamed a, ← hnamed a'] at h
    simp only [List.append_cancel_left_eq, List.append_cancel_right_eq] at h
    cases a <;> cases a' <;> first | rfl | (exfalso; revert h; decide)
  unfold parse_named
  step as ⟨ o, o_none, o_some ⟩
  cases found : o with
  | none =>
    simp only [WP.spec_ok]
    have no_colon_in_text : 58 ∉ Bytes text.val := o_none found
    refine ⟨fun k a => ?_, fun e => ?_, fun k a ds h => by simp at h⟩
    · simp only [reduceCtorEq, false_iff, not_and]
      rintro _ ⟨ds, _, spelled⟩
      exact no_colon_in_text (by rw [spelled]; simp)
    · simp only [core.result.Result.Err.injEq, NamedRefusal]
      constructor
      · rintro rfl
        exact Or.inl ⟨no_colon_in_text, rfl⟩
      · rintro (⟨_, rfl⟩ | ⟨c, at_c, _⟩ | ⟨c, a, at_c, _⟩)
        · rfl
        · exact absurd (colon_mem at_c) no_colon_in_text
        · exact absurd (colon_mem at_c) no_colon_in_text
  | some colon =>
    have colon_at := o_some colon found
    have colon_lt : colon.val < text.length := by
      have := (List.getElem?_eq_some_iff.1 colon_at.1).1
      simpa [Bytes] using this
    have first_colon_is : ∀ c, ColonAt (Bytes text.val) c → c = colon.val := fun c at_c =>
      colon_unique at_c colon_at
    step as ⟨ o1, o1_says ⟩
    cases which : o1 with
    | none =>
      rw [hunk colon]
      simp only [Std.bind_ok, WP.spec_ok]
      have not_named : ∀ a, (Bytes text.val).take colon.val ≠ named a := by
        intro a same
        have := (o1_says a).2 ⟨by scalar_tac, by rw [bytes_take, hnamed]; exact same⟩
        rw [which] at this
        simp at this
      refine ⟨fun k a => ?_, fun e => ?_, fun k a ds h => by simp at h⟩
      · simp only [reduceCtorEq, false_iff, not_and]
        rintro _ ⟨ds, _, spelled⟩
        obtain ⟨at_name, take_name, _⟩ := colon_of_spelled (ds := ds) (no_colon a)
        rw [← spelled] at at_name take_name
        have := first_colon_is _ at_name
        rw [← this] at not_named
        exact not_named a take_name
      · simp only [core.result.Result.Err.injEq, NamedRefusal]
        constructor
        · rintro rfl
          refine Or.inr (Or.inl ⟨colon.val, colon_at, not_named, colon, rfl, rfl⟩)
        · rintro (⟨no_58, _⟩ | ⟨c, at_c, _, u, rfl, hu⟩ | ⟨c, a, at_c, take_c, _⟩)
          · exact absurd (colon_mem colon_at) no_58
          · have : u = colon := UScalar.eq_of_val_eq (by rw [hu]; exact first_colon_is _ at_c)
            rw [this]
          · rw [first_colon_is c at_c] at take_c
            exact absurd take_c (not_named a)
    | some alg =>
      have take_name : (Bytes text.val).take colon.val = named alg := by
        have := ((o1_says alg).1 which).2
        rw [bytes_take] at this
        rw [this, hnamed]
      step as ⟨ digits, hdigits ⟩
      have digits_inside : digits.val ≤ text.length := by scalar_tac
      step with read_digits_says text digits alg out digits_inside as
        ⟨ r, out1, r_ok, r_err, r_decoded ⟩
      have ds_is : Bytes (text.val.drop digits.val) = (Bytes text.val).drop (colon.val + 1) := by
        rw [bytes_drop, hdigits]
      rw [ds_is] at r_ok r_err r_decoded
      rw [hdigits] at r_err
      have whole : Bytes text.val = named alg ++ 58 :: (Bytes text.val).drop (colon.val + 1) := by
        have := colon_split colon_at
        rw [take_name] at this
        exact this
      have spelled_alg : ∀ a ds, Bytes text.val = named a ++ 58 :: ds →
          a = alg ∧ ds = (Bytes text.val).drop (colon.val + 1) := by
        intro a ds spelled
        obtain ⟨at_name, take_a, drop_a⟩ := colon_of_spelled (ds := ds) (no_colon a)
        rw [← spelled] at at_name take_a drop_a
        have same := first_colon_is _ at_name
        rw [← same] at take_name
        refine ⟨named_inj _ _ (take_a.symm.trans take_name), ?_⟩
        rw [← drop_a, same]
      cases result : r with
      | Ok u =>
        simp only [WP.spec_ok]
        have digits_ok : Digits alg ((Bytes text.val).drop (colon.val + 1)) := by
          rw [result] at r_ok
          exact r_ok.1 rfl
        refine ⟨fun k a => ?_, fun e => ?_, fun k a ds h hspelled => ?_⟩
        · simp only [core.result.Result.Ok.injEq, Parsed.mk.injEq]
          constructor
          · rintro ⟨rfl, rfl⟩
            exact ⟨rfl, _, digits_ok, whole⟩
          · rintro ⟨rfl, ds, _, spelled⟩
            obtain ⟨rfl, _⟩ := spelled_alg a ds spelled
            exact ⟨rfl, rfl⟩
        · simp only [reduceCtorEq, false_iff, NamedRefusal]
          rintro (⟨no_58, _⟩ | ⟨c, at_c, bad, _⟩ | ⟨c, a, at_c, take_c, fault⟩)
          · exact no_58 (colon_mem colon_at)
          · rw [first_colon_is c at_c] at bad
            exact bad alg take_name
          · rw [first_colon_is c at_c] at take_c fault
            have : a = alg := named_inj _ _ (take_c.symm.trans take_name)
            subst this
            rcases fault with ⟨wrong, _⟩ | ⟨_, ⟨b, mem, not_hex⟩, _⟩
            · exact wrong digits_ok.1
            · exact not_hex (digits_ok.2 b mem)
        · simp only [core.result.Result.Ok.injEq, Parsed.mk.injEq] at h
          obtain ⟨rfl, rfl⟩ := h
          obtain ⟨_, rfl⟩ := spelled_alg _ ds hspelled
          rw [result] at r_decoded
          exact r_decoded rfl
      | Err e =>
        simp only [WP.spec_ok]
        rw [result] at r_ok r_err
        refine ⟨fun k a => ?_, fun e' => ?_, fun k a ds h => by simp at h⟩
        · simp only [reduceCtorEq, false_iff, not_and]
          rintro _ ⟨ds, digits_of, spelled⟩
          obtain ⟨rfl, rfl⟩ := spelled_alg a ds spelled
          have := r_ok.2 digits_of
          simp at this
        · simp only [core.result.Result.Err.injEq, NamedRefusal]
          constructor
          · rintro rfl
            have fault := (r_err e).1 rfl
            exact Or.inr (Or.inr ⟨colon.val, alg, colon_at, take_name, fault⟩)
          · rintro (⟨no_58, _⟩ | ⟨c, at_c, bad, _⟩ | ⟨c, a, at_c, take_c, fault⟩)
            · exact absurd (colon_mem colon_at) no_58
            · rw [first_colon_is c at_c] at bad
              exact absurd take_name (bad alg)
            · rw [first_colon_is c at_c] at take_c fault
              have : a = alg := named_inj _ _ (take_c.symm.trans take_name)
              subst this
              exact core.result.Result.Err.inj ((r_err e').2 fault)

end DigestCore
