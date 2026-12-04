-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `old_length`, `piece_length` and `old` answer, exactly: the length of
-- each form of RFC 4880 4.2 (`OldLengthAt`, `PieceLengthAt` of Spec.lean) and, for an old format
-- packet, its tag and its body; and how the pieces of a new format packet are chained
-- (`piece_chain_snoc`).
--
-- Why it is needed: the claims that say only that the bodies are in order and inside are met by a
-- reader that takes any length for any form: a mutant of the two-octet length that adds 191
-- instead of 192 keeps them all.  These say what each length IS, in every form, and that a refusal is exactly a cut.
--
-- Read before this file: BigEndian.lean and the definitions of Spec.lean.
--
-- Notation: as in BigEndian.lean; `split` makes one case of each `if` or `match` of the Rust
-- function, `step with T as ⟨ x, hx ⟩` runs one line of it with the theorem `T`.
import SigparseCore.BigEndian
import SigparseCore.Spans
open Aeneas Aeneas.Std Result velarx_sigparse_core
namespace SigparseCore

/-- The two low bits of a byte are its rest modulo 4. -/
theorem low_two_bits (b : Std.U8) : (b &&& 3#u8).val = b.val % 4 := by
  rw [UScalar.val_and, show (3#u8).val = 2 ^ 2 - 1 from rfl, Nat.and_two_pow_sub_one_eq_mod]

/-- `old_length` reads the length as RFC 4880 says: it returns, its answer is the length and where
the body begins when `OldLengthAt` finds them, and a refusal exactly when it does not. -/
theorem old_length_exact (data : Slice Std.U8) (at_ : Std.Usize) (first : Std.U8)
    (inside : at_.val ≤ data.val.length) :
    packet.old_length data at_ first ⦃ r =>
      (∀ len begin_, r = core.result.Result.Ok (len, begin_) →
        OldLengthAt data.val at_.val first = some (len.val, begin_.val)) ∧
      (∀ e, r = core.result.Result.Err e → OldLengthAt data.val at_.val first = none) ⦄ := by
  unfold packet.old_length
  have := data.property
  step as ⟨ kind, hkind ⟩
  have hk : kind.val = first.val % 4 := by rw [hkind, low_two_bits]
  split
  · have hfirst : first.val % 4 = 0 := by rw [← hk]; rfl
    step with be_reads as ⟨ r, ok_case, err_case ⟩
    cases r with
    | Ok val =>
      obtain ⟨fits, value⟩ := ok_case val rfl
      simp only [core.result.Result.Insts.CoreOpsTry.branch, Std.bind_ok]
      step as ⟨ begin_, hbegin ⟩
      simp only [Prod.mk.injEq, core.result.Result.Ok.injEq, reduceCtorEq, false_implies,
        implies_true, and_true]
      rintro len b ⟨rfl, rfl⟩
      simp only [OldLengthAt, hfirst]
      rw [ite_eq_left_of_eq_true _ _ (eq_true fits), value, hbegin]
    | Err e =>
      have := err_case e rfl
      simp [core.result.Result.Insts.CoreOpsTry.branch,
        core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual]
      simp only [OldLengthAt, hfirst]
      rw [ite_eq_right_of_eq_false _ _
        (eq_false (show ¬ at_.val + 1 ≤ data.val.length by omega))]
  · have hfirst : first.val % 4 = 1 := by rw [← hk]; rfl
    step with be_reads as ⟨ r, ok_case, err_case ⟩
    cases r with
    | Ok val =>
      obtain ⟨fits, value⟩ := ok_case val rfl
      simp only [core.result.Result.Insts.CoreOpsTry.branch, Std.bind_ok]
      step as ⟨ begin_, hbegin ⟩
      simp only [Prod.mk.injEq, core.result.Result.Ok.injEq, reduceCtorEq, false_implies,
        implies_true, and_true]
      rintro len b ⟨rfl, rfl⟩
      simp only [OldLengthAt, hfirst]
      rw [ite_eq_left_of_eq_true _ _ (eq_true fits), value, hbegin]
    | Err e =>
      have := err_case e rfl
      simp [core.result.Result.Insts.CoreOpsTry.branch,
        core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual]
      simp only [OldLengthAt, hfirst]
      rw [ite_eq_right_of_eq_false _ _
        (eq_false (show ¬ at_.val + 2 ≤ data.val.length by omega))]
  · have hfirst : first.val % 4 = 2 := by rw [← hk]; rfl
    step with be_reads as ⟨ r, ok_case, err_case ⟩
    cases r with
    | Ok val =>
      obtain ⟨fits, value⟩ := ok_case val rfl
      simp only [core.result.Result.Insts.CoreOpsTry.branch, Std.bind_ok]
      step as ⟨ begin_, hbegin ⟩
      simp only [Prod.mk.injEq, core.result.Result.Ok.injEq, reduceCtorEq, false_implies,
        implies_true, and_true]
      rintro len b ⟨rfl, rfl⟩
      simp only [OldLengthAt, hfirst]
      rw [ite_eq_left_of_eq_true _ _ (eq_true fits), value, hbegin]
    | Err e =>
      have := err_case e rfl
      simp [core.result.Result.Insts.CoreOpsTry.branch,
        core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual]
      simp only [OldLengthAt, hfirst]
      rw [ite_eq_right_of_eq_false _ _
        (eq_false (show ¬ at_.val + 4 ≤ data.val.length by omega))]
  · rename_i n0 n1 n2
    have hfirst : first.val % 4 = 3 := by
      have h0 : kind.val ≠ 0 := fun h => n0 (UScalar.eq_of_val_eq h)
      have h1 : kind.val ≠ 1 := fun h => n1 (UScalar.eq_of_val_eq h)
      have h2 : kind.val ≠ 2 := fun h => n2 (UScalar.eq_of_val_eq h)
      omega
    step as ⟨ room, hroom ⟩
    simp only [Prod.mk.injEq, core.result.Result.Ok.injEq, reduceCtorEq,
      false_implies, implies_true, and_true]
    rintro len b ⟨rfl, rfl⟩
    simp only [OldLengthAt, hfirst]
    simp [Slice.len] at hroom ⊢
    omega

/-- Reading one byte as a number is the byte. -/
theorem big_endian_one_byte (bytes : List Std.U8) (p : Nat) (inside : p < bytes.length) :
    BigEndian bytes p 1 = bytes[p].val := by
  rw [big_endian_one_more bytes p 0 (by omega), big_endian_none]
  simp

/-- A power of two, `1 << k` for a `k` of at most 31, is computed: it is `2 ^ k`. -/
theorem one_shifted_is_a_power (k : Std.U8) (few : k.val < 32) :
    1#usize <<< k ⦃ r => r.val = 2 ^ k.val ⦄ := by
  have room : 2 ^ 32 ≤ Usize.size := by scalar_tac
  step as ⟨ shifted, hshifted ⟩
  · cases System.Platform.numBits_eq <;> simp [*]
    omega
  rw [hshifted, Nat.shiftLeft_eq, one_mul, Nat.mod_eq_of_lt]
  calc 2 ^ k.val < 2 ^ 32 := Nat.pow_lt_pow_right (by omega) (by omega)
    _ ≤ Usize.size := room

/-- `piece_length` reads the length as RFC 4880 says: it returns, its answer is the length, where
the piece begins and whether it is partial when `PieceLengthAt` finds them, and a refusal exactly
when it does not. -/
theorem piece_length_exact (data : Slice Std.U8) (at_ : Std.Usize) (tag : Std.U8)
    (inside : at_.val < data.val.length) :
    packet.piece_length data at_ tag ⦃ r =>
      (∀ len begin_ is_partial, r = core.result.Result.Ok (len, begin_, is_partial) →
        PieceLengthAt data.val at_.val tag.val = some (len.val, begin_.val, is_partial)) ∧
      (∀ e, r = core.result.Result.Err e → PieceLengthAt data.val at_.val tag.val = none) ⦄ := by
  unfold packet.piece_length
  have := data.property
  step as ⟨ o1, ho1 ⟩
  have is_o1 : data.val[at_.val]? = some o1 := by simp [ho1]
  split
  · -- one octet
    rename_i short
    step with widen_a_byte as ⟨ len, hlen ⟩
    step as ⟨ begin_, hbegin ⟩
    simp only [Prod.mk.injEq, core.result.Result.Ok.injEq, reduceCtorEq, false_implies,
      implies_true, and_true]
    rintro len' begin' is_partial ⟨rfl, rfl, rfl⟩
    have short : o1.val < 192 := by scalar_tac
    simp only [PieceLengthAt, is_o1, short, ↓reduceIte]
    rw [hlen, hbegin]
  split
  · -- two octets
    rename_i medium
    have medium : o1.val < 224 := by scalar_tac
    have not_short : ¬ o1.val < 192 := by scalar_tac
    step as ⟨ next, hnext ⟩
    step with be_reads as ⟨ r, ok_case, err_case ⟩
    cases r with
    | Ok val =>
      obtain ⟨fits, value⟩ := ok_case val rfl
      have second : data.val[at_.val + 1]? = some data.val[at_.val + 1] :=
        List.getElem?_eq_getElem (by omega)
      have small : val.val = data.val[at_.val + 1].val := by
        rw [value, hnext, big_endian_one_byte _ _ (by omega)]
      have small' : val.val < 256 := by rw [small]; scalar_tac
      simp only [core.result.Result.Insts.CoreOpsTry.branch, Std.bind_ok]
      step with widen_a_byte as ⟨ wide, hwide ⟩
      step as ⟨ above, habove ⟩
      step with shift_left_a_byte as ⟨ shifted, hshifted ⟩
      step as ⟨ sum, hsum ⟩
      step as ⟨ len, hlen ⟩
      step as ⟨ begin_, hbegin ⟩
      simp only [Prod.mk.injEq, core.result.Result.Ok.injEq, reduceCtorEq, false_implies,
        implies_true, and_true]
      rintro len' begin' is_partial ⟨rfl, rfl, rfl⟩
      simp only [PieceLengthAt, is_o1, not_short, medium, second, ↓reduceIte, Option.map_some]
      rw [hlen, hsum, hshifted, habove, hwide, small, hbegin]
    | Err e =>
      have := err_case e rfl
      have second : data.val[at_.val + 1]? = none := by
        rw [hnext] at this
        exact List.getElem?_eq_none (by omega)
      simp [core.result.Result.Insts.CoreOpsTry.branch,
        core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual]
      simp only [PieceLengthAt, is_o1, not_short, medium, second, ↓reduceIte, Option.map_none]
  rename_i not_short not_medium
  have not_short : ¬ o1.val < 192 := by scalar_tac
  have not_medium : ¬ o1.val < 224 := by scalar_tac
  split
  · -- five octets
    rename_i five
    have five : o1.val = 255 := by scalar_tac
    step as ⟨ next, hnext ⟩
    step with be_reads as ⟨ r, ok_case, err_case ⟩
    cases r with
    | Ok val =>
      obtain ⟨fits, value⟩ := ok_case val rfl
      simp only [core.result.Result.Insts.CoreOpsTry.branch, Std.bind_ok]
      step as ⟨ begin_, hbegin ⟩
      simp only [Prod.mk.injEq, core.result.Result.Ok.injEq, reduceCtorEq, false_implies,
        implies_true, and_true]
      rintro len' begin' is_partial ⟨rfl, rfl, rfl⟩
      have fits' : at_.val + 5 ≤ data.val.length := by omega
      simp [PieceLengthAt, is_o1, five, fits']
      rw [value, hnext, hbegin]
      exact ⟨rfl, rfl⟩
    | Err e =>
      have := err_case e rfl
      simp [core.result.Result.Insts.CoreOpsTry.branch,
        core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual]
      have not_fits : ¬ at_.val + 5 ≤ data.val.length := by omega
      simp [PieceLengthAt, is_o1, five, not_fits]
  · -- a partial length, which a compressed packet and a literal packet may have
    rename_i not_five
    have not_five : o1.val ≠ 255 := by scalar_tac
    have tag_compressed : packet.TAG_COMPRESSED.val = 8 := by unfold packet.TAG_COMPRESSED; rfl
    have tag_literal : packet.TAG_LITERAL.val = 11 := by unfold packet.TAG_LITERAL; rfl
    split
    · rename_i is_compressed
      have tag8 : tag.val = 8 := by rw [← tag_compressed]; exact congrArg UScalar.val is_compressed
      step as ⟨ k, hk ⟩
      have k_is : k.val = o1.val % 32 := by rw [hk, low_five_bits]
      step with one_shifted_is_a_power as ⟨ len, hlen ⟩
      step as ⟨ begin_, hbegin ⟩
      simp only [Prod.mk.injEq, core.result.Result.Ok.injEq, reduceCtorEq, false_implies,
        implies_true, and_true]
      rintro len' begin' is_partial ⟨rfl, rfl, rfl⟩
      simp [PieceLengthAt, is_o1, tag8, not_five, not_short, not_medium]
      rw [hlen, hbegin, k_is]
      exact ⟨rfl, rfl⟩
    split
    · rename_i is_literal
      have tag11 : tag.val = 11 := by rw [← tag_literal]; exact congrArg UScalar.val is_literal
      step as ⟨ k, hk ⟩
      have k_is : k.val = o1.val % 32 := by rw [hk, low_five_bits]
      step with one_shifted_is_a_power as ⟨ len, hlen ⟩
      step as ⟨ begin_, hbegin ⟩
      simp only [Prod.mk.injEq, core.result.Result.Ok.injEq, reduceCtorEq, false_implies,
        implies_true, and_true]
      rintro len' begin' is_partial ⟨rfl, rfl, rfl⟩
      simp [PieceLengthAt, is_o1, tag11, not_five, not_short, not_medium]
      rw [hlen, hbegin, k_is]
      exact ⟨rfl, rfl⟩
    · rename_i not_compressed not_literal
      simp only [WP.spec_ok, reduceCtorEq, false_implies, implies_true, true_and]
      intro e _
      have t8 : tag.val ≠ 8 := fun h => not_compressed (UScalar.eq_of_val_eq (by rw [h, tag_compressed]))
      have t11 : tag.val ≠ 11 := fun h => not_literal (UScalar.eq_of_val_eq (by rw [h, tag_literal]))
      simp [PieceLengthAt, is_o1, t8, t11, not_five, not_short, not_medium]

/-- The four bits after the two top ones of a byte are the byte divided by 4, modulo 16. -/
theorem old_tag_bits (b : Std.U8) :
    ∀ i1 : Std.U8, i1.val = b.val >>> 2 → ((i1 &&& 15#u8).val = b.val / 4 % 16) := by
  intro i1 h
  rw [UScalar.val_and, show (15#u8).val = 2 ^ 4 - 1 from rfl, Nat.and_two_pow_sub_one_eq_mod, h,
    Nat.shiftRight_eq_div_pow]

/-- `old` reads the packet of an old format header as RFC 4880 says: the tag is the four bits after
the two top ones, the body is where `OldLengthAt` puts it, and it is the only piece. -/
theorem old_exact (data : Slice Std.U8) (start : Std.Usize) (first : Std.U8)
    (inside : start.val < data.val.length) :
    packet.old data start first ⦃ r =>
      ∀ pk next, r = core.result.Result.Ok (pk, next) →
        ∃ len begin_, OldLengthAt data.val (start.val + 1) first = some (len, begin_) ∧
          begin_ + len ≤ data.val.length ∧
          PacketParts pk = (first.val / 4 % 16, [(begin_, len)]) ∧ next.val = begin_ + len ⦄ := by
  unfold packet.old
  have := data.property
  step as ⟨ at_, hat ⟩
  step with old_length_exact as ⟨ r, ok_case, err_case ⟩
  cases r with
  | Ok found =>
    obtain ⟨len, begin_⟩ := found
    simp only [core.result.Result.Insts.CoreOpsTry.branch, Std.bind_ok]
    have lengths := ok_case len begin_ rfl
    rw [hat] at lengths
    step with take_gives_the_span as ⟨ r, taken, refused ⟩
    cases r with
    | Ok piece =>
      obtain ⟨off_is, len_is, fits⟩ := taken piece rfl
      step as ⟨ shifted, hshifted ⟩
      step as ⟨ tag, htag ⟩
      step with span_end_is_the_sum as ⟨ stop, hstop ⟩
      simp only [Prod.mk.injEq, core.result.Result.Ok.injEq]
      rintro pk next ⟨rfl, rfl⟩
      have off_val := congrArg UScalar.val off_is
      have len_val := congrArg UScalar.val len_is
      refine ⟨len.val, begin_.val, lengths, by omega, ?_, by omega⟩
      have tag_is : tag.val = first.val / 4 % 16 := by
        rw [htag]; exact old_tag_bits first shifted hshifted
      simp [PacketParts, alloc.vec.Vec.new, tag_is, off_val, len_val]
    | Err e =>
      simp [core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual]
  | Err e =>
    simp [core.result.Result.Insts.CoreOpsTry.branch,
      core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual]

/-- One more piece at the end of the pieces read: the chain of the pieces, all partial, up to `q`,
and the piece read at `q`, make the chain with it. -/
theorem piece_chain_snoc (bytes : List Std.U8) (tag : Nat) (pieces : List (Nat × Nat)) :
    ∀ (p q len begin_ : Nat) (last : Bool), PieceChain bytes tag p pieces q true →
      PieceLengthAt bytes q tag = some (len, begin_, last) → begin_ + len ≤ bytes.length →
      PieceChain bytes tag p (pieces ++ [(begin_, len)]) (begin_ + len) last := by
  induction pieces with
  | nil => intro p q len begin_ last chain; exact absurd chain (by simp [PieceChain])
  | cons piece rest ih =>
    intro p q len begin_ last chain next inside
    cases rest with
    | nil =>
      obtain ⟨len0, begin0, found, piece_is, inside0, q_is⟩ := chain
      subst q_is
      exact ⟨len0, begin0, found, piece_is, inside0, len, begin_, next, rfl, inside, rfl⟩
    | cons more rest' =>
      obtain ⟨len0, begin0, found, piece_is, inside0, chain'⟩ := chain
      exact ⟨len0, begin0, found, piece_is, inside0, ih _ _ _ _ _ chain' next inside⟩

end SigparseCore
