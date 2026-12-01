-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `same_at` does: it says whether `n` bytes of one message, from a place,
-- are the `n` bytes of another, from another place; and that it never reads outside the messages.
--
-- Why it is needed: `answers` takes the answer of an upstream server for the answer to a query when
-- the question of the query is, byte for byte, in the answer; `zone_answer` compares names the same
-- way.  This is the one place where two lists of bytes are compared.
--
-- Read before this file: Spec.lean (`Bytes`), Words.lean, and `same_at` in lib.rs.
--
-- Notation: `l.take n` and `l.drop n` are the first `n` elements of a list and the others;
-- `loop.spec_decr_nat` proves what a loop does by an invariant that each turn keeps and a number
-- that goes down.
import DnsCore.Words

open Aeneas Aeneas.Std Result velarx_dns_core

namespace DnsCore

/-- The bytes `n` from the place `k` of a list: the `n` bytes that follow the first `k`. -/
def Part (bytes : List Nat) (k n : Nat) : List Nat :=
  (bytes.drop k).take n

/-- In plain words: the bytes `i + 1` from the place `k` are the bytes `i` from it and the byte
`k + i`. -/
theorem part_snoc (bytes : List Nat) (k i v : Nat) (is_v : bytes[k + i]? = some v) :
    Part bytes k (i + 1) = Part bytes k i ++ [v] := by
  simp [Part, List.take_add_one, List.getElem?_drop, is_v]

/-- In plain words: if `n` bytes are the same, so are the first `i` of them. -/
theorem part_of_a_part (bytes bytes' : List Nat) (k k' i n : Nat) (short : i ≤ n)
    (same : Part bytes k n = Part bytes' k' n) : Part bytes k i = Part bytes' k' i := by
  have := congrArg (List.take i) same
  simpa [Part, List.take_take, Nat.min_eq_left short] using this

/-- The loop of `same_at` says whether the bytes of both messages are the same, one after the
other, from the byte `i` on: it gives `true` exactly when the `n` bytes of one message from its place
`from` are the `n` bytes of the other from its place `to`, given that those are inside both. -/
theorem same_at_loop_compares (a b : Slice Std.U8) («from» «to» n : Std.Usize)
    (a_room : «from».val + n.val ≤ a.length) (b_room : «to».val + n.val ≤ b.length) :
    same_at_loop a «from» b «to» n true 0#usize ⦃ r =>
      (r = true ↔ Part (Bytes a.val) «from».val n.val = Part (Bytes b.val) «to».val n.val) ⦄ := by
  unfold same_at_loop
  apply loop.spec_decr_nat (fun q => if q.1 = true then n.val + 1 - q.2.val else 0)
    (fun q => (q.1 = true → q.2.val ≤ n.val ∧
        Part (Bytes a.val) «from».val q.2.val = Part (Bytes b.val) «to».val q.2.val) ∧
      (q.1 = false → Part (Bytes a.val) «from».val n.val ≠ Part (Bytes b.val) «to».val n.val))
  · rintro ⟨same1, i⟩ ⟨kept, differs⟩
    simp only at kept differs ⊢
    unfold same_at_loop.body
    split
    · rename_i same_so_far
      subst same_so_far
      obtain ⟨i_le, equal_so_far⟩ := kept rfl
      split
      · rename_i below
        step as ⟨ j, j_post ⟩
        step as ⟨ x, x_post ⟩
        step as ⟨ k, k_post ⟩
        step as ⟨ y, y_post ⟩
        have x_is : (Bytes a.val)[«from».val + i.val]? = some x.val := by
          simp [Bytes, x_post, j_post,
            List.getElem?_eq_getElem (by scalar_tac : «from».val + i.val < a.val.length)]
        have y_is : (Bytes b.val)[«to».val + i.val]? = some y.val := by
          simp [Bytes, y_post, k_post,
            List.getElem?_eq_getElem (by scalar_tac : «to».val + i.val < b.val.length)]
        split
        · rename_i same_byte
          step as ⟨ i1, i1_post ⟩
          have x_eq_y : x.val = y.val := by simpa using congrArg UScalar.val same_byte
          refine ⟨fun _ => ⟨by scalar_tac, ?_⟩, fun h => by simp at h, by simp; scalar_tac⟩
          · rw [i1_post, part_snoc _ _ _ _ x_is, part_snoc _ _ _ _ y_is, equal_so_far, x_eq_y]
        · rename_i different_byte
          simp only [WP.spec_ok]
          have x_ne_y : x.val ≠ y.val := fun h => different_byte (UScalar.eq_of_val_eq h)
          refine ⟨fun h => by simp at h, fun _ same => ?_, by simp; scalar_tac⟩
          have := part_of_a_part _ _ _ _ (i.val + 1) n.val (by scalar_tac) same
          rw [part_snoc _ _ _ _ x_is, part_snoc _ _ _ _ y_is, equal_so_far] at this
          exact x_ne_y (by simpa using this)
      · rename_i not_below
        simp only [WP.spec_ok]
        have : i.val = n.val := by scalar_tac
        rw [this] at equal_so_far
        simp [equal_so_far]
    · rename_i not_same
      simp only [Bool.not_eq_true] at not_same
      subst not_same
      simp only [WP.spec_ok]
      simp [differs rfl]
  · refine ⟨fun _ => ⟨by simp, by simp [Part]⟩, fun h => by simp at h⟩

/-- **`same_at` compares the bytes.**  It returns, for any messages and any places, and gives `true`
exactly when the `n` bytes of the first from its place `from` and the `n` bytes of the second from
its place `to` are both there and are the same. -/
theorem same_at_compares (a b : Slice Std.U8) («from» «to» n : Std.Usize) :
    same_at a «from» b «to» n ⦃ r =>
      (r = true ↔ «from».val + n.val ≤ a.length ∧ «to».val + n.val ≤ b.length ∧
        Part (Bytes a.val) «from».val n.val = Part (Bytes b.val) «to».val n.val) ⦄ := by
  unfold same_at
  dsimp only
  split
  · rename_i too_long
    simp only [WP.spec_ok]
    simp only [Bool.false_eq_true, false_iff, not_and]
    intro h
    scalar_tac
  · rename_i not_too_long
    step as ⟨ i2, i2_post ⟩
    split
    · rename_i past
      simp only [WP.spec_ok]
      simp only [Bool.false_eq_true, false_iff, not_and]
      intro h
      scalar_tac
    · rename_i not_past
      split
      · rename_i too_long'
        simp only [WP.spec_ok]
        simp only [Bool.false_eq_true, false_iff, not_and]
        intro h h'
        scalar_tac
      · rename_i not_too_long'
        step as ⟨ i5, i5_post ⟩
        split
        · rename_i past'
          simp only [WP.spec_ok]
          simp only [Bool.false_eq_true, false_iff, not_and]
          intro h h'
          scalar_tac
        · rename_i not_past'
          have a_room : «from».val + n.val ≤ a.length := by scalar_tac
          have b_room : «to».val + n.val ≤ b.length := by scalar_tac
          step with same_at_loop_compares a b «from» «to» n a_room b_room as ⟨ r, post ⟩
          simp only [post, a_room, b_room, true_and]

end DnsCore
