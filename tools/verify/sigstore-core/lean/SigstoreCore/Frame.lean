-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: `blob::head` of crates/sigstore-core/src/blob.rs says what the first bytes
-- of a signature blob of lookaside storage are (see `HeadIs` in Spec.lean): `begins_message` is
-- exactly the set of first bytes of an OpenPGP message, `head_loop` finds the first newline, and
-- `head` puts them together.
--
-- Why it is needed: the blob comes from a registry or a file nobody vouched for; the shell cuts it
-- at the place `head` says (the format name before the newline, the data after it), so this is
-- where a hostile blob could make a slice that is out of bounds or the wrong part.
--
-- Read before this file: Spec.lean, Base64Symbols.lean (`bytes_at`), and blob.rs.
--
-- Notation: `loop.spec_decr_nat` proves that a loop returns because a number goes down at each turn
-- and a fact (the invariant) is kept by each turn; `split` makes one case of each `if`; `step as
-- ⟨ x, hx ⟩` runs one Rust line and names its result `x` and what is known of it `hx`;
-- `scalar_tac` and `omega` decide linear arithmetic.
import SigstoreCore.Base64Symbols

open Aeneas Aeneas.Std Result velarx_sigstore_core

namespace SigstoreCore

/-- `begins_message` of any byte answers yes exactly for the first bytes of a signed message. -/
theorem begins_message_says (b : Std.U8) :
    blob.begins_message b ⦃ r => (r = true ↔ BeginsMessage b.val) ⦄ := by
  unfold blob.begins_message BeginsMessage
  split
  · simp only [WP.spec_ok]; scalar_tac
  split
  · simp only [WP.spec_ok]; scalar_tac
  split
  · simp only [WP.spec_ok]; scalar_tac
  split
  · simp only [WP.spec_ok]; scalar_tac
  split
  · simp only [WP.spec_ok]; scalar_tac
  split
  · simp only [WP.spec_ok]; scalar_tac
  split
  · simp only [WP.spec_ok]; scalar_tac
  split
  · simp only [WP.spec_ok]; scalar_tac
  split
  · simp only [WP.spec_ok]; scalar_tac
  split
  · simp only [WP.spec_ok]; scalar_tac
  · simp only [WP.spec_ok]; scalar_tac

/-- The loop of `head`, started at `start` inside the blob, returns the place of the first newline
from `start` on, or the end of the blob when there is none: nothing before it is a newline. -/
theorem head_loop_finds_the_newline (bytes : Slice Std.U8) (start : Std.Usize)
    (inside : start.val ≤ bytes.length) :
    blob.head_loop bytes start ⦃ r =>
      start.val ≤ r.val ∧ r.val ≤ bytes.length ∧
      (∀ j, start.val ≤ j → j < r.val → (Bytes bytes.val)[j]? ≠ some 10) ∧
      (r.val < bytes.length → (Bytes bytes.val)[r.val]? = some 10) ⦄ := by
  unfold blob.head_loop
  apply loop.spec_decr_nat (fun i => bytes.length - i.val)
    (fun i => start.val ≤ i.val ∧ i.val ≤ bytes.length ∧
      ∀ j, start.val ≤ j → j < i.val → (Bytes bytes.val)[j]? ≠ some 10)
  · intro i ⟨from_start, i_le, clean⟩
    unfold blob.head_loop.body
    simp only [Slice.len]
    split
    · rename_i below
      have below : i.val < bytes.length := by scalar_tac
      step as ⟨ c, hc ⟩
      split
      · -- not a newline: the loop goes on
        rename_i not_newline
        step as ⟨ i1, h1 ⟩
        refine ⟨by omega, by omega, fun j from_j before => ?_, by omega⟩
        by_cases here : j = i.val
        · subst here
          have ne : c.val ≠ 10 := by
            intro h
            have : c = 10#u8 := UScalar.eq_of_val_eq (by simpa using h)
            simp [this] at not_newline
          rw [bytes_at bytes i.val c below hc]
          simpa using ne
        · exact clean j from_j (by omega)
      · -- a newline: the loop ends
        rename_i newline
        have : c.val = 10 := by simpa using newline
        refine (WP.spec_ok _).mpr ⟨from_start, i_le, clean, fun _ => ?_⟩
        rw [bytes_at bytes i.val c below hc, this]
    · rename_i not_below
      have at_end : i.val = bytes.length := by scalar_tac
      refine (WP.spec_ok _).mpr ⟨from_start, i_le, clean, fun short => by omega⟩
  · exact ⟨le_refl _, inside, fun j h1 h2 => by omega⟩

/-- `head` of any blob returns the frame it has (see `HeadIs`). -/
theorem head_is_the_frame (bytes : Slice Std.U8) :
    blob.head bytes ⦃ r => HeadIs (Bytes bytes.val) r ⦄ := by
  unfold blob.head
  simp only [Slice.len]
  split
  · -- no byte
    rename_i empty
    have : bytes.val.length = 0 := by
      have := congrArg (·.val) empty
      simpa using this
    simp only [WP.spec_ok, HeadIs]
    exact List.eq_nil_of_length_eq_zero (by simpa [Bytes] using this)
  · rename_i nonempty
    have nonempty : 0 < bytes.length := by
      rcases Nat.eq_zero_or_pos bytes.length with z | p
      · exfalso; apply nonempty; apply UScalar.eq_of_val_eq; simp [Slice.length] at z ⊢; omega
      · exact p
    have BL : (Bytes bytes.val).length = bytes.length := by simp [Bytes, Slice.length]
    step as ⟨ first, hfirst ⟩
    have first_at := bytes_at bytes 0 first nonempty hfirst
    step with begins_message_says as ⟨ b, hb ⟩
    split
    · -- the first byte begins a message
      rename_i begins
      simp only [WP.spec_ok, HeadIs]
      exact ⟨first.val, first_at, hb.mp begins⟩
    · rename_i no_message
      have not_begins : ¬ BeginsMessage first.val := fun h => no_message (hb.mpr h)
      split
      · -- a NUL: the format name runs to the first newline
        rename_i is_nul
        have first_nul : first.val = 0 := by simp [is_nul]
        step with head_loop_finds_the_newline bytes 1#usize
          (by simp [Slice.length] at nonempty ⊢; omega)
          as ⟨ k, from_one, k_le, clean, found ⟩
        split
        · rename_i found_it
          have k_lt : k.val < bytes.length := by scalar_tac
          step as ⟨ k1, hk1 ⟩
          simp only [HeadIs]
          refine ⟨by rw [first_at, first_nul], by omega, by omega, ?_, fun j one_le before => ?_⟩
          · have := found (by scalar_tac)
            rw [show k1.val - 1 = k.val by omega]; exact this
          · exact clean j (by simpa using one_le) (by omega)
        · rename_i not_found
          have : k.val = bytes.length := by scalar_tac
          simp only [WP.spec_ok, HeadIs]
          refine ⟨by rw [first_at, first_nul], fun j one_le before =>
            clean j (by simpa using one_le) (by omega)⟩
      · -- any other byte
        rename_i not_nul
        have first_ne : first.val ≠ 0 := by
          intro h; exact not_nul (UScalar.eq_of_val_eq (by simpa using h))
        simp only [WP.spec_ok, HeadIs]
        exact ⟨first_at, first_ne, not_begins⟩

end SigstoreCore
