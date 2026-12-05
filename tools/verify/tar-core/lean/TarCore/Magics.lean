-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the claims about the magic bytes of a header:
-- `MagicsAreTheBytesAtTheirPlaces`, `PrefixFieldIsWhereTheMagicSays` and
-- `DevicesOnlyOfDeviceTypesWithAFullHeader` (Spec.lean).
--
-- The Rust compares bytes of the block one after the other and stops at the first that differs.
-- Each proof goes through the same chain: read the byte (it is inside the block, as the block has
-- 512 bytes and the places are below that), compare, and either go on or answer "no"; at the
-- end the answer is "yes" exactly when every byte was the one the magic wants.
--
-- Read before this file: the statements in Spec.lean.
--
-- Notation: as in Flags.lean; `block.val[k]?` is the byte `k` of the block if there is one.
import TarCore.Spec

open Aeneas Aeneas.Std Result velarx_tar_core

namespace TarCore

/-- Reading the byte `k` of a block (any `k` below 512) returns the byte the list of the block
has there. -/
theorem index_block (block : Array Std.U8 512#usize) (k : Std.Usize) (hk : k.val < 512) :
    block.index_usize k ⦃ b => block.val[k.val]? = some b ⦄ := by
  step as ⟨ b, hb ⟩
  have hl : block.val.length = 512 := by scalar_tac
  rw [List.getElem?_eq_getElem (by omega)]
  simp [hb]

/-- `is_posix` says yes exactly when the six bytes are `ustar` and NUL. -/
@[step]
theorem is_posix_is (block : Array Std.U8 512#usize) :
    is_posix block ⦃ r => (r = true ↔ PosixMagic block) ⦄ := by
  unfold is_posix PosixMagic
  step with index_block as ⟨ b0, h0 ⟩
  split
  · step with index_block as ⟨ b1, h1 ⟩
    split
    · step with index_block as ⟨ b2, h2 ⟩
      split
      · step with index_block as ⟨ b3, h3 ⟩
        split
        · step with index_block as ⟨ b4, h4 ⟩
          split
          · step with index_block as ⟨ b5, h5 ⟩
            simp_all
          · simp_all
        · simp_all
      · simp_all
    · simp_all
  · simp_all

/-- `is_gnu` says yes exactly when the eight bytes are `ustar`, two spaces and NUL. -/
@[step]
theorem is_gnu_is (block : Array Std.U8 512#usize) :
    is_gnu block ⦃ r => (r = true ↔ GnuMagic block) ⦄ := by
  unfold is_gnu GnuMagic
  step with index_block as ⟨ b0, h0 ⟩
  split
  · step with index_block as ⟨ b1, h1 ⟩
    split
    · step with index_block as ⟨ b2, h2 ⟩
      split
      · step with index_block as ⟨ b3, h3 ⟩
        split
        · step with index_block as ⟨ b4, h4 ⟩
          split
          · step with index_block as ⟨ b5, h5 ⟩
            split
            · step with index_block as ⟨ b6, h6 ⟩
              split
              · step with index_block as ⟨ b7, h7 ⟩
                simp_all
              · simp_all
            · simp_all
          · simp_all
        · simp_all
      · simp_all
    · simp_all
  · simp_all

/-- `is_star` says yes exactly when the four bytes are `tar` and NUL. -/
@[step]
theorem is_star_is (block : Array Std.U8 512#usize) :
    is_star block ⦃ r => (r = true ↔ StarMagic block) ⦄ := by
  unfold is_star StarMagic
  step with index_block as ⟨ b0, h0 ⟩
  split
  · step with index_block as ⟨ b1, h1 ⟩
    split
    · step with index_block as ⟨ b2, h2 ⟩
      split
      · step with index_block as ⟨ b3, h3 ⟩
        simp_all
      · simp_all
    · simp_all
  · simp_all

/-- `is_v7` says yes exactly when neither magic is there. -/
@[step]
theorem is_v7_is (block : Array Std.U8 512#usize) :
    is_v7 block ⦃ r => (r = true ↔ ¬ PosixMagic block ∧ ¬ GnuMagic block) ⦄ := by
  unfold is_v7
  step as ⟨ p, hp ⟩
  split
  · simp_all
  · step as ⟨ g, hg ⟩
    cases g <;> simp_all

/-- The magics are the bytes at their places (the lemmas before). -/
theorem magics_are_the_bytes_at_their_places : MagicsAreTheBytesAtTheirPlaces :=
  fun block => ⟨is_posix_is block, is_v7_is block⟩

/-- The prefix field: empty without the POSIX magic, 345 to 476 with the star magic, else 345 to 500. -/
theorem prefix_field_is_where_the_magic_says : PrefixFieldIsWhereTheMagicSays := by
  intro block
  unfold prefix_field
  step as ⟨ p, hp ⟩
  split
  · step as ⟨ s, hs ⟩
    split <;> simp_all
  · simp_all

/-- A device has numbers only in a header that is not V7. -/
theorem devices_only_of_device_types_with_a_full_header : DevicesOnlyOfDeviceTypesWithAFullHeader := by
  intro kind block
  unfold has_devices
  cases kind <;> simp
  all_goals
    step as ⟨ v, hv ⟩
    cases v <;> simp_all
    tauto

end TarCore
