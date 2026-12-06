-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof about `dir_block`, the block of directory entries
-- (`DirBlockIsTheLongestRunThatFits`, Spec.lean).
--
-- Why it is needed: a block of entries holds the headers of its entries and then their names,
-- and must not be longer than a block of the image; the entries come from a layer nobody vouched
-- for.  `dir_block` walks the lengths of the names with a loop.  The proof says what is true after
-- `i` entries (the invariant `Inv`): `used` is the bytes of the entries from `from` to `i`, at most
-- a block, all names at most 255 bytes; and if the loop is `done`, the entry `i` is what stopped it
-- (a name too long, or one that would make the block longer than a block).  A turn keeps this and
-- brings the end nearer (the measure), so the loop ends, and what it ends with is `LoopPost`.
--
-- Read before this file: the statements in Spec.lean (`entryBytes`) and Sums.lean.
--
-- Notation: as in Sums.lean; `loop.spec_decr_nat` is Aeneas's rule for a loop: an invariant, kept
-- by the body, and a number that goes down on each turn (so the loop ends); `l.drop i` is the
-- list `l` without its first `i` elements, `l.take i` its first `i`; `l[i]!` is the element `i`.
import ErofsCore.Sums

open Aeneas Aeneas.Std Result velarx_erofs_core

namespace ErofsCore

/-- One more entry after the ones counted: its 12 bytes and its name. -/
theorem entry_bytes_snoc (l : List Std.Usize) (x : Std.Usize) :
    entryBytes (l ++ [x]) = entryBytes l + 12 + x.val := by
  simp [entryBytes, List.sum_append]
  omega

/-- The entries from `from` up to and including `i` are those up to `i` and the entry `i`. -/
theorem take_drop_succ (l : List Std.Usize) (f i : Nat) (hf : f ≤ i) (hi : i < l.length) :
    (l.drop f).take (i + 1 - f) = (l.drop f).take (i - f) ++ [l[i]'hi] := by
  have : i + 1 - f = (i - f) + 1 := by omega
  rw [this, List.take_add_one]
  have h2 : (l.drop f)[i - f]? = some (l[i]'hi) := by
    rw [List.getElem?_drop]
    have : f + (i - f) = i := by omega
    rw [this, List.getElem?_eq_getElem hi]
  rw [h2]; rfl

/-- The element `i` of a list as `l[i]!` is the one `l[i]` when `i` is in the list. -/
theorem getElem_bang (l : List Std.Usize) (i : Nat) (hi : i < l.length) : l[i]! = l[i]'hi := by
  simp [getElem!_pos, hi]

/-- The largest `usize` is at least 2^32 - 1. -/
theorem usize_max_big : 4294967295 ≤ Std.Usize.max := by
  rcases usize_max_cases with h | h <;> rw [h] <;> norm_num

/-- What is true of the state of the loop of `dir_block` at the top of a turn: `used` bytes for the
entries from `f` to `i`, all of them of at most 255 bytes and in a block; and if the loop has
`done`, the entry `i` is what ended it: too long (then `bad`) or one that does not fit. -/
def Inv (lens : Slice Std.Usize) (f : Nat) (s : Std.Usize × Std.Usize × Bool × Bool) : Prop :=
  f ≤ s.2.1.val ∧ s.2.1.val ≤ lens.length ∧
  s.1.val = entryBytes ((lens.val.drop f).take (s.2.1.val - f)) ∧ s.1.val ≤ 4096 ∧
  (∀ j, f ≤ j → j < s.2.1.val → lens.val[j]!.val ≤ 255) ∧
  (s.2.2.1 = true → s.2.1.val < lens.length ∧
    (s.2.2.2 = true → 255 < lens.val[s.2.1.val]!.val) ∧
    (s.2.2.2 = false → lens.val[s.2.1.val]!.val ≤ 255 ∧
      4096 < s.1.val + 12 + lens.val[s.2.1.val]!.val)) ∧
  (s.2.2.2 = true → s.2.2.1 = true)

/-- What the loop of `dir_block` ends with. -/
def LoopPost (lens : Slice Std.Usize) (f : Nat) (r : Std.Usize × Std.Usize × Bool) : Prop :=
  f ≤ r.2.1.val ∧ r.2.1.val ≤ lens.length ∧
  r.1.val = entryBytes ((lens.val.drop f).take (r.2.1.val - f)) ∧ r.1.val ≤ 4096 ∧
  (∀ j, f ≤ j → j < r.2.1.val → lens.val[j]!.val ≤ 255) ∧
  (r.2.1.val < lens.length → (r.2.2 = true → 255 < lens.val[r.2.1.val]!.val) ∧
    (r.2.2 = false → lens.val[r.2.1.val]!.val ≤ 255 ∧
      4096 < r.1.val + 12 + lens.val[r.2.1.val]!.val)) ∧
  (r.2.2 = true → r.2.1.val < lens.length)

/-- One turn of the loop of `dir_block` keeps the invariant `Inv` and brings it nearer to its end (the measure goes down), or ends with what `LoopPost` says. -/
theorem body_keeps_inv (lens : Slice Std.Usize) (f : Nat) (s : Std.Usize × Std.Usize × Bool × Bool)
    (hinv : Inv lens f s) :
    dir_block_loop.body lens s.1 s.2.1 s.2.2.1 s.2.2.2 ⦃ r =>
      match r with
      | .cont s' => Inv lens f s' ∧
          2 * (lens.length - s'.2.1.val) + (if s'.2.2.1 then 0 else 1) <
          2 * (lens.length - s.2.1.val) + (if s.2.2.1 then 0 else 1)
      | .done r => LoopPost lens f r ⦄ := by
  obtain ⟨used, i, d, b⟩ := s
  obtain ⟨hf, hle, hused, hbound, hnames, hdone, hbad⟩ := hinv
  simp only at *
  have hD : DIRENT_SIZE.val = 12 := by unfold DIRENT_SIZE; rfl
  have hN : MAX_NAME.val = 255 := by unfold MAX_NAME; rfl
  have hB := blocks_const
  have hmx := usize_max_big
  simp only [dir_block_loop.body, Slice.len]
  split
  · rename_i inside
    have hilt : i.val < lens.length := by scalar_tac
    split
    · -- the entry that ended the loop is the one it stops at
      rename_i isdone
      simp only [Std.WP.spec_ok]
      have hd : d = true := by simpa using isdone
      obtain ⟨-, hbadlen, hgood⟩ := hdone hd
      exact ⟨hf, hle, hused, hbound, hnames, fun _ => ⟨hbadlen, hgood⟩, fun h => hilt⟩
    · rename_i notdone
      have hd : d = false := by simpa using notdone
      have hb' : b = false := by
        cases b
        · rfl
        · exact absurd (hbad rfl) (by simp [hd])
      step as ⟨ x, hx ⟩
      have hxv : x.val = lens.val[i.val]!.val := by rw [hx, getElem_bang _ _ hilt]
      split
      · -- a name longer than 255 bytes: the loop stops there
        rename_i long
        simp only [Std.WP.spec_ok]
        have : 255 < x.val := by scalar_tac
        simp only [Inv]
        refine ⟨⟨hf, hle, hused, hbound, hnames, fun _ => ⟨hilt, fun _ => by omega, fun h => by simp at h⟩, fun _ => trivial⟩, ?_⟩
        simp [hd]
      · rename_i short
        have hx255 : x.val ≤ 255 := by scalar_tac
        step as ⟨ i3, hi3 ⟩
        step as ⟨ i4, hi4 ⟩
        split
        · -- the next entry does not fit: the block ends
          rename_i over
          simp only [Std.WP.spec_ok]
          have : 4096 < used.val + 12 + x.val := by scalar_tac
          simp only [Inv]
          refine ⟨⟨hf, hle, hused, hbound, hnames, fun _ => ⟨hilt, fun h => by simp [hb'] at h, fun _ => ⟨by omega, by omega⟩⟩, fun h => by simp [hb'] at h⟩, ?_⟩
          simp [hd]
        · -- it fits: the block takes it
          rename_i fits
          step as ⟨ i5, hi5 ⟩
          step as ⟨ used1, hused1 ⟩
          step as ⟨ i6, hi6 ⟩
          have hfit : used.val + 12 + x.val ≤ 4096 := by scalar_tac
          have hsnoc := take_drop_succ lens.val f i.val hf hilt
          simp only [Inv]
          refine ⟨⟨by omega, by omega, ?_, by omega, ?_, fun h => by simp [hd] at h, fun h => by simp [hb'] at h⟩, ?_⟩
          · have h2 : (lens.val[i.val]!).val = (lens.val[i.val]'hilt).val := by
              rw [getElem_bang _ _ hilt]
            rw [hi6, hsnoc, entry_bytes_snoc, ← hused]
            omega
          · intro j hj1 hj2
            by_cases hj : j < i.val
            · exact hnames j hj1 hj
            · have : j = i.val := by omega
              subst this; omega
          · simp [hd]; scalar_tac
  · rename_i outside
    simp only [Std.WP.spec_ok]
    have : i.val = lens.length := by scalar_tac
    simp only [LoopPost]
    refine ⟨hf, hle, hused, hbound, hnames, fun h => by omega, fun h => ?_⟩
    have := (hdone (hbad h)).1
    omega
@[step]
theorem dir_block_loop_spec (lens : Slice Std.Usize) (f : Std.Usize) (hf : f.val ≤ lens.length) :
    dir_block_loop lens 0#usize f false false ⦃ r => LoopPost lens f.val r ⦄ := by
  unfold dir_block_loop
  apply loop.spec_decr_nat
    (fun s => 2 * (lens.length - s.2.1.val) + (if s.2.2.1 then 0 else 1)) (Inv lens f.val)
  · intro ⟨used, i, d, b⟩ hs
    dsimp only
    refine Std.WP.spec_mono (body_keeps_inv lens f.val (used, i, d, b) hs) ?_
    intro r hr
    cases r <;> exact hr
  · refine ⟨le_refl _, hf, ?_, by simp, fun j h1 h2 => by simp at h2; omega, fun h => by simp at h, fun h => by simp at h⟩
    simp [entryBytes]

/-- `dir_block` is the loop and a refusal when it met a name above 255 (the statement of `DirBlockIsTheLongestRunThatFits`). -/
theorem dir_block_spec (lens : Slice Std.Usize) (f : Std.Usize) (hf : f.val ≤ lens.length) :
    dir_block lens f ⦃ r =>
    (r = none → ∃ j, f.val ≤ j ∧ j < lens.length ∧ 255 < lens.val[j]!.val) ∧
    ((∀ j, f.val ≤ j → j < lens.length → lens.val[j]!.val ≤ 255) → r ≠ none) ∧
    (∀ b, r = some b →
      f.val ≤ b.«end».val ∧ b.«end».val ≤ lens.length ∧
      (f.val < lens.length → f.val < b.«end».val) ∧
      b.bytes.val = entryBytes ((lens.val.drop f.val).take (b.«end».val - f.val)) ∧
      b.bytes.val ≤ 4096 ∧
      (∀ j, f.val ≤ j → j < b.«end».val → lens.val[j]!.val ≤ 255) ∧
      (b.«end».val < lens.length →
        lens.val[b.«end».val]!.val ≤ 255 ∧ 4096 < b.bytes.val + 12 + lens.val[b.«end».val]!.val)) ⦄ := by
  unfold dir_block
  step as ⟨ used, i, bad, hr ⟩
  obtain ⟨h1, h2, h3, h4, h5, h6, h7⟩ := hr
  simp only at *
  split
  · rename_i isbad
    simp only [Std.WP.spec_ok]
    have hb : bad = true := by simpa using isbad
    have hi := h7 hb
    refine ⟨fun _ => ⟨i.val, h1, hi, (h6 hi).1 hb⟩, fun hall => ?_, fun b hb' => by simp at hb'⟩
    have := hall i.val h1 hi
    have := (h6 hi).1 hb
    omega
  · rename_i notbad
    simp only [Std.WP.spec_ok]
    have hb : bad = false := by simpa using notbad
    refine ⟨fun h => by simp at h, fun _ => by simp, fun b hb' => ?_⟩
    have hbb := Option.some.inj hb'
    subst hbb
    simp only
    refine ⟨h1, h2, fun hlt => ?_, h3, h4, h5, fun hlt => (h6 hlt).2 hb⟩
    by_contra hnot
    have hif : i.val = f.val := by omega
    have := (h6 (by omega)).2 hb
    rw [hif] at this h3
    simp [entryBytes] at h3
    omega
end ErofsCore
