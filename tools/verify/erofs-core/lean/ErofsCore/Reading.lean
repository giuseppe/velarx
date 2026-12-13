-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs about the reader of an image (read.rs): the claims of
-- Spec.lean from `SuperblockIsOneTheWriterMakes` to `FindReturns`.
--
-- Why it is needed: the reader takes bytes nobody vouched for.  The Rust would stop (panic) on an
-- index outside the image or on an overflow, so "the function returns" says that every read is
-- after a check that keeps it inside, and the proofs follow each check.
--
-- Read before this file: the statements in Spec.lean and Sums.lean.
--
-- Notation: as in Sums.lean.  `step*` goes through the lines of the Rust function, one case for
-- each way through its `if`s; a loop is proved with `loop.spec_decr_nat`: a statement true at
-- every turn (the invariant) and a number that goes down at every turn (the measure).
import ErofsCore.Sums

open Aeneas Aeneas.Std Result velarx_erofs_core

namespace ErofsCore

/-- The constant `MAX_IMAGE` of read.rs is 1073741824. -/
theorem max_image_val : read.MAX_IMAGE.val = 1073741824 := by unfold read.MAX_IMAGE; rfl
/-- The constant `SUPERBLOCK_OFFSET` of read.rs is 1024. -/
theorem superblock_offset_val : read.SUPERBLOCK_OFFSET.val = 1024 := by
  unfold read.SUPERBLOCK_OFFSET; rfl
/-- The constant `SUPERBLOCK_SIZE` of read.rs is 128. -/
theorem superblock_size_val : read.SUPERBLOCK_SIZE.val = 128 := by unfold read.SUPERBLOCK_SIZE; rfl
/-- The constant `MAGIC` of read.rs is 3774210530. -/
theorem magic_val : read.MAGIC.val = 3774210530 := by unfold read.MAGIC; rfl
/-- The constant `BLOCK_BITS` of read.rs is 12. -/
theorem block_bits_val : read.BLOCK_BITS.val = 12 := by unfold read.BLOCK_BITS; rfl
/-- The constant `FLAT_PLAIN` of read.rs is 0. -/
theorem flat_plain_val : read.FLAT_PLAIN.val = 0 := by unfold read.FLAT_PLAIN; rfl
/-- The constant `FLAT_INLINE` of read.rs is 2. -/
theorem flat_inline_val : read.FLAT_INLINE.val = 2 := by unfold read.FLAT_INLINE; rfl
/-- The constant `CHUNK_BASED` of read.rs is 4. -/
theorem chunk_based_val : read.CHUNK_BASED.val = 4 := by unfold read.CHUNK_BASED; rfl
/-- The constant `INODE_SIZE` of lib.rs is 64. -/
theorem inode_size_val : INODE_SIZE.val = 64 := by unfold INODE_SIZE; rfl
/-- The constant `XATTR_HEADER` of lib.rs is 12. -/
theorem xattr_header_val : XATTR_HEADER.val = 12 := by unfold XATTR_HEADER; rfl
/-- The constant `XATTR_ENTRY_HEADER` of lib.rs is 4. -/
theorem xattr_entry_header_val : XATTR_ENTRY_HEADER.val = 4 := by unfold XATTR_ENTRY_HEADER; rfl
/-- The constant `DIRENT_SIZE` of lib.rs is 12. -/
theorem dirent_size_val : DIRENT_SIZE.val = 12 := by unfold DIRENT_SIZE; rfl

/-- A byte read as a `u16` keeps its value. -/
theorem u8_as_u16 (x : Std.U8) : (UScalar.cast .U16 x).val = x.val := by
  apply cast_keeps
  simp only [UScalarTy.U16_numBits_eq]
  scalar_tac

/-- A `u16` read as a `u32` keeps its value. -/
theorem u16_as_u32 (x : Std.U16) : (UScalar.cast .U32 x).val = x.val := by
  apply cast_keeps
  simp only [UScalarTy.U32_numBits_eq]
  scalar_tac

/-- A `u32` read as a `u64` keeps its value. -/
theorem u32_as_u64 (x : Std.U32) : (UScalar.cast .U64 x).val = x.val := by
  apply cast_keeps
  simp only [UScalarTy.U64_numBits_eq]
  scalar_tac

/-- A byte read as a `usize` keeps its value. -/
theorem u8_as_usize (x : Std.U8) : (UScalar.cast .Usize x).val = x.val := by
  apply cast_keeps
  have := usize_max_cases
  have : x.val ≤ 255 := by scalar_tac
  rcases System.Platform.numBits_eq with h | h <;> simp [UScalarTy.numBits, h] <;> omega

/-- A `u16` read as a `usize` keeps its value. -/
theorem u16_is_usize (x : Std.U16) : (UScalar.cast .Usize x).val = x.val := by
  apply cast_keeps
  have : x.val ≤ 65535 := by scalar_tac
  rcases System.Platform.numBits_eq with h | h <;> simp [UScalarTy.numBits, h] <;> omega

/-- `le16` reads two bytes that are there: the first and 256 times the second. -/
@[step]
theorem le16_spec (b : Slice Std.U8) («at» : Std.Usize) (h : «at».val + 1 < b.length) :
    read.le16 b «at» ⦃ r => r.val = b.val[«at».val]!.val + b.val[«at».val + 1]!.val * 256 ⦄ := by
  have h1 : «at».val < b.val.length := by simp only [Slice.length] at h; omega
  have h2 : «at».val + 1 < b.val.length := by simpa [Slice.length] using h
  unfold read.le16
  step as ⟨ x, hx ⟩
  step as ⟨ x16, hx16 ⟩
  step as ⟨ j, hj ⟩
  step as ⟨ y, hy ⟩
  step as ⟨ y16, hy16 ⟩
  have a : x16.val = x.val := by rw [hx16, u8_as_u16]
  have c : y16.val = y.val := by rw [hy16, u8_as_u16]
  have : y.val ≤ 255 := by scalar_tac
  have : x.val ≤ 255 := by scalar_tac
  step as ⟨ m, hm ⟩
  step as ⟨ r, hr ⟩
  have e1 : b.val[«at».val]! = x := by rw [getElem!_pos b.val _ h1]; exact hx.symm
  have e2 : b.val[«at».val + 1]! = y := by
    rw [getElem!_pos b.val _ h2]; simp only [hj] at hy; exact hy.symm
  rw [e1, e2]; omega

/-- `le32` reads four bytes that are there: two `le16`, the second times 65536. -/
@[step]
theorem le32_spec (b : Slice Std.U8) («at» : Std.Usize) (h : «at».val + 3 < b.length) :
    read.le32 b «at» ⦃ r => r.val = b.val[«at».val]!.val + b.val[«at».val + 1]!.val * 256 +
      (b.val[«at».val + 2]!.val + b.val[«at».val + 3]!.val * 256) * 65536 ⦄ := by
  have hlen : b.length ≤ Std.Usize.max := by scalar_tac
  unfold read.le32
  step as ⟨ x, hx ⟩
  step as ⟨ x32, hx32 ⟩
  step as ⟨ j, hj ⟩
  step as ⟨ y, hy ⟩
  step as ⟨ y32, hy32 ⟩
  have a : x32.val = x.val := by rw [hx32, u16_as_u32]
  have c : y32.val = y.val := by rw [hy32, u16_as_u32]
  have : y.val ≤ 65535 := by scalar_tac
  have : x.val ≤ 65535 := by scalar_tac
  step as ⟨ m, hm ⟩
  step as ⟨ r, hr ⟩
  simp only [hj, Nat.add_assoc] at hy ⊢
  simp only [Nat.reduceAdd] at hy ⊢
  omega

/-- `le64` returns when the eight bytes are there. -/
@[step]
theorem le64_spec (b : Slice Std.U8) («at» : Std.Usize) (h : «at».val + 7 < b.length) :
    read.le64 b «at» ⦃ _ => True ⦄ := by
  have hlen : b.length ≤ Std.Usize.max := by scalar_tac
  unfold read.le64
  step as ⟨ x, hx ⟩
  step as ⟨ x64, hx64 ⟩
  step as ⟨ j, hj ⟩
  step as ⟨ y, hy ⟩
  step as ⟨ y64, hy64 ⟩
  have c : y64.val = y.val := by rw [hy64, u32_as_u64]
  have a : x64.val = x.val := by rw [hx64, u32_as_u64]
  have : y.val ≤ 4294967295 := by scalar_tac
  have : x.val ≤ 4294967295 := by scalar_tac
  step as ⟨ m, hm ⟩
  step as ⟨ r, hr ⟩

/-- `inside` is true exactly when the span lies in the `len` bytes. -/
@[step]
theorem inside_spec (len : Std.Usize) (span : read.Span) :
    read.inside len span ⦃ r => (r = true ↔ LiesIn span len.val) ⦄ := by
  unfold read.inside LiesIn
  split
  · step as ⟨ i, hi ⟩
    simp only [decide_eq_true_eq]
    scalar_tac
  · simp only [Std.WP.spec_ok, Bool.false_eq_true, false_iff]
    scalar_tac

/-- `written_superblock` returns on an image with room for a superblock, and says yes only when
the magic, the block size and the two block numbers are the ones the writer writes. -/
@[step]
theorem written_superblock_spec (img : Slice Std.U8) (room : 1152 ≤ img.length) :
    read.written_superblock img ⦃ r => r = true →
      img.val[1024]!.val = 0xe2 ∧ img.val[1025]!.val = 0xe1 ∧ img.val[1026]!.val = 0xf5 ∧
      img.val[1027]!.val = 0xe0 ∧ img.val[1036]!.val = 12 ∧
      (∀ k, 1064 ≤ k → k < 1072 → img.val[k]!.val = 0) ⦄ := by
  have byte : ∀ k : Nat, (img.val[k]!).val ≤ 255 := fun k => by scalar_tac
  -- the constants `step` needs to see that each read is inside the image
  have := superblock_offset_val
  have := magic_val
  have := block_bits_val
  unfold read.written_superblock
  repeat' (first | split | step)
  -- the ways that answer `false` say nothing; what is left is the way past every check
  all_goals try (simp only [Std.WP.spec_ok, Bool.false_eq_true, false_implies])
  intro shared
  have offset : read.SUPERBLOCK_OFFSET.val = 1024 := superblock_offset_val
  simp only [offset, i3_post, i5_post, Nat.reduceAdd] at i_post i4_post i6_post i1_post
  have zm : i.val = 3774210530 := by rw [‹i = read.MAGIC›]; exact magic_val
  have z4 : i4.val = 0 := by rw [‹i4 = 0#u32›]; rfl
  have z6 : i6.val = 0 := by
    have : i6 = 0#u32 := of_decide_eq_true shared
    rw [this]; rfl
  have z12 : (img.val[1036]!).val = 12 := by
    have inside : 1036 < img.val.length := by simp only [Slice.length] at room; omega
    have v : i2.val = 12 := by rw [‹i2 = read.BLOCK_BITS›]; exact block_bits_val
    have at_1036 : i1.val = 1036 := i1_post
    rw [getElem!_pos img.val 1036 inside]
    simpa [i2_post, at_1036] using v
  have := byte 1024
  have := byte 1025
  have := byte 1026
  have := byte 1027
  refine ⟨by omega, by omega, by omega, by omega, z12, fun k low high => ?_⟩
  rcases (show k = 1064 ∨ k = 1065 ∨ k = 1066 ∨ k = 1067 ∨ k = 1068 ∨ k = 1069 ∨ k = 1070 ∨
    k = 1071 by omega) with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> omega

/-- `superblock` is a claim of Spec.lean: `SuperblockIsOneTheWriterMakes`. -/
theorem superblock_spec : SuperblockIsOneTheWriterMakes := by
  intro img
  have hlen : img.length ≤ Std.Usize.max := by scalar_tac
  unfold read.superblock
  dsimp only [Slice.len]
  have : read.MAX_IMAGE.val = 1073741824 := max_image_val
  have : read.SUPERBLOCK_OFFSET.val = 1024 := superblock_offset_val
  have : read.SUPERBLOCK_SIZE.val = 128 := superblock_size_val
  repeat' (first | split | step)
  all_goals try (simp only [Std.WP.spec_ok, ne_eq, not_true_eq_false, false_implies]; done)
  intro _
  exact ⟨by scalar_tac, by scalar_tac, b_post (by assumption)⟩

/-- A nid that is at most the slots of an image is a `usize`. -/
theorem nid_as_usize (nid : Std.U64) (small : nid.val ≤ Std.Usize.max) :
    (UScalar.cast .Usize nid).val = nid.val := by
  apply cast_keeps
  have := usize_max_cases
  rcases System.Platform.numBits_eq with h | h <;>
    simp [UScalarTy.numBits, h, Std.Usize.max, Std.Usize.numBits] at * <;> omega

/-- `made_layout` returns, and says yes only for the three layouts. -/
@[step]
theorem made_layout_spec (layout : Std.U16) :
    read.made_layout layout ⦃ r => r = true →
      layout.val = 0 ∨ layout.val = 2 ∨ layout.val = 4 ⦄ := by
  have p := flat_plain_val
  have i := flat_inline_val
  have c := chunk_based_val
  unfold read.made_layout
  split_ifs with a b
  · simp only [Std.WP.spec_ok]; intro _; left; rw [a]; exact p
  · simp only [Std.WP.spec_ok]; intro _; right; left; rw [b]; exact i
  · simp only [Std.WP.spec_ok, decide_eq_true_eq]; intro d; right; right; rw [d]; exact c

/-- `area_len` returns: no area, or one of at least the 12 bytes of its header. -/
@[step]
theorem area_len_spec (icount : Std.U16) :
    read.area_len icount ⦃ r => r.val = 0 ∨ 12 ≤ r.val ⦄ := by
  have h : XATTR_HEADER.val = 12 := xattr_header_val
  have : icount.val ≤ 65535 := by scalar_tac
  have := usize_max_cases
  unfold read.area_len
  split_ifs with z
  · simp only [Std.WP.spec_ok]; left; rfl
  · have : icount.val ≠ 0 := fun c => z (by scalar_tac)
    step as ⟨ a, ha ⟩
    have : a.val = icount.val := by rw [ha, u16_is_usize]
    step as ⟨ b, hb ⟩
    step as ⟨ c, hc ⟩
    step as ⟨ d, hd ⟩
    right; omega

/-- `tail_len` returns. -/
@[step]
theorem tail_len_spec (layout : Std.U16) (size : Std.U64) :
    read.tail_len layout size ⦃ _ => True ⦄ := by
  have h : BLOCK.val = 4096 := blocks_const
  have b : (UScalar.cast .U64 BLOCK).val = 4096 := by rw [usize_as_u64]; exact h
  unfold read.tail_len
  repeat' (first | step | split_ifs)
  all_goals simp only [Std.WP.spec_ok]

set_option maxHeartbeats 2000000 in
/-- `record` returns when the record and what follows it are in the image; the layout is the
one given and the attributes and the tail are inside the bytes counted. -/
@[step]
theorem record_spec (img : Slice Std.U8) («at» : Std.Usize) (layout : Std.U16)
    (area tail : Std.Usize)
    (fits : «at».val + 64 + area.val + tail.val ≤ img.length)
    (whole : area.val = 0 ∨ 12 ≤ area.val) :
    read.record img «at» layout area tail ⦃ i =>
      i.layout = layout ∧ LiesIn i.xattrs img.length ∧ LiesIn i.tail img.length ⦄ := by
  have h64 : INODE_SIZE.val = 64 := inode_size_val
  have h12 : XATTR_HEADER.val = 12 := xattr_header_val
  have hlen : img.length ≤ Std.Usize.max := by scalar_tac
  unfold read.record LiesIn
  repeat' (first | step | split_ifs)
  all_goals (try constructor)
  all_goals scalar_tac

/-- `inode` is a claim of Spec.lean: `InodeLiesInTheImage`. -/
theorem inode_spec : InodeLiesInTheImage := by
  intro img nid
  have h32 : SLOT.val = 32 := slot_const
  have h64 : INODE_SIZE.val = 64 := inode_size_val
  have hlen : img.length ≤ Std.Usize.max := by scalar_tac
  unfold read.inode
  dsimp only [Slice.len]
  -- first the check on the nid, which keeps `nid * 32` from overflowing and in the image
  step as ⟨ q, hq ⟩
  step as ⟨ q64, hq64 ⟩
  split_ifs with far
  · simp only [Std.WP.spec_ok, reduceCtorEq, false_implies, implies_true]
  have q64v : q64.val = q.val := by rw [hq64, usize_as_u64]
  have near : nid.val ≤ q.val := by scalar_tac
  have qmax : q.val ≤ Std.Usize.max := by scalar_tac
  step as ⟨ n, hn ⟩
  have nv : n.val = nid.val := by rw [hn, nid_as_usize nid (by omega)]
  have slots : q.val = img.length / 32 := by simpa [Slice.len, h32] using hq
  step as ⟨ «at», hat ⟩
  have at32 : «at».val = nid.val * 32 := by rw [hat, nv, h32]
  have inside : «at».val ≤ img.length := by omega
  -- then the check that the 64 bytes of the record are there
  step as ⟨ left, hleft ⟩
  split_ifs with short
  · simp only [Std.WP.spec_ok, reduceCtorEq, false_implies, implies_true]
  have room : «at».val + 64 ≤ img.length := by scalar_tac
  -- the rest of the function: the ways that answer `none` say nothing
  repeat' (first | step | split_ifs)
  all_goals try (simp only [Std.WP.spec_ok, reduceCtorEq, false_implies, implies_true])
  all_goals simp only [bne_iff_ne, ne_eq] at *
  all_goals try scalar_tac
  -- and the ways that answer an inode: its record starts with an odd byte, and `record` has
  -- said where the attributes and the tail are
  all_goals
    intro r hr
    cases hr
    have odd : format.val % 2 = 1 := by
      first
        | omega
        | (have other : ¬(i5 != 1#u16) = true := by assumption
           simp at other
           omega)
        | (have one : i5 = 1#u16 := of_not_not (by assumption)
           have : i5.val = 1 := by rw [one]; rfl
           omega)
    rw [at32] at format_post
    refine ⟨by omega, by omega, ?_, ?_, by assumption, by assumption⟩
    · rw [layout_post]
      omega
    · rw [layout_post]
      exact b_post (by assumption)

/-- `data_blocks` returns; the first block is the one the inode names, the blocks are in an order,
and when there is one the last ends inside the image. -/
@[step]
theorem data_blocks_full (len : Std.Usize) (inode : read.Inode) :
    read.data_blocks len inode ⦃ r => ∀ first past, r = some (first, past) →
      first.val = inode.u.val ∧ first.val ≤ past.val ∧
      (first.val < past.val → past.val * 4096 ≤ len.val) ⦄ := by
  have hb : BLOCK.val = 4096 := blocks_const
  have b64 : (UScalar.cast .U64 BLOCK).val = 4096 := by rw [usize_as_u64]; exact hb
  have : inode.size.val ≤ 18446744073709551615 := by scalar_tac
  have : inode.u.val ≤ 4294967295 := by scalar_tac
  unfold read.data_blocks
  step as ⟨ block, hblock ⟩
  have blockv : block.val = 4096 := by rw [hblock]; exact b64
  -- the count of the blocks: at most one more than the whole blocks of the size, so no overflow
  refine Std.WP.spec_bind
      (Pₘ := fun (count : Std.U64) => count.val ≤ inode.size.val / 4096 + 1) ?_ ?_
  · repeat' (first | step | split_ifs)
    all_goals try simp only [Std.WP.spec_ok]
    all_goals scalar_tac
  intro count hcount
  step as ⟨ start, hstart ⟩
  have startv : start.val = inode.u.val := by rw [hstart, u32_as_u64]
  step as ⟨ sum, hsum ⟩
  cases sum with
  | none => simp
  | some past =>
    have total : past.val = start.val + count.val := by
      simp only at hsum; exact hsum.2.1
    simp only
    split_ifs with some_blocks
    · step as ⟨ i, hi ⟩
      step as ⟨ i1, hi1 ⟩
      have i1v : i1.val = len.val / 4096 := by rw [hi1, usize_as_u64]; simp [hi, hb]
      split_ifs with over
      · simp
      · simp only [Std.WP.spec_ok, Option.some.injEq, Prod.mk.injEq]
        rintro first last ⟨rfl, rfl⟩
        refine ⟨startv, by omega, fun _ => ?_⟩
        have : past.val ≤ len.val / 4096 := by scalar_tac
        omega
    · simp only [Std.WP.spec_ok, Option.some.injEq, Prod.mk.injEq]
      rintro first last ⟨rfl, rfl⟩
      have : count.val = 0 := by scalar_tac
      exact ⟨startv, by omega, fun more => by omega⟩

/-- `data_blocks` is a claim of Spec.lean: `DataBlocksAreInTheImage`. -/
theorem data_blocks_spec : DataBlocksAreInTheImage := by
  intro len inode
  refine Std.WP.spec_mono (data_blocks_full len inode) ?_
  intro r h first past same
  exact (h first past same).2

/-- `dir_block_count` is a claim of Spec.lean: `DirBlockCountReturns`. -/
theorem dir_block_count_spec : DirBlockCountReturns := by
  intro len inode
  have : len.val ≤ Std.Usize.max := by scalar_tac
  have := usize_max_lt
  unfold read.dir_block_count
  step as ⟨ o, ho ⟩
  cases o with
  | none => simp
  | some p =>
    obtain ⟨first, past⟩ := p
    obtain ⟨_, order, inside⟩ := ho first past rfl
    have span : past.val - first.val ≤ len.val / 4096 := by
      by_cases more : first.val < past.val
      · have := inside more; omega
      · omega
    simp only
    repeat' (first | step | split_ifs)
    all_goals simp only [Option.some.injEq]
    all_goals intro n same
    all_goals subst same
    all_goals scalar_tac

/-- `dir_block_at` is a claim of Spec.lean: `DirBlockLiesInTheImage`. -/
theorem dir_block_at_spec : DirBlockLiesInTheImage := by
  intro len inode b
  have hb : BLOCK.val = 4096 := blocks_const
  have : len.val ≤ Std.Usize.max := by scalar_tac
  unfold read.dir_block_at
  step as ⟨ o, ho ⟩
  cases o with
  | none => simp
  | some p =>
    obtain ⟨first, past⟩ := p
    obtain ⟨_, order, inside⟩ := ho first past rfl
    simp only
    step as ⟨ sum, hsum ⟩
    cases sum with
    | none => simp
    | some block =>
      have total : block.val = first.val + b.val := by
        simp only at hsum; exact hsum.2.1
      simp only
      split_ifs with before last tail
      · have fits : past.val * 4096 ≤ len.val := inside (by scalar_tac)
        have : block.val < past.val := by scalar_tac
        step as ⟨ i, hi ⟩
        have iv : i.val = block.val := by
          rw [hi]
          apply cast_keeps
          have : block.val ≤ Std.Usize.max := by omega
          have := usize_max_cases
          rcases System.Platform.numBits_eq with h | h <;>
            simp [UScalarTy.numBits, h, Std.Usize.max, Std.Usize.numBits] at * <;> omega
        step as ⟨ at_, hat ⟩
        simp only [Option.some.injEq, LiesIn]
        intro s same
        subst same
        simp only
        rw [hb] at hat ⊢
        omega
      · step as ⟨ all, hall ⟩
        split_ifs with yes
        · simp only [Std.WP.spec_ok, Option.some.injEq]
          intro s same
          subst same
          exact hall.mp yes
        · simp
      · simp
      · simp

/-- `dir_block_at_spec`, in the form `step` uses. -/
@[step]
theorem dir_block_at_step (len : Std.Usize) (inode : read.Inode) (b : Std.U64) :
    read.dir_block_at len inode b ⦃ r => ∀ s, r = some s → LiesIn s len.val ⦄ :=
  dir_block_at_spec len inode b

/-- `entry_count` is a claim of Spec.lean: `EntryCountIsSmall`. -/
theorem entry_count_spec : EntryCountIsSmall := by
  intro img block
  have hd : DIRENT_SIZE.val = 12 := dirent_size_val
  have hlen : img.length ≤ Std.Usize.max := by scalar_tac
  unfold read.entry_count
  dsimp only [Slice.len]
  step as ⟨ all, hall ⟩
  split_ifs with yes short
  · simp
  · -- the block is in the image and has room for one header: the first name offset is read
    have there := hall.mp yes
    unfold LiesIn at there
    have : 12 ≤ block.len.val := by scalar_tac
    have : img.length = img.val.length := rfl
    step as ⟨ j, hj ⟩
    step as ⟨ i2, hi2 ⟩
    step as ⟨ first, hfirst ⟩
    have firstv : first.val = i2.val := by rw [hfirst, u16_is_usize]
    have : i2.val ≤ 65535 := by scalar_tac
    split_ifs with zero
    · simp
    · step as ⟨ rest, hrest ⟩
      split_ifs with odd
      · simp
      · step as ⟨ n, hn ⟩
        simp only [Option.some.injEq]
        intro m same
        subst same
        have : first.val ≠ 0 := fun c => zero (by scalar_tac)
        have : first.val % 12 = 0 := by
          have : rest.val = 0 := by simpa using odd
          rw [hrest, hd] at this
          exact this
        refine ⟨hall.mp yes, ?_, ?_⟩ <;> rw [hn, hd] <;> omega
  · simp

/-- `entry_count_spec`, in the form `step` uses. -/
@[step]
theorem entry_count_step (img : Slice Std.U8) (block : read.Span) :
    read.entry_count img block ⦃ r => ∀ n, r = some n →
      LiesIn block img.length ∧ 0 < n.val ∧ n.val ≤ 5461 ⦄ :=
  entry_count_spec img block

/-- `name_end` (the loop that looks for the first NUL) answers a place from `from` to `to`. -/
@[step]
theorem name_end_spec (img : Slice Std.U8) («from» to_ : Std.Usize)
    (order : «from».val ≤ to_.val) (inside : to_.val ≤ img.length) :
    read.name_end img «from» to_ ⦃ r => «from».val ≤ r.val ∧ r.val ≤ to_.val ⦄ := by
  have hlen : img.length ≤ Std.Usize.max := by scalar_tac
  unfold read.name_end read.name_end_loop
  apply loop.spec_decr_nat (fun i => to_.val - i.val)
    (fun i => «from».val ≤ i.val ∧ i.val ≤ to_.val)
  · rintro i ⟨low, high⟩
    unfold read.name_end_loop.body
    split_ifs with more
    · have : i.val < to_.val := by scalar_tac
      have : i.val < img.length := by omega
      step as ⟨ byte, hbyte ⟩
      split_ifs with zero
      · step as ⟨ next, hnext ⟩
        exact ⟨by omega, by omega, by omega⟩
      · simp only [Std.WP.spec_ok]; exact ⟨low, high⟩
    · simp only [Std.WP.spec_ok]; exact ⟨low, high⟩
  · exact ⟨le_refl _, order⟩

/-- `entry` is a claim of Spec.lean: `EntryLiesInItsBlock`. -/
theorem entry_spec : EntryLiesInItsBlock := by
  intro img block count i
  have hd : DIRENT_SIZE.val = 12 := dirent_size_val
  have hlen : img.length ≤ Std.Usize.max := by scalar_tac
  have len_is : img.length = img.val.length := rfl
  unfold read.entry
  dsimp only [Slice.len]
  step as ⟨ all, hall ⟩
  split_ifs with yes past
  · simp
  · have there := hall.mp yes
    unfold LiesIn at there
    have : (Slice.len img).val = img.length := by simp
    have there' : block.off.val + block.len.val ≤ img.length := by scalar_tac
    step as ⟨ slots, hslots ⟩
    have slotsv : slots.val = block.len.val / 12 := by rw [hslots, hd]
    split_ifs with full
    · simp
    have : i.val < block.len.val / 12 := by scalar_tac
    have : i.val < count.val := by scalar_tac
    step as ⟨ header, hheader ⟩
    have headerv : header.val = i.val * 12 := by rw [hheader, hd]
    step as ⟨ at_, hat ⟩
    step as ⟨ j, hj ⟩
    step as ⟨ raw, hraw ⟩
    step as ⟨ from_, hfrom ⟩
    have : raw.val ≤ 65535 := by scalar_tac
    have : from_.val = raw.val := by rw [hfrom, u16_is_usize]
    split_ifs with beyond
    · simp
    have : from_.val ≤ block.len.val := by scalar_tac
    step as ⟨ start, hstart ⟩
    step as ⟨ next, hnext ⟩
    -- where the name ends: at the next name, or at the first NUL of what is left of the block;
    -- either way not before it starts and not past the block
    refine Std.WP.spec_bind (Pₘ := fun (e : Option Std.Usize) => ∀ e', e = some e' →
      start.val ≤ e'.val ∧ e'.val ≤ block.off.val + block.len.val) ?_ ?_
    · split_ifs with more another
      · have : i.val + 1 < block.len.val / 12 := by scalar_tac
        step as ⟨ a, ha ⟩
        step as ⟨ b, hb ⟩
        step as ⟨ raw_to, hrawto ⟩
        step as ⟨ to_, hto ⟩
        split_ifs with low high
        · simp
        · simp
        · step as ⟨ e, he ⟩
          simp only [Option.some.injEq]
          intro e' same
          subst same
          have : from_.val ≤ to_.val := by scalar_tac
          have : to_.val ≤ block.len.val := by scalar_tac
          omega
      · simp
      · step as ⟨ stop, hstop ⟩
        step as ⟨ e, he ⟩
        simp only [Option.some.injEq]
        intro e' same
        subst same
        omega
    intro e he
    cases e with
    | none => simp
    | some e =>
      obtain ⟨low, high⟩ := he e rfl
      simp only
      step as ⟨ nid ⟩
      step as ⟨ k, hk ⟩
      step as ⟨ kind, hkind ⟩
      step as ⟨ size, hsize ⟩
      simp only [Option.some.injEq]
      intro found same
      subst same
      refine ⟨by assumption, hall.mp yes, ?_, ?_⟩
      · simp only [Within]; omega
      · simp only [LiesIn]; omega
  · simp

/-- `entry_spec`, in the form `step` uses. -/
@[step]
theorem entry_step (img : Slice Std.U8) (block : read.Span) (count i : Std.Usize) :
    read.entry img block count i ⦃ r => ∀ e, r = some e →
      i.val < count.val ∧ LiesIn block img.length ∧ Within e.«name» block ∧
      LiesIn e.«name» img.length ⦄ :=
  entry_spec img block count i

/-- `xattr_at` is a claim of Spec.lean: `XattrLiesInItsArea`. -/
theorem xattr_at_spec : XattrLiesInItsArea := by
  intro img area pos
  have h4 : XATTR_ENTRY_HEADER.val = 4 := xattr_entry_header_val
  have hlen : img.length ≤ Std.Usize.max := by scalar_tac
  have len_is : img.length = img.val.length := rfl
  have := usize_max_cases
  unfold read.xattr_at
  dsimp only [Slice.len]
  step as ⟨ all, hall ⟩
  split_ifs with yes past
  · simp
  · have there := hall.mp yes
    unfold LiesIn at there
    have there' : area.off.val + area.len.val ≤ img.length := by scalar_tac
    have : pos.val ≤ area.len.val := by scalar_tac
    step as ⟨ left, hleft ⟩
    split_ifs with short
    · simp
    -- the 4 bytes of the header of the attribute are in the area
    have : pos.val + 4 ≤ area.len.val := by scalar_tac
    step as ⟨ at_, hat ⟩
    step as ⟨ byte, hbyte ⟩
    step as ⟨ name_len, hname ⟩
    have : byte.val ≤ 255 := by scalar_tac
    have : name_len.val = byte.val := by rw [hname, u8_as_usize]
    step as ⟨ j, hj ⟩
    step as ⟨ raw, hraw ⟩
    step as ⟨ value_len, hvalue ⟩
    have : raw.val ≤ 65535 := by scalar_tac
    have : value_len.val = raw.val := by rw [hvalue, u16_is_usize]
    step as ⟨ a, ha ⟩
    step as ⟨ b, hb ⟩
    step as ⟨ c, hc ⟩
    step as ⟨ padded, hpadded ⟩
    have padded_covers : name_len.val + value_len.val ≤ padded.val := by
      rw [hpadded, hc, hb, ha]; omega
    step as ⟨ d, hd ⟩
    split_ifs with over
    · simp
    have : padded.val + 4 + pos.val ≤ area.len.val := by scalar_tac
    step as ⟨ nm, hn ⟩
    step as ⟨ k, hk ⟩
    step as ⟨ index, hindex ⟩
    step as ⟨ value, hv ⟩
    step as ⟨ f, hf ⟩
    step as ⟨ next, hnext ⟩
    simp only [Option.some.injEq]
    intro x same
    subst same
    simp only [Within, LiesIn]
    omega
  · simp

/-- `held` is a claim of Spec.lean: `HeldLiesInTheImage`. -/
theorem held_spec : HeldLiesInTheImage := by
  intro len inode
  have hb : BLOCK.val = 4096 := blocks_const
  have b64 : (UScalar.cast .U64 BLOCK).val = 4096 := by rw [usize_as_u64]; exact hb
  have : len.val ≤ Std.Usize.max := by scalar_tac
  have := usize_max_cases
  unfold read.held
  step as ⟨ bits, hbits ⟩
  split_ifs with other plain inline
  · simp
  · step as ⟨ o, ho ⟩
    cases o with
    | none => simp
    | some p =>
      obtain ⟨first, past⟩ := p
      obtain ⟨named, -, -⟩ := ho first past rfl
      have : inode.u.val ≤ 4294967295 := by scalar_tac
      simp only
      step as ⟨ block, hblock ⟩
      have : block.val = 4096 := by rw [hblock]; exact b64
      step as ⟨ at_, hat ⟩
      step as ⟨ all, hall ⟩
      have allv : all.val = len.val := by rw [hall, usize_as_u64]
      split_ifs with beyond
      · simp
      step as ⟨ all2, hall2 ⟩
      have all2v : all2.val = len.val := by rw [hall2, usize_as_u64]
      have : at_.val ≤ len.val := by scalar_tac
      step as ⟨ left, hleft ⟩
      split_ifs with long
      · simp
      have : at_.val + inode.size.val ≤ len.val := by scalar_tac
      step as ⟨ off, hoff ⟩
      step as ⟨ size, hsize ⟩
      have fits : ∀ x : Std.U64, x.val ≤ len.val → (UScalar.cast .Usize x).val = x.val := by
        intro x small
        apply cast_keeps
        rcases System.Platform.numBits_eq with h | h <;>
          simp [UScalarTy.numBits, h, Std.Usize.max, Std.Usize.numBits] at * <;> omega
      have : off.val = at_.val := by rw [hoff, fits at_ (by omega)]
      have : size.val = inode.size.val := by rw [hsize, fits inode.size (by omega)]
      simp only [Option.some.injEq]
      intro s same
      subst same
      simp only [LiesIn]
      omega
  all_goals repeat' (first | split_ifs | step)
  all_goals try (simp; done)
  simp only [Std.WP.spec_ok, Option.some.injEq]
  intro s same
  subst same
  have yes : LiesIn inode.tail len.val := by simp_all
  exact yes

/-- `clip` is a claim of Spec.lean: `ClipStaysInTheSpan`. -/
theorem clip_spec : ClipStaysInTheSpan := by
  intro span offset len
  have := usize_max_cases
  have : span.len.val ≤ Std.Usize.max := by scalar_tac
  unfold read.clip
  step as ⟨ all, hall ⟩
  have allv : all.val = span.len.val := by rw [hall, usize_as_u64]
  refine Std.WP.spec_bind
      (Pₘ := fun (skip : Std.Usize) => skip.val = min offset.val span.len.val) ?_ ?_
  · split_ifs with past
    · have : all.val < offset.val := by scalar_tac
      simp only [Std.WP.spec_ok]; omega
    · have : offset.val ≤ all.val := by scalar_tac
      have keeps : (UScalar.cast .Usize offset).val = offset.val := by
        apply cast_keeps
        rcases System.Platform.numBits_eq with h | h <;>
          simp [UScalarTy.numBits, h, Std.Usize.max, Std.Usize.numBits] at * <;> omega
      simp only [Std.WP.spec_ok, keeps]; omega
  intro skip hskip
  have : skip.val ≤ span.len.val := by omega
  step as ⟨ rest, hrest ⟩
  refine Std.WP.spec_bind (Pₘ := fun (n : Std.Usize) => n.val = min len.val rest.val) ?_ ?_
  · split_ifs with less
    · have : len.val < rest.val := by scalar_tac
      simp only [Std.WP.spec_ok]; omega
    · have : rest.val ≤ len.val := by scalar_tac
      simp only [Std.WP.spec_ok]; omega
  intro n hn
  step as ⟨ sum, hsum ⟩
  cases sum with
  | none =>
    simp only [Std.WP.spec_ok, Within]
    refine ⟨⟨le_refl _, by simp⟩, by simp, fun fits => ?_⟩
    simp only at hsum
    omega
  | some off =>
    have total : off.val = span.off.val + skip.val := by
      simp only at hsum; exact hsum.2.1
    simp only [Std.WP.spec_ok, Within]
    refine ⟨⟨by omega, by omega⟩, by omega, fun _ => ⟨by omega, by omega⟩⟩

/-- `link_target` is a claim of Spec.lean: `LinkTargetLiesInTheImage`. -/
theorem link_target_spec : LinkTargetLiesInTheImage := by
  intro len inode
  have hb : BLOCK.val = 4096 := blocks_const
  have b64 : (UScalar.cast .U64 BLOCK).val = 4096 := by rw [usize_as_u64]; exact hb
  have : len.val ≤ Std.Usize.max := by scalar_tac
  have := usize_max_cases
  unfold read.link_target
  split_ifs with tail
  · step as ⟨ all, hall ⟩
    split_ifs with yes
    · simp only [Std.WP.spec_ok, Option.some.injEq]
      intro s same
      subst same
      exact hall.mp yes
    · simp
  · step as ⟨ o, ho ⟩
    cases o with
    | none => simp
    | some p =>
      obtain ⟨first, past⟩ := p
      obtain ⟨_, _, inside⟩ := ho first past rfl
      change (if first ≥ past then _ else _) ⦃ _ ⦄
      split_ifs with none_
      · simp
      have more : first.val < past.val := by scalar_tac
      have := inside more
      step as ⟨ block, hblock ⟩
      have : block.val = 4096 := by rw [hblock]; exact b64
      have fits : ∀ x : Std.U64, x.val ≤ len.val → (UScalar.cast .Usize x).val = x.val := by
        intro x small
        apply cast_keeps
        rcases System.Platform.numBits_eq with h | h <;>
          simp [UScalarTy.numBits, h, Std.Usize.max, Std.Usize.numBits] at * <;> omega
      refine Std.WP.spec_bind (Pₘ := fun (n : Std.Usize) => n.val ≤ 4096) ?_ ?_
      · split_ifs with small
        · have : inode.size.val < 4096 := by scalar_tac
          have := fits inode.size (by omega)
          simp only [Std.WP.spec_ok, this]; omega
        · simp only [Std.WP.spec_ok]; omega
      intro n hn
      step as ⟨ start, hstart ⟩
      have : start.val = first.val := by rw [hstart, fits first (by omega)]
      step as ⟨ off, hoff ⟩
      rw [hb] at hoff
      simp only [Option.some.injEq]
      intro s same
      subst same
      simp only [LiesIn]
      omega

/-- `is_name` returns for a span that lies in the image. -/
@[step]
theorem is_name_spec (img : Slice Std.U8) (at_ : read.Span) (wanted : Slice Std.U8)
    (inside : LiesIn at_ img.length) : read.is_name img at_ wanted ⦃ _ => True ⦄ := by
  have hlen : img.length ≤ Std.Usize.max := by scalar_tac
  unfold LiesIn at inside
  unfold read.is_name
  dsimp only [Slice.len]
  split_ifs with other
  · simp
  have same : at_.len.val = wanted.length := by simpa [Slice.len] using other
  refine Std.WP.spec_bind (Pₘ := fun (_ : Std.Usize) => True) ?_ ?_
  · unfold read.is_name_loop
    apply loop.spec_decr_nat (fun i => at_.len.val - i.val) (fun i => i.val ≤ at_.len.val)
    · intro i high
      unfold read.is_name_loop.body
      split_ifs with more
      · have : i.val < at_.len.val := by scalar_tac
        have : at_.off.val + i.val < img.length := by omega
        have : i.val < wanted.length := by omega
        step as ⟨ j, hj ⟩
        step as ⟨ a, ha ⟩
        step as ⟨ b, hb ⟩
        split_ifs with equal
        · step as ⟨ next, hnext ⟩
          exact ⟨by omega, by omega⟩
        · simp
      · simp
    · simp
  · intro _ _
    simp

/-- `at_most` returns for a span that lies in the image. -/
@[step]
theorem at_most_spec (img : Slice Std.U8) (at_ : read.Span) (wanted : Slice Std.U8)
    (inside : LiesIn at_ img.length) : read.at_most img at_ wanted ⦃ _ => True ⦄ := by
  have hlen : img.length ≤ Std.Usize.max := by scalar_tac
  unfold LiesIn at inside
  unfold read.at_most
  dsimp only [Slice.len]
  refine Std.WP.spec_bind
      (Pₘ := fun (n : Std.Usize) => n.val ≤ at_.len.val ∧ n.val ≤ wanted.length) ?_ ?_
  · have : (Slice.len wanted).val = wanted.length := by simp
    split_ifs with less
    · simp only [Std.WP.spec_ok]; exact ⟨le_refl _, by scalar_tac⟩
    · simp only [Std.WP.spec_ok]; exact ⟨by scalar_tac, by scalar_tac⟩
  rintro n ⟨in_name, in_wanted⟩
  refine Std.WP.spec_bind (Pₘ := fun (i : Std.Usize) => i.val ≤ n.val) ?_ ?_
  · unfold read.at_most_loop
    apply loop.spec_decr_nat (fun i => n.val - i.val) (fun i => i.val ≤ n.val)
    · intro i high
      unfold read.at_most_loop.body
      split_ifs with more
      · have : i.val < n.val := by scalar_tac
        have : at_.off.val + i.val < img.length := by omega
        have : i.val < wanted.length := by omega
        step as ⟨ j, hj ⟩
        step as ⟨ a, ha ⟩
        step as ⟨ b, hb ⟩
        split_ifs with equal
        · step as ⟨ next, hnext ⟩
          exact ⟨by omega, by omega⟩
        · simp only [Std.WP.spec_ok]; exact high
      · simp only [Std.WP.spec_ok]; exact high
    · simp
  intro i hi
  split_ifs with differ
  · have : i.val < n.val := by scalar_tac
    have : at_.off.val + i.val < img.length := by omega
    have : i.val < wanted.length := by omega
    step as ⟨ j, hj ⟩
    step as ⟨ a, ha ⟩
    step as ⟨ b, hb ⟩
  · simp

/-- `starts_at_most` returns for every image. -/
@[step]
theorem starts_at_most_spec (img : Slice Std.U8) (inode : read.Inode) (b : Std.U64)
    (wanted : Slice Std.U8) : read.starts_at_most img inode b wanted ⦃ _ => True ⦄ := by
  unfold read.starts_at_most
  dsimp only [Slice.len]
  step as ⟨ o, ho ⟩
  cases o with
  | none => simp
  | some block =>
    simp only
    step as ⟨ c, hc ⟩
    cases c with
    | none => simp
    | some count =>
      simp only
      step as ⟨ e, he ⟩
      cases e with
      | none => simp
      | some first =>
        obtain ⟨_, _, _, there⟩ := he first rfl
        simp only
        step as ⟨ r, hr ⟩

/-- `find_in_block` returns for every image: each turn goes to the next entry. -/
@[step]
theorem find_in_block_spec (img : Slice Std.U8) (block : read.Span) (wanted : Slice Std.U8) :
    read.find_in_block img block wanted ⦃ _ => True ⦄ := by
  unfold read.find_in_block
  step as ⟨ c, hc ⟩
  cases c with
  | none => simp
  | some count =>
    simp only
    unfold read.find_in_block_loop
    apply loop.spec_decr_nat (fun s => count.val - s.1.val) (fun _ => True)
    · rintro ⟨i, found, done_⟩ -
      dsimp only
      unfold read.find_in_block_loop.body
      split_ifs with more stop
      · simp
      · have : i.val < count.val := by scalar_tac
        have : count.val ≤ Std.Usize.max := by scalar_tac
        step as ⟨ e, he ⟩
        refine Std.WP.spec_bind (Pₘ := fun (_ : Option Std.U64 × Bool) => True) ?_ ?_
        · cases e with
          | none => simp
          | some entry =>
            obtain ⟨_, _, _, there⟩ := he entry rfl
            simp only
            step as ⟨ same ⟩
            split_ifs <;> simp
        rintro ⟨found1, done1⟩ -
        step as ⟨ next, hnext ⟩
        omega
      · simp
    · trivial

/-- `find` is a claim of Spec.lean: `FindReturns`.  The search over the blocks halves what is
left, from `lo` to `hi`, at every turn. -/
theorem find_spec : FindReturns := by
  intro img inode wanted
  unfold read.find
  dsimp only [Slice.len]
  refine Std.WP.spec_bind (dir_block_count_spec _ inode) ?_
  intro o _
  cases o with
  | none => simp
  | some count =>
    simp only
    refine Std.WP.spec_bind (Pₘ := fun (_ : Std.U64) => True) ?_ ?_
    · unfold read.find_loop
      apply loop.spec_decr_nat (fun s => s.2.val - s.1.val) (fun s => s.1.val ≤ s.2.val)
      · rintro ⟨lo, hi⟩ order
        dsimp only at order ⊢
        unfold read.find_loop.body
        split_ifs with more
        · have : lo.val < hi.val := by scalar_tac
          have : hi.val ≤ 18446744073709551615 := by scalar_tac
          step as ⟨ d, hd ⟩
          step as ⟨ half, hhalf ⟩
          step as ⟨ mid, hmid ⟩
          step as ⟨ b ⟩
          split_ifs with before
          · step as ⟨ lo1, hlo ⟩
            exact ⟨by omega, by omega⟩
          · simp only [Std.WP.spec_ok]
            exact ⟨by omega, by omega⟩
        · simp
      · simp
    intro lo _
    split_ifs with zero
    · simp
    have : lo.val ≠ 0 := fun c => zero (by scalar_tac)
    step as ⟨ before, hbefore ⟩
    step as ⟨ o1, ho1 ⟩
    cases o1 with
    | none => simp
    | some block =>
      simp only
      step as ⟨ r, hr ⟩

end ErofsCore
