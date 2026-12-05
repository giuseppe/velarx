-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `batch_ends` of crates/toc-core returns (the claims
-- `BatchEndsCutTheRanges`, `BatchesStayBelowTheTarget` and `BatchHeadersStayWithinTheCap` of
-- Spec.lean): the cuts of the ranges into batches, and what each batch satisfies.
--
-- Why it is needed: `make_batches` of velarx-content cuts the ranges of the chunks into requests
-- by this function.  The proof is one loop invariant, `TurnInv`: at the turn of the range `i`, the
-- cuts so far are strictly increasing, the batch being made began at the last cut and has `count`
-- ranges, `bytes` bytes and a header of `header` bytes, each batch already closed is good, and the
-- batch being made is good as it is (`BatchOk`).
--
-- Read before this file: Spec.lean, Digits.lean, and `batch_ends` of src/lib.rs.
--
-- Notation: `E.getLastD 0` is the last element of the list `E` (0 if it is empty); `E ++ [x]` is
-- `E` with `x` after it; `Pairwise (· < ·)` is "strictly increasing"; the other notation is as
-- in Sums.lean.
import TocCore.Digits

open Aeneas Aeneas.Std Result velarx_toc_core

namespace TocCore

/-- `saturating_add` of two `usize` is the sum, or the largest `usize` if that is more. -/
theorem saturating_add_usize_val (x y : Std.Usize) :
    (core.num.Usize.saturating_add x y).val = min Std.Usize.max (x.val + y.val) := by
  simp only [core.num.Usize.saturating_add, UScalar.saturating_add, UScalar.val, BitVec.toNat_ofNat]
  have positive : 0 < 2 ^ UScalarTy.Usize.numBits := by positivity
  have same : Std.Usize.max = UScalar.max UScalarTy.Usize := UScalar.max_USize_eq.symm
  rw [same]
  apply Nat.mod_eq_of_lt (by simp only [UScalar.max]; omega)

/-- The bytes of `bytes=` that a header begins with are 6. -/
theorem header_start_val : HEADER_START.val = 6 := by
  unfold HEADER_START
  rfl

/-- The bytes of the ranges `a` to `b + 1` are the bytes of `a` to `b` and those of the range
`b` (for any measure `f` of a range). -/
theorem sum_between_succ (f : Span → Nat) (ranges : List Span) (a b : Nat) (ordered : a ≤ b)
    (inside : b < ranges.length) :
    (((ranges.drop a).take (b + 1 - a)).map f).sum =
      (((ranges.drop a).take (b - a)).map f).sum + f ranges[b] := by
  have one_more : b + 1 - a = (b - a) + 1 := by omega
  rw [one_more, List.map_take, List.map_take]
  have in_map : b - a < ((ranges.drop a).map f).length := by simp; omega
  rw [List.sum_take_succ _ _ in_map]
  have place : a + (b - a) = b := by omega
  simp [List.getElem_drop, place]

/-- The bytes of the ranges `a` to `b + 1` are those of `a` to `b` and those of the range `b`. -/
theorem bytes_between_succ (ranges : List Span) (a b : Nat) (ordered : a ≤ b)
    (inside : b < ranges.length) :
    BytesBetween ranges a (b + 1) = BytesBetween ranges a b + BytesOf ranges[b] :=
  sum_between_succ BytesOf ranges a b ordered inside

/-- The header of the ranges `a` to `b + 1` is that of `a` to `b` and the item of the range `b`. -/
theorem header_of_succ (ranges : List Span) (a b : Nat) (ordered : a ≤ b)
    (inside : b < ranges.length) :
    HeaderOf ranges a (b + 1) = HeaderOf ranges a b + HeaderItem ranges[b] := by
  simp only [HeaderOf]
  rw [sum_between_succ HeaderItem ranges a b ordered inside]
  omega

/-- No range has no bytes. -/
theorem bytes_between_none (ranges : List Span) (a : Nat) : BytesBetween ranges a a = 0 := by
  simp [BytesBetween]

/-- A header of no range is the 6 bytes of `bytes=`. -/
theorem header_of_none (ranges : List Span) (a : Nat) : HeaderOf ranges a a = 6 := by
  simp [HeaderOf]

/-- Pushing a cut adds the batch from the last cut to it. -/
theorem zip_push (a : Nat) (E : List Nat) (x : Nat) :
    (a :: (E ++ [x])).zip (E ++ [x]) = (a :: E).zip E ++ [(E.getLastD a, x)] := by
  induction E generalizing a with
  | nil => simp
  | cons y E ih => simp [ih, List.getLastD_eq_getLast?, List.getLast?_cons]

/-- The batches of the cuts with `x` pushed are those of the cuts and the one that ends at `x`. -/
theorem batches_push (E : List Nat) (x : Nat) :
    BatchesOf (E ++ [x]) = BatchesOf E ++ [(E.getLastD 0, x)] :=
  zip_push 0 E x

/-- The last cut after pushing `x` is `x`. -/
theorem last_push (E : List Nat) (x : Nat) : (E ++ [x]).getLastD 0 = x := by
  simp

/-- A batch (its first range and one past its last) is as `batch_ends` makes it: it has at most
`per_request` ranges (one if that is 0); if it has two or more, those but the last have less than
`target` bytes; and, if the cap of the header is less than the largest `usize`, a batch of two or
more has a header within it. -/
def BatchOk (ranges : List Span) (target per_request cap : Nat) (batch : Nat × Nat) : Prop :=
  batch.2 - batch.1 ≤ max per_request 1 ∧
  (2 ≤ batch.2 - batch.1 → BytesBetween ranges batch.1 (batch.2 - 1) < target) ∧
  (cap < Std.Usize.max → 2 ≤ batch.2 - batch.1 → HeaderOf ranges batch.1 batch.2 ≤ cap)

/-- What `batch_ends` keeps at the turn of the range `i`, with the cuts `E`, the `count`, `bytes`
and `header` of the batch being made: see the beginning of the file. -/
def TurnInv (ranges : List Span) (target per_request cap : Nat) (E : List Nat)
    (i count bytes header : Nat) : Prop :=
  i ≤ ranges.length ∧ (0 :: E).Pairwise (· < ·) ∧ (∀ e ∈ E, e ≤ E.getLastD 0) ∧
  E.length ≤ E.getLastD 0 ∧ E.getLastD 0 ≤ i ∧ count = i - E.getLastD 0 ∧
  bytes = min Std.U64.max (BytesBetween ranges (E.getLastD 0) i) ∧
  header = min Std.Usize.max (HeaderOf ranges (E.getLastD 0) i) ∧
  (∀ batch ∈ BatchesOf E, BatchOk ranges target per_request cap batch) ∧
  BatchOk ranges target per_request cap (E.getLastD 0, i)

/-- The state of a start: no cut, no range, a header of `bytes=`. -/
theorem start_inv (ranges : List Span) (target per_request cap : Nat) :
    TurnInv ranges target per_request cap [] 0 0 0 6 := by
  have six : 6 ≤ Std.Usize.max := by scalar_tac
  refine ⟨by omega, by simp, by simp, by simp, by simp, by simp, ?_, ?_, by simp [BatchesOf], ?_⟩
  · simp [bytes_between_none]
  · simp [header_of_none]; omega
  · simp [BatchOk]

/-- A batch that is closed before the range `i` (it has a range): the state is that of a new batch
that has no range yet, and the batch closed was good. -/
theorem closed_inv (ranges : List Span) (target per_request cap : Nat) (E : List Nat)
    (i count bytes header : Nat) (inv : TurnInv ranges target per_request cap E i count bytes header)
    (has_ranges : 0 < count) :
    TurnInv ranges target per_request cap (E ++ [i]) i 0 0 6 := by
  obtain ⟨inside, chain, largest, short, begun, is_count, is_bytes, is_header, closed, current⟩ := inv
  have after_last : E.getLastD 0 < i := by omega
  have six : 6 ≤ Std.Usize.max := by scalar_tac
  refine ⟨inside, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · have : 0 :: (E ++ [i]) = (0 :: E) ++ [i] := by simp
    rw [this, List.pairwise_append]
    refine ⟨chain, by simp, ?_⟩
    intro a in_chain b in_push
    have is_i : b = i := by simpa using in_push
    rcases List.mem_cons.mp in_chain with is_zero | in_E
    · omega
    · have := largest a in_E
      omega
  · intro e in_push
    rw [last_push]
    rcases List.mem_append.mp in_push with in_E | is_i
    · have := largest e in_E
      omega
    · simp at is_i
      omega
  · rw [last_push]; simp; omega
  · rw [last_push]
  · rw [last_push]; omega
  · rw [last_push]; simp [bytes_between_none]
  · rw [last_push]; simp [header_of_none]; omega
  · intro batch in_batches
    rw [batches_push] at in_batches
    rcases List.mem_append.mp in_batches with old | new
    · exact closed batch old
    · have : batch = (E.getLastD 0, i) := by simpa using new
      rw [this]
      exact current
  · rw [last_push]
    simp [BatchOk]

/-- A range `i` added to the batch being made, when there is room for it (`Room`): the state is
that of the next turn. -/
def Room (target per_request cap : Nat) (count bytes header item : Nat) : Prop :=
  count = 0 ∨ (count < per_request ∧ bytes < target ∧ min Std.Usize.max (header + item) ≤ cap)

/-- A range added to the batch being made keeps the invariant, if there is room for it. -/
theorem added_inv (ranges : List Span) (target per_request cap : Nat) (E : List Nat)
    (i count bytes header : Nat) (inv : TurnInv ranges target per_request cap E i count bytes header)
    (below : i < ranges.length)
    (room : Room target per_request cap count bytes header (HeaderItem ranges[i]))
    (target_fits : target ≤ Std.U64.max) :
    TurnInv ranges target per_request cap E (i + 1) (count + 1)
      (min Std.U64.max (bytes + BytesOf ranges[i]))
      (min Std.Usize.max (header + HeaderItem ranges[i])) := by
  obtain ⟨inside, chain, largest, short, begun, is_count, is_bytes, is_header, closed, current⟩ := inv
  have bytes_next := bytes_between_succ ranges (E.getLastD 0) i begun below
  have header_next := header_of_succ ranges (E.getLastD 0) i begun below
  refine ⟨by omega, chain, largest, short, by omega, by omega, ?_, ?_, closed, ?_⟩
  · rw [bytes_next, is_bytes]; omega
  · rw [header_next, is_header]; omega
  · obtain ⟨per, bytes_below, header_fits⟩ := current
    simp only [BatchOk] at per bytes_below header_fits ⊢
    have size : i + 1 - E.getLastD 0 = count + 1 := by omega
    rw [size]
    rcases room with empty | ⟨more_room, bytes_room, header_room⟩
    · refine ⟨by omega, by omega, by omega⟩
    · refine ⟨by omega, fun _ => ?_, fun small _ => ?_⟩
      · have : i + 1 - 1 = i := by omega
        rw [this]
        omega
      · rw [header_next]
        have not_saturated : header + HeaderItem ranges[i] ≤ cap := by omega
        have : header = HeaderOf ranges (E.getLastD 0) i := by omega
        omega

/-- What the loop of `batch_ends` has to show at its end, for the cuts `ends` it returns: the state
at the end of the ranges is the invariant of the turn after the last range. -/
def LoopEnd (ranges : Slice Span) (target : Std.U64) (per_request header_cap : Std.Usize)
    (ends : alloc.vec.Vec Std.Usize) : Prop :=
  ∃ count bytes header, TurnInv ranges.val target.val per_request.val header_cap.val
      (ends.val.map (fun x => x.val)) ranges.length count bytes header ∧
    (0 < ranges.length → 0 < count)

/-- **The loop of `batch_ends` keeps `TurnInv`.**  It returns (the index `i` goes up at each turn,
no count or sum overflows, a push has room), and its answer, the cuts, is in the state of the
invariant at the end of the ranges.  A turn closes the batch being made before the range if it
is not empty and it has `target` bytes, `per_request` ranges, or the range would make its header
longer than the cap; then it adds the range to the batch being made. -/
theorem batch_ends_loop_val (ranges : Slice Span) (target : Std.U64)
    (per_request header_cap : Std.Usize) :
    batch_ends_loop ranges target per_request header_cap (alloc.vec.Vec.new Std.Usize) 0#usize
      0#u64 HEADER_START 0#usize ⦃ ends => LoopEnd ranges target per_request header_cap ends ⦄ := by
  unfold batch_ends_loop
  apply loop.spec_decr_nat (fun q => ranges.length + 1 - q.2.2.2.2.val)
    (fun q => TurnInv ranges.val target.val per_request.val header_cap.val
        (q.1.val.map (fun x => x.val)) q.2.2.2.2.val q.2.1.val q.2.2.1.val q.2.2.2.1.val ∧
      (0 < q.2.2.2.2.val → 0 < q.2.1.val))
  · rintro ⟨ends, count, bytes, header, i⟩ ⟨inv, started⟩
    simp only at inv started ⊢
    unfold batch_ends_loop.body
    dsimp only [Slice.len]
    split
    · rename_i below
      have below : i.val < ranges.length := by scalar_tac
      have target_fits : target.val ≤ Std.U64.max := by scalar_tac
      have room_to_push : ends.val.length < Std.Usize.max := by
        have := inv.2.2.2.1
        have := inv.2.2.2.2.1
        simp only [List.length_map] at *
        scalar_tac
      step as ⟨ r, hr ⟩
      step with item_len_val r as ⟨ item, hitem ⟩
      have is_r : r = ranges.val[i.val] := by rw [hr]
      refine WP.spec_bind (Pₘ := fun q : alloc.vec.Vec Std.Usize × Std.Usize × Std.U64 × Std.Usize =>
          TurnInv ranges.val target.val per_request.val header_cap.val
            (q.1.val.map (fun x => x.val)) i.val q.2.1.val q.2.2.1.val q.2.2.2.val ∧
          Room target.val per_request.val header_cap.val q.2.1.val q.2.2.1.val q.2.2.2.val
            item.val) ?_ ?_
      · -- the batch is closed before the range, or it is not
        have closed : 0 < count.val →
            (do let ends2 ← ends.push i
                ok (ends2, 0#usize, 0#u64, HEADER_START) : Result _) ⦃ q =>
              TurnInv ranges.val target.val per_request.val header_cap.val
                (q.1.val.map (fun x => x.val)) i.val q.2.1.val q.2.2.1.val q.2.2.2.val ∧
              Room target.val per_request.val header_cap.val q.2.1.val q.2.2.1.val q.2.2.2.val
                item.val ⦄ := by
          intro has_ranges
          step as ⟨ ends2, hends2 ⟩
          have header_six := header_start_val
          have pushed := closed_inv ranges.val target.val per_request.val header_cap.val
            (ends.val.map (fun x => x.val)) i.val count.val bytes.val header.val inv has_ranges
          refine ⟨?_, Or.inl rfl⟩
          rw [hends2]
          simpa [header_six] using pushed
        split
        · rename_i has_ranges
          have has_ranges : 0 < count.val := by scalar_tac
          split
          · exact closed has_ranges
          · rename_i not_enough
            split
            · exact closed has_ranges
            · rename_i not_full
              simp only [lift, Std.bind_ok]
              have sum_is := saturating_add_usize_val header item
              split
              · exact closed has_ranges
              · rename_i fits_header
                have not_enough : ¬ target.val ≤ bytes.val := by scalar_tac
                have not_full : ¬ per_request.val ≤ count.val := by scalar_tac
                have fits_header : ¬ header_cap.val <
                    (core.num.Usize.saturating_add header item).val := by scalar_tac
                simp only [WP.spec_ok]
                refine ⟨inv, Or.inr ⟨by omega, by omega, ?_⟩⟩
                rw [sum_is] at fits_header
                omega
        · rename_i empty
          have empty : count.val = 0 := by scalar_tac
          simp only [WP.spec_ok]
          exact ⟨inv, Or.inl empty⟩
      · -- the range is added to the batch being made
        rintro ⟨ends1, count1, bytes1, header1⟩ ⟨inv1, room1⟩
        simp only at inv1 room1 ⊢
        have added := added_inv ranges.val target.val per_request.val header_cap.val
          (ends1.val.map (fun x => x.val)) i.val count1.val bytes1.val header1.val inv1 below
          (by rw [hitem, is_r] at room1; exact room1) target_fits
        step as ⟨ count2, hcount2 ⟩
        simp only [lift, Std.bind_ok]
        have sum_is := saturating_add_usize_val header1 item
        have difference := saturating_sub_val r.end r.start
        have bytes_is := saturating_add_val bytes1 (core.num.U64.saturating_sub r.end r.start)
        step as ⟨ i3, hi3 ⟩
        have header_val : (core.num.Usize.saturating_add header1 item).val =
            min Std.Usize.max (header1.val + HeaderItem ranges.val[i.val]) := by
          rw [sum_is, hitem, is_r]
        have bytes_val : (core.num.U64.saturating_add bytes1
            (core.num.U64.saturating_sub r.end r.start)).val =
            min Std.U64.max (bytes1.val + BytesOf ranges.val[i.val]) := by
          rw [bytes_is, difference, is_r]
          rfl
        refine ⟨?_, by omega, by omega⟩
        rw [header_val, bytes_val, hi3, hcount2]
        exact added
    · -- every range was read
      rename_i not_below
      have inside := inv.1
      have at_end : i.val = ranges.length := by scalar_tac
      simp only [WP.spec_ok]
      refine ⟨count.val, bytes.val, header.val, ?_, ?_⟩
      · rw [← at_end]; exact inv
      · rw [← at_end]; exact started
  · exact ⟨by simpa [header_start_val] using start_inv ranges.val target.val per_request.val header_cap.val,
      by simp⟩

/-- The last of the cuts, with the number of ranges pushed, is that number. -/
theorem cuts_last_push (E : List Nat) (x : Nat) : (0 :: (E ++ [x])).getLast? = some x := by
  rw [← List.cons_append, List.getLast?_append]
  simp

/-- **`batch_ends` cuts the ranges into good batches.**  It returns, its answer is cuts of the
ranges (`Cuts`), and each batch of the cuts is `BatchOk`.  After the loop, the last range closes the
last batch: the cut after it is the number of ranges, if there are ranges. -/
theorem batch_ends_val (ranges : Slice Span) (target : Std.U64) (per_request header_cap : Std.Usize) :
    batch_ends ranges target per_request header_cap ⦃ ends =>
      Cuts ranges.length (ends.val.map (fun x => x.val)) ∧
      ∀ batch ∈ BatchesOf (ends.val.map (fun x => x.val)),
        BatchOk ranges.val target.val per_request.val header_cap.val batch ⦄ := by
  unfold batch_ends
  step with batch_ends_loop_val ranges target per_request header_cap as ⟨ ends, loop_end ⟩
  obtain ⟨count, bytes, header, inv, started⟩ := loop_end
  step as ⟨ empty, empty_post ⟩
  split
  · -- there are no ranges: there is no cut
    rename_i is_empty
    have no_ranges : ranges.length = 0 := by
      rw [is_empty] at empty_post
      simpa using empty_post.symm
    have no_ranges' : ranges.val.length = 0 := by scalar_tac
    obtain ⟨inside, chain, largest, short, begun, is_count, is_bytes, is_header, closed, current⟩ := inv
    have no_cuts : ends.val.map (fun x => x.val) = [] := by
      apply List.length_eq_zero_iff.mp
      omega
    simp only [WP.spec_ok]
    rw [no_ranges, no_cuts]
    refine ⟨⟨by simp, by simp⟩, by simp [BatchesOf]⟩
  · -- the last batch is closed by the end of the ranges
    rename_i not_empty
    have has_ranges : 0 < ranges.length := by
      have : ¬ ranges.length = 0 := by
        intro none
        rw [none] at empty_post
        simp at empty_post
        simp [empty_post] at not_empty
      omega
    have has_count := started has_ranges
    have room_to_push : ends.val.length < Std.Usize.max := by
      have := inv.2.2.2.1
      have := inv.2.2.2.2.1
      have := inv.2.2.2.2.2.1
      simp only [List.length_map] at *
      scalar_tac
    step as ⟨ ends2, ends2_post ⟩
    have closed := closed_inv ranges.val target.val per_request.val header_cap.val
      (ends.val.map (fun x => x.val)) ranges.length count bytes header inv has_count
    obtain ⟨_, chain, _, _, _, _, _, _, batches_ok, _⟩ := closed
    rw [ends2_post]
    simp only [List.map_append, List.map_cons, List.map_nil]
    have len_is : ranges.len.val = ranges.length := by scalar_tac
    rw [len_is]
    exact ⟨⟨chain, cuts_last_push _ _⟩, batches_ok⟩

end TocCore
