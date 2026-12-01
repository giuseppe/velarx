-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof that `filter` answers `Forwarded` of the message
-- (Spec.lean): the lines that are allowed, each followed by a newline, in order.
--
-- Why it is needed: `filter` reads the message line by line: it finds the end of the line, drops
-- the `\r` that goes with the newline, asks `allowed`, and appends the line.  `Forwarded` is the
-- same cut of the list, a line and the rest.  The proof of the loop keeps, at every round, what
-- was appended so far followed by what `Forwarded` makes of the rest, which is the whole answer.
-- `forwarded_step` is the bridge: what `Forwarded` does with one line, in the places the code
-- works with.
--
-- Read before this file: NotifyCore/Spec.lean, NotifyCore/Scans.lean and NotifyCore/Allows.lean.
--
-- Notation: as in Scans.lean and Allows.lean; `↑x` is the number or the list a value stands for.
import NotifyCore.Allows
open Aeneas Aeneas.Std Result velarx_notify_core
namespace NotifyCore

/-- The loop that copies a line: what it appends to `out` is the bytes of the line from the place `i`. -/
@[step]
theorem copy_loop_answers (line : Slice Std.U8) (out : alloc.vec.Vec Std.U8) (i0 : Std.Usize)
    (inside : i0.val ≤ line.length)
    (room : out.val.length + line.length < Usize.max) :
    filter_loop0_loop0 out line i0 ⦃ r => r.val = out.val ++ line.val.drop i0.val ⦄ := by
  unfold filter_loop0_loop0
  apply loop.spec_decr_nat (fun (q : alloc.vec.Vec Std.U8 × Std.Usize) => line.length - q.2.val)
    (fun (q : alloc.vec.Vec Std.U8 × Std.Usize) =>
      q.2.val ≤ line.length ∧ q.1.val ++ line.val.drop q.2.val = out.val ++ line.val.drop i0.val)
  · rintro ⟨out1, i⟩ ⟨inside_i, same⟩
    simp only at inside_i same ⊢
    unfold filter_loop0_loop0.body
    by_cases below : i.val < line.length
    · have below' : i < Slice.len line := by scalar_tac
      simp only [below', ite_true]
      step as ⟨ b, is_b ⟩
      step as ⟨ out2, is_out2 ⟩
      · have := congrArg List.length same
        simp only [List.length_append, List.length_drop] at this
        have : line.val.length = line.length := rfl
        omega
      step as ⟨ next, is_next ⟩
      have left : line.val.drop i.val = b :: line.val.drop (i.val + 1) := by
        rw [List.drop_eq_getElem_cons (by simpa using below), is_b]
      refine ⟨by scalar_tac, ?_, by scalar_tac⟩
      rw [← same, left, is_out2, is_next]
      simp
    · have below' : ¬ i < Slice.len line := by scalar_tac
      simp only [below', ite_false]
      refine (WP.spec_ok _).mpr ?_
      have : i.val = line.length := by omega
      rw [← same]
      simp [this, Slice.length]
  · exact ⟨inside, rfl⟩


/-- The bytes before the first newline of a list are the first `n` of it, when `n` is the place of
the first newline (or the length). -/
theorem takewhile_is_take (l : List Std.U8) (n : Nat) (fits : n ≤ l.length)
    (before : ∀ k, k < n → ∀ b, l[k]? = some b → b ≠ 10#u8)
    (stop : n < l.length → l[n]? = some 10#u8) :
    l.takeWhile (fun c => c != 10#u8) = l.take n := by
  induction l generalizing n with
  | nil => simp at fits; simp [fits]
  | cons x xs ih =>
    cases n with
    | zero =>
      have := stop (by simp)
      simp only [List.getElem?_cons_zero, Option.some.injEq] at this
      simp [this]
    | succ n =>
      have x_ne : x ≠ 10#u8 := before 0 (by omega) x (by simp)
      have : (x != 10#u8) = true := by simpa using x_ne
      simp only [List.takeWhile_cons, this, ite_true, List.take_succ_cons, List.cons.injEq, true_and]
      exact ih n (by simpa using fits)
        (fun k lt b is_b => before (k + 1) (by omega) b (by simpa using is_b))
        (fun lt => by simpa using stop (by simpa using lt))

open Classical in
/-- **What `Forwarded` does with the line that begins at the place `start`**, in the terms of the
places the code works with: `e` is the place of the newline that ends it (or the length) and `stop`
the place where its text ends (before the `\r` that goes with the newline). -/
theorem forwarded_step (data : List Std.U8) (start e stop : Nat) (inside : start < data.length)
    (from_start : start ≤ e) (fits : e ≤ data.length)
    (before : ∀ k, start ≤ k → k < e → ∀ b, data[k]? = some b → b ≠ 10#u8)
    (newline : e < data.length → data[e]? = some 10#u8)
    (is_stop : stop = if e < data.length ∧ start < e ∧ data[e - 1]? = some 13#u8 then e - 1 else e) :
    Forwarded (data.drop start) =
      (if Allowed ((data.drop start).take (stop - start))
        then (data.drop start).take (stop - start) ++ [10#u8] else []) ++
      Forwarded (data.drop (e + 1)) := by
  have not_empty : data.drop start ≠ [] := by
    intro h; simp at h; omega
  rw [Forwarded]
  simp only [not_empty, ↓reduceDIte]
  have raw : (data.drop start).takeWhile (fun c => c != 10#u8) = (data.drop start).take (e - start) := by
    apply takewhile_is_take
    · simp; omega
    · intro k lt b is_b
      refine before (start + k) (by omega) (by omega) b ?_
      simpa [List.getElem?_drop, Nat.add_comm] using is_b
    · intro lt
      have : e < data.length := by simp at lt; omega
      simpa [List.getElem?_drop, show start + (e - start) = e by omega] using newline this
  have raw_len : ((data.drop start).take (e - start)).length = e - start := by
    simp; omega
  have rest : (data.drop start).drop (e - start + 1) = data.drop (e + 1) := by
    rw [List.drop_drop]; congr 1; omega
  have line : (if e - start < (data.drop start).length ∧
        ((data.drop start).take (e - start)).getLast? = some 13#u8
      then ((data.drop start).take (e - start)).dropLast else (data.drop start).take (e - start)) =
      (data.drop start).take (stop - start) := by
    by_cases c : e < data.length ∧ start < e ∧ data[e - 1]? = some 13#u8
    · have stop_e : stop = e - 1 := by rw [is_stop]; simp [c]
      have c1 : e - start < (data.drop start).length := by
        simp; omega
      have c2 : ((data.drop start).take (e - start)).getLast? = some 13#u8 := by
        rw [List.getLast?_eq_getElem?, raw_len, List.getElem?_take]
        simpa [List.getElem?_drop, show start + (e - start - 1) = e - 1 by omega,
          show e - start - 1 < e - start by omega] using c.2.2
      have := c.1; have := c.2.1
      simp only [c1, c2, and_self, ite_true, List.dropLast_eq_take, List.length_take, List.take_take]
      rw [stop_e]
      congr 1
      simp; omega
    · have stop_e : stop = e := by rw [is_stop]; simp [c]
      have c' : ¬ (e - start < (data.drop start).length ∧
          ((data.drop start).take (e - start)).getLast? = some 13#u8) := by
        rintro ⟨c1, c2⟩
        apply c
        simp at c1
        have pos : start < e := by
          by_contra le
          have : e - start = 0 := by omega
          rw [this] at c2; simp at c2
        refine ⟨by omega, pos, ?_⟩
        rw [List.getLast?_eq_getElem?, raw_len, List.getElem?_take] at c2
        simpa [List.getElem?_drop, show start + (e - start - 1) = e - 1 by omega,
          show e - start - 1 < e - start by omega] using c2
      simp only [c', ite_false, stop_e]
  simp only [raw, raw_len, rest, line]

/-- The place where the text of a line ends: the place of the newline, or the one before when
the byte before the newline is a `\r`. -/
theorem stop_answers (data : Slice Std.U8) (start e : Std.Usize) (from_start : start.val ≤ e.val) :
    (if e < data.len then
        if e > start then do
          let i2 ← e - 1#usize
          let i3 ← data.index_usize i2
          if i3 = 13#u8 then ok i2 else ok e
        else ok e
      else ok e : Result Std.Usize) ⦃ stop =>
      stop.val = if e.val < data.length ∧ start.val < e.val ∧ data.val[e.val - 1]? = some 13#u8
        then e.val - 1 else e.val ⦄ := by
  by_cases lt : e.val < data.length
  · have lt' : e < data.len := by scalar_tac
    simp only [lt', ite_true]
    by_cases gt : start.val < e.val
    · have gt' : e > start := by scalar_tac
      simp only [gt', ite_true]
      step as ⟨ i2, is_i2 ⟩
      step as ⟨ i3, is_i3 ⟩
      have get : data.val[e.val - 1]? = some i3 := by
        have idx : i2.val < data.val.length := by simp [Slice.length] at lt; omega
        rw [is_i3, ← List.getElem?_eq_getElem idx, is_i2]
      by_cases is_cr : i3 = 13#u8
      · simp only [is_cr, ite_true]
        refine (WP.spec_ok _).mpr ?_
        simp [lt, gt, get, is_cr, is_i2]
      · simp only [is_cr, ite_false]
        refine (WP.spec_ok _).mpr ?_
        have : ¬ data.val[e.val - 1]? = some 13#u8 := by rw [get]; simpa using is_cr
        simp [this]
    · have gt' : ¬ e > start := by scalar_tac
      simp only [gt', ite_false]
      refine (WP.spec_ok _).mpr ?_
      simp [gt]
  · have lt' : ¬ e < data.len := by scalar_tac
    simp only [lt', ite_false]
    refine (WP.spec_ok _).mpr ?_
    simp [lt]

theorem filter_loop_answers (data : Slice Std.U8) (small : data.length < Usize.max / 2)
    (out0 : alloc.vec.Vec Std.U8) (from0 : Std.Usize) (inside0 : from0.val ≤ data.length + 1)
    (room0 : out0.val.length ≤ from0.val)
    (so_far : out0.val ++ Forwarded (data.val.drop from0.val) = Forwarded data.val) :
    filter_loop0 data out0 from0 ⦃ out => out.val = Forwarded data.val ⦄ := by
  unfold filter_loop0
  apply loop.spec_decr_nat
    (fun (q : alloc.vec.Vec Std.U8 × Std.Usize) => data.length + 1 - q.2.val)
    (fun (q : alloc.vec.Vec Std.U8 × Std.Usize) =>
      q.2.val ≤ data.length + 1 ∧ q.1.val.length ≤ q.2.val ∧
        q.1.val ++ Forwarded (data.val.drop q.2.val) = Forwarded data.val)
  · rintro ⟨out, start⟩ ⟨inside, room, so_far⟩
    simp only at inside room so_far ⊢
    unfold filter_loop0.body
    by_cases below : start.val < data.length
    · have below' : start < Slice.len data := by scalar_tac
      simp only [below', ite_true]
      step as ⟨ e, from_start, fits, before, newline ⟩
      refine WP.spec_bind (stop_answers data start e from_start) ?_
      intro stop is_stop
      have stop_range : start.val ≤ stop.val ∧ stop.val ≤ e.val := by
        rw [is_stop]; split <;> omega
      step as ⟨ line, is_line, line_len ⟩
      have line_val : line.val = (data.val.drop start.val).take (stop.val - start.val) := by
        rw [is_line]; simp [List.slice]
      have line_short : line.length ≤ e.val - start.val := by
        simp only [Slice.length, line_val, List.length_take, List.length_drop]; omega
      step as ⟨ b, is_b ⟩
      have next_ok : e.val + 1 ≤ data.length + 1 := by omega
      have step_eq := forwarded_step data.val start.val e.val stop.val (by simpa using below) from_start
        fits before newline is_stop
      by_cases allowed_line : b = true
      · simp only [allowed_line, ite_true]
        have is_allowed : Allowed line.val := is_b.mp allowed_line
        step as ⟨ out1, is_out1 ⟩
        step as ⟨ out2, is_out2 ⟩
        step as ⟨ next, is_next ⟩
        have lr : line.val.length = line.length := rfl
        have hA : Allowed ((data.val.drop start.val).take (stop.val - start.val)) := line_val ▸ is_allowed
        refine ⟨by scalar_tac, ?_, ?_, by scalar_tac⟩
        · rw [is_out2, is_out1]; simp only [List.length_append, List.drop_zero, List.length_singleton]; omega
        · rw [is_out2, is_out1, is_next]
          rw [step_eq] at so_far
          simp only [hA, ite_true] at so_far
          simpa [line_val, List.append_assoc] using so_far
      · simp only [allowed_line, Bool.false_eq_true, ↓reduceIte]
        have not_allowed : ¬ Allowed line.val := fun h => allowed_line (is_b.mpr h)
        step as ⟨ next, is_next ⟩
        refine ⟨by scalar_tac, ?_, ?_, by scalar_tac⟩
        · omega
        · rw [is_next]
          rw [line_val] at not_allowed
          rw [step_eq] at so_far
          simp only [not_allowed, ite_false] at so_far
          simpa using so_far
    · have below' : ¬ start < Slice.len data := by scalar_tac
      simp only [below', ite_false]
      refine (WP.spec_ok _).mpr ?_
      have : data.val.drop start.val = [] := List.drop_eq_nil_of_le (by simp [Slice.length] at below ⊢; omega)
      rw [this, Forwarded] at so_far
      simpa using so_far
  · exact ⟨inside0, room0, so_far⟩

/-- **`filter` answers the lines the container may send**, for every message of fewer than half
of the places of memory (the monitor takes 8192 bytes at most); it always returns. -/
theorem filter_is_the_allowed_lines : FilterIsTheAllowedLines := by
  intro message small
  unfold filter
  refine filter_loop_answers message small _ 0#usize (by simp) (by simp) ?_
  simp [alloc.vec.Vec.new]

end NotifyCore
