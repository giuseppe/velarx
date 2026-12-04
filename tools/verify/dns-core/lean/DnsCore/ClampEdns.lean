-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `clamp_edns` does to the query of a container before it is forwarded
-- to an upstream server: it walks the additional records of the query, lowers the size that the
-- EDNS record offers to at most `max`, and says what size the client takes.
--
-- Why it is needed: the query comes from a container, and `clamp_edns` rewrites its bytes in place:
-- the claim is that it never reads or writes outside the query, never touches the header and the
-- question, changes only a 16-bit number that it lowers to at most `max`, and gives a size from 512
-- to `max`.
--
-- Read before this file: Spec.lean (`ClampEdnsIsBounded`), Words.lean, and `clamp_edns` in lib.rs.
--
-- Notation: as in LabelLoop.lean; `(Bytes q.val)[i]?` is the byte `i` of the query, if there is one.
import DnsCore.Words

open Aeneas Aeneas.Std Result velarx_dns_core

namespace DnsCore

/-- The loop of `clamp_edns` that walks the name of a record goes forward, and stays inside the
query when it says that it has read the name: the place where it ends is not before the place where
it began, and, if it did not fail, not past the end of the query. -/
theorem clamp_name_loop_stays_inside (query : Slice Std.U8) (pos : Std.Usize) :
    clamp_edns_loop0_loop0 query pos true false ⦃ r =>
      pos.val ≤ r.1.val ∧ (r.2 = true → r.1.val ≤ query.length) ⦄ := by
  unfold clamp_edns_loop0_loop0
  apply loop.spec_decr_nat
    (fun q => if q.2.1 = true ∧ q.2.2 = false then query.length + 1 - q.1.val + 1 else 0)
    (fun q => pos.val ≤ q.1.val ∧ (q.2.1 = true → q.2.2 = false ∨ q.1.val ≤ query.length))
  · rintro ⟨p, ok1, named1⟩ ⟨forward, inside⟩
    simp only at forward inside ⊢
    unfold clamp_edns_loop0_loop0.body
    split
    · rename_i going
      subst going
      split
      · rename_i is_named
        subst is_named
        simp only [WP.spec_ok]
        exact ⟨forward, fun _ => (inside rfl).resolve_left (by simp)⟩
      · rename_i not_named
        simp only [Bool.not_eq_true] at not_named
        subst not_named
        dsimp only
        split
        · rename_i past_the_end
          simp only [WP.spec_ok]
          exact ⟨⟨forward, fun h => by simp at h⟩, by simp⟩
        · rename_i inside_the_query
          step as ⟨ byte, byte_post ⟩
          simp only [lift, bind_ok]
          have len_val : (core.convert.num.FromUsizeU8.from byte).val = byte.val :=
            core.convert.num.FromUsizeU8.from_val_eq byte
          have len_small : (core.convert.num.FromUsizeU8.from byte).val < 256 := by
            have := byte.hBounds
            scalar_tac
          generalize core.convert.num.FromUsizeU8.from byte = len at len_val len_small ⊢
          by_cases is_pointer : len &&& 192#usize = 192#usize
          · simp only [is_pointer, ite_true, bind_ok]
            step as ⟨ room, room_post ⟩
            by_cases too_short : 2#usize > room
            · simp only [too_short, ite_true, WP.spec_ok]
              exact ⟨forward, fun h => by simp at h, by simp⟩
            · simp only [too_short, ite_false]
              step as ⟨ pos1, pos1_post ⟩
              refine ⟨by scalar_tac, fun _ => Or.inr (by scalar_tac), by simp⟩
          · simp only [is_pointer, ite_false]
            step as ⟨ step', step_post ⟩
            step as ⟨ room, room_post ⟩
            by_cases too_short : step' > room
            · simp only [too_short, ite_true, WP.spec_ok]
              exact ⟨forward, fun h => by simp at h, by simp⟩
            · simp only [too_short, ite_false]
              step as ⟨ pos1, pos1_post ⟩
              refine ⟨by scalar_tac, fun _ => Or.inr (by scalar_tac), ?_⟩
              by_cases is_end : len = 0#usize
              · simp [is_end]
              · simp only [is_end, decide_false, ite_true]
                have : 1 ≤ step'.val := by scalar_tac
                scalar_tac
    · rename_i stopped
      simp only [Bool.not_eq_true] at stopped
      subst stopped
      simp only [WP.spec_ok]
      exact ⟨forward, fun h => by simp at h⟩
  · exact ⟨le_refl _, fun _ => Or.inl rfl⟩

/-- The bytes after the number `v` has been written at the place `p`, as `put16` writes it. -/
def Put (bytes : List Nat) (p v : Nat) : List Nat :=
  bytes.take p ++ [v / 256, v % 256] ++ bytes.drop (p + 2)

/-- In plain words: writing two bytes in place does not change the length. -/
theorem put_keeps_the_length (bytes : List Nat) (p v : Nat) (inside : p + 2 ≤ bytes.length) :
    (Put bytes p v).length = bytes.length := by
  simp [Put]
  omega

/-- In plain words: the bytes that are not the two written are the same. -/
theorem put_keeps_the_others (bytes : List Nat) (p v i : Nat) (inside : p + 2 ≤ bytes.length)
    (outside : i < p ∨ p + 2 ≤ i) : (Put bytes p v)[i]? = bytes[i]? := by
  have len_take : (bytes.take p).length = p := by simp; omega
  simp only [Put, List.append_assoc]
  rcases outside with before | after
  · rw [List.getElem?_append_left (by omega), List.getElem?_take_of_lt before]
  · rw [List.getElem?_append_right (by omega)]
    simp only [len_take]
    have : i - p = 2 + (i - p - 2) := by omega
    rw [this]
    simp [List.getElem?_drop]
    congr 1
    omega

/-- In plain words: the two bytes written are the number: `v` read back at `p` is `v`. -/
theorem put_writes_the_number (bytes : List Nat) (p v : Nat) (inside : p + 2 ≤ bytes.length)
    (_small : v < 65536) : Word (Put bytes p v) p = v := by
  have len_take : (bytes.take p).length = p := by simp; omega
  have length_is := put_keeps_the_length bytes p v inside
  have first : (Put bytes p v)[p]? = some (v / 256) := by
    simp only [Put, List.append_assoc]
    rw [List.getElem?_append_right (by omega)]
    simp [len_take]
  have second : (Put bytes p v)[p + 1]? = some (v % 256) := by
    simp only [Put, List.append_assoc]
    rw [List.getElem?_append_right (by omega)]
    simp [len_take]
  simp only [Word, length_is, inside, ite_true, List.getD_eq_getElem?_getD, first, second]
  simp
  omega

/-- In plain words: a number that does not touch the two bytes written is the same. -/
theorem put_keeps_the_other_numbers (bytes : List Nat) (p v q : Nat) (inside : p + 2 ≤ bytes.length)
    (apart : q + 2 ≤ p ∨ p + 2 ≤ q) : Word (Put bytes p v) q = Word bytes q := by
  have length_is := put_keeps_the_length bytes p v inside
  simp only [Word, length_is, List.getD_eq_getElem?_getD]
  rw [put_keeps_the_others bytes p v q inside (by omega),
    put_keeps_the_others bytes p v (q + 1) inside (by omega)]

/-- What the walk of the additional records keeps true of the query as it is rewritten (`q`),
against the query as it came (`b`), when it is at the place `pos` and has not (`ok`) or has failed:
`q` is as long as `b`; the place is not before the end of the question; the bytes before the end of
the question are the same; while the walk goes on, the bytes from the place are the same; and each
byte that is not the same is one of the two of a number that is not more than `max` and not more than
it was, and is the size of an EDNS record lowered to `max` (and, while the walk goes on, that is before
the place). -/
def Kept (b : List Nat) (question_end max : Nat) (q : List Nat) (pos : Nat) (ok : Bool) : Prop :=
  q.length = b.length ∧ question_end ≤ pos ∧
  (∀ i < question_end, q[i]? = b[i]?) ∧
  (ok = true → ∀ i, pos ≤ i → q[i]? = b[i]?) ∧
  (∀ i, q[i]? ≠ b[i]? → ∃ p, p ≤ i ∧ i ≤ p + 1 ∧ (ok = true → p + 2 ≤ pos) ∧
    Word q p ≤ max ∧ Word q p ≤ Word b p ∧ IsAnEdnsSizeLoweredTo b q max p)

/-- What the walk keeps true of the size the client takes: it is 512, or the size of an EDNS record
that the walk has passed (before the place `pos`), lowered to `max`, held at 512 or more. -/
def TakesIs (b : List Nat) (question_end max : Nat) (q : List Nat) (pos : Nat) (ok : Bool)
    (takes : Nat) : Prop :=
  takes = 512 ∨ ∃ p, question_end + 2 ≤ p ∧ (ok = true → p + 2 ≤ pos) ∧ p + 2 ≤ q.length ∧
    IsAnEdnsSizeLoweredTo b q max p ∧ takes = Nat.max 512 (Word q p)

/-- When the walk goes on to a later place the size taken is still the one. -/
theorem takes_when_the_walk_goes_on (b : List Nat) (question_end max : Nat) (q : List Nat)
    (pos pos' takes : Nat) (ok : Bool) (taken : TakesIs b question_end max q pos ok takes)
    (later : pos ≤ pos') : TakesIs b question_end max q pos' ok takes := by
  rcases taken with first | ⟨p, low, high, inside, lowered, is_takes⟩
  · exact Or.inl first
  · exact Or.inr ⟨p, low, fun h => by have := high h; omega, inside, lowered, is_takes⟩

/-- When the walk stops the size taken is still the one, wherever it stopped. -/
theorem takes_when_the_walk_stops (b : List Nat) (question_end max : Nat) (q : List Nat)
    (pos pos' takes : Nat) (ok : Bool) (taken : TakesIs b question_end max q pos ok takes) :
    TakesIs b question_end max q pos' false takes := by
  rcases taken with first | ⟨p, low, _, inside, lowered, is_takes⟩
  · exact Or.inl first
  · exact Or.inr ⟨p, low, fun h => by simp at h, inside, lowered, is_takes⟩

/-- When the walk goes forward (without a write) it keeps what it kept. -/
theorem kept_when_the_walk_goes_forward (b : List Nat) (question_end max : Nat) (q : List Nat)
    (pos pos' : Nat) (kept : Kept b question_end max q pos true) (forward : pos ≤ pos') :
    Kept b question_end max q pos' true := by
  obtain ⟨length_is, after_the_question, before, same_after, changed⟩ := kept
  refine ⟨length_is, by omega, before, fun _ i later => same_after rfl i (by omega), ?_⟩
  intro i differs
  obtain ⟨p, low, high, stops, lowered, was, lowered_edns⟩ := changed i differs
  exact ⟨p, low, high, fun ok => by have := stops ok; omega, lowered, was, lowered_edns⟩

/-- When the walk stops it keeps what it kept, wherever it stopped. -/
theorem kept_when_the_walk_stops (b : List Nat) (question_end max : Nat) (q : List Nat)
    (pos pos' : Nat) (ok : Bool) (kept : Kept b question_end max q pos ok)
    (after_the_question : question_end ≤ pos') : Kept b question_end max q pos' false := by
  obtain ⟨length_is, _, before, _, changed⟩ := kept
  refine ⟨length_is, after_the_question, before, fun h => by simp at h, ?_⟩
  intro i differs
  obtain ⟨p, low, high, _, lowered, was, lowered_edns⟩ := changed i differs
  exact ⟨p, low, high, fun h => by simp at h, lowered, was, lowered_edns⟩

/-- In plain words: if two messages of the same length have the same two bytes at `k`, the number at
`k` is the same. -/
theorem same_bytes_same_number (q b : List Nat) (k : Nat) (same_length : q.length = b.length)
    (first : q[k]? = b[k]?) (second : q[k + 1]? = b[k + 1]?) : Word q k = Word b k := by
  simp only [Word, same_length, List.getD_eq_getElem?_getD, first, second]

/-- When the walk writes the lowered size (and goes on), the size taken is that size, held at 512
or more. -/
theorem takes_after_the_write (b : List Nat) (question_end max : Nat) (q : List Nat)
    (pos1 pos2 v takes : Nat) (kept : Kept b question_end max q pos1 true)
    (room : pos1 + 10 ≤ q.length) (edns : Word b pos1 = 41)
    (is_min : v = min (Word q (pos1 + 2)) max) (fits : v < 65536) (later : pos1 + 10 ≤ pos2)
    (is_takes : takes = Nat.max 512 v) :
    TakesIs b question_end max (Put q (pos1 + 2) v) pos2 true takes := by
  obtain ⟨length_is, after_the_question, before, same_after, changed⟩ := kept
  have inside : pos1 + 2 + 2 ≤ q.length := by omega
  have same : Word q (pos1 + 2) = Word b (pos1 + 2) :=
    same_bytes_same_number q b _ length_is (same_after rfl _ (by omega)) (same_after rfl _ (by omega))
  refine Or.inr ⟨pos1 + 2, by omega, fun _ => by omega, ?_, ⟨by omega, by simpa using edns, ?_⟩, ?_⟩
  · rw [put_keeps_the_length _ _ _ inside]; omega
  · rw [put_writes_the_number _ _ _ inside (by omega)]; omega
  · rw [put_writes_the_number _ _ _ inside (by omega)]; exact is_takes

/-- When the walk writes the lowered size (and goes on), it keeps what it kept. -/
theorem kept_after_the_write (b : List Nat) (question_end max : Nat) (q : List Nat)
    (pos1 pos2 v : Nat) (kept : Kept b question_end max q pos1 true)
    (room : pos1 + 10 ≤ q.length) (edns : Word b pos1 = 41)
    (is_min : v = min (Word q (pos1 + 2)) max)
    (fits : v < 65536) (later : pos1 + 10 ≤ pos2) :
    Kept b question_end max (Put q (pos1 + 2) v) pos2 true := by
  obtain ⟨length_is, after_the_question, before, same_after, changed⟩ := kept
  have inside : pos1 + 2 + 2 ≤ q.length := by omega
  have small : v ≤ max := by omega
  have lowered : v ≤ Word q (pos1 + 2) := by omega
  refine ⟨?_, by omega, ?_, ?_, ?_⟩
  · rw [put_keeps_the_length _ _ _ inside, length_is]
  · intro i small_i
    rw [put_keeps_the_others _ _ _ _ inside (Or.inl (by omega))]
    exact before i small_i
  · intro _ i later_i
    rw [put_keeps_the_others _ _ _ _ inside (Or.inr (by omega))]
    exact same_after rfl i (by omega)
  · intro i differs
    by_cases written : pos1 + 2 ≤ i ∧ i ≤ pos1 + 3
    · have same : Word q (pos1 + 2) = Word b (pos1 + 2) :=
        same_bytes_same_number q b _ length_is (same_after rfl _ (by omega))
          (same_after rfl _ (by omega))
      refine ⟨pos1 + 2, written.1, by omega, fun _ => by omega, ?_, ?_, ?_⟩
      · rw [put_writes_the_number _ _ _ inside (by omega)]
        exact small
      · rw [put_writes_the_number _ _ _ inside (by omega)]
        omega
      · refine ⟨by omega, by simpa using edns, ?_⟩
        rw [put_writes_the_number _ _ _ inside (by omega)]
        omega
    · have outside : i < pos1 + 2 ∨ pos1 + 2 + 2 ≤ i := by omega
      rw [put_keeps_the_others _ _ _ _ inside outside] at differs
      obtain ⟨p, low, high, stops, lowered', was, lowered_edns⟩ := changed i differs
      have apart : p + 2 ≤ pos1 + 2 := by have := stops rfl; omega
      refine ⟨p, low, high, fun _ => by have := stops rfl; omega, ?_, ?_, ?_⟩
      · rw [put_keeps_the_other_numbers _ _ _ _ inside (Or.inl apart)]
        exact lowered'
      · rw [put_keeps_the_other_numbers _ _ _ _ inside (Or.inl apart)]
        exact was
      · obtain ⟨two, is_opt, size⟩ := lowered_edns
        exact ⟨two, is_opt, by rw [put_keeps_the_other_numbers _ _ _ _ inside (Or.inl apart)]; exact size⟩

/-- The end of a turn of the loop over the additional records: the length of the data of the record is
read, and the walk goes to the next record (when the data is inside the query) or stops (when it is
not).  The query is the one after the write (or not), and it keeps what the walk keeps. -/
theorem clamp_turn_ends (query : Slice Std.U8) (question_end : Std.Usize) (max ar : Std.U16)
    (q1 : Slice Std.U8) (takes1 : Std.U16) (pos1 : Std.Usize) (k : Std.U16) (k_lt : k.val < ar.val)
    (room : pos1.val + 10 ≤ q1.length) (takes_low : 512 ≤ takes1.val) (takes_high : takes1.val ≤ max.val)
    (kept_after : ∀ pos2, pos1.val + 10 ≤ pos2 →
      Kept (Bytes query.val) question_end.val max.val (Bytes q1.val) pos2 true)
    (kept_stops : Kept (Bytes query.val) question_end.val max.val (Bytes q1.val) pos1.val false)
    (takes_after : ∀ pos2, pos1.val + 10 ≤ pos2 →
      TakesIs (Bytes query.val) question_end.val max.val (Bytes q1.val) pos2 true takes1.val)
    (takes_stops : TakesIs (Bytes query.val) question_end.val max.val (Bytes q1.val) pos1.val false
      takes1.val) :
    (do
      let i ← pos1 + 8#usize
      let o1 ← get16 q1 i
      let i3 ← q1.len - pos1
      let i4 ← i3 - 10#usize
      if core.convert.num.FromUsizeU16.from (core.option.Option.unwrap_or o1 0#u16) > i4 then
        ok (ControlFlow.cont (q1, takes1, pos1, k, false))
      else do
        let i5 ← 10#usize + core.convert.num.FromUsizeU16.from (core.option.Option.unwrap_or o1 0#u16)
        let pos2 ← pos1 + i5
        let k1 ← k + 1#u16
        ok (ControlFlow.cont (q1, takes1, pos2, k1, true))) ⦃
      (r : ControlFlow (Slice Std.U8 × Std.U16 × Std.Usize × Std.U16 × Bool)
        (Std.U16 × Slice Std.U8)) =>
      match r with
      | ControlFlow.done _ => False
      | ControlFlow.cont x' =>
        Kept (Bytes query.val) question_end.val max.val (Bytes x'.1.val) x'.2.2.1.val x'.2.2.2.2 ∧
          TakesIs (Bytes query.val) question_end.val max.val (Bytes x'.1.val) x'.2.2.1.val
            x'.2.2.2.2 x'.2.1.val ∧
          512 ≤ x'.2.1.val ∧ x'.2.1.val ≤ max.val ∧ x'.2.2.2.1.val ≤ ar.val ∧
          (if x'.2.2.2.2 = true then ar.val + 1 - x'.2.2.2.1.val else 0) < ar.val + 1 - k.val ⦄ := by
  have usize_big : 1000 ≤ Std.Usize.max := by scalar_tac
  step as ⟨ i, i_post ⟩
  step with get16_reads q1 i as ⟨ o1, read, missing ⟩
  generalize core.convert.num.FromUsizeU16.from (core.option.Option.unwrap_or o1 0#u16) = data
  step as ⟨ i3, i3_post ⟩
  step as ⟨ i4, i4_post ⟩
  split
  · rename_i too_long
    simp only [WP.spec_ok]
    exact ⟨kept_stops, takes_stops, takes_low, takes_high, by scalar_tac, by simp; omega⟩
  · rename_i fits
    step as ⟨ i5, i5_post ⟩
    step as ⟨ pos2, pos2_post ⟩
    step as ⟨ k1, k1_post ⟩
    exact ⟨kept_after pos2.val (by scalar_tac), takes_after pos2.val (by scalar_tac), takes_low, takes_high, by scalar_tac, by simp; scalar_tac⟩

/-- When the walk ends, the size taken is as `ClampedFrom` says. -/
theorem takes_at_the_end (b : List Nat) (question_end max : Nat) (q : List Nat) (pos : Nat)
    (ok : Bool) (takes : Nat) (taken : TakesIs b question_end max q pos ok takes)
    (length_is : q.length = b.length) :
    takes = 512 ∨ ∃ p, question_end + 2 ≤ p ∧ p + 2 ≤ b.length ∧
      IsAnEdnsSizeLoweredTo b q max p ∧ takes = Nat.max 512 (Word q p) := by
  rcases taken with first | ⟨p, low, _, inside, lowered, is_takes⟩
  · exact Or.inl first
  · exact Or.inr ⟨p, low, by omega, lowered, is_takes⟩

/-- The loop of `clamp_edns` over the additional records leaves the query clamped
(`ClampedFrom`): it keeps `Kept`, the size taken from 512 to `max`, and ends. -/
theorem clamp_records_loop_clamps (query : Slice Std.U8) (question_end : Std.Usize)
    (max ar : Std.U16) (big_enough : 512 ≤ max.val) :
    clamp_edns_loop0 query max MIN_ANSWER ar question_end 0#u16 true ⦃ r =>
      ClampedFrom (Bytes query.val) (Bytes r.2.val) question_end.val max.val r.1.val ⦄ := by
  have min_answer : MIN_ANSWER.val = 512 := by simp [global_simps]
  unfold clamp_edns_loop0
  apply loop.spec_decr_nat (fun q => if q.2.2.2.2 = true then ar.val + 1 - q.2.2.2.1.val else 0)
    (fun q => Kept (Bytes query.val) question_end.val max.val (Bytes q.1.val) q.2.2.1.val q.2.2.2.2 ∧
      TakesIs (Bytes query.val) question_end.val max.val (Bytes q.1.val) q.2.2.1.val q.2.2.2.2
        q.2.1.val ∧
      512 ≤ q.2.1.val ∧ q.2.1.val ≤ max.val ∧ q.2.2.2.1.val ≤ ar.val)
  · rintro ⟨q, takes, pos, k, ok⟩ ⟨kept, taken, takes_low, takes_high, k_le⟩
    simp only at kept taken takes_low takes_high k_le ⊢
    unfold clamp_edns_loop0.body
    split
    · rename_i going
      subst going
      split
      · rename_i more
        step with clamp_name_loop_stays_inside q pos as ⟨ pos1, ok2, forward, inside ⟩
        by_cases ok2_true : ok2 = true
        · simp only [ok2_true, ite_true]
          have pos1_le : pos1.val ≤ q.length := inside ok2_true
          step as ⟨ i1, i1_post ⟩
          by_cases short : i1 < 10#usize
          · simp only [short, ite_true, bind_ok, Bool.false_eq_true, ite_false, WP.spec_ok]
            exact ⟨kept_when_the_walk_stops _ _ _ _ pos pos1 true kept
              (by have := kept.2.1; omega),
              takes_when_the_walk_stops _ _ _ _ _ _ _ _ taken, takes_low, takes_high, k_le,
              by simp; omega⟩
          · simp only [short, ite_false, ite_true, bind_ok]
            have room : pos1.val + 10 ≤ q.length := by scalar_tac
            have kept1 := kept_when_the_walk_goes_forward _ _ _ _ pos.val pos1.val kept forward
            have taken1 := takes_when_the_walk_goes_on _ _ _ _ _ _ _ _ taken forward
            have kept_stops : Kept (Bytes query.val) question_end.val max.val (Bytes q.val) pos1.val
                false := kept_when_the_walk_stops _ _ _ _ _ _ true kept1
              (by have := kept1.2.1; omega)
            step with get16_reads q pos1 as ⟨ o, ty_read, ty_missing ⟩
            cases o with
            | none => exact absurd (by omega) (ty_missing rfl)
            | some ty =>
              dsimp only
              split
              · rename_i is_opt
                have edns : Word (Bytes query.val) pos1.val = 41 := by
                  obtain ⟨_, ty_val⟩ := ty_read _ rfl
                  have same := same_bytes_same_number (Bytes q.val) (Bytes query.val) pos1.val
                    kept1.1 (kept1.2.2.2.1 rfl _ le_rfl) (kept1.2.2.2.1 rfl _ (by omega))
                  rw [← same, ← ty_val]
                  rfl
                simp only [lift, bind_ok, ite_true]
                step as ⟨ i2, i2_post ⟩
                step with get16_reads q i2 as ⟨ o1, read2, missing2 ⟩
                cases o1 with
                | none => exact absurd (by scalar_tac) (missing2 rfl)
                | some offered =>
                  obtain ⟨_, offered_is⟩ := read2 offered rfl
                  simp only [core.option.Option.unwrap_or_some]
                  have e1 : (if offered > max then (ok max : Result Std.U16) else ok offered) =
                      ok (if offered > max then max else offered) := by split <;> rfl
                  rw [e1]
                  simp only [bind_ok]
                  have e2 : ∀ v : Std.U16, (if v < MIN_ANSWER then (ok MIN_ANSWER : Result Std.U16)
                      else ok v) = ok (if v < MIN_ANSWER then MIN_ANSWER else v) := by
                    intro v; split <;> rfl
                  rw [e2]
                  simp only [bind_ok]
                  have offered1_le_max : (if offered > max then max else offered).val ≤ max.val := by
                    split <;> scalar_tac
                  have offered1_le_offered : (if offered > max then max else offered).val ≤ offered.val := by
                    split <;> scalar_tac
                  have offered1_is : (if offered > max then max else offered).val =
                      min offered.val max.val := by
                    split <;> scalar_tac
                  generalize (if offered > max then max else offered) = offered1 at *
                  have takes2_facts : 512 ≤ (if offered1 < MIN_ANSWER then MIN_ANSWER else offered1).val ∧
                      (if offered1 < MIN_ANSWER then MIN_ANSWER else offered1).val ≤ max.val := by
                    by_cases small : offered1 < MIN_ANSWER
                    · simp only [small, ite_true]
                      exact ⟨by rw [min_answer], by rw [min_answer]; exact big_enough⟩
                    · simp only [small, ite_false]
                      refine ⟨by scalar_tac, offered1_le_max⟩
                  have takes2_is : (if offered1 < MIN_ANSWER then MIN_ANSWER else offered1).val =
                      Nat.max 512 offered1.val := by
                    by_cases small : offered1 < MIN_ANSWER
                    · simp only [small, ite_true]
                      rw [min_answer]; scalar_tac
                    · simp only [small, ite_false]
                      scalar_tac
                  have takes2_low := takes2_facts.1
                  have takes2_high := takes2_facts.2
                  generalize (if offered1 < MIN_ANSWER then MIN_ANSWER else offered1) = takes2 at *
                  have inside : i2.val + 2 ≤ (Bytes q.val).length := by
                    simp only [bytes_length]
                    scalar_tac
                  step with put16_writes q i2 offered1 (by scalar_tac) as ⟨ q2, q2_post ⟩
                  have q2_put : Bytes q2.val = Put (Bytes q.val) (pos1.val + 2) offered1.val := by
                    rw [q2_post, i2_post]
                    rfl
                  have q2_length : q2.length = q.length := by
                    have := put_keeps_the_length (Bytes q.val) (pos1.val + 2) offered1.val
                      (by simp only [bytes_length]; scalar_tac)
                    rw [← q2_put] at this
                    simpa using this
                  have word_is : Word (Bytes q.val) (pos1.val + 2) = offered.val := by
                    rw [offered_is, i2_post]
                  have after_the_write : ∀ pos2, pos1.val + 10 ≤ pos2 →
                      Kept (Bytes query.val) question_end.val max.val (Bytes q2.val) pos2 true := by
                    intro pos2 later
                    rw [q2_put]
                    exact kept_after_the_write _ _ _ _ pos1.val pos2 offered1.val kept1
                      (by simp only [bytes_length]; scalar_tac) edns
                      (by rw [word_is]; exact offered1_is) (by scalar_tac) later
                  have takes_after_the_write' : ∀ pos2, pos1.val + 10 ≤ pos2 →
                      TakesIs (Bytes query.val) question_end.val max.val (Bytes q2.val) pos2 true
                        takes2.val := by
                    intro pos2 later
                    rw [q2_put]
                    exact takes_after_the_write _ _ _ _ pos1.val pos2 offered1.val takes2.val kept1
                      (by simp only [bytes_length]; scalar_tac) edns
                      (by rw [word_is]; exact offered1_is) (by scalar_tac) later takes2_is
                  refine WP.spec_mono (clamp_turn_ends query question_end max ar q2 takes2 pos1 k
                    (by scalar_tac) (by scalar_tac) takes2_low takes2_high after_the_write
                    (kept_when_the_walk_stops _ _ _ _ _ _ true (after_the_write _ (le_refl _))
                      (by have := kept1.2.1; omega))
                    takes_after_the_write'
                    (takes_when_the_walk_stops _ _ _ _ _ _ _ _ (takes_after_the_write' _ (le_refl _))))
                    (fun r h => ?_)
                  rcases r with cont | done
                  · exact h
                  · exact h.elim
              · rename_i not_opt
                simp only [lift, bind_ok, Bool.false_eq_true, ite_false]
                refine WP.spec_mono (clamp_turn_ends query question_end max ar q takes pos1 k
                  (by scalar_tac) room takes_low takes_high
                  (fun pos2 later => kept_when_the_walk_goes_forward _ _ _ _ pos1.val pos2 kept1
                    (by omega))
                  kept_stops
                  (fun pos2 later => takes_when_the_walk_goes_on _ _ _ _ _ _ _ _ taken1 (by omega))
                  (takes_when_the_walk_stops _ _ _ _ _ _ _ _ taken1)) (fun r h => ?_)
                rcases r with cont | done
                · exact h
                · exact h.elim
        · simp only [Bool.not_eq_true] at ok2_true
          simp only [ok2_true, Bool.false_eq_true, ite_false, bind_ok, WP.spec_ok]
          exact ⟨kept_when_the_walk_stops _ _ _ _ pos pos1 true kept
            (by have := kept.2.1; omega), takes_when_the_walk_stops _ _ _ _ _ _ _ _ taken,
            takes_low, takes_high, k_le, by simp; omega⟩
      · rename_i no_more
        simp only [WP.spec_ok]
        obtain ⟨length_is, _, before, _, changed⟩ := kept
        refine ⟨takes_low, takes_high, by simpa using length_is, before, fun i differs => ?_,
          takes_at_the_end _ _ _ _ _ _ _ taken length_is⟩
        obtain ⟨p, low, high, _, lowered, was, lowered_edns⟩ := changed i differs
        exact ⟨p, low, high, lowered, was, lowered_edns⟩
    · rename_i stopped
      simp only [Bool.not_eq_true] at stopped
      subst stopped
      simp only [WP.spec_ok]
      obtain ⟨length_is, _, before, _, changed⟩ := kept
      refine ⟨takes_low, takes_high, by simpa using length_is, before, fun i differs => ?_,
        takes_at_the_end _ _ _ _ _ _ _ taken length_is⟩
      obtain ⟨p, low, high, _, lowered, was, lowered_edns⟩ := changed i differs
      exact ⟨p, low, high, lowered, was, lowered_edns⟩
  · refine ⟨⟨by simp, le_refl _, ?_, ?_, ?_⟩, Or.inl (by rw [min_answer]), by rw [min_answer],
      by rw [min_answer]; exact big_enough, by simp⟩
    · intro i small; rfl
    · intro _ i _; rfl
    · intro i differs; exact absurd rfl differs

/-- A query that is left as it is, with the size 512 taken, is clamped. -/
theorem a_query_left_as_it_is (query : Slice Std.U8) (question_end : Std.Usize) (max : Std.U16)
    (big_enough : 512 ≤ max.val) :
    ClampedFrom (Bytes query.val) (Bytes query.val) question_end.val max.val MIN_ANSWER.val := by
  have min_answer : MIN_ANSWER.val = 512 := by simp [global_simps]
  exact ⟨by rw [min_answer], by rw [min_answer]; exact big_enough, rfl, fun _ _ => rfl,
    fun i differs => absurd rfl differs, Or.inl (by rw [min_answer])⟩

/-- **`clamp_edns` lowers the size an EDNS record offers, and nothing else** (Spec.lean). -/
theorem clamp_edns_lowers_the_size (query : Slice Std.U8) (question_end : Std.Usize)
    (max : Std.U16) (big_enough : 512 ≤ max.val) :
    clamp_edns query question_end max ⦃ r =>
      ClampedFrom (Bytes query.val) (Bytes r.2.val) question_end.val max.val r.1.val ⦄ := by
  unfold clamp_edns
  have left_alone := a_query_left_as_it_is query question_end max big_enough
  step with get16_reads query 6#usize as ⟨ o, an_read, an_missing ⟩
  step with get16_reads query 8#usize as ⟨ o1, ns_read, ns_missing ⟩
  step with get16_reads query 10#usize as ⟨ o2, ar_read, ar_missing ⟩
  cases o with
  | none => simpa using left_alone
  | some an =>
    cases o1 with
    | none => simpa using left_alone
    | some ns =>
      cases o2 with
      | none => simpa using left_alone
      | some ar =>
        dsimp only
        split
        · simpa using left_alone
        · split
          · simpa using left_alone
          · exact clamp_records_loop_clamps query question_end max ar big_enough

end DnsCore
