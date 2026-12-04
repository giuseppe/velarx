-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `clamp_edns` does to the query of a container before it is forwarded to an
-- upstream server, as `ClampedFrom` of Spec.lean says: it walks the additional records of the query,
-- lowers the size that each EDNS record offers to at most `max`, and says what size the client takes.
--
-- Why it is needed: the query comes from a container, and `clamp_edns` rewrites its bytes in place: the
-- claim is that it changes the size fields of the EDNS records that the walk meets (found by their names,
-- headers and lengths of data, as the wire format says) and no other byte, to exactly the offered size
-- or the limit, and gives the size of the last one, held at 512 or more.
--
-- Read before this file: Spec.lean (`ClampedFrom`), ClampQ.lean (what the loop keeps), and
-- `clamp_edns` in lib.rs.
--
-- Notation: as in LabelLoop.lean; `Bytes q.val` is the query as a list of numbers.
import DnsCore.ClampQ

open Aeneas Aeneas.Std Result velarx_dns_core

namespace DnsCore

/-- The loop of `clamp_edns` that walks the name of a record is `NameEnd` (Spec.lean): it goes forward,
and when it says that it has read the name, the place where it ends is where the name ends, inside the
query; when it fails, the name does not end. -/
theorem clamp_name_loop_stays_inside (query : Slice Std.U8) (pos : Std.Usize) :
    clamp_edns_loop0_loop0 query pos true false ⦃ r =>
      pos.val ≤ r.1.val ∧ (r.2 = true → r.1.val ≤ query.length ∧
        NameEnd (Bytes query.val) pos.val = some r.1.val) ∧
      (r.2 = false → NameEnd (Bytes query.val) pos.val = none) ⦄ := by
  unfold clamp_edns_loop0_loop0
  apply loop.spec_decr_nat
    (fun q => if q.2.1 = true ∧ q.2.2 = false then query.length + 1 - q.1.val + 1 else 0)
    (fun q => pos.val ≤ q.1.val ∧ (q.2.1 = true → q.2.2 = false ∨ q.1.val ≤ query.length) ∧
      (q.2.1 = true → q.2.2 = false → NameEnd (Bytes query.val) pos.val = NameEnd (Bytes query.val) q.1.val) ∧
      (q.2.1 = true → q.2.2 = true → NameEnd (Bytes query.val) pos.val = some q.1.val) ∧
      (q.2.1 = false → NameEnd (Bytes query.val) pos.val = none))
  · rintro ⟨p, ok1, named1⟩ ⟨forward, inside, hA, hB, hC⟩
    simp only at forward inside hA hB hC ⊢
    unfold clamp_edns_loop0_loop0.body
    split
    · rename_i going
      subst going
      split
      · rename_i is_named
        subst is_named
        simp only [WP.spec_ok]
        exact ⟨forward, fun _ => ⟨(inside rfl).resolve_left (by simp), hB rfl rfl⟩, fun h => by simp at h⟩
      · rename_i not_named
        simp only [Bool.not_eq_true] at not_named
        subst not_named
        dsimp only
        split
        · rename_i past_the_end
          simp only [WP.spec_ok]
          have hout : NameEnd (Bytes query.val) p = none := name_end_out _ _ (by
            simp only [bytes_length]; scalar_tac)
          and_intros
          · exact forward
          · intro h; simp at h
          · intro h; simp at h
          · intro h; simp at h
          · intro _; rw [hA rfl rfl, hout]
          · simp
        · rename_i inside_the_query
          step as ⟨ byte, byte_post ⟩
          simp only [lift, bind_ok]
          have len_val : (core.convert.num.FromUsizeU8.from byte).val = byte.val :=
            core.convert.num.FromUsizeU8.from_val_eq byte
          have len_small : (core.convert.num.FromUsizeU8.from byte).val < 256 := by
            have := byte.hBounds
            scalar_tac
          have hbq : (Bytes query.val)[p.val]? = some byte.val := by
            simp only [Bytes, List.getElem?_map]
            rw [byte_post]
            simp [List.getElem?_eq_getElem (by scalar_tac : p.val < query.val.length)]
          generalize core.convert.num.FromUsizeU8.from byte = len at len_val len_small ⊢
          have hlen_b : (Bytes query.val).length = query.length := by simp [bytes_length]
          have hand := and_192 len.val len_small
          by_cases is_pointer : len &&& 192#usize = 192#usize
          · have hge : 192 ≤ byte.val := by
              rw [← len_val]; apply hand.mp; simpa using congrArg (·.val) is_pointer
            simp only [is_pointer, ite_true, bind_ok]
            step as ⟨ room, room_post ⟩
            have hne := name_end_pointer (Bytes query.val) p.val byte.val hbq hge
            by_cases too_short : 2#usize > room
            · simp only [too_short, ite_true, WP.spec_ok]
              and_intros
              · exact forward
              · intro h; simp at h
              · intro h; simp at h
              · intro h; simp at h
              · intro _
                rw [hA rfl rfl, hne]
                have : ¬ (p.val + 2 ≤ (Bytes query.val).length) := by
                  rw [hlen_b]; scalar_tac
                rw [if_neg this]
              · simp
            · simp only [too_short, ite_false]
              step as ⟨ pos1, pos1_post ⟩
              have hle : p.val + 2 ≤ query.length := by scalar_tac
              and_intros
              · scalar_tac
              · intro _; exact Or.inr (by scalar_tac)
              · intro _ h; simp at h
              · intro _ _
                rw [hA rfl rfl, hne, if_pos (by rw [hlen_b]; exact hle), pos1_post]
              · intro h; simp at h
              · simp
          · have hlt : ¬ 192 ≤ byte.val := by
              intro h; apply is_pointer
              have := hand.mpr (by rw [len_val]; exact h)
              exact UScalar.eq_of_val_eq (by simpa using this)
            simp only [is_pointer, ite_false]
            step as ⟨ step', step_post ⟩
            step as ⟨ room, room_post ⟩
            by_cases too_short : step' > room
            · simp only [too_short, ite_true, WP.spec_ok]
              and_intros
              · exact forward
              · intro h; simp at h
              · intro h; simp at h
              · intro h; simp at h
              · intro _
                rw [hA rfl rfl]
                by_cases hz : byte.val = 0
                · exfalso; scalar_tac
                · rw [name_end_label _ _ _ hbq hlt hz, if_neg]
                  rw [hlen_b]; scalar_tac
              · simp
            · simp only [too_short, ite_false]
              step as ⟨ pos1, pos1_post ⟩
              by_cases is_end : len = 0#usize
              · have hz : byte.val = 0 := by rw [← len_val]; simp [is_end]
                simp only [is_end, decide_true]
                and_intros
                · scalar_tac
                · intro _; exact Or.inr (by scalar_tac)
                · intro _ h; simp at h
                · intro _ _
                  rw [hA rfl rfl, name_end_root _ _ _ hbq hlt hz]
                  simp [pos1_post, step_post, is_end]
                · intro h; simp at h
                · simp
              · have hz : byte.val ≠ 0 := by
                  intro h; apply is_end; exact UScalar.eq_of_val_eq (by rw [len_val, h]; rfl)
                simp only [is_end, decide_false]
                and_intros
                · scalar_tac
                · intro _; exact Or.inr (by scalar_tac)
                · intro _ _
                  rw [hA rfl rfl, name_end_label _ _ _ hbq hlt hz, if_pos (by rw [hlen_b]; scalar_tac)]
                  congr 1; scalar_tac
                · intro _ h; simp at h
                · intro h; simp at h
                · simp; scalar_tac
    · rename_i stopped
      simp only [Bool.not_eq_true] at stopped
      subst stopped
      simp only [WP.spec_ok]
      exact ⟨forward, fun h => by simp at h, fun _ => hC rfl⟩
  · exact ⟨le_refl _, fun _ => Or.inl rfl, fun _ _ => rfl, fun _ h => by simp at h, fun h => by simp at h⟩

/-- The end of a turn of the loop over the additional records: the length of the data of the record is
read, and the walk goes to the next record (when the data is inside the query) or stops (when it is
not).  The query is the one after the write (or not); the turn keeps what the loop keeps. -/
theorem clamp_turn_ends (query : Slice Std.U8) (question_end : Std.Usize) (max ar : Std.U16)
    (q0 q1 : Slice Std.U8) (takes0 takes1 : Std.U16) (pos0 pos1 : Std.Usize) (k : Std.U16)
    (har : ar.val = Word (Bytes query.val) 10) (k_lt : k.val < ar.val)
    (old : Qq (Bytes query.val) question_end.val max.val (Bytes q0.val) takes0.val pos0.val k.val true)
    (record : RecordAt (Bytes query.val) pos0.val = some pos1.val)
    (same_length : (Bytes q1.val).length = (Bytes query.val).length)
    (lowered : Lowered (Bytes query.val) question_end.val max.val (Bytes q1.val) takes1.val (k.val + 1))
    (data_same : Word (Bytes q1.val) (pos1.val + 8) = Word (Bytes query.val) (pos1.val + 8))
    (room : pos1.val + 10 ≤ q1.length) :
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
        Qq (Bytes query.val) question_end.val max.val (Bytes x'.1.val) x'.2.1.val x'.2.2.1.val
          x'.2.2.2.1.val x'.2.2.2.2 ∧
          (if x'.2.2.2.2 = true then ar.val + 1 - x'.2.2.2.1.val else 0) < ar.val + 1 - k.val ⦄ := by
  have usize_big : 1000 ≤ Std.Usize.max := by scalar_tac
  have hlen_q1 : q1.length = (Bytes query.val).length := by simpa using same_length
  have hk : k.val < Word (Bytes query.val) 10 := by omega
  step as ⟨ i, i_post ⟩
  step with get16_reads q1 i as ⟨ o1, read, missing ⟩
  have hsome : ∃ v, o1 = some v ∧ v.val = Word (Bytes q1.val) (pos1.val + 8) := by
    cases o1 with
    | none => exact absurd (by scalar_tac) (missing rfl)
    | some v => exact ⟨v, rfl, by have := (read v rfl).2; rw [i_post] at this; exact this⟩
  obtain ⟨v, hv, hvv⟩ := hsome
  subst hv
  simp only [core.option.Option.unwrap_or_some]
  have data_val := core.convert.num.FromUsizeU16.from_val_eq v
  generalize core.convert.num.FromUsizeU16.from v = data at data_val ⊢
  have data_v : data.val = Word (Bytes query.val) (pos1.val + 8) := by
    rw [data_val, hvv, data_same]
  step as ⟨ i3, i3_post ⟩
  step as ⟨ i4, i4_post ⟩
  split
  · rename_i too_long
    simp only [WP.spec_ok]
    refine ⟨?_, by simp; omega⟩
    refine qq_stop _ _ _ _ _ _ _ _ _ _ old hk ?_ same_length lowered
    unfold NextRecord
    rw [record]
    simp only [Option.bind_some]
    rw [if_neg]
    scalar_tac
  · rename_i fits
    step as ⟨ i5, i5_post ⟩
    step as ⟨ pos2, pos2_post ⟩
    step as ⟨ k1, k1_post ⟩
    simp only [WP.spec_ok, ite_true]
    refine ⟨?_, by scalar_tac⟩
    have hnext : NextRecord (Bytes query.val) pos0.val = some pos2.val := by
      unfold NextRecord
      rw [record]
      simp only [Option.bind_some]
      rw [if_pos (by scalar_tac)]
      congr 1
      scalar_tac
    have := qq_cont _ _ _ _ _ _ _ _ _ _ old hk hnext same_length lowered
    simpa [k1_post] using this

/-- A record that the walk cannot read (no name, or too short a header) is not an OPT record: the size
fields stay. -/
theorem rr_succ_none (b : List Nat) (qe max : Nat) (q : List Nat) (takes k pos : Nat)
    (hs : RecordStart b qe k = some pos) (hnone : RecordAt b pos = none)
    (h : Lowered b qe max q takes k) : Lowered b qe max q takes (k + 1) :=
  rr_succ_other b qe max q takes k pos hs (fun ne hne => by rw [hnone] at hne; cases hne) h

/-- The record is read, and when it is an OPT record the size is lowered and the size taken is set:
the loop over the additional records keeps what `Qq` says, and ends. -/
theorem clamp_records_loop_clamps (query : Slice Std.U8) (question_end : Std.Usize)
    (max ar : Std.U16) (big_enough : 512 ≤ max.val) (har : ar.val = Word (Bytes query.val) 10) :
    clamp_edns_loop0 query max MIN_ANSWER ar question_end 0#u16 true ⦃ r =>
      (Bytes r.2.val).length = (Bytes query.val).length ∧
      Lowered (Bytes query.val) question_end.val max.val (Bytes r.2.val) r.1.val (Word (Bytes query.val) 10) ⦄ := by
  have min_answer : MIN_ANSWER.val = 512 := by simp [global_simps]
  unfold clamp_edns_loop0
  apply loop.spec_decr_nat (fun (q : Slice Std.U8 × Std.U16 × Std.Usize × Std.U16 × Bool) => if q.2.2.2.2 = true then ar.val + 1 - q.2.2.2.1.val else 0)
    (fun (q : Slice Std.U8 × Std.U16 × Std.Usize × Std.U16 × Bool) => Qq (Bytes query.val) question_end.val max.val (Bytes q.1.val) q.2.1.val q.2.2.1.val
      q.2.2.2.1.val q.2.2.2.2)
    (fun (r : Std.U16 × Slice Std.U8) => (Bytes r.2.val).length = (Bytes query.val).length ∧
      Lowered (Bytes query.val) question_end.val max.val (Bytes r.2.val) r.1.val (Word (Bytes query.val) 10))
  · rintro ⟨q, takes, pos, k, ok⟩ hQ
    simp only at hQ ⊢
    unfold clamp_edns_loop0.body
    split
    · rename_i going
      subst going
      have hR0 : Lowered (Bytes query.val) question_end.val max.val (Bytes q.val) takes.val k.val := by
        simpa [Kof] using hQ.2.2.2.2.2
      split
      · rename_i more
        have hk : k.val < Word (Bytes query.val) 10 := by scalar_tac
        have hstart := hQ.2.2.2.1 rfl
        have hlenq := hQ.1
        have hsame := qq_same_from _ _ _ _ _ _ _ hQ
        step with clamp_name_loop_stays_inside q pos as ⟨ pos1, ok2, forward, inside, outside ⟩
        have hcongr : NameEnd (Bytes q.val) pos.val = NameEnd (Bytes query.val) pos.val :=
          name_end_congr _ _ hlenq _ _ rfl hsame
        by_cases ok2_true : ok2 = true
        · simp only [ok2_true, ite_true]
          obtain ⟨pos1_le, hname⟩ := inside ok2_true
          have hname' : NameEnd (Bytes query.val) pos.val = some pos1.val := by
            rw [← hcongr]; exact hname
          step as ⟨ i1, i1_post ⟩
          by_cases short : i1 < 10#usize
          · simp only [short, ite_true, bind_ok, Bool.false_eq_true, ite_false, WP.spec_ok]
            have hrnone : RecordAt (Bytes query.val) pos.val = none := by
              unfold RecordAt; rw [hname']; simp only [Option.bind_some]
              rw [if_neg]; simp only [bytes_length] at hlenq ⊢; scalar_tac
            have hnext : NextRecord (Bytes query.val) pos.val = none := by
              unfold NextRecord; rw [hrnone]; rfl
            exact ⟨qq_stop _ _ _ _ _ _ _ _ _ _ hQ hk hnext hlenq
              (rr_succ_none _ _ _ _ _ _ _ hstart hrnone hR0), by simp; scalar_tac⟩
          · simp only [short, ite_false, ite_true, bind_ok]
            have hrec : RecordAt (Bytes query.val) pos.val = some pos1.val := by
              unfold RecordAt; rw [hname']; simp only [Option.bind_some]
              rw [if_pos]; simp only [bytes_length] at hlenq ⊢; scalar_tac
            have room : pos1.val + 10 ≤ q.length := by scalar_tac
            step with get16_reads q pos1 as ⟨ o, ty_read, ty_missing ⟩
            cases o with
            | none => exact absurd (by omega) (ty_missing rfl)
            | some ty =>
              obtain ⟨_, ty_val⟩ := ty_read ty rfl
              have hty : Word (Bytes q.val) pos1.val = Word (Bytes query.val) pos1.val :=
                same_bytes_same_number _ _ _ hlenq (hsame _ (by omega)) (hsame _ (by omega))
              dsimp only
              split
              · rename_i is_opt
                have h41 : Word (Bytes query.val) pos1.val = 41 := by
                  rw [← hty, ← ty_val]; rfl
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
                  have offered1_is : (if offered > max then max else offered).val =
                      min offered.val max.val := by
                    split <;> scalar_tac
                  have offered1_lt : (if offered > max then max else offered).val < 65536 := by
                    have := (if offered > max then max else offered).hBounds
                    simp only [UScalarTy.numBits] at this
                    scalar_tac
                  generalize (if offered > max then max else offered) = offered1 at *
                  have takes2_is : (if offered1 < MIN_ANSWER then MIN_ANSWER else offered1).val =
                      Nat.max 512 offered1.val := by
                    by_cases small : offered1 < MIN_ANSWER
                    · simp only [small, ite_true]
                      rw [min_answer]; scalar_tac
                    · simp only [small, ite_false]
                      scalar_tac
                  generalize (if offered1 < MIN_ANSWER then MIN_ANSWER else offered1) = takes2 at *
                  have inside : i2.val + 2 ≤ (Bytes q.val).length := by
                    simp only [bytes_length]
                    scalar_tac
                  step with put16_writes q i2 offered1 (by scalar_tac) as ⟨ q2, q2_post ⟩
                  have q2_put : Bytes q2.val = Put (Bytes q.val) (pos1.val + 2) offered1.val := by
                    rw [q2_post, i2_post]
                    rfl
                  have word_is : Word (Bytes q.val) (pos1.val + 2) = offered.val := by
                    rw [offered_is, i2_post]
                  have hwb : Word (Bytes q.val) (pos1.val + 2) = Word (Bytes query.val) (pos1.val + 2) :=
                    same_bytes_same_number _ _ _ hlenq (hsame _ (by omega)) (hsame _ (by omega))
                  have hR2 : Lowered (Bytes query.val) question_end.val max.val (Bytes q2.val)
                      takes2.val (k.val + 1) := by
                    rw [q2_put, takes2_is]
                    exact rr_succ_write _ _ _ _ _ _ _ _ _ hQ hrec h41
                      (by rw [offered1_is, ← hwb, word_is]) offered1_lt
                  have hlen2 : (Bytes q2.val).length = (Bytes query.val).length := by
                    rw [q2_put, put_keeps_the_length _ _ _ (by simp only [bytes_length]; scalar_tac)]
                    exact hlenq
                  have hdata : Word (Bytes q2.val) (pos1.val + 8) = Word (Bytes query.val) (pos1.val + 8) := by
                    rw [q2_put, put_keeps_the_other_numbers _ _ _ _ (by simp only [bytes_length]; scalar_tac) (Or.inr (by omega))]
                    exact same_bytes_same_number _ _ _ hlenq (hsame _ (by omega)) (hsame _ (by omega))
                  refine WP.spec_mono (clamp_turn_ends query question_end max ar q q2 takes takes2 pos pos1 k
                    har (by scalar_tac) hQ hrec hlen2 hR2 hdata
                    (by have h2 := hlen2; simp only [bytes_length, Slice.length] at h2 hlenq room ⊢; omega)) (fun r h => ?_)
                  rcases r with cont | done
                  · exact h
                  · exact h.elim
              · rename_i not_opt
                have hother : ∀ ne, RecordAt (Bytes query.val) pos.val = some ne → Word (Bytes query.val) ne ≠ 41 := by
                  intro ne hne; rw [hrec] at hne; cases hne
                  intro h41; apply not_opt
                  exact UScalar.eq_of_val_eq (by rw [ty_val, hty, h41]; rfl)
                simp only [lift, bind_ok, Bool.false_eq_true, ite_false]
                refine WP.spec_mono (clamp_turn_ends query question_end max ar q q takes takes pos pos1 k
                  har (by scalar_tac) hQ hrec hlenq (rr_succ_other _ _ _ _ _ _ _ hstart hother hR0)
                  (same_bytes_same_number _ _ _ hlenq (hsame _ (by omega)) (hsame _ (by omega)))
                  (by scalar_tac)) (fun r h => ?_)
                rcases r with cont | done
                · exact h
                · exact h.elim
        · simp only [Bool.not_eq_true] at ok2_true
          simp only [ok2_true, Bool.false_eq_true, ite_false, bind_ok, WP.spec_ok]
          have hrnone : RecordAt (Bytes query.val) pos.val = none := by
            unfold RecordAt
            rw [← hcongr, outside ok2_true]; rfl
          have hnext : NextRecord (Bytes query.val) pos.val = none := by
            unfold NextRecord; rw [hrnone]; rfl
          exact ⟨qq_stop _ _ _ _ _ _ _ _ _ _ hQ hk hnext hlenq
            (rr_succ_none _ _ _ _ _ _ _ hstart hrnone hR0), by simp; scalar_tac⟩
      · rename_i no_more
        simp only [WP.spec_ok]
        exact ⟨hQ.1, rr_final _ _ _ _ _ _ _ _ hQ (Or.inr (by scalar_tac))⟩
    · rename_i stopped
      simp only [Bool.not_eq_true] at stopped
      subst stopped
      simp only [WP.spec_ok]
      exact ⟨hQ.1, rr_final _ _ _ _ _ _ _ _ hQ (Or.inl rfl)⟩
  · simpa [min_answer] using qq_start (Bytes query.val) question_end.val max.val
/-- **`clamp_edns` lowers the size an EDNS record offers, and nothing else** (Spec.lean). -/
theorem clamp_edns_lowers_the_size (query : Slice Std.U8) (question_end : Std.Usize)
    (max : Std.U16) (big_enough : 512 ≤ max.val) :
    clamp_edns query question_end max ⦃ r =>
      ClampedFrom (Bytes query.val) (Bytes r.2.val) question_end.val max.val r.1.val ⦄ := by
  unfold clamp_edns
  have min_answer : MIN_ANSWER.val = 512 := by simp [global_simps]
  have left_alone : ¬ (12 ≤ (Bytes query.val).length ∧ Word (Bytes query.val) 6 = 0 ∧
      Word (Bytes query.val) 8 = 0) →
      ClampedFrom (Bytes query.val) (Bytes query.val) question_end.val max.val MIN_ANSWER.val := by
    intro h
    rw [min_answer]
    exact clamped_from_nothing _ _ _ big_enough h
  step with get16_reads query 6#usize as ⟨ o, an_read, an_missing ⟩
  step with get16_reads query 8#usize as ⟨ o1, ns_read, ns_missing ⟩
  step with get16_reads query 10#usize as ⟨ o2, ar_read, ar_missing ⟩
  cases o with
  | none =>
    simpa using left_alone (fun h => an_missing rfl (by simp only [bytes_length] at h; scalar_tac))
  | some an =>
    cases o1 with
    | none =>
      simpa using left_alone (fun h => ns_missing rfl (by simp only [bytes_length] at h; scalar_tac))
    | some ns =>
      cases o2 with
      | none =>
        simpa using left_alone (fun h => ar_missing rfl (by simp only [bytes_length] at h; scalar_tac))
      | some ar =>
        obtain ⟨_, an_v⟩ := an_read an rfl
        obtain ⟨_, ns_v⟩ := ns_read ns rfl
        obtain ⟨_, ar_v⟩ := ar_read ar rfl
        dsimp only
        split
        · rename_i bad
          simp only [WP.spec_ok]
          apply left_alone
          rintro ⟨_, h6, _⟩
          have : an = 0#u16 := UScalar.eq_of_val_eq (by rw [an_v, h6]; rfl)
          simp [this] at bad
        · rename_i good1
          split
          · rename_i bad
            simp only [WP.spec_ok]
            apply left_alone
            rintro ⟨_, _, h8⟩
            have : ns = 0#u16 := UScalar.eq_of_val_eq (by rw [ns_v, h8]; rfl)
            simp [this] at bad
          · rename_i good2
            have h6 : Word (Bytes query.val) 6 = 0 := by
              have : an = 0#u16 := UScalar.eq_of_val_eq (by simpa using good1)
              rw [← an_v, this]; rfl
            have h8 : Word (Bytes query.val) 8 = 0 := by
              have : ns = 0#u16 := UScalar.eq_of_val_eq (by simpa using good2)
              rw [← ns_v, this]; rfl
            have hlen : 12 ≤ (Bytes query.val).length := by
              simp only [bytes_length]; scalar_tac
            refine WP.spec_mono (clamp_records_loop_clamps query question_end max ar big_enough ar_v)
              (fun r h => ?_)
            exact clamped_from_loop _ _ _ _ _ big_enough ⟨hlen, h6, h8⟩ h.1 h.2

end DnsCore
