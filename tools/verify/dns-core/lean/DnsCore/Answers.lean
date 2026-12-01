-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `answers` does: it says that a response is the answer to a query
-- exactly when `IsTheAnswer` (Spec.lean) holds.
--
-- Why it is needed: this is the check that both name servers (the bridge's and the overlay's) make
-- of what an upstream socket gives them, before they pass it to a container.
--
-- Read before this file: Spec.lean, Words.lean, Flags.lean, SameAt.lean, Question.lean, and `answers`
-- in lib.rs.
--
-- Notation: `step with t as ⟨ x, hx ⟩` runs one line of the Rust function with the fact `t` about it
-- and names its result `x` and what is known of it `hx`; `cases o with | none | some v` is the two
-- cases of an option.
import DnsCore.Question
import DnsCore.ParseVerdicts
import DnsCore.SameAt

open Aeneas Aeneas.Std Result velarx_dns_core

namespace DnsCore

/-- A response that is the answer to a query is long enough to have its first three words. -/
theorem an_answer_has_a_header (response query : List Nat) (labels : List (List Nat))
    (tail : List Nat) (answer : IsTheAnswer response query labels tail) : 12 ≤ response.length := by
  have := answer.has_the_question
  simp only [QuestionEnd] at this
  omega

/-- The question of a query, as the bytes from the byte 12 up to the end of the question: the name
on the wire and the type and the class. -/
theorem the_question_bytes_of_a_query (query : List Nat) (labels : List (List Nat))
    (tail : List Nat) (with_it : QueryWith query labels tail) :
    Part query 12 (QuestionEnd labels - 12) = OnWire labels ++ tail.take 4 := by
  have four := with_it.type_and_class_follow
  have : QuestionEnd labels - 12 = (OnWire labels).length + 4 := by
    simp only [QuestionEnd]
    omega
  rw [Part, with_it.name_follows_the_header, this, List.take_append]
  simp

/-- In plain words: a response is the answer to a query (for the reading `labels`, `tail` of the
query) exactly when it has the id, the response bit, the count and the question of the query. -/
theorem the_answer_is_what_is_checked (response query : List Nat) (labels : List (List Nat))
    (tail : List Nat) (query_with : QueryWith query labels tail) :
    (∃ labels' tail', IsTheAnswer response query labels' tail') ↔
      (Word response 0 = Word query 0 ∧ 32768 ≤ Word response 2 ∧ Word response 4 = 1 ∧
        QuestionEnd labels ≤ response.length ∧
        Part response 12 (QuestionEnd labels - 12) = Part query 12 (QuestionEnd labels - 12)) := by
  rw [the_question_bytes_of_a_query query labels tail query_with]
  constructor
  · rintro ⟨labels', tail', answer⟩
    obtain ⟨rfl, rfl⟩ := the_reading_is_unique query labels' labels tail' tail
      answer.query_is_a_query query_with
    exact ⟨answer.has_the_id, answer.has_the_response_bit, answer.has_one_question,
      answer.has_the_question, answer.question_is_the_same⟩
  · rintro ⟨id, bit, count, inside, same⟩
    exact ⟨labels, tail, query_with, id, bit, count, inside, same⟩

/-- `answers` gives `true` exactly when the response is the answer to the query. -/
theorem answers_says_when_it_is_the_answer (response query : Slice Std.U8) :
    answers response query ⦃ r =>
      (r = true ↔ ∃ labels tail,
        IsTheAnswer (Bytes response.val) (Bytes query.val) labels tail) ⦄ := by
  unfold answers
  step with question_reads query as ⟨ o, found, not_found ⟩
  cases o with
  | none =>
    simp only [WP.spec_ok, Bool.false_eq_true, false_iff, not_exists]
    exact fun labels tail answer => not_found rfl ⟨labels, tail, answer.query_is_a_query⟩
  | some q =>
    obtain ⟨labels, tail, query_with, is_q⟩ := found q rfl
    have what_is_checked := the_answer_is_what_is_checked (Bytes response.val) (Bytes query.val)
      labels tail query_with
    -- (a response that is the answer has a header: its three words are there)
    have header_is_there : (∃ labels' tail',
        IsTheAnswer (Bytes response.val) (Bytes query.val) labels' tail') → 12 ≤ response.length :=
      fun ⟨labels', tail', answer⟩ => by
        have := an_answer_has_a_header _ _ _ _ answer
        simpa using this
    step with get16_reads response 0#usize as ⟨ o1, id_read, id_missing ⟩
    step with get16_reads response 2#usize as ⟨ o2, flags_read, flags_missing ⟩
    step with get16_reads response 4#usize as ⟨ o3, count_read, count_missing ⟩
    cases o1 with
    | none =>
      simp only [WP.spec_ok, Bool.false_eq_true, false_iff]
      exact fun h => id_missing rfl (by have := header_is_there h; omega)
    | some id =>
      cases o2 with
      | none =>
        simp only [WP.spec_ok, Bool.false_eq_true, false_iff]
        exact fun h => flags_missing rfl (by have := header_is_there h; omega)
      | some flags =>
        cases o3 with
        | none =>
          simp only [WP.spec_ok, Bool.false_eq_true, false_iff]
          exact fun h => count_missing rfl (by have := header_is_there h; omega)
        | some count =>
          obtain ⟨_, id_is⟩ := id_read id rfl
          obtain ⟨_, flags_is⟩ := flags_read flags rfl
          obtain ⟨_, count_is⟩ := count_read count rfl
          rw [what_is_checked]
          have q_id : q.id.val = Word (Bytes query.val) 0 := is_q.id_is_the_first_word
          have q_end : q.end.val = QuestionEnd labels := is_q.ends_after_the_class
          dsimp only
          split
          · rename_i same_id
            have same_id' : Word (Bytes response.val) 0 = Word (Bytes query.val) 0 := by
              rw [← id_is, ← q_id, same_id]
            step as ⟨ masked, masked_post ⟩
            have masked_is : masked = flags &&& FLAG_QR := UScalar.eq_of_val_eq masked_post
            split
            · rename_i has_bit
              have bit : 32768 ≤ Word (Bytes response.val) 2 := by
                have clear := response_bit_clear flags
                rw [masked_is] at has_bit
                have : ¬ flags.val < 32768 := fun below => by
                  have := clear.mpr below
                  simp [this] at has_bit
                omega
              split
              · rename_i one
                have count_one : Word (Bytes response.val) 4 = 1 := by
                  rw [← count_is]
                  exact congrArg UScalar.val one
                have end_ge : 12 ≤ q.end.val := by
                  rw [q_end]
                  unfold QuestionEnd
                  omega
                have header : HEADER.val = 12 := header_is_12
                have header_before_end : HEADER.val ≤ q.end.val := by omega
                step as ⟨ n, n_post ⟩
                step with same_at_compares response query HEADER HEADER n as ⟨ r, post ⟩
                have n_is : n.val = QuestionEnd labels - 12 := by
                  rw [n_post, q_end, header]
                rw [post, header, n_is]
                have query_inside := the_question_is_inside _ _ _ query_with
                have : 12 + (QuestionEnd labels - 12) = QuestionEnd labels := by omega
                rw [this]
                simp only [bytes_length, Part]
                constructor
                · rintro ⟨inside, _, same⟩
                  exact ⟨same_id', bit, count_one, inside, same⟩
                · rintro ⟨_, _, _, inside, same⟩
                  exact ⟨inside, by simpa using query_inside, same⟩
              · rename_i not_one
                simp only [WP.spec_ok, Bool.false_eq_true, false_iff]
                exact fun h => not_one (UScalar.eq_of_val_eq (count_is.trans h.2.2.1))
            · rename_i no_bit
              simp only [WP.spec_ok, Bool.false_eq_true, false_iff]
              intro h
              have clear := response_bit_clear flags
              rw [masked_is] at no_bit
              have no_bit' : flags &&& FLAG_QR = 0#u16 := UScalar.eq_of_val_eq (by simpa using no_bit)
              have := clear.mp no_bit'
              omega
          · rename_i not_same_id
            simp only [WP.spec_ok, Bool.false_eq_true, false_iff]
            intro h
            exact not_same_id (UScalar.eq_of_val_eq (by rw [id_is, q_id]; exact h.1))

end DnsCore
