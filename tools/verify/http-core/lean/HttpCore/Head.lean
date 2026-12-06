-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof that `challenge_head` finds the scheme of a challenge and the
-- place its parameters begin (`ChallengeHeadIsTheGrammar`, Spec.lean), and that `unquote` appends
-- the value of a quoted string without its backslashes (`UnquoteIsTheUnescape`).
--
-- Why it is needed: the scheme decides what the client does with a `401` (`Basic`, `Bearer` or
-- nothing it understands), and the parameters it reads next are the ones after the scheme; the
-- header comes from the registry.
--
-- Read before this file: Spec.lean and Scan.lean, and `challenge_head` and `unquote` in
-- crates/http-core/src/lib.rs.
--
-- Notation: as in Scan.lean.
import HttpCore.Params

open Aeneas Aeneas.Std Result velarx_http_core

namespace HttpCore

/-- The text with its white space at the start and at the end dropped, between `start` and `stop`
once the two scans have run. -/
theorem trimmed_window (h : Slice Std.U8) (start stop : Nat)
    (left : Win h start h.length = (Win h 0 h.length).dropWhile IsSpace)
    (is_stop : Win h start stop = ((Win h start h.length).reverse.dropWhile IsSpace).reverse) :
    Win h start stop = Trimmed h := by
  unfold Trimmed TrimEnd
  rw [is_stop, left]

/-- **`ChallengeHeadIsTheGrammar`**: `challenge_head` finds the scheme and where the parameters
begin. -/
theorem challenge_head_is_the_grammar : ChallengeHeadIsTheGrammar := by
  intro h
  have len_h : (Slice.len h).val = h.length := by simp [Slice.len, Slice.length]
  have hl : h.length = h.val.length := rfl
  unfold challenge_head
  step as ⟨ start, st1, st2, st3 ⟩
  step as ⟨ stop, sp1, sp2, sp3 ⟩
  step as ⟨ fin, en1, en2, en3 ⟩
  rw [len_h] at st3 st2 sp2 sp3
  have same_pred : (fun b : Std.U8 => b != 32#u8) = (fun b : Std.U8 => decide (b.val ≠ 32)) := by
    funext b; apply Bool.eq_iff_iff.mpr; simp [bne_iff_ne, UScalar.eq_equiv]
  have trimmed : Win h start.val stop.val = Trimmed h := trimmed_window h _ _ st3 sp3
  rw [same_pred] at en3
  have word : Win h start.val fin.val = SchemeWord h := by
    unfold SchemeWord
    rw [← trimmed]
    exact win_take_of_drop h start.val fin.val stop.val _ en1 en2 (by omega) en3
  have word_len : fin.val = start.val + (SchemeWord h).length := by
    have := win_length h start.val fin.val (by omega)
    rw [word] at this
    omega
  have trimmed_len : stop.val = start.val + (Trimmed h).length := by
    have := win_length h start.val stop.val (by omega)
    rw [trimmed] at this
    omega
  have rest_len : (List.dropWhile IsSpace (Win h 0 h.length)).length + start.val = h.length := by
    have := win_length h start.val h.length (by omega)
    rw [st3] at this
    omega
  simp only [lift]
  step as ⟨ b, hb ⟩
  have compare_true : Compare true = Lower := by funext b; simp [Compare]
  have wb : b = true ↔ (SchemeWord h).map Lower = [98, 97, 115, 105, 99] := by
    rw [hb, word, compare_true]
    constructor
    · intro ⟨_, _, e⟩; simpa using e
    · intro e; exact ⟨by omega, by omega, by simpa using e⟩
  have rest_is : (fin.val < stop.val) ↔ (SchemeWord h).length < (Trimmed h).length := by omega
  by_cases b_true : b = true
  · simp only [b_true, ite_true]
    have is_basic := wb.mp b_true
    have not_bearer : ¬ (SchemeWord h).map Lower = [98, 101, 97, 114, 101, 114] := by
      rw [is_basic]; simp
    by_cases lt : fin < stop
    · simp only [lt, ite_true]
      step as ⟨ rest, is_rest ⟩
      have lt' : (SchemeWord h).length < (Trimmed h).length := rest_is.mp (by scalar_tac)
      refine ⟨by omega, word_len, ?_, ?_, ?_⟩
      · simp [is_basic]
      · simp [not_bearer]
      · simp only [lt', ite_true]; omega
    · simp only [lt, ite_false]
      first | simp only [Std.bind_ok] | dsimp only [Bind.bind, Std.bind]
      refine (WP.spec_ok _).mpr ?_
      have lt' : ¬ (SchemeWord h).length < (Trimmed h).length := fun l => lt (by scalar_tac)
      dsimp only
      refine ⟨by omega, word_len, ?_, ?_, ?_⟩
      · simp [is_basic]
      · simp [not_bearer]
      · simp only [lt', ite_false]; omega
  · have not_basic : ¬ (SchemeWord h).map Lower = [98, 97, 115, 105, 99] := fun e => b_true (wb.mpr e)
    have b_false : b = false := by simpa using b_true
    simp only [b_false, Bool.false_eq_true, ite_false]
    step as ⟨ b1, hb1 ⟩
    have wb1 : b1 = true ↔ (SchemeWord h).map Lower = [98, 101, 97, 114, 101, 114] := by
      rw [hb1, word, compare_true]
      constructor
      · intro ⟨_, _, e⟩; simpa using e
      · intro e; exact ⟨by omega, by omega, by simpa using e⟩
    by_cases b1_true : b1 = true
    · simp only [b1_true, ite_true]
      have is_bearer := wb1.mp b1_true
      by_cases lt : fin < stop
      · simp only [lt, ite_true]
        step as ⟨ rest, is_rest ⟩
        have lt' : (SchemeWord h).length < (Trimmed h).length := rest_is.mp (by scalar_tac)
        refine ⟨by omega, word_len, ?_, ?_, ?_⟩
        · simp [not_basic]
        · simp [is_bearer]
        · simp only [lt', ite_true]; omega
      · simp only [lt, ite_false]
        first | simp only [Std.bind_ok] | dsimp only [Bind.bind, Std.bind]
        refine (WP.spec_ok _).mpr ?_
        have lt' : ¬ (SchemeWord h).length < (Trimmed h).length := fun l => lt (by scalar_tac)
        dsimp only
        refine ⟨by omega, word_len, ?_, ?_, ?_⟩
        · simp [not_basic]
        · simp [is_bearer]
        · simp only [lt', ite_false]; omega
    · have not_bearer : ¬ (SchemeWord h).map Lower = [98, 101, 97, 114, 101, 114] :=
        fun e => b1_true (wb1.mpr e)
      have b1_false : b1 = false := by simpa using b1_true
      simp only [b1_false, Bool.false_eq_true, ite_false]
      by_cases lt : fin < stop
      · simp only [lt, ite_true]
        step as ⟨ rest, is_rest ⟩
        have lt' : (SchemeWord h).length < (Trimmed h).length := rest_is.mp (by scalar_tac)
        refine ⟨by omega, word_len, ?_, ?_, ?_⟩
        · simp [not_basic]
        · simp [not_bearer]
        · simp only [lt', ite_true]; omega
      · simp only [lt, ite_false]
        first | simp only [Std.bind_ok] | dsimp only [Bind.bind, Std.bind]
        refine (WP.spec_ok _).mpr ?_
        have lt' : ¬ (SchemeWord h).length < (Trimmed h).length := fun l => lt (by scalar_tac)
        dsimp only
        refine ⟨by omega, word_len, ?_, ?_, ?_⟩
        · simp [not_basic]
        · simp [not_bearer]
        · simp only [lt', ite_false]; omega

/-- Nothing is left to unescape of an empty text. -/
theorem unescape_nil : Unescape [] = [] := by
  rw [Unescape.eq_def]

/-- A byte that is not a backslash is kept. -/
theorem unescape_plain (x : Std.U8) (t : List Std.U8) (plain : x.val ≠ 92) :
    Unescape (x :: t) = x :: Unescape t := by
  rw [Unescape.eq_def]; simp [plain]

/-- A backslash before another byte is dropped, and that byte kept. -/
theorem unescape_pair (x c : Std.U8) (t : List Std.U8) (slash : x.val = 92) :
    Unescape (x :: c :: t) = c :: Unescape t := by
  rw [Unescape.eq_def]; simp [slash]

/-- A backslash that ends the text is kept. -/
theorem unescape_lone (x : Std.U8) (slash : x.val = 92) : Unescape [x] = [x] := by
  rw [Unescape.eq_def]; simp [slash]

/-- **`UnquoteIsTheUnescape`**: `unquote` appends `Unescape` of the value. -/
theorem unquote_is_the_unescape : UnquoteIsTheUnescape := by
  intro h from_ stop out inside room
  have hl : h.length = h.val.length := rfl
  unfold unquote unquote_loop
  apply loop.spec_decr_nat (fun (x : alloc.vec.Vec Std.U8 × Std.Usize) => stop.val - x.2.val)
    (fun (x : alloc.vec.Vec Std.U8 × Std.Usize) => ∃ E : List Std.U8,
      x.1.val = out.val ++ E ∧
      Unescape (Win h from_.val stop.val) = E ++ Unescape (Win h x.2.val stop.val) ∧
      x.1.val.length + (stop.val - x.2.val) ≤ Std.Usize.max)
  · rintro ⟨out1, i⟩ ⟨E, is_out, same, space⟩
    simp only at is_out same space
    unfold unquote_loop.body
    by_cases below : i < stop
    · have below' : i.val < stop.val := by scalar_tac
      simp only [below, ite_true]
      have in_h : i < Slice.len h := by
        have : (Slice.len h).val = h.length := by simp [Slice.len, Slice.length]
        scalar_tac
      simp only [in_h, ite_true]
      step as ⟨ b, is_b ⟩
      have cons := win_cons h i.val stop.val below' (by omega) b is_b
      by_cases slash : b = 92#u8
      · have b92 : b.val = 92 := by simp [slash]
        simp only [slash, ite_true]
        step as ⟨ after, is_after ⟩
        by_cases pair : after < stop
        · simp only [pair, ite_true]
          have pair' : after.val < stop.val := by scalar_tac
          step as ⟨ c, is_c ⟩
          step as ⟨ out2, is_out2 ⟩
          step as ⟨ next, is_next ⟩
          have cons2 := win_cons h after.val stop.val pair' (by omega) c is_c
          have cons2' : Win h (i.val + 1) stop.val = c :: Win h (i.val + 2) stop.val := by
            have e : after.val + 1 = i.val + 2 := by omega
            rw [e] at cons2
            rw [← is_after]; exact cons2
          have next_is : next.val = i.val + 2 := by omega
          refine ⟨⟨E ++ [c], by rw [is_out2, is_out]; simp, ?_, ?_⟩, by omega⟩
          · rw [same, cons, cons2', unescape_pair b c _ b92, next_is]; simp
          · rw [is_out2]; simp only [List.length_append, List.length_singleton]; omega
        · have pair' : ¬ after.val < stop.val := by scalar_tac
          simp only [pair, ite_false]
          step as ⟨ c, is_c ⟩
          step as ⟨ out2, is_out2 ⟩
          step as ⟨ next, is_next ⟩
          have next_is : next.val = i.val + 1 := by omega
          have last : Win h (i.val + 1) stop.val = [] := win_end h _ _ (by omega)
          have c_is : c = b := by rw [is_c, is_b]
          subst c_is
          refine ⟨⟨E ++ [c], by rw [is_out2, is_out]; simp, ?_, ?_⟩, by omega⟩
          · rw [same, cons, last, unescape_lone c b92, next_is, last, unescape_nil]; simp
          · rw [is_out2]; simp only [List.length_append, List.length_singleton]; omega
      · have plain : b.val ≠ 92 := fun e => slash (UScalar.eq_of_val_eq e)
        simp only [slash, ite_false]
        step as ⟨ c, is_c ⟩
        step as ⟨ out2, is_out2 ⟩
        step as ⟨ next, is_next ⟩
        have c_is : c = b := by rw [is_c, is_b]
        subst c_is
        have next_is : next.val = i.val + 1 := by omega
        refine ⟨⟨E ++ [c], by rw [is_out2, is_out]; simp, ?_, ?_⟩, by omega⟩
        · rw [same, cons, unescape_plain c _ plain, next_is]; simp
        · rw [is_out2]; simp only [List.length_append, List.length_singleton]; omega
    · simp only [below, ite_false]
      refine (WP.spec_ok _).mpr ?_
      have last : Win h i.val stop.val = [] := win_end h _ _ (by scalar_tac)
      show out1.val = out.val ++ Unescape (Win h from_.val stop.val)
      rw [is_out, same, last, unescape_nil, List.append_nil]
  · exact ⟨[], by simp, by simp, by omega⟩

end HttpCore
