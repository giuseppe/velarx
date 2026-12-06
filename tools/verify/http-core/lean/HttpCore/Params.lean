-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what the scans that read one parameter of a challenge answer
-- (`skip_gaps`, `name_stop`, `quote_end`) and how the whole parameter is read (`entry_at`), in
-- terms of the list of bytes left to read (`Win`, Spec.lean) and of `NextParam`, the reading of a
-- parameter that a person would make.
--
-- Why it is needed: `find_param` (FindParamIsTheLastMatch) reads parameter after parameter with
-- `entry_at`; its proof only needs to know what one call of `entry_at` gives, which is this file.
--
-- Read before this file: Spec.lean and Scan.lean, and `entry_at` in crates/http-core/src/lib.rs.
--
-- Notation: as in Scan.lean.  `l.dropWhile p` is the list `l` without its first bytes that
-- satisfy `p`; `l.takeWhile p` is those bytes.
import HttpCore.Scan

open Aeneas Aeneas.Std Result velarx_http_core

namespace HttpCore

/-- The bytes up to the place `r` where a scan stopped are the ones the scan went through: if the
text from `r` is what is left of `l` after `dropWhile p`, the text from `lo` to `r` is the
`takeWhile p`. -/
theorem win_take_of_drop (v : Slice Std.U8) (lo r hi : Nat) (p : Std.U8 → Bool) (lo_r : lo ≤ r)
    (r_hi : r ≤ hi) (inside : hi ≤ v.val.length)
    (left : Win v r hi = (Win v lo hi).dropWhile p) :
    Win v lo r = (Win v lo hi).takeWhile p := by
  have h1 := win_append v lo r hi lo_r r_hi
  have h2 := List.takeWhile_append_dropWhile (p := p) (l := Win v lo hi)
  rw [← left] at h2
  have : Win v lo r ++ Win v r hi = (Win v lo hi).takeWhile p ++ Win v r hi := by rw [h1, h2]
  exact List.append_cancel_right this

/-- `skip_gaps` returns the place `r` where the commas and white space of `lo` to `hi` end: the
text from `r` is the text from `lo` without its first bytes that are a comma or white space. -/
@[step]
theorem skip_gaps_spec (v : Slice Std.U8) (lo hi : Std.Usize) (lo_le : lo.val ≤ hi.val)
    (inside : hi.val ≤ v.length) :
    skip_gaps v lo hi ⦃ r => lo.val ≤ r.val ∧ r.val ≤ hi.val ∧
      Win v r.val hi.val = (Win v lo.val hi.val).dropWhile IsGap ⦄ := by
  unfold skip_gaps skip_gaps_loop
  apply loop.spec_decr_nat (fun i => hi.val - i.val)
    (fun i => lo.val ≤ i.val ∧ i.val ≤ hi.val ∧
      (Win v lo.val hi.val).dropWhile IsGap = (Win v i.val hi.val).dropWhile IsGap)
  · intro i ⟨from_lo, to_hi, same⟩
    unfold skip_gaps_loop.body
    by_cases below : i < hi
    · have below' : i.val < hi.val := by scalar_tac
      simp only [below, ite_true]
      step as ⟨ b, is_b ⟩
      have cons := win_cons v i.val hi.val below' inside b is_b
      by_cases comma : b = 44#u8
      · simp only [comma, ite_true]
        step as ⟨ next, is_next ⟩
        refine ⟨by scalar_tac, by scalar_tac, ?_, by scalar_tac⟩
        rw [same, cons, is_next]
        simp [List.dropWhile_cons, IsGap, comma]
      · simp only [comma, ite_false]
        step as ⟨ space, is_space ⟩
        by_cases yes : space = true
        · simp only [yes, ite_true]
          step as ⟨ next, is_next ⟩
          refine ⟨by scalar_tac, by scalar_tac, ?_, by scalar_tac⟩
          rw [same, cons, is_next]
          have : IsGap b = true := by simp [IsGap, ← is_space, yes]
          simp [List.dropWhile_cons, this]
        · simp only [yes, ite_false]
          refine (WP.spec_ok _).mpr ⟨from_lo, to_hi, ?_⟩
          rw [same, cons]
          have : IsGap b = false := by
            simp only [IsGap, Bool.or_eq_false_iff, decide_eq_false_iff_not]
            refine ⟨?_, by simpa [← is_space] using yes⟩
            intro eq; exact comma (UScalar.eq_of_val_eq eq)
          simp [List.dropWhile_cons, this]
    · have above : ¬ i.val < hi.val := by scalar_tac
      simp only [below, ite_false]
      refine (WP.spec_ok _).mpr ⟨from_lo, to_hi, ?_⟩
      rw [same, win_end v i.val hi.val (by omega)]
      simp
  · exact ⟨le_refl _, lo_le, rfl⟩

/-- `name_stop` returns the place `r` where the name of `lo` to `hi` ends: the text from `r` is
the text from `lo` without its first bytes that are neither `=` nor a comma. -/
@[step]
theorem name_stop_spec (v : Slice Std.U8) (lo hi : Std.Usize) (lo_le : lo.val ≤ hi.val)
    (inside : hi.val ≤ v.length) :
    name_stop v lo hi ⦃ r => lo.val ≤ r.val ∧ r.val ≤ hi.val ∧
      Win v r.val hi.val = (Win v lo.val hi.val).dropWhile (fun b => !EndsName b) ⦄ := by
  unfold name_stop name_stop_loop
  apply loop.spec_decr_nat (fun i => hi.val - i.val)
    (fun i => lo.val ≤ i.val ∧ i.val ≤ hi.val ∧
      (Win v lo.val hi.val).dropWhile (fun b => !EndsName b) =
        (Win v i.val hi.val).dropWhile (fun b => !EndsName b))
  · intro i ⟨from_lo, to_hi, same⟩
    unfold name_stop_loop.body
    by_cases below : i < hi
    · have below' : i.val < hi.val := by scalar_tac
      simp only [below, ite_true]
      step as ⟨ b, is_b ⟩
      have cons := win_cons v i.val hi.val below' inside b is_b
      by_cases e61 : b = 61#u8
      · have n61 : (b != 61#u8) = false := by simp [bne_iff_ne, e61]
        simp only [n61, Bool.false_eq_true, ite_false]
        refine (WP.spec_ok _).mpr ⟨from_lo, to_hi, ?_⟩
        rw [same, cons]
        have : EndsName b = true := by simp [EndsName, e61]
        simp [List.dropWhile_cons, this]
      · have n61 : (b != 61#u8) = true := by simpa [bne_iff_ne] using e61
        by_cases e44 : b = 44#u8
        · have n44 : (b != 44#u8) = false := by simp [bne_iff_ne, e44]
          simp only [n61, n44, Bool.false_eq_true, ite_true, ite_false]
          refine (WP.spec_ok _).mpr ⟨from_lo, to_hi, ?_⟩
          rw [same, cons]
          have : EndsName b = true := by simp [EndsName, e44]
          simp [List.dropWhile_cons, this]
        · have n44 : (b != 44#u8) = true := by simpa [bne_iff_ne] using e44
          simp only [n61, n44, ite_true]
          step as ⟨ next, is_next ⟩
          refine ⟨by scalar_tac, by scalar_tac, ?_, by scalar_tac⟩
          rw [same, cons, is_next]
          have : EndsName b = false := by
            have h1 : b.val ≠ 61 := fun h => e61 (UScalar.eq_of_val_eq h)
            have h2 : b.val ≠ 44 := fun h => e44 (UScalar.eq_of_val_eq h)
            simp [EndsName, h1, h2]
          simp [List.dropWhile_cons, this]
    · have above : ¬ i.val < hi.val := by scalar_tac
      simp only [below, ite_false]
      refine (WP.spec_ok _).mpr ⟨from_lo, to_hi, ?_⟩
      rw [same, win_end v i.val hi.val (by omega)]
      simp
  · exact ⟨le_refl _, lo_le, rfl⟩

/-- A quoted text with nothing left is empty and has nothing after it. -/
theorem qv_nil : QuotedValue [] = ([], []) := by
  rw [QuotedValue.eq_def]

/-- A double quote closes the quoted text. -/
theorem qv_close (x : Std.U8) (t : List Std.U8) (quote : x.val = 34) :
    QuotedValue (x :: t) = ([], t) := by
  rw [QuotedValue.eq_def]; simp [quote]

/-- A byte that is neither a quote nor a backslash is part of the text. -/
theorem qv_plain (x : Std.U8) (t : List Std.U8) (not_quote : x.val ≠ 34) (not_slash : x.val ≠ 92) :
    QuotedValue (x :: t) = (x :: (QuotedValue t).1, (QuotedValue t).2) := by
  rw [QuotedValue.eq_def]; simp [not_quote, not_slash]

/-- A backslash and the byte after it are part of the text, whatever that byte is. -/
theorem qv_escape (x c : Std.U8) (t : List Std.U8) (slash : x.val = 92) :
    QuotedValue (x :: c :: t) = (x :: c :: (QuotedValue t).1, (QuotedValue t).2) := by
  rw [QuotedValue.eq_def]; simp [slash]

/-- A backslash that ends the text is part of it. -/
theorem qv_lone (x : Std.U8) (slash : x.val = 92) : QuotedValue [x] = ([x], []) := by
  rw [QuotedValue.eq_def]; simp [slash]

/-- `quote_end` returns the place `r` where the quoted text of `lo` to `hi` ends: the text up to
`r` is the value `QuotedValue` reads, and what follows `r` (after the closing quote, when there is
one) is the rest it leaves. -/
@[step]
theorem quote_end_spec (v : Slice Std.U8) (lo hi : Std.Usize) (lo_le : lo.val ≤ hi.val)
    (inside : hi.val ≤ v.length) :
    quote_end v lo hi ⦃ r => lo.val ≤ r.val ∧ r.val ≤ hi.val ∧
      (QuotedValue (Win v lo.val hi.val)).1 = Win v lo.val r.val ∧
      (QuotedValue (Win v lo.val hi.val)).2 = Win v (r.val + 1) hi.val ⦄ := by
  have hl : v.length = v.val.length := rfl
  unfold quote_end quote_end_loop
  apply loop.spec_decr_nat (fun i => hi.val - i.val)
    (fun i => lo.val ≤ i.val ∧ i.val ≤ hi.val ∧
      QuotedValue (Win v lo.val hi.val) =
        (Win v lo.val i.val ++ (QuotedValue (Win v i.val hi.val)).1,
          (QuotedValue (Win v i.val hi.val)).2))
  · intro i ⟨from_lo, to_hi, same⟩
    unfold quote_end_loop.body
    by_cases below : i < hi
    · have below' : i.val < hi.val := by scalar_tac
      simp only [below, ite_true]
      step as ⟨ b, is_b ⟩
      have cons := win_cons v i.val hi.val below' (by omega) b is_b
      by_cases quote : b = 34#u8
      · have n34 : (b != 34#u8) = false := by simp [bne_iff_ne, quote]
        simp only [n34, Bool.false_eq_true, ite_false]
        refine (WP.spec_ok _).mpr ⟨from_lo, to_hi, ?_, ?_⟩
        · rw [same, cons, qv_close b _ (by simp [quote])]
          simp
        · rw [same, cons, qv_close b _ (by simp [quote])]
      · have n34 : (b != 34#u8) = true := by simpa [bne_iff_ne] using quote
        have not_quote : b.val ≠ 34 := fun h => quote (UScalar.eq_of_val_eq h)
        simp only [n34, ite_true]
        by_cases slash : b = 92#u8
        · have is_slash : b.val = 92 := by simp [slash]
          simp only [slash, ite_true]
          step as ⟨ after, is_after ⟩
          by_cases pair : after < hi
          · simp only [pair, ite_true]
            have pair' : after.val < hi.val := by scalar_tac
            step as ⟨ next, is_next ⟩
            obtain ⟨c, is_c⟩ : ∃ c : Std.U8, c = v.val[i.val + 1]'(by omega) := ⟨_, rfl⟩
            have snoc1 := win_snoc v lo.val i.val from_lo (by omega) b is_b
            have snoc2 := win_snoc v lo.val (i.val + 1) (by omega) (by omega) c
              (by rw [is_c])
            have cons2 := win_cons v (i.val + 1) hi.val (by omega) (by omega) c
              (by rw [is_c])
            have next_is : next.val = i.val + 2 := by omega
            have snoc2' : Win v lo.val (i.val + 2) = Win v lo.val i.val ++ [b, c] := by
              have := snoc2; rw [snoc1] at this; simpa using this
            have cons2' : Win v (i.val + 1) hi.val = c :: Win v (i.val + 2) hi.val := cons2
            refine ⟨by omega, by omega, ?_, by omega⟩
            rw [same, cons, cons2', qv_escape b c _ is_slash, next_is, snoc2']
            simp
          · have pair' : ¬ after.val < hi.val := by scalar_tac
            simp only [pair, ite_false]
            step as ⟨ next, is_next ⟩
            have snoc1 := win_snoc v lo.val i.val from_lo (by omega) b is_b
            have last : Win v (i.val + 1) hi.val = [] := win_end v _ _ (by omega)
            have next_is : next.val = i.val + 1 := by omega
            refine ⟨by omega, by omega, ?_, by omega⟩
            rw [same, cons, last, qv_lone b is_slash, next_is, snoc1, last, qv_nil]
            simp
        · have not_slash : b.val ≠ 92 := fun h => slash (UScalar.eq_of_val_eq h)
          have n92 : (b = 92#u8) = False := by simp [slash]
          simp only [n92, ite_false]
          step as ⟨ next, is_next ⟩
          have snoc1 := win_snoc v lo.val i.val from_lo (by omega) b is_b
          have next_is : next.val = i.val + 1 := by omega
          refine ⟨by omega, by omega, ?_, by omega⟩
          rw [same, cons, qv_plain b _ not_quote not_slash, next_is, snoc1]
          simp
    · have above : ¬ i.val < hi.val := by scalar_tac
      simp only [below, ite_false]
      refine (WP.spec_ok _).mpr ⟨from_lo, to_hi, ?_, ?_⟩
      · rw [same, win_end v i.val hi.val (by omega), qv_nil]; simp
      · rw [same, win_end v i.val hi.val (by omega), qv_nil, win_end v (i.val + 1) hi.val (by omega)]
  · exact ⟨le_refl _, lo_le, by rw [win_end v lo.val lo.val le_rfl]; simp⟩

/-- What is left after a quoted text is not longer than the text (stated for every list that is no
longer than `n`, to go by induction on `n`). -/
theorem qv_rest_le_aux (n : Nat) : ∀ l : List Std.U8, l.length ≤ n → (QuotedValue l).2.length ≤ l.length := by
  induction n with
  | zero => intro l h; cases l with
    | nil => simp [qv_nil]
    | cons x t => simp at h
  | succ n ih =>
    intro l h
    cases l with
    | nil => simp [qv_nil]
    | cons x t =>
      by_cases quote : x.val = 34
      · rw [qv_close x t quote]; simp
      · by_cases slash : x.val = 92
        · cases t with
          | nil => rw [qv_lone x slash]; simp
          | cons c t' =>
            rw [qv_escape x c t' slash]
            have := ih t' (by simp at h; omega)
            simp; omega
        · rw [qv_plain x t quote slash]
          have := ih t (by simp at h; omega)
          simp; omega

/-- What is left after a quoted text is not longer than the text. -/
theorem qv_rest_le (l : List Std.U8) : (QuotedValue l).2.length ≤ l.length :=
  qv_rest_le_aux l.length l le_rfl

/-- A byte that `IsGap` does not take is not a comma. -/
theorem not_gap_not_comma (g : Std.U8) (h : IsGap g = false) : g.val ≠ 44 := by
  simp [IsGap] at h
  exact h.1

/-- Dropping bytes from the start of a list does not make it longer. -/
theorem length_dropWhile_le' (p : Std.U8 → Bool) (l : List Std.U8) :
    (l.dropWhile p).length ≤ l.length := by
  induction l with
  | nil => simp
  | cons x t ih =>
    simp only [List.dropWhile_cons]
    split <;> simp <;> omega

/-- The first byte left after `dropWhile p` is one that `p` says no to. -/
theorem dropWhile_head (p : Std.U8 → Bool) (l : List Std.U8) (g : Std.U8) (t : List Std.U8)
    (left : l.dropWhile p = g :: t) : p g = false := by
  induction l with
  | nil => simp at left
  | cons x r ih =>
    simp only [List.dropWhile_cons] at left
    split at left
    · exact ih left
    · simp only [Option.some.injEq, List.cons.injEq] at left
      rw [← left.1]
      simpa using ‹¬ p x = true›

/-- **A parameter read takes at least a byte**: the text left after `NextParam` of a text that is
not empty is shorter than that text.  So reading parameter after parameter ends. -/
theorem next_param_shorter (l : List Std.U8) (nonempty : l ≠ []) :
    (NextParam l).2.length < l.length := by
  have l1_le := length_dropWhile_le' IsGap l
  have pos : 0 < l.length := List.length_pos_of_ne_nil nonempty
  unfold NextParam
  simp only
  generalize hl1 : l.dropWhile IsGap = l1 at *
  cases l1 with
  | nil => simpa using pos
  | cons g gt =>
    have not_gap : IsGap g = false := dropWhile_head IsGap l g gt hl1
    have r_le := length_dropWhile_le' (fun b => !EndsName b) (g :: gt)
    generalize hr : (g :: gt).dropWhile (fun b => !EndsName b) = r at *
    cases r with
    | nil => simpa using pos
    | cons x v =>
      have x_stops : EndsName x = true := by
        have := dropWhile_head (fun b => !EndsName b) (g :: gt) x v hr
        simpa using this
      by_cases x61 : x.val = 61
      · simp only [x61, ite_true]
        have v_lt : v.length < l.length := by simp at r_le l1_le; omega
        cases v with
        | nil => simpa using pos
        | cons q w =>
          by_cases q34 : q.val = 34
          · simp only [q34, ite_true]
            have := qv_rest_le w
            simp at v_lt ⊢; omega
          · simp only [q34, ite_false]
            have := length_dropWhile_le' (fun b => decide (b.val ≠ 44)) (q :: w)
            simp at this v_lt ⊢; omega
      · simp only [x61, ite_false, List.length_cons]
        have x44 : x.val = 44 := by
          simp [EndsName] at x_stops
          omega
        by_cases stops : EndsName g = true
        · have same_list : (g :: gt).dropWhile (fun b => !EndsName b) = g :: gt := by
            simp [List.dropWhile_cons, stops]
          rw [same_list] at hr
          have gx' : g = x ∧ gt = v := by simpa using hr
          have gx : g = x := gx'.1
          have g44 : g.val = 44 := by rw [gx]; exact x44
          exact absurd g44 (not_gap_not_comma g not_gap)
        · have : (g :: gt).dropWhile (fun b => !EndsName b) = gt.dropWhile (fun b => !EndsName b) := by
            simp [List.dropWhile_cons, stops]
          rw [this] at hr
          have := length_dropWhile_le' (fun b => !EndsName b) gt
          rw [hr] at this
          simp at this r_le l1_le ⊢
          omega

/-- What `entry_at` says of the parameter that it reads at `from_`: where its name is and where its
value is (inside the header), as the windows `Win` of `NextParam` of the text from `from_`, and
where the text left to read begins. -/
def EntryFacts (h : Slice Std.U8) (from_ : Std.Usize) (e : Entry) : Prop :=
  from_.val ≤ e.name_start.val ∧ e.name_start.val ≤ e.name_end.val ∧ e.name_end.val ≤ h.length ∧
  (e.has_value = true ↔ ((NextParam (Win h from_.val h.length)).1).isSome = true) ∧
  (∀ p, (NextParam (Win h from_.val h.length)).1 = some p →
      Win h e.name_start.val e.name_end.val = p.label ∧ e.quoted = p.quoted ∧
      e.value_start.val ≤ e.value_end.val ∧ e.value_end.val ≤ h.length ∧
      Win h e.value_start.val e.value_end.val = p.value) ∧
  Win h e.next.val h.length = (NextParam (Win h from_.val h.length)).2

/-- What the three scans that read an unquoted value leave (the first comma at `stop`, the white
space before the value, the white space after it) is the window the reference reads: the value is
the bytes up to the first comma with the white space around them dropped, and the text left
starts at that comma. -/
theorem unquoted_pure (h : Slice Std.U8) (v n stop vs ve : Nat) (inside : n ≤ h.val.length)
    (s1 : v ≤ stop) (s2 : stop ≤ n)
    (s3 : Win h stop n = (Win h v n).dropWhile (fun b => b != 44#u8))
    (v3 : Win h vs stop = (Win h v stop).dropWhile IsSpace)
    (e3 : Win h vs ve = ((Win h vs stop).reverse.dropWhile IsSpace).reverse) :
    Win h vs ve = TrimEnd (((Win h v n).takeWhile (fun b => decide (b.val ≠ 44))).dropWhile IsSpace) ∧
    Win h stop n = (Win h v n).dropWhile (fun b => decide (b.val ≠ 44)) := by
  have same_pred : (fun b : Std.U8 => b != 44#u8) = (fun b : Std.U8 => decide (b.val ≠ 44)) := by
    funext b; apply Bool.eq_iff_iff.mpr; simp [bne_iff_ne, UScalar.eq_equiv]
  rw [same_pred] at s3
  refine ⟨?_, s3⟩
  have window : Win h v stop = (Win h v n).takeWhile (fun b => decide (b.val ≠ 44)) :=
    win_take_of_drop h v stop n _ s1 s2 inside s3
  rw [e3, v3, window]
  rfl

/-- **`entry_at` reads one parameter as `NextParam` does**, for every header and every place in or
at the end of it: the name and the value it finds are where `NextParam` of the text from there puts
them, they are inside the header, and the text left to read begins at `next`. -/
@[step]
theorem entry_at_spec (h : Slice Std.U8) (from_ : Std.Usize) (inside : from_.val ≤ h.length)
    (room : h.length < Std.Usize.max) :
    entry_at h from_ ⦃ e => EntryFacts h from_ e ⦄ := by
  have hl : h.length = h.val.length := rfl
  have len_h : (Slice.len h).val = h.length := by simp [Slice.len, Slice.length]
  unfold entry_at
  step as ⟨ ns, ns1, ns2, hA ⟩
  step as ⟨ eq, eq1, eq2, hB ⟩
  step as ⟨ ne, ne1, ne2, hC ⟩
  rw [len_h] at hA hB
  have hTake : Win h ns.val eq.val = (Win h ns.val h.length).takeWhile (fun b => !EndsName b) :=
    win_take_of_drop h ns.val eq.val h.length _ eq1 (by omega) (by omega) hB
  have np : NextParam (Win h from_.val h.length) =
      (match Win h eq.val h.length with
        | [] => (none, [])
        | x :: v =>
          if x.val = 61 then
            match v with
            | [] => (some ⟨Win h ns.val ne.val, false, []⟩, [])
            | q :: w =>
              if q.val = 34 then (some ⟨Win h ns.val ne.val, true, (QuotedValue w).1⟩, (QuotedValue w).2)
              else (some ⟨Win h ns.val ne.val, false,
                TrimEnd ((v.takeWhile (fun b => b.val ≠ 44)).dropWhile IsSpace)⟩,
                v.dropWhile (fun b => b.val ≠ 44))
          else (none, x :: v)) := by
    unfold NextParam
    simp only []
    rw [← hA, ← hTake, ← hB]
    have : TrimEnd (Win h ns.val eq.val) = Win h ns.val ne.val := hC.symm
    rw [this]
    rfl
  unfold EntryFacts
  rw [np]
  have hn : (h.len).val = h.length := len_h
  by_cases lt : eq < h.len
  · simp only [lt, ite_true]
    step as ⟨ x, is_x ⟩
    have cons := win_cons h eq.val h.length (by scalar_tac) (by omega) x is_x
    rw [cons]
    dsimp only
    by_cases e61 : x = 61#u8
    · have x61 : x.val = 61 := by simp [e61]
      rw [if_pos e61, if_pos x61]
      step as ⟨ v, is_v ⟩
      by_cases vlt : v < h.len
      · simp only [vlt, ite_true]
        step as ⟨ y, is_y ⟩
        have cons2 := win_cons h v.val h.length (by scalar_tac) (by omega) y is_y
        have cons2' : Win h (eq.val + 1) h.length = y :: Win h (v.val + 1) h.length := by
          rw [← is_v]; exact cons2
        rw [cons2']
        dsimp only
        by_cases e34 : y = 34#u8
        · have y34 : y.val = 34 := by simp [e34]
          rw [if_pos e34, if_pos y34]
          step as ⟨ i3, is_i3 ⟩
          step as ⟨ close, c1, c2, c3, c4 ⟩
          step as ⟨ i4, is_i4 ⟩
          have i3_is : i3.val = v.val + 1 := by omega
          rw [i3_is] at c4 c3
          refine ⟨ns1, ne1, by omega, ?_, ?_, ?_⟩
          · simp
          · intro p hp
            simp only [Option.some.injEq] at hp
            subst hp
            refine ⟨rfl, rfl, by omega, by omega, ?_⟩
            simp only [i3_is]
            exact c3.symm
          · simp only [is_i4]
            exact c4.symm
        · have y34 : ¬ y.val = 34 := fun hy => e34 (UScalar.eq_of_val_eq hy)
          rw [if_neg e34, if_neg y34, ← cons2]
          step as ⟨ stop, s1, s2, s3 ⟩
          step as ⟨ vs, v1, v2, v3 ⟩
          step as ⟨ ve, e1, e2, e3 ⟩
          have s2' : stop.val ≤ h.length := by omega
          have up := unquoted_pure h v.val h.length stop.val vs.val ve.val (by omega) s1 s2' s3 v3 e3
          refine ⟨ns1, ne1, by omega, ?_, ?_, ?_⟩
          · simp
          · intro p hp
            simp only [Option.some.injEq] at hp
            subst hp
            refine ⟨rfl, rfl, by omega, by omega, up.1⟩
          · exact up.2
      · have far : Win h (eq.val + 1) h.length = [] := win_end h _ _ (by scalar_tac)
        have vlt' : ¬ v < h.len := vlt
        simp only [vlt, ite_false]
        step as ⟨ stop, s1, s2, s3 ⟩
        step as ⟨ vs, v1, v2, v3 ⟩
        step as ⟨ ve, e1, e2, e3 ⟩
        have s2' : stop.val ≤ h.length := by omega
        have up := unquoted_pure h v.val h.length stop.val vs.val ve.val (by omega) s1 s2' s3 v3 e3
        have vwin : Win h v.val h.length = [] := by rw [is_v]; exact far
        rw [far]
        dsimp only
        rw [vwin] at up
        simp only [List.takeWhile_nil, List.dropWhile_nil] at up
        refine ⟨ns1, ne1, by omega, ?_, ?_, ?_⟩
        · simp
        · intro p hp
          simp only [Option.some.injEq] at hp
          subst hp
          refine ⟨rfl, rfl, by omega, by omega, ?_⟩
          rw [up.1]; rfl
        · exact up.2
    · have x61 : ¬ x.val = 61 := fun hx => e61 (UScalar.eq_of_val_eq hx)
      rw [if_neg e61, if_neg x61]
      refine (WP.spec_ok _).mpr ?_
      dsimp only
      refine ⟨ns1, ne1, by omega, ?_, ?_, ?_⟩
      · simp
      · intro p hp; simp at hp
      · exact cons
  · have far : Win h eq.val h.length = [] := win_end h _ _ (by scalar_tac)
    simp only [lt, ite_false]
    rw [far]
    refine (WP.spec_ok _).mpr ?_
    dsimp only
    refine ⟨ns1, ne1, by omega, ?_, ?_, ?_⟩
    · simp
    · intro p hp; simp at hp
    · exact far

/-- One round of `ParamsOf` on a text that is not empty: the parameter `NextParam` finds (if any),
then the parameters of what is left, with one round less to go. -/
theorem params_of_succ (f : Nat) (l : List Std.U8) (nonempty : l ≠ []) :
    ParamsOf (f + 1) l = (match (NextParam l).1 with | some p => [p] | none => []) ++
      ParamsOf f (NextParam l).2 := by
  cases l with
  | nil => exact absurd rfl nonempty
  | cons x t => simp [ParamsOf]; rfl

/-- Nothing is read of an empty text. -/
theorem params_of_nil (f : Nat) : ParamsOf f [] = [] := by
  cases f <;> simp [ParamsOf]

/-- The reference says a parameter matches the key when its name, in small letters, is the key. -/
def Matches (key : Slice Std.U8) (p : RefParam) : Bool :=
  decide (p.label.map Lower = key.val.map (·.val))

end HttpCore
