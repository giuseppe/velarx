-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `fields` reads of the text of a `--mount`: the loop that reads a
-- quoted field (it unquotes it at the end of the buffer) and the loop over the fields.
-- Why it is needed: `fields` is the reader of the engine; the claim that it reads the text as CSV
-- reads it is what makes `push_field` safe.
-- Read before this file: Spec.lean, Basics.lean, CsvFacts.lean.
import VolspecCore.Basics
import VolspecCore.CsvFacts
open Aeneas Aeneas.Std Result velarx_volspec_core
namespace VolspecCore

/-- **The loop that reads the inside of a quoted field.**  It starts after the opening quote at
`j0`, reads up to `i`, and appends to the buffer what it reads, a doubled `"` as one.  When it
closes, the text between `j0` and the place after the closing quote is the doubled bytes it
appended and a quote, and what follows does not begin with a quote; when it does not, it has read
to `i` and all that is between is the doubled bytes it appended. -/
@[step] theorem quoted_loop (orig : alloc.vec.Vec Std.U8) (i j0 : Std.Usize) (le : j0.val ≤ i.val)
    (inside : i.val ≤ orig.val.length) (room : orig.val.length + (i.val - j0.val) ≤ Std.Usize.max) :
    fields_loop0_loop0 orig i j0 false ⦃ r =>
      ∃ app : List Std.U8, r.1.val = orig.val ++ app ∧ j0.val ≤ r.2.1.val ∧ r.2.1.val ≤ i.val ∧
        app.length ≤ r.2.1.val - j0.val ∧
        (r.2.2 = true → Piece (Bytes orig.val) j0 r.2.1 = Doubled (Bytes app) ++ [34] ∧
          ∀ z, Piece (Bytes orig.val) r.2.1 i ≠ 34 :: z) ∧
        (r.2.2 = false → r.2.1.val = i.val ∧
          Piece (Bytes orig.val) j0 i = Doubled (Bytes app)) ⦄ := by
  unfold fields_loop0_loop0
  apply loop.spec_decr_nat
    (fun (q : alloc.vec.Vec Std.U8 × Std.Usize × Bool) => if q.2.2 = true then 0 else i.val + 1 - q.2.1.val)
    (fun (q : alloc.vec.Vec Std.U8 × Std.Usize × Bool) =>
      ∃ app : List Std.U8, q.1.val = orig.val ++ app ∧ j0.val ≤ q.2.1.val ∧ q.2.1.val ≤ i.val ∧
        app.length ≤ q.2.1.val - j0.val ∧
        (q.2.2 = true → Piece (Bytes orig.val) j0 q.2.1 = Doubled (Bytes app) ++ [34] ∧
          ∀ z, Piece (Bytes orig.val) q.2.1 i ≠ 34 :: z) ∧
        (q.2.2 = false → Piece (Bytes orig.val) j0 q.2.1 = Doubled (Bytes app)))
  · rintro ⟨t, j, closed⟩ ⟨app, t_is, j_ge, j_le, app_len, when_closed, when_open⟩
    simp only at t_is j_ge j_le app_len when_closed when_open
    unfold fields_loop0_loop0.body
    dsimp only
    split
    · rename_i below
      split
      · rename_i is_closed
        simp only [WP.spec_ok]
        refine ⟨app, t_is, j_ge, j_le, by omega, when_closed, fun h => by simp_all⟩
      · rename_i not_closed
        have open_ : closed = false := by simpa using not_closed
        have so_far := when_open open_
        have below' : j.val < i.val := by scalar_tac
        have room_t : t.val.length < Std.Usize.max := by
          rw [t_is]; simp only [List.length_append]; omega
        step as ⟨ b, b_post ⟩
        have b_at : (Bytes orig.val)[j.val]? = some b.val := by
          have : b = orig.val[j.val]'(by omega) := by
            rw [b_post]; simp [t_is, List.getElem_append_left, show j.val < orig.val.length by omega]
          simp [Bytes, this, show j.val < orig.val.length by omega]
        split
        · rename_i plain
          have plain' : b.val ≠ 34 := by simpa [UScalar.eq_equiv] using plain
          step as ⟨ t1, t1_post ⟩
          step as ⟨ j1, j1_post ⟩
          refine ⟨⟨app ++ [b], by simp [t1_post, t_is], by omega, by omega, by simp; omega,
            fun h => absurd h (by simp [open_]), fun _ => ?_⟩, by split <;> scalar_tac⟩
          rw [j1_post, piece_snoc _ _ _ _ (by omega) b_at, so_far]
          simp [Bytes, doubled_append, Doubled, plain']
        · rename_i quote
          have quote' : b.val = 34 := by simpa [UScalar.eq_equiv] using quote
          step as ⟨ i1, i1_post ⟩
          split
          · rename_i more
            have more' : i1.val < i.val := by scalar_tac
            step as ⟨ i2, i2_post ⟩
            have i2_at : (Bytes orig.val)[i1.val]? = some i2.val := by
              have : i2 = orig.val[i1.val]'(by omega) := by
                rw [i2_post]; simp [t_is, List.getElem_append_left, show i1.val < orig.val.length by omega]
              simp [Bytes, this, show i1.val < orig.val.length by omega]
            have closing : Piece (Bytes orig.val) j0 i1 = Doubled (Bytes app) ++ [34] := by
              rw [i1_post, piece_snoc _ _ _ _ (by omega) b_at, so_far, quote']
            split
            · rename_i again
              have again' : i2.val = 34 := by simpa [UScalar.eq_equiv] using again
              step as ⟨ t1, t1_post ⟩
              step as ⟨ j2, j2_post ⟩
              refine ⟨⟨app ++ [34#u8], by simp [t1_post, t_is], by omega, by omega, by simp; omega,
                fun h => absurd h (by simp [open_]), fun _ => ?_⟩, by split <;> scalar_tac⟩
              have : j2.val = i1.val + 1 := by scalar_tac
              rw [this, piece_snoc _ _ _ _ (by omega) i2_at, closing, again']
              simp [Bytes, doubled_append, Doubled]
            · rename_i other
              have other' : i2.val ≠ 34 := by simpa [UScalar.eq_equiv] using other
              simp only [WP.spec_ok]
              refine ⟨⟨app, t_is, by omega, by omega, by omega, fun _ => ⟨closing, fun z h => ?_⟩,
                fun h => by simp at h⟩, by simp; omega⟩
              rw [piece_cons _ _ _ i2.val (by omega) i2_at] at h
              exact other' (by simpa using (List.cons.inj h).1)
          · rename_i no_more
            have : i1.val = i.val := by scalar_tac
            simp only [WP.spec_ok]
            refine ⟨⟨app, t_is, by omega, by omega, by omega, fun _ => ⟨?_, fun z h => ?_⟩,
              fun h => by simp at h⟩, by simp; omega⟩
            · rw [i1_post, piece_snoc _ _ _ _ (by omega) b_at, so_far, quote']
            · rw [this, piece_empty] at h
              simp at h
    · rename_i at_end
      simp only [WP.spec_ok]
      have : j.val = i.val := by scalar_tac
      refine ⟨app, t_is, j_ge, j_le, by omega, when_closed, fun h => ⟨this, ?_⟩⟩
      have := when_open h
      rwa [‹j.val = i.val›] at this
  · refine ⟨[], by simp, ?_, ?_, ?_, ?_, ?_⟩ <;> simp [Piece, Doubled, Bytes, le] <;> omega


open Classical in
/-- The text of each span of `out` in the buffer `t`. -/
def Cont (t : List Std.U8) (out : List Span) : List (List Nat) :=
  out.map (fun s => Piece (Bytes t) s.start.val s.end.val)

/-- Every span of `out` is a range of the buffer `t`. -/
def SpansIn (t : List Std.U8) (out : List Span) : Prop :=
  ∀ s ∈ out, s.start.val ≤ s.end.val ∧ s.end.val ≤ t.length

open Classical in
/-- What the loop over the fields keeps true.  `orig` is the buffer given, `a` and `e` the ends of
the argument, `t` the buffer now, `out` the spans so far, `err` the fault if there is one, `i1` the
place where the next field begins (`e + 1` when the last one was read). -/
def FieldsInv (orig : List Std.U8) (a e : Nat) (t : List Std.U8) (out : List Span)
    (err : Option Fault) (i1 : Nat) : Prop :=
  ∃ app : List Std.U8, t = orig ++ app ∧ app.length + a ≤ (if i1 ≤ e then i1 else e) ∧
    a ≤ i1 ∧ i1 ≤ e + 1 ∧ out.length + a ≤ i1 ∧ SpansIn t out ∧
    (err = none →
      (i1 ≤ e → ∃ gs, ReadsFieldsAndCommas (Piece (Bytes orig) a i1) gs ∧
        Cont t out = gs.filter (· ≠ [])) ∧
      (i1 = e + 1 → ∃ pre gs last g, Piece (Bytes orig) a e = pre ++ last ∧
        ReadsFieldsAndCommas pre gs ∧ ReadsField last g ∧
        Cont t out = (gs ++ [g]).filter (· ≠ []))) ∧
    (∀ f, err = some f → ¬ ∃ fs, ReadsRecord (Piece (Bytes orig) a e) fs)

/-- What the buffer has beyond the argument does not change a piece inside the argument. -/
theorem piece_before_the_new_bytes (orig app : List Std.U8) (s e : Nat) (ordered : s ≤ e) (inside : e ≤ orig.length) :
    Piece (Bytes (orig ++ app)) s e = Piece (Bytes orig) s e := by
  simp only [Piece, Bytes, List.map_append]
  rw [List.drop_append_of_le_length (by simp; omega)]
  have : e - s ≤ (List.drop s (List.map (·.val) orig)).length := by simp; omega
  rw [List.take_append_of_le_length this]

/-- The byte at a place inside the argument is the same in the buffer. -/
theorem byte_before_the_new_bytes (orig app : List Std.U8) (k : Nat) (inside : k < orig.length) :
    (Bytes (orig ++ app))[k]? = (Bytes orig)[k]? := by
  simp [Bytes, List.getElem?_append_left, inside]

/-- A piece that does not begin with a `"`: no quote at its first place. -/
theorem piece_does_not_begin_with_a_quote (l : List Nat) (i e : Nat) (inside : e ≤ l.length)
    (not_quote : ¬ (i < e ∧ l[i]? = some 34)) : ∀ z, Piece l i e ≠ 34 :: z := by
  intro z h
  by_cases below : i < e
  · have hi : i < l.length := by omega
    have first := piece_cons l i e l[i] below (by simp [hi])
    rw [first] at h
    have h0 : l[i] = 34 := (List.cons.inj h).1
    exact not_quote ⟨below, by simp [hi, h0]⟩
  · have : Piece l i e = [] := by simp [Piece]; omega
    rw [this] at h
    simp at h

/-- `clean` says whether there is no fault. -/
@[step] theorem clean_says_no_fault (err : Option Fault) :
    clean err ⦃ r => (r = true ↔ err = none) ⦄ := by
  unfold clean
  cases err <;> simp

/-- `starts_quote` says whether the place `i` is before `e` and holds a `"`. -/
@[step] theorem starts_quote_looks_at_the_byte (s : Slice Std.U8) (e i : Std.Usize)
    (inside : e.val ≤ s.length) :
    starts_quote s e i ⦃ r => (r = true ↔ i.val < e.val ∧ (Bytes s.val)[i.val]? = some 34) ⦄ := by
  unfold starts_quote
  split
  · rename_i below
    step as ⟨ x, x_post ⟩
    have x_at := bytes_at s i x (by scalar_tac) x_post
    constructor
    · intro h
      refine ⟨by scalar_tac, ?_⟩
      have : x.val = 34 := by simpa [UScalar.eq_equiv] using h
      rw [x_at, this]
    · rintro ⟨_, h⟩
      rw [x_at] at h
      have : x.val = 34 := by simpa using h
      simpa [UScalar.eq_equiv] using this
  · rename_i not_below
    simp only [WP.spec_ok]
    constructor
    · intro h; cases h
    · rintro ⟨h, _⟩; exact absurd h (by scalar_tac)

/-- The end of an iteration of the loop over the fields, after a field that was read well: the
span of what was appended is pushed unless it is empty, and the next place is the one after the
end of the field. -/
theorem quoted_tail_runs (t t1 : alloc.vec.Vec Std.U8) (out : alloc.vec.Vec Span)
    (j1 : Std.Usize)
    (P : ControlFlow ((alloc.vec.Vec Std.U8) × (alloc.vec.Vec Span) × (Option Fault) × Std.Usize)
      ((alloc.vec.Vec Std.U8) × (alloc.vec.Vec Span) × (Option Fault)) → Prop)
    (grows : t.val.length ≤ t1.val.length) (room : out.val.length < Std.Usize.max)
    (next : j1.val < Std.Usize.max)
    (good : ∀ (out1 : alloc.vec.Vec Span) (i3 : Std.Usize),
      out1.val = out.val ++ (if t.val.length < t1.val.length
        then [({ start := t.len, «end» := t1.len } : Span)] else []) →
      i3.val = j1.val + 1 → P (ControlFlow.cont (t1, out1, none, i3))) :
    (do
      let err1 ← (ok none : Result (Option Fault))
      let b2 ← clean err1
      let out1 ←
        if b2 = true then do
            let b3 ← is_empty { start := t.len, «end» := t1.len }
            if b3 = true then ok out else out.push { start := t.len, «end» := t1.len }
          else ok out
      let i3 ← j1 + 1#usize
      ok (ControlFlow.cont (t1, out1, err1, i3))) ⦃ r => P r ⦄ := by
  simp only [Std.bind_ok]
  step as ⟨ b2, b2_post ⟩
  have b2_true : b2 = true := by simpa using b2_post
  rw [if_pos b2_true]
  simp only [is_empty, Std.bind_ok]
  have tl : (alloc.vec.Vec.len t).val = t.val.length := by
    simp [alloc.vec.Vec.len, Slice.len, Slice.length, alloc.vec.Vec.val]
  have t1l : (alloc.vec.Vec.len t1).val = t1.val.length := by
    simp [alloc.vec.Vec.len, Slice.len, Slice.length, alloc.vec.Vec.val]
  by_cases empty : t1.val.length ≤ t.val.length
  · have dec : decide (t1.len ≤ t.len) = true := by
      simp [UScalar.le_equiv, tl, t1l, empty]
    simp only [ge_iff_le, dec, if_true]
    step as ⟨ i3, i3_post ⟩
    apply good out i3 _ i3_post
    have : ¬ t.val.length < t1.val.length := by omega
    simp [this]
  · have dec : ¬ decide (t1.len ≤ t.len) = true := by
      simp [UScalar.le_equiv, tl, t1l]; omega
    simp only [ge_iff_le, dec, if_false, Bool.false_eq_true]
    step as ⟨ out1, out1_post ⟩
    step as ⟨ i3, i3_post ⟩
    apply good out1 i3 _ i3_post
    have : t.val.length < t1.val.length := by omega
    simp [this, out1_post]

/-- Spans inside the buffer have the same text when bytes are added after it. -/
theorem cont_after_more_bytes (t app' : List Std.U8) (out : List Span) (spans : SpansIn t out) :
    Cont (t ++ app') out = Cont t out := by
  unfold Cont
  apply List.map_congr_left
  intro s hs
  exact piece_before_the_new_bytes t app' s.start.val s.end.val (spans s hs).1 (spans s hs).2

/-- What was appended is the piece after the old buffer. -/
theorem piece_of_the_new_bytes (t app' : List Std.U8) :
    Piece (Bytes (t ++ app')) t.length (t.length + app'.length) = Bytes app' := by
  simp [Piece, Bytes, List.drop_append]

theorem fields_loop (orig : alloc.vec.Vec Std.U8) (a e : Std.Usize) (le : a.val ≤ e.val)
    (inside : e.val ≤ orig.val.length)
    (room : orig.val.length + (e.val - a.val) + 1 ≤ Std.Usize.max)
    (t : alloc.vec.Vec Std.U8) (out : alloc.vec.Vec Span) (err : Option Fault) (i1 : Std.Usize)
    (inv : FieldsInv orig.val a.val e.val t.val out.val err i1.val) :
    fields_loop0 t e out err i1 ⦃ r =>
      FieldsInv orig.val a.val e.val r.1.val r.2.1.val r.2.2 (e.val + 1) ⦄ := by
  unfold fields_loop0
  apply loop.spec_decr_nat
    (fun (q : alloc.vec.Vec Std.U8 × alloc.vec.Vec Span × Option Fault × Std.Usize) =>
      if q.2.2.1 = none then e.val + 2 - q.2.2.2.val else 0)
    (fun (q : alloc.vec.Vec Std.U8 × alloc.vec.Vec Span × Option Fault × Std.Usize) =>
      FieldsInv orig.val a.val e.val q.1.val q.2.1.val q.2.2.1 q.2.2.2.val)
  · rintro ⟨t, out, err, i⟩ inv
    simp only at inv
    unfold fields_loop0.body
    dsimp only
    split
    · rename_i le_e
      step as ⟨ c, c_post ⟩
      split
      · rename_i no_err
        have err_none : err = none := c_post.mp no_err
        obtain ⟨app, t_is, app_len, a_le, i_le, out_len, spans, when_none, when_some⟩ := inv
        have t_len : t.val.length = orig.val.length + app.length := by rw [t_is]; simp
        have deref_val : t.deref.val = t.val := by simp [alloc.vec.Vec.deref, alloc.vec.Vec.val]
        have e_in : e.val ≤ (alloc.vec.Vec.deref t).length := by
          simp [alloc.vec.Vec.deref, t_is]; omega
        step as ⟨ b1, b1_post ⟩
        split
        · rename_i quoted
          have i_lt : i.val < e.val := (b1_post.mp quoted).1
          have e_orig : e.val ≤ orig.val.length := inside
          have orig_i : (Bytes orig.val)[i.val]? = some 34 := by
            have := (b1_post.mp quoted).2
            rw [deref_val, t_is, byte_before_the_new_bytes _ _ _ (by omega)] at this
            exact this
          have P_i_e : Piece (Bytes orig.val) i e = 34 :: Piece (Bytes orig.val) (i.val + 1) e := by
            have := piece_cons (Bytes orig.val) i.val e 34 i_lt orig_i
            exact this
          obtain ⟨gs, gs_reads, gs_cont⟩ := (when_none err_none).1 (by omega)
          have so_far : app.length + a.val ≤ i.val := by
            have := app_len; simpa [show i.val ≤ e.val by omega] using this
          step as ⟨ j, j_post ⟩
          have orig_piece : ∀ s e', s ≤ e' → e' ≤ e.val →
              Piece (Bytes t.val) s e' = Piece (Bytes orig.val) s e' := by
            intro s e' h1 h2
            rw [t_is]; exact piece_before_the_new_bytes orig.val app s e' h1 (by omega)
          have bytes_t : ∀ k, k < e.val → (Bytes t.val)[k]? = (Bytes orig.val)[k]? := by
            intro k hk; rw [t_is]; exact byte_before_the_new_bytes _ _ _ (by omega)
          have q_inside : e.val ≤ t.val.length := by rw [t_is]; simp; omega
          have q_room : t.val.length + (e.val - j.val) ≤ Std.Usize.max := by
            rw [t_is]; simp only [List.length_append]; omega
          have q_le : j.val ≤ e.val := by omega
          step as ⟨ t1, j1, closed, app', t1_is, j_ge, j1_le, app'_len, closed_post, open_post ⟩
          have t1_len : t1.val.length = orig.val.length + app.length + app'.length := by
            rw [t1_is, t_is]; simp [Nat.add_assoc]
          have spans1 : SpansIn t1.val out.val := by
            intro s hs
            obtain ⟨h1, h2⟩ := spans s hs
            exact ⟨h1, by rw [t1_is]; simp only [List.length_append]; omega⟩
          have whole : Piece (Bytes orig.val) a e = Piece (Bytes orig.val) a i ++ Piece (Bytes orig.val) i e :=
            piece_append _ _ _ _ a_le (by omega)
          by_cases hc : closed = true
          · obtain ⟨closing, no_quote_after⟩ := closed_post hc
            have jv : j.val = i.val + 1 := by scalar_tac
            have i_lt_j1 : i.val < j1.val := by omega
            have F_eq : Piece (Bytes orig.val) i j1 = QuotedText (Bytes app') := by
              have := piece_cons (Bytes orig.val) i.val j1.val 34 i_lt_j1 orig_i
              rw [this, ← jv, ← orig_piece j.val j1.val j_ge j1_le, closing]
              simp [QuotedText]
            have tail_not_quote : ∀ z, Piece (Bytes orig.val) j1 e ≠ 34 :: z := by
              intro z h
              apply no_quote_after z
              rw [orig_piece j1.val e.val j1_le (le_refl _)]; exact h
            have jv' : j.val = i.val + 1 := by scalar_tac
            have g_field : ReadsField (Piece (Bytes orig.val) i j1) (Bytes app') := by
              rw [F_eq]; exact ReadsField.quoted _
            have t_len_le : t.val.length ≤ t1.val.length := by rw [t1_is]; simp
            have fin : ∀ (out1 : alloc.vec.Vec Span) (i3 : Std.Usize),
                out1.val = out.val ++ (if t.val.length < t1.val.length
                  then [({ start := t.len, «end» := t1.len } : Span)] else []) →
                i3.val = j1.val + 1 →
                (j1.val = e.val ∨ (j1.val < e.val ∧ (Bytes orig.val)[j1.val]? = some 44)) →
                FieldsInv orig.val a.val e.val t1.val out1.val none i3.val ∧
                  (if (none : Option Fault) = none then e.val + 2 - i3.val else 0) < e.val + 2 - i.val := by
              intro out1 i3 hout hi3 hlast
              have tlen : (alloc.vec.Vec.len t).val = t.val.length := by
                simp [alloc.vec.Vec.len, Slice.len, Slice.length, alloc.vec.Vec.val]
              have t1len : (alloc.vec.Vec.len t1).val = t1.val.length := by
                simp [alloc.vec.Vec.len, Slice.len, Slice.length, alloc.vec.Vec.val]
              have new_cont : Cont t1.val out1.val =
                  (gs ++ [Bytes app']).filter (· ≠ []) := by
                rw [hout]
                simp only [Cont, List.map_append] at gs_cont ⊢
                have old : List.map (fun s => Piece (Bytes t1.val) s.start.val s.end.val) out.val =
                    List.map (fun s => Piece (Bytes t.val) s.start.val s.end.val) out.val := by
                  have := cont_after_more_bytes t.val app' out.val spans
                  simp only [Cont] at this
                  rw [t1_is]; exact this
                rw [old, gs_cont]
                by_cases grown : t.val.length < t1.val.length
                · have ne : Bytes app' ≠ [] := by
                    intro h
                    have : app' = [] := by simpa [Bytes] using h
                    rw [t1_is, this] at grown; simp at grown
                  have lens : t1.val.length = t.val.length + app'.length := by rw [t1_is]; simp
                  have : Piece (Bytes t1.val) t.val.length t1.val.length = Bytes app' := by
                    rw [t1_is]
                    have h := piece_of_the_new_bytes t.val app'
                    simpa [List.length_append] using h
                  simp [grown, List.filter_append, tlen, t1len, this, ne]
                · have : app' = [] := by
                    have : t1.val.length ≤ t.val.length := by omega
                    have lens : t1.val.length = t.val.length + app'.length := by rw [t1_is]; simp
                    exact List.length_eq_zero_iff.mp (by omega)
                  simp [grown, this, Bytes, List.filter_append]
              refine ⟨⟨app ++ app', by rw [t1_is, t_is]; simp, ?_, by omega, by omega, ?_, ?_,
                fun _ => ⟨fun hle => ?_, fun heq => ?_⟩, fun f h => by simp at h⟩, by simp; omega⟩
              · split <;> simp only [List.length_append] <;> omega
              · rw [hout]; simp only [List.length_append]; split <;> simp <;> omega
              · intro s hs
                rw [hout] at hs
                simp only [List.mem_append] at hs
                rcases hs with hs | hs
                · exact spans1 s hs
                · split at hs
                  · simp at hs; subst hs
                    refine ⟨?_, ?_⟩
                    · simp [tlen, t1len]; omega
                    · simp [t1len]
                  · simp at hs
              · -- another field is to come: this one and its comma
                rcases hlast with h | ⟨below, comma⟩
                · omega
                · refine ⟨gs ++ [Bytes app'], ?_, new_cont⟩
                  have step_p : Piece (Bytes orig.val) j1 (j1.val + 1) = [44] :=
                    piece_one _ _ _ comma
                  have seg : Piece (Bytes orig.val) i (j1.val + 1) = Piece (Bytes orig.val) i j1 ++ [44] := by
                    rw [piece_append _ i.val j1.val (j1.val + 1) (by omega) (by omega), step_p]
                  rw [hi3, piece_append _ a.val i.val (j1.val + 1) a_le (by omega), seg, ← List.append_assoc]
                  exact fields_and_commas_snoc gs_reads g_field
              · -- the last field was read
                rcases hlast with h | ⟨below, comma⟩
                · refine ⟨Piece (Bytes orig.val) a i, gs, Piece (Bytes orig.val) i j1, Bytes app', ?_,
                    gs_reads, g_field, new_cont⟩
                  have : Piece (Bytes orig.val) i j1 = Piece (Bytes orig.val) i e := by rw [h]
                  rw [this]; exact whole
                · omega
            subst err_none
            subst hc
            simp only [if_true]
            by_cases hj : j1 < e
            · rw [if_pos hj]
              have hjv : j1.val < e.val := by scalar_tac
              have j1_t1 : j1.val < t1.val.length := by
                rw [t1_is, t_is]; simp only [List.length_append]; omega
              step as ⟨ c, c_post ⟩
              have c_at : (Bytes orig.val)[j1.val]? = some c.val := by
                have : c = orig.val[j1.val]'(by omega) := by
                  rw [c_post]
                  simp [t1_is, t_is, List.getElem_append_left, show j1.val < orig.val.length by omega]
                simp [Bytes, this, show j1.val < orig.val.length by omega]
              split
              · rename_i other
                have other' : c.val ≠ 44 := by simpa [UScalar.eq_equiv] using other
                simp only [plain, Std.bind_ok]
                step as ⟨ b2, b2_post ⟩
                have b2_false : ¬ b2 = true := fun h => by simpa using b2_post.mp h
                rw [if_neg b2_false]
                step as ⟨ i3, i3_post ⟩
                have tail_cons : Piece (Bytes orig.val) j1 e = c.val :: Piece (Bytes orig.val) (j1.val + 1) e :=
                  piece_cons _ _ _ _ hjv c_at
                have c_not_quote : c.val ≠ 34 := by
                  intro h; apply tail_not_quote _ (by rw [tail_cons, h])
                have bad : ¬ ∃ fs, ReadsRecord (Piece (Bytes orig.val) a e) fs := by
                  rintro ⟨fs, h⟩
                  rw [whole, piece_append _ i.val j1.val e.val (by omega) j1_le, F_eq, tail_cons] at h
                  obtain ⟨fs2, h2, _⟩ := record_after_fields_and_commas gs_reads h
                  exact quoted_then_other_has_no_reading _ _ _ other' c_not_quote ⟨fs2, h2⟩
                refine ⟨⟨app ++ app', by rw [t1_is, t_is]; simp, ?_, by omega, by omega, by omega, spans1,
                  fun h => by simp at h, fun f' h => bad⟩, by simp; omega⟩
                simp only [List.length_append]
                split <;> omega
              · rename_i good
                have good' : c.val = 44 := by simpa [UScalar.eq_equiv] using good
                refine quoted_tail_runs t t1 out j1 _ t_len_le (by omega) (by scalar_tac) ?_
                intro out1 i3 hout hi3
                exact fin out1 i3 hout hi3 (Or.inr ⟨hjv, by rw [c_at, good']⟩)
            · rw [if_neg hj]
              have j1_eq : j1.val = e.val := by scalar_tac
              refine quoted_tail_runs t t1 out j1 _ t_len_le (by omega) (by scalar_tac) ?_
              intro out1 i3 hout hi3
              exact fin out1 i3 hout hi3 (Or.inl j1_eq)
          · have hc' : closed = false := by simpa using hc
            have ⟨j1_e, unclosed⟩ := open_post hc'
            subst hc'
            simp only [Bool.false_eq_true, if_false, Std.bind_ok, plain, Option.isNone_some]
            have P_unclosed : Piece (Bytes orig.val) i e = 34 :: Doubled (Bytes app') := by
              have jv : j.val = i.val + 1 := by scalar_tac
              rw [P_i_e, ← jv, ← orig_piece j.val e.val (by omega) (le_refl _), unclosed]
            step as ⟨ b2, b2_post ⟩
            have b2_false : ¬ b2 = true := fun h => by simpa using b2_post.mp h
            rw [if_neg b2_false]
            step as ⟨ i3, i3_post ⟩
            have bad : ¬ ∃ fs, ReadsRecord (Piece (Bytes orig.val) a e) fs := by
              rintro ⟨fs, h⟩
              rw [whole, P_unclosed] at h
              obtain ⟨fs2, h2, _⟩ := record_after_fields_and_commas gs_reads h
              exact unclosed_has_no_reading _ ⟨fs2, h2⟩
            refine ⟨⟨app ++ app', by rw [t1_is, t_is]; simp, ?_, by omega, by omega, by omega, spans1,
              fun h => by simp at h, fun f' h => bad⟩, by simp; omega⟩
            simp only [List.length_append]
            split <;> omega
        · rename_i plain
          have no_quote : ∀ z, Piece (Bytes orig.val) i e ≠ 34 :: z := by
            apply piece_does_not_begin_with_a_quote _ _ _ (by simpa using inside)
            intro ⟨below, at_i⟩
            apply plain
            apply b1_post.mpr
            refine ⟨below, ?_⟩
            have : (Bytes t.deref.val)[i.val]? = (Bytes orig.val)[i.val]? := by
              rw [deref_val, t_is]
              exact byte_before_the_new_bytes orig.val app i.val (by omega)
            rw [this]; exact at_i
          have i_le_e : i.val ≤ e.val := by scalar_tac
          obtain ⟨gs, gs_reads, gs_cont⟩ := (when_none err_none).1 i_le_e
          step as ⟨ end_, end_after, end_before, end_none, end_found ⟩
          have end_in : end_.val ≤ (alloc.vec.Vec.deref t).length := by omega
          have deref_t : (Bytes t.deref.val) = Bytes orig.val ++ Bytes app := by
            rw [deref_val, t_is]; simp [Bytes]
          step as ⟨ b2, b2_post ⟩
          have piece_t : ∀ s e', s ≤ e' → e' ≤ e.val → Piece (Bytes t.deref.val) s e' = Piece (Bytes orig.val) s e' := by
            intro s e' h1 h2
            have := piece_before_the_new_bytes orig.val app s e' h1 (by omega)
            rw [deref_val, t_is]; exact this
          split
          · rename_i has_quote
            simp only [fault, Std.bind_ok]
            step as ⟨ i2, i2_post ⟩
            have e_orig : e.val ≤ orig.val.length := inside
            have F_t := piece_t i.val end_.val end_after (by omega)
            have has_q := b2_post.mp has_quote
            rw [F_t] at has_q
            have no_c : ∀ c ∈ Piece (Bytes orig.val) i end_, c ≠ 44 := by
              intro c hc h44
              rw [← F_t] at hc
              exact end_none c hc (by simpa using h44)
            have tail_is : Piece (Bytes orig.val) end_ e = [] ∨ ∃ r, Piece (Bytes orig.val) end_ e = 44 :: r := by
              by_cases at_end : end_.val = e.val
              · left; rw [at_end]; simp [Piece]
              · right
                have below : end_.val < e.val := by omega
                have ec := end_found below
                rw [deref_t, List.getElem?_append_left (by simp; omega)] at ec
                have ec' : (Bytes orig.val)[end_.val]? = some 44 := by simpa using ec
                exact ⟨_, piece_cons _ _ _ 44 below ec'⟩
            have split1 : Piece (Bytes orig.val) i e = Piece (Bytes orig.val) i end_ ++ Piece (Bytes orig.val) end_ e :=
              piece_append _ _ _ _ end_after end_before
            have not_first : ∀ z, Piece (Bytes orig.val) i end_ ≠ 34 :: z := by
              intro z h
              apply no_quote (z ++ Piece (Bytes orig.val) end_ e)
              rw [split1, h]; simp
            have none_reads := bare_quote_has_no_reading _ _ no_c has_q not_first tail_is
            have whole : Piece (Bytes orig.val) a e = Piece (Bytes orig.val) a i ++ Piece (Bytes orig.val) i e :=
              piece_append _ _ _ _ a_le i_le_e
            have bad : ¬ ∃ fs, ReadsRecord (Piece (Bytes orig.val) a e) fs := by
              rintro ⟨fs, h⟩
              rw [whole, split1] at h
              obtain ⟨fs2, h2, _⟩ := record_after_fields_and_commas gs_reads h
              exact none_reads ⟨fs2, h2⟩
            refine ⟨⟨app, t_is, ?_, by omega, by omega, by omega, spans, fun h => by simp at h,
              fun f' h => ?_⟩, by simp; omega⟩
            · have so_far : app.length + a.val ≤ i.val := by
                have := app_len; simpa [i_le_e] using this
              split <;> omega
            · exact bad
          · rename_i no_q
            simp only [is_empty, Std.bind_ok]
            have e_orig : e.val ≤ orig.val.length := inside
            have F_t := piece_t i.val end_.val end_after (by omega)
            have no_q' : 34 ∉ Piece (Bytes orig.val) i end_ := by
              intro h; apply no_q; apply b2_post.mpr; rw [F_t]; exact h
            have no_c : ∀ c ∈ Piece (Bytes orig.val) i end_, c ≠ 44 := by
              intro c hc h44
              rw [← F_t] at hc
              exact end_none c hc (by simpa using h44)
            have F_reads : ReadsField (Piece (Bytes orig.val) i end_) (Piece (Bytes orig.val) i end_) :=
              ReadsField.plain _ (fun c hc => ⟨no_c c hc, fun h => no_q' (h ▸ hc)⟩)
            have so_far : app.length + a.val ≤ i.val := by
              have := app_len; simpa [i_le_e] using this
            have whole_i : Piece (Bytes orig.val) a end_ = Piece (Bytes orig.val) a i ++ Piece (Bytes orig.val) i end_ :=
              piece_append _ _ _ _ a_le end_after
            have finish : ∀ (out1 : alloc.vec.Vec Span),
                out1.val = out.val ++ (if i.val < end_.val then [({ start := i, «end» := end_ } : Span)] else []) →
                ∀ i2 : Std.Usize, i2.val = end_.val + 1 →
                FieldsInv orig.val a.val e.val t.val out1.val err i2.val ∧
                  (if err = none then e.val + 2 - i2.val else 0) < e.val + 2 - i.val := by
              intro out1 hout i2 hi2
              have cont_new : Cont t.val out1.val =
                  (gs ++ [Piece (Bytes orig.val) i end_]).filter (· ≠ []) := by
                rw [hout]
                simp only [Cont, List.map_append] at gs_cont ⊢
                rw [gs_cont]
                have F_t' : Piece (Bytes t.val) i end_ = Piece (Bytes orig.val) i end_ := by
                  rw [← deref_val]; exact F_t
                by_cases nonempty : i.val < end_.val
                · have ne : Piece (Bytes orig.val) i end_ ≠ [] := by
                    intro h
                    have := piece_length (Bytes orig.val) i end_ end_after (by simpa using (by omega : end_.val ≤ orig.val.length))
                    rw [h] at this; simp at this; omega
                  simp [nonempty, List.filter_append, F_t', ne]
                · have : Piece (Bytes orig.val) i end_ = [] := by simp [Piece]; omega
                  simp [nonempty, this, List.filter_append]
              refine ⟨⟨app, t_is, ?_, by omega, by omega, ?_, ?_, fun _ => ⟨fun hle => ?_, fun heq => ?_⟩,
                fun f h => by simp [err_none] at h⟩, by simp [err_none]; omega⟩
              · split <;> omega
              · rw [hout]; simp only [List.length_append]; split <;> simp <;> omega
              · intro s hs
                rw [hout] at hs
                simp only [List.mem_append] at hs
                rcases hs with hs | hs
                · exact ⟨(spans s hs).1, by rw [t_is] at *; simp only [List.length_append]; have := (spans s hs).2; omega⟩
                · split at hs
                  · simp at hs; subst hs
                    refine ⟨end_after, ?_⟩
                    rw [t_is]; simp only [List.length_append]; omega
                  · simp at hs
              · -- the fields so far, and this one with its comma
                have below : end_.val < e.val := by omega
                have ec := end_found below
                rw [deref_t, List.getElem?_append_left (by simp; omega)] at ec
                have ec' : (Bytes orig.val)[end_.val]? = some 44 := by simpa using ec
                refine ⟨gs ++ [Piece (Bytes orig.val) i end_], ?_, cont_new⟩
                have step_p : Piece (Bytes orig.val) i (end_.val + 1) =
                    Piece (Bytes orig.val) i end_ ++ [44] := piece_snoc _ _ _ _ end_after ec'
                rw [hi2, piece_append _ a.val i.val (end_.val + 1) a_le (by omega), step_p,
                  ← List.append_assoc]
                exact fields_and_commas_snoc gs_reads F_reads
              · have at_end : end_.val = e.val := by omega
                refine ⟨Piece (Bytes orig.val) a i, gs, Piece (Bytes orig.val) i end_,
                  Piece (Bytes orig.val) i end_, ?_, gs_reads, F_reads, cont_new⟩
                rw [← at_end]; exact whole_i
            by_cases empty : decide (i ≥ end_) = true
            · rw [if_pos empty]
              step as ⟨ i2, i2_post ⟩
              have : ¬ i.val < end_.val := by simp at empty; omega
              exact finish out (by simp [this]) i2 i2_post
            · rw [if_neg empty]
              have lt : i.val < end_.val := by simp at empty; omega
              have out_room : out.val.length < Std.Usize.max := by omega
              step as ⟨ out1, out1_post ⟩
              step as ⟨ i2, i2_post ⟩
              exact finish out1 (by simp [lt, out1_post]) i2 i2_post
      · rename_i some_err
        simp only [WP.spec_ok]
        have not_none : ¬ err = none := fun h => some_err (c_post.mpr h)
        obtain ⟨app, t_is, app_len, a_le, i_le, out_len, spans, when_none, when_some⟩ := inv
        have : i.val ≤ e.val := by scalar_tac
        refine ⟨app, t_is, ?_, by omega, by omega, by omega, spans, fun h => absurd h not_none, when_some⟩
        have h1 := app_len
        split at h1 <;> split <;> omega
    · rename_i past
      simp only [WP.spec_ok]
      obtain ⟨app, t_is, app_len, a_le, i_le, out_len, spans, when_none, when_some⟩ := inv
      have at_end : i.val = e.val + 1 := by scalar_tac
      rw [at_end] at app_len a_le i_le out_len when_none
      refine ⟨app, t_is, app_len, a_le, i_le, out_len, spans, when_none, when_some⟩
  · exact inv


theorem fields_read_the_record : FieldsReadTheRecord := by
  intro text arg ordered inside room
  unfold fields
  have start_inv : FieldsInv text.val arg.start.val arg.end.val text.val
      (alloc.vec.Vec.new Span).val none arg.start.val := by
    refine ⟨[], by simp, by simp; split <;> omega, le_refl _, by omega, by simp, ?_, fun _ => ⟨fun _ => ⟨[], ?_, ?_⟩, fun h => by omega⟩,
      fun f h => by simp at h⟩
    · intro s hs; simp [alloc.vec.Vec.new] at hs
    · simp [Piece]; exact ReadsFieldsAndCommas.nil
    · simp [Cont, alloc.vec.Vec.new]
  apply Std.WP.spec_bind (fields_loop text arg.start arg.end ordered inside (by omega) text
    (alloc.vec.Vec.new Span) none arg.start start_inv)
  rintro ⟨t1, out, err⟩ post
  obtain ⟨app, t1_is, bound, a_le, i_le, out_len, spans, when_none, when_some⟩ := post
  simp only at t1_is spans when_none when_some out_len i_le bound a_le
  cases err with
  | none =>
    change (ok (core.result.Result.Ok out, t1) : Result _) ⦃ _ ⦄
    simp only [WP.spec_ok]
    obtain ⟨pre, gs, last, g, whole, pre_reads, last_reads, cont⟩ := (when_none rfl).2 trivial
    refine ⟨app, t1_is, by split at bound <;> omega, ?_, fun f h => by cases h⟩
    intro spans' h
    cases h
    refine ⟨gs ++ [g], ?_, spans, ?_, by omega⟩
    · rw [whole]
      exact fields_and_commas_then_record pre_reads (ReadsRecord.last last_reads)
    · simpa [Cont] using cont
  | some f =>
    change (ok (core.result.Result.Err f, t1) : Result _) ⦃ _ ⦄
    simp only [WP.spec_ok]
    refine ⟨app, t1_is, by split at bound <;> omega, (fun _ h => by cases h), ?_⟩
    intro f' h
    cases h
    exact when_some _ rfl

end VolspecCore
