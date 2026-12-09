-- SPDX-License-Identifier: Apache-2.0
import VolspecCore.Spec
namespace VolspecCore

theorem doubled_append (a b : List Nat) : Doubled (a ++ b) = Doubled a ++ Doubled b := by
  induction a with
  | nil => simp [Doubled]
  | cons c l ih => simp [Doubled, ih]

/-- What is written is read: a field written by `WriteField` is read as that field. -/
theorem write_field_reads (f : List Nat) : ReadsField (WriteField f) f := by
  unfold WriteField
  split
  · exact ReadsField.quoted f
  · rename_i no
    unfold NeedsQuotes at no
    rw [not_or] at no
    exact ReadsField.plain f (fun c hc => ⟨fun h => no.1 (h ▸ hc), fun h => no.2 (h ▸ hc)⟩)

/-- The record that `WriteRecord` writes is read as the fields it was given. -/
theorem written_fields_read_back : ∀ (f : List Nat) (fs : List (List Nat)),
    ReadsRecord (WriteRecord (f :: fs)) (f :: fs)
  | f, [] => by
    simpa [WriteRecord] using ReadsRecord.last (write_field_reads f)
  | f, g :: l => by
    simp only [WriteRecord]
    exact ReadsRecord.next (write_field_reads f) (written_fields_read_back g l)


/-- A doubled text and its closing quote tell where the content ends: the bytes after the quote
do not begin with a quote, so the first quote that is not doubled is the closing one. -/
theorem doubled_split : ∀ (a b x y : List Nat), (∀ z, x ≠ 34 :: z) → (∀ z, y ≠ 34 :: z) →
    Doubled a ++ 34 :: x = Doubled b ++ 34 :: y → a = b ∧ x = y
  | [], [], x, y, _, _, h => by simpa [Doubled] using h
  | [], d :: b, x, y, hx, _, h => by
    exfalso
    by_cases hd : d = 34
    · subst hd
      simp [Doubled] at h
      exact hx _ h
    · simp [Doubled, hd] at h
  | c :: a, [], x, y, _, hy, h => by
    exfalso
    by_cases hc : c = 34
    · subst hc
      simp [Doubled] at h
      exact hy _ h.symm
    · simp [Doubled, hc] at h
  | c :: a, d :: b, x, y, hx, hy, h => by
    by_cases hc : c = 34 <;> by_cases hd : d = 34
    · subst hc; subst hd
      simp [Doubled] at h
      have := doubled_split a b x y hx hy h
      exact ⟨by rw [this.1], this.2⟩
    · exfalso; subst hc
      simp [Doubled, hd] at h
    · exfalso; subst hd
      simp [Doubled, hc] at h
    · simp [Doubled, hc, hd] at h
      have := doubled_split a b x y hx hy h.2
      exact ⟨by rw [h.1, this.1], this.2⟩

/-- Without a `,` in front, the first `,` is the one. -/
theorem split_at_comma : ∀ (t t' r r' : List Nat), (∀ c ∈ t, c ≠ 44) → (∀ c ∈ t', c ≠ 44) →
    t ++ 44 :: r = t' ++ 44 :: r' → t = t' ∧ r = r'
  | [], [], r, r', _, _, h => by simpa using h
  | [], c :: t', r, r', _, ht', h => by
    simp at h
    exact absurd h.1 (ht' c (by simp))
  | c :: t, [], r, r', ht, _, h => by
    simp at h
    exact absurd h.1 (ht c (by simp))
  | c :: t, d :: t', r, r', ht, ht', h => by
    simp at h
    have := split_at_comma t t' r r' (fun x hx => ht x (by simp [hx])) (fun x hx => ht' x (by simp [hx])) h.2
    exact ⟨by rw [h.1, this.1], this.2⟩

theorem quoted_text_ne_nil (f : List Nat) : QuotedText f ≠ [] := by simp [QuotedText]

/-- The two ways a text reads as a field. -/
theorem reads_field_iff (t f : List Nat) :
    ReadsField t f ↔ (t = f ∧ ∀ c ∈ t, c ≠ 44 ∧ c ≠ 34) ∨ t = QuotedText f := by
  constructor
  · intro h
    cases h with
    | plain _ p => exact Or.inl ⟨rfl, p⟩
    | quoted _ => exact Or.inr rfl
  · rintro (⟨rfl, p⟩ | rfl)
    · exact ReadsField.plain _ p
    · exact ReadsField.quoted _

/-- A field has one reading. -/
theorem field_reading_is_unique {t f f' : List Nat} (h : ReadsField t f) (h' : ReadsField t f') :
    f = f' := by
  rw [reads_field_iff] at h h'
  rcases h with ⟨e, p⟩ | e <;> rcases h' with ⟨e', p'⟩ | e'
  · rw [← e, ← e']
  · exact absurd (p 34 (by rw [e']; simp [QuotedText])).2 (by simp)
  · exact absurd (p' 34 (by rw [e]; simp [QuotedText])).2 (by simp)
  · have := doubled_split f f' [] [] (by simp) (by simp)
      (by have := e.symm.trans e'; simpa [QuotedText] using this)
    exact this.1


/-- A field text begins with a `"` when it is in quotes, and has none otherwise. -/
theorem plain_has_no_quote_start {t : List Nat} (p : ∀ c ∈ t, c ≠ 44 ∧ c ≠ 34) :
    ∀ z, t ≠ 34 :: z := by
  intro z h
  exact (p 34 (by rw [h]; simp)).2 rfl

/-- Where a field ends: two fields that are the beginning of the same text, each followed by a
`,`, are the same text. -/
theorem field_ends_at_the_comma {t t' f f' r r' : List Nat} (h : ReadsField t f)
    (h' : ReadsField t' f') (same : t ++ 44 :: r = t' ++ 44 :: r') : t = t' ∧ r = r' := by
  rw [reads_field_iff] at h h'
  rcases h with ⟨e, p⟩ | e <;> rcases h' with ⟨e', p'⟩ | e'
  · exact split_at_comma t t' r r' (fun c hc => (p c hc).1) (fun c hc => (p' c hc).1) same
  · exfalso
    subst e'
    cases t with
    | nil => simp [QuotedText] at same
    | cons c t0 =>
      simp [QuotedText] at same
      exact (p c (by simp)).2 same.1
  · exfalso
    subst e
    cases t' with
    | nil => simp [QuotedText] at same
    | cons c t0 =>
      simp [QuotedText] at same
      exact (p' c (by simp)).2 same.1
  · subst e; subst e'
    have := doubled_split f f' (44 :: r) (44 :: r') (by simp) (by simp)
      (by simpa [QuotedText] using same)
    exact ⟨by rw [this.1], by simpa using this.2⟩

/-- A field is never the beginning of a longer field followed by a `,`: no text that reads as
a field has a `,` outside its quotes, so a field text is not `t' ++ 44 :: r'` for a field `t'`. -/
theorem field_is_not_cut_by_a_comma {t t' f f' r' : List Nat} (h : ReadsField t f)
    (h' : ReadsField t' f') (same : t = t' ++ 44 :: r') : False := by
  rw [reads_field_iff] at h h'
  rcases h with ⟨e, p⟩ | e
  · exact (p 44 (by rw [same]; simp)).1 rfl
  · rcases h' with ⟨e', p'⟩ | e'
    · subst e'
      cases t' with
      | nil => simp [e, QuotedText] at same
      | cons c t0 =>
        rw [e] at same
        simp [QuotedText] at same
        exact (p' c (by simp)).2 same.1
    · subst e'
      rw [e] at same
      have := doubled_split f f' [] (44 :: r') (by simp) (by simp)
        (by simpa [QuotedText] using same)
      simp at this

/-- **A record has one reading**: the same text is not the record of two lists of fields. -/
theorem record_reading_is_unique {t : List Nat} {fs fs' : List (List Nat)}
    (h : ReadsRecord t fs) (h' : ReadsRecord t fs') : fs = fs' := by
  induction h generalizing fs' with
  | last hf =>
    cases h' with
    | last hf' => rw [field_reading_is_unique hf hf']
    | next hf' _ => exact (field_is_not_cut_by_a_comma hf hf' rfl).elim
  | @next t f r fs hf hr ih =>
    generalize e : t ++ 44 :: r = q at h'
    cases h' with
    | last hf' =>
      subst e
      exact (field_is_not_cut_by_a_comma hf' hf rfl).elim
    | @next t' f' r' fs' hf' hr' =>
      obtain ⟨rfl, rfl⟩ := field_ends_at_the_comma hf hf' e
      rw [field_reading_is_unique hf hf', ih hr']


/-- A field added to a record that was read is one more field of the record. -/
theorem a_written_field_is_one_more {t : List Nat} {fs : List (List Nat)} (h : ReadsRecord t fs)
    (f : List Nat) : ReadsRecord (t ++ 44 :: WriteField f) (fs ++ [f]) := by
  induction h with
  | last hf => exact ReadsRecord.next hf (ReadsRecord.last (write_field_reads f))
  | next hf hr ih =>
    simp only [List.cons_append, List.append_assoc]
    exact ReadsRecord.next hf ih


/-- A doubled text has no quote that is alone: nothing after the quote that ends a doubled text
can be the rest of a longer doubled text. -/
theorem no_lone_quote : ∀ (g h rest : List Nat), (∀ z, rest ≠ 34 :: z) →
    Doubled h = Doubled g ++ 34 :: rest → False
  | [], [], rest, _, h => by simp [Doubled] at h
  | [], c :: h, rest, hr, e => by
    by_cases hc : c = 34
    · subst hc
      simp [Doubled] at e
      exact hr _ e.symm
    · simp [Doubled, hc] at e
  | c :: g, [], rest, _, e => by
    by_cases hc : c = 34 <;> simp [Doubled, hc] at e
  | c :: g, d :: h, rest, hr, e => by
    by_cases hc : c = 34 <;> by_cases hd : d = 34
    · subst hc; subst hd
      simp [Doubled] at e
      exact no_lone_quote g h rest hr e
    · simp [Doubled, hc, hd] at e
    · simp [Doubled, hc, hd] at e
    · simp [Doubled, hc, hd] at e
      exact no_lone_quote g h rest hr e.2

/-- A record read from fields that each end at a `,`, then more. -/
theorem fields_and_commas_then_record {p rest : List Nat} {gs fs : List (List Nat)}
    (hp : ReadsFieldsAndCommas p gs) (hr : ReadsRecord rest fs) :
    ReadsRecord (p ++ rest) (gs ++ fs) := by
  induction hp with
  | nil => simpa using hr
  | cons hf _ ih =>
    simp only [List.append_assoc, List.cons_append]
    exact ReadsRecord.next hf ih

/-- What follows fields that each end at a `,` is read the same way, whatever the way it is
read: when the whole is a record, the rest is one, and it has the fields that are left. -/
theorem record_after_fields_and_commas {p rest : List Nat} {gs : List (List Nat)}
    (hp : ReadsFieldsAndCommas p gs) {fs : List (List Nat)}
    (hr : ReadsRecord (p ++ rest) fs) : ∃ fs2, ReadsRecord rest fs2 ∧ fs = gs ++ fs2 := by
  induction hp generalizing fs with
  | nil => exact ⟨fs, by simpa using hr, by simp⟩
  | @cons t g r gs hf hp ih =>
    simp only [List.append_assoc, List.cons_append] at hr
    generalize e : t ++ 44 :: (r ++ rest) = q at hr
    cases hr with
    | last hf' => exact (field_is_not_cut_by_a_comma hf' hf e.symm).elim
    | @next t' f' r' fs' hf' hr' =>
      obtain ⟨rfl, rfl⟩ := field_ends_at_the_comma hf hf' e
      obtain ⟨fs2, h2, same⟩ := ih hr'
      exact ⟨fs2, h2, by rw [same, field_reading_is_unique hf' hf]; rfl⟩


/-- One more field, followed by its `,`, after the fields that were read. -/
theorem fields_and_commas_snoc {p t : List Nat} {gs : List (List Nat)} {g : List Nat}
    (hp : ReadsFieldsAndCommas p gs) (hf : ReadsField t g) :
    ReadsFieldsAndCommas (p ++ t ++ [44]) (gs ++ [g]) := by
  induction hp with
  | nil => simpa using ReadsFieldsAndCommas.cons hf ReadsFieldsAndCommas.nil
  | cons hf' _ ih =>
    simp only [List.append_assoc, List.cons_append, List.cons_append] at ih ⊢
    exact ReadsFieldsAndCommas.cons hf' ih

/-- A text with a `"` that is not at its beginning and no `,` before the end of the field has no
reading as a record: neither a plain field (it has a `"`) nor a quoted one (it does not begin with
one). -/
theorem bare_quote_has_no_reading (F tail : List Nat) (no_comma : ∀ c ∈ F, c ≠ 44)
    (has_quote : 34 ∈ F) (not_first : ∀ z, F ≠ 34 :: z)
    (tail_is : tail = [] ∨ ∃ r, tail = 44 :: r) : ¬ ∃ fs, ReadsRecord (F ++ tail) fs := by
  rintro ⟨fs, h⟩
  have no_start : ∀ g, F ++ tail ≠ QuotedText g := by
    intro g e
    cases F with
    | nil => simp at has_quote
    | cons c F' =>
      simp [QuotedText] at e
      exact not_first F' (by rw [e.1])
  generalize e : F ++ tail = q at h
  cases h with
  | last hf =>
    rw [reads_field_iff] at hf
    rcases hf with ⟨same, p⟩ | q'
    · rcases tail_is with rfl | ⟨r, rfl⟩
      · exact (p 34 (by rw [← e]; simpa using has_quote)).2 rfl
      · exact (p 44 (by rw [← e]; simp)).1 rfl
    · exact no_start _ (e.trans q')
  | @next t f r fs' hf hr =>
    rw [reads_field_iff] at hf
    rcases hf with ⟨same, p⟩ | q'
    · rcases tail_is with rfl | ⟨r', rfl⟩
      · simp at e
        exact no_comma 44 (by rw [e]; simp) rfl
      · have := split_at_comma t F r r' (fun c hc => (p c hc).1) no_comma e.symm
        exact (p 34 (by rw [this.1]; exact has_quote)).2 rfl
    · cases F with
      | nil => simp at has_quote
      | cons c F' =>
        rw [q'] at e
        simp [QuotedText] at e
        exact not_first F' (by rw [← e.1])

/-- A field in quotes followed by something that is neither the end nor a `,`: no reading. -/
theorem quoted_then_other_has_no_reading (a : List Nat) (c : Nat) (tl : List Nat) (c_ne : c ≠ 44)
    (c_ne' : c ≠ 34) : ¬ ∃ fs, ReadsRecord (QuotedText a ++ c :: tl) fs := by
  rintro ⟨fs, h⟩
  generalize e : QuotedText a ++ c :: tl = q at h
  cases h with
  | last hf =>
    rw [reads_field_iff] at hf
    rcases hf with ⟨same, p⟩ | q'
    · exact (p 34 (by rw [← e]; simp [QuotedText])).2 rfl
    · rename_i f
      have := doubled_split a f (c :: tl) [] (by intro z h; exact c_ne' (by simpa using (List.cons.inj h).1))
        (by simp) (by simpa [QuotedText] using e.trans q')
      simp at this
  | @next t f r fs' hf hr =>
    rw [reads_field_iff] at hf
    rcases hf with ⟨same, p⟩ | q'
    · cases t with
      | nil => simp [QuotedText] at e
      | cons d t' =>
        simp [QuotedText] at e
        exact (p d (by simp)).2 e.1
    · have e2 : QuotedText a ++ c :: tl = QuotedText f ++ 44 :: r := by rw [e, q']
      have := doubled_split a f (c :: tl) (44 :: r)
        (by intro z h; exact c_ne' (by simpa using (List.cons.inj h).1)) (by simp)
        (by simpa [QuotedText] using e2)
      exact c_ne (by simpa using (List.cons.inj this.2).1)

/-- A field that begins a quote and does not end it: no reading. -/
theorem unclosed_has_no_reading (a : List Nat) : ¬ ∃ fs, ReadsRecord (34 :: Doubled a) fs := by
  rintro ⟨fs, h⟩
  generalize e : 34 :: Doubled a = q at h
  cases h with
  | last hf =>
    rw [reads_field_iff] at hf
    rcases hf with ⟨same, p⟩ | q'
    · exact (p 34 (by rw [← e]; simp)).2 rfl
    · rename_i f
      have : Doubled a = Doubled f ++ 34 :: [] := by
        have := e.trans q'
        simpa [QuotedText] using this
      exact no_lone_quote f a [] (by simp) this
  | @next t f r fs' hf hr =>
    rw [reads_field_iff] at hf
    rcases hf with ⟨same, p⟩ | q'
    · cases t with
      | nil => simp at e
      | cons d t' =>
        simp at e
        exact (p d (by simp)).2 e.1
    · have e2 : 34 :: Doubled a = QuotedText f ++ 44 :: r := by rw [e, q']
      have : Doubled a = Doubled f ++ 34 :: 44 :: r := by simpa [QuotedText] using e2
      exact no_lone_quote f a (44 :: r) (by simp) this

end VolspecCore
