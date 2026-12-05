-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: that `parse_numbers` of crates/toc-core reads exactly the grammar of a
-- position (the claim `ParseNumbersIsTheGrammar` of Spec.lean).
--
-- Why it is needed: the position of a table comes from an annotation of an image nobody vouched
-- for; this is the proof that what the loop over its bytes accepts is the grammar and nothing
-- else, for any bytes.  The proof has two parts: the loop does what `scan`, a function on lists
-- of bytes written here, does (`parse_numbers_loop_scans`); and `scan` accepts exactly the
-- grammar (`scan_sound`: what it accepts is in the grammar; `scan_complete`: what is in the grammar
-- it accepts).
--
-- Read before this file: Spec.lean, and `parse_numbers` of src/lib.rs.
--
-- Notation: `scan count done v seen t` is what the loop gives when it has read the numbers `done`,
-- is in a number of value `v` (`seen`: it has a digit already) and the bytes `t` are left.
-- `loop.spec_decr_nat` proves that a loop returns because a number goes down at each turn and a
-- fact (the invariant) is kept by each turn; `split` makes one case of each `if`; `step as ⟨ x, hx ⟩`
-- runs one Rust line and names its result `x` and what is known of it `hx`.
import TocCore.Spec

open Aeneas Aeneas.Std Result velarx_toc_core

namespace TocCore

/-- The largest `u64`, as a number. -/
theorem u64_max_is : Std.U64.max = 18446744073709551615 := by
  scalar_tac

/-- The largest `u64`, as Aeneas writes it in the code. -/
theorem u64_rmax_is : U64.rMax = 18446744073709551615 := by
  decide

/-- `u64::MAX` of the Rust source is the largest `u64`. -/
theorem u64_const_max_is : core.num.U64.MAX.val = Std.U64.max := by
  have : core.num.U64.MAX.val = 18446744073709551615 := by decide
  have := u64_max_is
  omega

/-- The digits of `c` written one more digit `d`: `NumberOf (c ++ [d]) = 10 * NumberOf c + d`. -/
theorem number_of_snoc (c : List Std.U8) (d : Std.U8) :
    NumberOf (c ++ [d]) = 10 * NumberOf c + (d.val - 48) := by
  simp [NumberOf, List.foldl_append]

/-- Digits written after digits do not make the number smaller. -/
theorem number_of_le_append (c t : List Std.U8) : NumberOf c ≤ NumberOf (c ++ t) := by
  induction t generalizing c with
  | nil => simp
  | cons x t ih =>
    have := ih (c ++ [x])
    rw [number_of_snoc] at this
    simp only [List.append_assoc, List.singleton_append] at this
    omega

/-- A string that is a position has only digits and colons. -/
theorem position_bytes (s : List Std.U8) (ns : List Nat) (h : IsPosition s ns) :
    ∀ b ∈ s, IsDigit b ∨ b = 58#u8 := by
  induction h with
  | last number => exact fun b inside => Or.inl (number.2.1 b inside)
  | more number _ ih =>
    intro b inside
    rcases List.mem_append.mp inside with inside | inside
    · exact Or.inl (number.2.1 b inside)
    · rcases List.mem_cons.mp inside with is_colon | inside
      · exact Or.inr is_colon
      · exact ih b inside

/-- A position has at least one number. -/
theorem position_not_empty (s : List Std.U8) (ns : List Nat) (h : IsPosition s ns) : ns ≠ [] := by
  cases h <;> simp

/-- The colon is not a digit. -/
theorem colon_is_no_digit : ¬ IsDigit 58#u8 := by
  simp [IsDigit]

/-- What a position is, read the other way: one number alone, or a number, a colon and a
position.  (The two ways `IsPosition` is made, for a string that is not a variable.) -/
theorem position_cases {s : List Std.U8} {ns : List Nat} (h : IsPosition s ns) :
    (∃ v, ns = [v] ∧ IsNumber s v) ∨
    (∃ (f r : List Std.U8) (v : Nat) (vs : List Nat),
      ns = v :: vs ∧ s = f ++ 58#u8 :: r ∧ IsNumber f v ∧ IsPosition r vs) := by
  cases h with
  | last number => exact Or.inl ⟨_, rfl, number⟩
  | more number position => exact Or.inr ⟨_, _, _, _, rfl, rfl, number, position⟩

/-- Two strings with no colon that are followed by a colon and the same bytes are the same,
and so are the bytes after the colon. -/
theorem same_field (c t f r : List Std.U8) (no_c : ∀ b ∈ c, b ≠ 58#u8)
    (no_f : ∀ b ∈ f, b ≠ 58#u8) (same : c ++ 58#u8 :: t = f ++ 58#u8 :: r) : c = f ∧ t = r := by
  induction c generalizing f with
  | nil =>
    cases f with
    | nil => simpa using same
    | cons a f =>
      simp at same
      exact absurd same.1.symm (no_f a (by simp))
  | cons a c ih =>
    cases f with
    | nil =>
      simp at same
      exact absurd same.1 (no_c a (by simp))
    | cons a' f =>
      simp at same
      obtain ⟨is_a, rest⟩ := same
      obtain ⟨is_c, is_t⟩ := ih f (fun b inside => no_c b (by simp [inside]))
        (fun b inside => no_f b (by simp [inside])) rest
      exact ⟨by simp [is_a, is_c], is_t⟩

/-- If the bytes `c` have no colon, and `c ++ x` is `f ++ 58 :: r` where `f` has none either, then
`c` is the beginning of `f`: the first colon of the string is the one after `f`. -/
theorem before_the_colon (c x f r : List Std.U8) (no_colon : ∀ b ∈ c, b ≠ 58#u8)
    (same : c ++ x = f ++ 58#u8 :: r) : ∃ t1, f = c ++ t1 ∧ x = t1 ++ 58#u8 :: r := by
  induction c generalizing f with
  | nil => exact ⟨f, by simpa using same⟩
  | cons a c ih =>
    cases f with
    | nil =>
      simp at same
      exact absurd same.1 (no_colon a (by simp))
    | cons a' f =>
      simp at same
      obtain ⟨is_a, rest⟩ := same
      obtain ⟨t1, hf, hx⟩ := ih f (fun b inside => no_colon b (by simp [inside])) rest
      exact ⟨t1, by simp [is_a, hf], hx⟩

/-- Digits that begin a position (and are followed by what is left of it) are at most the largest
`u64`: they are the beginning of the first number of the position. -/
theorem position_begins_with_a_small_number (c t : List Std.U8) (ns : List Nat)
    (digits : ∀ d ∈ c, IsDigit d) (h : IsPosition (c ++ t) ns) :
    NumberOf c ≤ Std.U64.max := by
  have no_colon : ∀ b ∈ c, b ≠ 58#u8 := fun b inside is_colon =>
    colon_is_no_digit (is_colon ▸ digits b inside)
  rcases position_cases h with ⟨v, _, number⟩ | ⟨f, r, v, vs, _, split, number, _⟩
  · have : NumberOf c ≤ NumberOf (c ++ t) := number_of_le_append c t
    have bound := number.2.2.2
    have value := number.2.2.1
    omega
  · obtain ⟨t1, hf, _⟩ := before_the_colon c t f r no_colon split
    have : NumberOf c ≤ NumberOf f := by rw [hf]; exact number_of_le_append c t1
    have bound := number.2.2.2
    have value := number.2.2.1
    omega

/-- What the loop of `parse_numbers` gives when it is at a byte of `t`, written as a function on
lists: `done` are the numbers it has read, `v` the value of the number it is reading, `seen` whether
that number has a digit.  A colon ends a number that has a digit if there are numbers to come
(fewer than `count`); a digit goes on the number if it still fits in a `u64`; any other byte is
refused.  At the end of the bytes the last number is the last of exactly `count`. -/
def scan (count : Nat) : List Nat → Nat → Bool → List Std.U8 → Option (List Nat)
  | done, v, seen, [] =>
      if seen = true ∧ done.length + 1 = count then some (done ++ [v]) else none
  | done, v, seen, b :: t =>
      if b.val = 58 then
        (if seen = true ∧ done.length + 1 < count then scan count (done ++ [v]) 0 false t
         else none)
      else if 48 ≤ b.val ∧ b.val ≤ 57 then
        (if v ≤ (18446744073709551615 - (b.val - 48)) / 10 then
           scan count done (10 * v + (b.val - 48)) true t
         else none)
      else none

/-- What `scan` accepts is in the grammar: if `scan` answers `ns` from a state that has read
`done`, is in the number written by the digits `c` and has the bytes `t` left, then `ns` is `done`
and the numbers of the position `c ++ t`. -/
theorem scan_sound (count : Nat) (t : List Std.U8) :
    ∀ (done : List Nat) (v : Nat) (seen : Bool) (c : List Std.U8) (ns : List Nat),
      (∀ d ∈ c, IsDigit d) → v = NumberOf c → v ≤ Std.U64.max → (seen = true ↔ c ≠ []) →
      scan count done v seen t = some ns →
      ∃ rest, ns = done ++ rest ∧ IsPosition (c ++ t) rest := by
  induction t with
  | nil =>
    intro done v seen c ns digits is_v small has_digit answer
    simp only [scan] at answer
    split at answer
    · rename_i accepted
      have : done ++ [v] = ns := Option.some.inj answer
      refine ⟨[v], this.symm, ?_⟩
      rw [List.append_nil]
      exact IsPosition.last ⟨has_digit.mp accepted.1, digits, is_v, small⟩
    · simp at answer
  | cons b t ih =>
    intro done v seen c ns digits is_v small has_digit answer
    simp only [scan] at answer
    split at answer
    · -- a colon
      rename_i is_colon
      split at answer
      · rename_i can_end
        obtain ⟨rest, is_ns, position⟩ := ih (done ++ [v]) 0 false [] ns (by simp) (by simp [NumberOf])
          (by simp [Std.U64.max]) (by simp) answer
        have colon : b = 58#u8 := UScalar.eq_of_val_eq (by simpa using is_colon)
        refine ⟨v :: rest, by simp [is_ns], ?_⟩
        rw [colon]
        exact IsPosition.more ⟨has_digit.mp can_end.1, digits, is_v, small⟩ (by simpa using position)
      · simp at answer
    · split at answer
      · -- a digit
        rename_i not_colon is_digit
        split at answer
        · rename_i fits
          have digit : IsDigit b := is_digit
          obtain ⟨rest, is_ns, position⟩ := ih done (10 * v + (b.val - 48)) true (c ++ [b]) ns
            (by
              intro d inside
              rcases List.mem_append.mp inside with inside | inside
              · exact digits d inside
              · rw [List.mem_singleton.mp inside]; exact digit)
            (by rw [number_of_snoc, is_v])
            (by have := u64_max_is; omega) (by simp) answer
          exact ⟨rest, is_ns, by simpa using position⟩
        · simp at answer
      · simp at answer

/-- What is in the grammar `scan` accepts: if the position `c ++ t` is the numbers `rest`, and
`done` and `rest` are `count` numbers, then `scan` answers `done ++ rest` from the state of the
digits `c`. -/
theorem scan_complete (count : Nat) (t : List Std.U8) :
    ∀ (done : List Nat) (v : Nat) (seen : Bool) (c : List Std.U8) (rest : List Nat),
      (∀ d ∈ c, IsDigit d) → v = NumberOf c → (seen = true ↔ c ≠ []) →
      IsPosition (c ++ t) rest → done.length + rest.length = count →
      scan count done v seen t = some (done ++ rest) := by
  induction t with
  | nil =>
    intro done v seen c rest digits is_v has_digit position size
    rw [List.append_nil] at position
    rcases position_cases position with ⟨w, is_rest, number⟩ | ⟨f, r, w, vs, _, split, number, _⟩
    · subst is_rest
      simp only [scan]
      have accepted : seen = true ∧ done.length + 1 = count :=
        ⟨has_digit.mpr number.1, by simpa using size⟩
      simp only [accepted, and_self, ↓reduceIte]
      rw [is_v, ← number.2.2.1]
    · have colon_inside : 58#u8 ∈ c := by rw [split]; simp
      exact absurd (digits _ colon_inside) colon_is_no_digit
  | cons b t ih =>
    intro done v seen c rest digits is_v has_digit position size
    have no_colon : ∀ x ∈ c, x ≠ 58#u8 := fun x inside is_colon =>
      colon_is_no_digit (is_colon ▸ digits x inside)
    have bytes := position_bytes _ _ position
    have b_inside : b ∈ c ++ b :: t := by simp
    by_cases is_colon : b.val = 58
    · -- a colon ends the number
      have colon : b = 58#u8 := UScalar.eq_of_val_eq (by simpa using is_colon)
      subst colon
      rcases position_cases position with ⟨w, _, number⟩ | ⟨f, r, w, vs, is_rest, split, number, rest_position⟩
      · exact absurd (number.2.1 _ (by simp)) colon_is_no_digit
      · have no_colon_f : ∀ x ∈ f, x ≠ 58#u8 := fun x inside is_colon =>
          colon_is_no_digit (is_colon ▸ number.2.1 x inside)
        obtain ⟨f_is_c, t_is_r⟩ := same_field c t f r no_colon no_colon_f split
        subst f_is_c
        subst t_is_r
        subst is_rest
        have more_numbers : done.length + 1 < count := by
          have : 0 < vs.length := List.length_pos_of_ne_nil (position_not_empty _ _ rest_position)
          simp at size
          omega
        simp only [scan]
        have can_end : seen = true ∧ done.length + 1 < count :=
          ⟨has_digit.mpr number.1, more_numbers⟩
        simp only [is_colon, can_end, and_self, ↓reduceIte]
        have := ih (done ++ [v]) 0 false [] vs (by simp) (by simp [NumberOf]) (by simp)
          (by simpa using rest_position) (by simp at size ⊢; omega)
        rw [this]
        have is_w : v = w := by rw [is_v]; exact number.2.2.1.symm
        simp [is_w]
    · by_cases is_digit : 48 ≤ b.val ∧ b.val ≤ 57
      · -- a digit goes on the number
        have digit : IsDigit b := is_digit
        have position' : IsPosition ((c ++ [b]) ++ t) rest := by simpa using position
        have digits' : ∀ d ∈ c ++ [b], IsDigit d := by
          intro d inside
          rcases List.mem_append.mp inside with inside | inside
          · exact digits d inside
          · rw [List.mem_singleton.mp inside]; exact digit
        have fits := position_begins_with_a_small_number (c ++ [b]) t rest digits' position'
        rw [number_of_snoc, ← is_v] at fits
        simp only [scan]
        have grows : v ≤ (18446744073709551615 - (b.val - 48)) / 10 := by
          have := u64_max_is; omega
        simp only [is_colon, is_digit, grows, and_self, ↓reduceIte]
        exact ih done (10 * v + (b.val - 48)) true (c ++ [b]) rest digits'
          (by rw [number_of_snoc, is_v]) (by simp) position' size
      · -- another byte is not in a position
        exfalso
        rcases bytes b b_inside with digit | colon
        · exact is_digit digit
        · exact is_colon (by simp [colon])

/-- What `parse_numbers` answers, from the state the loop ends in: the numbers read, with the last
one, if the loop did not refuse a byte, the last number has a digit and there are `count` of them. -/
def Finish (count : Nat) (fields : List Nat) (value : Nat) (seen ok : Bool) : Option (List Nat) :=
  if ok = true ∧ seen = true ∧ fields.length + 1 = count then some (fields ++ [value]) else none

/-- **The loop of `parse_numbers` does what `scan` does.**  It returns (every byte is looked at
once, `i` goes up at each turn, no sum or product overflows, the push has room), and the answer
it gives at its end is what `scan` answers from the start of the bytes.  At a turn the loop is in
a state that has `scan` answer the same as from the start: a refusal (`ok` false) answers nothing. -/
theorem parse_numbers_loop_scans (s : Slice Std.U8) (count : Std.Usize) (at_least_one : 1 ≤ count.val) :
    parse_numbers_loop s count (alloc.vec.Vec.new Std.U64) 0#u64 false true 0#usize ⦃ r =>
      Finish count (r.1.val.map (fun x => x.val)) r.2.1.val r.2.2.1 r.2.2.2
        = scan count.val [] 0 false s.val ⦄ := by
  unfold parse_numbers_loop
  apply loop.spec_decr_nat (fun q => s.length + 1 - q.2.2.2.2.val)
    (fun q => q.2.2.2.2.val ≤ s.length ∧
      (if q.2.2.2.1 = true then
        scan count.val (q.1.val.map (fun x => x.val)) q.2.1.val q.2.2.1 (s.val.drop q.2.2.2.2.val)
       else none) = scan count.val [] 0 false s.val)
  · rintro ⟨fields, value, seen, ok, i⟩ ⟨i_le, answer⟩
    simp only at i_le answer ⊢
    unfold parse_numbers_loop.body
    dsimp only [Slice.len]
    split
    · rename_i going
      have going : ok = true := by simpa using going
      subst going
      simp only [↓reduceIte] at answer
      split
      · -- there is a byte
        rename_i below
        have below : i.val < s.length := by scalar_tac
        step as ⟨ byte, byte_post ⟩
        have drop_is : s.val.drop i.val = byte :: s.val.drop (i.val + 1) := by
          rw [List.drop_eq_getElem_cons (by scalar_tac), byte_post]
        rw [drop_is] at answer
        refine WP.spec_bind (Pₘ := fun q : alloc.vec.Vec Std.U64 × Std.U64 × Bool × Bool =>
            (if q.2.2.2 = true then
              scan count.val (q.1.val.map (fun x => x.val)) q.2.1.val q.2.2.1
                (s.val.drop (i.val + 1))
             else none) = scan count.val [] 0 false s.val) ?_ ?_
        · split
          · -- a colon
            rename_i is_colon
            have colon : byte.val = 58 := by scalar_tac
            split
            · rename_i has_digit
              step as ⟨ last, last_post ⟩
              split
              · -- there is room for another number: this one is read
                rename_i can_end
                have room : fields.val.length < count.val - 1 := by
                  have := alloc.vec.Vec.len_val fields
                  scalar_tac
                step as ⟨ fields2, fields2_post ⟩
                simp only [↓reduceIte]
                rw [← answer]
                simp [scan, colon, has_digit, fields2_post]
                omega
              · -- it was the last number
                rename_i cannot_end
                have no_room : ¬ fields.val.length < count.val - 1 := by
                  have := alloc.vec.Vec.len_val fields
                  scalar_tac
                simp only [WP.spec_ok]
                rw [← answer]
                simp [scan, colon, has_digit]
                intro _; omega
            · rename_i no_digit
              simp only [WP.spec_ok]
              rw [← answer]
              simp [scan, colon, no_digit]
          · rename_i not_colon
            have not_colon : byte.val ≠ 58 := by scalar_tac
            refine WP.spec_bind (Pₘ := fun t : Std.U64 × Bool × Bool =>
                (if t.2.2 = true then
                  scan count.val (fields.val.map (fun x => x.val)) t.1.val t.2.1
                    (s.val.drop (i.val + 1))
                 else none) = scan count.val [] 0 false s.val) ?_ ?_
            · split
              · rename_i low_enough
                have low_enough : 48 ≤ byte.val := by scalar_tac
                split
                · rename_i high_enough
                  have high_enough : byte.val ≤ 57 := by scalar_tac
                  step as ⟨ small, small_post ⟩
                  simp only [lift, Std.bind_ok]
                  have digit_val : (UScalar.cast UScalarTy.U64 small).val = byte.val - 48 := by
                    scalar_tac
                  have max_val := u64_const_max_is
                  have rmax := u64_rmax_is
                  have max_is := u64_max_is
                  step as ⟨ rest, rest_post ⟩
                  step as ⟨ share, share_post ⟩
                  split
                  · rename_i fits
                    have fits : value.val ≤ share.val := by scalar_tac
                    have max_is := u64_max_is
                    have fits_bound : value.val * 10 + (byte.val - 48) ≤ Std.U64.max := by
                      omega
                    step as ⟨ times, times_post ⟩
                    step as ⟨ value2, value2_post ⟩
                    rw [← answer]
                    have is_digit : 48 ≤ byte.val ∧ byte.val ≤ 57 := ⟨low_enough, high_enough⟩
                    have grows : value.val ≤ (18446744073709551615 - (byte.val - 48)) / 10 := by
                      omega
                    simp [scan, not_colon, is_digit, grows, value2_post, times_post]
                    rw [show value.val * 10 + small.val = 10 * value.val + (byte.val - 48) by omega]
                  · rename_i too_big
                    have too_big : share.val < value.val := by scalar_tac
                    have not_fits : ¬ value.val ≤ (18446744073709551615 - (byte.val - 48)) / 10 := by
                      omega
                    simp only [WP.spec_ok]
                    rw [← answer]
                    simp [scan, not_colon, not_fits]
                · rename_i too_high
                  have too_high : ¬ byte.val ≤ 57 := by scalar_tac
                  simp only [WP.spec_ok]
                  rw [← answer]
                  simp [scan, not_colon, too_high]
              · rename_i too_low
                have too_low : ¬ 48 ≤ byte.val := by scalar_tac
                simp only [WP.spec_ok]
                rw [← answer]
                simp [scan, not_colon, too_low]
            · rintro ⟨v2, seen2, ok2⟩ kept
              exact (WP.spec_ok _).mpr kept
        · rintro ⟨fields1, value1, seen1, ok1⟩ kept
          step as ⟨ i2, i2_post ⟩
          refine ⟨by scalar_tac, by rw [i2_post]; exact kept, by scalar_tac⟩
      · -- every byte was read
        rename_i not_below
        have at_end : i.val = s.length := by scalar_tac
        simp only [WP.spec_ok]
        rw [at_end, List.drop_length] at answer
        simpa [Finish, scan] using answer
    · rename_i refused
      have refused : ok = false := by simpa using refused
      subst refused
      simp only [WP.spec_ok]
      simpa [Finish] using answer
  · simp
  
/-- What `scan` answers has `count` numbers. -/
theorem scan_length (count : Nat) (t : List Std.U8) :
    ∀ (done : List Nat) (v : Nat) (seen : Bool) (ns : List Nat),
      scan count done v seen t = some ns → ns.length = count := by
  induction t with
  | nil =>
    intro done v seen ns answer
    simp only [scan] at answer
    split at answer
    · rename_i accepted
      have : done ++ [v] = ns := Option.some.inj answer
      rw [← this]
      simp
      omega
    · simp at answer
  | cons b t ih =>
    intro done v seen ns answer
    simp only [scan] at answer
    split at answer
    · split at answer
      · exact ih _ _ _ _ answer
      · simp at answer
    · split at answer
      · split at answer
        · exact ih _ _ _ _ answer
        · simp at answer
      · simp at answer

/-- **`scan` accepts exactly the grammar.**  From the start of the bytes `s`, `scan` answers `ns`
exactly when `s` is the position `ns` and `ns` has `count` numbers. -/
theorem scan_is_the_grammar (count : Nat) (s : List Std.U8) (ns : List Nat) :
    scan count [] 0 false s = some ns ↔ (IsPosition s ns ∧ ns.length = count) := by
  constructor
  · intro answer
    obtain ⟨rest, is_ns, position⟩ := scan_sound count s [] 0 false [] ns (by simp)
      (by simp [NumberOf]) (by simp [u64_max_is]) (by simp) answer
    subst is_ns
    exact ⟨by simpa using position, scan_length count s _ _ _ _ answer⟩
  · rintro ⟨position, size⟩
    have := scan_complete count s [] 0 false [] ns (by simp) (by simp [NumberOf]) (by simp)
      (by simpa using position) (by simpa using size)
    simpa using this

/-- What `parse_numbers` does after its loop, when the loop has ended in the state (`fields`,
`value`, `seen`, `ok1`): it answers the numbers read and the last one if the loop did not refuse a
byte, the last number has a digit and there are `count` of them; so, given what the loop is known
to have done (`finish`), the answer is the numbers of the grammar. -/
theorem parse_numbers_tail (s : Slice Std.U8) (count : Std.Usize) (at_least_one : 1 ≤ count.val)
    (fields : alloc.vec.Vec Std.U64) (value : Std.U64) (seen ok1 : Bool)
    (finish : Finish count.val (fields.val.map (fun x => x.val)) value.val seen ok1
      = scan count.val [] 0 false s.val) :
    (if ok1 = true then
      if seen = true then do
        let i1 ← count - 1#usize
        if fields.len = i1 then do
            let fields1 ← fields.push value
            ok (some fields1)
          else ok none
      else ok none
    else ok none : Result (Option (alloc.vec.Vec Std.U64))) ⦃ answer =>
      ∀ ns : List Nat,
        (∃ v, answer = some v ∧ v.val.map (fun x => x.val) = ns) ↔
          (IsPosition s.val ns ∧ ns.length = count.val) ⦄ := by
    -- a refusal: no position is read, and `scan` answers nothing
    have refused : ¬ (ok1 = true ∧ seen = true ∧ fields.val.length + 1 = count.val) →
        ∀ ns, ¬ (IsPosition s.val ns ∧ ns.length = count.val) := by
      intro not_finished ns accepted
      have := (scan_is_the_grammar count.val s.val ns).mpr accepted
      rw [← finish] at this
      simp only [Finish, List.length_map] at this
      have not_finished' : ¬ (ok1 = true ∧ seen = true ∧ fields.val.length + 1 = count.val) :=
        not_finished
      simp only [not_finished', ↓reduceIte] at this
      simp at this
    split
    · rename_i is_ok
      split
      · rename_i has_digit
        step as ⟨ last, last_post ⟩
        split
        · rename_i complete
          have complete : fields.val.length + 1 = count.val := by
            have := alloc.vec.Vec.len_val fields
            scalar_tac
          step as ⟨ fields1, fields1_post ⟩
          intro ns
          have is_ans : scan count.val [] 0 false s.val =
              some (fields.val.map (fun x => x.val) ++ [value.val]) := by
            rw [← finish]
            simp [Finish, is_ok, has_digit, complete]
          constructor
          · rintro ⟨v, is_v, mapped⟩
            cases is_v
            rw [fields1_post] at mapped
            simp at mapped
            have := (scan_is_the_grammar count.val s.val _).mp is_ans
            rw [mapped] at this
            exact this
          · intro accepted
            have := (scan_is_the_grammar count.val s.val ns).mpr accepted
            rw [is_ans] at this
            cases this
            exact ⟨fields1, rfl, by simp [fields1_post]⟩
        · rename_i incomplete
          have incomplete : ¬ fields.val.length + 1 = count.val := by
            have := alloc.vec.Vec.len_val fields
            scalar_tac
          simp only [WP.spec_ok]
          intro ns
          constructor
          · rintro ⟨v, is_none, _⟩
            cases is_none
          · exact fun accepted => absurd accepted (refused (by simp [incomplete]) ns)
      · rename_i no_digit
        simp only [WP.spec_ok]
        intro ns
        constructor
        · rintro ⟨v, is_none, _⟩
          cases is_none
        · exact fun accepted => absurd accepted (refused (by simp [no_digit]) ns)
    · rename_i not_ok
      simp only [WP.spec_ok]
      intro ns
      constructor
      · rintro ⟨v, is_none, _⟩
        cases is_none
      · exact fun accepted => absurd accepted (refused (by simp [not_ok]) ns)

/-- `parse_numbers`, as the claim `ParseNumbersIsTheGrammar` says. -/
theorem parse_numbers_val : ParseNumbersIsTheGrammar := by
  intro s count
  unfold parse_numbers
  split
  · -- no number is asked for
    rename_i zero
    have zero : count.val = 0 := by scalar_tac
    simp only [WP.spec_ok]
    intro ns
    constructor
    · rintro ⟨v, is_none, _⟩
      cases is_none
    · rintro ⟨position, size⟩
      exact absurd (by simp [zero] at size; exact size) (position_not_empty _ _ position)
  · rename_i nonzero
    have at_least_one : 1 ≤ count.val := by scalar_tac
    refine WP.spec_bind (Pₘ := fun r : alloc.vec.Vec Std.U64 × Std.U64 × Bool × Bool =>
        Finish count.val (r.1.val.map (fun x => x.val)) r.2.1.val r.2.2.1 r.2.2.2
          = scan count.val [] 0 false s.val)
      (parse_numbers_loop_scans s count at_least_one) ?_
    rintro ⟨fields, value, seen, ok1⟩ finish
    exact parse_numbers_tail s count at_least_one fields value seen ok1 finish

end TocCore
