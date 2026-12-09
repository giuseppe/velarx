-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `push_all`, `push_escaped` and `push_field` write: the bytes of the
-- field, the bytes of the field with each `"` doubled, and the field as CSV writes it, after a
-- `,` when the text already has a field.
-- Why it is needed: the engine builds the text of `--mount` from names that are not the user's
-- with `push_field`, and what a reader makes of that text depends on exactly these bytes.
-- Read before this file: Spec.lean, Basics.lean.
import VolspecCore.Basics
import VolspecCore.CsvFacts
open Aeneas Aeneas.Std Result velarx_volspec_core
namespace VolspecCore

/-- `Doubled` of a list is at most twice as long. -/
theorem doubled_length_le (l : List Nat) : (Doubled l).length ≤ 2 * l.length := by
  induction l with
  | nil => simp [Doubled]
  | cons c l ih =>
    simp only [Doubled, List.length_append, List.length_cons]
    split <;> simp <;> omega

/-- One byte more, one or two bytes more. -/
theorem doubled_cons_length (c : Nat) (l : List Nat) :
    (Doubled (c :: l)).length = (Doubled l).length + (if c = 34 then 2 else 1) := by
  simp only [Doubled, List.length_append]
  split <;> simp <;> omega

/-- `push_all` adds the rest of the field, from the place `i`. -/
theorem push_all_adds_the_rest (out : alloc.vec.Vec Std.U8) (field : Slice Std.U8)
    (i : Std.Usize) (le : i.val ≤ field.val.length)
    (room : out.val.length + (field.val.length - i.val) ≤ Std.Usize.max) :
    push_all_loop out field i ⦃ r => r.val = out.val ++ field.val.drop i.val ⦄ := by
  unfold push_all_loop
  apply loop.spec_decr_nat (fun (q : alloc.vec.Vec Std.U8 × Std.Usize) => field.val.length - q.2.val)
    (fun (q : alloc.vec.Vec Std.U8 × Std.Usize) => q.2.val ≤ field.val.length ∧ i.val ≤ q.2.val ∧
      q.1.val ++ field.val.drop q.2.val = out.val ++ field.val.drop i.val)
  · rintro ⟨o, j⟩ ⟨j_le, j_ge, same⟩
    simp only at j_le j_ge same
    unfold push_all_loop.body
    dsimp only
    split
    · rename_i below
      step as ⟨ x, x_post ⟩
      have below' : j.val < field.val.length := by scalar_tac
      have lens := congrArg List.length same
      simp only [List.length_append, List.length_drop] at lens room
      have hroom : o.val.length < Std.Usize.max := by
                omega
      step as ⟨ o2, o2_post ⟩
      step as ⟨ next, next_post ⟩
      refine ⟨by scalar_tac, by scalar_tac, ?_, by scalar_tac⟩
      rw [o2_post, List.append_assoc, next_post]
      have drop_j : field.val.drop j.val = x :: field.val.drop (j.val + 1) := by
        rw [x_post]
        exact List.drop_eq_getElem_cons (by simpa using below')
      rw [drop_j] at same
      simpa using same
    · rename_i at_end
      simp only [WP.spec_ok]
      have : j.val = field.val.length := by scalar_tac
      rw [this] at same
      simpa using same
  · refine ⟨le, le_refl _, by simp⟩

/-- `push_escaped` adds the rest of the field, from the place `i`, a `"` doubled. -/
theorem push_escaped_adds_the_rest (out : alloc.vec.Vec Std.U8) (field : Slice Std.U8)
    (i : Std.Usize) (le : i.val ≤ field.val.length)
    (room : out.val.length + 2 * (field.val.length - i.val) ≤ Std.Usize.max) :
    push_escaped_loop out field i ⦃ r =>
      Bytes r.val = Bytes out.val ++ Doubled (Bytes (field.val.drop i.val)) ⦄ := by
  unfold push_escaped_loop
  apply loop.spec_decr_nat (fun (q : alloc.vec.Vec Std.U8 × Std.Usize) => field.val.length - q.2.val)
    (fun (q : alloc.vec.Vec Std.U8 × Std.Usize) => q.2.val ≤ field.val.length ∧ i.val ≤ q.2.val ∧
      Bytes q.1.val ++ Doubled (Bytes (field.val.drop q.2.val)) =
        Bytes out.val ++ Doubled (Bytes (field.val.drop i.val)))
  · rintro ⟨o, j⟩ ⟨j_le, j_ge, same⟩
    simp only at j_le j_ge same
    unfold push_escaped_loop.body
    dsimp only
    split
    · rename_i below
      step as ⟨ x, x_post ⟩
      have below' : j.val < field.val.length := by scalar_tac
      have lens := congrArg List.length same
      have dl := doubled_length_le (Bytes (field.val.drop i.val))
      simp only [List.length_append, Bytes, List.length_map, List.length_drop] at lens dl room
      have drop_j : field.val.drop j.val = x :: field.val.drop (j.val + 1) := by
        rw [x_post]
        exact List.drop_eq_getElem_cons (by simpa using below')
      have cons_len := doubled_cons_length x.val ((field.val.drop (j.val + 1)).map (·.val))
      split
      · rename_i quote
        have xq : x.val = 34 := by simpa [UScalar.eq_equiv] using quote
        have cl : (Doubled (Bytes (field.val.drop j.val))).length = (Doubled (Bytes (field.val.drop (j.val + 1)))).length + 2 := by
          rw [drop_j]; simpa [Bytes, xq] using cons_len
        have h1 : o.val.length + 1 < Std.Usize.max := by
          simp only [Bytes] at cl
          omega
        have h0 : o.val.length < Std.Usize.max := by omega
        step as ⟨ o1, o1_post ⟩
        have h1' : o1.val.length < Std.Usize.max := by rw [o1_post]; simp; omega
        step as ⟨ o2, o2_post ⟩
        step as ⟨ next, next_post ⟩
        refine ⟨by scalar_tac, by scalar_tac, ?_, by scalar_tac⟩
        rw [drop_j] at same
        simp only [Bytes, List.map_cons, Doubled, xq, if_true] at same ⊢
        rw [o2_post, o1_post, next_post]
        simp only [Bytes, List.map_append, List.map_cons, List.map_nil, xq]
        simpa [List.append_assoc] using same
      · rename_i plain
        have xq : x.val ≠ 34 := by simpa [UScalar.eq_equiv] using plain
        have cl : (Doubled (Bytes (field.val.drop j.val))).length = (Doubled (Bytes (field.val.drop (j.val + 1)))).length + 1 := by
          rw [drop_j]; simpa [Bytes, xq] using cons_len
        have h0 : o.val.length < Std.Usize.max := by
          simp only [Bytes] at cl
          omega
        step as ⟨ o2, o2_post ⟩
        step as ⟨ next, next_post ⟩
        refine ⟨by scalar_tac, by scalar_tac, ?_, by scalar_tac⟩
        rw [drop_j] at same
        simp only [Bytes, List.map_cons, Doubled, xq, if_false] at same ⊢
        rw [o2_post, next_post]
        simp only [Bytes, List.map_append, List.map_cons, List.map_nil]
        simpa [List.append_assoc] using same
    · rename_i at_end
      simp only [WP.spec_ok]
      have : j.val = field.val.length := by scalar_tac
      rw [this] at same
      simpa [Doubled, Bytes] using same
  · exact ⟨le, le_refl _, rfl⟩


/-- `has` of the whole field. -/
theorem has_in_the_whole (f : Slice Std.U8) (c : Std.U8) :
    has f { start := 0#usize, «end» := Slice.len f } c ⦃ r => (r = true ↔ c.val ∈ Bytes f.val) ⦄ := by
  have hl : (Slice.len f).val = f.val.length := by simp [Slice.len, Slice.length]
  have whole : Piece (Bytes f.val) 0 f.val.length = Bytes f.val := by simp [Piece, Bytes]
  have := has_looks_in_the_piece f { start := 0#usize, «end» := Slice.len f } c
    (by simp [hl]) (by simp [hl, Slice.length])
  apply Std.WP.spec_mono this
  intro r hr
  simpa [hl, whole] using hr

/-- `needs_quotes` says whether the field has a `,` or a `"`. -/
theorem needs_quotes_looks_for_the_two (f : Slice Std.U8) :
    needs_quotes f ⦃ r => (r = true ↔ NeedsQuotes (Bytes f.val)) ⦄ := by
  unfold needs_quotes
  dsimp only
  have h1 := has_in_the_whole f 44#u8
  have h2 := has_in_the_whole f 34#u8
  apply Std.WP.spec_bind h1
  intro b hb
  split
  · rename_i yes
    simp only [WP.spec_ok]
    simp only [NeedsQuotes]
    have := hb.mp yes
    simp only [true_iff]
    exact Or.inl (by simpa using this)
  · rename_i no
    apply Std.WP.spec_mono h2
    intro r hr
    simp only [NeedsQuotes]
    have not44 : ¬ (44 ∈ Bytes f.val) := fun m => no (hb.mpr (by simpa using m))
    rw [hr]
    constructor
    · intro m; exact Or.inr (by simpa using m)
    · rintro (m | m)
      · exact absurd m (by simpa using not44)
      · simpa using m


/-- What `push_field` does after the `,`: the field, quoted or not. -/
theorem push_field_after_the_comma (o1 : alloc.vec.Vec Std.U8) (f : Slice Std.U8)
    (room : o1.val.length + 2 * f.val.length + 2 ≤ Std.Usize.max) :
    (do
      let b1 ← needs_quotes f
      if b1 then
        let out2 ← alloc.vec.Vec.push o1 34#u8
        let out3 ← push_escaped out2 f
        alloc.vec.Vec.push out3 34#u8
      else push_all o1 f) ⦃ r => Bytes r.val = Bytes o1.val ++ WriteField (Bytes f.val) ⦄ := by
  apply Std.WP.spec_bind (needs_quotes_looks_for_the_two f)
  intro b hb
  split
  · rename_i yes
    have need : NeedsQuotes (Bytes f.val) := hb.mp yes
    have hroom : o1.val.length < Std.Usize.max := by omega
    step as ⟨ out2, out2_post ⟩
    have := push_escaped_adds_the_rest out2 f 0#usize (by simp) (by
      rw [out2_post]; simp; omega)
    unfold push_escaped
    apply Std.WP.spec_bind this
    intro out3 out3_post
    have hroom3 : out3.val.length < Std.Usize.max := by
      have d := doubled_length_le (Bytes f.val)
      have l := congrArg List.length out3_post
      simp only [List.length_append, Bytes, List.length_map, out2_post, List.length_cons,
        List.length_nil] at l d
      simp at l
      omega
    step as ⟨ out4, out4_post ⟩
    have wf : WriteField (Bytes f.val) = 34 :: (Doubled (Bytes f.val) ++ [34]) := by
      rw [WriteField, if_pos need]; rfl
    have b4 : Bytes out4.val = Bytes out3.val ++ [34] := by simp [out4_post, Bytes]
    have b2 : Bytes out2.val = Bytes o1.val ++ [34] := by simp [out2_post, Bytes]
    rw [wf, b4, out3_post, b2]
    simp
  · rename_i no
    have not_need : ¬ NeedsQuotes (Bytes f.val) := fun h => no (hb.mpr h)
    have := push_all_adds_the_rest o1 f 0#usize (by simp) (by simp; omega)
    apply Std.WP.spec_mono this
    intro r hr
    rw [WriteField, if_neg not_need]
    simp [hr, Bytes]

theorem push_field_writes_the_field : PushFieldWritesTheField := by
  intro out f room
  unfold push_field
  step as ⟨ empty, empty_post ⟩
  split
  · rename_i is_empty
    have empty' : out.val = [] := by
      have : out.val.length = 0 := by simpa using empty_post.mp is_empty
      exact List.length_eq_zero_iff.mp this
    simp only [Std.bind_ok]
    apply Std.WP.spec_mono (push_field_after_the_comma out f (by omega))
    intro r hr
    rw [hr]
    simp [empty', Bytes]
  · rename_i not_empty
    have nonempty : out.val ≠ [] := by
      intro h; apply not_empty; apply empty_post.mpr; simp [h]
    have hroom : out.val.length < Std.Usize.max := by omega
    step as ⟨ o1, o1_post ⟩
    apply Std.WP.spec_mono (push_field_after_the_comma o1 f (by rw [o1_post]; simp; omega))
    intro r hr
    rw [hr, o1_post, if_neg nonempty]
    simp [Bytes]


theorem pushing_a_field_adds_that_field : PushingAFieldAddsThatField := by
  intro out f room
  have w := push_field_writes_the_field out f room
  constructor
  · intro nonempty fs reads
    apply Std.WP.spec_mono w
    intro r hr
    rw [hr, if_neg nonempty]
    simpa [List.append_assoc] using a_written_field_is_one_more reads (Bytes f.val)
  · intro empty
    apply Std.WP.spec_mono w
    intro r hr
    rw [hr, empty]
    simpa [Bytes] using ReadsRecord.last (write_field_reads (Bytes f.val))

theorem a_record_has_one_reading : ARecordHasOneReading :=
  fun _ _ _ h h' => record_reading_is_unique h h'

theorem written_fields_are_read : WrittenFieldsAreRead := written_fields_read_back

end VolspecCore
