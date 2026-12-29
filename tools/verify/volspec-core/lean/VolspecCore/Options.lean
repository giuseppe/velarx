-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what one option of `-v` does (`other_option`, `option_item`) and what the
-- loop over the options does to the mount (`parse_options`).
-- Why it is needed: `from_values` and `parse_volume` take their options from here, so what they
-- accept and what they leave unchanged is what these say.
-- Read before this file: Spec.lean, Found.lean.
import VolspecCore.Found
import VolspecCore.Table
open Aeneas Aeneas.Std Result velarx_volspec_core
set_option linter.unusedSimpArgs false
namespace VolspecCore

/-- Nothing changed. -/
theorem only_table_refl (text : List Nat) (items : List Span) (s : Spec) : OnlyTable text items s s :=
  ⟨rfl, rfl, rfl, rfl, rfl, rfl, ⟨[], by simp, by simp, by simp⟩, fun d h => Or.inl h, fun d h => Or.inl h,
    fun d h => Or.inl h⟩

/-- After a change by the options of a list, a change by one more option. -/
theorem only_table_snoc {text : List Nat} {a : List Span} {o : Span} {s s1 s2 : Spec}
    (h1 : OnlyTable text a s s1) (h2 : OnlyTable text [o] s1 s2) : OnlyTable text (a ++ [o]) s s2 := by
  obtain ⟨k1, so1, t1, sb1, i1, d1, ⟨n1, e1, l1, a1⟩, u1, w1, m1⟩ := h1
  obtain ⟨k2, so2, t2, sb2, i2, d2, ⟨n2, e2, l2, a2⟩, u2, w2, m2⟩ := h2
  refine ⟨by rw [k2, k1], by rw [so2, so1], by rw [t2, t1], by rw [sb2, sb1], by rw [i2, i1],
    by rw [d2, d1], ⟨n1 ++ n2, by rw [e2, e1, List.append_assoc], by simp at l2 ⊢; omega, ?_⟩,
    ?_, ?_, ?_⟩
  · intro e he
    rcases List.mem_append.mp he with h | h
    · obtain ⟨v, o', ho', x⟩ := a1 e h
      exact ⟨v, o', List.mem_append_left _ ho', x⟩
    · obtain ⟨v, o', ho', x⟩ := a2 e h
      exact ⟨v, o', by simpa using List.mem_append_right _ ho', x⟩
  · intro d hd
    rcases u2 d hd with h | ⟨o', ho', v⟩
    · rcases u1 d h with h | ⟨o', ho', v⟩
      · exact Or.inl h
      · exact Or.inr ⟨o', List.mem_append_left _ ho', v⟩
    · exact Or.inr ⟨o', by simpa using List.mem_append_right _ ho', v⟩
  · intro d hd
    rcases w2 d hd with h | ⟨o', ho', v⟩
    · rcases w1 d h with h | ⟨o', ho', v⟩
      · exact Or.inl h
      · exact Or.inr ⟨o', List.mem_append_left _ ho', v⟩
    · exact Or.inr ⟨o', by simpa using List.mem_append_right _ ho', v⟩
  · intro d hd
    rcases m2 d hd with h | ⟨o', ho', v⟩
    · rcases m1 d h with h | ⟨o', ho', v⟩
      · exact Or.inl h
      · exact Or.inr ⟨o', List.mem_append_left _ ho', v⟩
    · exact Or.inr ⟨o', by simpa using List.mem_append_right _ ho', v⟩



/-- `Vec.push` appends the element when the vector has room. -/
theorem push_val {α : Type} (v : alloc.vec.Vec α) (x : α) (room : v.val.length < Std.Usize.max) :
    alloc.vec.Vec.push v x ⦃ r => r.val = v.val ++ [x] ⦄ := by
  step as ⟨ r, r_post ⟩
  exact r_post

/-- **`other_option`** accepts exactly a propagation, a runtime option of the first twenty-two or an
ignored option (in any case), and changes the mount only by the propagation or by that one
extra option, with no value. -/
@[step] theorem other_option_says (text : Slice Std.U8) (o : Span) (s : Spec)
    (ordered : o.start.val ≤ o.end.val) (inside : o.end.val ≤ text.length)
    (room : text.length < Std.Usize.max) (room_extra : s.extra.val.length < Std.Usize.max) :
    other_option text o s ⦃ r =>
      (r.1 = core.result.Result.Ok () ↔ OtherOption (Piece (Bytes text.val) o.start o.end)) ∧
      OnlyTable (Bytes text.val) [o] s r.2 ⦄ := by
  unfold other_option
  apply Std.WP.spec_bind (propagation_fold_says text o ordered inside room)
  intro o1 o1_post
  cases o1 with
  | some p =>
    refine (Std.WP.spec_ok _).mpr ?_
    have : ¬ ∀ k, k < 8 → (Piece (Bytes text.val) o.start o.end).map Fold ≠ PropagationWords[k]! :=
      fun h => by simpa using o1_post.mpr h
    simp only [not_forall, not_not] at this
    obtain ⟨k, hk, e⟩ := this
    refine ⟨⟨fun _ => Or.inl ⟨k, hk, e⟩, fun _ => rfl⟩, ?_⟩
    exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, ⟨[], by simp, by simp, by simp⟩, fun d h => Or.inl h, fun d h => Or.inl h,
      fun d h => Or.inl h⟩
  | none =>
    have no_prop := o1_post.mp rfl
    apply Std.WP.spec_bind (passthrough_says text o true ordered inside)
    intro o2 ⟨o2_some, o2_none⟩
    cases o2 with
    | some id =>
      obtain ⟨id_lt, id_eq⟩ := o2_some id rfl
      step as ⟨ v, v_post ⟩
      refine ⟨⟨fun _ => Or.inr (Or.inl ⟨id.val, id_lt, by simpa [Folded] using id_eq⟩), fun _ => trivial⟩, ?_⟩
      refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, ⟨[⟨id, none⟩], by simpa using v_post, by simp, ?_⟩, fun d h => Or.inl h,
        fun d h => Or.inl h, fun d h => Or.inl h⟩
      intro e he
      rw [List.mem_singleton] at he
      subst he
      exact ⟨rfl, o, by simp, Or.inl ⟨id_lt, by simpa [Folded] using id_eq⟩⟩
    | none =>
      have no_pass := o2_none.mp rfl
      apply Std.WP.spec_bind (is_ignored_says text o true ordered inside)
      intro b b_post
      split
      · rename_i hit
        refine (Std.WP.spec_ok _).mpr ?_
        obtain ⟨k, hk, e⟩ := b_post.mp hit
        refine ⟨⟨fun _ => Or.inr (Or.inr ⟨k, hk, by simpa [Folded] using e⟩), fun _ => rfl⟩, ?_⟩
        exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, ⟨[], by simp, by simp, by simp⟩, fun d h => Or.inl h,
          fun d h => Or.inl h, fun d h => Or.inl h⟩
      · rename_i miss
        simp only [fault, Std.bind_ok]; refine (Std.WP.spec_ok _).mpr ?_
        have not_ign : ¬ ∃ k, k < 4 ∧ (Piece (Bytes text.val) o.start o.end).map Fold = IgnoredWords[k]! := by
          intro h; apply miss; exact b_post.mpr (by simpa [Folded] using h)
        refine ⟨⟨fun h => (by cases h), ?_⟩, ?_⟩
        · rintro (⟨k, hk, e⟩ | ⟨k, hk, e⟩ | h)
          · exact absurd e (no_prop k hk)
          · exact absurd (by simpa [Folded] using e) (no_pass k hk)
          · exact absurd h not_ign
        · exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, ⟨[], by simp, by simp, by simp⟩, fun d h => Or.inl h,
            fun d h => Or.inl h, fun d h => Or.inl h⟩



theorem copy_symlink_val : COPY_SYMLINK.val = 23 := by simp [COPY_SYMLINK]

/-- What `option_item` promises of one answer (see `option_item_says`). -/
def ItemPost (text : Slice Std.U8) (o : Span) (s : Spec) (rg : Bool)
    (r : core.result.Result Unit Fault × Spec × Bool) : Prop :=
  (r.1 = core.result.Result.Ok () ↔
    (TableOption (Piece (Bytes text.val) o.start o.end) ∧
      (IsRecursion (Piece (Bytes text.val) o.start o.end) → rg = false))) ∧
  OnlyTable (Bytes text.val) [o] s r.2.1 ∧
  (r.1 = core.result.Result.Ok () →
    (r.2.2 = true ↔ (rg = true ∨ IsRecursion (Piece (Bytes text.val) o.start o.end))))

/-- An option that sets a flag: always accepted, the recursion flag is as it was. -/
theorem item_flag {text : Slice Std.U8} {o : Span} {s s' : Spec} {rg : Bool} {k : Nat}
    (hk : OptMatch k (Piece (Bytes text.val) o.start o.end)) (k_flag : ¬ (6 ≤ k ∧ k < 9))
    (not_rec : k ≠ 14 ∧ k ≠ 15) (ch : OnlyTable (Bytes text.val) [o] s s') :
    ItemPost text o s rg (core.result.Result.Ok (), s', rg) := by
  have table : TableOption (Piece (Bytes text.val) o.start o.end) :=
    (table_option_first hk).mpr (fun h6 h9 => absurd ⟨h6, h9⟩ k_flag)
  have not_isrec : ¬ IsRecursion (Piece (Bytes text.val) o.start o.end) := by
    rw [isrec_first hk]; omega
  refine ⟨⟨fun _ => ⟨table, fun h => absurd h not_isrec⟩, fun _ => rfl⟩, ch, fun _ => ?_⟩
  simp [not_isrec]

/-- **`no_comma`** accepts exactly the text with no `,`. -/
@[step] theorem no_comma_says (text : Slice Std.U8) (v : Span) (ordered : v.start.val ≤ v.end.val)
    (inside : v.end.val ≤ text.length) :
    no_comma text v ⦃ r =>
      (r = core.result.Result.Ok () ↔ 44 ∉ Piece (Bytes text.val) v.start v.end) ⦄ := by
  unfold no_comma
  apply Std.WP.spec_bind (has_looks_in_the_piece text v 44#u8 ordered inside)
  intro b hb
  split
  · rename_i yes
    simp only [fault, Std.bind_ok]
    refine (Std.WP.spec_ok _).mpr ?_
    constructor
    · intro h; cases h
    · intro h; exact absurd (by simpa using hb.mp yes) h
  · rename_i no
    refine (Std.WP.spec_ok _).mpr ?_
    constructor
    · intro _ m
      exact no (hb.mpr (by simpa using m))
    · intro _; rfl

/-- **`overlay_dir`** answers the text after the word of `prefix` bytes when it has no `,`, and
nothing else. -/
theorem overlay_dir_says (text : Slice Std.U8) (o : Span) (prefix_ : Std.Usize)
    (ordered : o.start.val + prefix_.val ≤ o.end.val) (inside : o.end.val ≤ text.length) :
    overlay_dir text o prefix_ ⦃ r =>
      (∀ d, r = core.result.Result.Ok d →
        d.start.val = o.start.val + prefix_.val ∧ d.end = o.end ∧
          44 ∉ Piece (Bytes text.val) d.start d.end) ∧
      ((∃ d, r = core.result.Result.Ok d) ↔
        44 ∉ Piece (Bytes text.val) (o.start.val + prefix_.val) o.end) ⦄ := by
  unfold overlay_dir
  step as ⟨ i, i_post ⟩
  apply Std.WP.spec_bind (no_comma_says text { o with start := i } (by simp; omega) (by simpa using inside))
  intro r hr
  cases r with
  | Ok u =>
    simp only [branch_ok, Std.bind_ok]
    refine (Std.WP.spec_ok _).mpr ?_
    have nc := hr.mp rfl
    simp only [i_post] at nc
    refine ⟨fun d hd => ?_, ?_⟩
    · cases hd
      exact ⟨by simp [i_post], rfl, by simpa [i_post] using nc⟩
    · exact ⟨fun _ => by simpa [i_post] using nc, fun _ => ⟨_, rfl⟩⟩
  | Err f =>
    simp only [branch_err, from_residual_err, Std.bind_ok]
    refine (Std.WP.spec_ok _).mpr ?_
    have has : ¬ 44 ∉ Piece (Bytes text.val) i o.end := fun h => by
      simpa using hr.mpr h
    refine ⟨fun d hd => (by cases hd), fun ⟨d, hd⟩ => (by cases hd), fun h => absurd ?_ has⟩
    simpa [i_post] using h



/-- The option that first matches a place that takes a value is the word and the value. -/
theorem value_split {text : Slice Std.U8} {o : Span} {k : Nat}
    (hk : OptMatch k (Piece (Bytes text.val) o.start o.end)) (k6 : 6 ≤ k) (k9 : k < 9)
    (ordered : o.start.val ≤ o.end.val) (inside : o.end.val ≤ text.length) :
    o.start.val + OptionTable[k]!.length ≤ o.end.val ∧
    Piece (Bytes text.val) o.start (o.start.val + OptionTable[k]!.length) = OptionTable[k]! ∧
    Piece (Bytes text.val) o.start o.end = OptionTable[k]! ++
      Piece (Bytes text.val) (o.start.val + OptionTable[k]!.length) o.end := by
  obtain ⟨rest, e⟩ : ∃ rest, Piece (Bytes text.val) o.start o.end = OptionTable[k]! ++ rest := by
    rcases hk with ⟨h, _⟩ | ⟨_, _, r, e⟩ | ⟨h, _⟩
    · omega
    · exact ⟨r, e⟩
    · omega
  generalize OptionTable[k]! = w at e ⊢
  have tl : text.length = text.val.length := rfl
  have len := congrArg List.length e
  rw [piece_length _ _ _ ordered (by simp [Bytes]; omega)] at len
  simp only [List.length_append] at len
  have le : o.start.val + w.length ≤ o.end.val := by omega
  have split := piece_append (Bytes text.val) o.start.val (o.start.val + w.length) o.end.val
    (by omega) le
  have len_a : (Piece (Bytes text.val) o.start (o.start.val + w.length)).length =
      w.length := by
    rw [piece_length _ _ _ (by omega) (by simp [Bytes]; omega)]; omega
  rw [split] at e
  obtain ⟨ea, eb⟩ := List.append_inj e len_a
  exact ⟨le, ea, by rw [split, ea]⟩



/-- **One option of `-v`.**  `option_item` accepts the option exactly when it is a table option
(and, if it is `bind` or `rbind`, none of the two came before), and changes the mount only as
`OnlyTable` says; the flag that says a recursion was given is set exactly when it was or the option
is one. -/
theorem option_item_says (text : Slice Std.U8) (o : Span) (s : Spec) (rg : Bool)
    (ordered : o.start.val ≤ o.end.val) (inside : o.end.val ≤ text.length)
    (room : text.length < Std.Usize.max) (room_extra : s.extra.val.length < Std.Usize.max) :
    option_item text o s rg ⦃ r => ItemPost text o s rg r ⦄ := by
  unfold option_item
  apply Std.WP.spec_bind (option_index_says text o ordered inside)
  intro idx ⟨idx_le, first, none_case⟩
  split
  -- 0
  · have hk := (first (by simp [lit8])).1
    simp [lit8] at hk
    refine (Std.WP.spec_ok _).mpr ?_
    exact item_flag hk (by omega) (by omega) ⟨rfl, rfl, rfl, rfl, rfl, rfl, ⟨[], by simp, by simp, by simp⟩, fun d h => Or.inl h, fun d h => Or.inl h, fun d h => Or.inl h⟩
  -- 1
  · have hk := (first (by simp [lit8])).1
    simp [lit8] at hk
    refine (Std.WP.spec_ok _).mpr ?_
    exact item_flag hk (by omega) (by omega) ⟨rfl, rfl, rfl, rfl, rfl, rfl, ⟨[], by simp, by simp, by simp⟩, fun d h => Or.inl h, fun d h => Or.inl h, fun d h => Or.inl h⟩
  -- 2
  · have hk := (first (by simp [lit8])).1
    simp [lit8] at hk
    refine (Std.WP.spec_ok _).mpr ?_
    exact item_flag hk (by omega) (by omega) ⟨rfl, rfl, rfl, rfl, rfl, rfl, ⟨[], by simp, by simp, by simp⟩, fun d h => Or.inl h, fun d h => Or.inl h, fun d h => Or.inl h⟩
  -- 3
  · have hk := (first (by simp [lit8])).1
    simp [lit8] at hk
    refine (Std.WP.spec_ok _).mpr ?_
    exact item_flag hk (by omega) (by omega) ⟨rfl, rfl, rfl, rfl, rfl, rfl, ⟨[], by simp, by simp, by simp⟩, fun d h => Or.inl h, fun d h => Or.inl h, fun d h => Or.inl h⟩
  -- 4: idmap
  · have hk := (first (by simp [lit8])).1
    simp [lit8] at hk
    have hP : Piece (Bytes text.val) o.start o.end = W "idmap" := by
      rcases hk with ⟨_, h⟩ | ⟨h, _⟩ | ⟨h, _⟩
      · simpa [OptionTable] using h
      · omega
      · omega
    refine (Std.WP.spec_ok _).mpr ?_
    refine item_flag hk (by omega) (by omega) ⟨rfl, rfl, rfl, rfl, rfl, rfl, ⟨[], by simp, by simp, by simp⟩,
      fun d h => Or.inl h, fun d h => Or.inl h, fun d hd => Or.inr ⟨o, by simp, ?_, Or.inl hP⟩⟩
    cases hd; rfl
  -- 5: no-dereference
  · have hk := (first (by simp [lit8])).1
    simp [lit8] at hk
    step as ⟨ v, v_post ⟩
    refine item_flag hk (by omega) (by omega) ⟨rfl, rfl, rfl, rfl, rfl, rfl,
      ⟨[⟨COPY_SYMLINK, none⟩], by simpa using v_post, by simp, ?_⟩, fun d h => Or.inl h, fun d h => Or.inl h,
      fun d h => Or.inl h⟩
    intro e he
    rw [List.mem_singleton] at he
    subst he
    refine ⟨rfl, o, by simp, Or.inr ⟨copy_symlink_val, ?_⟩⟩
    rcases hk with ⟨_, h⟩ | ⟨h, _⟩ | ⟨h, _⟩
    · simpa [OptionTable] using h
    · omega
    · omega
  -- 6: upperdir=
  · have hk := (first (by simp [lit8])).1
    simp [lit8] at hk
    obtain ⟨le, pre, whole⟩ := value_split hk (by omega) (by omega) ordered inside
    have len_w : OptionTable[6]!.length = 9 := by decide
    have no_comma_w : 44 ∉ OptionTable[6]! := by decide
    rw [len_w] at le pre whole
    have hn : ((9#usize : Std.Usize)).val = 9 := by scalar_tac
    have not_isrec : ¬ IsRecursion (Piece (Bytes text.val) o.start o.end) := by
      rw [isrec_first hk]; omega
    have tbl := table_option_first hk
    apply Std.WP.spec_bind (overlay_dir_says text o 9#usize (by omega) inside)
    intro r ⟨hr1, hr2⟩
    rw [hn] at hr1 hr2
    cases r with
    | Ok d =>
      simp only [branch_ok, Std.bind_ok]
      refine (Std.WP.spec_ok _).mpr ?_
      obtain ⟨ds, de, dc⟩ := hr1 d rfl
      have nc : 44 ∉ Piece (Bytes text.val) o.start o.end := by
        rw [whole]
        intro m
        rcases List.mem_append.mp m with m | m
        · exact no_comma_w m
        · apply dc
          have : Piece (Bytes text.val) d.start d.end = Piece (Bytes text.val) (o.start.val + 9) o.end := by
            rw [ds, de]
          rw [this]; exact m
      refine ⟨⟨fun _ => ⟨tbl.mpr (fun _ _ => nc), fun h => absurd h not_isrec⟩, fun _ => rfl⟩,
        ⟨rfl, rfl, rfl, rfl, rfl, rfl, ⟨[], by simp, by simp, by simp⟩, ?_, fun d h => Or.inl h, fun d h => Or.inl h⟩, fun _ => ?_⟩
      · intro d' hd'
        cases hd'
        exact Or.inr ⟨o, by simp, ds, de, (by rw [ds, show d.end.val = o.end.val by rw [de]]; omega),
          (by rw [show d.end.val = o.end.val by rw [de]]; simp only [bytes_length]; exact inside), by rw [de, ds] at *; exact whole, dc⟩
      · simp [not_isrec]
    | Err f =>
      simp only [branch_err, from_residual_err, Std.bind_ok]
      refine (Std.WP.spec_ok _).mpr ?_
      have comma : ¬ 44 ∉ Piece (Bytes text.val) o.start o.end := by
        intro nc
        have : 44 ∉ Piece (Bytes text.val) (o.start.val + 9) o.end := by
          rw [whole] at nc
          exact fun m => nc (List.mem_append_right _ m)
        obtain ⟨d, hd⟩ := hr2.mpr this
        cases hd
      refine ⟨⟨fun h => (by cases h), fun h => absurd (tbl.mp h.1 (by omega) (by omega)) comma⟩,
        ⟨rfl, rfl, rfl, rfl, rfl, rfl, ⟨[], by simp, by simp, by simp⟩, fun d h => Or.inl h, fun d h => Or.inl h, fun d h => Or.inl h⟩, fun h => (by cases h)⟩
  -- 7: workdir=
  · have hk := (first (by simp [lit8])).1
    simp [lit8] at hk
    obtain ⟨le, pre, whole⟩ := value_split hk (by omega) (by omega) ordered inside
    have len_w : OptionTable[7]!.length = 8 := by decide
    have no_comma_w : 44 ∉ OptionTable[7]! := by decide
    rw [len_w] at le pre whole
    have hn : ((8#usize : Std.Usize)).val = 8 := by scalar_tac
    have not_isrec : ¬ IsRecursion (Piece (Bytes text.val) o.start o.end) := by
      rw [isrec_first hk]; omega
    have tbl := table_option_first hk
    apply Std.WP.spec_bind (overlay_dir_says text o 8#usize (by omega) inside)
    intro r ⟨hr1, hr2⟩
    rw [hn] at hr1 hr2
    cases r with
    | Ok d =>
      simp only [branch_ok, Std.bind_ok]
      refine (Std.WP.spec_ok _).mpr ?_
      obtain ⟨ds, de, dc⟩ := hr1 d rfl
      have nc : 44 ∉ Piece (Bytes text.val) o.start o.end := by
        rw [whole]
        intro m
        rcases List.mem_append.mp m with m | m
        · exact no_comma_w m
        · apply dc
          have : Piece (Bytes text.val) d.start d.end = Piece (Bytes text.val) (o.start.val + 8) o.end := by
            rw [ds, de]
          rw [this]; exact m
      refine ⟨⟨fun _ => ⟨tbl.mpr (fun _ _ => nc), fun h => absurd h not_isrec⟩, fun _ => rfl⟩,
        ⟨rfl, rfl, rfl, rfl, rfl, rfl, ⟨[], by simp, by simp, by simp⟩, fun d h => Or.inl h, ?_, fun d h => Or.inl h⟩, fun _ => ?_⟩
      · intro d' hd'
        cases hd'
        exact Or.inr ⟨o, by simp, ds, de, (by rw [ds, show d.end.val = o.end.val by rw [de]]; omega),
          (by rw [show d.end.val = o.end.val by rw [de]]; simp only [bytes_length]; exact inside), by rw [de, ds] at *; exact whole, dc⟩
      · simp [not_isrec]
    | Err f =>
      simp only [branch_err, from_residual_err, Std.bind_ok]
      refine (Std.WP.spec_ok _).mpr ?_
      have comma : ¬ 44 ∉ Piece (Bytes text.val) o.start o.end := by
        intro nc
        have : 44 ∉ Piece (Bytes text.val) (o.start.val + 8) o.end := by
          rw [whole] at nc
          exact fun m => nc (List.mem_append_right _ m)
        obtain ⟨d, hd⟩ := hr2.mpr this
        cases hd
      refine ⟨⟨fun h => (by cases h), fun h => absurd (tbl.mp h.1 (by omega) (by omega)) comma⟩,
        ⟨rfl, rfl, rfl, rfl, rfl, rfl, ⟨[], by simp, by simp, by simp⟩, fun d h => Or.inl h, fun d h => Or.inl h, fun d h => Or.inl h⟩, fun h => (by cases h)⟩
  -- 8: idmap=
  · have hk := (first (by simp [lit8])).1
    simp [lit8] at hk
    obtain ⟨le, pre, whole⟩ := value_split hk (by omega) (by omega) ordered inside
    have len_w : OptionTable[8]!.length = 6 := by decide
    have no_comma_w : 44 ∉ OptionTable[8]! := by decide
    have w_eq : OptionTable[8]! = W "idmap=" := by decide
    rw [len_w] at le pre whole
    have not_isrec : ¬ IsRecursion (Piece (Bytes text.val) o.start o.end) := by
      rw [isrec_first hk]; omega
    have tbl := table_option_first hk
    apply Std.WP.spec_bind (no_comma_says text o ordered inside)
    intro r hr
    cases r with
    | Ok u =>
      simp only [branch_ok, Std.bind_ok]
      refine (Std.WP.spec_ok _).mpr ?_
      have nc := hr.mp rfl
      refine ⟨⟨fun _ => ⟨tbl.mpr (fun _ _ => nc), fun h => absurd h not_isrec⟩, fun _ => rfl⟩,
        ⟨rfl, rfl, rfl, rfl, rfl, rfl, ⟨[], by simp, by simp, by simp⟩, fun d h => Or.inl h, fun d h => Or.inl h, ?_⟩,
        fun _ => ?_⟩
      · intro d hd
        cases hd
        refine Or.inr ⟨o, by simp, rfl, Or.inr ⟨Piece (Bytes text.val) (o.start.val + 6) o.end, ?_, ?_⟩⟩
        · rw [whole, w_eq]
        · intro m; apply nc; rw [whole]; exact List.mem_append_right _ m
      · simp [not_isrec]
    | Err f =>
      simp only [branch_err, from_residual_err, Std.bind_ok]
      refine (Std.WP.spec_ok _).mpr ?_
      have comma : ¬ 44 ∉ Piece (Bytes text.val) o.start o.end := fun nc => by
        have := hr.mpr nc
        cases this
      refine ⟨⟨fun h => (by cases h), fun h => absurd (tbl.mp h.1 (by omega) (by omega)) comma⟩,
        ⟨rfl, rfl, rfl, rfl, rfl, rfl, ⟨[], by simp, by simp, by simp⟩, fun d h => Or.inl h, fun d h => Or.inl h, fun d h => Or.inl h⟩, fun h => (by cases h)⟩
  -- 9
  · have hk := (first (by simp [lit8])).1
    simp [lit8] at hk
    refine (Std.WP.spec_ok _).mpr ?_
    exact item_flag hk (by omega) (by omega) ⟨rfl, rfl, rfl, rfl, rfl, rfl, ⟨[], by simp, by simp, by simp⟩, fun d h => Or.inl h, fun d h => Or.inl h, fun d h => Or.inl h⟩
  -- 10
  · have hk := (first (by simp [lit8])).1
    simp [lit8] at hk
    refine (Std.WP.spec_ok _).mpr ?_
    exact item_flag hk (by omega) (by omega) ⟨rfl, rfl, rfl, rfl, rfl, rfl, ⟨[], by simp, by simp, by simp⟩, fun d h => Or.inl h, fun d h => Or.inl h, fun d h => Or.inl h⟩
  -- 11
  · have hk := (first (by simp [lit8])).1
    simp [lit8] at hk
    refine (Std.WP.spec_ok _).mpr ?_
    exact item_flag hk (by omega) (by omega) ⟨rfl, rfl, rfl, rfl, rfl, rfl, ⟨[], by simp, by simp, by simp⟩, fun d h => Or.inl h, fun d h => Or.inl h, fun d h => Or.inl h⟩
  -- 12
  · have hk := (first (by simp [lit8])).1
    simp [lit8] at hk
    refine (Std.WP.spec_ok _).mpr ?_
    exact item_flag hk (by omega) (by omega) ⟨rfl, rfl, rfl, rfl, rfl, rfl, ⟨[], by simp, by simp, by simp⟩, fun d h => Or.inl h, fun d h => Or.inl h, fun d h => Or.inl h⟩
  -- 13
  · have hk := (first (by simp [lit8])).1
    simp [lit8] at hk
    refine (Std.WP.spec_ok _).mpr ?_
    exact item_flag hk (by omega) (by omega) ⟨rfl, rfl, rfl, rfl, rfl, rfl, ⟨[], by simp, by simp, by simp⟩, fun d h => Or.inl h, fun d h => Or.inl h, fun d h => Or.inl h⟩
  -- 14, 15: bind, rbind
  · have hk := (first (by simp [lit8])).1
    simp [lit8] at hk
    have tbl := table_option_first hk
    have is_rec : IsRecursion (Piece (Bytes text.val) o.start o.end) := (isrec_first hk).mpr (by omega)
    split
    · rename_i given
      simp only [plain, Std.bind_ok]
      refine (Std.WP.spec_ok _).mpr ?_
      refine ⟨⟨fun h => (by cases h), fun h => ?_⟩, ⟨rfl, rfl, rfl, rfl, rfl, rfl, ⟨[], by simp, by simp, by simp⟩, fun d h => Or.inl h, fun d h => Or.inl h, fun d h => Or.inl h⟩, fun h => (by cases h)⟩
      have := h.2 is_rec
      rw [given] at this; cases this
    · rename_i not_given
      have rg_false : rg = false := by simpa using not_given
      refine (Std.WP.spec_ok _).mpr ?_
      refine ⟨⟨fun _ => ⟨tbl.mpr (fun _ _ => (by omega)), fun _ => rg_false⟩, fun _ => rfl⟩,
        ⟨rfl, rfl, rfl, rfl, rfl, rfl, ⟨[], by simp, by simp, by simp⟩, fun d h => Or.inl h, fun d h => Or.inl h, fun d h => Or.inl h⟩, fun _ => ?_⟩
      simp [is_rec]
  · have hk := (first (by simp [lit8])).1
    simp [lit8] at hk
    have tbl := table_option_first hk
    have is_rec : IsRecursion (Piece (Bytes text.val) o.start o.end) := (isrec_first hk).mpr (by omega)
    split
    · rename_i given
      simp only [plain, Std.bind_ok]
      refine (Std.WP.spec_ok _).mpr ?_
      refine ⟨⟨fun h => (by cases h), fun h => ?_⟩, ⟨rfl, rfl, rfl, rfl, rfl, rfl, ⟨[], by simp, by simp, by simp⟩, fun d h => Or.inl h, fun d h => Or.inl h, fun d h => Or.inl h⟩, fun h => (by cases h)⟩
      have := h.2 is_rec
      rw [given] at this; cases this
    · rename_i not_given
      have rg_false : rg = false := by simpa using not_given
      refine (Std.WP.spec_ok _).mpr ?_
      refine ⟨⟨fun _ => ⟨tbl.mpr (fun _ _ => (by omega)), fun _ => rg_false⟩, fun _ => rfl⟩,
        ⟨rfl, rfl, rfl, rfl, rfl, rfl, ⟨[], by simp, by simp, by simp⟩, fun d h => Or.inl h, fun d h => Or.inl h, fun d h => Or.inl h⟩, fun _ => ?_⟩
      simp [is_rec]
  -- the others: not in the table
  · rename_i _ h0 h1 h2 h3 h4 h5 h6 h7 h8 h9 h10 h11 h12 h13 h14 h15
    have i16 : idx.val = 16 := by
      by_contra ne
      obtain ⟨k, hkv⟩ : ∃ k, idx.val = k := ⟨_, rfl⟩
      have hk16 : k < 16 := by omega
      have hk_cases : k = 0 ∨ k = 1 ∨ k = 2 ∨ k = 3 ∨ k = 4 ∨ k = 5 ∨ k = 6 ∨ k = 7 ∨ k = 8 ∨ k = 9 ∨ k = 10 ∨ k = 11 ∨ k = 12 ∨ k = 13 ∨ k = 14 ∨ k = 15 := by omega
      rcases hk_cases with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
      · exact h0 (UScalar.eq_of_val_eq (by simp [lit8, hkv]))
      · exact h1 (UScalar.eq_of_val_eq (by simp [lit8, hkv]))
      · exact h2 (UScalar.eq_of_val_eq (by simp [lit8, hkv]))
      · exact h3 (UScalar.eq_of_val_eq (by simp [lit8, hkv]))
      · exact h4 (UScalar.eq_of_val_eq (by simp [lit8, hkv]))
      · exact h5 (UScalar.eq_of_val_eq (by simp [lit8, hkv]))
      · exact h6 (UScalar.eq_of_val_eq (by simp [lit8, hkv]))
      · exact h7 (UScalar.eq_of_val_eq (by simp [lit8, hkv]))
      · exact h8 (UScalar.eq_of_val_eq (by simp [lit8, hkv]))
      · exact h9 (UScalar.eq_of_val_eq (by simp [lit8, hkv]))
      · exact h10 (UScalar.eq_of_val_eq (by simp [lit8, hkv]))
      · exact h11 (UScalar.eq_of_val_eq (by simp [lit8, hkv]))
      · exact h12 (UScalar.eq_of_val_eq (by simp [lit8, hkv]))
      · exact h13 (UScalar.eq_of_val_eq (by simp [lit8, hkv]))
      · exact h14 (UScalar.eq_of_val_eq (by simp [lit8, hkv]))
      · exact h15 (UScalar.eq_of_val_eq (by simp [lit8, hkv]))
    have none16 := none_case i16
    have not_rec := not_isrec_none none16
    step as ⟨ r, s1, r_iff, chg ⟩
    cases r with
    | Ok u =>
      simp only [branch_ok, Std.bind_ok]
      refine (Std.WP.spec_ok _).mpr ?_
      have other := r_iff.mp rfl
      exact ⟨⟨fun _ => ⟨(table_option_none none16).mpr other, fun h => absurd h not_rec⟩, fun _ => rfl⟩,
        chg, fun _ => by simp [not_rec]⟩
    | Err f =>
      simp only [branch_err, from_residual_err, Std.bind_ok]
      refine (Std.WP.spec_ok _).mpr ?_
      exact ⟨⟨fun h => (by cases h), fun h => absurd ((table_option_none none16).mp h.1)
        (fun other => by have := r_iff.mpr other; cases this)⟩, chg, fun h => (by cases h)⟩



/-- `option_item_says`, with the answer spelled out. -/
@[step] theorem option_item_says' (text : Slice Std.U8) (o : Span) (s : Spec) (rg : Bool)
    (ordered : o.start.val ≤ o.end.val) (inside : o.end.val ≤ text.length)
    (room : text.length < Std.Usize.max) (room_extra : s.extra.val.length < Std.Usize.max) :
    option_item text o s rg ⦃ r =>
      (r.1 = core.result.Result.Ok () ↔
        (TableOption (Piece (Bytes text.val) o.start o.end) ∧
          (IsRecursion (Piece (Bytes text.val) o.start o.end) → rg = false))) ∧
      OnlyTable (Bytes text.val) [o] s r.2.1 ∧
      (r.1 = core.result.Result.Ok () →
        (r.2.2 = true ↔ (rg = true ∨ IsRecursion (Piece (Bytes text.val) o.start o.end)))) ⦄ :=
  option_item_says text o s rg ordered inside room room_extra

end VolspecCore
