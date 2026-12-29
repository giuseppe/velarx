-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: that the parsers of `-v`, `--mount` and `--tmpfs` return, whatever the
-- bytes: no index outside the text, no sum that wraps, every loop ends.  First the small functions
-- (`bool_value`, `parts`, `split_pair`, the tables of words), then the items of `--mount` and the
-- three parsers.
-- Why it is needed: the text of a mount comes from a user or an image nobody vouched for; a panic
-- of the engine on it would be a way to stop it.
-- Read before this file: Spec.lean, Found.lean, Reader.lean (`fields`), Clean.lean.
import VolspecCore.Found
import VolspecCore.Reader
import VolspecCore.Clean
import VolspecCore.ParseOptions
import VolspecCore.Validate
open Aeneas Aeneas.Std Result velarx_volspec_core
set_option linter.unusedSimpArgs false
namespace VolspecCore

/-- The span is a piece of the text. -/
def SpanIn (text : Slice Std.U8) (s : Span) : Prop :=
  s.start.val ≤ s.end.val ∧ s.end.val ≤ text.length

@[step] theorem fault_says (why : Why) (key value : Span) :
    fault why key value ⦃ f => f = { why := why, key := key, value := value } ⦄ := by
  simp [fault]

@[step] theorem plain_says (why : Why) : plain why ⦃ _ => True ⦄ := by
  simp [plain]

theorem bool_value_total (text : Slice Std.U8) (key : Span) (value : Option Span)
    (hv : ∀ v, value = some v → SpanIn text v) :
    bool_value text key value ⦃ _ => True ⦄ := by
  unfold bool_value
  cases value with
  | none => refine (Std.WP.spec_ok _).mpr ?_; trivial
  | some v =>
    obtain ⟨o, i⟩ := hv v rfl
    step*



/-- **`parts`** returns the pieces between the separators, each a piece of the text, and at most
one for each byte (so that no vector overflows). -/
theorem parts_says (text : Slice Std.U8) (s : Span) (sep : Std.U8) (hs : SpanIn text s)
    (room : text.length < Std.Usize.max) :
    parts text s sep ⦃ out => (∀ x ∈ out.val, SpanIn text x ∧ s.start.val ≤ x.start.val ∧ x.end.val ≤ s.end.val) ∧
      out.val.length ≤ s.end.val - s.start.val + 1 ⦄ := by
  unfold parts parts_loop
  obtain ⟨s_ord, s_in⟩ := hs
  apply loop.spec_decr_nat (fun (q : alloc.vec.Vec Span × Std.Usize) => s.end.val + 1 - q.2.val)
    (fun (q : alloc.vec.Vec Span × Std.Usize) => s.start.val ≤ q.2.val ∧ q.2.val ≤ s.end.val + 1 ∧
      (∀ x ∈ q.1.val, SpanIn text x ∧ s.start.val ≤ x.start.val ∧ x.end.val ≤ s.end.val) ∧ q.1.val.length ≤ q.2.val - s.start.val)
  · rintro ⟨out, i⟩ ⟨i_ge, i_le, mem, len⟩
    simp only at i_ge i_le mem len
    unfold parts_loop.body
    dsimp only
    split
    · rename_i below
      have below' : i.val ≤ s.end.val := by simpa [UScalar.le_equiv] using below
      step as ⟨ end_, end_after, end_before, end_none, end_found ⟩
      split
      · rename_i nonempty
        have lt : i.val < end_.val := by simpa [UScalar.lt_equiv] using nonempty
        have room_out : out.val.length < Std.Usize.max := by
          have : text.length = text.val.length := rfl
          omega
        step as ⟨ out1, out1_post ⟩
        step as ⟨ i2, i2_post ⟩
        have h1 : out.val.length + 1 ≤ i2.val - s.start.val := by omega
        refine ⟨by omega, by omega, ?_, by rw [out1_post]; simp; omega, by omega⟩
        intro x hx
        rw [out1_post] at hx
        rcases List.mem_append.mp hx with h | h
        · exact mem x h
        · rw [List.mem_singleton.mp h]
          exact ⟨⟨(by show i.val ≤ end_.val; omega), (by show end_.val ≤ text.length; omega)⟩,
            (by show s.start.val ≤ i.val; omega), (by show end_.val ≤ s.end.val; omega)⟩
      · rename_i empty
        step as ⟨ i2, i2_post ⟩
        refine ⟨by omega, by omega, mem, by omega, by omega⟩
    · rename_i not_below
      refine (Std.WP.spec_ok _).mpr ?_
      have : i.val = s.end.val + 1 := by
        have : ¬ i.val ≤ s.end.val := by simpa [UScalar.le_equiv] using not_below
        omega
      exact ⟨mem, by omega⟩
  · dsimp only
    refine ⟨le_rfl, by omega, ?_, by simp⟩
    intro x hx; simp at hx



theorem key_words_val : KEY_WORDS.val = 33 := by simp [KEY_WORDS]

@[step] theorem key_word_total (i : Std.U8) : key_word i ⦃ _ => True ⦄ := by
  unfold key_word
  split <;> (refine (Std.WP.spec_ok _).mpr ?_; trivial)

@[step] theorem key_at_total (i : Std.U8) : key_at i ⦃ _ => True ⦄ := by
  unfold key_at
  split <;> (refine (Std.WP.spec_ok _).mpr ?_; trivial)

@[step] theorem is_devpts_index_total (i : Std.U8) : is_devpts_index i ⦃ _ => True ⦄ := by
  unfold is_devpts_index
  split <;> (refine (Std.WP.spec_ok _).mpr ?_; trivial)

/-- **`split_pair`** cuts a piece at its first `=` into two pieces. -/
theorem split_pair_says (text : Slice Std.U8) (part : Span) (hp : SpanIn text part) :
    split_pair text part ⦃ r => SpanIn text r.1 ∧ (∀ v, r.2 = some v → SpanIn text v) ⦄ := by
  obtain ⟨o, i⟩ := hp
  have tl : text.length = text.val.length := rfl
  unfold split_pair
  step as ⟨ eq, eq_after, eq_before, eq_none, eq_found ⟩
  split
  · rename_i found
    have lt : eq.val < part.end.val := by simpa [UScalar.lt_equiv] using found
    step as ⟨ i1, i1_post ⟩
    refine ⟨⟨by simp; omega, by simp; omega⟩, fun v hv => ?_⟩
    cases hv
    exact ⟨by simp; omega, by simp; omega⟩
  · rename_i nf
    refine (Std.WP.spec_ok _).mpr ?_
    exact ⟨⟨o, i⟩, fun v hv => (by cases hv)⟩

/-- **`key_index`** finds a place in the table of keys, or `KEY_WORDS`. -/
theorem key_index_total (text : Slice Std.U8) (k : Span) (hk : SpanIn text k) :
    key_index text k ⦃ r => r.val ≤ 33 ⦄ := by
  obtain ⟨o, i⟩ := hk
  unfold key_index key_index_loop
  apply loop.spec_decr_nat (fun (q : Std.U8 × Std.U8) => if q.2.val = 33 then 34 - q.1.val else 0)
    (fun (q : Std.U8 × Std.U8) => q.1.val ≤ 33 ∧ q.2.val ≤ 33)
  · rintro ⟨j, found⟩ ⟨j_le, f_le⟩
    simp only at j_le f_le
    unfold key_index_loop.body
    dsimp only
    split
    · rename_i searching
      have f33 : found.val = 33 := by simpa [UScalar.eq_equiv, key_words_val] using searching
      split
      · rename_i below
        have below' : j.val < 33 := by simpa [UScalar.lt_equiv, key_words_val] using below
        step as ⟨ w, w_post ⟩
        step as ⟨ b, b_post ⟩
        cases b
        · simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
          step as ⟨ j2, j2_post ⟩
          refine ⟨by omega, by omega, ?_⟩
          simp [f33]; omega
        · simp only [↓reduceIte, Std.bind_ok]
          step as ⟨ j2, j2_post ⟩
          refine ⟨by omega, by omega, ?_⟩
          have : j.val ≠ 33 := by omega
          simp [this, f33]; omega
      · rename_i not_below
        refine (Std.WP.spec_ok _).mpr ?_
        omega
    · rename_i done
      refine (Std.WP.spec_ok _).mpr ?_
      omega
  · simp [key_words_val]



@[step] theorem branch_total {T : Type} (r : core.result.Result T Fault) :
    core.result.Result.Insts.CoreOpsTry.branch r ⦃ _ => True ⦄ := by
  cases r <;> simp

@[step] theorem from_residual_total {T : Type} (residual : core.result.Result Never Fault) :
    core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual T
      (core.convert.FromSame Fault) residual ⦃ r => ∃ f, r = core.result.Result.Err f ⦄ := by
  cases residual with
  | Ok x => exact Never.casesOn _ x
  | Err e => simp

@[step] theorem mount_key_total (text : Slice Std.U8) (k : Span) (index : Std.U8) (hk : SpanIn text k) :
    mount_key text k index ⦃ _ => True ⦄ := by
  obtain ⟨o, i⟩ := hk
  unfold mount_key
  step*

theorem kind_named_total (text : Slice Std.U8) (v : Span) (hv : SpanIn text v) :
    kind_named text v ⦃ _ => True ⦄ := by
  obtain ⟨o, i⟩ := hv
  unfold kind_named
  step*

theorem relabel_named_total (text : Slice Std.U8) (v : Span) (hv : SpanIn text v) :
    relabel_named text v ⦃ _ => True ⦄ := by
  obtain ⟨o, i⟩ := hv
  unfold relabel_named
  step*



/-- What a mount keeps of the spans that it stores: they are pieces of the text. -/
def SeenOk (text : Slice Std.U8) (seen : Seen) : Prop :=
  ∀ t, seen.target = some t → SpanIn text t

theorem push_data_total (text : Slice Std.U8) (s : Spec) (seen : Seen) (k : Span)
    (value : Option Span) (key : DataKey) (hv : ∀ v, value = some v → SpanIn text v)
    (room : s.data.val.length < Std.Usize.max) :
    push_data text s seen k value key ⦃ r =>
      r.2.1.extra.val.length + r.2.1.data.val.length ≤ s.extra.val.length + s.data.val.length + 1 ∧
      r.2.2.target = seen.target ∧ r.2.1.source = s.source ∧ r.2.1.subpath = s.subpath ⦄ := by
  unfold push_data
  cases value with
  | none =>
    cases key <;> (simp only []; step*)
  | some v =>
    obtain ⟨o, i⟩ := hv v rfl
    step*
    all_goals (first | omega | (simp [v1_post]; done) | (simp [v1_post]; omega) | (refine ⟨?_, rfl, rfl, rfl⟩; first | omega | (simp [v1_post]; done) | (simp [v1_post]; omega)))



@[step] theorem push_data_step (text : Slice Std.U8) (s : Spec) (seen : Seen) (k : Span)
    (value : Option Span) (key : DataKey) (hv : ∀ v, value = some v → SpanIn text v)
    (room : s.data.val.length < Std.Usize.max) :
    push_data text s seen k value key ⦃ r =>
      r.2.1.extra.val.length + r.2.1.data.val.length ≤ s.extra.val.length + s.data.val.length + 1 ∧
      r.2.2.target = seen.target ∧ r.2.1.source = s.source ∧ r.2.1.subpath = s.subpath ⦄ :=
  push_data_total text s seen k value key hv room

@[step] theorem bool_value_step (text : Slice Std.U8) (key : Span) (value : Option Span)
    (hv : ∀ v, value = some v → SpanIn text v) :
    bool_value text key value ⦃ _ => True ⦄ := bool_value_total text key value hv

@[step] theorem kind_named_step (text : Slice Std.U8) (v : Span) (hv : SpanIn text v) :
    kind_named text v ⦃ _ => True ⦄ := kind_named_total text v hv

@[step] theorem relabel_named_step (text : Slice Std.U8) (v : Span) (hv : SpanIn text v) :
    relabel_named text v ⦃ _ => True ⦄ := relabel_named_total text v hv

@[step] theorem key_index_step (text : Slice Std.U8) (k : Span) (hk : SpanIn text k) :
    key_index text k ⦃ r => r.val ≤ 33 ⦄ := key_index_total text k hk

@[step] theorem split_pair_step (text : Slice Std.U8) (part : Span) (hp : SpanIn text part) :
    split_pair text part ⦃ r => SpanIn text r.1 ∧ (∀ v, r.2 = some v → SpanIn text v) ⦄ :=
  split_pair_says text part hp

theorem mount_item_total (text : Slice Std.U8) (part : Span) (rootless : Bool) (s : Spec) (seen : Seen)
    (hp : SpanIn text part) (room_e : s.extra.val.length < Std.Usize.max)
    (room_d : s.data.val.length < Std.Usize.max) (ws : WellSpans text s) (so : SeenOk text seen) :
    mount_item text part rootless s seen ⦃ r =>
      r.2.1.extra.val.length + r.2.1.data.val.length ≤ s.extra.val.length + s.data.val.length + 1 ∧
      WellSpans text r.2.1 ∧ SeenOk text r.2.2 ⦄ := by
  unfold mount_item
  step as ⟨ k, value, k_post, k_post1 ⟩
  step as ⟨ index, index_post ⟩
  have hdev : (if seen.not_devpts.isNone = true then
      (do let b1 ← is_devpts_index index
          if b1 = true then ok seen.not_devpts else ok (some k))
      else ok seen.not_devpts : Result (Option Span)) ⦃ _ => True ⦄ := by
    split
    · step*
    · exact (Std.WP.spec_ok _).mpr trivial
  refine Std.WP.spec_bind hdev ?_
  intro o _
  step*
  all_goals first
    | (simp_all [WellSpans, SeenOk, SpanIn]; done)
    | (simp_all [WellSpans, SeenOk, SpanIn]; omega)
    | (refine Std.WP.spec_bind (m := (if seen.devpts.isNone = true then ok (some k) else ok seen.devpts :
          Result (Option Span))) (Pₘ := fun _ => True) ?_ ?_
       · by_cases hd : seen.devpts.isNone = true
         · simp only [hd, ↓reduceIte]; exact (Std.WP.spec_ok _).mpr trivial
         · simp only [hd, ↓reduceIte]; exact (Std.WP.spec_ok _).mpr trivial
       · intro o1 _
         step*
         all_goals first
           | (simp_all [WellSpans, SeenOk, SpanIn]; done)
           | (simp_all [WellSpans, SeenOk, SpanIn]; omega))



@[step] theorem mount_item_step (text : Slice Std.U8) (part : Span) (rootless : Bool) (s : Spec) (seen : Seen)
    (hp : SpanIn text part) (room_e : s.extra.val.length < Std.Usize.max)
    (room_d : s.data.val.length < Std.Usize.max) (ws : WellSpans text s) (so : SeenOk text seen) :
    mount_item text part rootless s seen ⦃ r =>
      r.2.1.extra.val.length + r.2.1.data.val.length ≤ s.extra.val.length + s.data.val.length + 1 ∧
      WellSpans text r.2.1 ∧ SeenOk text r.2.2 ⦄ :=
  mount_item_total text part rootless s seen hp room_e room_d ws so

/-- **The loop over the items of `--mount`** returns, and leaves the spans it stores pieces of the
text. -/
theorem parse_mount_loop_total (text : alloc.vec.Vec Std.U8) (rootless : Bool) (items : alloc.vec.Vec Span)
    (s : Spec) (seen : Seen)
    (hi : ∀ x ∈ items.val, SpanIn text.deref x)
    (room : s.extra.val.length + s.data.val.length + items.val.length < Std.Usize.max)
    (ws : WellSpans text.deref s) (so : SeenOk text.deref seen) :
    parse_mount_loop text rootless items s seen none 0#usize ⦃ r =>
      WellSpans text.deref r.1 ∧ SeenOk text.deref r.2.1 ⦄ := by
  unfold parse_mount_loop
  apply loop.spec_decr_nat
    (fun (q : Spec × Seen × Option Fault × Std.Usize) =>
      if q.2.2.1.isNone then items.val.length + 1 - q.2.2.2.val else 0)
    (fun (q : Spec × Seen × Option Fault × Std.Usize) => q.2.2.2.val ≤ items.val.length ∧
      WellSpans text.deref q.1 ∧ SeenOk text.deref q.2.1 ∧
      q.1.extra.val.length + q.1.data.val.length + (items.val.length - q.2.2.2.val) ≤
        s.extra.val.length + s.data.val.length + items.val.length)
  · rintro ⟨s1, seen1, err, i⟩ ⟨i_le, ws1, so1, cnt⟩
    simp only at i_le ws1 so1 cnt
    unfold parse_mount_loop.body
    dsimp only
    split
    · rename_i below
      have below' : i.val < items.val.length := by
        simpa [UScalar.lt_equiv, alloc.vec.Vec.len] using below
      split
      · rename_i is_none
        have err_none : err = none := by simpa using is_none
        step as ⟨ part, part_post ⟩
        have part_mem : part ∈ items.val := by rw [part_post]; exact List.getElem_mem below'
        have hpart := hi part part_mem
        have re : s1.extra.val.length < Std.Usize.max := by omega
        have rd : s1.data.val.length < Std.Usize.max := by omega
        step as ⟨ r, s3, seen2, hlen, ws3, so3 ⟩
        cases r with
        | Ok u =>
          simp only [Std.bind_ok]
          step as ⟨ i2, i2_post ⟩
          refine ⟨by omega, ws3, so3, by omega, ?_⟩
          simp [err_none]; omega
        | Err f =>
          simp only [Std.bind_ok]
          step as ⟨ i2, i2_post ⟩
          refine ⟨by omega, ws3, so3, by omega, ?_⟩
          simp [err_none]; omega
      · rename_i not_none
        refine (Std.WP.spec_ok _).mpr ?_
        exact ⟨ws1, so1⟩
    · rename_i not_below
      refine (Std.WP.spec_ok _).mpr ?_
      exact ⟨ws1, so1⟩
  · refine ⟨by simp, ws, so, by simp⟩



@[step] theorem blank_says (kind : Kind) :
    blank kind ⦃ s => s.extra.val = [] ∧ s.data.val = [] ∧ s.source = none ∧ s.subpath = none ∧
      s.upperdir = none ∧ s.workdir = none ∧ s.kind = kind ∧ s.idmap = none ∧ s.overlay = false ∧
      s.chown = false ∧ s.relabel = none ⦄ := by
  simp [blank, alloc.vec.Vec.new]

/-- A record has at most one field more than it has bytes. -/
theorem reads_record_length {t : List Nat} {fs : List (List Nat)} (h : ReadsRecord t fs) :
    fs.length ≤ t.length + 1 := by
  induction h with
  | last _ => simp
  | next hf hr ih => simp at ih ⊢; omega

/-- Spans of a larger text. -/
theorem span_in_longer {a b : Slice Std.U8} {x : Span} (h : SpanIn a x) (le : a.length ≤ b.length) :
    SpanIn b x := ⟨h.1, by have := h.2; omega⟩

@[step] theorem fields_step (text : alloc.vec.Vec Std.U8) (arg : Span)
    (ord : arg.start.val ≤ arg.end.val) (inside : arg.end.val ≤ text.val.length)
    (room : text.val.length + (arg.end.val - arg.start.val) + 1 ≤ Std.Usize.max) :
    fields text arg ⦃ r =>
      ∃ app : List Std.U8, r.2.val = text.val ++ app ∧ app.length ≤ arg.end.val - arg.start.val ∧
      (∀ spans, r.1 = core.result.Result.Ok spans →
        ∃ fs, ReadsRecord (Piece (Bytes text.val) arg.start.val arg.end.val) fs ∧
          (∀ s ∈ spans.val, s.start.val ≤ s.end.val ∧ s.end.val ≤ r.2.val.length) ∧
          spans.val.map (fun s => Piece (Bytes r.2.val) s.start.val s.end.val) =
            fs.filter (· ≠ []) ∧
          spans.val.length ≤ arg.end.val - arg.start.val + 1) ∧
      (∀ f, r.1 = core.result.Result.Err f →
        ¬ ∃ fs, ReadsRecord (Piece (Bytes text.val) arg.start.val arg.end.val) fs) ⦄ :=
  fields_read_the_record text arg ord inside room



@[step] theorem check_keys_of_kind_total (s : Spec) (seen : Seen) :
    check_keys_of_kind s seen ⦃ _ => True ⦄ := by
  unfold check_keys_of_kind
  cases hk : s.kind <;> simp only [hk, Std.bind_ok] <;> step*

@[step] theorem check_noswap_and_subpath_total (s : Spec) :
    check_noswap_and_subpath s ⦃ _ => True ⦄ := by
  unfold check_noswap_and_subpath
  cases hk : s.kind <;> simp only [hk, Std.bind_ok] <;> step*

/-- **`parse_mount` returns**, whatever the bytes of the argument, when the buffer is less than a
quarter of `usize::MAX` bytes. -/
theorem parse_mount_says (text : alloc.vec.Vec Std.U8) (arg : Span) (rootless : Bool)
    (ord : arg.start.val ≤ arg.end.val) (inside : arg.end.val ≤ text.val.length)
    (room : 4 * (text.val.length + (arg.end.val - arg.start.val)) + 8 ≤ Std.Usize.max) :
    parse_mount text arg rootless ⦃ r => ∀ s, r.1 = core.result.Result.Ok s →
      IsCleanPath (Piece (Bytes r.2.val) s.target.start s.target.end) ∧
      MountRules (Bytes r.2.val) s ⦄ := by
  unfold parse_mount
  have dv : text.deref.val = text.val := by simp [alloc.vec.Vec.deref]
  have dl : text.deref.length = text.val.length := by simp [alloc.vec.Vec.deref]
  have ins : arg.end.val ≤ text.deref.length := by omega
  apply Std.WP.spec_bind (has_looks_in_the_piece text.deref arg 10#u8 ord ins)
  intro b hb
  split
  · simp only [plain, Std.bind_ok]; exact (Std.WP.spec_ok _).mpr (fun s h => by cases h)
  · apply Std.WP.spec_bind (has_looks_in_the_piece text.deref arg 13#u8 ord ins)
    intro b1 hb1
    split
    · simp only [plain, Std.bind_ok]; exact (Std.WP.spec_ok _).mpr (fun s h => by cases h)
    · apply Std.WP.spec_bind (fields_step text arg ord inside (by omega))
      intro ⟨r, text1⟩ ⟨app, e, alen, okp, errp⟩
      dsimp only at e okp errp ⊢
      cases r with
      | Err f =>
        simp
      | Ok val =>
        simp
        obtain ⟨fs, rr, spans_in, spans_map, spans_len⟩ := okp val rfl
        have tl1 : text1.deref.length = text.val.length + app.length := by
          simp [alloc.vec.Vec.deref, e]
        have hi : ∀ x ∈ val.val, SpanIn text1.deref x := fun x hx =>
          ⟨(spans_in x hx).1, by have := (spans_in x hx).2; simpa [alloc.vec.Vec.deref] using this⟩
        step as ⟨ s2, s2_extra, s2_data, s2_src, s2_sub, s2_up, s2_wk, s2_kind ⟩
        have ws2 : WellSpans text1.deref s2 :=
          ⟨fun src h => (by rw [s2_src] at h; cases h), fun sub h => (by rw [s2_sub] at h; cases h)⟩
        apply Std.WP.spec_bind (parse_mount_loop_total text1 rootless val s2 _ hi (by rw [s2_extra, s2_data]; simp; omega)
          ws2 (by intro t h; cases h))
        intro ⟨s3, seen, err⟩ ⟨ws3, so3⟩
        dsimp only at ws3 so3
        cases err with
        | some f => simp
        | none =>
          simp
          step*
          all_goals (try (simp only [plain, fault, Std.bind_ok]; exact (Std.WP.spec_ok _).mpr (fun s h => by cases h)))
          all_goals (try (intro s hs; obtain ⟨f, hf⟩ := ‹∃ f, _ = core.result.Result.Err f›; rw [hf] at hs; cases hs))
          have ht := so3 t ‹seen.target = some t›
          obtain ⟨tord, ti⟩ := ht
          have ti' : t.end.val ≤ text1.val.length := by simpa [alloc.vec.Vec.deref] using ti
          have tl1' : text1.val.length = text.val.length + app.length := by rw [e]; simp
          apply Std.WP.spec_bind (clean_target_says text1 t tord ti' (by omega))
          intro ⟨r3, text2⟩ hcp2
          obtain ⟨app2, e2, alen2, iff2, errs2, oks2⟩ := hcp2
          have hcp2 : CleanPost text1 t (r3, text2) := ⟨app2, e2, alen2, iff2, errs2, oks2⟩
          dsimp only at e2 ⊢
          have tl2 : text2.val.length = text.val.length + app.length + app2.length := by
            rw [e2]; simp; omega
          cases r3 with
          | Err f => simp
          | Ok val1 =>
            have hcl := (clean_of_post hcp2) val1 rfl
            simp
            refine Std.WP.spec_bind (validate_says text2.deref _ ?_ ?_) ?_
            · refine ⟨fun src h => ?_, fun sub h => ?_⟩
              · obtain ⟨a, b⟩ := ws3.1 src h
                exact ⟨a, by simp [alloc.vec.Vec.deref] at b ⊢; omega⟩
              · obtain ⟨a, b⟩ := ws3.2 sub h
                exact ⟨a, by simp [alloc.vec.Vec.deref] at b ⊢; omega⟩
            · simp [alloc.vec.Vec.deref]; omega
            · intro r4 hr4
              cases r4 with
              | Ok u =>
                simp
                have mr := hr4.mp rfl
                have dv2 : text2.deref.val = text2.val := by simp [alloc.vec.Vec.deref]
                rw [dv2] at mr
                exact ⟨hcl.2.2, mr⟩
              | Err f => simp



theorem tmpfs_option_total (text : Slice Std.U8) (o : Span) (s : Spec) (ho : SpanIn text o)
    (room_e : s.extra.val.length < Std.Usize.max) (room_d : s.data.val.length < Std.Usize.max) :
    tmpfs_option text o s ⦃ r =>
      r.extra.val.length + r.data.val.length ≤ s.extra.val.length + s.data.val.length + 1 ⦄ := by
  obtain ⟨o', i'⟩ := ho
  unfold tmpfs_option
  step*
  all_goals first | omega | (simp [*]; done) | (simp [*]; omega)

@[step] theorem tmpfs_option_step (text : Slice Std.U8) (o : Span) (s : Spec) (ho : SpanIn text o)
    (room_e : s.extra.val.length < Std.Usize.max) (room_d : s.data.val.length < Std.Usize.max) :
    tmpfs_option text o s ⦃ r =>
      r.extra.val.length + r.data.val.length ≤ s.extra.val.length + s.data.val.length + 1 ⦄ :=
  tmpfs_option_total text o s ho room_e room_d



theorem parse_tmpfs_loop_total (text : alloc.vec.Vec Std.U8) (s : Spec) (items : alloc.vec.Vec Span)
    (hi : ∀ x ∈ items.val, SpanIn text.deref x)
    (room : s.extra.val.length + s.data.val.length + items.val.length < Std.Usize.max) :
    parse_tmpfs_loop text s items 0#usize ⦃ _ => True ⦄ := by
  unfold parse_tmpfs_loop
  apply loop.spec_decr_nat (fun (q : Spec × Std.Usize) => items.val.length - q.2.val)
    (fun (q : Spec × Std.Usize) => q.2.val ≤ items.val.length ∧
      q.1.extra.val.length + q.1.data.val.length + (items.val.length - q.2.val) ≤
        s.extra.val.length + s.data.val.length + items.val.length)
  · rintro ⟨s1, i⟩ ⟨i_le, cnt⟩
    simp only at i_le cnt
    unfold parse_tmpfs_loop.body
    dsimp only
    split
    · rename_i below
      have below' : i.val < items.val.length := by simpa [UScalar.lt_equiv, alloc.vec.Vec.len] using below
      step as ⟨ o, o_post ⟩
      have o_mem : o ∈ items.val := by rw [o_post]; exact List.getElem_mem below'
      have ho := hi o o_mem
      have re : s1.extra.val.length < Std.Usize.max := by omega
      have rd : s1.data.val.length < Std.Usize.max := by omega
      step as ⟨ s3, s3_len ⟩
      step as ⟨ i2, i2_post ⟩
      refine ⟨by omega, by omega, by omega⟩
    · refine (Std.WP.spec_ok _).mpr ?_; trivial
  · refine ⟨by simp, by simp⟩

/-- **`parse_tmpfs` returns**, whatever the bytes of the argument, when the buffer is less than a
quarter of `usize::MAX` bytes. -/
theorem parse_tmpfs_says (text : alloc.vec.Vec Std.U8) (arg : Span)
    (ord : arg.start.val ≤ arg.end.val) (inside : arg.end.val ≤ text.val.length)
    (room : 4 * (text.val.length + (arg.end.val - arg.start.val)) + 8 ≤ Std.Usize.max) :
    parse_tmpfs text arg ⦃ r => ∀ s, r.1 = core.result.Result.Ok s →
      IsCleanPath (Piece (Bytes r.2.val) s.target.start s.target.end) ⦄ := by
  unfold parse_tmpfs
  have dv : text.deref.val = text.val := by simp [alloc.vec.Vec.deref]
  have dl : text.deref.length = text.val.length := by simp [alloc.vec.Vec.deref]
  have ins : arg.end.val ≤ text.deref.length := by omega
  step as ⟨ colon, c_after, c_before, c_none, c_found ⟩
  have hi' : (if colon = arg.end then ok arg.end else colon + 1#usize : Result Std.Usize) ⦃ i =>
      i.val ≤ arg.end.val ∧ arg.start.val ≤ i.val ⦄ := by
    split
    · rename_i same
      refine (Std.WP.spec_ok _).mpr ?_
      exact ⟨le_rfl, ord⟩
    · rename_i diff
      have lt : colon.val < arg.end.val := by
        have : colon.val ≠ arg.end.val := by simpa [UScalar.eq_equiv] using diff
        omega
      step as ⟨ i1, i1_post ⟩
      omega
  refine Std.WP.spec_bind hi' ?_
  intro i ⟨i_le, i_ge⟩
  step as ⟨ s1, s1_extra, s1_data, _ ⟩
  have hparts := parts_says text.deref { start := i, «end» := arg.end } 44#u8 ⟨i_le, by omega⟩ (by omega)
  refine Std.WP.spec_bind hparts ?_
  intro items ⟨items_in, items_len⟩
  have hloop := parse_tmpfs_loop_total text s1 items (fun x hx => (items_in x hx).1)
    (by rw [s1_extra, s1_data]; simp; simp at items_len; omega)
  refine Std.WP.spec_bind hloop ?_
  intro s3 _
  refine Std.WP.spec_bind (clean_target_says text { start := arg.start, «end» := colon } c_after
    (by show colon.val ≤ text.val.length; omega)
    (by show text.val.length + (colon.val - arg.start.val) + 1 ≤ Std.Usize.max; omega)) ?_
  intro ⟨r, text1⟩ hcp
  cases r with
  | Err f => simp
  | Ok val =>
    have hcl := (clean_of_post hcp) val rfl
    simp
    exact hcl.2.2



@[step] theorem is_empty_says (s : Span) : is_empty s ⦃ r => (r = true ↔ s.start.val ≥ s.end.val) ⦄ := by
  simp [is_empty, UScalar.le_equiv]

@[step] theorem valid_volume_name_step (nm : Slice Std.U8) :
    valid_volume_name nm ⦃ _ => True ⦄ := by
  apply Std.WP.spec_mono (valid_volume_name_is_exact nm)
  intro r _; trivial

@[step] theorem source_kind_total (text : Slice Std.U8) (src : Span) (hs : SpanIn text src) :
    source_kind text src ⦃ _ => True ⦄ := by
  obtain ⟨o, i⟩ := hs
  have tl : text.length = text.val.length := rfl
  unfold source_kind
  step*

/-- Bytes appended to a text do not change a piece that ends inside it. -/
theorem piece_grown (t app : List Std.U8) (a b : Nat) (ordered : a ≤ b) (inside : b ≤ t.length) :
    Piece (Bytes (t ++ app)) a b = Piece (Bytes t) a b := by
  simp only [Piece, Bytes, List.map_append]
  rw [List.drop_append_of_le_length (by simp; omega), List.take_append_of_le_length (by simp; omega)]

/-- **`source_kind`** answers `Ok` only with the kind of a bind mount or of a volume. -/
theorem source_kind_says (text : Slice Std.U8) (src : Span) (hs : SpanIn text src) :
    source_kind text src ⦃ r => ∀ k, r = core.result.Result.Ok k → k = Kind.Bind ∨ k = Kind.Volume ⦄ := by
  have refused : ∀ f : Fault, (core.result.Result.Err f : core.result.Result Kind Fault) ≠
      core.result.Result.Ok Kind.Bind := by intro f h; cases h
  have named : ∀ (r : Result (core.result.Result Kind Fault)),
      (∀ k, k = Kind.Bind ∨ k = Kind.Volume → True) → True := fun _ _ => trivial
  obtain ⟨o, i⟩ := hs
  have tl : text.length = text.val.length := rfl
  unfold source_kind
  step*
  all_goals first
    | (intro k hk; cases hk; simp)
    | (intro k hk; cases hk)
    | skip

theorem blank_volume_rules (text : List Nat) (s : Spec) (k : s.kind = Kind.Volume)
    (e : s.extra.val = []) (d : s.data.val = []) (src : s.source = none) (sub : s.subpath = none)
    (up : s.upperdir = none) (wk : s.workdir = none) (idm : s.idmap = none) (ov : s.overlay = false)
    (ch : s.chown = false) (rel : s.relabel = none) :
    MountRules text s ∧ OverlayRules text s ∧ AreOptions (Pieces text []) ∧ NoInjection text [] s := by
  refine ⟨?_, ?_, ⟨by simp [Pieces], by simp [Pieces, AtMostOneRecursion]⟩, ?_⟩
  · refine ⟨fun h => (by rw [k] at h; cases h), fun _ src' h => (by rw [src] at h; cases h),
      fun h => (by rw [k] at h; cases h), fun ⟨x, hx, _⟩ => (by rw [e] at hx; cases hx),
      fun h => (by rw [ov] at h; cases h), fun h => (by exact absurd sub h), fun h => (by exact absurd h.2 (by simp [idm])),
      fun h => (by exact absurd h.1 (by simp [sub])), fun h => (by exact absurd h (by simp [idm])),
      fun h => (by rcases h with h | h | h <;> (rw [k] at h; cases h)), fun sub' h => (by rw [sub] at h; cases h),
      fun ⟨⟨x, hx, _⟩, _⟩ => (by rw [e] at hx; cases hx),
      fun h => (by rcases h with ⟨x, hx, _⟩ | ⟨x, hx, _⟩ <;> (rw [e] at hx; cases hx))⟩
  · exact ⟨fun _ => ⟨up, wk⟩, by rw [up, wk], fun d h => (by rw [up] at h; cases h),
      fun d h => (by rw [wk] at h; cases h), fun h => (by rw [ov] at h; cases h)⟩
  · refine ⟨d, fun x hx => (by rw [e] at hx; cases hx), fun x h => (by rw [up] at h; cases h),
      fun x h => (by rw [wk] at h; cases h), fun x h => (by rw [idm] at h; cases h)⟩

theorem parse_volume_says (text : alloc.vec.Vec Std.U8) (arg : Span)
    (ord : arg.start.val ≤ arg.end.val) (inside : arg.end.val ≤ text.val.length)
    (room : 4 * (text.val.length + (arg.end.val - arg.start.val)) + 8 ≤ Std.Usize.max) :
    parse_volume text arg ⦃ r => ∀ s, r.1 = core.result.Result.Ok s →
      IsCleanPath (Piece (Bytes r.2.val) s.target.start s.target.end) ∧
      MountRules (Bytes r.2.val) s ∧ OverlayRules (Bytes r.2.val) s ∧
      (∃ options : List Span, (∀ o ∈ options, arg.start.val ≤ o.start.val ∧ o.start.val ≤ o.end.val ∧
          o.end.val ≤ arg.end.val) ∧
        AreOptions (Pieces (Bytes r.2.val) options) ∧ NoInjection (Bytes r.2.val) options s) ∧
      IsCutAtColons (Bytes r.2.val) arg s ⦄ := by
  unfold parse_volume
  have dv : text.deref.val = text.val := by simp [alloc.vec.Vec.deref]
  have dl : text.deref.length = text.val.length := by simp [alloc.vec.Vec.deref]
  have ins : arg.end.val ≤ text.deref.length := by omega
  step as ⟨ c1, c1_after, c1_before, c1_none, c1_found ⟩
  split
  · rename_i same
    step as ⟨ s1, s1_extra, s1_data, s1_src, s1_sub, s1_up, s1_wk, s1_kind, s1_idmap, s1_ov, s1_ch, s1_rel ⟩
    refine Std.WP.spec_bind (clean_target_says text arg ord inside (by omega)) ?_
    intro ⟨r, text1⟩ hcp
    cases r with
    | Err f => simp
    | Ok val =>
      have hcl := (clean_of_post hcp) val rfl
      simp
      obtain ⟨mr, ovr, ao, ni⟩ := blank_volume_rules (Bytes text1.val)
        { kind := s1.kind, source := s1.source, target := val, subpath := s1.subpath, idmap := s1.idmap,
          upperdir := s1.upperdir, workdir := s1.workdir, read_only := s1.read_only, image_rw := s1.image_rw,
          non_recursive := s1.non_recursive, nocopy := s1.nocopy, chown := s1.chown, overlay := s1.overlay,
          propagation := s1.propagation, relabel := s1.relabel, extra := s1.extra, data := s1.data }
        s1_kind s1_extra s1_data s1_src s1_sub s1_up s1_wk s1_idmap s1_ov s1_ch s1_rel
      have ⟨app, e, _⟩ := hcp
      have none_colon : 58 ∉ Piece (Bytes text1.val) arg.start arg.end := by
        rw [e, piece_grown _ _ _ _ ord inside]
        have h := c1_none
        rw [same] at h
        rw [dv] at h
        intro hin
        exact h 58 hin rfl
      exact ⟨hcl.2.2, mr, ovr, ⟨[], by simp, ao, ni⟩,
        Or.inr (by simpa using s1_kind), Or.inl ⟨none_colon, s1_src, by simpa using s1_kind⟩⟩
  · rename_i diff
    have c1_lt : c1.val < arg.end.val := by
      have : c1.val ≠ arg.end.val := by simpa [UScalar.eq_equiv] using diff
      omega
    step as ⟨ i, i_post ⟩
    have ins1 : arg.end.val ≤ text.deref.length := ins
    step as ⟨ c2, c2_after, c2_before, c2_none, c2_found ⟩
    have hc3 : (if c2 = arg.end then ok arg.end else
        (do let i1 ← c2 + 1#usize; find text.deref i1 arg.end 58#u8) : Result Std.Usize) ⦃ c3 =>
          c3 = arg.end → c2.val < arg.end.val →
            ∀ x ∈ Piece (Bytes text.deref.val) (c2.val + 1) arg.end.val, x ≠ 58 ⦄ := by
      split
      · rename_i same2
        exact (Std.WP.spec_ok _).mpr (fun _ lt => by
          have : c2.val = arg.end.val := by simpa [UScalar.eq_equiv] using same2
          omega)
      · rename_i neq
        have lt : c2.val < arg.end.val := by
          have : c2.val ≠ arg.end.val := by simpa [UScalar.eq_equiv] using neq
          omega
        step as ⟨ i1, i1_post ⟩
        step as ⟨ r3, r3_after, r3_before, r3_none, r3_found ⟩
        rename_i h1 h2 x hx
        have hv : r3.val = arg.end.val := by rw [h1]
        have e1 : i1.val = c2.val + 1 := i1_post
        have none3 := r3_none
        rw [e1, hv] at none3
        exact none3 x hx
    refine Std.WP.spec_bind hc3 ?_
    intro c3 hc3p
    split
    · simp only [fault, Std.bind_ok]; exact (Std.WP.spec_ok _).mpr (fun s h => by cases h)
    · rename_i same3
      have c3_end : c3 = arg.end := UScalar.eq_of_val_eq (by simpa using same3)
      have hi1 : (if c2 = arg.end then ok arg.end else c2 + 1#usize : Result Std.Usize) ⦃ i1 =>
          i1.val ≤ arg.end.val ∧ c2.val ≤ i1.val ⦄ := by
        split
        · exact (Std.WP.spec_ok _).mpr ⟨le_rfl, c2_before⟩
        · rename_i neq
          have lt : c2.val < arg.end.val := by
            have : c2.val ≠ arg.end.val := by simpa [UScalar.eq_equiv] using neq
            omega
          step as ⟨ i1, i1_post ⟩
          omega
      refine Std.WP.spec_bind hi1 ?_
      intro i1 ⟨i1_le, i1_ge⟩
      refine Std.WP.spec_bind (clean_target_says text { start := i, «end» := c2 } (by show i.val ≤ c2.val; omega)
        (by show c2.val ≤ text.val.length; omega)
        (by show text.val.length + (c2.val - i.val) + 1 ≤ Std.Usize.max; omega)) ?_
      intro ⟨r, text1⟩ hcp
      obtain ⟨app, e, alen, iff, errs, oks⟩ := hcp
      have hcp : CleanPost text { start := i, «end» := c2 } (r, text1) := ⟨app, e, alen, iff, errs, oks⟩
      dsimp only at e ⊢
      cases r with
      | Err f => simp
      | Ok val =>
        simp
        have hcl := (clean_of_post hcp) val rfl
        have tl1 : text1.deref.length = text.val.length + app.length := by
          simp [alloc.vec.Vec.deref, e]
        dsimp only at alen
        have i_val : i.val = c1.val + 1 := i_post
        have sin : SpanIn text1.deref { arg with «end» := c1 } := by
          refine ⟨by show arg.start.val ≤ c1.val; omega, by show c1.val ≤ text1.deref.length; omega⟩
        refine Std.WP.spec_bind (source_kind_says text1.deref { arg with «end» := c1 } sin) ?_
        intro k hk
        cases k with
        | Err f => simp
        | Ok kind =>
          have hkind := hk kind rfl
          simp
          step as ⟨ s3, s3_extra, s3_data, s3_src, s3_sub, s3_up, s3_wk, s3_kind, s3_idmap, _, _, _ ⟩
          have room1 : text1.deref.length < Std.Usize.max := by omega
          have hparts := parts_says text1.deref { arg with start := i1 } 44#u8
            ⟨by show i1.val ≤ arg.end.val; omega, by show arg.end.val ≤ text1.deref.length; omega⟩ room1
          refine Std.WP.spec_bind hparts ?_
          intro items ⟨items_in, items_len⟩
          have wopt : ∀ o ∈ items.deref.val, o.start.val ≤ o.end.val ∧ o.end.val ≤ text1.deref.length :=
            fun o ho => (items_in o (by simpa [alloc.vec.Vec.deref] using ho)).1
          have ilen : items.deref.length ≤ arg.end.val - arg.start.val + 1 := by
            have : items.deref.length = items.val.length := by simp [alloc.vec.Vec.deref]
            have h2 : arg.end.val - i1.val ≤ arg.end.val - arg.start.val := by omega
            simp at items_len; omega
          refine Std.WP.spec_bind (parse_options_says text1.deref items.deref _ wopt room1
            (by show s3.extra.val.length + items.deref.length ≤ _; rw [s3_extra]; simp)
            (by intro d hd; have h : s3.upperdir = some d := hd; rw [s3_up] at h; cases h)
            (by intro d hd; have h : s3.workdir = some d := hd; rw [s3_wk] at h; cases h)) ?_
          intro ⟨r2, s7⟩ ⟨hr2, chg⟩
          dsimp only at chg hr2 ⊢
          have chg0 := chg
          obtain ⟨chg_kind, chg_src, chg_tgt, chg_sub, _⟩ := chg
          cases r2 with
          | Err f => simp
          | Ok u =>
            simp
            have ws7 : WellSpans text1.deref s7 := by
              refine ⟨fun src h => ?_, fun sub h => (by rw [chg_sub] at h; have h' : s3.subpath = some sub := h; rw [s3_sub] at h'; cases h')⟩
              rw [chg_src] at h
              have h' : (some { arg with «end» := c1 } : Option Span) = some src := h
              cases h'
              exact sin
            refine Std.WP.spec_bind (validate_says text1.deref s7 ws7 room1) ?_
            intro r3 hr3
            cases r3 with
            | Err f => simp
            | Ok u3 =>
              simp
              have dv1 : text1.deref.val = text1.val := by simp [alloc.vec.Vec.deref]
              have ao := hr2.mp rfl
              have mr := hr3.mp rfl
              rw [dv1] at ao mr
              have chg1 := chg0
              rw [dv1] at chg1
              have ni := no_injection_of_only_table chg1 s3_extra s3_data s3_up s3_wk s3_idmap
              have tgt : s7.target = val := chg_tgt
              -- the argument is cut at its colons: before the first, the target, the options
              have there1 : c1.val < arg.end.val → (Bytes text1.val)[c1.val]? = some 58 := by
                intro lt
                have h := c1_found lt
                rw [dv] at h
                have same : (Bytes (text.val ++ app))[c1.val]? = (Bytes text.val)[c1.val]? := by
                  simp only [Bytes, List.map_append]
                  rw [List.getElem?_append_left (by simp; omega)]
                rw [e, same]
                exact h
              have grown : ∀ a b : Nat, a ≤ b → b ≤ arg.end.val →
                  Piece (Bytes text1.val) a b = Piece (Bytes text.val) a b := fun a b ab be => by
                rw [e]; exact piece_grown _ _ _ _ ab (by omega)
              have cut : IsCutAtColons (Bytes text1.val) arg s7 := by
                have kind7 : s7.kind = kind := chg_kind.trans s3_kind
                refine ⟨by rw [kind7]; exact hkind, Or.inr ⟨{ arg with «end» := c1 }, chg_src, rfl, ?_, ?_⟩⟩
                · show 58 ∉ Piece (Bytes text1.val) arg.start.val c1.val
                  rw [grown _ _ c1_after (by omega)]
                  have h := c1_none
                  rw [dv] at h
                  intro hin
                  exact h 58 hin rfl
                · refine ⟨Piece (Bytes text1.val) (c1.val + 1) arg.end.val, ?_, ?_⟩
                  · show Piece (Bytes text1.val) arg.start.val arg.end.val =
                      Piece (Bytes text1.val) arg.start.val c1.val ++ 58 :: _
                    rw [piece_append _ arg.start.val c1.val arg.end.val c1_after c1_lt.le,
                      piece_cons _ c1.val arg.end.val 58 c1_lt (there1 c1_lt)]
                  · rw [grown _ _ (by omega) le_rfl]
                    have n2 := c2_none
                    rw [dv] at n2
                    have i_eq : i.val = c1.val + 1 := i_val
                    by_cases c2e : c2 = arg.end
                    · have c2v : c2.val = arg.end.val := by rw [c2e]
                      have : 58 ∉ Piece (Bytes text.val) (c1.val + 1) arg.end.val := by
                        intro hin
                        rw [← c2v, ← i_eq] at hin
                        exact n2 58 hin rfl
                      rw [List.count_eq_zero.mpr this]; omega
                    · have c2lt : c2.val < arg.end.val := by
                        have : c2.val ≠ arg.end.val := by simpa [UScalar.eq_equiv] using c2e
                        omega
                      have n3 := hc3p c3_end c2lt
                      rw [dv] at n3
                      have f2 := c2_found c2lt
                      rw [dv] at f2
                      have f2' : (Bytes text.val)[c2.val]? = some 58 := f2
                      rw [piece_append _ (c1.val + 1) c2.val arg.end.val (by omega) c2lt.le,
                        piece_cons _ c2.val arg.end.val 58 c2lt f2']
                      have z1 : (Piece (Bytes text.val) (c1.val + 1) c2.val).count 58 = 0 := by
                        refine List.count_eq_zero.mpr fun hin => ?_
                        rw [← i_eq] at hin
                        exact n2 58 hin rfl
                      have z2 : (Piece (Bytes text.val) (c2.val + 1) arg.end.val).count 58 = 0 :=
                        List.count_eq_zero.mpr fun hin => n3 58 hin rfl
                      simp [List.count_append, List.count_cons, z1, z2]
              refine ⟨by rw [tgt]; exact hcl.2.2, mr, ao.2, ⟨items.deref.val, ?_, ?_, ni⟩, cut⟩
              · intro o ho
                obtain ⟨⟨a, b⟩, c, d⟩ := items_in o (by simpa [alloc.vec.Vec.deref] using ho)
                have c' : i1.val ≤ o.start.val := c
                have d' : o.end.val ≤ arg.end.val := d
                exact ⟨by omega, a, d'⟩
              · exact ao.1



theorem the_parsers_answer_only_allowed_mounts : TheParsersAnswerOnlyAllowedMounts :=
  ⟨fun text arg ord inside room => Std.WP.spec_mono (parse_volume_says text arg ord inside room)
      (fun r h s hs => let x := h s hs; ⟨x.1, x.2.1, x.2.2.1, x.2.2.2.1⟩),
   fun text arg rootless ord inside room => parse_mount_says text arg rootless ord inside room,
   fun text arg ord inside room => parse_tmpfs_says text arg ord inside room⟩

/-- **`-v` is cut at its colons** (the statement of Spec.lean): the cut is part of what `parse_volume_says`
proves of its walk of the argument; that the source tells the kind comes from `MountRules`. -/
theorem the_volume_is_cut_at_its_colons : TheVolumeIsCutAtItsColons := by
  intro text arg ord inside room
  refine Std.WP.spec_mono (parse_volume_says text arg ord inside room) ?_
  intro r h s hs
  obtain ⟨_, mr, _, _, cut⟩ := h s hs
  refine ⟨cut, fun src hsrc => ?_⟩
  obtain ⟨mb, mv, _⟩ := mr
  rcases cut.1 with kb | kv
  · obtain ⟨src', hs', h47⟩ := mb kb
    rw [hsrc] at hs'
    cases hs'
    exact ⟨⟨fun _ => kb, fun _ => h47⟩, by simp [h47], by simp [h47]⟩
  · have nm := mv kv src hsrc
    obtain ⟨_, _, b, rest, eq, alnum, _⟩ := nm
    have head : (Piece (Bytes r.2.val) src.start.val src.end.val).head? = some b := by rw [eq]; rfl
    have b47 : b ≠ 47 := by unfold IsAlnum at alnum; omega
    have b46 : b ≠ 46 := by unfold IsAlnum at alnum; omega
    have b126 : b ≠ 126 := by unfold IsAlnum at alnum; omega
    have nb : s.kind ≠ Kind.Bind := by rw [kv]; intro h; cases h
    refine ⟨⟨fun h => absurd (by rw [head] at h; simpa using h) b47, fun h => absurd h nb⟩, ?_, ?_⟩ <;>
      rw [head] <;> simp [b46, b126]

end VolspecCore
