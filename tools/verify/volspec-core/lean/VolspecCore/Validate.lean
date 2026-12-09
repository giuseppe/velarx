-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the checks of `validate`, one each (the source of the kind, `rro` and `O`,
-- the sub path with `U` and `idmap`, the relabeling, the sub path itself) and `validate` as the
-- list of what a mount must keep (`MountRules`).
-- Why it is needed: `validate` is what refuses a mount whose options do not go together, whatever
-- parser or caller made the mount.
-- Read before this file: Spec.lean, Names.lean, Subpath.lean, Overlay.lean.
import VolspecCore.Names
import VolspecCore.Subpath
import VolspecCore.Overlay
open Aeneas Aeneas.Std Result velarx_volspec_core
set_option linter.unusedSimpArgs false
namespace VolspecCore

/-- **`has_extra`** says whether an extra option has the id. -/
@[step] theorem has_extra_says (s : Spec) (id : Std.U8) :
    has_extra s id ⦃ r => (r = true ↔ ∃ e ∈ s.extra.val, e.id.val = id.val) ⦄ := by
  unfold has_extra has_extra_loop
  apply loop.spec_decr_nat
    (fun (q : Bool × Std.Usize) => if q.1 = true then 0 else s.extra.val.length + 1 - q.2.val)
    (fun (q : Bool × Std.Usize) => q.2.val ≤ s.extra.val.length ∧
      (q.1 = true ↔ ∃ e ∈ s.extra.val.take q.2.val, e.id.val = id.val))
  · rintro ⟨found, i⟩ ⟨i_le, iff⟩
    simp only at i_le iff
    unfold has_extra_loop.body
    dsimp only
    split
    · rename_i got
      refine (Std.WP.spec_ok _).mpr ?_
      rw [got] at iff ⊢
      obtain ⟨e, he, h⟩ := iff.mp rfl
      exact ⟨fun _ => ⟨e, List.mem_of_mem_take he, h⟩, fun _ => rfl⟩
    · rename_i not_got
      have found_false : found = false := by simpa using not_got
      subst found_false
      have none_before : ¬ ∃ e ∈ s.extra.val.take i.val, e.id.val = id.val := fun h => by simpa using iff.mpr h
      split
      · rename_i below
        have below' : i.val < s.extra.val.length := by
          simpa [UScalar.lt_equiv, alloc.vec.Vec.len] using below
        step as ⟨ e, e_post ⟩
        step as ⟨ i2, i2_post ⟩
        have take_e : s.extra.val.take (i.val + 1) = s.extra.val.take i.val ++ [e] := by
          rw [take_succ_snoc _ _ below', e_post]
        refine ⟨by omega, ?_, ?_⟩
        · rw [i2_post, take_e]
          constructor
          · intro h
            exact ⟨e, by simp, by simpa [UScalar.eq_equiv] using h⟩
          · rintro ⟨x, hx, h⟩
            rcases List.mem_append.mp hx with m | m
            · exact absurd ⟨x, m, h⟩ none_before
            · rw [List.mem_singleton.mp m] at h
              simpa [UScalar.eq_equiv] using h
        · by_cases hh : e.id = id
          · simp [hh]; omega
          · simp [hh]; omega
      · rename_i not_below
        refine (Std.WP.spec_ok _).mpr ?_
        have i_eq : i.val = s.extra.val.length := by
          have : ¬ i.val < s.extra.val.length := by simpa [UScalar.lt_equiv, alloc.vec.Vec.len] using not_below
          omega
        rw [i_eq, List.take_length] at iff
        exact iff
  · refine ⟨by simp, by simp⟩



theorem bytes_slice (l : List Std.U8) (a b : Nat) : Bytes (List.slice a b l) = Piece (Bytes l) a b := by
  simp [Bytes, Piece, List.slice, List.map_take, List.map_drop]

/-- The source of the kind of mount. -/
def SourceRules (text : List Nat) (s : Spec) : Prop :=
  (s.kind = Kind.Bind → ∃ src, s.source = some src ∧
    (Piece text src.start.val src.end.val).head? = some 47) ∧
  (s.kind = Kind.Volume → ∀ src, s.source = some src →
    IsVolumeName (Piece text src.start.val src.end.val)) ∧
  (s.kind = Kind.Image → ∃ src, s.source = some src ∧ Piece text src.start.val src.end.val ≠ [])

theorem check_source_says (text : Slice Std.U8) (s : Spec)
    (well : ∀ src, s.source = some src → src.start.val ≤ src.end.val ∧ src.end.val ≤ text.length) :
    check_source text s ⦃ r => (r = core.result.Result.Ok () ↔ SourceRules (Bytes text.val) s) ⦄ := by
  unfold check_source SourceRules
  cases hk : s.kind
  · -- bind
    simp only [hk]
    cases hs : s.source with
    | none =>
      simp only [plain, Std.bind_ok]
      refine (Std.WP.spec_ok _).mpr ?_
      simp [hs]
    | some src =>
      obtain ⟨o, i⟩ := well src hs
      apply Std.WP.spec_bind (is_abs_says text src o i)
      intro b hb
      split
      · rename_i yes
        refine (Std.WP.spec_ok _).mpr ?_
        simp [hs, hb.mp yes]
      · rename_i no
        simp only [plain, Std.bind_ok]
        refine (Std.WP.spec_ok _).mpr ?_
        simp [hs]
        intro h; exact absurd (hb.mpr h) no
  · -- volume
    simp only [hk]
    cases hs : s.source with
    | none =>
      refine (Std.WP.spec_ok _).mpr ?_
      simp [hs]
    | some src =>
      obtain ⟨o, i⟩ := well src hs
      step as ⟨ sl, sl_post, sl_len ⟩
      have sl_bytes : Bytes sl.val = Piece (Bytes text.val) src.start src.end := by
        rw [sl_post, bytes_slice]
      have vn := valid_volume_name_is_exact sl
      apply Std.WP.spec_bind vn
      intro b hb
      rw [sl_bytes] at hb
      split
      · rename_i yes
        refine (Std.WP.spec_ok _).mpr ?_
        simp [hs, hb.mp yes]
      · rename_i no
        simp only [fault, Std.bind_ok]
        refine (Std.WP.spec_ok _).mpr ?_
        simp [hs]
        intro h; exact absurd (hb.mpr h) no
  · simp only [hk]; refine (Std.WP.spec_ok _).mpr ?_; simp
  · simp only [hk]; refine (Std.WP.spec_ok _).mpr ?_; simp
  · simp only [hk]; refine (Std.WP.spec_ok _).mpr ?_; simp
  · -- image
    simp only [hk]
    cases hs : s.source with
    | none =>
      simp only [plain, Std.bind_ok]
      refine (Std.WP.spec_ok _).mpr ?_
      simp [hs]
    | some src =>
      obtain ⟨o, i⟩ := well src hs
      simp only [is_empty, Std.bind_ok]
      split
      · rename_i empty
        have empty' : src.start.val ≥ src.end.val := by simpa [UScalar.le_equiv] using empty
        have pe : Piece (Bytes text.val) src.start.val src.end.val = [] := by simp [Piece]; omega
        simp only [plain, Std.bind_ok]
        refine (Std.WP.spec_ok _).mpr ?_
        simp [hs, pe]
      · rename_i nonempty
        have lt : src.start.val < src.end.val := by simpa [UScalar.le_equiv] using nonempty
        have pne : Piece (Bytes text.val) src.start.val src.end.val ≠ [] := by
          intro h; have := congrArg List.length h
          rw [piece_length _ _ _ o (by simp [Bytes]; exact i)] at this; simp at this; omega
        refine (Std.WP.spec_ok _).mpr ?_
        simp [hs, pne]



theorem rro_val : RRO.val = 19 := by simp [RRO]

theorem is_bind_or_volume_says (k : Kind) :
    is_bind_or_volume k ⦃ r => (r = true ↔ IsBindOrVolume k) ⦄ := by
  unfold is_bind_or_volume
  cases k <;> (refine (Std.WP.spec_ok _).mpr ?_; simp [IsBindOrVolume])

theorem check_rro_says (s : Spec) :
    check_rro s ⦃ r => (r = core.result.Result.Ok () ↔
      ((∃ e ∈ s.extra.val, e.id.val = 19) →
        IsBindOrVolume s.kind ∧ s.read_only = true ∧ s.non_recursive = false)) ⦄ := by
  unfold check_rro
  apply Std.WP.spec_bind (has_extra_says s RRO)
  intro b hb
  rw [rro_val] at hb
  split
  · rename_i has
    have hx := hb.mp has
    apply Std.WP.spec_bind (is_bind_or_volume_says s.kind)
    intro b1 hb1
    split
    · rename_i bv
      have bv' := hb1.mp bv
      cases hro : s.read_only <;> cases hnr : s.non_recursive <;>
        simp only [plain, Std.bind_ok] <;> refine (Std.WP.spec_ok _).mpr ?_ <;> simp [hx, bv', hro, hnr]
    · rename_i nbv
      simp only [plain, Std.bind_ok]
      refine (Std.WP.spec_ok _).mpr ?_
      simp [hx]
      intro h; exact absurd (hb1.mpr h) nbv
  · rename_i nohas
    refine (Std.WP.spec_ok _).mpr ?_
    simp
    intro e he h; exact absurd (hb.mpr ⟨e, he, h⟩) nohas

theorem check_overlay_says (s : Spec) :
    check_overlay s ⦃ r => (r = core.result.Result.Ok () ↔
      (s.overlay = true → IsBindOrVolume s.kind ∧ s.source ≠ none ∧ s.subpath = none)) ⦄ := by
  unfold check_overlay
  cases ho : s.overlay
  · simp only [Bool.false_eq_true, ↓reduceIte]
    refine (Std.WP.spec_ok _).mpr ?_
    simp
  · simp only [↓reduceIte]
    apply Std.WP.spec_bind (is_bind_or_volume_says s.kind)
    intro b hb
    split
    · rename_i bv
      have bv' := hb.mp bv
      cases hs : s.source <;> cases hu : s.subpath <;>
        simp [core.option.Option.is_none, core.option.Option.is_some, plain, bv'] <;>
        (refine (Std.WP.spec_ok _).mpr ?_) <;> simp [bv']
    · rename_i nbv
      simp only [plain, Std.bind_ok]
      refine (Std.WP.spec_ok _).mpr ?_
      simp
      intro h; exact absurd (hb.mpr h) nbv



theorem check_subpath_kind_says (s : Spec) :
    check_subpath_kind s ⦃ r => (r = core.result.Result.Ok () ↔
      (s.subpath ≠ none → ¬ IsMemoryKind s.kind)) ⦄ := by
  unfold check_subpath_kind is_memory
  cases hu : s.subpath <;> cases hk : s.kind <;>
    simp [core.option.Option.is_some, plain, IsMemoryKind, hu, hk]

theorem check_chown_idmap_says (s : Spec) :
    check_chown_idmap s ⦃ r => (r = core.result.Result.Ok () ↔
      ¬ (s.chown = true ∧ s.idmap ≠ none)) ⦄ := by
  unfold check_chown_idmap
  cases hc : s.chown <;> cases hi : s.idmap <;>
    simp [core.option.Option.is_some, plain, hc, hi]

theorem check_chown_subpath_says (s : Spec) :
    check_chown_subpath s ⦃ r => (r = core.result.Result.Ok () ↔
      ¬ (s.subpath ≠ none ∧ s.chown = true ∧ s.kind = Kind.Bind)) ⦄ := by
  unfold check_chown_subpath
  cases hu : s.subpath <;> cases hc : s.chown <;> cases hk : s.kind <;>
    simp [core.option.Option.is_some, plain, hu, hc, hk]

theorem check_idmap_kind_says (s : Spec) :
    check_idmap_kind s ⦃ r => (r = core.result.Result.Ok () ↔
      (s.idmap ≠ none → ¬ IsMemoryKind s.kind)) ⦄ := by
  unfold check_idmap_kind is_memory
  cases hi : s.idmap <;> cases hk : s.kind <;>
    simp [core.option.Option.is_some, plain, IsMemoryKind, hi, hk]

theorem check_relabel_says (s : Spec) :
    check_relabel s ⦃ r => (r = core.result.Result.Ok () ↔
      ((s.kind = Kind.Tmpfs ∨ s.kind = Kind.Image ∨ s.kind = Kind.Ramfs) → s.relabel = none)) ⦄ := by
  unfold check_relabel
  cases hk : s.kind <;> cases hr : s.relabel <;> try (rename_i r; cases r)
  all_goals simp [plain, hk, hr]



/-- Two checks, one after the other (`a?; b`): `Ok` exactly when both are. -/
theorem seq_ok {a : Result (core.result.Result Unit Fault)}
    {b : Result (core.result.Result Unit Fault)} {pa pb : Prop}
    (ha : a ⦃ r => (r = core.result.Result.Ok () ↔ pa) ⦄)
    (hb : b ⦃ r => (r = core.result.Result.Ok () ↔ pb) ⦄) :
    (do let r ← a
        let cf ← core.result.Result.Insts.CoreOpsTry.branch r
        match cf with
        | core.ops.control_flow.ControlFlow.Continue _ => b
        | core.ops.control_flow.ControlFlow.Break residual =>
          core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual
            Unit (core.convert.FromSame Fault) residual) ⦃ r =>
      (r = core.result.Result.Ok () ↔ (pa ∧ pb)) ⦄ := by
  apply Std.WP.spec_bind ha
  intro r1 h1
  cases r1 with
  | Ok u =>
    simp only [branch_ok, Std.bind_ok]
    apply Std.WP.spec_mono hb
    intro r2 h2
    rw [h2]
    have a1 := h1.mp rfl
    exact ⟨fun h => ⟨a1, h⟩, fun h => h.2⟩
  | Err f =>
    simp only [branch_err, from_residual_err, Std.bind_ok]
    refine (Std.WP.spec_ok _).mpr ?_
    exact ⟨fun h => (by cases h), fun h => absurd (h1.mpr h.1) (by simp)⟩

theorem check_rro_overlay_says (s : Spec) :
    check_rro_overlay s ⦃ r => (r = core.result.Result.Ok () ↔
      (((∃ e ∈ s.extra.val, e.id.val = 19) →
        IsBindOrVolume s.kind ∧ s.read_only = true ∧ s.non_recursive = false) ∧
      (s.overlay = true → IsBindOrVolume s.kind ∧ s.source ≠ none ∧ s.subpath = none))) ⦄ := by
  unfold check_rro_overlay
  exact seq_ok (check_rro_says s) (check_overlay_says s)

theorem check_owner_says (s : Spec) :
    check_owner s ⦃ r => (r = core.result.Result.Ok () ↔
      ((s.subpath ≠ none → ¬ IsMemoryKind s.kind) ∧
      (¬ (s.chown = true ∧ s.idmap ≠ none)) ∧
      (¬ (s.subpath ≠ none ∧ s.chown = true ∧ s.kind = Kind.Bind)) ∧
      (s.idmap ≠ none → ¬ IsMemoryKind s.kind))) ⦄ := by
  unfold check_owner
  have h := seq_ok (check_subpath_kind_says s) (seq_ok (check_chown_idmap_says s)
    (seq_ok (check_chown_subpath_says s) (check_idmap_kind_says s)))
  exact h



theorem validate_says (text : Slice Std.U8) (s : Spec) (well : WellSpans text s)
    (room : text.length < Std.Usize.max) :
    validate text s ⦃ r => (r = core.result.Result.Ok () ↔ MountRules (Bytes text.val) s) ⦄ := by
  unfold validate
  have final : (match s.subpath with
      | none => ok (core.result.Result.Ok ())
      | some sub =>
        do let b ← valid_subpath text sub
           if b = true then ok (core.result.Result.Ok ())
           else do let f ← fault Why.InvalidSubpath NONE sub
                   ok (core.result.Result.Err f) : Result (core.result.Result Unit Fault)) ⦃ r =>
      (r = core.result.Result.Ok () ↔
        ∀ sub, s.subpath = some sub → IsSubpath (Piece (Bytes text.val) sub.start.val sub.end.val)) ⦄ := by
    cases hu : s.subpath with
    | none => refine (Std.WP.spec_ok _).mpr ?_; simp
    | some sub =>
      obtain ⟨o, i⟩ := well.2 sub hu
      apply Std.WP.spec_bind (valid_subpath_is_exact text sub o i room)
      intro b hb
      split
      · rename_i yes
        refine (Std.WP.spec_ok _).mpr ?_
        simp [hb.mp yes]
      · rename_i no
        simp only [fault, Std.bind_ok]
        refine (Std.WP.spec_ok _).mpr ?_
        simp
        intro h; exact absurd (hb.mpr h) no
  have h := seq_ok (check_source_says text s well.1)
    (seq_ok (check_rro_overlay_says s) (seq_ok (check_owner_says s) (seq_ok (check_relabel_says s) final)))
  apply Std.WP.spec_mono h
  intro r hr
  rw [hr]
  simp only [MountRules, SourceRules]
  constructor
  · rintro ⟨a, ⟨b, c⟩, ⟨d, e, f, g⟩, h, i⟩
    exact ⟨a.1, a.2.1, a.2.2, b, c, d, e, f, g, h, i⟩
  · rintro ⟨a1, a2, a3, b, c, d, e, f, g, h, i⟩
    exact ⟨⟨a1, a2, a3⟩, ⟨b, c⟩, ⟨d, e, f, g⟩, h, i⟩



theorem validate_refuses_exactly_these_mounts : ValidateRefusesExactlyTheseMounts :=
  fun text s well room => validate_says text s well room

end VolspecCore
