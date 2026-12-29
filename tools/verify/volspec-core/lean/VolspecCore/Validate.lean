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



theorem check_copy_symlink_says (s : Spec) :
    check_copy_symlink s ⦃ r => (r = core.result.Result.Ok () ↔
      ¬ ((∃ e ∈ s.extra.val, e.id.val = 23) ∧
        ((∃ e ∈ s.extra.val, e.id.val = 20) ∨ (∃ e ∈ s.extra.val, e.id.val = 21)))) ⦄ := by
  have nofollow : has_nofollow s ⦃ b => (b = true ↔
      ((∃ e ∈ s.extra.val, e.id.val = 20) ∨ (∃ e ∈ s.extra.val, e.id.val = 21))) ⦄ := by
    unfold has_nofollow
    apply Std.WP.spec_bind (has_extra_says s SRC_NOFOLLOW)
    intro a ha
    have src : SRC_NOFOLLOW.val = 20 := by simp [SRC_NOFOLLOW]
    have dst : DEST_NOFOLLOW.val = 21 := by simp [DEST_NOFOLLOW]
    rw [src] at ha
    split
    · rename_i yes
      exact (Std.WP.spec_ok _).mpr ⟨fun _ => Or.inl (ha.mp yes), fun _ => rfl⟩
    · rename_i no
      apply Std.WP.spec_mono (has_extra_says s DEST_NOFOLLOW)
      intro b hb
      rw [dst] at hb
      rw [hb]
      exact ⟨Or.inr, fun h => h.resolve_left (fun x => no (ha.mpr x))⟩
  unfold check_copy_symlink
  apply Std.WP.spec_bind (has_extra_says s COPY_SYMLINK)
  intro a ha
  have copy : COPY_SYMLINK.val = 23 := by simp [COPY_SYMLINK]
  rw [copy] at ha
  split
  · rename_i yes
    apply Std.WP.spec_bind nofollow
    intro b hb
    split
    · rename_i both
      simp only [plain, Std.bind_ok]
      refine (Std.WP.spec_ok _).mpr ?_
      exact ⟨fun h => (by cases h), fun h => absurd ⟨ha.mp yes, hb.mp both⟩ h⟩
    · rename_i no
      exact (Std.WP.spec_ok _).mpr ⟨fun _ h => no (hb.mpr h.2), fun _ => rfl⟩
  · rename_i no
    exact (Std.WP.spec_ok _).mpr ⟨fun _ h => no (ha.mpr h.1), fun _ => rfl⟩

/-- A piece that ends with the bytes `x`, `y` of the text is the piece before them with them. -/
theorem piece_two (t : List Nat) (a b x y : Nat) (wide : a + 2 ≤ b)
    (hx : t[b - 2]? = some x) (hy : t[b - 1]? = some y) :
    Piece t a b = Piece t a (b - 2) ++ [x, y] := by
  have h1 := piece_snoc t a (b - 2) x (by omega) hx
  have h2 := piece_snoc t a (b - 1) y (by omega) hy
  rw [show b - 2 + 1 = b - 1 by omega] at h1
  rw [show b - 1 + 1 = b by omega] at h2
  rw [h2, h1]
  simp

theorem ends_as_directory_says (text : Slice Std.U8) (path : Span)
    (ordered : path.start.val ≤ path.end.val) (inside : path.end.val ≤ text.length) :
    ends_as_directory text path ⦃ r => (r = true ↔
      EndsAsDirectory (Piece (Bytes text.val) path.start.val path.end.val)) ⦄ := by
  have len : (Piece (Bytes text.val) path.start.val path.end.val).length =
      path.end.val - path.start.val :=
    piece_length _ _ _ ordered (by simp [Bytes]; exact inside)
  have byte : ∀ k (h : k < text.val.length), (Bytes text.val)[k]? = some (text.val[k]).val := by
    intro k h
    simp [Bytes, h]
  unfold ends_as_directory
  step as ⟨ n, n_post ⟩
  split
  · rename_i short
    have short' : n.val < 2 := by simpa [UScalar.lt_equiv] using short
    refine (Std.WP.spec_ok _).mpr ?_
    simp only [Bool.false_eq_true, false_iff]
    rintro (⟨rest, a, h⟩ | ⟨rest, h⟩ | ⟨rest, h⟩) <;>
      (have := congrArg List.length h; rw [len] at this; simp at this; omega)
  · rename_i long
    have long' : 2 ≤ n.val := by simp [UScalar.lt_equiv] at long; omega
    step as ⟨ i1, i1_post ⟩
    step as ⟨ last, last_post ⟩
    have h1 : (Bytes text.val)[path.end.val - 1]? = some last.val := by
      rw [byte (path.end.val - 1) (by simp at inside; omega)]
      simp [last_post, i1_post]
    have shape : ∀ before : Std.U8, (Bytes text.val)[path.end.val - 2]? = some before.val →
        ∀ rest x y, Piece (Bytes text.val) path.start.val path.end.val = rest ++ [x, y] →
          x = before.val ∧ y = last.val := by
      intro before h2 rest x y h
      rw [piece_two (Bytes text.val) path.start.val path.end.val before.val last.val (by omega) h2 h1] at h
      have := List.append_inj_right' h rfl
      simp at this
      exact ⟨this.1.symm, this.2.symm⟩
    have h2 : ∃ before : Std.U8, (Bytes text.val)[path.end.val - 2]? = some before.val :=
      ⟨_, byte (path.end.val - 2) (by simp at inside; omega)⟩
    obtain ⟨before0, h2⟩ := h2
    have two := piece_two (Bytes text.val) path.start.val path.end.val before0.val last.val (by omega) h2 h1
    split
    · rename_i slash
      refine (Std.WP.spec_ok _).mpr ?_
      simp only [true_iff]
      exact Or.inl ⟨_, before0.val, by rw [two, slash]; rfl⟩
    · rename_i not_slash
      have not_slash' : last.val ≠ 47 := fun h => not_slash (by simpa [UScalar.eq_equiv] using h)
      split
      · rename_i not_dot
        have not_dot' : last.val ≠ 46 := by simpa [UScalar.eq_equiv] using not_dot
        refine (Std.WP.spec_ok _).mpr ?_
        simp only [Bool.false_eq_true, false_iff]
        rintro (⟨rest, a, h⟩ | ⟨rest, h⟩ | ⟨rest, h⟩)
        · exact not_slash' (shape _ h2 _ _ _ h).2.symm
        · exact not_dot' (shape _ h2 _ _ _ h).2.symm
        · have h' : Piece (Bytes text.val) path.start.val path.end.val = (rest ++ [47]) ++ [46, 46] := by
            simpa using h
          exact not_dot' (shape _ h2 _ _ _ h').2.symm
      · rename_i dot
        have dot' : last.val = 46 := by simpa [UScalar.eq_equiv] using dot
        step as ⟨ i2, i2_post ⟩
        step as ⟨ before, before_post ⟩
        have hb : (Bytes text.val)[path.end.val - 2]? = some before.val := by
          rw [byte (path.end.val - 2) (by simp at inside; omega)]
          simp [before_post, i2_post]
        have two := piece_two (Bytes text.val) path.start.val path.end.val before.val last.val (by omega) hb h1
        split
        · rename_i slash
          refine (Std.WP.spec_ok _).mpr ?_
          simp only [true_iff]
          exact Or.inr (Or.inl ⟨_, by rw [two, slash, dot']; rfl⟩)
        · rename_i not_slash2
          have not_slash2' : before.val ≠ 47 :=
            fun h => not_slash2 (by simpa [UScalar.eq_equiv] using h)
          have third : ∀ rest, Piece (Bytes text.val) path.start.val path.end.val =
              rest ++ [47, 46, 46] → before.val = 46 ∧ 3 ≤ n.val ∧
              (Bytes text.val)[path.end.val - 3]? = some 47 := by
            intro rest h
            have h' : Piece (Bytes text.val) path.start.val path.end.val = (rest ++ [47]) ++ [46, 46] := by
              simpa using h
            have wide : 3 ≤ n.val := by
              have := congrArg List.length h
              rw [len] at this
              simp at this
              omega
            have b46 := (shape _ hb _ _ _ h').1.symm
            refine ⟨b46, wide, ?_⟩
            have at3 : (Piece (Bytes text.val) path.start.val path.end.val)[n.val - 3]? = some 47 := by
              have l : rest.length = n.val - 3 := by
                have := congrArg List.length h
                rw [len] at this
                simp at this
                omega
              rw [h, List.getElem?_append_right (by omega), l]
              simp
            rw [piece_getElem?, if_pos (by omega)] at at3
            rwa [show path.start.val + (n.val - 3) = path.end.val - 3 by omega] at at3
          have no_others : ∀ rest a, Piece (Bytes text.val) path.start.val path.end.val ≠
              rest ++ [a, 47] := fun rest a h => not_slash' (shape _ hb _ _ _ h).2.symm
          have no_dir : ∀ rest, Piece (Bytes text.val) path.start.val path.end.val ≠
              rest ++ [47, 46] := fun rest h => not_slash2' (shape _ hb _ _ _ h).1.symm
          have not_it : (before.val = 46 → 3 ≤ n.val → (Bytes text.val)[path.end.val - 3]? ≠ some 47) →
              ¬ EndsAsDirectory (Piece (Bytes text.val) path.start.val path.end.val) := by
            rintro none (⟨rest, a, h⟩ | ⟨rest, h⟩ | ⟨rest, h⟩)
            · exact no_others _ _ h
            · exact no_dir _ h
            · obtain ⟨x, y, z⟩ := third _ h
              exact none x y z
          split
          · rename_i is_dot
            have is_dot' : before.val = 46 := by simpa [UScalar.eq_equiv] using is_dot
            split
            · rename_i wide
              have wide' : 3 ≤ n.val := by simpa [UScalar.le_equiv] using wide
              step as ⟨ i3, i3_post ⟩
              step as ⟨ first, first_post ⟩
              have h3 : (Bytes text.val)[path.end.val - 3]? = some first.val := by
                rw [byte (path.end.val - 3) (by simp at inside; omega)]
                simp [first_post, i3_post]
              by_cases f47 : first = 47#u8
              · have f47' : first.val = 47 := by rw [f47]; rfl
                have snoc := piece_snoc (Bytes text.val) path.start.val (path.end.val - 3)
                  first.val (by omega) h3
                rw [show path.end.val - 3 + 1 = path.end.val - 2 by omega] at snoc
                simp only [f47, decide_true, true_iff]
                refine Or.inr (Or.inr ⟨Piece (Bytes text.val) path.start.val (path.end.val - 3), ?_⟩)
                rw [two, snoc, f47', is_dot', dot']
                simp
              · have f47' : first.val ≠ 47 := fun h => f47 (by simpa [UScalar.eq_equiv] using h)
                simp only [f47, decide_false, Bool.false_eq_true, false_iff]
                exact not_it (fun _ _ h => f47' (by rw [h3] at h; simpa using h))
            · rename_i narrow
              have narrow' : ¬ 3 ≤ n.val := by simpa [UScalar.le_equiv] using narrow
              refine (Std.WP.spec_ok _).mpr ?_
              simp only [Bool.false_eq_true, false_iff]
              exact not_it (fun _ w => absurd w narrow')
          · rename_i not_dot2
            have not_dot2' : before.val ≠ 46 :=
              fun h => not_dot2 (by simpa [UScalar.eq_equiv] using h)
            refine (Std.WP.spec_ok _).mpr ?_
            simp only [Bool.false_eq_true, false_iff]
            exact not_it (fun h => absurd h not_dot2')

theorem check_keeps_link_says (text : Slice Std.U8) (s : Spec)
    (well : ∀ src, s.source = some src → src.start.val ≤ src.end.val ∧ src.end.val ≤ text.length) :
    check_keeps_link text s ⦃ r => (r = core.result.Result.Ok () ↔
      (((∃ e ∈ s.extra.val, e.id.val = 20) ∨ (∃ e ∈ s.extra.val, e.id.val = 23)) →
        s.overlay = false ∧ s.subpath = none ∧
        ∀ src, s.source = some src →
          ¬ EndsAsDirectory (Piece (Bytes text.val) src.start.val src.end.val))) ⦄ := by
  -- (what is asked of a mount that keeps a link: the same code for both words)
  have kept : (if s.overlay = true then do
        let f ← plain Why.NofollowFollows
        ok (core.result.Result.Err f)
      else
        if core.option.Option.is_some s.subpath = true then do
          let f ← plain Why.NofollowFollows
          ok (core.result.Result.Err f)
        else
          match s.source with
          | none => ok (core.result.Result.Ok ())
          | some source => do
            let b ← ends_as_directory text source
            if b = true then do
              let f ← plain Why.NofollowDirectory
              ok (core.result.Result.Err f)
            else ok (core.result.Result.Ok ()) : Result (core.result.Result Unit Fault)) ⦃ r =>
      (r = core.result.Result.Ok () ↔ (s.overlay = false ∧ s.subpath = none ∧
        ∀ src, s.source = some src →
          ¬ EndsAsDirectory (Piece (Bytes text.val) src.start.val src.end.val))) ⦄ := by
    cases ho : s.overlay
    · cases hu : s.subpath with
      | some sub =>
        simp [core.option.Option.is_some, plain]
      | none =>
        cases hs : s.source with
        | none =>
          simp [core.option.Option.is_some]
        | some src =>
          obtain ⟨o, i⟩ := well src hs
          simp only [core.option.Option.is_some, Option.isSome_none, Bool.false_eq_true,
            if_false]
          apply Std.WP.spec_bind (ends_as_directory_says text src o i)
          intro b hb
          split
          · rename_i yes
            simp only [plain, Std.bind_ok]
            refine (Std.WP.spec_ok _).mpr ?_
            simp [hb.mp yes]
          · rename_i no
            refine (Std.WP.spec_ok _).mpr ?_
            simp
            exact fun h => no (hb.mpr h)
    · simp [plain]
  have src : SRC_NOFOLLOW.val = 20 := by simp [SRC_NOFOLLOW]
  have copy : COPY_SYMLINK.val = 23 := by simp [COPY_SYMLINK]
  unfold check_keeps_link
  apply Std.WP.spec_bind (has_extra_says s SRC_NOFOLLOW)
  intro a ha
  rw [src] at ha
  split
  · rename_i yes
    apply Std.WP.spec_mono kept
    intro r hr
    rw [hr]
    exact ⟨fun h _ => h, fun h => h (Or.inl (ha.mp yes))⟩
  · rename_i no
    apply Std.WP.spec_bind (has_extra_says s COPY_SYMLINK)
    intro b hb
    rw [copy] at hb
    split
    · rename_i yes
      apply Std.WP.spec_mono kept
      intro r hr
      rw [hr]
      exact ⟨fun h _ => h, fun h => h (Or.inr (hb.mp yes))⟩
    · rename_i no2
      refine (Std.WP.spec_ok _).mpr ?_
      simp only [true_iff]
      rintro (h | h)
      · exact absurd (ha.mpr h) no
      · exact absurd (hb.mpr h) no2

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
    (seq_ok (check_rro_overlay_says s) (seq_ok (check_owner_says s) (seq_ok (check_relabel_says s)
      (seq_ok (check_copy_symlink_says s) (seq_ok (check_keeps_link_says text s well.1) final)))))
  apply Std.WP.spec_mono h
  intro r hr
  rw [hr]
  simp only [MountRules, SourceRules]
  constructor
  · rintro ⟨a, ⟨b, c⟩, ⟨d, e, f, g⟩, h, j, k, i⟩
    exact ⟨a.1, a.2.1, a.2.2, b, c, d, e, f, g, h, i, j, k⟩
  · rintro ⟨a1, a2, a3, b, c, d, e, f, g, h, i, j, k⟩
    exact ⟨⟨a1, a2, a3⟩, ⟨b, c⟩, ⟨d, e, f, g⟩, h, j, k, i⟩



theorem validate_refuses_exactly_these_mounts : ValidateRefusesExactlyTheseMounts :=
  fun text s well room => validate_says text s well room

end VolspecCore
