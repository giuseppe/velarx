-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `context_relative`, `pivot` and `dest` do: the loops that read the
-- components of a source of COPY and the choice of a destination.
-- Why it is needed: the claims of Spec.lean about the paths of a COPY are these.
-- Read before this file: Spec.lean, Basics.lean, Cuts.lean.
import ImgpathCore.Walk
import ImgpathCore.Cuts
open Aeneas Aeneas.Std Result velarx_imgpath_core
set_option linter.deprecated false
set_option linter.unusedSimpArgs false
namespace ImgpathCore

theorem intercalate_snoc (ks : List (List Nat)) (c : List Nat) (h : ks ≠ []) :
    List.intercalate [47] (ks ++ [c]) = List.intercalate [47] ks ++ 47 :: c := by
  induction ks with
  | nil => exact absurd rfl h
  | cons k rest ih =>
    cases rest with
    | nil => simp [List.intercalate]
    | cons k2 rest2 =>
      have := ih (by simp)
      simp only [List.cons_append, List.intercalate_cons_cons] at this ⊢
      rw [this]; simp

theorem relative_snoc (gs : List (List Nat)) (c : List Nat) :
    Relative (gs ++ [c]) =
      if Kept c then (if gs.filter (fun c => decide (Kept c)) = [] then c else Relative gs ++ 47 :: c)
      else Relative gs := by
  unfold Relative
  rw [List.filter_append]
  by_cases hk : Kept c
  · simp only [List.filter_cons, List.filter_nil, decide_eq_true hk, if_true, if_pos hk]
    by_cases e : gs.filter (fun c => decide (Kept c)) = []
    · simp [e]
    · rw [intercalate_snoc _ _ e, if_neg e]
  · simp [List.filter_cons, hk]

theorem relative_nil (gs : List (List Nat)) :
    Relative gs = [] ↔ gs.filter (fun c => decide (Kept c)) = [] := by
  unfold Relative
  constructor
  · intro h
    by_contra hne
    obtain ⟨k, ks, e⟩ : ∃ k ks, gs.filter (fun c => decide (Kept c)) = k :: ks := by
      cases hh : gs.filter (fun c => decide (Kept c)) with
      | nil => exact absurd hh hne
      | cons k ks => exact ⟨k, ks, rfl⟩
    have kmem : k ∈ gs.filter (fun c => decide (Kept c)) := by rw [e]; simp
    have hk : Kept k := by simpa using (List.mem_filter.mp kmem).2
    rw [e] at h
    cases ks with
    | nil => simp [List.intercalate] at h; exact hk.1 h
    | cons k2 ks2 =>
      simp only [List.intercalate_cons_cons] at h
      have := List.append_eq_nil_iff.mp h
      have := List.append_eq_nil_iff.mp this.1
      exact hk.1 this.1
  · intro h; rw [h]; rfl

/-- The loop that reads the components of a source: it keeps those that are kept, and notes a `..`. -/
theorem context_loop_spec (s : Slice Std.U8) (small : s.length + 2 ≤ Std.Usize.max / 2) :
    copy.context_relative_loop s (alloc.vec.Vec.new Std.U8) false 0#usize ⦃ r =>
      ∃ cs, CutsAt (Bytes s.val) cs ∧ Bytes r.1.val = Relative cs ∧ (r.2 = true ↔ [46, 46] ∈ cs) ⦄ := by
  have hl : s.length = s.val.length := rfl
  have big : Std.Usize.max ≥ 4294967295 := by scalar_tac
  unfold copy.context_relative_loop
  apply loop.spec_decr_nat
    (fun (q : alloc.vec.Vec Std.U8 × Bool × Std.Usize) => s.length + 1 - q.2.2.val)
    (fun (q : alloc.vec.Vec Std.U8 × Bool × Std.Usize) => q.2.2.val ≤ s.length + 1 ∧
      q.1.val.length ≤ q.2.2.val ∧
      ∃ gs : List (List Nat), (q.2.2.val ≤ s.length → CutsAtAll (Piece (Bytes s.val) 0 q.2.2) gs) ∧
        (q.2.2.val = s.length + 1 → CutsAt (Bytes s.val) gs) ∧
        Bytes q.1.val = Relative gs ∧ (q.2.1 = true ↔ [46, 46] ∈ gs))
  · rintro ⟨out, above, i⟩ ⟨i_le, out_le, gs, when_open, when_done, rel, abv⟩
    simp only at i_le out_le when_open when_done rel abv
    unfold copy.context_relative_loop.body
    dsimp only
    have hlen : (Slice.len s).val = s.length := by simp [Slice.len, Slice.length]
    split
    · rename_i le_len
      have le_len' : i.val ≤ s.length := by simpa [UScalar.le_equiv, hlen] using le_len
      have cuts_gs := when_open le_len'
      refine Std.WP.spec_bind (find_looks_for_the_byte s i (Slice.len s) 47#u8 (by omega) (by omega)) ?_
      intro e ⟨e_after, e_before, e_none, e_found⟩
      have e_before' : e.val ≤ s.length := by omega
      have no47 : 47 ∉ Piece (Bytes s.val) i e := fun m => e_none _ m (by simp)
      have cuts_open : e.val + 1 ≤ s.length → CutsAtAll (Piece (Bytes s.val) 0 (e.val + 1))
          (gs ++ [Piece (Bytes s.val) i e]) := by
        intro h
        have at_end := e_found (by omega)
        have sn : Piece (Bytes s.val) i (e.val + 1) = Piece (Bytes s.val) i e ++ [47] :=
          piece_snoc _ _ _ _ e_after at_end
        rw [piece_append _ 0 i.val (e.val + 1) (by omega) (by omega), sn, ← List.append_assoc]
        exact cuts_all_snoc cuts_gs no47
      have cuts_done : e.val = s.length → CutsAt (Bytes s.val) (gs ++ [Piece (Bytes s.val) i e]) := by
        intro h
        have : Piece (Bytes s.val) 0 e = Piece (Bytes s.val) 0 i ++ Piece (Bytes s.val) i e :=
          piece_append _ _ _ _ (by omega) e_after
        have whole : Piece (Bytes s.val) 0 e = Bytes s.val := by
          rw [h]; simpa using piece_whole (Bytes s.val)
        have c1 := cuts_after_all_last cuts_gs no47
        rw [← this, whole] at c1
        exact c1
      have fin : ∀ (out1 : alloc.vec.Vec Std.U8) (above1 : Bool), out1.val.length ≤ e.val + 1 →
          Bytes out1.val = Relative (gs ++ [Piece (Bytes s.val) i e]) →
          (above1 = true ↔ [46, 46] ∈ gs ++ [Piece (Bytes s.val) i e]) →
          (do let i3 ← e + 1#usize; ok (ControlFlow.cont (out1, above1, i3)) :
            Result (ControlFlow (alloc.vec.Vec Std.U8 × Bool × Std.Usize)
              (alloc.vec.Vec Std.U8 × Bool))) ⦃ r =>
            match r with
            | ControlFlow.done y => ∃ cs, CutsAt (Bytes s.val) cs ∧ Bytes y.1.val = Relative cs ∧ (y.2 = true ↔ [46, 46] ∈ cs)
            | ControlFlow.cont x' =>
              (x'.2.2.val ≤ s.length + 1 ∧ x'.1.val.length ≤ x'.2.2.val ∧
                ∃ gs' : List (List Nat), (x'.2.2.val ≤ s.length → CutsAtAll (Piece (Bytes s.val) 0 x'.2.2) gs') ∧
                  (x'.2.2.val = s.length + 1 → CutsAt (Bytes s.val) gs') ∧
                  Bytes x'.1.val = Relative gs' ∧ (x'.2.1 = true ↔ [46, 46] ∈ gs')) ∧
              s.length + 1 - x'.2.2.val < s.length + 1 - i.val ⦄ := by
        intro out1 above1 hlen1 hrel habv
        step as ⟨ i3, i3_post ⟩
        refine ⟨by omega, by omega, ⟨gs ++ [Piece (Bytes s.val) i e], ?_, ?_, hrel, habv⟩, by omega⟩
        · intro h; rw [i3_post]; exact cuts_open (by omega)
        · intro h; exact cuts_done (by omega)
      have hcomp_len : (Piece (Bytes s.val) i e).length = e.val - i.val :=
        piece_length _ _ _ e_after (by simpa [Bytes] using e_before')
      split
      · rename_i empty
        have empty' : i.val ≥ e.val := by simpa [UScalar.le_equiv] using empty
        have pe : Piece (Bytes s.val) i e = [] := by simp [Piece]; omega
        simp only [Std.bind_ok]
        refine Std.WP.spec_mono (fin out above (by omega) (by rw [relative_snoc, pe]; simpa [Kept] using rel)
          (by rw [pe]; simpa using abv)) ?_
        intro r hr
        cases r with
        | done y => exact hr
        | cont x' => first | exact hr | exact ⟨hr.1.1, hr.1.2.1, hr.1.2.2, hr.2⟩
      · rename_i nonempty
        have lt : i.val < e.val := by
          have : ¬ i.val ≥ e.val := by simpa [UScalar.le_equiv] using nonempty
          omega
        simp only [Std.bind_assoc]
        refine Std.WP.spec_bind (is_dot_says s { start := i, «end» := e } e_after (by omega)) ?_
        intro b1 hb1
        split
        · rename_i dot
          have pd : Piece (Bytes s.val) i e = [46] := hb1.mp dot
          simp only [Std.bind_ok]
          refine Std.WP.spec_mono (fin out above (by omega) (by rw [relative_snoc, pd]; simpa [Kept] using rel)
            (by rw [pd]; simpa using abv)) ?_
          intro r hr
          cases r with
          | done y => exact hr
          | cont x' => first | exact hr | exact ⟨hr.1.1, hr.1.2.1, hr.1.2.2, hr.2⟩
        · rename_i not_dot
          have pd : Piece (Bytes s.val) i e ≠ [46] := fun h => not_dot (hb1.mpr h)
          simp only [Std.bind_assoc]
          refine Std.WP.spec_bind (is_dotdot_says s { start := i, «end» := e } e_after (by omega)) ?_
          intro b2 hb2
          split
          · rename_i dd
            have pdd : Piece (Bytes s.val) i e = [46, 46] := hb2.mp dd
            simp only [Std.bind_ok]
            refine Std.WP.spec_mono (fin out true (by omega) (by rw [relative_snoc, pdd]; simpa [Kept] using rel)
              (by rw [pdd]; simp)) ?_
            intro r hr
            cases r with
            | done y => exact hr
            | cont x' => first | exact hr | exact ⟨hr.1.1, hr.1.2.1, hr.1.2.2, hr.2⟩
          · rename_i not_dd
            have pdd : Piece (Bytes s.val) i e ≠ [46, 46] := fun h => not_dd (hb2.mpr h)
            have pne : Piece (Bytes s.val) i e ≠ [] := by
              intro h; rw [h] at hcomp_len; simp at hcomp_len; omega
            have hk : Kept (Piece (Bytes s.val) i e) := ⟨pne, pd, pdd⟩
            have push_room : out.val.length + 1 + (e.val - i.val) ≤ Std.Usize.max := by omega
            simp only [Std.bind_assoc]
            have finish : ∀ out2 : alloc.vec.Vec Std.U8, out2.val.length + (e.val - i.val) ≤ Std.Usize.max →
                out2.val.length ≤ i.val + 1 →
                Bytes out2.val = (if Relative gs = [] then [] else Bytes out.val ++ [47]) →
                (do let out3 ← append_span out2 s { start := i, «end» := e }
                    let i3 ← e + 1#usize
                    ok (ControlFlow.cont (out3, above, i3)) :
                  Result (ControlFlow (alloc.vec.Vec Std.U8 × Bool × Std.Usize)
                    (alloc.vec.Vec Std.U8 × Bool))) ⦃ r =>
                match r with
                | ControlFlow.done y => ∃ cs, CutsAt (Bytes s.val) cs ∧ Bytes y.1.val = Relative cs ∧ (y.2 = true ↔ [46, 46] ∈ cs)
                | ControlFlow.cont x' =>
                  (x'.2.2.val ≤ s.length + 1 ∧ x'.1.val.length ≤ x'.2.2.val ∧
                    ∃ gs' : List (List Nat), (x'.2.2.val ≤ s.length → CutsAtAll (Piece (Bytes s.val) 0 x'.2.2) gs') ∧
                      (x'.2.2.val = s.length + 1 → CutsAt (Bytes s.val) gs') ∧
                      Bytes x'.1.val = Relative gs' ∧ (x'.2.1 = true ↔ [46, 46] ∈ gs')) ∧
                  s.length + 1 - x'.2.2.val < s.length + 1 - i.val ⦄ := by
              intro out2 room2 len2 hb2'
              refine Std.WP.spec_bind (append_span_spec out2 s { start := i, «end» := e } e_after (by omega) room2) ?_
              intro out3 ho3
              have l3 : out3.val.length = out2.val.length + (e.val - i.val) := by
                have := congrArg List.length ho3
                simp only [List.length_append, bytes_length] at this
                rw [hcomp_len] at this; omega
              refine fin out3 above (by omega) ?_ ?_
              · rw [ho3, hb2', relative_snoc, if_pos hk]
                by_cases hn : Relative gs = []
                · have hf : gs.filter (fun c => decide (Kept c)) = [] := (relative_nil gs).mp hn
                  rw [if_pos hn, if_pos hf]
                  rw [hn] at rel
                  simpa using rel
                · have hf : ¬ gs.filter (fun c => decide (Kept c)) = [] := fun h => hn ((relative_nil gs).mpr h)
                  rw [if_neg hn, if_neg hf, ← rel]; simp
              · simp only [List.mem_append, List.mem_singleton]
                constructor
                · intro h; exact Or.inl (abv.mp h)
                · rintro (h | h)
                  · exact abv.mpr h
                  · exact absurd h.symm pdd
            refine Std.WP.spec_bind (alloc.vec.Vec.is_empty.spec out) ?_
            intro b3 hb3
            split
            · rename_i emp
              have o0 : out.val = [] := by
                have : out.val.length = 0 := by simpa [alloc.vec.Vec.length] using hb3.mp emp
                exact List.length_eq_zero_iff.mp this
              have rn : Relative gs = [] := by rw [← rel, o0]; rfl
              simp only [Std.bind_ok]
              refine Std.WP.spec_mono (finish out (by omega) (by omega) (by simp [rn, o0, Bytes])) ?_
              intro r hr
              cases r with
              | done y => exact hr
              | cont x' => first | exact hr | exact ⟨hr.1.1, hr.1.2.1, hr.1.2.2, hr.2⟩
            · rename_i nemp
              have o1 : out.val.length ≠ 0 := fun h => nemp (hb3.mpr (by simpa [alloc.vec.Vec.length] using h))
              have rn : Relative gs ≠ [] := by
                intro h
                have : Bytes out.val = [] := by rw [rel, h]
                apply o1
                simpa [Bytes] using congrArg List.length this
              step as ⟨ out2, ho2 ⟩
              refine Std.WP.spec_mono (finish out2 (by rw [ho2]; simp; omega) (by rw [ho2]; simp; omega)
                (by rw [ho2, if_neg rn]; simp [Bytes])) ?_
              intro r hr
              cases r with
              | done y => exact hr
              | cont x' => first | exact hr | exact ⟨hr.1.1, hr.1.2.1, hr.1.2.2, hr.2⟩
    · rename_i not_le
      have : i.val = s.length + 1 := by
        have : ¬ i.val ≤ s.length := by simpa [UScalar.le_equiv, hlen] using not_le
        omega
      refine (Std.WP.spec_ok _).mpr ?_
      exact ⟨gs, when_done this, rel, abv⟩
  · refine ⟨by simp, by simp [alloc.vec.Vec.new], [], fun _ => ?_, fun h => by simp at h, ?_, ?_⟩
    · simp [Piece]; exact CutsAtAll.nil
    · simp [Bytes, alloc.vec.Vec.new, Relative]
    · simp

/-- Each component of a cut has no `/`. -/
theorem cuts_no_slash {l : List Nat} {cs : List (List Nat)} (h : CutsAt l cs) : ∀ c ∈ cs, 47 ∉ c := by
  induction h with
  | last no => intro c hc; simp at hc; rw [hc]; exact no
  | next no _ ih =>
    intro c hc
    simp at hc
    rcases hc with hc | hc
    · rw [hc]; exact no
    · exact ih c hc

/-- The cut of a text exists. -/
theorem cuts_exist (l : List Nat) : ∃ cs, CutsAt l cs := cuts_at_exists l.length l le_rfl

/-- `context_relative`: the components kept, joined; none exactly when one is `..`. -/
theorem context_relative_spec (s : Slice Std.U8) (small : s.length + 2 ≤ Std.Usize.max / 2) :
    copy.context_relative s ⦃ r =>
      ∀ cs, CutsAt (Bytes s.val) cs →
        (r = none ↔ [46, 46] ∈ cs) ∧ (∀ out, r = some out → Bytes out.val = Relative cs) ⦄ := by
  unfold copy.context_relative
  refine Std.WP.spec_bind (context_loop_spec s small) ?_
  intro ⟨out, above⟩ ⟨cs0, hc0, hrel, habv⟩
  simp only at hrel habv
  show (if above = true then ok none else ok (some out) : Result (Option (alloc.vec.Vec Std.U8))) ⦃ _ ⦄
  split
  · rename_i ab
    refine (Std.WP.spec_ok _).mpr ?_
    intro cs hcs
    have : cs = cs0 := cuts_at_unique hcs hc0
    subst this
    refine ⟨⟨fun _ => habv.mp ab, fun _ => rfl⟩, fun out' h => (by cases h)⟩
  · rename_i nab
    refine (Std.WP.spec_ok _).mpr ?_
    intro cs hcs
    have : cs = cs0 := cuts_at_unique hcs hc0
    subst this
    have : ¬ [46, 46] ∈ cs := fun h => nab (habv.mpr h)
    refine ⟨⟨fun h => (by cases h), fun h => absurd h this⟩, fun out' h => ?_⟩
    have := Option.some.inj h
    rw [← this]; exact hrel

/-- The loop of `pivot`: the count is at most the components that are not empty. -/
theorem pivot_loop_spec (s : Slice Std.U8) (small : s.length + 2 ≤ Std.Usize.max / 2) :
    copy.pivot_loop s 0#usize false 0#usize ⦃ r =>
      ∀ cs, CutsAt (Bytes s.val) cs → r.1.val ≤ (cs.filter (fun c => decide (c ≠ []))).length ⦄ := by
  have hl : s.length = s.val.length := rfl
  have big : Std.Usize.max ≥ 4294967295 := by scalar_tac
  unfold copy.pivot_loop
  apply loop.spec_decr_nat
    (fun (q : Std.Usize × Bool × Std.Usize) => s.length + 1 - q.2.2.val)
    (fun (q : Std.Usize × Bool × Std.Usize) => q.2.2.val ≤ s.length + 1 ∧ q.1.val ≤ q.2.2.val ∧
      ∃ gs : List (List Nat), (q.2.2.val ≤ s.length → CutsAtAll (Piece (Bytes s.val) 0 q.2.2) gs) ∧
        (q.2.2.val = s.length + 1 → CutsAt (Bytes s.val) gs) ∧
        q.1.val ≤ (gs.filter (fun c => decide (c ≠ []))).length)
  · rintro ⟨n, found, i⟩ ⟨i_le, n_le, gs, when_open, when_done, cnt⟩
    simp only at i_le n_le when_open when_done cnt
    unfold copy.pivot_loop.body
    dsimp only
    have hlen : (Slice.len s).val = s.length := by simp [Slice.len, Slice.length]
    split
    · rename_i le_len
      have le_len' : i.val ≤ s.length := by simpa [UScalar.le_equiv, hlen] using le_len
      have cuts_gs := when_open le_len'
      split
      · -- found: the loop stops, with the components read
        refine (Std.WP.spec_ok _).mpr ?_
        intro cs hcs
        have whole : Bytes s.val = Piece (Bytes s.val) 0 i ++ Piece (Bytes s.val) i s.length := by
          rw [← piece_append _ 0 i.val s.length (by omega) le_len']
          simpa [Bytes] using (piece_whole (Bytes s.val)).symm
        rw [whole] at hcs
        obtain ⟨cs2, _, rfl⟩ := cuts_after_all cuts_gs hcs
        simp only [List.filter_append, List.length_append]
        omega
      · refine Std.WP.spec_bind (find_looks_for_the_byte s i (Slice.len s) 47#u8 (by omega) (by omega)) ?_
        intro e ⟨e_after, e_before, e_none, e_found⟩
        have e_before' : e.val ≤ s.length := by omega
        have no47 : 47 ∉ Piece (Bytes s.val) i e := fun m => e_none _ m (by simp)
        have cuts_open : e.val + 1 ≤ s.length → CutsAtAll (Piece (Bytes s.val) 0 (e.val + 1))
            (gs ++ [Piece (Bytes s.val) i e]) := by
          intro h
          have at_end := e_found (by omega)
          have sn : Piece (Bytes s.val) i (e.val + 1) = Piece (Bytes s.val) i e ++ [47] :=
            piece_snoc _ _ _ _ e_after at_end
          rw [piece_append _ 0 i.val (e.val + 1) (by omega) (by omega), sn, ← List.append_assoc]
          exact cuts_all_snoc cuts_gs no47
        have cuts_done : e.val = s.length → CutsAt (Bytes s.val) (gs ++ [Piece (Bytes s.val) i e]) := by
          intro h
          have : Piece (Bytes s.val) 0 e = Piece (Bytes s.val) 0 i ++ Piece (Bytes s.val) i e :=
            piece_append _ _ _ _ (by omega) e_after
          have whole : Piece (Bytes s.val) 0 e = Bytes s.val := by
            rw [h]; simpa using piece_whole (Bytes s.val)
          have c1 := cuts_after_all_last cuts_gs no47
          rw [← this, whole] at c1
          exact c1
        have fin : ∀ (n1 : Std.Usize) (found1 : Bool), n1.val ≤ e.val + 1 →
            n1.val ≤ ((gs ++ [Piece (Bytes s.val) i e]).filter (fun c => decide (c ≠ []))).length →
            (do let i3 ← e + 1#usize; ok (ControlFlow.cont (n1, found1, i3)) :
              Result (ControlFlow (Std.Usize × Bool × Std.Usize) (Std.Usize × Bool))) ⦃ r =>
              match r with
              | ControlFlow.done y => ∀ cs, CutsAt (Bytes s.val) cs → y.1.val ≤ (cs.filter (fun c => decide (c ≠ []))).length
              | ControlFlow.cont x' =>
                (x'.2.2.val ≤ s.length + 1 ∧ x'.1.val ≤ x'.2.2.val ∧
                  ∃ gs' : List (List Nat), (x'.2.2.val ≤ s.length → CutsAtAll (Piece (Bytes s.val) 0 x'.2.2) gs') ∧
                    (x'.2.2.val = s.length + 1 → CutsAt (Bytes s.val) gs') ∧
                    x'.1.val ≤ (gs'.filter (fun c => decide (c ≠ []))).length) ∧
                s.length + 1 - x'.2.2.val < s.length + 1 - i.val ⦄ := by
          intro n1 found1 hn1 hcnt
          step as ⟨ i3, i3_post ⟩
          refine ⟨by omega, by omega, ⟨gs ++ [Piece (Bytes s.val) i e], ?_, ?_, hcnt⟩, by omega⟩
          · intro h; rw [i3_post]; exact cuts_open (by omega)
          · intro h; exact cuts_done (by omega)
        have hcomp_len : (Piece (Bytes s.val) i e).length = e.val - i.val :=
          piece_length _ _ _ e_after (by simpa [Bytes] using e_before')
        have fl : ((gs ++ [Piece (Bytes s.val) i e]).filter (fun c => decide (c ≠ []))).length =
            (gs.filter (fun c => decide (c ≠ []))).length + (if Piece (Bytes s.val) i e = [] then 0 else 1) := by
          rw [List.filter_append]
          by_cases h : Piece (Bytes s.val) i e = [] <;> simp [h]
        split
        · rename_i empty
          have empty' : i.val ≥ e.val := by simpa [UScalar.le_equiv] using empty
          have pe : Piece (Bytes s.val) i e = [] := by simp [Piece]; omega
          simp only [Std.bind_ok]
          refine Std.WP.spec_mono (fin n found (by omega) (by rw [fl, if_pos pe]; omega)) ?_
          intro r hr
          cases r with
          | done y => exact hr
          | cont x' => first | exact hr | exact ⟨hr.1.1, hr.1.2.1, hr.1.2.2, hr.2⟩
        · rename_i nonempty
          have lt : i.val < e.val := by
            have : ¬ i.val ≥ e.val := by simpa [UScalar.le_equiv] using nonempty
            omega
          have pne : Piece (Bytes s.val) i e ≠ [] := by
            intro h; rw [h] at hcomp_len; simp at hcomp_len; omega
          simp only [Std.bind_assoc]
          refine Std.WP.spec_bind (is_dot_says s { start := i, «end» := e } e_after (by omega)) ?_
          intro b1 hb1
          split
          · rename_i dot
            simp only [Std.bind_ok]
            refine Std.WP.spec_mono (fin n (decide (i > 0#usize)) (by omega) (by rw [fl, if_neg pne]; omega)) ?_
            intro r hr
            cases r with
            | done y => exact hr
            | cont x' => first | exact hr | exact ⟨hr.1.1, hr.1.2.1, hr.1.2.2, hr.2⟩
          · rename_i not_dot
            step as ⟨ n2, hn2 ⟩
            refine Std.WP.spec_mono (fin n2 found (by omega) (by rw [fl, if_neg pne]; omega)) ?_
            intro r hr
            cases r with
            | done y => exact hr
            | cont x' => first | exact hr | exact ⟨hr.1.1, hr.1.2.1, hr.1.2.2, hr.2⟩
    · rename_i not_le
      have : i.val = s.length + 1 := by
        have : ¬ i.val ≤ s.length := by simpa [UScalar.le_equiv, hlen] using not_le
        omega
      refine (Std.WP.spec_ok _).mpr ?_
      intro cs hcs
      have := cuts_at_unique hcs (when_done this)
      rw [this]; exact cnt
  · refine ⟨by simp, by simp, [], fun _ => ?_, fun h => by simp at h, by simp⟩
    simp [Piece]; exact CutsAtAll.nil

/-- `pivot` counts at most the components that are not empty. -/
theorem pivot_spec (s : Slice Std.U8) (small : s.length + 2 ≤ Std.Usize.max / 2) :
    copy.pivot s ⦃ r => ∀ cs, CutsAt (Bytes s.val) cs → r.val ≤ (cs.filter (fun c => decide (c ≠ []))).length ⦄ := by
  unfold copy.pivot
  refine Std.WP.spec_bind (pivot_loop_spec s small) ?_
  intro ⟨n, found⟩ h
  show (if found = true then ok n else ok 0#usize : Result Std.Usize) ⦃ _ ⦄
  split
  · exact (Std.WP.spec_ok _).mpr h
  · refine (Std.WP.spec_ok _).mpr ?_
    intro cs _; simp

/-- `dest` follows a link only to a directory. -/
theorem dest_spec (last : copy.Last) (td : Bool) :
    copy.dest last td ⦃ r =>
      match r with
      | copy.Dest.Target => last = copy.Last.Link ∧ td = true
      | copy.Dest.Literal d => (d = true ↔ last = copy.Last.Dir) ∧ ¬ (last = copy.Last.Link ∧ td = true) ⦄ := by
  unfold copy.dest
  cases last <;> cases td <;> simp [Std.WP.spec_ok]

end ImgpathCore
