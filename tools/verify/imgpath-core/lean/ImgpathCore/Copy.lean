-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `pivot` and `dest` do: the loop that reads the
-- components of a source of COPY and the choice of a destination.
-- Why it is needed: the claims of Spec.lean about the paths of a COPY are these.
-- Read before this file: Spec.lean, Basics.lean, Cuts.lean.
import ImgpathCore.Walk
import ImgpathCore.Cuts
open Aeneas Aeneas.Std Result velarx_imgpath_core
set_option linter.deprecated false
set_option linter.unusedSimpArgs false
namespace ImgpathCore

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
