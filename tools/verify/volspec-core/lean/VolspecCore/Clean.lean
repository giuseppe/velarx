-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `clean_target` does: it cleans a path as Go does and what it leaves
-- is a clean absolute path.  First the facts about the reference (`CleanComponents`), then the
-- loops: the one that reads the components into a stack, and the ones that write them.
-- Why it is needed: the target of a mount is written to the runtime; a `..`, a `//` or a NUL in it
-- must never get there.
-- Read before this file: Spec.lean, Basics.lean, Subpath.lean.
import VolspecCore.Subpath
import VolspecCore.Lits
import VolspecCore.Overlay
open Aeneas Aeneas.Std Result velarx_volspec_core
set_option linter.unusedSimpArgs false
namespace VolspecCore

/-- A component that is kept by a step: not empty, not `.`, not `..`. -/
def KeptComp (c : List Nat) : Prop := c ≠ [] ∧ c ≠ [46] ∧ c ≠ [46, 46]

theorem clean_foldl_snoc (st gs : List (List Nat)) (c : List Nat) :
    (gs ++ [c]).foldl CleanStep st = CleanStep (gs.foldl CleanStep st) c := by
  simp [List.foldl_append]

theorem clean_components_snoc (gs : List (List Nat)) (c : List Nat) :
    CleanComponents (gs ++ [c]) = CleanStep (CleanComponents gs) c := by
  simp [CleanComponents, clean_foldl_snoc]

/-- What is kept is a component of the path, and is kept by the rule. -/
theorem clean_foldl_kept (cs : List (List Nat)) : ∀ (st : List (List Nat)), (∀ x ∈ st, KeptComp x) →
    ∀ x ∈ cs.foldl CleanStep st, KeptComp x ∧ (x ∈ st ∨ x ∈ cs) := by
  induction cs with
  | nil => intro st h x hx; exact ⟨h x hx, Or.inl hx⟩
  | cons c rest ih =>
    intro st h x hx
    simp only [List.foldl_cons] at hx
    have step : ∀ y ∈ CleanStep st c, KeptComp y ∧ (y ∈ st ∨ y = c) := by
      intro y hy
      unfold CleanStep at hy
      split_ifs at hy with h1 h2
      · exact ⟨h y hy, Or.inl hy⟩
      · exact ⟨h y (List.mem_of_mem_dropLast hy), Or.inl (List.mem_of_mem_dropLast hy)⟩
      · rcases List.mem_append.mp hy with m | m
        · exact ⟨h y m, Or.inl m⟩
        · have : y = c := List.mem_singleton.mp m
          subst this
          refine ⟨⟨?_, ?_, ?_⟩, Or.inr rfl⟩
          · intro e; exact h1 (Or.inl e)
          · intro e; exact h1 (Or.inr e)
          · exact h2
    obtain ⟨k, m⟩ := ih (CleanStep st c) (fun y hy => (step y hy).1) x hx
    refine ⟨k, ?_⟩
    rcases m with m | m
    · rcases (step x m).2 with m | m
      · exact Or.inl m
      · exact Or.inr (by simp [m])
    · exact Or.inr (List.mem_cons_of_mem _ m)

theorem clean_components_kept (cs : List (List Nat)) : ∀ x ∈ CleanComponents cs, KeptComp x ∧ x ∈ cs := by
  intro x hx
  obtain ⟨k, m⟩ := clean_foldl_kept cs [] (by simp) x hx
  exact ⟨k, by simpa using m⟩

/-- What is kept is some of the components, in order. -/
theorem clean_foldl_sublist (cs : List (List Nat)) : ∀ (st : List (List Nat)),
    List.Sublist (cs.foldl CleanStep st) (st ++ cs) := by
  induction cs with
  | nil => intro st; simp
  | cons c rest ih =>
    intro st
    simp only [List.foldl_cons]
    refine (ih (CleanStep st c)).trans ?_
    unfold CleanStep
    split_ifs
    · simp
    · have : List.Sublist st.dropLast st := List.dropLast_sublist st
      exact (this.append_right _).trans (by simp)
    · simp

theorem clean_components_sublist (cs : List (List Nat)) : List.Sublist (CleanComponents cs) cs := by
  simpa [CleanComponents] using clean_foldl_sublist cs []

/-- The length of the written components. -/
theorem joined_length (cs : List (List Nat)) : (Joined cs).length = (cs.map (fun c => c.length + 1)).sum := by
  induction cs with
  | nil => simp [Joined]
  | cons c rest ih => simp [Joined] at ih ⊢; omega

theorem joined_sublist {a b : List (List Nat)} (h : List.Sublist a b) : List.Sublist (Joined a) (Joined b) := by
  unfold Joined
  exact h.flatMap _

/-- Components that have no `/` and are not empty, written after a `/` and cut again, are those
components. -/
theorem cuts_joined (l : List (List Nat)) (no : ∀ c ∈ l, 47 ∉ c) (ne : l ≠ []) :
    CutsAt (Joined l).tail l := by
  induction l with
  | nil => exact absurd rfl ne
  | cons c rest ih =>
    have no_c : 47 ∉ c := no c (by simp)
    cases rest with
    | nil => simpa [Joined] using CutsAt.last no_c
    | cons d rest' =>
      have := ih (fun x hx => no x (List.mem_cons_of_mem _ hx)) (by simp)
      simp only [Joined, List.flatMap_cons, List.tail_cons, List.cons_append] at this ⊢
      exact CutsAt.next no_c this



/-- A piece that ends inside a prefix of a text is the piece of the prefix. -/
theorem piece_of_prefix (a b : List Nat) (k i : Nat) (inside : i ≤ a.length) :
    Piece (a ++ b) k i = Piece a k i := by
  by_cases lt : k < i
  · simp only [Piece]
    rw [List.drop_append_of_le_length (by omega), List.take_append_of_le_length (by simp; omega)]
  · have : i - k = 0 := by omega
    simp [Piece, this]

/-- **The inner loop of the writing**: it appends the bytes of the piece of the buffer. -/
theorem write_component_loop (text : alloc.vec.Vec Std.U8) (i k : Std.Usize) (le : k.val ≤ i.val)
    (inside : i.val ≤ text.val.length) (room : text.val.length + (i.val - k.val) ≤ Std.Usize.max) :
    clean_target_loop1_loop0 text i k ⦃ r =>
      Bytes r.val = Bytes text.val ++ Piece (Bytes text.val) k i ⦄ := by
  unfold clean_target_loop1_loop0
  apply loop.spec_decr_nat (fun (q : alloc.vec.Vec Std.U8 × Std.Usize) => i.val - q.2.val)
    (fun (q : alloc.vec.Vec Std.U8 × Std.Usize) => k.val ≤ q.2.val ∧ q.2.val ≤ i.val ∧
      Bytes q.1.val = Bytes text.val ++ Piece (Bytes text.val) k q.2)
  · rintro ⟨t1, k1⟩ ⟨k_le, k_le_i, inv⟩
    simp only at k_le k_le_i inv
    unfold clean_target_loop1_loop0.body
    dsimp only
    split
    · rename_i below
      have below' : k1.val < i.val := by simpa [UScalar.lt_equiv] using below
      have len1 : t1.val.length = text.val.length + (k1.val - k.val) := by
        have := congrArg List.length inv
        simp only [List.length_append, bytes_length] at this
        rw [piece_length _ _ _ k_le (by simp [Bytes]; omega)] at this
        simpa using this
      step as ⟨ b, b_post ⟩
      step as ⟨ t2, t2_post ⟩
      step as ⟨ k2, k2_post ⟩
      have b_at : (Bytes text.val)[k1.val]? = some b.val := by
        have t1_at : (Bytes t1.val)[k1.val]? = some b.val := by
          have : t1.val[k1.val]? = some b := by
            rw [b_post]; simp [List.getElem?_eq_getElem (show k1.val < t1.val.length by omega)]
          simp [Bytes, this]
        rw [inv, List.getElem?_append_left (by simp [Bytes]; omega)] at t1_at
        exact t1_at
      refine ⟨by omega, by omega, ?_, by omega⟩
      rw [k2_post, piece_snoc _ _ _ _ k_le b_at, ← List.append_assoc, ← inv, t2_post]
      simp [Bytes]
    · rename_i not_below
      simp only [WP.spec_ok]
      have : k1.val = i.val := by
        have : ¬ k1.val < i.val := by simpa [UScalar.lt_equiv] using not_below
        omega
      rw [this] at inv
      exact inv
  · refine ⟨le_rfl, le, ?_⟩
    simp [Bytes, piece_empty]



theorem joined_append (a b : List (List Nat)) : Joined (a ++ b) = Joined a ++ Joined b := by
  simp [Joined]

theorem joined_cons (c : List Nat) (rest : List (List Nat)) : Joined (c :: rest) = 47 :: c ++ Joined rest := by
  simp [Joined]

/-- **The loop that writes the components**: each is appended after a `/`. -/
theorem write_components_loop (base : List Nat) (t : alloc.vec.Vec Std.U8) (stack : alloc.vec.Vec Span)
    (depth d : Std.Usize) (comps : List (List Nat)) (le : d.val ≤ depth.val)
    (dep : depth.val ≤ stack.val.length)
    (hc : comps = (stack.val.take depth.val).map (fun sp => Piece base sp.start.val sp.end.val))
    (wf : ∀ sp ∈ stack.val.take depth.val, sp.start.val ≤ sp.end.val ∧ sp.end.val ≤ base.length)
    (pre : ∃ extra, Bytes t.val = base ++ extra)
    (room : t.val.length + (Joined (comps.drop d.val)).length ≤ Std.Usize.max) :
    clean_target_loop1 t stack depth d ⦃ r =>
      Bytes r.val = Bytes t.val ++ Joined (comps.drop d.val) ⦄ := by
  unfold clean_target_loop1
  have comps_len : comps.length = depth.val := by rw [hc]; simp; omega
  apply loop.spec_decr_nat (fun (q : alloc.vec.Vec Std.U8 × Std.Usize) => depth.val - q.2.val)
    (fun (q : alloc.vec.Vec Std.U8 × Std.Usize) => d.val ≤ q.2.val ∧ q.2.val ≤ depth.val ∧
      Bytes q.1.val = Bytes t.val ++ Joined ((comps.take q.2.val).drop d.val) ∧
      (∃ extra, Bytes q.1.val = base ++ extra))
  · rintro ⟨t1, d1⟩ ⟨d_le, d_le_depth, inv, base_pre⟩
    simp only at d_le d_le_depth inv base_pre
    unfold clean_target_loop1.body
    dsimp only
    split
    · rename_i below
      have below' : d1.val < depth.val := by simpa [UScalar.lt_equiv] using below
      have d1_lt_stack : d1.val < stack.val.length := by omega
      have comps_d1 : comps[d1.val]? = some (Piece base stack.val[d1.val].start.val stack.val[d1.val].end.val) := by
        rw [hc]; simp [List.getElem?_map, List.getElem?_take, below', List.getElem?_eq_getElem d1_lt_stack]
      have part_mem : stack.val[d1.val] ∈ stack.val.take depth.val := by
        have : (stack.val.take depth.val)[d1.val]'(by simp; omega) = stack.val[d1.val] := by simp
        rw [← this]; exact List.getElem_mem _
      obtain ⟨part_ord, part_in⟩ := wf _ part_mem
      set c1 := Piece base stack.val[d1.val].start.val stack.val[d1.val].end.val with hc1
      have c1_len : c1.length = stack.val[d1.val].end.val - stack.val[d1.val].start.val := by
        rw [hc1, piece_length _ _ _ part_ord part_in]
      have hlt : d1.val < comps.length := by omega
      have hcd : comps[d1.val]'hlt = c1 := by
        have := comps_d1
        rw [List.getElem?_eq_getElem hlt] at this
        exact Option.some.inj this
      have take_d1 : comps.take (d1.val + 1) = comps.take d1.val ++ [c1] := by
        rw [List.take_succ, comps_d1]; rfl
      have split_drop : comps.drop d.val = (comps.take d1.val).drop d.val ++ comps.drop d1.val := by
        conv_lhs => rw [← List.take_append_drop d1.val comps]
        rw [List.drop_append_of_le_length (by simp; omega)]
      have rest_drop : comps.drop d1.val = c1 :: comps.drop (d1.val + 1) := by
        rw [List.drop_eq_getElem_cons hlt, hcd]
      have len1 : t1.val.length = t.val.length + (Joined ((comps.take d1.val).drop d.val)).length := by
        have := congrArg List.length inv
        simpa using this
      have room1 : t1.val.length + 1 + c1.length ≤ Std.Usize.max := by
        have : (Joined (comps.drop d.val)).length =
            (Joined ((comps.take d1.val).drop d.val)).length + (1 + c1.length +
              (Joined (comps.drop (d1.val + 1))).length) := by
          rw [split_drop, rest_drop, joined_append, joined_cons]; simp; omega
        omega
      have push_room : t1.val.length < Std.Usize.max := by omega
      step as ⟨ part, part_post ⟩
      step as ⟨ t2, t2_post ⟩
      obtain ⟨extra1, base1⟩ := base_pre
      have t2_bytes : Bytes t2.val = base ++ (extra1 ++ [47]) := by
        rw [t2_post]; simp [Bytes] at base1 ⊢; rw [← List.append_assoc]; rw [base1]
      have t2_len : t2.val.length = t1.val.length + 1 := by rw [t2_post]; simp
      have base_len_le : base.length ≤ t1.val.length := by
        have := congrArg List.length base1; simp at this; omega
      have part_eq : part = stack.val[d1.val] := part_post
      apply Std.WP.spec_bind (write_component_loop t2 part.end part.start (by rw [part_eq]; exact part_ord)
        (by rw [part_eq, t2_len]; omega) (by rw [part_eq, t2_len]; omega))
      intro t3 ht3
      step as ⟨ d2, d2_post ⟩
      have piece_c1 : Piece (Bytes t2.val) part.start.val part.end.val = c1 := by
        rw [t2_bytes, piece_of_prefix _ _ _ _ (by rw [part_eq]; exact part_in), part_eq]
      have t3_bytes : Bytes t3.val = Bytes t.val ++ Joined ((comps.take d2.val).drop d.val) := by
        rw [ht3, piece_c1, d2_post, take_d1, List.drop_append_of_le_length (by simp; omega), joined_append,
          t2_post, ← List.append_assoc, ← inv]
        simp [Joined, Bytes]
      refine ⟨by omega, by omega, t3_bytes, ⟨extra1 ++ [47] ++ c1, ?_⟩, by omega⟩
      rw [ht3, piece_c1, t2_bytes]; simp
    · rename_i not_below
      simp only [WP.spec_ok]
      have : d1.val = depth.val := by
        have : ¬ d1.val < depth.val := by simpa [UScalar.lt_equiv] using not_below
        omega
      rw [this] at inv
      rw [inv]
      have : comps.take depth.val = comps := List.take_of_length_le (by omega)
      rw [this]
  · refine ⟨le_rfl, le, ?_, pre⟩
    simp [Joined]



/-- The stack of spans is the components that are kept, and each is a piece of the text. -/
def StackRep (base : List Nat) (stack : alloc.vec.Vec Span) (depth : Std.Usize)
    (ref : List (List Nat)) : Prop :=
  depth.val ≤ stack.val.length ∧
  (stack.val.take depth.val).map (fun sp => Piece base sp.start.val sp.end.val) = ref ∧
  ∀ sp ∈ stack.val.take depth.val, sp.start.val ≤ sp.end.val ∧ sp.end.val ≤ base.length

theorem saturating_sub_one (x : Std.Usize) :
    (core.num.Usize.saturating_sub x 1#usize).val = x.val - 1 := by
  have h1 : (1#usize).val = 1 := by scalar_tac
  have hb : x.val < 2 ^ System.Platform.numBits := x.hBounds
  show (BitVec.ofNat _ (Max.max 0 (x.val - (1#usize).val))).toNat = x.val - 1
  rw [h1, BitVec.toNat_ofNat]
  simp
  apply Nat.mod_eq_of_lt
  omega

theorem take_pred_dropLast {α : Type} (l : List α) (d : Nat) (h : d ≤ l.length) :
    l.take (d - 1) = (l.take d).dropLast := by
  rw [List.dropLast_eq_take]
  simp [List.take_take]
  congr 1
  omega



theorem stack_pop {base : List Nat} {stack : alloc.vec.Vec Span} {depth d' : Std.Usize}
    {ref : List (List Nat)} (rep : StackRep base stack depth ref) (hd : d'.val = depth.val - 1) :
    StackRep base stack d' ref.dropLast := by
  obtain ⟨dep, mp, wf⟩ := rep
  refine ⟨by omega, ?_, ?_⟩
  · rw [← mp, hd, take_pred_dropLast _ _ dep, List.map_dropLast]
  · intro sp hsp
    rw [hd, take_pred_dropLast _ _ dep] at hsp
    exact wf sp (List.mem_of_mem_dropLast hsp)

theorem take_set_succ {α : Type} (l : List α) (d : Nat) (x : α) (h : d < l.length) :
    (l.set d x).take (d + 1) = l.take d ++ [x] := by
  rw [List.take_set]
  have e : l.take (d + 1) = l.take d ++ [l[d]] := by
    rw [List.take_succ, List.getElem?_eq_getElem h]; rfl
  rw [e, List.set_append_right _ _ (by simp)]
  have : d - min d l.length = 0 := by omega
  simp [this]

theorem stack_push {base : List Nat} {stack stack' : alloc.vec.Vec Span} {depth d' : Std.Usize}
    {ref : List (List Nat)} (rep : StackRep base stack depth ref) (sp : Span)
    (sp_ord : sp.start.val ≤ sp.end.val) (sp_in : sp.end.val ≤ base.length)
    (hd : d'.val = depth.val + 1) (len' : depth.val < stack'.val.length)
    (tk : stack'.val.take d'.val = stack.val.take depth.val ++ [sp]) :
    StackRep base stack' d' (ref ++ [Piece base sp.start.val sp.end.val]) := by
  obtain ⟨dep, mp, wf⟩ := rep
  refine ⟨by omega, ?_, ?_⟩
  · rw [tk, List.map_append, mp]; rfl
  · intro x hx
    rw [tk] at hx
    rcases List.mem_append.mp hx with h | h
    · exact wf x h
    · rw [List.mem_singleton.mp h]; exact ⟨sp_ord, sp_in⟩

/-- The span goes where the depth says: over the one that was there, or after all. -/
theorem push_span (stack : alloc.vec.Vec Span) (depth : Std.Usize) (sp : Span)
    (dep : depth.val ≤ stack.val.length) (room : stack.val.length < Std.Usize.max) :
    (if depth < stack.len then (do let (_, back) ← stack.index_mut_usize depth; ok (back sp))
     else stack.push sp : Result (alloc.vec.Vec Span)) ⦃ st2 =>
      st2.val.take (depth.val + 1) = stack.val.take depth.val ++ [sp] ∧ depth.val < st2.val.length ∧
      st2.val.length ≤ stack.val.length + 1 ⦄ := by
  split
  · rename_i below
    have below' : depth.val < stack.val.length := by
      simpa [UScalar.lt_equiv, Slice.len, alloc.vec.Vec.len] using below
    step as ⟨ x, back, hx, hback ⟩
    have bv : (back sp).val = stack.val.set depth.val sp := by
      rw [hback]; simp [alloc.vec.Vec.set, Slice.set]
    rw [bv]
    exact ⟨take_set_succ _ _ _ below', by simp; omega, by simp⟩
  · rename_i not_below
    have eq : depth.val = stack.val.length := by
      have : ¬ depth.val < stack.val.length := by
        simpa [UScalar.lt_equiv, alloc.vec.Vec.len] using not_below
      omega
    step as ⟨ st2, hst2 ⟩
    rw [hst2, eq]
    refine ⟨by simp, by simp, by simp⟩

/-- **The loop that reads the components of the target** into a stack of spans: the stack is
`CleanComponents` of the path cut at its `/`. -/
theorem read_components_loop (text : alloc.vec.Vec Std.U8) (a e : Std.Usize) (ordered : a.val ≤ e.val)
    (inside : e.val ≤ text.val.length) (room : text.val.length < Std.Usize.max) :
    clean_target_loop0 text e (alloc.vec.Vec.new Span) 0#usize a ⦃ r =>
      ∃ cs, CutsAt (Piece (Bytes text.val) a e) cs ∧
        StackRep (Bytes text.val) r.1 r.2 (CleanComponents cs) ⦄ := by
  unfold clean_target_loop0
  apply loop.spec_decr_nat
    (fun (q : alloc.vec.Vec Span × Std.Usize × Std.Usize) => e.val + 1 - q.2.2.val)
    (fun (q : alloc.vec.Vec Span × Std.Usize × Std.Usize) => a.val ≤ q.2.2.val ∧ q.2.2.val ≤ e.val + 1 ∧
      ∃ gs : List (List Nat), (q.2.2.val ≤ e.val → CutsAtAll (Piece (Bytes text.val) a q.2.2) gs) ∧
        (q.2.2.val = e.val + 1 → CutsAt (Piece (Bytes text.val) a e) gs) ∧
        StackRep (Bytes text.val) q.1 q.2.1 (CleanComponents gs) ∧ q.1.val.length ≤ q.2.2.val - a.val)
  · rintro ⟨stack, depth, i⟩ ⟨a_le, i_le, gs, when_open, when_done, rep, slen⟩
    simp only at a_le i_le when_open when_done rep slen
    unfold clean_target_loop0.body
    dsimp only
    split
    · rename_i below
      have below' : i.val < e.val := by simpa [UScalar.lt_equiv] using below
      have i_le_e : i.val ≤ e.val := by omega
      have cut_gs := when_open i_le_e
      have ins : e.val ≤ (alloc.vec.Vec.deref text).length := by simpa [alloc.vec.Vec.deref] using inside
      step as ⟨ end_, end_after, end_before, end_none, end_found ⟩
      have dv : text.deref.val = text.val := by simp [alloc.vec.Vec.deref]
      rw [dv] at end_none end_found
      have ins2 : end_.val ≤ text.deref.length := by omega
      have no47 : 47 ∉ Piece (Bytes text.val) i end_ := fun m => end_none _ m (by simp)
      have cuts_open : end_.val + 1 ≤ e.val → CutsAtAll (Piece (Bytes text.val) a (end_.val + 1))
          (gs ++ [Piece (Bytes text.val) i end_]) := by
        intro h
        have at_end := end_found (by omega)
        have sn : Piece (Bytes text.val) i (end_.val + 1) = Piece (Bytes text.val) i end_ ++ [47] :=
          piece_snoc _ _ _ _ end_after at_end
        rw [piece_append _ a.val i.val (end_.val + 1) a_le (by omega), sn, ← List.append_assoc]
        exact cuts_all_snoc cut_gs no47
      have cuts_done : end_.val = e.val → CutsAt (Piece (Bytes text.val) a e) (gs ++ [Piece (Bytes text.val) i end_]) := by
        intro h
        have : Piece (Bytes text.val) a end_ = Piece (Bytes text.val) a i ++ Piece (Bytes text.val) i end_ :=
          piece_append _ _ _ _ a_le end_after
        rw [← h, this]
        exact cuts_after_all_last cut_gs no47
      -- what is left to show after a component, whichever it did to the stack
      have fin : ∀ (st1 : alloc.vec.Vec Span) (d1 : Std.Usize),
          StackRep (Bytes text.val) st1 d1 (CleanComponents (gs ++ [Piece (Bytes text.val) i end_])) →
          st1.val.length ≤ end_.val + 1 - a.val →
          (do let i2 ← end_ + 1#usize; ok (ControlFlow.cont (st1, d1, i2)) :
            Result (ControlFlow (alloc.vec.Vec Span × Std.Usize × Std.Usize) (alloc.vec.Vec Span × Std.Usize))) ⦃ r =>
            match r with
            | ControlFlow.done y => ∃ cs, CutsAt (Piece (Bytes text.val) a e) cs ∧
                StackRep (Bytes text.val) y.1 y.2 (CleanComponents cs)
            | ControlFlow.cont x' =>
              (a.val ≤ x'.2.2.val ∧ x'.2.2.val ≤ e.val + 1 ∧
                ∃ gs' : List (List Nat), (x'.2.2.val ≤ e.val → CutsAtAll (Piece (Bytes text.val) a x'.2.2) gs') ∧
                  (x'.2.2.val = e.val + 1 → CutsAt (Piece (Bytes text.val) a e) gs') ∧
                  StackRep (Bytes text.val) x'.1 x'.2.1 (CleanComponents gs') ∧
                  x'.1.val.length ≤ x'.2.2.val - a.val) ∧
              e.val + 1 - x'.2.2.val < e.val + 1 - i.val ⦄ := by
        intro st1 d1 hrep hlen
        step as ⟨ i2, i2_post ⟩
        refine ⟨by omega, by omega, ⟨gs ++ [Piece (Bytes text.val) i end_], ?_, ?_, hrep, by omega⟩, by omega⟩
        · intro h; rw [i2_post]; exact cuts_open (by omega)
        · intro h; exact cuts_done (by omega)
      have comp_snoc : CleanComponents (gs ++ [Piece (Bytes text.val) i end_]) =
          CleanStep (CleanComponents gs) (Piece (Bytes text.val) i end_) := clean_components_snoc _ _
      simp only [is_empty, Std.bind_ok]
      split
      · rename_i empty
        have empty' : i.val ≥ end_.val := by simpa [UScalar.le_equiv] using empty
        have pe : Piece (Bytes text.val) i end_ = [] := by simp [Piece]; omega
        simp only [Std.bind_ok]
        refine Std.WP.spec_mono (fin stack depth (by rw [comp_snoc, pe]; simpa [CleanStep] using rep) (by omega)) ?_
        intro r hr
        cases r with
        | done y => exact hr
        | cont x' => exact ⟨hr.1.1, hr.1.2.1, hr.1.2.2, hr.2⟩
      · rename_i nonempty
        have lt : i.val < end_.val := by simpa [UScalar.le_equiv] using nonempty
        simp only [Std.bind_ok, lift, Std.bind_assoc]
        refine Std.WP.spec_bind (is_lit_says text.deref { start := i, «end» := end_ } _
          (by simpa using end_after) (by simpa using ins2)) ?_
        intro b1 hb1
        split
        · rename_i dot
          have pd : Piece (Bytes text.val) i end_ = [46] := by
            have := hb1.mp dot
            simpa [dv, Bytes] using this
          simp only [Std.bind_ok]
          refine Std.WP.spec_mono (fin stack depth (by rw [comp_snoc, pd]; simpa [CleanStep] using rep) (by omega)) ?_
          intro r hr
          cases r with
          | done y => exact hr
          | cont x' => exact ⟨hr.1.1, hr.1.2.1, hr.1.2.2, hr.2⟩
        · rename_i not_dot
          simp only [Std.bind_assoc]
          refine Std.WP.spec_bind (is_dotdot_says text.deref { start := i, «end» := end_ }
            (by simpa using end_after) (by simpa using ins2)) ?_
          intro b2 hb2
          split
          · rename_i dd
            have pdd : Piece (Bytes text.val) i end_ = [46, 46] := by
              have := hb2.mp dd
              simpa [dv] using this
            simp only [Std.bind_ok]
            have hd : (core.num.Usize.saturating_sub depth 1#usize).val = depth.val - 1 := saturating_sub_one depth
            refine Std.WP.spec_mono (fin stack (core.num.Usize.saturating_sub depth 1#usize)
              (by rw [comp_snoc, pdd]; simpa [CleanStep] using stack_pop rep hd) (by omega)) ?_
            intro r hr
            cases r with
            | done y => exact hr
            | cont x' => exact ⟨hr.1.1, hr.1.2.1, hr.1.2.2, hr.2⟩
          · rename_i not_dd
            have pne : ¬ (Piece (Bytes text.val) i end_ = [] ∨ Piece (Bytes text.val) i end_ = [46]) := by
              rintro (h | h)
              · have := congrArg List.length h
                rw [piece_length _ _ _ end_after (by simp [Bytes]; omega)] at this
                simp at this; omega
              · apply not_dot
                apply hb1.mpr
                simpa [dv, Bytes] using h
            have pnd : Piece (Bytes text.val) i end_ ≠ [46, 46] := by
              intro h; apply not_dd; apply hb2.mpr; simpa [dv] using h
            have cstep : CleanComponents (gs ++ [Piece (Bytes text.val) i end_]) =
                CleanComponents gs ++ [Piece (Bytes text.val) i end_] := by
              rw [comp_snoc]; simp [CleanStep, pne, pnd]
            have c_len : (Piece (Bytes text.val) i end_).length = end_.val - i.val := by
              rw [piece_length _ _ _ end_after (by simp [Bytes]; omega)]
            have c_ne : end_.val - i.val ≠ 0 := by
              intro h; apply pne; left
              have := c_len; rw [h] at this; exact List.length_eq_zero_iff.mp this
            have dep := rep.1
            have room_stack : stack.val.length < Std.Usize.max := by
              have tl : text.length = text.val.length := rfl
              omega
            simp only [Std.bind_assoc]
            refine Std.WP.spec_bind (push_span stack depth { start := i, «end» := end_ } dep room_stack) ?_
            intro st2 ⟨tk, dlt, slen2⟩
            step as ⟨ d2, d2_post ⟩
            refine Std.WP.spec_mono (fin st2 d2 ?_ (by omega)) ?_
            · rw [cstep]
              exact stack_push rep { start := i, «end» := end_ } (by simpa using end_after)
                (by simp [Bytes]; omega) d2_post dlt (by rw [d2_post]; exact tk)
            · intro r hr
              cases r with
              | done y => exact hr
              | cont x' => exact ⟨hr.1.1, hr.1.2.1, hr.1.2.2, hr.2⟩
    · rename_i not_below
      have ge : ¬ i.val < e.val := by simpa [UScalar.lt_equiv] using not_below
      refine (Std.WP.spec_ok _).mpr ?_
      by_cases past : i.val = e.val + 1
      · exact ⟨gs, when_done past, rep⟩
      · have at_end : i.val = e.val := by omega
        have cut := when_open (by omega)
        have e0 : Piece (Bytes text.val) i.val e.val = [] := by rw [at_end]; exact piece_empty _ _
        have whole := cuts_after_all_last (r := Piece (Bytes text.val) i.val e.val) cut
          (by rw [e0]; simp)
        rw [← piece_append _ a.val i.val e.val a_le (by omega)] at whole
        refine ⟨gs ++ [Piece (Bytes text.val) i.val e.val], whole, ?_⟩
        rw [clean_components_snoc, e0]
        simpa [CleanStep] using rep
  · dsimp only
    refine ⟨le_rfl, by omega, [], fun _ => ?_, fun h => by omega, ?_, by simp⟩
    · simp [Piece]; exact CutsAtAll.nil
    · refine ⟨by simp, by simp [CleanComponents], by simp⟩



theorem bytes_inj : Function.Injective (fun x : Std.U8 => x.val) := by
  intro x y h
  exact UScalar.eq_of_val_eq h

/-- A buffer whose numbers are another's and some more is that buffer and some more bytes. -/
theorem bytes_append_eq {r t : List Std.U8} {j : List Nat} (h : Bytes r = Bytes t ++ j) :
    ∃ app : List Std.U8, r = t ++ app ∧ Bytes app = j := by
  unfold Bytes at h
  obtain ⟨l1, l2, e, h1, h2⟩ := List.map_eq_append_iff.mp h
  have : l1 = t := List.map_injective_iff.mpr bytes_inj h1
  exact ⟨l2, by rw [e, this], h2⟩

/-- The components of a path, written each after a `/`, are one byte longer than the path. -/
theorem cuts_joined_length {p : List Nat} {cs : List (List Nat)} (h : CutsAt p cs) :
    (Joined cs).length = p.length + 1 := by
  induction h with
  | last _ => simp [Joined]
  | next _ _ ih => simp [Joined] at ih ⊢; omega

/-- What `clean_target` promises of its answer `r` (see `CleanTargetCleansAsGoDoes`). -/
@[reducible] def CleanPost (text : alloc.vec.Vec Std.U8) (s : Span)
    (r : core.result.Result Span Fault × alloc.vec.Vec Std.U8) : Prop :=
  ∃ app : List Std.U8, r.2.val = text.val ++ app ∧ app.length ≤ s.end.val - s.start.val + 1 ∧
  ((∃ t, r.1 = core.result.Result.Ok t) ↔
    ((Piece (Bytes text.val) s.start s.end).head? = some 47 ∧
      0 ∉ Piece (Bytes text.val) s.start s.end ∧
      ∃ cs, CutsAt (Piece (Bytes text.val) s.start s.end) cs ∧ Joined (CleanComponents cs) ≠ [])) ∧
  (∀ f, r.1 = core.result.Result.Err f → app = []) ∧
  (∀ t, r.1 = core.result.Result.Ok t →
    t.start.val = text.val.length ∧ t.end.val = r.2.val.length ∧
    ∀ cs, CutsAt (Piece (Bytes text.val) s.start s.end) cs → Bytes app = Joined (CleanComponents cs))

/-- **`clean_target`** (see `CleanTargetCleansAsGoDoes`). -/
theorem clean_target_says (text : alloc.vec.Vec Std.U8) (s : Span) (ordered : s.start.val ≤ s.end.val)
    (inside : s.end.val ≤ text.val.length)
    (room : text.val.length + (s.end.val - s.start.val) + 1 ≤ Std.Usize.max) :
    clean_target text s ⦃ r => CleanPost text s r ⦄ := by
  unfold clean_target
  have dv : text.deref.val = text.val := by simp [alloc.vec.Vec.deref]
  have ins : s.end.val ≤ text.deref.length := by simpa [alloc.vec.Vec.deref] using inside
  have tl : text.deref.length = text.val.length := by simp [alloc.vec.Vec.deref]
  apply Std.WP.spec_bind (is_abs_says text.deref s ordered ins)
  intro b hb
  rw [dv] at hb
  split
  · rename_i abs
    have abs' : (Piece (Bytes text.val) s.start s.end).head? = some 47 := hb.mp abs
    apply Std.WP.spec_bind (has_looks_in_the_piece text.deref s 0#u8 ordered ins)
    intro b1 hb1
    rw [dv] at hb1
    split
    · rename_i nul
      have nul' : 0 ∈ Piece (Bytes text.val) s.start s.end := by simpa using hb1.mp nul
      simp only [fault, Std.bind_ok]
      refine (Std.WP.spec_ok _).mpr ?_
      refine ⟨[], by simp, by simp, ⟨fun ⟨t, h⟩ => (by cases h), fun h => absurd nul' h.2.1⟩, fun _ _ => rfl,
        fun t h => (by cases h)⟩
    · rename_i no_nul
      have no_nul' : 0 ∉ Piece (Bytes text.val) s.start s.end := by
        intro m; exact no_nul (hb1.mpr (by simpa using m))
      have room_t : text.val.length < Std.Usize.max := by omega
      simp only [Std.bind_assoc]
      apply Std.WP.spec_bind (read_components_loop text s.start s.end ordered inside room_t)
      intro ⟨stack, depth⟩ ⟨cs, cut, rep⟩
      obtain ⟨dep, mp, wf⟩ := rep
      have jlen : (Joined (CleanComponents cs)).length ≤ s.end.val - s.start.val + 1 := by
        have := cuts_joined_length cut
        rw [piece_length _ _ _ ordered (by simp [Bytes]; exact inside)] at this
        have sub := (joined_sublist (clean_components_sublist cs)).length_le
        omega
      refine Std.WP.spec_bind (write_components_loop (Bytes text.val) text stack depth 0#usize
        (CleanComponents cs) (by simp) dep mp.symm wf ⟨[], by simp⟩ (by simp; omega)) ?_
      intro text1 h1
      have z0 : (0#usize).val = 0 := by scalar_tac
      rw [z0, List.drop_zero] at h1
      obtain ⟨app, e1, e2⟩ := bytes_append_eq h1
      have app_len : app.length = (Joined (CleanComponents cs)).length := by
        rw [← e2]; simp [Bytes]
      have len_text : text.len.val = text.val.length := by simp [alloc.vec.Vec.len]
      have len_text1 : text1.len.val = text.val.length + app.length := by
        simp [alloc.vec.Vec.len, e1]
      have unique : ∀ cs', CutsAt (Piece (Bytes text.val) s.start s.end) cs' → cs' = cs :=
        fun cs' h => cuts_at_unique h cut
      split
      · rename_i same
        have same' : text1.len.val = text.len.val := by simpa [UScalar.eq_equiv] using same
        have joined_nil : Joined (CleanComponents cs) = [] := by
          apply List.length_eq_zero_iff.mp; omega
        have app_nil : app = [] := List.length_eq_zero_iff.mp (by omega)
        simp only [plain, Std.bind_ok]
        refine (Std.WP.spec_ok _).mpr ?_
        refine ⟨app, e1, by omega, ⟨fun ⟨t, h⟩ => (by cases h), fun ⟨_, _, cs', c', ne⟩ => ?_⟩, fun _ _ => app_nil,
          fun t h => (by cases h)⟩
        rw [unique cs' c'] at ne
        exact absurd joined_nil ne
      · rename_i diff
        have diff' : text1.len.val ≠ text.len.val := by simpa [UScalar.eq_equiv] using diff
        have joined_ne : Joined (CleanComponents cs) ≠ [] := by
          intro h; rw [h] at app_len
          have : app = [] := List.length_eq_zero_iff.mp (by simpa using app_len)
          apply diff'; rw [len_text1, len_text, this]; simp
        refine (Std.WP.spec_ok _).mpr ?_
        refine ⟨app, e1, by omega, ⟨fun _ => ⟨abs', no_nul', cs, cut, joined_ne⟩, fun _ => ⟨_, rfl⟩⟩,
          fun f h => (by cases h), fun t h => ?_⟩
        cases h
        refine ⟨len_text, by simp [alloc.vec.Vec.len], fun cs' c' => ?_⟩
        rw [unique cs' c']
        exact e2
  · rename_i not_abs
    simp only [fault, Std.bind_ok]
    refine (Std.WP.spec_ok _).mpr ?_
    refine ⟨[], by simp, by simp, ⟨fun ⟨t, h⟩ => (by cases h), fun h => ?_⟩, fun _ _ => rfl, fun t h => (by cases h)⟩
    exact absurd (hb.mpr h.1) not_abs





theorem cuts_no_slash {p : List Nat} {cs : List (List Nat)} (h : CutsAt p cs) : ∀ c ∈ cs, 47 ∉ c := by
  induction h with
  | last no => intro c hc; rw [List.mem_singleton.mp hc]; exact no
  | next no _ ih =>
    intro c hc
    rcases List.mem_cons.mp hc with rfl | m
    · exact no
    · exact ih c m

theorem cuts_sub {p : List Nat} {cs : List (List Nat)} (h : CutsAt p cs) :
    ∀ c ∈ cs, ∀ b ∈ c, b ∈ p := by
  induction h with
  | last _ => intro c hc b hb; rw [List.mem_singleton.mp hc] at hb; exact hb
  | next _ _ ih =>
    intro c hc b hb
    rcases List.mem_cons.mp hc with rfl | m
    · exact List.mem_append_left _ hb
    · exact List.mem_append_right _ (List.mem_cons_of_mem _ (ih c m b hb))

/-- The piece after a prefix is the rest. -/
theorem piece_suffix (a b : List Nat) : Piece (a ++ b) a.length (a.length + b.length) = b := by
  simp [Piece]

/-- A cleaned path that is not empty is a clean path. -/
theorem cleaned_is_clean {p : List Nat} {cs : List (List Nat)} (cut : CutsAt p cs) (nonul : 0 ∉ p)
    (ne : Joined (CleanComponents cs) ≠ []) : IsCleanPath (Joined (CleanComponents cs)) := by
  have kept := clean_components_kept cs
  have no_slash := cuts_no_slash cut
  refine ⟨?_, ?_, ?_⟩
  · cases h : CleanComponents cs with
    | nil => rw [h] at ne; exact absurd rfl ne
    | cons c rest => simp [Joined]
  · intro m
    simp only [Joined, List.mem_flatMap, List.mem_cons] at m
    obtain ⟨c, hc, h0 | h0⟩ := m
    · omega
    · exact nonul (cuts_sub cut c (kept c hc).2 0 h0)
  · intro cs' h c hc
    have h2 := cuts_joined (CleanComponents cs) (fun c hc => no_slash c (kept c hc).2)
      (fun e => ne (by simp [e, Joined]))
    rw [cuts_at_unique h h2] at hc
    exact (kept c hc).1

theorem clean_target_cleans_as_go_does : CleanTargetCleansAsGoDoes := by
  intro text s ordered inside room
  exact clean_target_says text s ordered inside room

/-- The path that `clean_target` answers is clean. -/
theorem clean_of_post {text : alloc.vec.Vec Std.U8} {s : Span}
    {r : core.result.Result Span Fault × alloc.vec.Vec Std.U8} (h : CleanPost text s r) :
    ∀ t, r.1 = core.result.Result.Ok t →
      t.start.val ≤ t.end.val ∧ t.end.val ≤ r.2.val.length ∧
      IsCleanPath (Piece (Bytes r.2.val) t.start t.end) := by
  obtain ⟨app, e, _, iff, errs, oks⟩ := h
  intro t ht
  obtain ⟨start, endd, cut_eq⟩ := oks t ht
  obtain ⟨abs, nonul, cs, cut, ne⟩ := iff.mp ⟨t, ht⟩
  have app_eq := cut_eq cs cut
  have rl : r.2.val.length = text.val.length + app.length := by rw [e]; simp
  have piece : Piece (Bytes r.2.val) t.start t.end = Joined (CleanComponents cs) := by
    have h1 : (Bytes text.val).length = text.val.length := by simp [Bytes]
    have h2 : (Bytes app).length = app.length := by simp [Bytes]
    have h3 : Bytes r.2.val = Bytes text.val ++ Bytes app := by rw [e]; simp [Bytes]
    rw [start, endd, rl, h3, ← h1, ← h2]
    rw [← app_eq]
    have := piece_suffix (Bytes text.val) (Bytes app)
    rw [h1, h2] at this
    simpa [h1, h2] using this
  refine ⟨by omega, by omega, ?_⟩
  rw [piece]
  exact cleaned_is_clean cut nonul ne

theorem accepted_target_is_clean : AcceptedTargetIsClean := by
  intro text s ordered inside room
  apply Std.WP.spec_mono (clean_target_says text s ordered inside room)
  intro r h
  exact clean_of_post h

end VolspecCore
