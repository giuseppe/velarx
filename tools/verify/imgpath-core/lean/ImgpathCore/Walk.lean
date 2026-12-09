-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what each function of the walk does and keeps: `push`, `start_at`, `read`,
-- `step`, `new`, `answer`, `link` and `resolved`, with the account of the bytes (`Sound`).
-- Why it is needed: the claims of Spec.lean about the walk are these, put together in Claims.lean.
-- Read before this file: Spec.lean, Basics.lean.
import ImgpathCore.Basics
open Aeneas Aeneas.Std Result velarx_imgpath_core
set_option linter.deprecated false
set_option linter.unusedSimpArgs false
namespace ImgpathCore

theorem saturating_sub_one (x : Std.Usize) :
    (core.num.Usize.saturating_sub x 1#usize).val = x.val - 1 := by
  have h1 : (1#usize).val = 1 := by scalar_tac
  have hb : x.val < 2 ^ System.Platform.numBits := x.hBounds
  show (BitVec.ofNat _ (Max.max 0 (x.val - (1#usize).val))).toNat = x.val - 1
  rw [h1, BitVec.toNat_ofNat]
  simp
  apply Nat.mod_eq_of_lt
  omega

theorem take_set_succ {α : Type} (l : List α) (d : Nat) (x : α) (h : d < l.length) :
    (l.set d x).take (d + 1) = l.take d ++ [x] := by
  rw [List.take_set]
  have e : l.take (d + 1) = l.take d ++ [l[d]] := by
    rw [List.take_succ, List.getElem?_eq_getElem h]; rfl
  rw [e, List.set_append_right _ _ (by simp)]
  have : d - min d l.length = 0 := by omega
  simp [this]

/-- The item goes where the depth says: over the one that was there, or after all. -/
theorem put_item {α : Type} (v : alloc.vec.Vec α) (depth : Std.Usize) (x : α)
    (dep : depth.val ≤ v.val.length) (room : v.val.length < Std.Usize.max) :
    (if depth < v.len then (do let (_, back) ← alloc.vec.Vec.index_mut (core.slice.index.SliceIndexUsizeSlice α) v depth; ok (back x))
     else v.push x : Result (alloc.vec.Vec α)) ⦃ v2 =>
      v2.val.take (depth.val + 1) = v.val.take depth.val ++ [x] ∧ depth.val < v2.val.length ∧
      v2.val.length ≤ v.val.length + 1 ∧ (depth.val < v.val.length → v2.val.length = v.val.length) ⦄ := by
  split
  · rename_i below
    have below' : depth.val < v.val.length := by
      simpa [UScalar.lt_equiv, Slice.len, alloc.vec.Vec.len] using below
    step as ⟨ y, back, hy, hback ⟩
    have bv : (back x).val = v.val.set depth.val x := by
      rw [hback]; simp [alloc.vec.Vec.set, Slice.set]
    rw [bv]
    exact ⟨take_set_succ _ _ _ below', by simp; omega, by simp, fun _ => by simp⟩
  · rename_i not_below
    have eq : depth.val = v.val.length := by
      have : ¬ depth.val < v.val.length := by
        simpa [UScalar.lt_equiv, alloc.vec.Vec.len] using not_below
      omega
    step as ⟨ v2, hv2 ⟩
    rw [hv2, eq]
    refine ⟨by simp, by simp, by simp, fun h => by omega⟩

/-- The same, as the goal has it after a step. -/
theorem put_item' {α : Type} (v : alloc.vec.Vec α) (depth : Std.Usize) (x : α)
    (dep : depth.val ≤ v.val.length) (room : v.val.length < Std.Usize.max) :
    (if depth < v.len then (do let (_, back) ← v.index_mut_usize depth; ok (back x))
     else v.push x : Result (alloc.vec.Vec α)) ⦃ v2 =>
      v2.val.take (depth.val + 1) = v.val.take depth.val ++ [x] ∧ depth.val < v2.val.length ∧
      v2.val.length ≤ v.val.length + 1 ∧ (depth.val < v.val.length → v2.val.length = v.val.length) ⦄ := by
  have := put_item v depth x dep room
  simp only [alloc.vec.Vec.index_mut_slice_index] at this
  exact this

/-- `push` of a walk puts the part after the components so far. -/
theorem push_spec (w : Walk) (p : Part) (dep : w.depth.val ≤ w.names.val.length)
    (room : w.names.val.length < Std.Usize.max) :
    Walk.push w p ⦃ w' =>
      w'.text = w.text ∧ w'.todo = w.todo ∧ w'.pending = w.pending ∧ w'.links = w.links ∧
      w'.cur = w.cur ∧ w'.root = w.root ∧ w'.depth.val = w.depth.val + 1 ∧
      w'.names.val.take w'.depth.val = w.names.val.take w.depth.val ++ [p] ∧
      w.depth.val < w'.names.val.length ∧ w'.names.val.length ≤ w.names.val.length + 1 ∧
      (w.depth.val < w.names.val.length → w'.names.val.length = w.names.val.length) ⦄ := by
  unfold Walk.push
  dsimp only
  refine Std.WP.spec_bind (put_item w.names w.depth p dep room) ?_
  intro v2 ⟨tk, dlt, len2, same⟩
  step as ⟨ d2, d2_post ⟩
  exact ⟨d2_post, by rw [d2_post]; exact tk, dlt, len2, same⟩


/-- The bytes `append_span` appends are the piece of the source. -/
theorem append_span_spec (text : alloc.vec.Vec Std.U8) (src : Slice Std.U8) (s : Span)
    (ordered : s.start.val ≤ s.end.val) (inside : s.end.val ≤ src.length)
    (room : text.val.length + (s.end.val - s.start.val) ≤ Std.Usize.max) :
    append_span text src s ⦃ r =>
      Bytes r.val = Bytes text.val ++ Piece (Bytes src.val) s.start s.end ⦄ := by
  have hl : src.length = src.val.length := rfl
  unfold append_span append_span_loop
  apply loop.spec_decr_nat (fun (q : alloc.vec.Vec Std.U8 × Std.Usize) => s.end.val - q.2.val)
    (fun (q : alloc.vec.Vec Std.U8 × Std.Usize) => s.start.val ≤ q.2.val ∧ q.2.val ≤ s.end.val ∧
      Bytes q.1.val = Bytes text.val ++ Piece (Bytes src.val) s.start q.2)
  · rintro ⟨t1, k1⟩ ⟨k_le, k_le_i, inv⟩
    simp only at k_le k_le_i inv
    unfold append_span_loop.body
    dsimp only
    split
    · rename_i below
      have below' : k1.val < s.end.val := by simpa [UScalar.lt_equiv] using below
      have len1 : t1.val.length = text.val.length + (k1.val - s.start.val) := by
        have := congrArg List.length inv
        simp only [List.length_append, bytes_length] at this
        rw [piece_length _ _ _ k_le (by simp [Bytes]; omega)] at this
        simpa using this
      step as ⟨ b, b_post ⟩
      step as ⟨ t2, t2_post ⟩
      step as ⟨ k2, k2_post ⟩
      have b_at : (Bytes src.val)[k1.val]? = some b.val := by
        simp [Bytes, b_post, List.getElem?_eq_getElem (show k1.val < src.val.length by omega)]
      refine ⟨by omega, by omega, ?_, by omega⟩
      rw [k2_post, piece_snoc _ _ _ _ k_le b_at, ← List.append_assoc, ← inv, t2_post]
      simp [Bytes]
    · rename_i not_below
      simp only [WP.spec_ok]
      have : k1.val = s.end.val := by
        have : ¬ k1.val < s.end.val := by simpa [UScalar.lt_equiv] using not_below
        omega
      rw [this] at inv
      exact inv
  · refine ⟨le_rfl, ordered, ?_⟩
    simp [Bytes, piece_empty]


/-- The last piece to read is the one before `pending`; the pieces before it. -/
theorem take_pending (l : List Span) (p : Nat) (h1 : 1 ≤ p) (h2 : p ≤ l.length) (top : Span)
    (htop : l[p - 1]? = some top) : l.take p = l.take (p - 1) ++ [top] := by
  have : p = (p - 1) + 1 := by omega
  conv_lhs => rw [this, List.take_succ, htop]
  rfl

theorem start_at_spec (w : Walk) (top : Span) (start : Std.Usize) (sh : Shape w)
    (h1 : 1 ≤ w.pending.val) (htop : w.todo.val[w.pending.val - 1]? = some top)
    (ord : top.start.val ≤ start.val) (le : start.val ≤ top.end.val) :
    Walk.start_at w top start ⦃ w' =>
      w'.text = w.text ∧ w'.names = w.names ∧ w'.depth = w.depth ∧ w'.links = w.links ∧
      w'.cur = w.cur ∧ w'.root = w.root ∧ w'.pending = w.pending ∧ Shape w' ∧
      PendingLen w' + (start.val - top.start.val) = PendingLen w ∧
      w'.todo.val = w.todo.val.set (w.pending.val - 1) { start := start, «end» := top.end } ⦄ := by
  unfold Walk.start_at
  step as ⟨ i, hi ⟩
  have lt : i.val < w.todo.val.length := by have := sh.pending_le; omega
  step as ⟨ x, back, hx, hback ⟩
  have bv : (back { start := start, «end» := top.end }).val =
      w.todo.val.set i.val { start := start, «end» := top.end } := by
    rw [hback]; simp [alloc.vec.Vec.set, Slice.set]
  have p1 : i.val + 1 = w.pending.val := by omega
  have tk' : (w.todo.val.set i.val { start := start, «end» := top.end }).take w.pending.val =
      w.todo.val.take i.val ++ [{ start := start, «end» := top.end }] := by
    rw [← p1]; exact take_set_succ _ _ _ lt
  have tk : w.todo.val.take w.pending.val = w.todo.val.take i.val ++ [top] :=
    by rw [take_pending w.todo.val w.pending.val h1 sh.pending_le top htop, hi]
  have top_ok := sh.todo_ok top (by rw [tk]; simp)
  have pre_ok : ∀ s ∈ w.todo.val.take i.val, SpanOk w.text.val.length s := fun s hs =>
    sh.todo_ok s (by rw [tk]; exact List.mem_append_left _ hs)
  have len_eq : (back { start := start, «end» := top.end }).val.length = w.todo.val.length := by
    rw [bv]; simp
  refine ⟨⟨?_, ?_, sh.depth_le, sh.names_ok, sh.cur_ok, sh.links_le, ?_, sh.names_len, sh.text_len⟩, ?_, ?_⟩
  · show w.pending.val ≤ (back _).val.length
    rw [len_eq]; exact sh.pending_le
  · show ∀ s ∈ (back _).val.take w.pending.val, SpanOk w.text.val.length s
    rw [bv, tk']
    intro s hs
    rcases List.mem_append.mp hs with h | h
    · exact pre_ok s h
    · rw [List.mem_singleton.mp h]; exact ⟨le, top_ok.2⟩
  · show (back _).val.length ≤ w.links.val + 1
    rw [len_eq]; exact sh.todo_len
  · unfold PendingLen
    show (((back _).val.take w.pending.val).map _).sum + _ = ((w.todo.val.take w.pending.val).map _).sum
    rw [bv, tk', tk]
    simp
    omega
  · show (back _).val = _
    rw [bv, hi]


/-- The node the next component is looked up in: the root, or the node of the last component. -/
def ParentOf (w : Walk) : Option Std.Usize :=
  if w.depth.val = 0 then some w.root else (w.names.val[w.depth.val - 1]?).bind (·.node)

theorem usize_room : 41 * (Std.Usize.max / 128) < Std.Usize.max := by
  have : Std.Usize.max ≥ 4294967295 := by scalar_tac
  omega

theorem text_room (w : Walk) (sh : Shape w) : w.text.val.length ≤ 41 * (Std.Usize.max / 128) := by
  have := sh.text_len
  have := sh.links_le
  calc w.text.val.length ≤ (w.links.val + 1) * (Std.Usize.max / 128) := sh.text_len
    _ ≤ 41 * (Std.Usize.max / 128) := Nat.mul_le_mul_right _ (by omega)

theorem names_len_room (w : Walk) (sh : Shape w) : w.names.val.length < Std.Usize.max := by
  have := text_room w sh
  have := sh.names_len
  have := usize_room
  omega

/-- The numbers of the components below a depth are at most those below a greater one. -/
theorem names_len_take_le (w : Walk) (d' : Nat) (h : d' ≤ w.depth.val) :
    ((w.names.val.take d').map (fun p => p.name.end.val - p.name.start.val)).sum ≤ NamesLen w := by
  unfold NamesLen
  have : w.names.val.take d' = (w.names.val.take w.depth.val).take d' := by
    rw [List.take_take]; congr 1; omega
  rw [this]
  conv_rhs => rw [← List.take_append_drop d' (w.names.val.take w.depth.val)]
  rw [List.map_append, List.sum_append]
  omega

/-- Each component of a sound walk is one byte at least, so there are no more than their bytes. -/
theorem depth_le_names_len (w : Walk) (sh : Shape w) :
    w.depth.val ≤ NamesLen w := by
  unfold NamesLen
  have all : ∀ i ∈ (w.names.val.take w.depth.val).map (fun p => p.name.end.val - p.name.start.val), 1 ≤ i := by
    intro i hi
    obtain ⟨p, hp, rfl⟩ := List.mem_map.mp hi
    have := (sh.names_ok p hp).1
    omega
  have := List.length_le_sum_of_one_le _ all
  have h2 : w.depth.val ≤ w.names.val.length := sh.depth_le
  rw [List.length_map, List.length_take] at this
  omega


theorem take_pred_dropLast {α : Type} (l : List α) (d : Nat) (h : d ≤ l.length) :
    l.take (d - 1) = (l.take d).dropLast := by
  rw [List.dropLast_eq_take]
  simp [List.take_take]
  congr 1
  omega

/-- What `read` leaves of the walk, and what it answers. -/
def ReadResult (w : Walk) (part : Span) (r : Step × Walk) : Prop :=
  Sound r.2 ∧ r.2.text = w.text ∧ r.2.todo = w.todo ∧ r.2.pending = w.pending ∧
  r.2.links = w.links ∧ r.2.root = w.root ∧
  (Piece (TextOf w) part.start part.end = [] ∨ Piece (TextOf w) part.start part.end = [46] →
    r.1 = Step.Again ∧ r.2.names = w.names ∧ r.2.depth = w.depth ∧ r.2.cur = w.cur) ∧
  (Piece (TextOf w) part.start part.end = [46, 46] →
    r.1 = Step.Again ∧ r.2.names = w.names ∧ r.2.depth.val = w.depth.val - 1 ∧ r.2.cur = w.cur) ∧
  (Piece (TextOf w) part.start part.end ≠ [] → Piece (TextOf w) part.start part.end ≠ [46] →
    Piece (TextOf w) part.start part.end ≠ [46, 46] →
    (ParentOf w = none ∧ r.1 = Step.Again ∧ r.2.depth.val = w.depth.val + 1 ∧
      r.2.names.val.take r.2.depth.val = w.names.val.take w.depth.val ++ [velarx_imgpath_core.Part.mk part none] ∧
      r.2.cur = w.cur) ∨
    (∃ p, ParentOf w = some p ∧ r.1 = Step.Look p part ∧ r.2.names = w.names ∧ r.2.depth = w.depth ∧
      r.2.cur = some part))

/-- `node` is the node of the last component, or of the root. -/
theorem node_spec (w : Walk) (dep : w.depth.val ≤ w.names.val.length) :
    Walk.node w ⦃ r => r = ParentOf w ⦄ := by
  unfold Walk.node
  split
  · rename_i z
    have : w.depth.val = 0 := by simpa [UScalar.eq_equiv] using z
    simp [ParentOf, this]
  · rename_i nz
    have : w.depth.val ≠ 0 := by simpa [UScalar.eq_equiv] using nz
    step as ⟨ i, hi ⟩
    step as ⟨ p, hp ⟩
    have : w.names.val[w.depth.val - 1]? = some p := by
      rw [← hi, hp]; exact List.getElem?_eq_getElem _
    simp [ParentOf, *]

theorem read_spec (w : Walk) (part : Span) (sh : Shape w)
    (ordered : part.start.val ≤ part.end.val) (inside : part.end.val ≤ w.text.val.length)
    (no_slash : 47 ∉ Piece (TextOf w) part.start part.end)
    (used : NamesLen w + PendingLen w + CurLen w + (part.end.val - part.start.val) ≤ w.text.val.length) :
    Walk.read w part ⦃ r => ReadResult w part r ⦄ := by
  have hl : (alloc.vec.Vec.deref w.text).length = w.text.val.length := by
    simp [alloc.vec.Vec.deref, Slice.length]
  have dv : (alloc.vec.Vec.deref w.text).val = w.text.val := by simp [alloc.vec.Vec.deref]
  unfold Walk.read
  dsimp only
  split
  · rename_i empty
    have pe : Piece (TextOf w) part.start part.end = [] := by
      have : part.start.val ≥ part.end.val := by simpa [UScalar.le_equiv] using empty
      simp [Piece]; omega
    refine (Std.WP.spec_ok _).mpr ?_
    refine ⟨⟨sh, by show NamesLen w + PendingLen w + CurLen w ≤ w.text.val.length; omega⟩, rfl, rfl,
      rfl, rfl, rfl, fun _ => ⟨rfl, rfl, rfl, rfl⟩, fun h => ?_, fun h => absurd pe h⟩
    rw [pe] at h; simp at h
  rename_i nonempty'
  have nonempty : part.start.val < part.end.val := by
    have : ¬ part.start.val ≥ part.end.val := by simpa [UScalar.le_equiv] using nonempty'
    omega
  refine Std.WP.spec_bind (is_dot_says (alloc.vec.Vec.deref w.text) part (by omega) (by omega)) ?_
  intro b hb
  rw [dv] at hb
  split
  · rename_i dot
    have pd : Piece (TextOf w) part.start part.end = [46] := hb.mp dot
    refine (Std.WP.spec_ok _).mpr ?_
    refine ⟨⟨sh, by show NamesLen w + PendingLen w + CurLen w ≤ w.text.val.length; omega⟩, rfl, rfl, rfl, rfl, rfl, fun _ => ⟨rfl, rfl, rfl, rfl⟩, fun h => ?_,
      fun _ h => absurd pd h⟩
    rw [pd] at h; simp at h
  · rename_i not_dot
    have pd : Piece (TextOf w) part.start part.end ≠ [46] := fun h => not_dot (hb.mpr h)
    refine Std.WP.spec_bind (is_dotdot_says (alloc.vec.Vec.deref w.text) part (by omega) (by omega)) ?_
    intro b2 hb2
    rw [dv] at hb2
    split
    · rename_i dd
      have pdd : Piece (TextOf w) part.start part.end = [46, 46] := hb2.mp dd
      simp only [lift, Std.bind_ok]
      have hd : (core.num.Usize.saturating_sub w.depth 1#usize).val = w.depth.val - 1 :=
        saturating_sub_one w.depth
      have dep := sh.depth_le
      have names_take : w.names.val.take (w.depth.val - 1) = (w.names.val.take w.depth.val).dropLast :=
        take_pred_dropLast _ _ dep
      have len_le := names_len_take_le w (w.depth.val - 1) (by omega)
      refine (Std.WP.spec_ok _).mpr ?_
      refine ⟨⟨⟨sh.pending_le, sh.todo_ok,
        by show (core.num.Usize.saturating_sub w.depth 1#usize).val ≤ w.names.val.length; omega, ?_, sh.cur_ok, sh.links_le, sh.todo_len,
        sh.names_len, sh.text_len⟩, ?_⟩, rfl, rfl, rfl, rfl, rfl, fun h => ?_, fun _ => ⟨rfl, rfl, hd, rfl⟩,
        fun _ _ h => absurd pdd h⟩
      · intro p hp
        have hp' : p ∈ w.names.val.take (core.num.Usize.saturating_sub w.depth 1#usize).val := hp
        rw [hd, names_take] at hp'
        exact sh.names_ok p (List.mem_of_mem_dropLast hp')
      · show NamesLen { w with depth := core.num.Usize.saturating_sub w.depth 1#usize } + PendingLen w + CurLen w ≤ w.text.val.length
        have : NamesLen { w with depth := core.num.Usize.saturating_sub w.depth 1#usize } =
            ((w.names.val.take (w.depth.val - 1)).map (fun p => p.name.end.val - p.name.start.val)).sum := by
          unfold NamesLen; simp only [hd]
        omega
      · rcases h with h | h <;> (rw [pdd] at h; simp at h)
    · rename_i not_dd
      have pdd : Piece (TextOf w) part.start part.end ≠ [46, 46] := fun h => not_dd (hb2.mpr h)
      refine Std.WP.spec_bind (node_spec w sh.depth_le) ?_
      intro parent hparent
      have pne : Piece (TextOf w) part.start part.end ≠ [] := by
        intro h
        have := congrArg List.length h
        rw [piece_length _ _ _ (by omega) (by simpa [TextOf] using inside)] at this
        simp at this; omega
      have comp : CleanSpan (TextOf w) part :=
        ⟨nonempty, by simpa [TextOf] using inside, pne, no_slash, pd, pdd⟩
      cases parent with
      | none =>
        refine Std.WP.spec_bind (push_spec w (velarx_imgpath_core.Part.mk part none) sh.depth_le
          (names_len_room w sh)) ?_
        intro w1 ⟨ht, htodo, hpend, hlinks, hcur, hroot, hdepth, hnames, dlt, nlen, same⟩
        refine (Std.WP.spec_ok _).mpr ?_
        have tx : TextOf w1 = TextOf w := by simp [TextOf, ht]
        have nl : NamesLen w1 = NamesLen w + (part.end.val - part.start.val) := by
          unfold NamesLen
          rw [hnames]; simp
        have pl : PendingLen w1 = PendingLen w := by unfold PendingLen; rw [htodo, hpend]
        have cl : CurLen w1 = CurLen w := by unfold CurLen; rw [hcur]
        have sound : Sound w1 := by
          have dnl := depth_le_names_len w sh
          refine ⟨⟨?_, ?_, by omega, ?_, ?_, ?_, ?_, ?_, ?_⟩, ?_⟩
          · rw [hpend, htodo]; exact sh.pending_le
          · rw [hpend, htodo, ht]; exact sh.todo_ok
          · intro x hx
            rw [hnames] at hx
            rw [tx]
            rcases List.mem_append.mp hx with h | h
            · exact sh.names_ok x h
            · rw [List.mem_singleton.mp h]; exact comp
          · intro x hx
            rw [hcur] at hx
            rw [tx]; exact sh.cur_ok x hx
          · rw [hlinks]; exact sh.links_le
          · rw [htodo, hlinks]; exact sh.todo_len
          · by_cases h : w.depth.val < w.names.val.length
            · rw [same h, ht]; exact sh.names_len
            · have : w.depth.val = w.names.val.length := by have := sh.depth_le; omega
              rw [ht]
              have := sh.names_len
              omega
          · rw [ht, hlinks]; exact sh.text_len
          · rw [nl, pl, cl, ht]; omega
        refine ⟨sound, ht, htodo, hpend, hlinks, hroot, fun h => by rcases h with h | h <;> simp_all, fun h => absurd h pdd,
          fun _ _ _ => Or.inl ⟨hparent.symm, rfl, hdepth, hnames, hcur⟩⟩
      | some p =>
        refine (Std.WP.spec_ok _).mpr ?_
        have cl : CurLen { w with cur := some part } = part.end.val - part.start.val := by
          simp [CurLen]
        refine ⟨⟨⟨sh.pending_le, sh.todo_ok, sh.depth_le, sh.names_ok, ?_, sh.links_le, sh.todo_len,
          sh.names_len, sh.text_len⟩, ?_⟩, rfl, rfl, rfl, rfl, rfl, fun h => by rcases h with h | h <;> simp_all,
          fun h => absurd h pdd, fun _ _ _ => Or.inr ⟨p, hparent.symm, rfl, rfl, rfl, rfl⟩⟩
        · intro x hx
          have : part = x := Option.some.inj hx
          rw [← this]; exact comp
        · show NamesLen w + PendingLen w + CurLen { w with cur := some part } ≤ w.text.val.length
          rw [cl]; omega


/-- What a step leaves, and what it did to the text. -/
def StepResult (w : Walk) (r : Step × Walk) : Prop :=
  Sound r.2 ∧ r.2.root = w.root ∧ r.2.links = w.links ∧ r.2.text = w.text ∧
  (r.1 = Step.Done → w.pending.val = 0 ∧ r.2 = w) ∧
  (r.1 ≠ Step.Done → PendingLen r.2 + r.2.pending.val < PendingLen w + w.pending.val) ∧
  (r.1 ≠ Step.Done → ∃ top, 1 ≤ w.pending.val ∧ w.todo.val[w.pending.val - 1]? = some top ∧
    ((top.end.val ≤ top.start.val ∧ r.1 = Step.Again ∧ r.2.pending.val = w.pending.val - 1 ∧
        r.2.todo = w.todo ∧ r.2.names = w.names ∧ r.2.depth = w.depth ∧ r.2.cur = w.cur) ∨
     (top.start.val < top.end.val ∧ ∃ (e nx : Std.Usize) (w1 : Walk),
        top.start.val ≤ e.val ∧ e.val ≤ top.end.val ∧ 47 ∉ Piece (TextOf w) top.start e ∧
        (e.val < top.end.val → (TextOf w)[e.val]? = some 47) ∧
        nx.val = (if e.val < top.end.val then e.val + 1 else e.val) ∧
        w1.text = w.text ∧ w1.names = w.names ∧ w1.depth = w.depth ∧ w1.cur = w.cur ∧
        w1.links = w.links ∧ w1.root = w.root ∧ w1.pending = w.pending ∧
        w1.todo.val = w.todo.val.set (w.pending.val - 1) { start := nx, «end» := top.end } ∧
        ReadResult w1 { start := top.start, «end» := e } r)))

theorem step_spec (w : Walk) (sd : Sound w) : Walk.step w ⦃ r => StepResult w r ⦄ := by
  unfold Walk.step
  split
  · rename_i zero
    refine (Std.WP.spec_ok _).mpr ?_
    have : w.pending.val = 0 := by simpa [UScalar.eq_equiv] using zero
    exact ⟨sd, rfl, rfl, rfl, fun _ => ⟨this, rfl⟩, fun h => absurd rfl h, fun h => absurd rfl h⟩
  · rename_i nonzero
    have nz : w.pending.val ≠ 0 := by simpa [UScalar.eq_equiv] using nonzero
    step as ⟨ i, hi ⟩
    have lt : i.val < w.todo.val.length := by have := sd.pending_le; omega
    step as ⟨ top, htop ⟩
    have htop' : w.todo.val[w.pending.val - 1]? = some top := by
      rw [← hi, htop]; exact List.getElem?_eq_getElem _
    have tk : w.todo.val.take w.pending.val = w.todo.val.take i.val ++ [top] := by
      rw [take_pending w.todo.val w.pending.val (by omega) sd.pending_le top htop', hi]
    have top_ok := sd.todo_ok top (by rw [tk]; simp)
    have pre_ok : ∀ s ∈ w.todo.val.take i.val, SpanOk w.text.val.length s := fun s hs =>
      sd.todo_ok s (by rw [tk]; exact List.mem_append_left _ hs)
    have pl : PendingLen w = ((w.todo.val.take i.val).map (fun s => s.end.val - s.start.val)).sum +
        (top.end.val - top.start.val) := by
      unfold PendingLen; rw [tk]; simp
    split
    · rename_i empty
      have e' : top.end.val ≤ top.start.val := by simpa [UScalar.le_equiv] using empty
      refine (Std.WP.spec_ok _).mpr ?_
      have pl' : PendingLen { w with pending := i } =
          ((w.todo.val.take i.val).map (fun s => s.end.val - s.start.val)).sum := by
        unfold PendingLen; simp
      refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
      rotate_left
      · rfl
      · rfl
      · rfl
      · intro h; cases h
      · intro _; show PendingLen { w with pending := i } + i.val < PendingLen w + w.pending.val
        omega
      · intro _
        exact ⟨top, by omega, htop', Or.inl ⟨e', rfl, by simp [hi], rfl, rfl, rfl, rfl⟩⟩
      · refine ⟨⟨?_, ?_, sd.depth_le, sd.names_ok, sd.cur_ok, sd.links_le, sd.todo_len, sd.names_len,
          sd.text_len⟩, ?_⟩
        · show i.val ≤ w.todo.val.length; omega
        · show ∀ s ∈ w.todo.val.take i.val, SpanOk w.text.val.length s; exact pre_ok
        · show NamesLen w + PendingLen { w with pending := i } + CurLen w ≤ w.text.val.length
          have := sd.used
          omega
    · rename_i nonempty'
      have nonempty : top.start.val < top.end.val := by
        have : ¬ top.start.val ≥ top.end.val := by simpa [UScalar.le_equiv] using nonempty'
        omega
      have hl : (alloc.vec.Vec.deref w.text).length = w.text.val.length := by
        simp [alloc.vec.Vec.deref, Slice.length]
      have dv : (alloc.vec.Vec.deref w.text).val = w.text.val := by simp [alloc.vec.Vec.deref]
      have tin : top.end.val ≤ w.text.val.length := top_ok.2
      have room := text_room w sd.toShape
      have uroom := usize_room
      refine Std.WP.spec_bind (find_looks_for_the_byte (alloc.vec.Vec.deref w.text) top.start top.end 47#u8
        (by omega) (by omega)) ?_
      intro e ⟨e_after, e_before, e_none, e_found⟩
      rw [dv] at e_none e_found
      have no_slash : 47 ∉ Piece (TextOf w) top.start e := fun m => e_none _ m (by simp)
      -- whatever `next` is, the rest is the same
      have common : ∀ nx : Std.Usize, nx.val = (if e.val < top.end.val then e.val + 1 else e.val) →
          (do let self1 ← Walk.start_at w top nx; Walk.read self1 { start := top.start, «end» := e } :
            Result (Step × Walk)) ⦃ r => StepResult w r ⦄ := by
        intro nx hnx
        have nx_ge : e.val ≤ nx.val := by split at hnx <;> omega
        have nx_le : nx.val ≤ top.end.val := by split at hnx <;> omega
        refine Std.WP.spec_bind (start_at_spec w top nx sd.toShape (by omega) htop' (by omega) nx_le) ?_
        intro w1 ⟨ht, hn, hd, hlk, hc, hr, hp, sh1, pl1, hw1todo⟩
        have nx_gt : top.start.val < nx.val := by split at hnx <;> omega
        refine Std.WP.spec_mono (read_spec w1 { start := top.start, «end» := e } sh1 e_after
          (by simpa [ht] using (by omega : e.val ≤ w.text.val.length)) ?_ ?_) ?_
        · have : TextOf w1 = TextOf w := by simp [TextOf, ht]
          rw [this]; exact no_slash
        · have e1 : NamesLen w1 = NamesLen w := by unfold NamesLen; rw [hn, hd]
          have e2 : CurLen w1 = CurLen w := by unfold CurLen; rw [hc]
          have := sd.used
          show NamesLen w1 + PendingLen w1 + CurLen w1 + (e.val - top.start.val) ≤ w1.text.val.length
          rw [ht, e1, e2]
          omega
        · intro r hr'
          obtain ⟨sdr, hrtext, hrtodo, hrpend, hrlinks, hrroot, hdot, hdd, hother⟩ := hr'
          have nd : r.1 ≠ Step.Done := by
            by_cases h1 : Piece (TextOf w1) top.start e = [] ∨ Piece (TextOf w1) top.start e = [46]
            · rw [(hdot h1).1]; intro h; cases h
            · by_cases h2 : Piece (TextOf w1) top.start e = [46, 46]
              · rw [(hdd h2).1]; intro h; cases h
              · have h3 := hother (fun h => h1 (Or.inl h)) (fun h => h1 (Or.inr h)) h2
                rcases h3 with ⟨_, h4, _⟩ | ⟨p, _, h4, _⟩ <;> rw [h4] <;> intro h <;> cases h
          have pl2 : PendingLen r.2 = PendingLen w1 := by unfold PendingLen; rw [hrtodo, hrpend]
          refine ⟨sdr, ?_, ?_, ?_, fun h => absurd h nd, fun _ => ?_, fun _ => ?_⟩
          · rw [hrroot, hr]
          · rw [hrlinks, hlk]
          · rw [hrtext, ht]
          · rw [pl2, hrpend, hp]; omega
          · refine ⟨top, by omega, htop', Or.inr ⟨nonempty, e, nx, w1, e_after, e_before, no_slash, ?_,
              hnx, ht, hn, hd, hc, hlk, hr, hp, hw1todo, ⟨sdr, hrtext, hrtodo, hrpend, hrlinks, hrroot, hdot, hdd, hother⟩⟩⟩
            intro h; simpa [TextOf] using e_found h
      split
      · rename_i lt
        have lt' : e.val < top.end.val := by simpa [UScalar.lt_equiv] using lt
        step as ⟨ nx, hnx ⟩
        exact common nx (by rw [if_pos lt']; exact hnx)
      · rename_i ge
        have ge' : ¬ e.val < top.end.val := by simpa [UScalar.lt_equiv] using ge
        simp only [Std.bind_ok]
        exact common e (by rw [if_neg ge'])

/-- `append` adds all the bytes of the source. -/
theorem append_spec (text : alloc.vec.Vec Std.U8) (src : Slice Std.U8)
    (room : text.val.length + src.length ≤ Std.Usize.max) :
    append text src ⦃ r => Bytes r.val = Bytes text.val ++ Bytes src.val ⦄ := by
  unfold append
  have hn : (Slice.len src).val = src.length := by simp [Slice.len, Slice.length]
  refine Std.WP.spec_mono (append_span_spec text src { start := 0#usize, «end» := Slice.len src }
    (by simp) (by simp [hn]) (by simp [hn] <;> omega)) ?_
  intro r hr
  rw [hr]
  have : Piece (Bytes src.val) 0 (Slice.len src).val = Bytes src.val := by
    have : (Slice.len src).val = (Bytes src.val).length := by simp [hn]
    rw [this]; exact piece_whole _
  simpa using congrArg (Bytes text.val ++ ·) this

/-- The walk `new` makes. -/
def fresh (text : alloc.vec.Vec Std.U8) (todo : alloc.vec.Vec Span) (root : Std.Usize) : Walk :=
  Walk.mk text todo 1#usize (alloc.vec.Vec.new velarx_imgpath_core.Part) 0#usize 0#usize none root

theorem new_aux (text : alloc.vec.Vec Std.U8) (root : Std.Usize) (todo : alloc.vec.Vec Span)
    (hv : todo.val = [{ start := 0#usize, «end» := text.len }])
    (small : text.val.length ≤ Std.Usize.max / 128) :
    Sound (fresh text todo root) := by
  have tl : text.len.val = text.val.length := rfl
  have h1 : (1#usize).val = 1 := by scalar_tac
  have h0 : (0#usize).val = 0 := by scalar_tac
  have pl : PendingLen (fresh text todo root) = text.val.length := by
    unfold PendingLen
    simp [fresh, hv, h1, tl]
  have nl : NamesLen (fresh text todo root) = 0 := by
    unfold NamesLen; simp [fresh, h0]
  refine ⟨⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩, ?_⟩
  · show (1#usize).val ≤ todo.val.length; rw [hv, h1]; simp
  · intro s hs
    have hs' : s ∈ todo.val.take (1#usize).val := hs
    rw [hv, h1] at hs'
    simp at hs'
    rw [hs']
    exact ⟨by simp [h0], by simp [tl, fresh]⟩
  · show (0#usize).val ≤ _; omega
  · intro p hp
    have hp' : p ∈ (alloc.vec.Vec.new velarx_imgpath_core.Part).val.take (0#usize).val := hp
    rw [h0] at hp'; simp at hp'
  · intro s hs; cases hs
  · show (0#usize).val ≤ 40; omega
  · show todo.val.length ≤ (0#usize).val + 1; rw [hv, h0]; simp
  · show (alloc.vec.Vec.new velarx_imgpath_core.Part).val.length ≤ text.val.length
    simp [alloc.vec.Vec.new]
  · show text.val.length ≤ ((0#usize).val + 1) * (Std.Usize.max / 128)
    rw [h0]; omega
  · rw [pl, nl]; simp [CurLen, fresh]

theorem new_spec (path : Slice Std.U8) (root : Std.Usize) (small : path.length ≤ Std.Usize.max / 128) :
    Walk.new path root ⦃ w =>
      Sound w ∧ w.links.val = 0 ∧ w.pending.val = 1 ∧ w.depth.val = 0 ∧ w.cur = none ∧ w.root = root ∧
      TextOf w = Bytes path.val ∧ w.todo.val.length = 1 ∧
      w.todo.val[0]? = some { start := 0#usize, «end» := Slice.len path } ⦄ := by
  unfold Walk.new
  have u := usize_room
  refine Std.WP.spec_bind (append_spec (alloc.vec.Vec.new Std.U8) path (by simp [alloc.vec.Vec.new] <;> omega)) ?_
  intro text ht
  simp only [lift, Std.bind_ok]
  refine (Std.WP.spec_ok _).mpr ?_
  have hlen : text.val.length = path.length := by
    have := congrArg List.length ht
    simpa [alloc.vec.Vec.new, Slice.length] using this
  have tlen : text.len = Slice.len path := by
    apply UScalar.eq_of_val_eq
    simp [alloc.vec.Vec.len, Slice.len, Slice.length, hlen]
  have hv : (alloc.slice.Slice.into_vec (Array.make 1#usize [(⟨0#usize, text.len⟩ : Span)] (by simp)).to_slice).val =
      [(⟨0#usize, text.len⟩ : Span)] := rfl
  refine ⟨new_aux text root _ hv (by omega), rfl, rfl, rfl, rfl, rfl, ?_, ?_, ?_⟩
  · simpa [TextOf, Bytes, alloc.vec.Vec.new] using ht
  · show (alloc.slice.Slice.into_vec _).val.length = 1
    rw [hv]; rfl
  · show (alloc.slice.Slice.into_vec _).val[0]? = _
    rw [hv, tlen]; rfl

/-- An answer puts the component asked about after the components so far. -/
theorem answer_spec (w : Walk) (node : Option Std.Usize) (sd : Sound w) :
    Walk.answer w node ⦃ w' => Sound w' ∧ w'.text = w.text ∧ w'.todo = w.todo ∧
      w'.pending = w.pending ∧ w'.links = w.links ∧ w'.root = w.root ∧
      (w.cur = none → w' = w) ∧
      (∀ c, w.cur = some c → w'.cur = none ∧ w'.depth.val = w.depth.val + 1 ∧
        w'.names.val.take w'.depth.val = w.names.val.take w.depth.val ++ [velarx_imgpath_core.Part.mk c node]) ⦄ := by
  unfold Walk.answer
  split
  · rename_i hc
    refine (Std.WP.spec_ok _).mpr ⟨sd, rfl, rfl, rfl, rfl, rfl, fun _ => rfl, fun c h => ?_⟩
    rw [hc] at h; cases h
  · rename_i c hc
    have comp := sd.cur_ok c hc
    have cl : CurLen w = c.end.val - c.start.val := by simp [CurLen, hc]
    refine Std.WP.spec_mono (push_spec { w with cur := none } (velarx_imgpath_core.Part.mk c node) sd.depth_le
      (names_len_room w sd.toShape)) ?_
    intro w1 ⟨ht, htodo, hpend, hlinks, hcur, hroot, hdepth, hnames, dlt, nlen, same⟩
    dsimp only at ht htodo hpend hlinks hcur hroot hdepth hnames dlt nlen same
    have tx : TextOf w1 = TextOf w := by simp [TextOf, ht]
    have nl : NamesLen w1 = NamesLen w + (c.end.val - c.start.val) := by
      unfold NamesLen
      rw [hnames]; simp
    have pl : PendingLen w1 = PendingLen w := by unfold PendingLen; rw [htodo, hpend]
    have cl1 : CurLen w1 = 0 := by unfold CurLen; rw [hcur]
    have dnl := depth_le_names_len w sd.toShape
    have sound : Sound w1 := by
      refine ⟨⟨?_, ?_, by omega, ?_, ?_, ?_, ?_, ?_, ?_⟩, ?_⟩
      · rw [hpend, htodo]; exact sd.pending_le
      · rw [hpend, htodo, ht]; exact sd.todo_ok
      · intro x hx
        rw [hnames] at hx
        rw [tx]
        rcases List.mem_append.mp hx with h | h
        · exact sd.names_ok x h
        · rw [List.mem_singleton.mp h]; exact comp
      · intro x hx
        rw [hcur] at hx; cases hx
      · rw [hlinks]; exact sd.links_le
      · rw [htodo, hlinks]; exact sd.todo_len
      · by_cases h : w.depth.val < w.names.val.length
        · rw [same h, ht]; exact sd.names_len
        · have : w.depth.val = w.names.val.length := by have := sd.depth_le; omega
          rw [ht]
          have := sd.names_len
          have u := sd.used
          rw [cl] at u
          have := comp.1
          omega
      · rw [ht, hlinks]; exact sd.text_len
      · have u := sd.used
        rw [cl] at u
        rw [nl, pl, cl1, ht]; omega
    refine ⟨sound, ht, htodo, hpend, hlinks, hroot, fun h => (by rw [hc] at h; cases h), fun c' hc' => ?_⟩
    have : c' = c := by rw [hc] at hc'; exact (Option.some.inj hc').symm
    subst this
    exact ⟨hcur, hdepth, hnames⟩

theorem piece_of_extension (a b : List Nat) (k i : Nat) (inside : i ≤ a.length) :
    Piece (a ++ b) k i = Piece a k i := by
  by_cases lt : k < i
  · simp only [Piece]
    rw [List.drop_append_of_le_length (by omega), List.take_append_of_le_length (by simp; omega)]
  · have : i - k = 0 := by omega
    simp [Piece, this]

/-- The end of `link`: the target is appended and read next. -/
theorem link_tail (w : Walk) (target : Slice Std.U8) (sd : Sound w) (c : Span) (hc : w.cur = some c)
    (small : target.length ≤ Std.Usize.max / 128) (lt : w.links.val < 40) (i i1 : Std.Usize)
    (hi : i.val = w.links.val + 1) (hi1 : i1 = w.depth ∨ i1.val = 0) :
    (do
      let v ← append w.text target
      let v1 ←
        if w.pending < alloc.vec.Vec.len w.todo
        then
          do
          let (_, index_mut_back) ← w.todo.index_mut_usize w.pending
          ok (index_mut_back { start := alloc.vec.Vec.len w.text, «end» := alloc.vec.Vec.len v })
        else alloc.vec.Vec.push w.todo ({ start := alloc.vec.Vec.len w.text, «end» := alloc.vec.Vec.len v } : Span)
      let i4 ← w.pending + 1#usize
      ok (true, { w with text := v, todo := v1, pending := i4, depth := i1, links := i, cur := none }) :
        Result (Bool × Walk)) ⦃ r =>
      r.1 = true ∧ Sound r.2 ∧ r.2.root = w.root ∧ r.2.links.val = w.links.val + 1 ∧ r.2.cur = none ∧
      r.2.names = w.names ∧
      r.2.depth = i1 ∧ Bytes r.2.text.val = Bytes w.text.val ++ Bytes target.val ∧
      r.2.pending.val = w.pending.val + 1 ∧
      ∃ sp : Span, r.2.todo.val.take r.2.pending.val = w.todo.val.take w.pending.val ++ [sp] ∧
          sp.start.val = w.text.val.length ∧ sp.end.val = w.text.val.length + target.length ⦄ := by
  have M := usize_room
  have big : Std.Usize.max ≥ 4294967295 := by scalar_tac
  have M2 : 42 * (Std.Usize.max / 128) < Std.Usize.max := by omega
  have tr := text_room w sd.toShape
  have tl : target.length = target.val.length := rfl
  have hlinks := sd.links_le
  refine Std.WP.spec_bind (append_spec w.text target (by omega)) ?_
  intro v hv
  have vlen : v.val.length = w.text.val.length + target.val.length := by
    have := congrArg List.length hv; simpa [Bytes] using this
  have lenv : (alloc.vec.Vec.len v).val = w.text.val.length + target.val.length := by
    simp [alloc.vec.Vec.len, vlen]
  have lent : (alloc.vec.Vec.len w.text).val = w.text.val.length := by simp [alloc.vec.Vec.len]
  have plt := sd.pending_le
  have todo_room : w.todo.val.length < Std.Usize.max := by have := sd.todo_len; omega
  refine Std.WP.spec_bind (put_item' w.todo w.pending
    ({ start := alloc.vec.Vec.len w.text, «end» := alloc.vec.Vec.len v } : Span) plt todo_room) ?_
  intro v1 ⟨tk, dlt, len1, same⟩
  step as ⟨ i4, hi4 ⟩
  have tx : ∀ k j, j ≤ w.text.val.length → Piece (Bytes v.val) k j = Piece (Bytes w.text.val) k j := by
    intro k j hj
    rw [hv]; exact piece_of_extension _ _ _ _ (by simpa using hj)
  have i1d : i1.val ≤ w.depth.val := by
    rcases hi1 with h | h <;> [rw [h]; omega]
  have nl : NamesLen { w with text := v, todo := v1, pending := i4, depth := i1, links := i, cur := none } ≤
      NamesLen w := by
    show ((w.names.val.take i1.val).map (fun p => p.name.end.val - p.name.start.val)).sum ≤ NamesLen w
    exact names_len_take_le w i1.val i1d
  have pl : PendingLen { w with text := v, todo := v1, pending := i4, depth := i1, links := i, cur := none } =
      PendingLen w + target.val.length := by
    unfold PendingLen
    show ((v1.val.take i4.val).map _).sum = _
    rw [hi4, tk]
    simp [lenv, lent]
  have sound : Sound { w with text := v, todo := v1, pending := i4, depth := i1, links := i, cur := none } := by
    refine ⟨⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩, ?_⟩
    · show i4.val ≤ v1.val.length; omega
    · intro x hx
      have hx' : x ∈ v1.val.take i4.val := hx
      rw [hi4, tk] at hx'
      show SpanOk v.val.length x
      rcases List.mem_append.mp hx' with h | h
      · have := sd.todo_ok x h; unfold SpanOk at this ⊢; omega
      · rw [List.mem_singleton.mp h]; unfold SpanOk; simp [lenv, lent]; omega
    · show i1.val ≤ w.names.val.length; have := sd.depth_le; omega
    · intro x hx
      have hx' : x ∈ w.names.val.take i1.val := hx
      have hmem : x ∈ w.names.val.take w.depth.val := by
        rcases hi1 with h | h
        · rw [← h]; exact hx'
        · rw [h] at hx'; simp at hx'
      obtain ⟨a1, a2, a3⟩ := sd.names_ok x hmem
      have a2' : x.name.end.val ≤ w.text.val.length := by simpa [TextOf] using a2
      refine ⟨a1, ?_, ?_⟩
      · show x.name.end.val ≤ (Bytes v.val).length; rw [bytes_length]; omega
      · show IsComponent (Piece (Bytes v.val) x.name.start x.name.end)
        rw [tx _ _ a2']
        exact a3
    · intro x hx; cases hx
    · show i.val ≤ 40; omega
    · show v1.val.length ≤ i.val + 1; have := sd.todo_len; omega
    · show w.names.val.length ≤ v.val.length; have := sd.names_len; omega
    · show v.val.length ≤ (i.val + 1) * (Std.Usize.max / 128)
      have e : (i.val + 1) * (Std.Usize.max / 128) = (w.links.val + 1) * (Std.Usize.max / 128) + Std.Usize.max / 128 := by
        rw [hi]; ring
      have := sd.text_len
      omega
    · have u := sd.used
      have c0 : CurLen { w with text := v, todo := v1, pending := i4, depth := i1, links := i, cur := none } = 0 := by
        simp [CurLen]
      rw [c0, pl]
      show NamesLen _ + _ + 0 ≤ v.val.length
      omega
  refine ⟨sound, hi, ?_, ?_, ?_⟩
  · simpa [Bytes] using hv
  · exact hi4
  · refine ⟨{ start := alloc.vec.Vec.len w.text, «end» := alloc.vec.Vec.len v }, ?_, lent, ?_⟩
    · show v1.val.take i4.val = _; rw [hi4]; exact tk
    · simp [lenv]

/-- What `link` does. -/
theorem link_spec (w : Walk) (target : Slice Std.U8) (sd : Sound w)
    (small : target.length ≤ Std.Usize.max / 128) :
    Walk.link w target ⦃ r =>
      Sound r.2 ∧ r.2.root = w.root ∧
      (r.1 = false → r.2 = w ∧ (w.cur = none ∨ w.links.val = 40)) ∧
      (w.cur ≠ none → w.links.val < 40 → r.1 = true) ∧
      (r.1 = true → ∃ c, w.cur = some c ∧ w.links.val < 40 ∧ r.2.links.val = w.links.val + 1 ∧
        r.2.cur = none ∧ r.2.names = w.names ∧
        (target.val.head? = some 47#u8 → r.2.depth.val = 0) ∧
        (target.val.head? ≠ some 47#u8 → r.2.depth = w.depth) ∧
        Bytes r.2.text.val = Bytes w.text.val ++ Bytes target.val ∧
        r.2.pending.val = w.pending.val + 1 ∧
        ∃ sp : Span, r.2.todo.val.take r.2.pending.val = w.todo.val.take w.pending.val ++ [sp] ∧
          sp.start.val = w.text.val.length ∧ sp.end.val = w.text.val.length + target.length) ⦄ := by
  have hl : target.length = target.val.length := rfl
  unfold Walk.link
  have M := usize_room
  have tr := text_room w sd.toShape
  dsimp only
  by_cases hn : w.cur = none
  · have : core.option.Option.is_none w.cur = true := by simp [core.option.Option.is_none, hn]
    rw [if_pos this]
    refine (Std.WP.spec_ok _).mpr ⟨sd, rfl, fun _ => ⟨rfl, Or.inl hn⟩, fun h => absurd hn h, fun h => by cases h⟩
  · have : ¬ core.option.Option.is_none w.cur = true := by
      simpa [core.option.Option.is_none] using hn
    rw [if_neg this]
    obtain ⟨c, hcur⟩ := Option.ne_none_iff_exists'.mp hn
    have hs : w.cur ≠ none := hn
    split
    · rename_i full
      have f : w.links.val = 40 := by
        have : w.links.val ≥ 40 := by simpa [UScalar.le_equiv, MAX_LINKS] using full
        have := sd.links_le; omega
      refine (Std.WP.spec_ok _).mpr ⟨sd, rfl, fun _ => ⟨rfl, Or.inr f⟩, fun _ h => by omega,
        fun h => by cases h⟩
    · rename_i room
      have lt : w.links.val < 40 := by
        have : ¬ w.links.val ≥ 40 := by simpa [UScalar.le_equiv, MAX_LINKS] using room
        omega
      step as ⟨ i, hi ⟩
      step as ⟨ b1, hb1 ⟩
      have fin : ∀ i1 : Std.Usize, (i1 = w.depth ∨ i1.val = 0) → (target.val.head? = some 47#u8 → i1.val = 0) →
          (target.val.head? ≠ some 47#u8 → i1 = w.depth) →
          (do
            let v ← append w.text target
            let v1 ←
              if w.pending < w.todo.len then do
                  let (_, index_mut_back) ← w.todo.index_mut_usize w.pending
                  ok (index_mut_back { start := w.text.len, «end» := v.len })
                else w.todo.push { start := w.text.len, «end» := v.len }
            let i4 ← w.pending + 1#usize
            ok (true, ({ text := v, todo := v1, pending := i4, names := w.names, depth := i1, links := i,
                         cur := none, root := w.root } : Walk)) : Result (Bool × Walk)) ⦃ r =>
            Sound r.2 ∧ r.2.root = w.root ∧
            (r.1 = false → r.2 = w ∧ (w.cur = none ∨ w.links.val = 40)) ∧
            (w.cur ≠ none → w.links.val < 40 → r.1 = true) ∧
            (r.1 = true → ∃ c, w.cur = some c ∧ w.links.val < 40 ∧ r.2.links.val = w.links.val + 1 ∧
              r.2.cur = none ∧ r.2.names = w.names ∧
              (target.val.head? = some 47#u8 → r.2.depth.val = 0) ∧
              (target.val.head? ≠ some 47#u8 → r.2.depth = w.depth) ∧
              Bytes r.2.text.val = Bytes w.text.val ++ Bytes target.val ∧
              r.2.pending.val = w.pending.val + 1 ∧
              ∃ sp : Span, r.2.todo.val.take r.2.pending.val = w.todo.val.take w.pending.val ++ [sp] ∧
                sp.start.val = w.text.val.length ∧ sp.end.val = w.text.val.length + target.length) ⦄ := by
        intro i1 h1 h2 h3
        refine Std.WP.spec_mono (link_tail w target sd c hcur small lt i i1 hi h1) ?_
        intro r ⟨rt, sdr, hroot, hlk, hc, hnames, hdepth, htext, hpend, sp, hsp⟩
        refine ⟨sdr, hroot, fun h => (by rw [rt] at h; cases h), fun _ _ => rt, fun _ => ⟨c, hcur, lt, hlk, hc,
          hnames, fun h => ?_, fun h => ?_, htext, hpend, sp, hsp⟩⟩
        · rw [hdepth]; exact h2 h
        · rw [hdepth]; exact h3 h
      have hb : (b1 = true) ↔ target.length = 0 := by rw [← hb1]
      split
      · rename_i emp
        have t0 : target.length = 0 := hb.mp emp
        have hn0 : target.val = [] := by
          have : target.val.length = 0 := by rw [← hl]; exact t0
          exact List.length_eq_zero_iff.mp this
        simp only [Std.bind_ok]
        exact fin w.depth (Or.inl rfl) (by simp [hn0]) (fun _ => rfl)
      · rename_i nonemp
        have tn : target.length ≠ 0 := fun h => nonemp (hb.mpr h)
        have tpos : 0 < target.val.length := by rw [← hl]; omega
        step as ⟨ i2, hi2 ⟩
        have hd : target.val.head? = some i2 := by
          rw [List.head?_eq_getElem?, List.getElem?_eq_getElem tpos]; simp [hi2]
        split
        · rename_i is47
          have : i2 = 47#u8 := is47
          simp only [Std.bind_ok]
          exact fin 0#usize (Or.inr (by simp)) (fun _ => by simp) (fun h => absurd (by rw [hd, this]) h)
        · rename_i not47
          simp only [Std.bind_ok]
          exact fin w.depth (Or.inl rfl) (fun h => absurd (by rw [hd] at h; simpa using Option.some.inj h |>.symm ▸ rfl) not47)
            (fun _ => rfl)

theorem joined_append (a b : List (List Nat)) : Joined (a ++ b) = Joined a ++ Joined b := by
  simp [Joined]

theorem joined_cons (c : List Nat) (rest : List (List Nat)) : Joined (c :: rest) = 47 :: c ++ Joined rest := by
  simp [Joined]

theorem joined_length (cs : List (List Nat)) : (Joined cs).length = (cs.map (fun c => c.length + 1)).sum := by
  induction cs with
  | nil => simp [Joined]
  | cons c rest ih => simp [Joined] at ih ⊢; omega

theorem components_length (w : Walk) (sd : Sound w) : (Joined (Components w)).length ≤ 2 * w.text.val.length := by
  have : (Joined (Components w)).length = w.depth.val + NamesLen w := by
    rw [joined_length]
    unfold Components NamesLen
    have hd := sd.depth_le
    have lens : ∀ p ∈ w.names.val.take w.depth.val,
        (Piece (TextOf w) p.name.start p.name.end).length = p.name.end.val - p.name.start.val := by
      intro p hp
      obtain ⟨a1, a2, a3⟩ := sd.names_ok p hp
      exact piece_length _ _ _ (by omega) a2
    rw [List.map_map]
    have : (List.map ((fun c : List Nat => c.length + 1) ∘ fun p : velarx_imgpath_core.Part =>
        Piece (TextOf w) p.name.start p.name.end) (w.names.val.take w.depth.val)) =
        (w.names.val.take w.depth.val).map (fun p => (p.name.end.val - p.name.start.val) + 1) := by
      apply List.map_congr_left
      intro p hp
      simp [lens p hp]
    rw [this]
    have h2 : ((w.names.val.take w.depth.val).map (fun p => (p.name.end.val - p.name.start.val) + 1)).sum =
        ((w.names.val.take w.depth.val).map (fun p => p.name.end.val - p.name.start.val)).sum +
        (w.names.val.take w.depth.val).length := by
      induction (w.names.val.take w.depth.val) with
      | nil => simp
      | cons x xs ih => simp; omega
    rw [h2, List.length_take]
    omega
  have := depth_le_names_len w sd.toShape
  have := sd.used
  omega

/-- **The loop that writes the components**: each is appended after a `/`. -/
theorem resolved_loop_spec (w : Walk) (sd : Sound w) (out : alloc.vec.Vec Std.U8) (d : Std.Usize)
    (le : d.val ≤ w.depth.val)
    (room : out.val.length + (Joined ((Components w).drop d.val)).length ≤ Std.Usize.max) :
    Walk.resolved_loop w.text w.names w.depth out d ⦃ r =>
      Bytes r.val = Bytes out.val ++ Joined ((Components w).drop d.val) ⦄ := by
  unfold Walk.resolved_loop
  have dep := sd.depth_le
  have comps_len : (Components w).length = w.depth.val := by simp [Components]; omega
  apply loop.spec_decr_nat (fun (q : alloc.vec.Vec Std.U8 × Std.Usize) => w.depth.val - q.2.val)
    (fun (q : alloc.vec.Vec Std.U8 × Std.Usize) => d.val ≤ q.2.val ∧ q.2.val ≤ w.depth.val ∧
      Bytes q.1.val = Bytes out.val ++ Joined (((Components w).take q.2.val).drop d.val))
  · rintro ⟨t1, d1⟩ ⟨d_le, d_le_depth, inv⟩
    simp only at d_le d_le_depth inv
    unfold Walk.resolved_loop.body
    dsimp only
    split
    · rename_i below
      have below' : d1.val < w.depth.val := by simpa [UScalar.lt_equiv] using below
      have d1_lt : d1.val < w.names.val.length := by omega
      have part_mem : w.names.val[d1.val] ∈ w.names.val.take w.depth.val := by
        have : (w.names.val.take w.depth.val)[d1.val]'(by simp; omega) = w.names.val[d1.val] := by simp
        rw [← this]; exact List.getElem_mem _
      obtain ⟨p1, p2, p3⟩ := sd.names_ok _ part_mem
      set c1 := Piece (TextOf w) w.names.val[d1.val].name.start w.names.val[d1.val].name.end with hc1
      have comps_d1 : (Components w)[d1.val]? = some c1 := by
        simp [Components, List.getElem?_map, List.getElem?_take, below', List.getElem?_eq_getElem d1_lt, hc1]
      have hlt : d1.val < (Components w).length := by omega
      have hcd : (Components w)[d1.val]'hlt = c1 := by
        have := comps_d1
        rw [List.getElem?_eq_getElem hlt] at this
        exact Option.some.inj this
      have take_d1 : (Components w).take (d1.val + 1) = (Components w).take d1.val ++ [c1] := by
        rw [List.take_succ, comps_d1]; rfl
      have split_drop : (Components w).drop d.val =
          ((Components w).take d1.val).drop d.val ++ (Components w).drop d1.val := by
        conv_lhs => rw [← List.take_append_drop d1.val (Components w)]
        rw [List.drop_append_of_le_length (by simp; omega)]
      have rest_drop : (Components w).drop d1.val = c1 :: (Components w).drop (d1.val + 1) := by
        rw [List.drop_eq_getElem_cons hlt, hcd]
      have c1_len : c1.length = w.names.val[d1.val].name.end.val - w.names.val[d1.val].name.start.val := by
        rw [hc1]; exact piece_length _ _ _ (by omega) (by simpa [TextOf] using p2)
      have len1 : t1.val.length = out.val.length + (Joined (((Components w).take d1.val).drop d.val)).length := by
        have := congrArg List.length inv
        simpa using this
      have room1 : t1.val.length + 1 + c1.length ≤ Std.Usize.max := by
        have : (Joined ((Components w).drop d.val)).length =
            (Joined (((Components w).take d1.val).drop d.val)).length + (1 + c1.length +
              (Joined ((Components w).drop (d1.val + 1))).length) := by
          rw [split_drop, rest_drop, joined_append, joined_cons]; simp; omega
        omega
      have push_room : t1.val.length < Std.Usize.max := by omega
      step as ⟨ t2, ht2 ⟩
      step as ⟨ p, hp ⟩
      have dv : (alloc.vec.Vec.deref w.text).val = w.text.val := by simp [alloc.vec.Vec.deref]
      have dl : (alloc.vec.Vec.deref w.text).length = w.text.val.length := by
        simp [alloc.vec.Vec.deref, Slice.length]
      have pe : p = w.names.val[d1.val] := hp
      refine Std.WP.spec_bind (append_span_spec t2 (alloc.vec.Vec.deref w.text) p.name
        (by rw [pe]; omega) (by rw [pe, dl]; simpa [TextOf] using p2) (by
          rw [pe]; have : t2.val.length = t1.val.length + 1 := by rw [ht2]; simp
          omega)) ?_
      intro t3 ht3
      step as ⟨ d2, hd2 ⟩
      have piece_c1 : Piece (Bytes (alloc.vec.Vec.deref w.text).val) p.name.start p.name.end = c1 := by
        rw [dv, pe]; simp [hc1, TextOf]
      refine ⟨by omega, by omega, ?_, by omega⟩
      rw [ht3, piece_c1, ht2, hd2, take_d1, List.drop_append_of_le_length (by simp; omega), joined_append]
      have e47 : Bytes (t1.val ++ [47#u8]) = Bytes t1.val ++ [47] := by simp [Bytes]
      rw [e47, inv]
      simp [Joined]
    · rename_i not_below
      refine (Std.WP.spec_ok _).mpr ?_
      have : d1.val = w.depth.val := by
        have : ¬ d1.val < w.depth.val := by simpa [UScalar.lt_equiv] using not_below
        omega
      rw [this] at inv
      show Bytes t1.val = Bytes out.val ++ Joined ((Components w).drop d.val)
      rw [inv]
      have : (Components w).take w.depth.val = Components w := List.take_of_length_le (by omega)
      rw [this]
  · exact ⟨le_rfl, le, by simp [Joined]⟩

theorem components_clean (w : Walk) (sd : Sound w) : ∀ c ∈ Components w, IsComponent c := by
  intro c hc
  unfold Components at hc
  obtain ⟨p, hp, rfl⟩ := List.mem_map.mp hc
  exact (sd.names_ok p hp).2.2

/-- The path of a walk: `/` or the components each after a `/`; it is clean. -/
theorem resolved_spec (w : Walk) (sd : Sound w) :
    Walk.resolved w ⦃ out =>
      Bytes out.val = (if Components w = [] then [47] else Joined (Components w)) ∧
      IsCleanPath (Bytes out.val) ⦄ := by
  have big : Std.Usize.max ≥ 4294967295 := by scalar_tac
  have cl := components_length w sd
  have tr := text_room w sd.toShape
  have dep := sd.depth_le
  have comps_len : (Components w).length = w.depth.val := by simp [Components]; omega
  unfold Walk.resolved
  split
  · rename_i zero
    have z : w.depth.val = 0 := by simpa [UScalar.eq_equiv] using zero
    have c0 : Components w = [] := by
      apply List.length_eq_zero_iff.mp; omega
    step as ⟨ out, hout ⟩
    refine Std.WP.spec_mono (resolved_loop_spec w sd out 0#usize (by simp) (by
      rw [hout]; simp [alloc.vec.Vec.new, c0, Joined]; omega)) ?_
    intro r hr
    have : Bytes r.val = [47] := by
      rw [hr, hout, c0]; simp [alloc.vec.Vec.new, Bytes, Joined]
    refine ⟨by rw [this, if_pos c0], ?_⟩
    rw [this]; exact Or.inl rfl
  · rename_i nz
    have z : w.depth.val ≠ 0 := by simpa [UScalar.eq_equiv] using nz
    have cne : Components w ≠ [] := by
      intro h; rw [h] at comps_len; simp at comps_len; omega
    simp only [Std.bind_ok]
    refine Std.WP.spec_mono (resolved_loop_spec w sd (alloc.vec.Vec.new Std.U8) 0#usize (by simp) (by
      simp [alloc.vec.Vec.new]; omega)) ?_
    intro r hr
    have : Bytes r.val = Joined (Components w) := by
      rw [hr]; simp [alloc.vec.Vec.new, Bytes]
    refine ⟨by rw [this, if_neg cne], ?_⟩
    rw [this]
    exact Or.inr ⟨Components w, cne, components_clean w sd, rfl⟩

end ImgpathCore
