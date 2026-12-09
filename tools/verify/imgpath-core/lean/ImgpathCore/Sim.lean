-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: that each turn of the walk is a step of the reference of Spec.lean: the
-- components so far (`Entries`) and the components still to read (`Rest`) of the walk are the
-- components so far and still to read of the reference.
-- Why it is needed: `TheWalkIsTheReference`: a walk that is sound and clean is not yet a walk that
-- resolves the links as a file system does.
-- Read before this file: Spec.lean, Walk.lean, Ends.lean.
import ImgpathCore.Ends
import ImgpathCore.Cuts
open Aeneas Aeneas.Std Result velarx_imgpath_core
set_option linter.deprecated false
set_option linter.unusedSimpArgs false
namespace ImgpathCore

theorem cuts_exist' (l : List Nat) : ∃ cs, CutsAt l cs := cuts_at_exists l.length l le_rfl

theorem cuts_from_at : ∀ (l acc : List Nat), 47 ∉ acc → CutsAt (acc.reverse ++ l) (CutsFrom l acc)
  | [], acc, h => by simpa [CutsFrom] using CutsAt.last (by simpa using h)
  | x :: xs, acc, h => by
    unfold CutsFrom
    by_cases hx : x = 47
    · simp only [hx, if_true]
      have := cuts_from_at xs [] (by simp)
      simp only [List.reverse_nil, List.nil_append] at this
      have e := CutsAt.next (c := acc.reverse) (by simpa using h) this
      simpa [hx] using e
    · simp only [hx, if_false]
      have := cuts_from_at xs (x :: acc) (by simp [hx, h])
      simpa using this

theorem comps_of_cuts {l : List Nat} {cs : List (List Nat)} (h : CutsAt l cs) :
    Comps l = cs.filter (fun c => decide (c ≠ [])) := by
  have := cuts_from_at l [] (by simp)
  simp only [List.reverse_nil, List.nil_append] at this
  unfold Comps
  rw [cuts_at_unique this h]

theorem comps_cut (c r : List Nat) (no : 47 ∉ c) :
    Comps (c ++ 47 :: r) = (if c = [] then [] else [c]) ++ Comps r := by
  obtain ⟨cs, hcs⟩ := cuts_exist' r
  rw [comps_of_cuts (CutsAt.next no hcs), comps_of_cuts hcs]
  by_cases h : c = [] <;> simp [h, List.filter_cons]

theorem comps_last (c : List Nat) (no : 47 ∉ c) : Comps c = if c = [] then [] else [c] := by
  rw [comps_of_cuts (CutsAt.last no)]
  by_cases h : c = [] <;> simp [h]

theorem comps_nil : Comps [] = [] := by
  have := comps_last [] (by simp)
  simpa using this

theorem piece_split (text : List Nat) (a e b : Nat) (h1 : a ≤ e) (h2 : e < b)
    (at_e : text[e]? = some 47) :
    Piece text a b = Piece text a e ++ 47 :: Piece text (e + 1) b := by
  rw [piece_append text a e b h1 h2.le, piece_cons text e b 47 h2 at_e]

/-- The last range pending, and what is read of it, before the others. -/
theorem rest_top (w : Walk) (top : Span) (h1 : 1 ≤ w.pending.val) (hle : w.pending.val ≤ w.todo.val.length)
    (htop : w.todo.val[w.pending.val - 1]? = some top) :
    Rest w = Comps (Piece (TextOf w) top.start top.end) ++
      ((w.todo.val.take (w.pending.val - 1)).reverse.flatMap
        (fun s => Comps (Piece (TextOf w) s.start s.end))) := by
  unfold Rest
  rw [take_pending w.todo.val w.pending.val h1 hle top htop]
  simp

theorem take_set_same {α : Type} (l : List α) (i : Nat) (x : α) :
    (l.set i x).take i = l.take i := by
  rw [List.take_set]
  apply List.set_eq_of_length_le
  simp

/-- What is read of the last range: its first component, then what is left. -/
theorem cut_step (text : List Nat) (a e b nx : Nat) (h0 : a < b) (h1 : a ≤ e) (h2 : e ≤ b)
    (no : 47 ∉ Piece text a e) (fnd : e < b → text[e]? = some 47)
    (hnx : nx = if e < b then e + 1 else e) :
    Comps (Piece text a b) = (if Piece text a e = [] then [] else [Piece text a e]) ++
      Comps (Piece text nx b) := by
  by_cases lt : e < b
  · rw [if_pos lt] at hnx
    subst hnx
    rw [piece_split text a e b h1 lt (fnd lt), comps_cut _ _ no]
  · have eb : e = b := by omega
    rw [if_neg lt] at hnx
    subst hnx; subst eb
    rw [comps_last _ no]
    simp [Piece, comps_nil]

theorem entries_parent (w : Walk) (dep : w.depth.val ≤ w.names.val.length) :
    ParentOf w = ParentNode w.root (Entries w) := by
  unfold ParentOf ParentNode Entries
  by_cases z : w.depth.val = 0
  · simp [z]
  · have lt : w.depth.val - 1 < w.names.val.length := by omega
    have e : w.names.val.take w.depth.val =
        w.names.val.take (w.depth.val - 1) ++ [w.names.val[w.depth.val - 1]] := by
      have : w.depth.val = (w.depth.val - 1) + 1 := by omega
      conv_lhs => rw [this, List.take_succ, List.getElem?_eq_getElem lt]
      rfl
    rw [e, List.map_append]
    simp only [List.map_cons, List.map_nil, List.getLast?_concat]
    simp [z, List.getElem?_eq_getElem lt]

/-- What a step that does not end the walk reads, and does. -/
theorem step_out (w w' : Walk) (s : Step) (sd : Sound w) (h : w.step = ok (s, w'))
    (nd : s ≠ Step.Done) :
    ∃ comp : List Nat,
      Rest w = (if comp = [] then [] else [comp]) ++ Rest w' ∧ TextOf w' = TextOf w ∧
      w'.links = w.links ∧ w'.root = w.root ∧ 47 ∉ comp ∧
      ((comp = [] ∨ comp = [46]) →
        s = Step.Again ∧ w'.names = w.names ∧ w'.depth = w.depth ∧ w'.cur = w.cur) ∧
      (comp = [46, 46] → s = Step.Again ∧ w'.names = w.names ∧ w'.depth.val = w.depth.val - 1 ∧
        w'.cur = w.cur) ∧
      (IsComponent comp → ∃ part : Span, Piece (TextOf w) part.start part.end = comp ∧
        ((ParentOf w = none ∧ s = Step.Again ∧ w'.depth.val = w.depth.val + 1 ∧
          w'.names.val.take w'.depth.val =
            w.names.val.take w.depth.val ++ [velarx_imgpath_core.Part.mk part none] ∧
          w'.cur = w.cur) ∨
         (∃ p, ParentOf w = some p ∧ s = Step.Look p part ∧ w'.names = w.names ∧
          w'.depth = w.depth ∧ w'.cur = some part))) := by
  have hs := step_spec w sd
  rw [h] at hs
  obtain ⟨sdr, hroot, hlinks, htext, hdone, hmeas, hex⟩ := (Std.WP.spec_ok _).mp hs
  dsimp only at sdr hroot hlinks htext hex
  obtain ⟨top, h1, htop, disj⟩ := hex nd
  have hle := sd.pending_le
  have rt := rest_top w top h1 hle htop
  have tx : TextOf w' = TextOf w := by simp [TextOf, htext]
  rcases disj with ⟨e0, hs', hpend, htodo, hn, hd, hc⟩ | ⟨nonempty, e, nx, w1, a1, a2, a3, a4, a5, ht, hn, hd, hc, hlk, hr, hp, hto, rr⟩
  · -- the range is empty: it is dropped
    have pe : Piece (TextOf w) top.start top.end = [] := by simp [Piece]; omega
    refine ⟨[], ?_, tx, hlinks, hroot, by simp, fun _ => ⟨hs', hn, hd, hc⟩, fun h => by simp at h,
      fun hc' => absurd rfl hc'.1⟩
    have rt' : Rest w' = (w.todo.val.take (w.pending.val - 1)).reverse.flatMap
        (fun s => Comps (Piece (TextOf w) s.start s.end)) := by
      unfold Rest; rw [htodo, hpend, tx]
    rw [rt, pe, comps_nil, rt']; simp
  · obtain ⟨_, rtext, rtodo, rpend, rlinks, rroot, hdot, hdd, hother⟩ := rr
    dsimp only at rtext rtodo rpend rlinks rroot hdot hdd hother
    have tx1 : TextOf w1 = TextOf w := by simp [TextOf, ht]
    rw [tx1] at hdot hdd hother
    have hpar : ParentOf w1 = ParentOf w := by unfold ParentOf; rw [hd, hn, hr]
    refine ⟨Piece (TextOf w) top.start e, ?_, tx, hlinks, hroot, a3, ?_, ?_, ?_⟩
    · -- what is read
      have cs := cut_step (TextOf w) top.start.val e.val top.end.val nx.val nonempty a1 a2 a3 a4 a5
      have e1 : Rest w' = Comps (Piece (TextOf w) nx top.end) ++
          (w.todo.val.take (w.pending.val - 1)).reverse.flatMap
            (fun s => Comps (Piece (TextOf w) s.start s.end)) := by
        have hp1 : w'.pending.val = w.pending.val := by rw [rpend, hp]
        have ht1 : w'.todo.val = w.todo.val.set (w.pending.val - 1) { start := nx, «end» := top.end } := by
          rw [rtodo, hto]
        have hlt : w.pending.val - 1 < w.todo.val.length := by omega
        have hget : w'.todo.val[w'.pending.val - 1]? = some { start := nx, «end» := top.end } := by
          rw [hp1, ht1, List.getElem?_set_self hlt]
        have := rest_top w' _ (by omega) (by rw [ht1]; simp; omega) hget
        rw [this, tx, hp1, ht1, take_set_same]
      rw [rt, cs, e1]; simp
    · rintro (h | h)
      · have := hdot (Or.inl h); exact ⟨this.1, by rw [this.2.1, hn], by rw [this.2.2.1, hd], by rw [this.2.2.2, hc]⟩
      · have := hdot (Or.inr h); exact ⟨this.1, by rw [this.2.1, hn], by rw [this.2.2.1, hd], by rw [this.2.2.2, hc]⟩
    · intro h
      have := hdd h
      exact ⟨this.1, by rw [this.2.1, hn], by rw [this.2.2.1, hd], by rw [this.2.2.2, hc]⟩
    · intro hcomp
      obtain ⟨c1, c2, c3, c4⟩ := hcomp
      refine ⟨{ start := top.start, «end» := e }, rfl, ?_⟩
      rcases hother c1 c3 c4 with ⟨p1, p2, p3, p4, p5⟩ | ⟨p, p1, p2, p3, p4, p5⟩
      · left
        exact ⟨by rw [← hpar]; exact p1, p2, by rw [p3, hd], by rw [p4, hd, hn], by rw [p5, hc]⟩
      · right
        exact ⟨p, by rw [← hpar]; exact p1, p2, by rw [p3, hn], by rw [p4, hd], p5⟩

theorem entries_push {w w' : Walk} (htx : TextOf w' = TextOf w) (x : velarx_imgpath_core.Part)
    (h : w'.names.val.take w'.depth.val = w.names.val.take w.depth.val ++ [x]) :
    Entries w' = Entries w ++ [(Piece (TextOf w) x.name.start x.name.end, x.node)] := by
  unfold Entries
  rw [h, htx]; simp

theorem entries_same {w w' : Walk} (htx : TextOf w' = TextOf w) (hn : w'.names = w.names)
    (hd : w'.depth = w.depth) : Entries w' = Entries w := by
  unfold Entries; rw [htx, hn, hd]

theorem entries_up {w w' : Walk} (dep : w.depth.val ≤ w.names.val.length) (htx : TextOf w' = TextOf w)
    (hn : w'.names = w.names) (hd : w'.depth.val = w.depth.val - 1) :
    Entries w' = (Entries w).dropLast := by
  unfold Entries
  rw [htx, hn, hd, take_pred_dropLast _ _ dep, List.map_dropLast]

theorem rest_same {w w' : Walk} (htx : TextOf w' = TextOf w) (ht : w'.todo = w.todo)
    (hp : w'.pending = w.pending) : Rest w' = Rest w := by
  unfold Rest; rw [htx, ht, hp]

theorem head_bytes (t : Slice Std.U8) :
    (Bytes t.val).head? = some 47 ↔ t.val.head? = some 47#u8 := by
  cases h : t.val with
  | nil => simp [Bytes]
  | cons x xs => simp [Bytes, UScalar.eq_equiv]

theorem piece_new (a b : List Nat) : Piece (a ++ b) a.length (a.length + b.length) = b := by
  simp [Piece]

/-- The old ranges read the same in a text that goes on. -/
theorem rest_ext (L : List Span) (a x : List Nat) (ok : ∀ s ∈ L, s.end.val ≤ a.length) :
    L.reverse.flatMap (fun s => Comps (Piece (a ++ x) s.start s.end)) =
      L.reverse.flatMap (fun s => Comps (Piece a s.start s.end)) := by
  apply List.flatMap_congr
  intro s hs
  rw [piece_of_extension a x _ _ (ok s (List.mem_reverse.mp hs))]

/-- A step that looks something up reads a component. -/
theorem look_facts {w w1 : Walk} {p : Std.Usize} {n : Span} (sd : Sound w)
    (hs : w.step = ok (Step.Look p n, w1)) :
    ∃ comp, IsComponent comp ∧ Piece (TextOf w) n.start n.end = comp ∧ ParentOf w = some p ∧
      w1.names = w.names ∧ w1.depth = w.depth ∧ w1.cur = some n ∧ Rest w = comp :: Rest w1 ∧
      TextOf w1 = TextOf w ∧ w1.links = w.links ∧ w1.root = w.root ∧ Sound w1 := by
  obtain ⟨sd1, _⟩ := step_look sd hs
  obtain ⟨comp, hrest, htx, hlk, hroot, h47, hsp, hdd, hcomp⟩ :=
    step_out w w1 (Step.Look p n) sd hs (by intro e; cases e)
  have c0 : comp ≠ [] := fun h => by have := (hsp (Or.inl h)).1; cases this
  have c1 : comp ≠ [46] := fun h => by have := (hsp (Or.inr h)).1; cases this
  have c2 : comp ≠ [46, 46] := fun h => by have := (hdd h).1; cases this
  have ic : IsComponent comp := ⟨c0, h47, c1, c2⟩
  obtain ⟨part, hpart, hcase⟩ := hcomp ic
  rcases hcase with ⟨_, hag, _⟩ | ⟨p', hpar, hlook, hn, hd, hc⟩
  · cases hag
  · have hh := Step.Look.inj hlook
    obtain ⟨rfl, rfl⟩ := hh
    exact ⟨comp, ic, hpart, hpar, hn, hd, hc, by rw [hrest, if_neg c0]; rfl, htx, hlk, hroot, sd1⟩

/-- A turn of the shell is a step of the reference, or nothing. -/
theorem turn_sim (T : Oracle) (root : Std.Usize)
    (small : ∀ p n t, T p n = Ans.link t → Small t.length) {w w' : Walk} {c : Conf}
    (ag : Agrees w c) (hr : w.root = root) (d : Drive T w w') :
    ∃ c', (c' = c ∨ RStep T root c c') ∧ Agrees w' c' ∧ w'.root = root := by
  obtain ⟨st, todo, l⟩ := c
  obtain ⟨hE, hR, hL, hC, sd⟩ := ag
  simp only at hE hR hL
  have dep := sd.depth_le
  have par : ParentNode root st = ParentOf w := by rw [← hE, ← hr, entries_parent w dep]
  cases d with
  | again hs =>
    obtain ⟨sd', hlk', _⟩ := step_again sd hs
    obtain ⟨comp, hrest, htx, hlk, hroot, h47, hsp, hdd, hcomp⟩ :=
      step_out w w' Step.Again sd hs (by intro e; cases e)
    have hroot' : w'.root = root := by rw [hroot, hr]
    by_cases c0 : comp = []
    · obtain ⟨_, hn, hd, hc⟩ := hsp (Or.inl c0)
      subst c0
      refine ⟨⟨st, todo, l⟩, Or.inl rfl, ⟨?_, ?_, ?_, ?_, sd'⟩, hroot'⟩
      · rw [entries_same htx hn hd]; exact hE
      · rw [← hR, hrest]; simp
      · rw [hlk]; exact hL
      · rw [hc]; exact hC
    by_cases c1 : comp = [46]
    · obtain ⟨_, hn, hd, hc⟩ := hsp (Or.inr c1)
      subst c1
      refine ⟨⟨st, Rest w', l⟩, Or.inr ?_, ⟨?_, rfl, ?_, ?_, sd'⟩, hroot'⟩
      · have : todo = [46] :: Rest w' := by rw [← hR, hrest]; simp
        rw [this]; exact RStep.dot
      · rw [entries_same htx hn hd]; exact hE
      · rw [hlk]; exact hL
      · rw [hc]; exact hC
    by_cases c2 : comp = [46, 46]
    · obtain ⟨_, hn, hd, hc⟩ := hdd c2
      subst c2
      refine ⟨⟨st.dropLast, Rest w', l⟩, Or.inr ?_, ⟨?_, rfl, ?_, ?_, sd'⟩, hroot'⟩
      · have : todo = [46, 46] :: Rest w' := by rw [← hR, hrest]; simp
        rw [this]; exact RStep.up
      · rw [entries_up dep htx hn hd, hE]
      · rw [hlk]; exact hL
      · rw [hc]; exact hC
    · have ic : IsComponent comp := ⟨c0, h47, c1, c2⟩
      obtain ⟨part, hpart, hcase⟩ := hcomp ic
      rcases hcase with ⟨pn, _, hd, hnames, hc⟩ | ⟨p, _, hlook, _⟩
      · refine ⟨⟨st ++ [(comp, none)], Rest w', l⟩, Or.inr ?_, ⟨?_, rfl, ?_, ?_, sd'⟩, hroot'⟩
        · have : todo = comp :: Rest w' := by rw [← hR, hrest]; simp [c0]
          rw [this]; exact RStep.lost ic (by rw [par]; exact pn)
        · rw [entries_push htx _ hnames, hE]
          show st ++ [(Piece (TextOf w) part.start part.end, none)] = st ++ [(comp, none)]
          rw [hpart]
        · rw [hlk]; exact hL
        · rw [hc]; exact hC
      · cases hlook
  | missing hs ht ha =>
    rename_i w1 p n
    obtain ⟨comp, ic, hpiece, hpar, hn, hd, hc, hrest, htx, hlk, hroot, sd1⟩ := look_facts sd hs
    have := answer_spec _ none sd1
    unfold Walk.missing at ha
    rw [ha] at this
    obtain ⟨sdw, wt, wtodo, wpend, wlinks, wroot, _, wans⟩ := (Std.WP.spec_ok _).mp this
    obtain ⟨wcur, wdepth, wnames⟩ := wans _ hc
    have tx1 : TextOf w' = TextOf w1 := by simp [TextOf, wt]
    have hT : T p comp = Ans.missing := by rw [← hpiece, ← htx] at *; exact ht
    refine ⟨⟨st ++ [(comp, none)], Rest w', l⟩, Or.inr ?_, ⟨?_, ?_, ?_, wcur, sdw⟩,
      by rw [wroot, hroot, hr]⟩
    · have : todo = comp :: Rest w' := by
        rw [← hR, hrest]; congr 1; exact (rest_same tx1 wtodo wpend).symm
      rw [this]; exact RStep.missing ic (by rw [par, hpar]) hT
    · rw [entries_push tx1 _ wnames, entries_same htx hn hd, hE, htx, hpiece]
    · rfl
    · rw [wlinks, hlk]; exact hL
  | found hs ht ha =>
    rename_i w1 p n k
    obtain ⟨comp, ic, hpiece, hpar, hn, hd, hc, hrest, htx, hlk, hroot, sd1⟩ := look_facts sd hs
    have := answer_spec _ (some k) sd1
    unfold Walk.found at ha
    rw [ha] at this
    obtain ⟨sdw, wt, wtodo, wpend, wlinks, wroot, _, wans⟩ := (Std.WP.spec_ok _).mp this
    obtain ⟨wcur, wdepth, wnames⟩ := wans _ hc
    have tx1 : TextOf w' = TextOf w1 := by simp [TextOf, wt]
    have hT : T p comp = Ans.found k := by rw [← hpiece, ← htx] at *; exact ht
    refine ⟨⟨st ++ [(comp, some k)], Rest w', l⟩, Or.inr ?_, ⟨?_, ?_, ?_, wcur, sdw⟩,
      by rw [wroot, hroot, hr]⟩
    · have : todo = comp :: Rest w' := by
        rw [← hR, hrest]; congr 1; exact (rest_same tx1 wtodo wpend).symm
      rw [this]; exact RStep.found ic (by rw [par, hpar]) hT
    · rw [entries_push tx1 _ wnames, entries_same htx hn hd, hE, htx, hpiece]
    · rfl
    · rw [wlinks, hlk]; exact hL
  | link hs ht ha =>
    rename_i w1 p n t
    obtain ⟨comp, ic, hpiece, hpar, hn, hd, hc, hrest, htx, hlk, hroot, sd1⟩ := look_facts sd hs
    have := link_spec _ t sd1 (small _ _ _ ht)
    rw [ha] at this
    obtain ⟨sdw, wroot, _, _, hx⟩ := (Std.WP.spec_ok _).mp this
    obtain ⟨c0, hcur, lt, hlinks, wcur, wnames, hdep1, hdep2, wtext, wpend, sp, hsp, hsp1, hsp2⟩ :=
      hx rfl
    dsimp only at hsp hsp1 hsp2 wpend wtext wcur wnames hdep1 hdep2 hlinks
    have hT : T p comp = Ans.link t := by rw [← hpiece, ← htx] at *; exact ht
    have tx' : TextOf w' = TextOf w1 ++ Bytes t.val := by simpa [TextOf] using wtext
    have len1 : (TextOf w1).length = w1.text.val.length := by simp [TextOf]
    -- the components so far
    have names_ok1 : ∀ q ∈ w1.names.val.take w1.depth.val, q.name.end.val ≤ (TextOf w1).length :=
      fun q hq => (sd1.names_ok q hq).2.1
    have hent : Entries w' = if (Bytes t.val).head? = some 47 then [] else st := by
      by_cases hh : (Bytes t.val).head? = some 47
      · have z := hdep1 ((head_bytes t).mp hh)
        rw [if_pos hh]
        unfold Entries
        rw [z]; simp
      · have z := hdep2 (fun h => hh ((head_bytes t).mpr h))
        rw [if_neg hh, ← hE, ← entries_same htx hn hd]
        unfold Entries
        rw [wnames, z, tx']
        apply List.map_congr_left
        intro q hq
        rw [piece_of_extension _ _ _ _ (names_ok1 q (by rw [← hn] at *; exact hq))]
    -- the components still to read
    have hrest' : Rest w' = Comps (Bytes t.val) ++ Rest w1 := by
      have hp1 : w'.pending.val = w1.pending.val + 1 := wpend
      unfold Rest
      rw [hsp]
      simp only [List.reverse_append, List.reverse_singleton, List.singleton_append, List.flatMap_cons]
      have pn : Piece (TextOf w') sp.start.val sp.end.val = Bytes t.val := by
        rw [hsp1, hsp2, tx', ← len1, show t.length = (Bytes t.val).length by simp [Bytes, Slice.length]]
        exact piece_new _ _
      have hold : ((w1.todo.val.take w1.pending.val).reverse).flatMap
          (fun s => Comps (Piece (TextOf w') s.start s.end)) =
          ((w1.todo.val.take w1.pending.val).reverse).flatMap
          (fun s => Comps (Piece (TextOf w1) s.start s.end)) := by
        rw [tx']
        exact rest_ext _ _ _ (fun s hs => by rw [len1]; exact (sd1.todo_ok s hs).2)
      rw [pn, hold]
    refine ⟨⟨if (Bytes t.val).head? = some 47 then [] else st, Comps (Bytes t.val) ++ Rest w1, l + 1⟩,
      Or.inr ?_, ⟨hent, hrest', ?_, wcur, sdw⟩, by rw [wroot, hroot, hr]⟩
    · have : todo = comp :: Rest w1 := by rw [← hR, hrest]
      rw [this]
      exact RStep.link ic (by rw [par, hpar]) hT (by rw [← hL, ← hlk]; exact lt)
    · rw [hlinks, hlk, hL]

end ImgpathCore
