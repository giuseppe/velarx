-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the claims of Spec.lean, from the facts of Walk.lean, Ends.lean
-- and Copy.lean.
-- Why it is needed: Theorems.lean ties each claim to its proof.
-- Read before this file: Spec.lean.
import Steps
import ImgpathCore.Ends
import ImgpathCore.Copy
import ImgpathCore.Sim
open Aeneas Aeneas.Std Result velarx_imgpath_core
set_option linter.deprecated false
namespace ImgpathCore

/-- The first `/` of a piece of text is where it is. -/
theorem first_slash_unique (text : List Nat) (a e e' b : Nat) (ha : a ≤ e) (ha' : a ≤ e')
    (hb : e ≤ b) (hb' : e' ≤ b) (n1 : 47 ∉ Piece text a e) (n2 : 47 ∉ Piece text a e')
    (f1 : e < b → text[e]? = some 47) (f2 : e' < b → text[e']? = some 47) : e = e' := by
  by_contra hne
  rcases Nat.lt_or_gt_of_ne hne with lt | gt
  · -- e < e'
    have hlt : e < b := by omega
    have := f1 hlt
    exact n2 (piece_contains text a e' e 47 ha lt this)
  · have hlt : e' < b := by omega
    have := f2 hlt
    exact n1 (piece_contains text a e e' 47 ha' gt this)

theorem every_call_keeps_the_walk_sound : EveryCallKeepsTheWalkSound := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · intro path root small
    exact Std.WP.spec_mono (new_spec path root small) (fun w h => h.1)
  · intro w sd
    exact Std.WP.spec_mono (step_spec w sd) (fun r h => h.1)
  · intro w sd
    unfold Walk.missing
    exact Std.WP.spec_mono (answer_spec w none sd) (fun r h => h.1)
  · intro w k sd
    unfold Walk.found
    exact Std.WP.spec_mono (answer_spec w (some k) sd) (fun r h => h.1)
  · intro w t sd small
    exact Std.WP.spec_mono (link_spec w t sd small) (fun r h => h.1)

theorem the_resolved_path_is_clean : TheResolvedPathIsClean := fun w sd => resolved_spec w sd

theorem a_dot_dot_takes_one_component_off : ADotDotTakesOneComponentOff := by
  intro w sd top e h1 htop nonempty e_after e_before no_slash e_found piece
  refine Std.WP.spec_mono (step_spec w sd) ?_
  intro r hr
  obtain ⟨_, _, _, _, hdone, _, hex⟩ := hr
  have nd : r.1 ≠ Step.Done := fun h => by have := (hdone h).1; omega
  obtain ⟨top0, _, htop0, disj⟩ := hex nd
  have : top0 = top := by rw [htop] at htop0; exact (Option.some.inj htop0).symm
  subst this
  rcases disj with ⟨e0le, _⟩ | ⟨_, e0, nx, w1, a1, a2, a3, a4, _, ht, hn, hd, hc, hlk, hr1, hp, hto, rr⟩
  · omega
  · have ee : e0.val = e := first_slash_unique (TextOf w) top0.start.val e0.val e top0.end.val a1 e_after a2 e_before
      a3 no_slash a4 e_found
    obtain ⟨_, _, _, _, _, _, _, hdd, _⟩ := rr
    have pe : Piece (TextOf w1) top0.start (({ start := top0.start, «end» := e0 } : Span).end.val) = [46, 46] := by
      have : TextOf w1 = TextOf w := by simp [TextOf, ht]
      rw [this]; show Piece (TextOf w) top0.start e0.val = [46, 46]; rw [ee]; exact piece
    obtain ⟨r1, r2, r3, _⟩ := hdd pe
    refine ⟨r1, by rw [r2, hn], by rw [r3, hd]⟩

theorem at_most_forty_links : AtMostFortyLinks := by
  intro w t sd small
  refine Std.WP.spec_mono (link_spec w t sd small) ?_
  intro r ⟨sdr, _, hf, ht, hx⟩
  have l40 := sdr.links_le
  refine ⟨⟨fun h => ?_, fun ⟨hc, hl⟩ => ht hc hl⟩, fun h => ?_, fun h => (hf h).1, l40⟩
  · obtain ⟨c, hc, lt, _⟩ := hx h
    exact ⟨by rw [hc]; simp, lt⟩
  · obtain ⟨c, hc, lt, hlk, _⟩ := hx h
    exact hlk

/-- A turn of a driven walk keeps it sound. -/
theorem drive_sound (T : Oracle) (small : ∀ p n t, T p n = Ans.link t → Small t.length)
    {w w' : Walk} (sd : Sound w) (d : Drive T w w') : Sound w' := by
  cases d with
  | again hs => exact (step_again sd hs).1
  | missing hs ht ha =>
    obtain ⟨sd1, _⟩ := step_look sd hs
    have := answer_spec _ none sd1
    unfold Walk.missing at ha
    rw [ha] at this
    exact ((Std.WP.spec_ok _).mp this).1
  | found hs ht ha =>
    rename_i w1 _ _ k
    obtain ⟨sd1, _⟩ := step_look sd hs
    have := answer_spec _ (some k) sd1
    unfold Walk.found at ha
    rw [ha] at this
    exact ((Std.WP.spec_ok _).mp this).1
  | link hs ht ha =>
    obtain ⟨sd1, _⟩ := step_look sd hs
    have := link_spec _ _ sd1 (small _ _ _ ht)
    rw [ha] at this
    exact ((Std.WP.spec_ok _).mp this).1

theorem a_driven_walk_keeps_its_shape : ADrivenWalkKeepsItsShape := by
  intro T path root small spath w hw
  have sd : Sound w := by
    induction hw with
    | start h =>
      have := new_spec path root spath
      rw [h] at this
      exact ((Std.WP.spec_ok _).mp this).1
    | turn _ d ih => exact drive_sound T small ih d
  exact ⟨sd, sd.links_le, Std.WP.spec_mono (resolved_spec w sd) (fun out h => h.2)⟩

theorem the_walk_ends : TheWalkEnds := fun T small => walk_ends T small

theorem a_destination_follows_a_link_only_to_a_directory : ADestinationFollowsALinkOnlyToADirectory :=
  dest_spec

theorem context_relative_keeps_the_kept_components : ContextRelativeKeepsTheKeptComponents :=
  context_relative_spec

theorem context_relative_stays_inside : ContextRelativeStaysInside := by
  intro s small
  refine Std.WP.spec_mono (context_relative_spec s small) ?_
  intro r hr out hout
  obtain ⟨cs, hcs⟩ := cuts_exist (Bytes s.val)
  obtain ⟨_, hk⟩ := hr cs hcs
  have hb : Bytes out.val = Relative cs := hk out hout
  have nos := cuts_no_slash hcs
  have comp : ∀ c ∈ cs.filter (fun c => decide (Kept c)), IsComponent c := by
    intro c hc
    obtain ⟨hcm, hkp⟩ := List.mem_filter.mp hc
    have hk' : Kept c := by simpa using hkp
    exact ⟨hk'.1, nos c hcm, hk'.2.1, hk'.2.2⟩
  refine ⟨?_, cs.filter (fun c => decide (Kept c)), comp, hb⟩
  rw [hb]
  unfold Relative
  generalize hks : cs.filter (fun c => decide (Kept c)) = ks at comp
  cases ks with
  | nil => simp [List.intercalate]
  | cons k rest =>
    have hk0 := comp k (by simp)
    obtain ⟨c0, l', hk', hc0⟩ : ∃ c0 l', k = c0 :: l' ∧ c0 ≠ 47 := by
      obtain ⟨c0, l', h⟩ := List.exists_cons_of_ne_nil hk0.1
      exact ⟨c0, l', h, fun e => hk0.2.1 (by rw [h, e]; simp)⟩
    subst hk'
    cases rest with
    | nil => simp [List.intercalate, hc0]
    | cons k2 rest2 =>
      simp only [List.intercalate_cons_cons]
      simp [hc0]

theorem the_pivot_is_at_most_the_components : ThePivotIsAtMostTheComponents := pivot_spec

theorem new_agrees (path : Slice Std.U8) (root : Std.Usize) (spath : Small path.length) {w : Walk}
    (h : Walk.new path root = ok w) :
    Agrees w ⟨[], Comps (Bytes path.val), 0⟩ ∧ w.root = root := by
  have := new_spec path root spath
  rw [h] at this
  obtain ⟨sd, hl, hp, hd, hc, hr, htx, htl, htop⟩ := (Std.WP.spec_ok _).mp this
  refine ⟨⟨?_, ?_, hl, hc, sd⟩, hr⟩
  · unfold Entries; rw [hd]; simp
  · unfold Rest
    rw [hp]
    have h1 : w.todo.val.take 1 = [({ start := 0#usize, «end» := Slice.len path } : Span)] := by
      obtain ⟨x, rest, e⟩ : ∃ x rest, w.todo.val = x :: rest := by
        cases hh : w.todo.val with
        | nil => rw [hh] at htl; simp at htl
        | cons x rest => exact ⟨x, rest, rfl⟩
      rw [e] at htop htl
      simp at htop htl
      simp [e, htop]
    rw [h1]
    simp only [List.reverse_cons, List.reverse_nil, List.nil_append, List.flatMap_cons, List.flatMap_nil,
      List.append_nil]
    have hlen : (Slice.len path).val = (Bytes path.val).length := by simp [Slice.len, Slice.length]
    show Comps (Piece (TextOf w) (0#usize).val (Slice.len path).val) = _
    rw [htx, hlen]
    have : (0#usize).val = 0 := by scalar_tac
    rw [this, piece_whole]

theorem the_walk_is_the_reference : TheWalkIsTheReference := by
  intro T path root small spath w hw
  induction hw with
  | start h =>
    obtain ⟨ag, hr⟩ := new_agrees path root spath h
    exact ⟨_, ag, hr, Relation.ReflTransGen.refl⟩
  | turn _ d ih =>
    obtain ⟨c, ag, hr, hrt⟩ := ih
    obtain ⟨c', hc', ag', hr'⟩ := turn_sim T root small ag hr d
    refine ⟨c', ag', hr', ?_⟩
    rcases hc' with rfl | hs
    · exact hrt
    · exact hrt.tail hs

theorem the_end_of_the_walk_is_the_end_of_the_reference : TheEndOfTheWalkIsTheEndOfTheReference := by
  intro T path root small spath w hw
  obtain ⟨c, ag, hr, hrt⟩ := the_walk_is_the_reference T path root small spath w hw
  have sd := ag.2.2.2.2
  refine Std.WP.spec_mono (step_spec w sd) ?_
  intro r hr' hdone
  obtain ⟨hp, _⟩ := hr'.2.2.2.2.1 hdone
  refine ⟨c, hrt, ?_, ag.1, ?_⟩
  · rw [← ag.2.1]; unfold Rest; rw [hp]; simp
  · refine Std.WP.spec_mono (resolved_spec w sd) ?_
    intro out ho
    rw [ho.1, ← ag.1]
    have hc : Components w = (Entries w).map Prod.fst := by
      unfold Components Entries; simp [List.map_map, Function.comp_def]
    by_cases h0 : Components w = []
    · have : Entries w = [] := by
        have := congrArg List.length h0
        rw [hc] at this; simpa using this
      rw [if_pos h0, if_pos this]
    · have : Entries w ≠ [] := fun h => h0 (by rw [hc, h]; rfl)
      rw [if_neg h0, if_neg this, hc]

theorem a_refused_link_is_the_error_of_the_reference : ARefusedLinkIsTheErrorOfTheReference := by
  intro T path root small spath w w1 w2 p n t hw hs ht hl
  obtain ⟨c, ag, hr, hrt⟩ := the_walk_is_the_reference T path root small spath w hw
  obtain ⟨hE, hR, hL, hC, sd⟩ := ag
  obtain ⟨comp, ic, hpiece, hpar, hn, hd, hc, hrest, htx, hlk, hroot, sd1⟩ := look_facts sd hs
  have := link_spec w1 t sd1 (small _ _ _ ht)
  rw [hl] at this
  obtain ⟨_, _, hf, _⟩ := (Std.WP.spec_ok _).mp this
  obtain ⟨_, h40⟩ := hf rfl
  have l40 : w.links.val = 40 := by
    rcases h40 with h | h
    · rw [hc] at h; cases h
    · rw [← hlk]; exact h
  obtain ⟨st, todo, l⟩ := c
  simp only at hE hR hL
  have par : ParentNode root st = ParentOf w := by
    rw [← hE, ← hr, entries_parent w sd.depth_le]
  have hT : T p comp = Ans.link t := by rw [← hpiece, ← htx] at *; exact ht
  refine ⟨⟨st, todo, l⟩, hrt, ?_⟩
  have : todo = comp :: Rest w1 := by rw [← hR, hrest]
  rw [this, ← hL, l40]
  exact RErr.link ic (by rw [par, hpar]) hT

theorem the_reference_is_one_run : TheReferenceIsOneRun := by
  intro T root c c1 c2
  refine ⟨fun h1 h2 => ?_, fun he hs => ?_⟩
  · cases h1 <;> cases h2 <;> simp_all [IsComponent]
  · cases he; cases hs <;> simp_all [IsComponent]

end ImgpathCore
