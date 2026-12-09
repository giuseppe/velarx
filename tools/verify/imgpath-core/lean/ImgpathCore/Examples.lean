-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the reference of Spec.lean can be run: a step of it as a function
-- (`refStep`, which is checked to be a step of `RStep` or its error), and five trees traced by
-- hand, so that a reader can see what the reference does and compare it with what he expects.
-- Why it is needed: a reference that cannot be run is a reference that is hard to trust.  The
-- walk is proved equal to it (`TheWalkIsTheReference`), so these are also what the walk gives.
-- Read before this file: Spec.lean, Sim.lean.
import ImgpathCore.Sim
open Aeneas Aeneas.Std Result velarx_imgpath_core
set_option linter.deprecated false
set_option linter.unusedSimpArgs false
namespace ImgpathCore

instance : DecidablePred IsComponent := fun c =>
  inferInstanceAs (Decidable (c ≠ [] ∧ 47 ∉ c ∧ c ≠ [46] ∧ c ≠ [46, 46]))

/-- One step of the reference, run: `some (some c')` a step, `some none` the error of a forty-first
link, `none` nothing to do. -/
def refStep (T : Oracle) (root : Std.Usize) : Conf → Option (Option Conf)
  | ⟨_, [], _⟩ => none
  | ⟨st, c :: rest, l⟩ =>
    if c = [46] then some (some ⟨st, rest, l⟩)
    else if c = [46, 46] then some (some ⟨st.dropLast, rest, l⟩)
    else if IsComponent c then
      match ParentNode root st with
      | none => some (some ⟨st ++ [(c, none)], rest, l⟩)
      | some p =>
        match T p c with
        | Ans.missing => some (some ⟨st ++ [(c, none)], rest, l⟩)
        | Ans.found k => some (some ⟨st ++ [(c, some k)], rest, l⟩)
        | Ans.link t =>
          if l < 40 then
            some (some ⟨if (Bytes t.val).head? = some 47 then [] else st,
              Comps (Bytes t.val) ++ rest, l + 1⟩)
          else if l = 40 then some none else none
    else none

theorem ref_step_is_a_step (T : Oracle) (root : Std.Usize) (c c' : Conf)
    (h : refStep T root c = some (some c')) : RStep T root c c' := by
  obtain ⟨st, todo, l⟩ := c
  cases todo with
  | nil => simp [refStep] at h
  | cons x rest =>
    unfold refStep at h
    by_cases h1 : x = [46]
    · simp [h1] at h; subst h; subst h1; exact RStep.dot
    by_cases h2 : x = [46, 46]
    · simp [h1, h2] at h; subst h; subst h2; exact RStep.up
    by_cases h3 : IsComponent x
    · simp only [h1, h2, h3, if_false, if_true] at h
      cases hp : ParentNode root st with
      | none => rw [hp] at h; dsimp only at h; simp at h; subst h; exact RStep.lost h3 hp
      | some p =>
        rw [hp] at h
        dsimp only at h
        cases ht : T p x with
        | missing => rw [ht] at h; simp at h; subst h; exact RStep.missing h3 hp ht
        | found k => rw [ht] at h; simp at h; subst h; exact RStep.found h3 hp ht
        | link t =>
          rw [ht] at h
          by_cases hl : l < 40
          · simp [hl] at h; subst h; exact RStep.link h3 hp ht hl
          · simp [hl] at h
    · simp [h1, h2, h3] at h

theorem ref_error_is_the_error (T : Oracle) (root : Std.Usize) (c : Conf)
    (h : refStep T root c = some none) : RErr T root c := by
  obtain ⟨st, todo, l⟩ := c
  cases todo with
  | nil => simp [refStep] at h
  | cons x rest =>
    unfold refStep at h
    by_cases h1 : x = [46]
    · simp [h1] at h
    by_cases h2 : x = [46, 46]
    · simp [h1, h2] at h
    by_cases h3 : IsComponent x
    · simp only [h1, h2, h3, if_false, if_true] at h
      cases hp : ParentNode root st with
      | none => rw [hp] at h; dsimp only at h; simp at h
      | some p =>
        rw [hp] at h
        dsimp only at h
        cases ht : T p x with
        | missing => rw [ht] at h; simp at h
        | found k => rw [ht] at h; simp at h
        | link t =>
          rw [ht] at h
          by_cases hl : l < 40
          · simp [hl] at h
          · by_cases h40 : l = 40
            · subst h40; exact RErr.link h3 hp ht
            · simp [hl, h40] at h
    · simp [h1, h2, h3] at h

/-- What running the reference ends in. -/
inductive Outcome where
  | stuck (c : Conf)
  | error (c : Conf)
  | busy
deriving DecidableEq

/-- The reference run for at most `n` steps. -/
def refRun (T : Oracle) (root : Std.Usize) : Nat → Conf → Outcome
  | 0, _ => Outcome.busy
  | n + 1, c =>
    match refStep T root c with
    | none => Outcome.stuck c
    | some none => Outcome.error c
    | some (some c') => refRun T root n c'

/-- The bytes of a text. -/
def bytesOf (s : String) : List Nat := s.toList.map Char.toNat

/-- Five trees, traced by hand.  Each is not a tree but the answers it gives (the hypotheses) and
what the reference does with them; the hypotheses speak of `t`, the target of a link, only by its
bytes.  `W "x/y"` is the bytes of a text.

1. A relative link in a subdirectory: `/x/l` is a link to `../y`, and the path `/x/l/z` is read as
   `/y/z`: the target is read in the directory of the link (`x`), so `..` goes to the root. -/
example (T : Oracle) (t : Slice Std.U8) (hb : Bytes t.val = bytesOf "../y")
    (hx : T 0#usize (bytesOf "x") = Ans.found 1#usize)
    (hy : T 0#usize (bytesOf "y") = Ans.found 2#usize)
    (hl : T 1#usize (bytesOf "l") = Ans.link t)
    (hz : T 2#usize (bytesOf "z") = Ans.found 3#usize) :
    refRun T 0#usize 20 ⟨[], Comps (bytesOf "/x/l/z"), 0⟩ =
      Outcome.stuck ⟨[(bytesOf "y", some 2#usize), (bytesOf "z", some 3#usize)], [], 1⟩ := by
  simp [bytesOf] at hb hx hy hl hz
  simp [refRun, refStep, ParentNode, Comps, CutsFrom, bytesOf, IsComponent, hb, hx, hy, hl, hz]

/-- 2. An absolute target: `/a` is a link to `/etc/../..//p`, read from the root: `etc` is not in
the tree, the first `..` takes it off, the second stays at the root, the empty component is
nothing: the path is `/p`. -/
example (T : Oracle) (t : Slice Std.U8) (hb : Bytes t.val = bytesOf "/etc/../..//p")
    (ha : T 0#usize (bytesOf "a") = Ans.link t)
    (he : T 0#usize (bytesOf "etc") = Ans.missing)
    (hp : T 0#usize (bytesOf "p") = Ans.missing) :
    refRun T 0#usize 20 ⟨[], Comps (bytesOf "/a"), 0⟩ =
      Outcome.stuck ⟨[(bytesOf "p", none)], [], 1⟩ := by
  simp [bytesOf] at hb ha he hp
  simp [refRun, refStep, ParentNode, Comps, CutsFrom, bytesOf, IsComponent, hb, ha, he, hp]

/-- 3. An empty target: `/x/e` is a link to the empty text, which is no component, so the path
`/x/e/f` is `/x/f` (the link disappears; Linux says "no such file"). -/
example (T : Oracle) (t : Slice Std.U8) (hb : Bytes t.val = [])
    (hx : T 0#usize (bytesOf "x") = Ans.found 1#usize)
    (he : T 1#usize (bytesOf "e") = Ans.link t)
    (hf : T 1#usize (bytesOf "f") = Ans.missing) :
    refRun T 0#usize 20 ⟨[], Comps (bytesOf "/x/e/f"), 0⟩ =
      Outcome.stuck ⟨[(bytesOf "x", some 1#usize), (bytesOf "f", none)], [], 1⟩ := by
  simp [bytesOf] at hx he hf
  simp [refRun, refStep, ParentNode, Comps, CutsFrom, bytesOf, IsComponent, hb, hx, he, hf]

/-- 4. A chain of 41 links, `l1` to `l2` to ... `l41` to `l42` (the name `l` followed by the byte
`i`): 40 links are followed and the 41st is the error, with 40 followed. -/
example (T : Oracle) (t : Nat → Slice Std.U8) (hb : ∀ i, Bytes (t i).val = [108, i + 1])
    (hl : ∀ i, 1 ≤ i → i ≤ 41 → T 0#usize [108, i] = Ans.link (t i)) :
    refRun T 0#usize 100 ⟨[], [[108, 1]], 0⟩ = Outcome.error ⟨[], [[108, 41]], 40⟩ := by
  simp [refRun, refStep, ParentNode, Comps, CutsFrom, IsComponent, hb, hl]

/-- 5. A missing component, then `..`: in `/missing/../a`, `missing` is kept, `..` takes it off,
and `a` is looked up at the root, not in `missing`. -/
example (T : Oracle) (hm : T 0#usize (bytesOf "missing") = Ans.missing)
    (ha : T 0#usize (bytesOf "a") = Ans.found 5#usize) :
    refRun T 0#usize 20 ⟨[], Comps (bytesOf "/missing/../a"), 0⟩ =
      Outcome.stuck ⟨[(bytesOf "a", some 5#usize)], [], 0⟩ := by
  simp [bytesOf] at hm ha
  simp [refRun, refStep, ParentNode, Comps, CutsFrom, bytesOf, IsComponent, hm, ha]

end ImgpathCore
