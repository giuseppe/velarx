-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `class` and `glob` return: `class` is `ClassOf`, and the loop of
-- `glob`, which goes back to the last `*` only, answers as `Match`.
-- Read before this file: Spec.lean, Basics.lean.
-- Notation: `step as ⟨ x, hx ⟩` runs one line of a Rust function and names its result `x` and what
-- is known of it `hx`; `loop.spec_decr_nat` proves that a loop returns because a number goes down
-- at each turn while a fact (the invariant) is kept.
import GlobCore.Basics
open Aeneas Aeneas.Std Result velarx_glob_core
set_option linter.unusedSimpArgs false
set_option linter.unusedVariables false
namespace GlobCore

theorem codes_length (s : Slice Std.U32) : (Codes s).length = s.length := by
  simp [Codes]

theorem codes_get (s : Slice Std.U32) (i : Nat) (h : i < s.length) :
    (Codes s)[i]? = some (s.val[i]'(by simpa using h)).val := by
  simp [Codes]
  exact ⟨_, List.getElem?_eq_getElem (by simpa using h), rfl⟩

/-- The code that a read of a slice answers. -/
theorem codes_read (s : Slice Std.U32) (i : Nat) (x : Std.U32) (h : i < s.length)
    (read : x = s.val[i]'(by simpa using h)) : (Codes s)[i]? = some x.val := by
  rw [codes_get s i h, read]

theorem drop_of_get {α : Type} {l : List α} {i : Nat} {x : α} (h : l[i]? = some x) :
    l.drop i = x :: l.drop (i + 1) := by
  obtain ⟨hi, e⟩ := List.getElem?_eq_some_iff.1 h
  rw [List.drop_eq_getElem_cons hi, e]

/-- The items from a character or range on: that one holds `c`, or one after it. -/
theorem item_spec (p : Slice Std.U32) (i : Std.Usize) (c : Std.U32) (h : i.val < p.length) :
    item p i c ⦃ holds next =>
      i.val < next.val ∧ next.val ≤ p.length ∧
      ((Codes p)[i.val]? ≠ some 93 → Items c.val ((Codes p).drop i.val) =
        (Items c.val ((Codes p).drop next.val)).map (fun r => (holds || r.1, r.2))) ∧
      FirstItem c.val ((Codes p).drop i.val) =
        (Items c.val ((Codes p).drop next.val)).map (fun r => (holds || r.1, r.2)) ⦄ := by
  unfold item
  have len := Slice.len_val p
  step as ⟨ lo, lo_post ⟩
  have lo_at := codes_read p i.val lo h lo_post
  step as ⟨ left, left_post ⟩
  -- a single character, when no range starts here
  have single : ∀ (next : Std.Usize), next.val = i.val + 1 →
      (∀ hi rest, (Codes p).drop (i.val + 1) = 45 :: hi :: rest → hi = 93) →
      i.val < next.val ∧ next.val ≤ p.length ∧
      ((Codes p)[i.val]? ≠ some 93 → Items c.val ((Codes p).drop i.val) =
        (Items c.val ((Codes p).drop next.val)).map
          (fun r => (decide (lo = c) || r.1, r.2))) ∧
      FirstItem c.val ((Codes p).drop i.val) =
        (Items c.val ((Codes p).drop next.val)).map
          (fun r => (decide (lo = c) || r.1, r.2)) := by
    intro next nv norange
    have same : decide (lo = c) = decide (lo.val = c.val) := by
      simp [UScalar.eq_equiv]
    refine ⟨by omega, by omega, ?_, ?_⟩
    · intro not93
      have not93' : lo.val ≠ 93 := by
        intro e; exact not93 (by rw [lo_at, e])
      rw [drop_of_get lo_at, nv, same]
      generalize ht : (Codes p).drop (i.val + 1) = t at norange
      match t, norange with
      | [], _ => simp [Items, not93']
      | [a], _ => simp [Items, not93']
      | a :: b :: r, norange =>
        by_cases ha : a = 45
        · subst ha
          have := norange b r rfl
          subst this
          rw [Items]
          simp [not93']
        · rw [Items]
          · simp [not93']
          · intro hi rest e
            simp at e
            exact ha e.1
    · rw [drop_of_get lo_at, nv, same]
      generalize ht : (Codes p).drop (i.val + 1) = t at norange
      match t, norange with
      | [], _ => simp [FirstItem]
      | [a], _ => simp [FirstItem]
      | a :: b :: r, norange =>
        by_cases ha : a = 45
        · subst ha
          have := norange b r rfl
          subst this
          rw [FirstItem]
          simp
        · rw [FirstItem]
          intro hi rest e
          simp at e
          exact ha e.1
  split
  · rename_i far
    have far' : i.val + 2 < p.length := by scalar_tac
    step as ⟨ i3, i3_post ⟩
    step as ⟨ a, a_post ⟩
    have a_at := codes_read p i3.val a (by scalar_tac) a_post
    step as ⟨ d, d_post ⟩
    split
    · rename_i isdash
      have a45 : a.val = 45 := by
        have : a = d := isdash
        rw [this, d_post]
      step as ⟨ i6, i6_post ⟩
      step as ⟨ hi, hi_post ⟩
      have hi_at := codes_read p i6.val hi (by scalar_tac) hi_post
      step as ⟨ cl, cl_post ⟩
      have shape : (Codes p).drop (i.val + 1) = 45 :: hi.val :: (Codes p).drop (i.val + 3) := by
        rw [a45, show i3.val = i.val + 1 by omega] at a_at
        rw [show i6.val = i.val + 2 by omega] at hi_at
        rw [drop_of_get a_at, show i.val + 1 + 1 = i.val + 2 by omega, drop_of_get hi_at]
      split
      · rename_i notclose
        have h93 : hi.val ≠ 93 := by
          intro e
          have : hi = cl := by
            rw [UScalar.eq_equiv, cl_post, e]
          simp [this] at notclose
        have range : ∀ (b : Bool) (next : Std.Usize), next.val = i.val + 3 →
            b = decide (lo.val ≤ c.val ∧ c.val ≤ hi.val) →
            i.val < next.val ∧ next.val ≤ p.length ∧
            ((Codes p)[i.val]? ≠ some 93 → Items c.val ((Codes p).drop i.val) =
              (Items c.val ((Codes p).drop next.val)).map (fun r => (b || r.1, r.2))) ∧
            FirstItem c.val ((Codes p).drop i.val) =
              (Items c.val ((Codes p).drop next.val)).map (fun r => (b || r.1, r.2)) := by
          intro b next nv hb
          refine ⟨by omega, by omega, ?_, ?_⟩
          · intro not93
            have not93' : lo.val ≠ 93 := by
              intro e; exact not93 (by rw [lo_at, e])
            rw [drop_of_get lo_at, shape, nv, Items]
            simp [not93', h93, hb]
          · rw [drop_of_get lo_at, shape, nv, FirstItem]
            simp [h93, hb]
        split
        · rename_i low
          step as ⟨ hi2, hi2_post ⟩
          have : hi2 = hi := by rw [hi2_post, hi_post]
          subst this
          step as ⟨ i9, i9_post ⟩
          apply range
          · omega
          · have : lo.val ≤ c.val := by scalar_tac
            simp [this]
        · rename_i notlow
          step as ⟨ i9, i9_post ⟩
          apply range
          · omega
          · have : ¬ lo.val ≤ c.val := by scalar_tac
            simp [this]
      · rename_i isclose
        have h93 : hi.val = 93 := by
          have : hi.val = cl.val := by simpa [UScalar.eq_equiv] using isclose
          rw [this, cl_post]
        simp only [WP.spec_ok]
        apply single
        · omega
        · intro x rest e
          rw [shape] at e
          simp at e
          omega
    · rename_i notdash
      simp only [WP.spec_ok]
      apply single
      · omega
      · intro x rest e
        rw [show i3.val = i.val + 1 by omega] at a_at
        rw [drop_of_get a_at] at e
        simp at e
        exfalso
        apply notdash
        show a = d
        rw [UScalar.eq_equiv, d_post]
        exact e.1
  · rename_i near
    have near' : p.length ≤ i.val + 2 := by scalar_tac
    step as ⟨ i3, i3_post ⟩
    apply single
    · omega
    · intro x rest e
      have := congrArg List.length e
      rw [List.length_drop, codes_length] at this
      simp only [List.length_cons] at this
      omega

/-- The items of a class from where `class` is: the first, or one after it. -/
def Rest (c : Nat) (first : Bool) (t : List Nat) : Option (Bool × List Nat) :=
  if first then FirstItem c t else Items c t

theorem rest_nil (c : Nat) (first : Bool) : Rest c first [] = none := by
  cases first <;> simp [Rest, FirstItem, Items]

/-- One turn of the loop of `class`: the items from the next one on are those left. -/
theorem class_step (p : Slice Std.U32) (c : Std.U32) (i : Std.Usize) (matched first : Bool)
    (h : i.val < p.length) (more : first = false → (Codes p)[i.val]? ≠ some 93) :
    item p i c ⦃ holds next =>
      i.val < next.val ∧ next.val ≤ p.length ∧
      (Rest c.val first ((Codes p).drop i.val)).map (fun r => (matched || r.1, r.2)) =
        (Rest c.val false ((Codes p).drop next.val)).map
          (fun r => ((matched || holds) || r.1, r.2)) ⦄ := by
  refine WP.spec_mono (item_spec p i c h) ?_
  rintro ⟨holds, next⟩ ⟨lt, le, items, firsts⟩
  refine ⟨lt, le, ?_⟩
  cases first
  · simp only [Rest, Bool.false_eq_true, ite_false]
    rw [items (more rfl)]
    simp [Option.map_map, Function.comp_def, Bool.or_assoc]
  · simp only [Rest, ite_true, Bool.false_eq_true, ite_false]
    rw [firsts]
    simp [Option.map_map, Function.comp_def, Bool.or_assoc]

theorem class_loop_spec (p : Slice Std.U32) (c : Std.U32) (i : Std.Usize)
    (start : i.val = 1 ∨ i.val = 2) :
    class_loop p c i false true ⦃ stop m =>
      (stop.val < p.length →
        FirstItem c.val ((Codes p).drop i.val) = some (m, (Codes p).drop (stop.val + 1))) ∧
      (p.length ≤ stop.val → FirstItem c.val ((Codes p).drop i.val) = none) ⦄ := by
  unfold class_loop
  apply loop.spec_decr_nat (fun (q : Std.Usize × Bool × Bool) => p.length + 3 - q.1.val)
    (fun (q : Std.Usize × Bool × Bool) =>
      (q.1.val ≤ p.length ∨ q.1.val ≤ 2) ∧
      FirstItem c.val ((Codes p).drop i.val) =
        (Rest c.val q.2.2 ((Codes p).drop q.1.val)).map (fun r => (q.2.1 || r.1, r.2)))
  · rintro ⟨j, matched, first⟩ ⟨near, goal⟩
    simp only [class_loop.body] at near goal ⊢
    have len := Slice.len_val p
    -- the end of the text: there is no `]`
    have out : p.length ≤ j.val → FirstItem c.val ((Codes p).drop i.val) = none := by
      intro h
      rw [goal, List.drop_eq_nil_of_le (by rw [codes_length]; exact h), rest_nil]
      rfl
    have take : j.val < p.length → (first = false → (Codes p)[j.val]? ≠ some 93) →
        (do
          let (holds, next) ← item p j c
          if matched then ok (ControlFlow.cont (β := Std.Usize × Bool) (next, true, false))
          else ok (ControlFlow.cont (next, holds, false))) ⦃ r =>
          match r with
          | .done y => WP.uncurry' (fun (stop : Std.Usize) (m : Bool) => (stop.val < p.length →
              FirstItem c.val ((Codes p).drop i.val) = some (m, (Codes p).drop (stop.val + 1))) ∧
              (p.length ≤ stop.val → FirstItem c.val ((Codes p).drop i.val) = none)) y
          | .cont x => ((x.1.val ≤ p.length ∨ x.1.val ≤ 2) ∧
              FirstItem c.val ((Codes p).drop i.val) =
                (Rest c.val x.2.2 ((Codes p).drop x.1.val)).map (fun r => (x.2.1 || r.1, r.2))) ∧
              p.length + 3 - x.1.val < p.length + 3 - j.val ⦄ := by
      intro inside more
      step with (class_step p c j matched first inside more) as ⟨ holds, next, lt, le, eq ⟩
      cases matched
      · simp only [Bool.false_eq_true, ite_false, WP.spec_ok]
        refine ⟨Or.inl le, ?_, by omega⟩
        rw [goal, eq]
        simp
      · simp only [ite_true, WP.spec_ok]
        refine ⟨Or.inl le, ?_, by omega⟩
        rw [goal, eq]
        simp
    split
    · rename_i below
      have inside : j.val < p.length := by scalar_tac
      split
      · rename_i isfirst
        refine WP.spec_mono (take inside (fun h => by simp [isfirst] at h)) (fun r h => ?_)
        cases r with
        | done y => simpa [WP.uncurry'] using h
        | cont x => simpa only [and_assoc] using h
      · rename_i notfirst
        have f : first = false := by simpa using notfirst
        step as ⟨ x, x_post ⟩
        have x_at := codes_read p j.val x inside x_post
        step as ⟨ cl, cl_post ⟩
        split
        · rename_i ne
          have more : (Codes p)[j.val]? ≠ some 93 := by
            intro e
            rw [x_at] at e
            have : x = cl := by
              rw [UScalar.eq_equiv, cl_post]
              exact Option.some.inj e
            simp [this] at ne
          refine WP.spec_mono (take inside (fun _ => more)) (fun r h => ?_)
          cases r with
          | done y => simpa [WP.uncurry'] using h
          | cont x => simpa only [and_assoc] using h
        · rename_i eq
          have x93 : x.val = 93 := by
            have : x.val = cl.val := by simpa [UScalar.eq_equiv] using eq
            rw [this, cl_post]
          simp only [WP.spec_ok]
          refine ⟨fun _ => ?_, fun h => by omega⟩
          rw [goal, drop_of_get x_at, x93, f]
          have closes : ∀ t : List Nat, Items c.val (93 :: t) = some (false, t) := by
            intro t
            match t with
            | [] => simp [Items]
            | [a] => simp [Items]
            | a :: b :: r =>
              by_cases ha : a = 45
              · subst ha; simp [Items]
              · rw [Items]
                · simp
                · intro hi rest e
                  simp at e
                  exact ha e.1
          simp [Rest, closes]
    · rename_i notbelow
      simp only [WP.spec_ok]
      have h : p.length ≤ j.val := by scalar_tac
      exact ⟨fun h' => by omega, fun _ => out h⟩
  · refine ⟨.inr (by simp; omega), ?_⟩
    simp [Rest]

/-- `class` answers what `ClassOf` says of the pattern after its `[`. -/
theorem class_spec (p : Slice Std.U32) (c : Std.U32) : «class» p c ⦃ r =>
    match r with
    | none => ClassOf c.val (Codes p).tail = none
    | some (m, len) => ClassOf c.val (Codes p).tail = some (m, (Codes p).drop len.val) ∧
        len.val ≤ p.length ∧ 0 < len.val ⦄ := by
  unfold «class»
  have len := Slice.len_val p
  -- whether the class is negated, and where its items start
  have rest : ∀ (negate : Bool) (start : Std.Usize),
      (negate = true ↔ (Codes p)[1]? = some 94) → start.val = (if negate then 2 else 1) →
      (do
        let i1 ← ok start
        let (i2, matched) ← class_loop p c i1 false true
        if i2 < Slice.len p
        then
          let i4 ← i2 + 1#usize
          ok (some (matched != negate, i4))
        else ok none) ⦃ r =>
        match r with
        | none => ClassOf c.val (Codes p).tail = none
        | some (m, l) => ClassOf c.val (Codes p).tail = some (m, (Codes p).drop l.val) ∧
            l.val ≤ p.length ∧ 0 < l.val ⦄ := by
    intro negate start isneg sv
    have of : ClassOf c.val (Codes p).tail =
        (FirstItem c.val ((Codes p).drop start.val)).map (fun r => (r.1 != negate, r.2)) := by
      rw [← List.drop_one]
      cases negate
      · have no : (Codes p)[1]? ≠ some 94 := fun h => by simpa using isneg.2 h
        rw [sv]
        simp only [Bool.false_eq_true, ite_false]
        generalize ht : (Codes p).drop 1 = t
        have : t.head? ≠ some 94 := by
          rw [← ht, List.head?_drop]; exact no
        unfold ClassOf
        split
        · simp at this
        · cases FirstItem c.val t <;> simp
      · have yes := isneg.1 rfl
        rw [drop_of_get yes, sv]
        simp only [ite_true, ClassOf]
        congr 1
    step with (class_loop_spec p c start (by rw [sv]; cases negate <;> simp))
      as ⟨ stop, m, found, missing ⟩
    split
    · rename_i below
      have inside : stop.val < p.length := by scalar_tac
      step as ⟨ l, l_post ⟩
      refine ⟨?_, by omega, by omega⟩
      rw [of, found inside, l_post]
      rfl
    · rename_i notbelow
      simp only [WP.spec_ok]
      rw [of, missing (by scalar_tac)]
      rfl
  have one : ∀ (start : Std.Usize) (negate : Bool),
      (negate = true → start.val = 2) → (negate = false → start.val = 1) →
      start.val = (if negate then 2 else 1) := by
    intro start negate a b
    cases negate
    · simpa using b rfl
    · simpa using a rfl
  dsimp only
  split
  · rename_i long
    have h1 : 1 < p.length := by scalar_tac
    step as ⟨ x, x_post ⟩
    have x_at := codes_read p 1 x h1 (by simpa using x_post)
    step as ⟨ caret, caret_post ⟩
    have isneg : (decide (x = caret) = true ↔ (Codes p)[1]? = some 94) := by
      rw [x_at]
      simp [UScalar.eq_equiv, caret_post]
    by_cases h : x = caret
    · simp only [h, decide_true, ite_true, bind_tc_ok]
      exact rest true 2#usize (by simpa [h] using isneg) (by simp)
    · simp only [h, decide_false, Bool.false_eq_true, ite_false, bind_tc_ok]
      exact rest false 1#usize (by simpa [h] using isneg) (by simp)
  · rename_i short
    have : p.length ≤ 1 := by scalar_tac
    have pass : ∀ (f : Bool → Result (Option (Bool × Std.Usize)))
        (P : Option (Bool × Std.Usize) → Prop), f false ⦃ r => P r ⦄ →
        (do let negate ← ok false; f negate) ⦃ r => P r ⦄ := by
      intro f P h
      step*
    refine pass _ _ ?_
    simp only [Bool.false_eq_true, ite_false]
    refine rest false 1#usize ?_ (by simp)
    have : (Codes p)[1]? = none := by
      rw [List.getElem?_eq_none_iff, codes_length]; omega
    simp [this]

/-! ## `glob` -/

/-- What `step` answers: how much of the pattern at `pi` takes the character `c`, 0 if none. -/
theorem step_spec (p : Slice Std.U32) (pi : Std.Usize) (c : Std.U32) (classes : Bool)
    (hpi : pi.val ≤ p.length) :
    step p pi c classes ⦃ len =>
      (len.val = 0 → One classes c.val ((Codes p).drop pi.val) = none) ∧
      (len.val ≠ 0 → One classes c.val ((Codes p).drop pi.val) =
          some ((Codes p).drop (pi.val + len.val)) ∧ pi.val + len.val ≤ p.length) ⦄ := by
  unfold velarx_glob_core.step
  have len := Slice.len_val p
  dsimp only
  split
  · rename_i out
    have : p.length ≤ pi.val := by scalar_tac
    simp only [WP.spec_ok]
    rw [List.drop_eq_nil_of_le (by rw [codes_length]; exact this)]
    simp [One]
  · rename_i inside'
    have inside : pi.val < p.length := by scalar_tac
    step as ⟨ x, x_post ⟩
    have x_at := codes_read p pi.val x inside x_post
    have here := drop_of_get x_at
    -- the character itself
    have literal : x.val ≠ 63 → (classes = true → x.val ≠ 91) →
        (x.val = 92 → ¬ pi.val + 1 < p.length) → ∀ r : Std.Usize,
        (x = c → r.val = 1) → (x ≠ c → r.val = 0) →
        (r.val = 0 → One classes c.val ((Codes p).drop pi.val) = none) ∧
        (r.val ≠ 0 → One classes c.val ((Codes p).drop pi.val) =
          some ((Codes p).drop (pi.val + r.val)) ∧ pi.val + r.val ≤ p.length) := by
      intro not63 not91 not92 r yes no
      have one : One classes c.val ((Codes p).drop pi.val) =
          if x.val = c.val then some ((Codes p).drop (pi.val + 1)) else none := by
        rw [here]
        by_cases h91 : x.val = 91
        · have : classes = false := by
            cases classes
            · rfl
            · exact absurd h91 (not91 rfl)
          subst this
          simp [One, h91]
        by_cases h92 : x.val = 92
        · have short : (Codes p).drop (pi.val + 1) = [] := by
            apply List.drop_eq_nil_of_le
            rw [codes_length]; have := not92 h92; omega
          rw [short, h92]
          simp [One]
        · simp [One, not63, h91, h92]
      by_cases h : x = c
      · have hv : x.val = c.val := by rw [h]
        have r1 := yes h
        rw [one, r1]
        simp [hv]; omega
      · have hv : x.val ≠ c.val := by
          intro e; exact h (by rw [UScalar.eq_equiv]; exact e)
        rw [one, no h]
        simp [hv]
    step as ⟨ q, q_post ⟩
    split
    · rename_i isq
      have x63 : x.val = 63 := by rw [isq, q_post]
      simp only [WP.spec_ok]
      rw [here, x63]
      simp [One]; omega
    · rename_i notq
      have not63 : x.val ≠ 63 := by
        intro e; exact notq (by rw [UScalar.eq_equiv, q_post]; exact e)
      step as ⟨ o, o_post ⟩
      -- an escape, or the character itself
      have other : (classes = true → x.val ≠ 91) →
          (do
            let i4 ← ESCAPE
            if x = i4
            then
              let i5 := Slice.len p
              let i6 ← i5 - pi
              if i6 > 1#usize
              then
                let i7 ← pi + 1#usize
                let i8 ← Slice.index_usize p i7
                if i8 = c
                then ok 2#usize
                else ok 0#usize
              else if x = c
                   then ok 1#usize
                   else ok 0#usize
            else if x = c
                 then ok 1#usize
                 else ok 0#usize) ⦃ r =>
            (r.val = 0 → One classes c.val ((Codes p).drop pi.val) = none) ∧
            (r.val ≠ 0 → One classes c.val ((Codes p).drop pi.val) =
              some ((Codes p).drop (pi.val + r.val)) ∧ pi.val + r.val ≤ p.length) ⦄ := by
        intro not91
        step as ⟨ es, es_post ⟩
        split
        · rename_i ise
          have x92 : x.val = 92 := by rw [ise, es_post]
          step as ⟨ left, left_post ⟩
          split
          · rename_i more
            have more' : pi.val + 1 < p.length := by scalar_tac
            step as ⟨ next, next_post ⟩
            step as ⟨ y, y_post ⟩
            have y_at := codes_read p next.val y (by scalar_tac) y_post
            rw [next_post] at y_at
            have one : One classes c.val ((Codes p).drop pi.val) =
                if y.val = c.val then some ((Codes p).drop (pi.val + 2)) else none := by
              rw [here, x92, drop_of_get y_at]
              simp [One]
            split
            · rename_i same
              have hv : y.val = c.val := by rw [same]
              simp only [WP.spec_ok]
              have e1 : pi.val + 2 ≤ p.length := by omega
              rw [one, ite_eq_left hv]
              exact ⟨fun h => by simp at h, fun _ => ⟨by simp, by simpa using e1⟩⟩
            · rename_i differ
              have hv : y.val ≠ c.val := by
                intro e; exact differ (by rw [UScalar.eq_equiv]; exact e)
              simp only [WP.spec_ok]
              rw [one]; simp [hv]
          · rename_i last
            have last' : ¬ pi.val + 1 < p.length := by scalar_tac
            split
            · rename_i same
              simp only [WP.spec_ok]
              exact literal not63 not91 (fun _ => last') 1#usize (by simp) (fun h => absurd same h)
            · rename_i differ
              simp only [WP.spec_ok]
              exact literal not63 not91 (fun _ => last') 0#usize (fun h => absurd h differ) (by simp)
        · rename_i note
          have not92 : x.val ≠ 92 := by
            intro e; exact note (by rw [UScalar.eq_equiv, es_post]; exact e)
          split
          · rename_i same
            simp only [WP.spec_ok]
            exact literal not63 not91 (fun h => absurd h not92) 1#usize (by simp)
              (fun h => absurd same h)
          · rename_i differ
            simp only [WP.spec_ok]
            exact literal not63 not91 (fun h => absurd h not92) 0#usize (fun h => absurd h differ)
              (by simp)
      split
      · rename_i isopen
        have x91 : x.val = 91 := by rw [isopen, o_post]
        split
        · rename_i cls
          step as ⟨ s1, s1_post, s1_len ⟩
          have codes1 : Codes s1 = (Codes p).drop pi.val := by
            simp [Codes, s1_post, List.map_drop]
          have tail : (Codes s1).tail = (Codes p).drop (pi.val + 1) := by
            rw [codes1, List.tail_drop]
          step with (class_spec s1 c) as ⟨ o1, o1_post ⟩
          have one : One classes c.val ((Codes p).drop pi.val) =
              match ClassOf c.val ((Codes p).drop (pi.val + 1)) with
              | some (true, rest) => some rest
              | _ => none := by
            rw [here, x91, cls]
            simp [One]
            rfl
          rw [tail] at o1_post
          match o1, o1_post with
          | none, post =>
            simp only [WP.spec_ok]
            rw [one, post]; simp
          | some (m, l), post =>
            obtain ⟨cof, le, pos⟩ := post
            have slen : s1.length = p.length - pi.val := by
              have := congrArg List.length codes1
              simpa [codes_length] using this
            cases m
            · change (ok 0#usize : Result Std.Usize) ⦃ _ => _ ⦄
              simp only [WP.spec_ok]
              rw [one, cof]
              simp
            · change (ok l : Result Std.Usize) ⦃ _ => _ ⦄
              simp only [WP.spec_ok]
              rw [codes1, List.drop_drop] at cof
              rw [one, cof]
              exact ⟨fun h => by omega, fun _ => ⟨rfl, by omega⟩⟩
        · rename_i nocls
          exact other (fun h => absurd h nocls)
      · rename_i notopen
        have not91 : x.val ≠ 91 := by
          intro e; exact notopen (by rw [UScalar.eq_equiv, o_post]; exact e)
        exact other (fun _ => not91)

/-- What the loop of `glob` keeps, of the pattern `P` and the name `N`. -/
structure Inv (classes : Bool) (P N : List Nat) (at_ : State) : Prop where
  pi_le : at_.pi.val ≤ P.length
  ni_le : at_.ni.val ≤ N.length
  star : at_.starred = true →
    P[at_.star_p.val]? = some 42 ∧ at_.star_n.val ≤ at_.ni.val ∧
    Run classes (P.drop (at_.star_p.val + 1)) (N.drop at_.star_n.val)
      (P.drop at_.pi.val) (N.drop at_.ni.val) ∧
    (at_.ok = true → (Match classes P N ↔
      Match classes (P.drop at_.star_p.val) (N.drop at_.star_n.val)))
  plain : at_.starred = false → at_.ok = true →
    (Match classes P N ↔ Match classes (P.drop at_.pi.val) (N.drop at_.ni.val))
  failed : at_.ok = false → ¬ Match classes P N

/-- What goes down at each turn: the places the last `*` can still go back to, then what is left of
the pattern and the name. -/
def measureOf (P N : List Nat) (at_ : State) : Nat × Nat :=
  (if at_.ok then N.length + 2 - (if at_.starred then at_.star_n.val else 0) else 0,
    (P.length - at_.pi.val) + (N.length - at_.ni.val))

theorem drop_suffix (l : List Nat) (a b : Nat) (h : a ≤ b) : ∃ x, l.drop a = x ++ l.drop b := by
  refine ⟨(l.drop a).take (b - a), ?_⟩
  have : l.drop b = (l.drop a).drop (b - a) := by
    rw [List.drop_drop]; congr 1; omega
  rw [this, List.take_append_drop]

theorem turn_spec (p n : Slice Std.U32) (classes : Bool) (at_ : State)
    (inv : Inv classes (Codes p) (Codes n) at_) (ok_ : at_.ok = true)
    (more : at_.ni.val < n.length) :
    turn p n classes at_ ⦃ r => Inv classes (Codes p) (Codes n) r ∧
      Prod.Lex (· < ·) (· < ·) (measureOf (Codes p) (Codes n) r)
        (measureOf (Codes p) (Codes n) at_) ⦄ := by
  unfold turn
  have len := Slice.len_val p
  have pl := codes_length p
  have nl := codes_length n
  have pi_le := inv.pi_le
  have ni_le := inv.ni_le
  -- the character of the name
  have charAt : ∀ (x : Std.U32), x = n.val[at_.ni.val]'(by simpa using more) →
      (Codes n).drop at_.ni.val = x.val :: (Codes n).drop (at_.ni.val + 1) :=
    fun x h => drop_of_get (codes_read n _ x more h)
  -- a turn that is not at a `*`
  have plain_turn : (Codes p)[at_.pi.val]? ≠ some 42 →
      (do
        let i3 ← Slice.index_usize n at_.ni
        let len ← step p at_.pi i3 classes
        if len > 0#usize
        then
          let i4 ← at_.pi + len
          let i5 ← at_.ni + 1#usize
          ok { at_ with pi := i4, ni := i5 }
        else
          if at_.starred
          then
            let i4 ← at_.star_p + 1#usize
            let i5 ← at_.star_n + 1#usize
            ok { at_ with pi := i4, ni := i5, star_n := i5 }
          else ok { at_ with ok := false }) ⦃ r => Inv classes (Codes p) (Codes n) r ∧
        Prod.Lex (· < ·) (· < ·) (measureOf (Codes p) (Codes n) r)
          (measureOf (Codes p) (Codes n) at_) ⦄ := by
    intro notstar
    have head : ((Codes p).drop at_.pi.val).head? ≠ some 42 := by
      rw [List.head?_drop]; exact notstar
    step as ⟨ c, c_post ⟩
    have nc := charAt c c_post
    step with (step_spec p at_.pi c classes (by omega)) as ⟨ l, l_none, l_some ⟩
    split
    · rename_i pos
      have pos' : l.val ≠ 0 := by scalar_tac
      obtain ⟨one, le⟩ := l_some pos'
      step as ⟨ i4, i4_post ⟩
      step as ⟨ i5, i5_post ⟩
      refine ⟨⟨by simp; omega, by simp; omega, ?_, ?_, ?_⟩, ?_⟩
      · intro s
        obtain ⟨sp, sn, run, eq⟩ := inv.star s
        refine ⟨sp, by simp; omega, ?_, eq⟩
        rw [nc] at run
        simpa [i4_post, i5_post] using run_snoc run head one
      · intro s o
        rw [inv.plain s o, nc, match_one head]
        simp [one, i4_post, i5_post]
      · intro o; simp [ok_] at o
      · unfold measureOf
        simp only [ok_, ite_true]
        apply Prod.Lex.right
        simp [i4_post, i5_post]; omega
    · rename_i zero
      have zero' : l.val = 0 := by scalar_tac
      have dead : ¬ Match classes ((Codes p).drop at_.pi.val) ((Codes n).drop at_.ni.val) := by
        rw [nc, match_one head, l_none zero']
        simp
      split
      · rename_i starred
        obtain ⟨sp, sn, run, eq⟩ := inv.star starred
        have sp_lt : at_.star_p.val < p.length := by
          have := (List.getElem?_eq_some_iff.1 sp).1
          omega
        step as ⟨ i4, i4_post ⟩
        step as ⟨ i5, i5_post ⟩
        have sn_lt : at_.star_n.val < (Codes n).length := by omega
        refine ⟨⟨by simp; omega, by simp; omega, ?_, by simp [starred], by simp [ok_]⟩, ?_⟩
        · intro _
          refine ⟨sp, by simp, ?_, fun _ => ?_⟩
          · simp only [i4_post, i5_post]
            exact .refl _ _
          · have dsp := drop_of_get sp
            have dsn : (Codes n).drop at_.star_n.val =
                (Codes n)[at_.star_n.val] :: (Codes n).drop (at_.star_n.val + 1) :=
              List.drop_eq_getElem_cons sn_lt
            have gone : ¬ Match classes ((Codes p).drop (at_.star_p.val + 1))
                ((Codes n).drop at_.star_n.val) := fun m => dead ((run_match run).1 m)
            rw [eq ok_]
            simp only [i5_post]
            rw [dsp]
            rw [dsn] at gone ⊢
            rw [match_star]
            exact or_iff_right gone
        · unfold measureOf
          simp only [ok_, starred, ite_true]
          apply Prod.Lex.left
          simp [i5_post]; omega
      · rename_i unstarred
        have s : at_.starred = false := by simpa using unstarred
        simp only [WP.spec_ok]
        refine ⟨⟨by simpa using pi_le, by simpa using ni_le, by simp [s], by simp, ?_⟩, ?_⟩
        · intro _ m
          exact dead ((inv.plain s ok_).1 m)
        · unfold measureOf
          simp only [ok_, s, ite_true, Bool.false_eq_true, ite_false]
          apply Prod.Lex.left
          omega
  dsimp only
  split
  · rename_i inside'
    have inside : at_.pi.val < p.length := by scalar_tac
    step as ⟨ x, x_post ⟩
    have x_at := codes_read p _ x inside x_post
    step as ⟨ st, st_post ⟩
    split
    · rename_i isstar
      have x42 : x.val = 42 := by rw [isstar, st_post]
      rw [x42] at x_at
      step as ⟨ i3, i3_post ⟩
      refine ⟨⟨by simp; omega, by simpa using ni_le, ?_, by simp, by simp [ok_]⟩, ?_⟩
      · intro _
        refine ⟨x_at, by simp, ?_, fun _ => ?_⟩
        · simp only [i3_post]
          exact .refl _ _
        · dsimp only
          cases s : at_.starred
          · exact inv.plain s ok_
          · obtain ⟨sp, sn, run, eq⟩ := inv.star s
            have dpi := drop_of_get x_at
            rw [dpi] at run
            have dsp := drop_of_get sp
            rw [eq ok_, dsp,
              match_star_run_star (drop_suffix _ _ _ sn) run, ← dpi]
      · unfold measureOf
        simp only [ok_, ite_true]
        have le : (if at_.starred = true then at_.star_n.val else 0) ≤ at_.ni.val := by
          split
          · rename_i s; exact (inv.star s).2.1
          · omega
        rcases Nat.lt_or_eq_of_le le with lt | eq
        · apply Prod.Lex.left
          omega
        · rw [eq]
          apply Prod.Lex.right
          simp [i3_post]; omega
    · rename_i notstar
      apply plain_turn
      rw [x_at]
      intro e
      exact notstar (by rw [UScalar.eq_equiv, st_post]; exact Option.some.inj e)
  · rename_i outside
    apply plain_turn
    have : p.length ≤ at_.pi.val := by scalar_tac
    rw [List.getElem?_eq_none_iff.2 (by omega)]
    simp

theorem glob_loop0_spec (p n : Slice Std.U32) (classes : Bool) (at_ : State)
    (inv : Inv classes (Codes p) (Codes n) at_) :
    glob_loop0 p n classes at_ ⦃ pi good =>
      pi.val ≤ p.length ∧
      (good = true → (Match classes (Codes p) (Codes n) ↔ ∀ x ∈ (Codes p).drop pi.val, x = 42)) ∧
      (good = false → ¬ Match classes (Codes p) (Codes n)) ⦄ := by
  unfold glob_loop0
  have pl := codes_length p
  have nl := codes_length n
  apply loop.spec (γ := Nat × Nat) (wf := Prod.lex inferInstance inferInstance)
    (measureOf (Codes p) (Codes n)) (Inv classes (Codes p) (Codes n))
  · intro a inv
    have nlen := Slice.len_val n
    have finish : (a.ok = true → n.length ≤ a.ni.val) →
        a.pi.val ≤ p.length ∧
        (a.ok = true → (Match classes (Codes p) (Codes n) ↔
          ∀ x ∈ (Codes p).drop a.pi.val, x = 42)) ∧
        (a.ok = false → ¬ Match classes (Codes p) (Codes n)) := by
      intro done_
      refine ⟨by have := inv.pi_le; omega, fun o => ?_, inv.failed⟩
      have ni : a.ni.val = (Codes n).length := by
        have := inv.ni_le; have := done_ o; omega
      have empty : (Codes n).drop a.ni.val = [] := by rw [ni, List.drop_length]
      cases s : a.starred
      · rw [inv.plain s o, empty, match_nil_name]
      · obtain ⟨sp, sn, run, eq⟩ := inv.star s
        rw [eq o, drop_of_get sp]
        rw [empty] at run
        rcases Nat.lt_or_eq_of_le (show a.star_n.val ≤ (Codes n).length by omega) with lt | same
        · rw [List.drop_eq_getElem_cons lt] at run ⊢
          exact match_star_run_end run
        · rw [same, List.drop_length] at run ⊢
          generalize e : (Codes p).drop (a.star_p.val + 1) = q at run
          generalize e' : (Codes p).drop a.pi.val = q' at run ⊢
          generalize e1 : ([] : List Nat) = t at run
          generalize e2 : ([] : List Nat) = t' at run
          cases run with
          | refl => subst e1; rw [match_nil_name]; simp
          | step => simp at e1
    simp only [glob_loop0.body]
    split
    · rename_i o
      split
      · rename_i inside'
        have inside : a.ni.val < n.length := by scalar_tac
        step with (turn_spec p n classes a inv o inside) as ⟨ b, binv, dec ⟩
        exact ⟨binv, dec⟩
      · rename_i outside
        simp only [WP.spec_ok]
        exact finish (fun _ => by scalar_tac)
    · rename_i failed
      simp only [WP.spec_ok]
      exact finish (fun o => absurd o failed)
  · exact inv

theorem glob_loop1_spec (p : Slice Std.U32) (pi : Std.Usize) (le : pi.val ≤ p.length) :
    glob_loop1 p pi ⦃ r =>
      (p.length ≤ r.val ↔ ∀ x ∈ (Codes p).drop pi.val, x = 42) ⦄ := by
  unfold glob_loop1
  have pl := codes_length p
  apply loop.spec_decr_nat (fun (i : Std.Usize) => p.length - i.val)
    (fun (i : Std.Usize) => i.val ≤ p.length ∧
      ((∀ x ∈ (Codes p).drop pi.val, x = 42) ↔ (∀ x ∈ (Codes p).drop i.val, x = 42)))
  · rintro i ⟨ile, same⟩
    have len := Slice.len_val p
    simp only [glob_loop1.body]
    split
    · rename_i inside'
      have inside : i.val < p.length := by scalar_tac
      step as ⟨ x, x_post ⟩
      have x_at := codes_read p _ x inside x_post
      step as ⟨ st, st_post ⟩
      split
      · rename_i isstar
        have x42 : x.val = 42 := by rw [isstar, st_post]
        step as ⟨ next, next_post ⟩
        refine ⟨by omega, ?_, by omega⟩
        rw [same, drop_of_get x_at, next_post, x42]
        simp
      · rename_i notstar
        have : x.val ≠ 42 := by
          intro e; exact notstar (by rw [UScalar.eq_equiv, st_post]; exact e)
        simp only [WP.spec_ok]
        rw [same, drop_of_get x_at]
        constructor
        · intro h; omega
        · intro h; exact absurd (h x.val (by simp)) this
    · rename_i outside
      have : p.length ≤ i.val := by scalar_tac
      simp only [WP.spec_ok]
      rw [same, List.drop_eq_nil_of_le (by omega)]
      simp [this]
  · exact ⟨le, Iff.rfl⟩

theorem glob_spec (p n : Slice Std.U32) (classes : Bool) :
    glob p n classes ⦃ r => r = true ↔ Match classes (Codes p) (Codes n) ⦄ := by
  unfold glob
  have len := Slice.len_val p
  have start : Inv classes (Codes p) (Codes n)
      { pi := 0#usize, ni := 0#usize, starred := false, star_p := 0#usize, star_n := 0#usize,
        ok := true } :=
    ⟨by simp, by simp, by simp, by simp, by simp⟩
  step with (glob_loop0_spec p n classes _ start) as ⟨ pi, good, le, yes, no ⟩
  step with (glob_loop1_spec p pi le) as ⟨ pi1, stars ⟩
  split
  · rename_i g
    simp only [WP.spec_ok]
    rw [yes g, ← stars]
    have : (pi1 >= Slice.len p) ↔ p.length ≤ pi1.val := by scalar_tac
    simp [this]
  · rename_i g
    have : good = false := by simpa using g
    simp only [WP.spec_ok]
    simpa using no this

end GlobCore
