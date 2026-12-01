-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: which signatures `decide` reports with an acceptance.  `newest_loop` finds,
-- among the facts of a requirement, the newest that satisfies it (the first of one time);
-- `weigh` hands it to `decide_loop`; and `decide_loop` keeps one such signature for each
-- signature requirement, in order, and the oldest of their times.  The two claims of Spec.lean
-- (`UsedNamesTheNewestSignatureOfEachRequirement`, `SignedIsTheOldestOfTheNewest`) are read
-- off the end of that.
--
-- Why it is needed: `Decide.lean` proves when `decide` accepts; what it reports with the
-- acceptance (`used`, `signed`) feeds the pick of what a tag names, and was only checked on small
-- inputs (src/rules.rs).  The invariants say, for the facts before a position (`NewestBefore`)
-- and for the requirements before a position (`KeptBefore`), what has been found.
--
-- Read before this file: Spec.lean (the section "The signatures an acceptance names") and
-- Decide.lean.
--
-- Notation: as in Decide.lean.  `l.take i` is the first `i` elements of `l`; `l ++ m` is `l`
-- followed by `m`.
import PolicyCore.Decide
open Aeneas Aeneas.Std Result velarx_policy_core
namespace PolicyCore

/-- What the loop of `newest` has found among the facts before the position `i`: no fact before
`i` satisfies the rule when it has found nothing; otherwise the fact `j` satisfies it, the time
found is its time, no fact before `i` that satisfies the rule is newer, and every one before `j`
is strictly older. -/
def NewestBefore (rule : Rule) (intended : Ref) (facts : Slice Fact) (i : Nat)
    (best : Option (Std.Usize × Std.I64)) : Prop :=
  (best = none → ∀ k < i, ∀ f, facts.val[k]? = some f → ¬ FactSatisfies rule intended f) ∧
  ∀ j time, best = some (j, time) → j.val < i ∧
    ∃ f, facts.val[j.val]? = some f ∧ FactSatisfies rule intended f ∧ time.val = TimeOf f ∧
      (∀ k < i, ∀ g, facts.val[k]? = some g → FactSatisfies rule intended g →
        TimeOf g ≤ time.val) ∧
      ∀ k < j.val, ∀ g, facts.val[k]? = some g → FactSatisfies rule intended g →
        TimeOf g < time.val

/-- The loop of `newest`, from what is found before the position `i`, finds the newest fact that
satisfies the rule among all the facts. -/
theorem newest_loop_best (rule : Rule) (intended : Ref) (facts : Slice Fact)
    (best : Option (Std.Usize × Std.I64)) (i : Std.Usize)
    (read : i.val ≤ facts.length) (found : NewestBefore rule intended facts i.val best) :
    newest_loop rule intended facts best i ⦃ r =>
      NewestBefore rule intended facts facts.length r ⦄ := by
  unfold newest_loop
  apply loop.spec_decr_nat (fun q => facts.length - q.2.val)
    (fun q => q.2.val ≤ facts.length ∧ NewestBefore rule intended facts q.2.val q.1)
  · rintro ⟨best, i⟩ ⟨read, found⟩
    simp only at read found ⊢
    unfold newest_loop.body
    dsimp only [Slice.len]
    split
    · rename_i below
      have inside : i.val < facts.length := by scalar_tac
      step as ⟨ fact, h_fact ⟩
      have fact_at : facts.val[i.val]? = some fact := by simp [h_fact]
      step as ⟨ satisfies, h_satisfies ⟩
      obtain ⟨nothing, something⟩ := found
      refine WP.spec_bind (Pₘ := fun r => NewestBefore rule intended facts (i.val + 1) r) ?_
        (fun best1 found1 => ?_)
      · by_cases counted : satisfies = true
        · simp only [counted, ↓reduceIte]
          have sat := h_satisfies.mp counted
          step as ⟨ time, h_time ⟩
          -- the fact at `i` becomes the best: nothing before it is newer
          have becomes : (∀ k < i.val, ∀ g, facts.val[k]? = some g →
              FactSatisfies rule intended g → TimeOf g < time.val) →
              NewestBefore rule intended facts (i.val + 1) (some (i, time)) := by
            intro older
            refine ⟨fun impossible => by simp at impossible, fun j t is_some => ?_⟩
            simp only [Option.some.injEq, Prod.mk.injEq] at is_some
            obtain ⟨rfl, rfl⟩ := is_some
            refine ⟨by omega, fact, fact_at, sat, h_time, fun k below g g_at g_sat => ?_, older⟩
            rcases Nat.lt_succ_iff_lt_or_eq.mp below with earlier | at_i
            · exact le_of_lt (older k earlier g g_at g_sat)
            · rw [at_i, fact_at] at g_at
              cases Option.some.inj g_at
              omega
          cases best with
          | none =>
            simp only [Std.bind_ok]
            refine (WP.spec_ok _).mpr (becomes fun k below g g_at g_sat => ?_)
            exact absurd g_sat (nothing rfl k below g g_at)
          | some previous =>
            obtain ⟨j, before⟩ := previous
            obtain ⟨j_below, f, f_at, f_sat, f_time, newest_so_far, first_so_far⟩ :=
              something j before rfl
            change (do
              let (best2, newer) ← (ok (some (j, before), decide (time > before)) :
                Result (Option (Std.Usize × Std.I64) × Bool))
              if newer = true then ok (some (i, time)) else ok best2) ⦃ _ => _ ⦄
            by_cases newer : time > before
            · simp only [Std.bind_ok, decide_eq_true newer]
              refine (WP.spec_ok _).mpr (becomes fun k below g g_at g_sat => ?_)
              have := newest_so_far k below g g_at g_sat
              have : before.val < time.val := by scalar_tac
              omega
            · simp only [Std.bind_ok, decide_eq_false newer]
              refine (WP.spec_ok _).mpr ⟨fun impossible => by simp at impossible,
                fun j' t is_some => ?_⟩
              simp only [Option.some.injEq, Prod.mk.injEq] at is_some
              obtain ⟨rfl, rfl⟩ := is_some
              refine ⟨by omega, f, f_at, f_sat, f_time, fun k below g g_at g_sat => ?_,
                first_so_far⟩
              rcases Nat.lt_succ_iff_lt_or_eq.mp below with earlier | at_i
              · exact newest_so_far k earlier g g_at g_sat
              · rw [at_i, fact_at] at g_at
                cases Option.some.inj g_at
                have : time.val ≤ before.val := by scalar_tac
                omega
        · simp only [counted, Bool.false_eq_true, ↓reduceIte]
          refine (WP.spec_ok _).mpr ⟨fun is_none k below g g_at g_sat => ?_,
            fun j t is_some => ?_⟩
          · rcases Nat.lt_succ_iff_lt_or_eq.mp below with earlier | at_i
            · exact nothing is_none k earlier g g_at g_sat
            · rw [at_i, fact_at] at g_at
              cases Option.some.inj g_at
              exact counted (h_satisfies.mpr g_sat)
          · obtain ⟨j_below, f, f_at, f_sat, f_time, newest_so_far, first_so_far⟩ :=
              something j t is_some
            refine ⟨by omega, f, f_at, f_sat, f_time, fun k below g g_at g_sat => ?_,
              first_so_far⟩
            rcases Nat.lt_succ_iff_lt_or_eq.mp below with earlier | at_i
            · exact newest_so_far k earlier g g_at g_sat
            · rw [at_i, fact_at] at g_at
              cases Option.some.inj g_at
              exact (counted (h_satisfies.mpr g_sat)).elim
      · step as ⟨ next, hnext ⟩
        exact ⟨by omega, by simpa [hnext] using found1, by omega⟩
    · rename_i past_end
      have at_end : i.val = facts.length := by scalar_tac
      rw [at_end] at found
      exact (WP.spec_ok _).mpr found
  · exact ⟨read, found⟩

/-- `newest` finds the newest fact that satisfies the rule, the first of those of one time. -/
theorem newest_best (rule : Rule) (intended : Ref) (facts : Slice Fact) :
    newest rule intended facts ⦃ r => NewestBefore rule intended facts facts.length r ⦄ := by
  unfold newest
  apply newest_loop_best
  · simp
  · exact ⟨fun _ k below => by simp at below, fun j time is_some => by simp at is_some⟩

/-- What `weigh` says of the signature it carries: it is the newest that satisfies the requirement,
and its time is the time of that fact; and a requirement it lets hold without one is not a
signature requirement. -/
theorem weigh_keeps (mode : Mode) (intended : Ref) (item : Item) :
    weigh mode intended item ⦃ v =>
      (∀ index time, v = Verdict.Signed index time → ∃ rule facts, item = Item.Signed rule facts ∧
        IsNewestSatisfying rule intended facts index ∧ time.val = TimeNamed facts index) ∧
      (v = Verdict.Holds → SignatureRequirements [item] = []) ⦄ := by
  unfold weigh
  step as ⟨ refusal, h_refusal ⟩
  cases refusal with
  | some why =>
    refine (WP.spec_ok _).mpr ⟨fun _ _ h => ?_, fun h => ?_⟩ <;> cases h
  | none =>
    cases item with
    | Signed rule facts =>
      simp only
      refine WP.spec_bind (newest_best rule intended facts.deref) (fun best found => ?_)
      cases best with
      | none =>
        refine (WP.spec_ok _).mpr ⟨fun _ _ h => ?_, fun h => ?_⟩ <;> cases h
      | some found_one =>
        obtain ⟨index, time⟩ := found_one
        obtain ⟨_, f, f_at, f_sat, f_time, newest_all, first⟩ := found.2 index time rfl
        refine (WP.spec_ok _).mpr ⟨fun index' time' is_signed => ?_,
          fun impossible => by cases impossible⟩
        simp only [Verdict.Signed.injEq] at is_signed
        obtain ⟨rfl, rfl⟩ := is_signed
        simp only [deref_val] at f_at newest_all first
        refine ⟨rule, facts, rfl, ⟨f, f_at, f_sat, ?_, ?_⟩, ?_⟩
        · intro k other other_at other_sat
          have := newest_all k (by
            have := (List.getElem?_eq_some_iff.mp other_at).1
            simpa [Slice.length] using this) other other_at other_sat
          omega
        · intro k below other other_at other_sat
          exact f_time ▸ first k below other other_at other_sat
        · simp [TimeNamed, f_at, f_time]
    | AcceptAnything =>
      refine (WP.spec_ok _).mpr ⟨fun _ _ h => ?_, fun _ => ?_⟩
      · cases h
      · simp [SignatureRequirements]
    | Reject =>
      refine (WP.spec_ok _).mpr ⟨fun _ _ h => ?_, fun _ => ?_⟩
      · cases h
      · simp [SignatureRequirements]
    | Unimplemented =>
      refine (WP.spec_ok _).mpr ⟨fun _ _ h => ?_, fun _ => ?_⟩
      · cases h
      · simp [SignatureRequirements]
    | Unusable =>
      refine (WP.spec_ok _).mpr ⟨fun _ _ h => ?_, fun _ => ?_⟩
      · cases h
      · simp [SignatureRequirements]

/-- What the loop of `decide` has kept after the requirements before the position `i`: the
signatures named for their signature requirements, and the oldest of their times. -/
def KeptBefore (intended : Ref) (items : Slice Item) (i : Nat) (used : alloc.vec.Vec Std.Usize)
    (signed : Std.I64) : Prop :=
  NamesTheNewest intended (SignatureRequirements (items.val.take i)) used.val ∧
  IsTheOldest signed (TimesNamed (SignatureRequirements (items.val.take i)) used.val)

/-- The signature requirements of two lists put one after the other. -/
theorem signature_requirements_append (l m : List Item) :
    SignatureRequirements (l ++ m) = SignatureRequirements l ++ SignatureRequirements m := by
  induction l with
  | nil => simp [SignatureRequirements]
  | cons item rest ih => cases item <;> simp [SignatureRequirements, ih]

/-- There are no more signature requirements than requirements. -/
theorem signature_requirements_length (l : List Item) :
    (SignatureRequirements l).length ≤ l.length := by
  induction l with
  | nil => simp [SignatureRequirements]
  | cons item rest ih => cases item <;> simp [SignatureRequirements] <;> omega

/-- The requirements before the position `i + 1` are those before `i` and the requirement `i`. -/
theorem take_next (items : List Item) (i : Nat) (item : Item) (item_at : items[i]? = some item) :
    items.take (i + 1) = items.take i ++ [item] := by
  simp [List.take_add_one, item_at]

/-- What is named for a list of requirements, one more requirement with one more signature. -/
theorem names_append (intended : Ref) (requirements : List (Rule × alloc.vec.Vec Fact))
    (used : List Std.Usize) (named : NamesTheNewest intended requirements used)
    (requirement : Rule × alloc.vec.Vec Fact) (index : Std.Usize)
    (newest : IsNewestSatisfying requirement.1 intended requirement.2 index) :
    NamesTheNewest intended (requirements ++ [requirement]) (used ++ [index]) := by
  induction requirements generalizing used with
  | nil =>
    cases used with
    | nil => simpa [NamesTheNewest] using newest
    | cons _ _ => simp [NamesTheNewest] at named
  | cons first rest ih =>
    cases used with
    | nil => simp [NamesTheNewest] at named
    | cons i more =>
      obtain ⟨rule, facts⟩ := first
      exact ⟨named.1, ih more named.2⟩

/-- A name for each requirement: as many signatures as requirements, and as many times. -/
theorem times_length (intended : Ref) (requirements : List (Rule × alloc.vec.Vec Fact))
    (used : List Std.Usize) (named : NamesTheNewest intended requirements used) :
    used.length = requirements.length ∧ (TimesNamed requirements used).length = used.length := by
  induction requirements generalizing used with
  | nil =>
    cases used with
    | nil => simp [TimesNamed]
    | cons _ _ => simp [NamesTheNewest] at named
  | cons first rest ih =>
    cases used with
    | nil => simp [NamesTheNewest] at named
    | cons i more =>
      obtain ⟨rule, facts⟩ := first
      have := ih more named.2
      simp [TimesNamed, this.1, this.2]

/-- The times named for a list of requirements, one more requirement with one more signature. -/
theorem times_append (intended : Ref) (requirements : List (Rule × alloc.vec.Vec Fact))
    (used : List Std.Usize) (named : NamesTheNewest intended requirements used)
    (requirement : Rule × alloc.vec.Vec Fact) (index : Std.Usize) :
    TimesNamed (requirements ++ [requirement]) (used ++ [index]) =
      TimesNamed requirements used ++ [TimeNamed requirement.2 index] := by
  induction requirements generalizing used with
  | nil =>
    cases used with
    | nil => simp [TimesNamed]
    | cons _ _ => simp [NamesTheNewest] at named
  | cons first rest ih =>
    cases used with
    | nil => simp [NamesTheNewest] at named
    | cons i more =>
      obtain ⟨rule, facts⟩ := first
      simp [TimesNamed, ih more named.2]

/-- The oldest of the times, with one more time: the oldest of the two, or the new time when
there was none. -/
theorem oldest_push (times : List Int) (signed signed' : Std.I64) (time : Int)
    (oldest : IsTheOldest signed times)
    (first : times = [] → signed'.val = time)
    (later : times ≠ [] → (time < signed.val → signed'.val = time) ∧
      (¬ time < signed.val → signed'.val = signed.val)) :
    IsTheOldest signed' (times ++ [time]) := by
  by_cases empty : times = []
  · right
    simp [empty, first empty]
  · obtain ⟨listed, least⟩ := oldest.resolve_left (fun ⟨e, _⟩ => empty e)
    right
    by_cases newer : time < signed.val
    · have := (later empty).1 newer
      refine ⟨by simp [this], fun t in_times => ?_⟩
      rcases List.mem_append.mp in_times with old | new
      · have := least t old
        omega
      · simp at new
        omega
    · have := (later empty).2 newer
      refine ⟨by simp [this, listed], fun t in_times => ?_⟩
      rcases List.mem_append.mp in_times with old | new
      · have := least t old
        omega
      · simp at new
        omega

/-- What a signature requirement adds to what the loop has kept: its newest signature, and the
older of its time and the oldest so far. -/
theorem kept_after_signature (intended : Ref) (items : Slice Item) (i : Nat)
    (used used2 : alloc.vec.Vec Std.Usize) (signed signed2 : Std.I64)
    (kept : KeptBefore intended items i used signed)
    (item : Item) (item_at : items.val[i]? = some item)
    (rule : Rule) (facts : alloc.vec.Vec Fact) (is_signature : item = Item.Signed rule facts)
    (index : Std.Usize) (newest : IsNewestSatisfying rule intended facts index)
    (pushed : used2.val = used.val ++ [index])
    (first : used.val = [] → signed2.val = TimeNamed facts index)
    (later : used.val ≠ [] → (TimeNamed facts index < signed.val →
        signed2.val = TimeNamed facts index) ∧
      (¬ TimeNamed facts index < signed.val → signed2.val = signed.val)) :
    KeptBefore intended items (i + 1) used2 signed2 := by
  subst is_signature
  obtain ⟨named, oldest⟩ := kept
  have lengths := times_length intended _ _ named
  have next : SignatureRequirements (items.val.take (i + 1)) =
      SignatureRequirements (items.val.take i) ++ [(rule, facts)] := by
    simp [take_next items.val i _ item_at, signature_requirements_append, SignatureRequirements]
  rw [KeptBefore, next, pushed]
  refine ⟨names_append intended _ _ named (rule, facts) index newest, ?_⟩
  rw [times_append intended _ _ named (rule, facts) index]
  refine oldest_push _ signed signed2 _ oldest (fun empty => first ?_) (fun not_empty => ?_)
  · have := lengths.2
    rw [empty] at this
    exact List.length_eq_zero_iff.mp this.symm
  · have not_nil : used.val ≠ [] := fun nil => not_empty (List.length_eq_zero_iff.mp (by
      rw [lengths.2, nil]; rfl))
    exact later not_nil

/-- The loop of `decide`, when it stops without a refusal, has kept the newest signature of each
signature requirement and the oldest of their times. -/
theorem decide_loop_keeps (mode : Mode) (intended : Ref) (items : Slice Item)
    (used : alloc.vec.Vec Std.Usize) (signed : Std.I64) (refused : Option (Std.Usize × Why))
    (i : Std.Usize) (read : i.val ≤ items.length)
    (kept : refused = none → KeptBefore intended items i.val used signed) :
    decide_loop mode intended items used signed refused i ⦃ r =>
      r.2.2 = none → KeptBefore intended items items.length r.1 r.2.1 ⦄ := by
  unfold decide_loop
  apply loop.spec_decr_nat (fun q => items.length - q.2.2.2.val)
    (fun q => q.2.2.2.val ≤ items.length ∧
      (q.2.2.1 = none → KeptBefore intended items q.2.2.2.val q.1 q.2.1))
  · rintro ⟨used, signed, refused, i⟩ ⟨read, kept⟩
    simp only at read kept ⊢
    unfold decide_loop.body
    dsimp only [Slice.len]
    split
    · split
      · rename_i below still_going
        have inside : i.val < items.length := by scalar_tac
        obtain rfl : refused = none := by simpa using still_going
        have kept := kept rfl
        step as ⟨ item, h_item ⟩
        have item_at : items.val[i.val]? = some item := by simp [h_item]
        refine WP.spec_bind (weigh_keeps mode intended item) (fun verdict keeps => ?_)
        obtain ⟨signature_kept, holds_kept⟩ := keeps
        refine WP.spec_bind (Pₘ := fun r : alloc.vec.Vec Std.Usize × Std.I64 ×
          Option (Std.Usize × Why) => r.2.2 = none →
            KeptBefore intended items (i.val + 1) r.1 r.2.1) ?_ (fun r after => ?_)
        · cases verdict with
          | Holds =>
            refine (WP.spec_ok _).mpr (fun _ => ?_)
            have nothing := holds_kept rfl
            obtain ⟨named, oldest⟩ := kept
            have next : SignatureRequirements (items.val.take (i.val + 1)) =
                SignatureRequirements (items.val.take i.val) := by
              simp [take_next items.val i.val _ item_at, signature_requirements_append, nothing]
            rw [KeptBefore, next]
            exact ⟨named, oldest⟩
          | Refuses why =>
            exact (WP.spec_ok _).mpr (fun impossible => by simp at impossible)
          | Signed index time =>
            obtain ⟨rule, facts, is_signature, newest, time_is⟩ := signature_kept index time rfl
            -- room for one more: the signatures kept are fewer than the requirements seen
            have room : used.val.length < Std.Usize.max := by
              have lengths := (times_length intended _ _ kept.1).1
              have := signature_requirements_length (items.val.take i.val)
              have := List.length_take_le i.val items.val
              have := items.property
              scalar_tac
            step as ⟨ used2, h_used2 ⟩
            have length2 : (alloc.vec.Vec.len used2).val = used.val.length + 1 := by
              simp [alloc.vec.Vec.len, h_used2]
            have one_iff : (alloc.vec.Vec.len used2) = 1#usize ↔ used.val = [] := by
              constructor
              · intro is_one
                have : (alloc.vec.Vec.len used2).val = 1 := by simp [is_one]
                exact List.length_eq_zero_iff.mp (by omega)
              · intro nil
                have : (alloc.vec.Vec.len used2).val = 1 := by simp [length2, nil]
                scalar_tac
            have keeps_after : ∀ signed2 : Std.I64,
                (used.val = [] → signed2.val = time.val) →
                (used.val ≠ [] → (time.val < signed.val → signed2.val = time.val) ∧
                  (¬ time.val < signed.val → signed2.val = signed.val)) →
                (ok (used2, signed2, none) : Result (alloc.vec.Vec Std.Usize × Std.I64 ×
                  Option (Std.Usize × Why))) ⦃ r => r.2.2 = none →
                    KeptBefore intended items (i.val + 1) r.1 r.2.1 ⦄ := by
              intro signed2 first later
              refine (WP.spec_ok _).mpr (fun _ => ?_)
              exact kept_after_signature intended items i.val used used2 signed signed2 kept item
                item_at rule facts is_signature index newest h_used2
                (fun nil => by rw [← time_is]; exact first nil)
                (fun not_nil => by rw [← time_is]; exact later not_nil)
            split
            · rename_i is_one
              simp only [Std.bind_ok]
              exact keeps_after _ (fun _ => rfl) (fun not_nil =>
                (not_nil (one_iff.mp is_one)).elim)
            · rename_i not_one
              have not_nil : used.val ≠ [] := fun nil => not_one (one_iff.mpr nil)
              split
              · rename_i earlier
                simp only [Std.bind_ok]
                exact keeps_after _ (fun nil => (not_nil nil).elim)
                  (fun _ => ⟨fun _ => rfl, fun not_earlier => (not_earlier (by scalar_tac)).elim⟩)
              · rename_i not_earlier
                simp only [Std.bind_ok]
                exact keeps_after _ (fun nil => (not_nil nil).elim)
                  (fun _ => ⟨fun earlier => (not_earlier (by scalar_tac)).elim, fun _ => rfl⟩)
        · obtain ⟨used1, signed1, refused1⟩ := r
          step as ⟨ next, hnext ⟩
          exact ⟨by omega, by simpa [hnext] using after, by omega⟩
      · rename_i below stopped
        -- a requirement refused: the answer is a refusal, nothing is claimed
        exact (WP.spec_ok _).mpr (fun is_none => by simp_all)
    · rename_i past_end
      have at_end : i.val = items.length := by scalar_tac
      rw [at_end] at kept
      exact (WP.spec_ok _).mpr kept
  · exact ⟨read, kept⟩

/-- Every requirement was looked at: the requirements before the end are all of them. -/
theorem take_all_requirements (items : Slice Item) :
    items.val.take items.length = items.val := List.take_of_length_le (by simp [Slice.length])

/-- When `decide` accepts, it names the newest signature of each signature requirement, and
the oldest of their times. -/
theorem decide_keeps (mode : Mode) (intended : Ref) (items : Slice Item) :
    velarx_policy_core.decide mode intended items ⦃ answer =>
      ∀ used signed, answer = Outcome.Accept used signed →
        NamesTheNewest intended (SignatureRequirements items.val) used.val ∧
        IsTheOldest signed (TimesNamed (SignatureRequirements items.val) used.val) ⦄ := by
  unfold velarx_policy_core.decide
  refine WP.spec_bind (decide_loop_keeps mode intended items (alloc.vec.Vec.new Std.Usize) 0#i64
    none 0#usize (by simp) (fun _ => ⟨by simp [alloc.vec.Vec.new, NamesTheNewest,
      SignatureRequirements], Or.inl ⟨by simp [alloc.vec.Vec.new,
      SignatureRequirements, TimesNamed], rfl⟩⟩)) (fun r kept => ?_)
  obtain ⟨used, signed, refused⟩ := r
  step as ⟨ empty, h_empty ⟩
  split
  · exact (WP.spec_ok _).mpr (fun _ _ impossible => by cases impossible)
  · cases refused with
    | some refusal =>
      obtain ⟨at_, why⟩ := refusal
      exact (WP.spec_ok _).mpr (fun _ _ impossible => by cases impossible)
    | none =>
      have kept := kept rfl
      unfold KeptBefore at kept
      rw [take_all_requirements] at kept
      refine WP.spec_bind (Pₘ := fun b => True) ?_ (fun must _ => ?_)
      · exact WP.spec_mono (must_be_signed_is mode) (fun _ _ => trivial)
      split
      · step as ⟨ none_kept, _ ⟩
        split
        · exact (WP.spec_ok _).mpr (fun _ _ impossible => by cases impossible)
        · refine (WP.spec_ok _).mpr (fun used' signed' is_accept => ?_)
          cases is_accept
          exact kept
      · refine (WP.spec_ok _).mpr (fun used' signed' is_accept => ?_)
        cases is_accept
        exact kept

end PolicyCore
