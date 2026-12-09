-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the claims of Spec.lean, from the results of the other files.
-- Why it is needed: Theorems.lean ties each claim to its proof here.
-- Read before this file: Resolve.lean.
-- Notation: `f x ⦃ r => P r ⦄` is "the Rust `f` returns on `x`, with no panic and no endless loop,
--    and its answer `r` satisfies `P`"; `step` goes through one line of the Rust function and
--    `scalar_tac` proves a fact about machine numbers by arithmetic; `↑x` is the number a
--    machine integer is.
import UserCore.Resolve
open Aeneas Aeneas.Std Result velarx_user_core
namespace UserCore

/-- `resolve` answers as `resolve_user` does for the user string it reads: `0` for the empty one. -/
theorem resolve_spec (passwd group user : Slice Std.U8) (ga : Slice (alloc.vec.Vec Std.U8)) (strict : Bool)
    (shortp : passwd.length < Std.Usize.max) (shortg : group.length < Std.Usize.max) :
    resolve passwd group user ga strict ⦃ r =>
      ResolvePost passwd group ga strict (UserPart (UserString user.val))
        (GroupPart (UserString user.val)) r ⦄ := by
  unfold resolve
  step as ⟨ b, hb ⟩
  by_cases empty : b = true
  · rw [if_yes empty]
    have uempty : user.val = [] := by
      have : user.length = 0 := by simpa using (hb ▸ empty : user.length = 0)
      simpa [Slice.length] using this
    step as ⟨ s, hs ⟩
    have sval : s.val = [48#u8] := by simp [hs, Std.Array.to_slice]
    have := resolve_user_spec passwd group s ga strict shortp shortg
    rw [sval] at this
    have us : UserString user.val = [48#u8] := by simp [UserString, uempty]
    rw [us]
    exact this
  · rw [if_no empty]
    have nonempty : user.val ≠ [] := by
      intro h; apply empty
      have : user.length = 0 := by simp [Slice.length, h]
      simpa using (hb ▸ this : (b = true))
    have us : UserString user.val = user.val := by simp [UserString, nonempty]
    rw [us]
    exact resolve_user_spec passwd group user ga strict shortp shortg

/-- Proof of `ResolveAlwaysReturns`: each function is shown to return by the claim about its answer. -/
theorem resolve_always_returns : ResolveAlwaysReturns := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro passwd group user ga strict ⟨a, b⟩
    exact WP.spec_mono (resolve_spec passwd group user ga strict a b) (fun _ _ => trivial)
  · intro s
    exact WP.spec_mono (parse_id_spec s) (fun _ _ => trivial)
  · intro user
    exact WP.spec_mono (split_user_spec user) (fun _ _ => trivial)
  · intro passwd who uid short
    exact WP.spec_mono (passwd_find_spec passwd who uid short) (fun _ _ => trivial)
  · intro passwd uid short
    unfold has_uid
    step with passwd_find_spec passwd none (some uid) short as ⟨ o, _ ⟩
  · intro group gid short
    exact has_gid_spec group gid short
  · intro h w
    unfold home
    rcases h with _ | h
    · by_cases w' : w = true <;> simp [w']
    · step as ⟨ b, _ ⟩
      split <;> simp

/-- An entry matches by uid exactly when it has that uid. -/
theorem matches_uid (d : List Std.U8) (k : Std.U32) (e : Passwd) :
    Matches d none (some k) e ↔ e.uid = k := by
  constructor
  · rintro (⟨n, hn, _⟩ | h)
    · cases hn
    · exact (Option.some.inj h).symm
  · intro h; exact Or.inr (by rw [h])

/-- Proof of `PasswdFindIsTheFirstMatch`. -/
theorem passwd_find_is_the_first_match : PasswdFindIsTheFirstMatch := by
  refine ⟨fun passwd who uid short => passwd_find_exact passwd who uid short, ?_⟩
  intro passwd uid short
  unfold has_uid
  refine WP.spec_bind (passwd_find_exact passwd none (some uid) short) ?_
  rintro r ⟨hiff, hnone⟩
  refine (WP.spec_ok _).mpr ?_
  cases r with
  | none =>
    have no := hnone.mp rfl
    refine ⟨fun h => by simp [core.option.Option.is_some] at h, ?_⟩
    rintro ⟨s, t, e, hl, he, hu⟩
    exact absurd ⟨s, t, e, hl, he, (matches_uid _ _ _).mpr hu⟩ no
  | some e =>
    obtain ⟨s, t, hl, he, m, _⟩ := (hiff e).mp rfl
    exact ⟨fun _ => ⟨s, t, e, hl, he, (matches_uid _ _ _).mp m⟩, fun _ => by
      simp [core.option.Option.is_some]⟩

/-- Proof of `ANumericUserKeepsItsId`. -/
theorem a_numeric_user_keeps_its_id : ANumericUserKeepsItsId := by
  intro passwd group user ga strict ⟨a, b⟩ dig
  refine WP.spec_mono (resolve_spec passwd group user ga strict a b) ?_
  intro r post res hres
  obtain ⟨notmal, _, _, _, _, _, _, hdig, _⟩ := post.2.2.2.1 res hres
  obtain ⟨parsed, _, hnone⟩ := hdig dig
  refine ⟨parsed, ?_⟩
  intro id pid noentry
  have same : id = res.uid := parsed_unique _ _ _ pid parsed
  rw [same] at noentry
  obtain ⟨r', hr, hiff, hnone'⟩ := spec_ok_eq (passwd_find_exact passwd none (some res.uid) a)
  have hfind : passwd_find passwd none (some res.uid) = ok none := by
    cases r' with
    | none => exact hr
    | some e =>
      obtain ⟨s, t, hl, he, m, _⟩ := (hiff e).mp rfl
      exact absurd ⟨s, t, e, hl, he, (matches_uid _ _ _).mp m⟩ noentry
  obtain ⟨h1, h2⟩ := hnone hfind
  exact ⟨h1, h2⟩

/-- Proof of `ANumericUserTakesTheFirstEntryOfItsUid`. -/
theorem a_numeric_user_takes_the_first_entry_of_its_uid : ANumericUserTakesTheFirstEntryOfItsUid :=
  by
  intro passwd group user ga strict ⟨a, b⟩ dig
  refine WP.spec_mono (resolve_spec passwd group user ga strict a b) ?_
  intro r post res hres e hfirst
  obtain ⟨notmal, _, _, _, _, _, _, hdig, _⟩ := post.2.2.2.1 res hres
  obtain ⟨parsed, hsome, _⟩ := hdig dig
  exact hsome e (find_of_first passwd none _ a e hfirst)

/-- Proof of `ANamedUserIsAnEntryOfTheFile`. -/
theorem a_named_user_is_an_entry_of_the_file : ANamedUserIsAnEntryOfTheFile := by
  intro passwd group user ga strict ⟨a, b⟩ nodig
  refine WP.spec_mono (resolve_spec passwd group user ga strict a b) ?_
  intro r post res hres
  obtain ⟨_, _, _, _, _, _, _, _, hnamed, _⟩ := post.2.2.2.1 res hres
  obtain ⟨nm, e, hnm, hfound, hu, hh, hg⟩ := hnamed nodig
  obtain ⟨r', hr, hfirst, _⟩ := spec_ok_eq (passwd_find_first_spec passwd (some nm) none a)
  rw [hr] at hfound
  have hr' : r' = some e := by simpa using hfound
  obtain ⟨start, stop, hl, hp, hwho, _⟩ := hfirst e hr'
  refine ⟨e, start, stop, hl, hp, ?_, hu, hh, hg⟩
  rcases hwho with ⟨n, hn, hs⟩ | hid
  · cases hn; rw [hs, hnm]
  · cases hid

/-- Proof of `ANamedUserIsTheFirstEntryOfItsName`. -/
theorem a_named_user_is_the_first_entry_of_its_name : ANamedUserIsTheFirstEntryOfItsName := by
  intro passwd group user ga strict ⟨a, b⟩ nodig notmal nm hnm
  refine WP.spec_mono (resolve_spec passwd group user ga strict a b) ?_
  intro r post
  obtain ⟨hnouser, hok⟩ :
    (¬ IsDigits (UserPart (UserString user.val)) → ¬ (UserPart (UserString user.val) = [] ∨
      GroupPart (UserString user.val) = some []) → ∀ nm : Slice Std.U8,
      nm.val = UserPart (UserString user.val) →
      (passwd_find passwd (some nm) none = ok none ↔ r = core.result.Result.Err Refusal.NoUser)) ∧
      (∀ res, r = core.result.Result.Ok res → _) := ⟨post.2.2.2.2.1, post.2.2.2.1⟩
  refine ⟨?_, ?_⟩
  · obtain ⟨r', hr, hiff, hnone⟩ := spec_ok_eq (passwd_find_exact passwd (some nm) none a)
    rw [← hnouser nodig notmal nm hnm, hr]
    constructor
    · intro h; exact hnone.mp (by simpa using h)
    · intro h
      cases r' with
      | none => rfl
      | some e =>
        obtain ⟨s, t, hl, he, m, _⟩ := (hiff e).mp rfl
        exact absurd ⟨s, t, e, hl, he, m⟩ h
  · intro res hres e hfirst
    obtain ⟨_, _, _, _, _, _, _, _, hnamed, _⟩ := hok res hres
    obtain ⟨nm', e', hnm', hfound, hu, hh, hg⟩ := hnamed nodig
    have same : nm' = nm := Slice.ext _ _ (by rw [hnm', hnm])
    subst same
    rw [find_of_first passwd _ _ a e hfirst] at hfound
    have : e = e' := by simpa using hfound
    subst this
    exact ⟨hu, hh, hg⟩

/-- Proof of `TheGroupsAreIdsOnceAndBounded`. -/
theorem the_groups_are_ids_once_and_bounded : TheGroupsAreIdsOnceAndBounded := by
  intro passwd group user ga strict ⟨a, b⟩
  refine WP.spec_mono (resolve_spec passwd group user ga strict a b) ?_
  intro r post res hres
  obtain ⟨_, hhead, hnd, hlen, hu, hg, hall, _⟩ := post.2.2.2.1 res hres
  exact ⟨hhead, hnd, hlen, hu, hg, hall⟩

/-- Proof of `WhereAGroupComesFrom`. -/
theorem where_a_group_comes_from : WhereAGroupComesFrom := by
  intro passwd group user ga strict ⟨a, b⟩
  refine WP.spec_mono (resolve_spec passwd group user ga strict a b) ?_
  intro r post res hres
  obtain ⟨_, _, _, _, _, _, _, _, _, hgp, hsrc, _, _, _⟩ := post.2.2.2.1 res hres
  exact ⟨hgp, hsrc⟩

/-- Proof of `TheGroupsAreComplete`. -/
theorem the_groups_are_complete : TheGroupsAreComplete := by
  intro passwd group user ga strict ⟨a, b⟩
  refine WP.spec_mono (resolve_spec passwd group user ga strict a b) ?_
  intro r post res hres
  obtain ⟨_, _, _, _, _, _, _, _, _, _, _, hgpc, hga, hmem, _⟩ := post.2.2.2.1 res hres
  exact ⟨hgpc, hga, hmem⟩

/-- Proof of `TheRefusalsAreOnlyThese`. -/
theorem the_refusals_are_only_these : TheRefusalsAreOnlyThese := by
  intro passwd group user ga strict ⟨a, b⟩
  refine WP.spec_mono (resolve_spec passwd group user ga strict a b) ?_
  intro r post ref href
  obtain ⟨hmal, _, herr, _, hnouser, hwhy⟩ := post
  obtain ⟨hnd, htm, hbad, hno⟩ := hwhy ref href
  rcases herr ref href with h | h | h | h
  · exact Or.inl h
  · exact Or.inr (Or.inl h)
  · subst h
    have nodig := hnd rfl
    have notmal : ¬ (UserPart (UserString user.val) = [] ∨
        GroupPart (UserString user.val) = some []) := fun m => by
      have := hmal.mpr m
      rw [href] at this; cases this
    refine Or.inr (Or.inr (Or.inl ⟨rfl, nodig, fun nm hnm => ?_⟩))
    have hfind := (hnouser nodig notmal nm hnm).mpr (by rw [href])
    obtain ⟨r', hr, _, hnone⟩ := spec_ok_eq (passwd_find_exact passwd (some nm) none a)
    rw [hr] at hfind
    have : r' = none := by simpa using hfind
    exact hnone.mp this
  · rcases h with h | ⟨w, h⟩ | ⟨w, h⟩
    · exact Or.inr (Or.inr (Or.inr (Or.inl ⟨h, htm h⟩)))
    · obtain ⟨g, hg⟩ := hbad w h
      exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inl ⟨w, g, h, hg⟩))))
    · obtain ⟨g, hg⟩ := hno w h
      exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr ⟨w, g, h, hg⟩))))

/-- Proof of `TheRefusalsOfTheUserString`. -/
theorem the_refusals_of_the_user_string : TheRefusalsOfTheUserString := by
  intro passwd group user ga strict ⟨a, b⟩
  refine WP.spec_mono (resolve_spec passwd group user ga strict a b) ?_
  intro r post
  exact ⟨post.1, post.2.1⟩

/-- Proof of `TheEmptyUserIsZero`: `resolve` of the empty string is `resolve_user` of `0`, as it is of `0`. -/
theorem the_empty_user_is_zero : TheEmptyUserIsZero := by
  intro passwd group user ga strict empty zero hzero
  unfold resolve
  have u : user.length = 0 := by simp [Slice.length, empty]
  have e : core.slice.Slice.is_empty user = ok true := by
    simp [core.slice.Slice.is_empty, u]
  have ez : core.slice.Slice.is_empty zero = ok false := by
    simp [core.slice.Slice.is_empty, Slice.length, hzero]
  have to_zero : Std.Array.to_slice (Std.Array.make 1#usize [48#u8] (by decide)) = zero :=
    Slice.ext _ _ (by simp [hzero, Std.Array.to_slice])
  rw [e, ez]
  simp [to_zero, lift]

/-- Proof of `ABadGroupAddIsRefused`: when `resolve` answers a user, every group of `group_add` names
a gid (the loop over them refuses at the first that does not). -/
theorem a_bad_group_add_is_refused : ABadGroupAddIsRefused := by
  intro passwd group user ga strict ⟨a, b⟩ ⟨k, s, hk, bad⟩
  refine WP.spec_mono (resolve_spec passwd group user ga strict a b) ?_
  intro r post
  cases r with
  | Ok res =>
    obtain ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, hadd⟩ := post.2.2.2.1 res rfl
    exact absurd (hadd k s hk) bad
  | Err ref => exact ⟨ref, rfl⟩

/-- Proof of `ABadGroupPartIsRefused`: when `resolve` answers a user, the group part names a gid. -/
theorem a_bad_group_part_is_refused : ABadGroupPartIsRefused := by
  intro passwd group user ga strict ⟨a, b⟩ ⟨g, hg, bad⟩
  refine WP.spec_mono (resolve_spec passwd group user ga strict a b) ?_
  intro r post
  cases r with
  | Ok res =>
    obtain ⟨_, _, _, _, _, _, _, _, _, hgp, _, _, _, _⟩ := post.2.2.2.1 res rfl
    exact absurd ⟨res.gid, hgp g hg⟩ bad
  | Err ref => exact ⟨ref, rfl⟩

/-- Proof of `AGroupIdIsInTheFileExactly`. -/
theorem a_group_id_is_in_the_file_exactly : AGroupIdIsInTheFileExactly :=
  fun group gid short => has_gid_exact group gid short

/-- Proof of `HomeIsChosenAsSaid`. -/
theorem home_is_chosen_as_said : HomeIsChosenAsSaid := by
  intro h w
  unfold home
  rcases h with _ | s
  · cases w <;> simp
  · by_cases hs : s.val = []
    · have u : s.length = 0 := by simp [Slice.length, hs]
      have e : core.slice.Slice.is_empty s = ok true := by simp [core.slice.Slice.is_empty, u]
      simp only [e, bind_ok, ↓reduceIte]
      refine (WP.spec_ok _).mpr ⟨fun s' hs' => ?_, fun h => by cases h⟩
      cases hs'
      exact ⟨fun _ => rfl, fun h => absurd hs h⟩
    · have u : s.length ≠ 0 := fun h => hs (by simpa [Slice.length] using h)
      have e : core.slice.Slice.is_empty s = ok false := by simp [core.slice.Slice.is_empty, u]
      simp only [e, bind_ok, Bool.false_eq_true, ↓reduceIte]
      refine (WP.spec_ok _).mpr ⟨fun s' hs' => ?_, fun h => by cases h⟩
      cases hs'
      exact ⟨fun h => absurd h hs, fun _ => rfl⟩

end UserCore
