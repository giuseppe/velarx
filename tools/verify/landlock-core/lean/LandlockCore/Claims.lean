-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the claims of Spec.lean, one theorem for each, in the
-- order of Spec.lean.
--
-- Why it is needed: ../Theorems.lean names what is proved; the proofs are here.
--
-- Read before this file: Spec.lean and Table.lean.
--
-- How a proof goes (the same for all of them): Table.lean says what each function returns, as a
-- fact about the bits of its answer (`handled_ok`, `ruleset_ok`, `rule_ok`, `required_ok`).  A
-- proof here writes the function as that answer (`rw [..., WP.spec_ok]` turns "the function
-- returns an answer that satisfies P" into "P holds of that answer"), and what is left is a
-- statement about one right `i` at a time, and about the numbers of `FsRightsOfAbi`, which Lean
-- decides (`omega`, after `unfold FsRightsOfAbi; split_ifs` makes one case of each row of the
-- table).  Nothing depends on how many bits there are: the case is for one `i`, whatever it is.
--
-- Notation: `intro` takes the "for every" or the "if" of the goal as a given; `obtain ⟨a, b⟩ := h`
-- takes `h` (an "and", or a "there is") apart; `exact` gives the proof; `omega` proves what follows
-- from the givens by arithmetic alone.
import LandlockCore.Table

open Aeneas Aeneas.Std Result velarx_landlock_core

namespace LandlockCore

/-- A later ABI has at least as many file system rights as an earlier one: the table of
`FsRightsOfAbi` only grows. -/
theorem fs_rights_of_abi_grow {a b : Nat} (later : a ≤ b) :
    FsRightsOfAbi a ≤ FsRightsOfAbi b := by
  unfold FsRightsOfAbi
  split_ifs <;> omega

/-- Every ABI from 1 on has the 13 rights of the first. -/
theorem fs_rights_of_abi_from_one {a : Nat} (has_landlock : 1 ≤ a) :
    13 ≤ FsRightsOfAbi a := by
  unfold FsRightsOfAbi
  split_ifs <;> omega

/-- The floor has 16 file system rights (bits 0 to 15), and the rights of the ABI or of the
floor, whichever is older, are among the rights of the ABI and of the floor. -/
theorem the_floor_rights (a : Nat) :
    FsRightsOfAbi 6 = 16 ∧ FsRightsOfAbi (min a 6) ≤ 16 ∧
      FsRightsOfAbi (min a 6) ≤ FsRightsOfAbi a := by
  have older := fs_rights_of_abi_grow (Nat.min_le_right a 6)
  have lower := fs_rights_of_abi_grow (Nat.min_le_left a 6)
  have floor : FsRightsOfAbi 6 = 16 := by decide
  exact ⟨floor, by omega, lower⟩

/-- **Every function returns**, for every input: each has an answer in Table.lean. -/
theorem nothing_panics : NothingPanics := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · intro abi
    obtain ⟨m, returns, -⟩ := fs_rights_ok abi
    rw [returns, WP.spec_ok]
    trivial
  · intro abi
    obtain ⟨k, returns, -⟩ := handled_ok abi
    rw [returns, WP.spec_ok]
    trivial
  · intro abi scope
    obtain ⟨r, k, returns, -⟩ := ruleset_ok abi scope
    rw [returns, WP.spec_ok]
    trivial
  · intro abi asked
    obtain ⟨m, -, -, returns⟩ := rule_ok abi asked
    rw [returns, WP.spec_ok]
    trivial
  · intro abi net scopes everything
    obtain ⟨r, returns, -⟩ := required_ok abi net scopes everything
    rw [returns, WP.spec_ok]
    trivial

/-- `handled` is the three facts of Table.lean, with no other. -/
theorem the_rights_of_each_abi : TheRightsOfEachAbi := by
  intro abi
  obtain ⟨k, returns, fs, net, scope⟩ := handled_ok abi
  rw [returns, WP.spec_ok]
  exact ⟨fs, net, scope⟩

/-- Each right of an earlier ABI is a right of the later one: the file system rights because the
table of `FsRightsOfAbi` only grows, TCP and the scopes because they start at an ABI. -/
theorem rights_grow_with_the_abi : RightsGrowWithTheAbi := by
  intro a b later
  obtain ⟨ka, returns_a, fs_a, net_a, scope_a⟩ := handled_ok a
  obtain ⟨kb, returns_b, fs_b, net_b, scope_b⟩ := handled_ok b
  rw [returns_a, WP.spec_ok, returns_b, WP.spec_ok]
  refine ⟨fun i has => ?_, fun i has => ?_, fun i has => ?_⟩
  · have := (fs_a i).mp has
    have := fs_rights_of_abi_grow later
    exact (fs_b i).mpr (by omega)
  · have := (net_a i).mp has
    exact (net_b i).mpr (by omega)
  · have := (scope_a i).mp has
    exact (scope_b i).mpr (by omega)

/-- The ruleset is `handled abi` but for the scopes, which it takes from `scope`. -/
theorem every_known_right_is_handled : EveryKnownRightIsHandled := by
  intro abi scope
  obtain ⟨r, k, returns, handled_is, fs, net, in_scope⟩ := ruleset_ok abi scope
  rw [returns, WP.spec_ok, handled_is, WP.spec_ok]
  exact ⟨fs, net, in_scope⟩

/-- `rule` answers with `asked &&& m` only when it is not 0 (`rule_ok`). -/
theorem no_rule_is_empty : NoRuleIsEmpty := by
  intro abi asked
  obtain ⟨m, -, -, returns⟩ := rule_ok abi asked
  rw [returns, WP.spec_ok]
  intro rule is_rule
  -- the rule is the one the code makes: it was not empty
  split_ifs at is_rule with empty
  cases is_rule
  exact empty

/-- A right of the rule is in `asked &&& m`: it was asked for, and `m` has the rights of the ABI. -/
theorem a_rule_is_within_the_handled : ARuleIsWithinTheHandled := by
  intro abi asked
  obtain ⟨m, -, bits, returns⟩ := rule_ok abi asked
  rw [returns, WP.spec_ok]
  intro rule is_rule i has
  split_ifs at is_rule
  cases is_rule
  obtain ⟨asked_it, handled_it⟩ := (has_and asked m i).mp has
  exact ⟨asked_it, (bits i).mp handled_it⟩

/-- A right that was asked for and the ABI has is in `asked &&& m`, so that is not 0 and the rule
is made. -/
theorem no_right_the_kernel_has_is_dropped : NoRightTheKernelHasIsDropped := by
  intro abi asked
  obtain ⟨m, -, bits, returns⟩ := rule_ok abi asked
  rw [returns, WP.spec_ok]
  intro i asked_it handled_it
  have kept : Has (asked &&& m) i := (has_and asked m i).mpr ⟨asked_it, (bits i).mpr handled_it⟩
  split_ifs with empty
  · rw [empty] at kept
    exact absurd kept (has_zero i)
  · exact ⟨_, rfl, kept⟩

/-- The rights of `hard` are those of ABI 1 and possibly more. -/
theorem the_first_rights_are_always_required : TheFirstRightsAreAlwaysRequired := by
  intro abi net scopes everything
  obtain ⟨r, returns, hard_fs, -⟩ := required_ok abi net scopes everything
  rw [returns, WP.spec_ok]
  intro i first
  exact (hard_fs i).mpr (Or.inl first)

/-- With `everything`, `hard` is the rights of the table up to the floor, `net` and the scopes;
without it, the 13 rights of ABI 1 and nothing else (a mask with no right is 0). -/
theorem the_floor_is_required : TheFloorIsRequired := by
  intro abi net scopes everything has_landlock
  obtain ⟨r, returns, hard_fs, hard_net, hard_scope, -⟩ := required_ok abi net scopes everything
  rw [returns, WP.spec_ok]
  have thirteen := fs_rights_of_abi_from_one (a := min abi.val 6) (by omega)
  refine ⟨fun every => ?_, fun files => ?_⟩
  · subst every
    refine ⟨fun i => ?_, by simpa using hard_net, fun i => ?_⟩
    · rw [hard_fs i]
      have : ¬ (i.val < 13 ∧ FsRightsOfAbi (min abi.val 6) ≤ i.val) := by omega
      simp only [true_and]
      omega
    · simpa using hard_scope i
  · subst files
    refine ⟨fun i => ?_, by simpa using hard_net, ?_⟩
    · simpa using hard_fs i
    · apply eq_of_has
      intro i
      simpa using hard_scope i

/-- A right of `hard` is in the 13 of ABI 1, or in the rights of the ABI or of the floor, so within
the 16 of the floor; TCP is within the two bits; the scopes are the two bits. -/
theorem nothing_beyond_the_floor_is_required : NothingBeyondTheFloorIsRequired := by
  intro abi net scopes everything net_is_tcp
  obtain ⟨r, returns, hard_fs, hard_net, hard_scope, -⟩ := required_ok abi net scopes everything
  obtain ⟨k, floor_returns, floor_fs, floor_net, floor_scope⟩ := handled_ok 6#u32
  have six : (6#u32).val = 6 := rfl
  rw [returns, WP.spec_ok, floor_returns, WP.spec_ok]
  refine ⟨fun i has => ?_, fun i has => ?_, fun i has => ?_⟩
  · rw [floor_fs i, six]
    have := (hard_fs i).mp has
    have := the_floor_rights abi.val
    omega
  · rw [floor_net i, six]
    rw [hard_net] at has
    split_ifs at has
    · have := net_is_tcp i has
      have := (has_low_bits.2.2.2.2.2 i).mp this
      omega
    · exact absurd has (has_zero i)
  · rw [floor_scope i, six]
    have := (hard_scope i).mp has
    omega

/-- A kernel of the floor or later handles all that `hard` has (`NothingBeyondTheFloorIsRequired`,
for a later kernel: the rights only grow); an older one lacks the scopes. -/
theorem a_refusal_is_of_an_older_kernel : ARefusalIsOfAnOlderKernel := by
  intro abi net scopes everything kernel net_is_tcp has_landlock
  obtain ⟨r, returns, hard_fs, hard_net, hard_scope, -⟩ := required_ok abi net scopes everything
  obtain ⟨k, kernel_returns, kernel_fs, kernel_net, kernel_scope⟩ := handled_ok kernel
  rw [returns, WP.spec_ok, kernel_returns, WP.spec_ok]
  constructor
  · -- a kernel of the floor or later
    intro floor_or_later refused
    apply refused
    refine ⟨fun i has => ?_, fun i has => ?_, fun i has => ?_⟩
    · rw [kernel_fs i]
      have := (hard_fs i).mp has
      have := the_floor_rights abi.val
      have := fs_rights_of_abi_grow (a := 6) (b := kernel.val) (by omega)
      omega
    · rw [kernel_net i]
      rw [hard_net] at has
      split_ifs at has
      · have := net_is_tcp i has
        have := (has_low_bits.2.2.2.2.2 i).mp this
        omega
      · exact absurd has (has_zero i)
    · rw [kernel_scope i]
      have := (hard_scope i).mp has
      omega
  · -- an older kernel handles no scope, and `hard` has the first one
    intro older every with_scopes within
    have asked : Has r.hard.scope 0 := (hard_scope 0).mpr ⟨every, with_scopes, by omega⟩
    have handled := (kernel_scope 0).mp (within.2.2 0 asked)
    omega

/-- `soft` has what `hard` has and the rights of the ABI; `hard` has at most the floor's, so a right
of the ABI after the floor is in `soft` and not in `hard`. -/
theorem later_rights_are_best_effort : LaterRightsAreBestEffort := by
  intro abi net scopes everything has_landlock
  obtain ⟨r, returns, hard_fs, hard_net, hard_scope, soft_fs, soft_net, soft_scope⟩ :=
    required_ok abi net scopes everything
  rw [returns, WP.spec_ok]
  have thirteen := fs_rights_of_abi_from_one has_landlock
  have floor := the_floor_rights abi.val
  refine ⟨fun i => ?_, fun i after_floor in_abi => ?_, fun i has => ?_, fun i has => ?_⟩
  · rw [soft_fs i, hard_fs i]
    omega
  · unfold FsRightsOfTheFloor at after_floor
    refine ⟨(soft_fs i).mpr (Or.inr in_abi), fun hard => ?_⟩
    have := (hard_fs i).mp hard
    omega
  · rw [hard_net] at has
    rw [soft_net]
    split_ifs at has
    · exact has
    · exact absurd has (has_zero i)
  · have := (hard_scope i).mp has
    exact (soft_scope i).mpr ⟨this.2.1, this.2.2⟩

end LandlockCore
