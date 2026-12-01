-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what the functions of crates/landlock-core that answer with a mask
-- return, as facts about bits: `fs_rights abi` is the mask of the first `FsRightsOfAbi abi` rights
-- (`fs_rights_ok`), and `handled`, `ruleset`, `rule` and `required` are built from it.
--
-- Why it is needed: the claims of Spec.lean say things bit by bit ("right `i` is in the rule").
-- The code is a few comparisons on the ABI and a few `&&&` and `|||` on masks.  These lemmas are
-- the bridge: with them each claim becomes a question about one bit, which Lean decides.
--
-- Read before this file: Spec.lean (`Has`, `Within`, `FsRightsOfAbi`), and lib.rs of the crate.
--
-- Notation: `∃ m, f x = ok m ∧ P m` reads "`f x` returns a mask `m` and `P m`"; `a &&& b` is
-- "in both", `a ||| b` is "in one or both"; `Fin 64` is "a bit of the mask, 0 to 63".
import LandlockCore.Spec

open Aeneas Aeneas.Std Result velarx_landlock_core

namespace LandlockCore

/-- A right is in `a &&& b` when it is in both. -/
@[simp] theorem has_and (a b : Std.U64) (i : Fin 64) : Has (a &&& b) i ↔ Has a i ∧ Has b i := by
  simp [Has]

/-- A right is in `a ||| b` when it is in one of them. -/
@[simp] theorem has_or (a b : Std.U64) (i : Fin 64) : Has (a ||| b) i ↔ Has a i ∨ Has b i := by
  simp [Has]

/-- No right is in the empty set. -/
@[simp] theorem has_zero (i : Fin 64) : ¬ Has 0#u64 i := by
  simp [Has]

/-- Two sets that have the same rights are the same number. -/
theorem eq_of_has (a b : Std.U64) (same : ∀ i, Has a i ↔ Has b i) : a = b := by
  cases a with | mk a => cases b with | mk b =>
  congr
  apply BitVec.eq_of_getElem_eq
  intro i inside
  have := same ⟨i, inside⟩
  simpa [Has] using this

/-- The masks of the table: `2^n - 1` has the rights below `n` and no other. -/
theorem has_low_bits : (∀ i : Fin 64, Has 8191#u64 i ↔ i.val < 13) ∧
    (∀ i : Fin 64, Has 16383#u64 i ↔ i.val < 14) ∧ (∀ i : Fin 64, Has 32767#u64 i ↔ i.val < 15) ∧
    (∀ i : Fin 64, Has 65535#u64 i ↔ i.val < 16) ∧ (∀ i : Fin 64, Has 131071#u64 i ↔ i.val < 17) ∧
    (∀ i : Fin 64, Has 3#u64 i ↔ i.val < 2) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩ <;> intro i <;> fin_cases i <;> simp [Has]

/-- **`fs_rights abi` is the mask of the rights of the ABI.**  It returns, and its answer has
exactly the rights below `FsRightsOfAbi abi`. -/
theorem fs_rights_ok (abi : Std.U32) :
    ∃ m, fs_rights abi = ok m ∧ ∀ i : Fin 64, Has m i ↔ i.val < FsRightsOfAbi abi.val := by
  obtain ⟨b13, b14, b15, b16, b17, -⟩ := has_low_bits
  unfold fs_rights FsRightsOfAbi
  -- one case for each of the six answers of the code, and the cases that cannot happen
  split_ifs with below1 below2 below3 below5 below9 <;> refine ⟨_, rfl, fun i => ?_⟩
  all_goals first
    | scalar_tac
    | simp
    | rw [b13 i]
    | rw [b14 i]
    | rw [b15 i]
    | rw [b16 i]
    | rw [b17 i]

/-- The constant `NET_TCP` of the crate is the two TCP rights (bits 0 and 1). -/
theorem net_tcp_is_3 : NET_TCP = 3#u64 := by
  with_unfolding_all rfl

/-- The constant `SCOPE_ALL` of the crate is the two scopes (bits 0 and 1). -/
theorem scope_all_is_3 : SCOPE_ALL = 3#u64 := by
  with_unfolding_all rfl

/-- The constant `FLOOR` of the crate is ABI 6. -/
theorem floor_is_6 : FLOOR = 6#u32 := by
  with_unfolding_all rfl

/-- **`handled abi` is what a kernel of the ABI handles.**  It returns, and its answer has
the file system rights of `fs_rights`, the TCP rights from ABI 4 and the scopes from ABI 6. -/
theorem handled_ok (abi : Std.U32) :
    ∃ k, handled abi = ok k ∧ (∀ i : Fin 64, Has k.fs i ↔ i.val < FsRightsOfAbi abi.val) ∧
      (∀ i : Fin 64, Has k.net i ↔ (4 ≤ abi.val ∧ i.val < 2)) ∧
      (∀ i : Fin 64, Has k.scope i ↔ (6 ≤ abi.val ∧ i.val < 2)) := by
  obtain ⟨b13, b14, b15, b16, b17, b3⟩ := has_low_bits
  obtain ⟨m, fs_eq, fs_bits⟩ := fs_rights_ok abi
  unfold handled
  rw [fs_eq]
  simp only [net_tcp_is_3, scope_all_is_3, Std.bind_ok]
  split_ifs <;> simp only [Std.bind_ok] <;> refine ⟨_, rfl, ?_, fun i => ?_, fun i => ?_⟩ <;> dsimp only
  all_goals first
    | exact fs_bits
    | (rw [b3 i]; scalar_tac)
    | (simp only [has_zero, false_iff]; scalar_tac)

/-- **`ruleset abi scope` is `handled abi`, with the scopes asked for.**  It returns, and its
answer has the file system and TCP rights of `handled abi`, and the scopes that are in both
`handled abi` and `scope`. -/
theorem ruleset_ok (abi : Std.U32) (scope : Std.U64) :
    ∃ r k, ruleset abi scope = ok r ∧ handled abi = ok k ∧ r.fs = k.fs ∧ r.net = k.net ∧
      ∀ i, Has r.scope i ↔ (Has k.scope i ∧ Has scope i) := by
  obtain ⟨k, handled_eq, -⟩ := handled_ok abi
  refine ⟨{ fs := k.fs, net := k.net, scope := k.scope &&& scope }, k, ?_, handled_eq, rfl, rfl, ?_⟩
  · unfold ruleset
    rw [handled_eq]
    simp only [lift, Std.bind_ok]
  · intro i
    simp

/-- **`rule abi asked` keeps the file system rights asked for that the ABI has.**  It returns:
no rule when none is left, else the rule of those. -/
theorem rule_ok (abi : Std.U32) (asked : Std.U64) :
    ∃ m, fs_rights abi = ok m ∧ (∀ i : Fin 64, Has m i ↔ i.val < FsRightsOfAbi abi.val) ∧
      rule abi asked = ok (if asked &&& m = 0#u64 then none else some (asked &&& m)) := by
  obtain ⟨m, fs_eq, fs_bits⟩ := fs_rights_ok abi
  refine ⟨m, fs_eq, fs_bits, ?_⟩
  unfold rule
  rw [fs_eq]
  simp only [lift, Std.bind_ok]
  split_ifs <;> rfl

/-- **What `required` returns, bit by bit.**  It returns, and:
- `hard` has the 13 rights of ABI 1, and with `everything` the rights of the ABI `abi` or of the
  floor if that is older, its TCP rights are `net` (none without `everything`), and its scopes are
  both of them with `everything` and `scopes`;
- `soft` has the rights of `hard` and those of the ABI `abi`, the TCP rights `net` and both scopes
  with `scopes`. -/
theorem required_ok (abi : Std.U32) (net : Std.U64) (scopes everything : Bool) :
    ∃ r, required abi net scopes everything = ok r ∧
      (∀ i : Fin 64, Has r.hard.fs i ↔
        (i.val < 13 ∨ (everything = true ∧ i.val < FsRightsOfAbi (min abi.val 6)))) ∧
      r.hard.net = (if everything then net else 0#u64) ∧
      (∀ i : Fin 64, Has r.hard.scope i ↔ (everything = true ∧ scopes = true ∧ i.val < 2)) ∧
      (∀ i : Fin 64, Has r.soft.fs i ↔ (Has r.hard.fs i ∨ i.val < FsRightsOfAbi abi.val)) ∧
      r.soft.net = net ∧
      (∀ i : Fin 64, Has r.soft.scope i ↔ (scopes = true ∧ i.val < 2)) := by
  obtain ⟨b13, -, -, -, -, b3⟩ := has_low_bits
  obtain ⟨m1, one_eq, one_bits⟩ := fs_rights_ok 1#u32
  obtain ⟨ma, abi_eq, abi_bits⟩ := fs_rights_ok abi
  obtain ⟨m6, six_eq, six_bits⟩ := fs_rights_ok 6#u32
  unfold required
  simp only [floor_is_6, scope_all_is_3]
  cases scopes <;> cases everything <;> by_cases below : abi < 6#u32 <;>
    simp only [below, ↓reduceIte, Bool.false_eq_true, one_eq, six_eq, abi_eq, lift, Std.bind_ok] <;>
    refine ⟨_, rfl, ?_⟩ <;> dsimp only
  all_goals refine ⟨fun i => ?_, ?_, fun i => ?_, fun i => ?_, ?_, fun i => ?_⟩
  all_goals first
    | rfl
    | (simp [one_bits, six_bits, abi_bits, b3, has_or, FsRightsOfAbi]; done)
    | (simp [one_bits, six_bits, abi_bits, has_or, FsRightsOfAbi]; split_ifs <;> scalar_tac)

end LandlockCore
