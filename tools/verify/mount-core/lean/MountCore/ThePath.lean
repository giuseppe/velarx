-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the facts about `Path` (names joined by single slashes) that the proof of
-- `beneath` needs, and nothing else: a path cut at its first slash is a name and a path, and a
-- list with no slash is a path exactly when it is a name.
--
-- Why it is needed: `beneath` reads the bytes one at a time and keeps only the length of the
-- component it is in and whether that component is only dots.  The claim (Spec.lean) says what
-- the whole list is.  These facts are the bridge: each byte read either ends the component
-- (a slash: the part before it must be a name, and the rest a path) or lengthens it.
--
-- Read before this file: MountCore/Spec.lean.
--
-- Notation: `a ++ b` is the list `a` followed by `b`; `slash :: t` is the list that begins with a
-- slash and goes on as `t`; `induction c generalizing cur` proves the statement for every `cur`
-- by going through `c`; `cases` splits on how a value was made.
import MountCore.Spec

open Aeneas Aeneas.Std Result velarx_mount_core

namespace MountCore

/-- What a path is, read the other way: one name, or a name, a slash and a path. -/
theorem path_cases {s : List Std.U8} (path : Path s) :
    Name s ∨ ∃ c rest, s = c ++ slash :: rest ∧ Name c ∧ Path rest := by
  cases path with
  | one is_name => exact Or.inl is_name
  | more is_name is_path => exact Or.inr ⟨_, _, rfl, is_name, is_path⟩

/-- A list cut at a slash that is the first one is cut in one way only: two names with no slash
that are followed by a slash and something are the same name and the same something. -/
theorem cut_at_first_slash {c cur r t : List Std.U8} (no_slash : slash ∉ c) (no_slash' : slash ∉ cur)
    (same : c ++ slash :: r = cur ++ slash :: t) : c = cur ∧ r = t := by
  induction c generalizing cur with
  | nil =>
    cases cur with
    | nil => simpa using same
    | cons x xs =>
      simp only [List.nil_append, List.cons_append, List.cons.injEq] at same
      exact absurd (by rw [← same.1]; exact List.mem_cons_self) no_slash'
  | cons x xs ih =>
    cases cur with
    | nil =>
      simp only [List.nil_append, List.cons_append, List.cons.injEq] at same
      exact absurd (by rw [same.1]; exact List.mem_cons_self) no_slash
    | cons y ys =>
      simp only [List.cons_append, List.cons.injEq] at same
      have rest := ih (fun h => no_slash (List.mem_cons_of_mem _ h))
        (fun h => no_slash' (List.mem_cons_of_mem _ h)) same.2
      rw [same.1, rest.1]
      exact ⟨rfl, rest.2⟩

/-- **A path that goes on after a slash.**  When `cur` has no slash, `cur`, a slash and `t` is a path
exactly when `cur` is a name and `t` is a path. -/
theorem path_iff_name_then_path {cur t : List Std.U8} (no_slash : slash ∉ cur) :
    Path (cur ++ slash :: t) ↔ Name cur ∧ Path t := by
  constructor
  · intro path
    rcases path_cases path with is_name | ⟨c, rest, cut, is_name, is_path⟩
    · -- a name has no slash, and this list has one
      exact absurd (by simp) is_name.2.1
    · -- the first slash is the one of the cut
      obtain ⟨rfl, rfl⟩ := cut_at_first_slash is_name.2.1 no_slash cut.symm
      exact ⟨is_name, is_path⟩
  · rintro ⟨is_name, is_path⟩
    exact Path.more is_name is_path

/-- **A path that ends.**  A list with no slash is a path exactly when it is a name. -/
theorem path_iff_name {cur : List Std.U8} (no_slash : slash ∉ cur) : Path cur ↔ Name cur := by
  constructor
  · intro path
    rcases path_cases path with is_name | ⟨c, rest, cut, _⟩
    · exact is_name
    · exact absurd (by rw [cut]; simp) no_slash
  · exact Path.one

/-- Two dots are the list of two dots exactly when there are two bytes, all dots. -/
theorem two_dots_iff (cur : List Std.U8) :
    cur = [46#u8, 46#u8] ↔ cur.length = 2 ∧ ∀ x ∈ cur, x = 46#u8 := by
  constructor
  · rintro rfl; simp
  · rintro ⟨two, dots⟩
    match cur, two with
    | [a, b], _ =>
      have a_dot := dots a (by simp)
      have b_dot := dots b (by simp)
      rw [a_dot, b_dot]

end MountCore
