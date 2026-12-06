-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: small facts about lists that the proofs of several crates use, so that
-- each is proved once here and not copied into every crate (./run copies this file next to
-- Ok.lean; a crate lists `lean_lib Lists` in its lakefile.lean.in and writes `import Lists`).
-- Why it is needed: the loops of the crates go over a list place by place, and what they keep
-- true is a statement about "the first `i` elements" of it.
-- Read before this file: nothing.
-- Notation: `l.take i` is the first `i` elements of the list `l`, `l[i]` its element at the place
-- `i` (the places count from 0), `l ++ l'` is `l` and then `l'`, `w[k]?` is the element `k` if
-- there is one, `l.map f` applies `f` to every element.

/-- The first `i + 1` elements are the first `i` and then the element at the place `i`. -/
theorem take_one_more {α : Type} (l : List α) (i : Nat) (inside : i < l.length) :
    l.take (i + 1) = l.take i ++ [l[i]] := by
  rw [List.take_add_one, List.getElem?_eq_getElem inside]
  rfl

/-- Two lists have the same first `i + 1` elements exactly when they have the same first `i` and
the same element at the place `i` (both lists have a place `i`). -/
theorem equal_prefixes_grow {α : Type} (l m : List α) (i : Nat) (in_l : i < l.length)
    (in_m : i < m.length) :
    l.take (i + 1) = m.take (i + 1) ↔ l.take i = m.take i ∧ l[i] = m[i] := by
  rw [take_one_more l i in_l, take_one_more m i in_m]
  have same_length : (l.take i).length = (m.take i).length := by
    simp only [List.length_take]
    omega
  constructor
  · intro same
    have := List.append_inj same same_length
    simpa using this
  · rintro ⟨same_front, same_next⟩
    rw [same_front, same_next]

/-- The first `n` elements of `w`, each given to `f`, are the list `p` of `n` things exactly when
each place below `n` of `w` holds an element of which `f` says the element of `p` at that place. -/
theorem take_map_iff {α β : Type} (w : List α) (f : α → β) (p : List β) (n : Nat)
    (len : p.length = n) :
    (w.take n).map f = p ↔ ∀ k, k < n → (w[k]?).map f = p[k]? := by
  rw [List.ext_getElem?_iff]
  constructor
  · intro h k hk
    have := h k
    simpa [List.getElem?_map, List.getElem?_take, hk] using this
  · intro h k
    by_cases hk : k < n
    · simpa [List.getElem?_map, List.getElem?_take, hk] using h k hk
    · have : p[k]? = none := by simp; omega
      simp [List.getElem?_map, List.getElem?_take, hk, this]
