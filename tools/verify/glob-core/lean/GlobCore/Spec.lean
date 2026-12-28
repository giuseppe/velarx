-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of crates/glob-core, the patterns of a build, in words and in
-- statements, with no proof.  The shell is velarx-wire (parse): it reads the text of a pattern and
-- of a name, cuts the lines of a `.containerignore` and calls the core.  This file is what a
-- reviewer reads; Lean checks the rest (the proofs are in the other files of GlobCore/, and
-- Theorems.lean ties each claim below to its proof).
--
-- Why it is needed: these patterns decide which files of a context are sent to a build.  A `*` is
-- matched by going back (a loop that could not end, or miss a match), a class has the corner cases
-- of Go's `filepath.Match`, and a walk does not look into an ignored directory unless
-- `may_take_back` says that a `!` pattern could name something in it: a wrong "no" drops a file
-- that was asked for.
--
-- Each text is a list of numbers, the code points of its characters (`Codes`).  The numbers that
-- matter: `42` is `*`, `63` `?`, `91` `[`, `93` `]`, `94` `^`, `45` `-`, `92` `\`, `33` `!`,
-- `46` `.`, `47` `/`.  A pattern of a `.containerignore` and a path are lists of components, each a
-- list of numbers (`Texts`).
--
-- What the reference is: `Match` (a pattern and a name), `Parts` (the components), `Ignored` (the
-- patterns of a file), all written below on lists, by recursion, with no position and no going
-- back.
--
-- Total correctness: each claim about a function says that it RETURNS (no panic, no overflow, no
-- index outside a slice, every loop ends) and what its answer is.  `glob` and `class` return for
-- every argument.  The functions on components need the path to have fewer than `usize::MAX`
-- components (`vec![false; n + 1]`), which every slice of vectors in a memory has.
--
-- Index.  What each claim is about:
--
--   Claimed (each for every input):
--     ClassReturns                  `class` returns, for every slice and character
--     GlobReturns                   `glob` returns, with and without classes
--     GlobIsTheReference            `glob` (one place to go back to, after the last `*`) answers yes
--                                   exactly when the recursive reference `Match` matches
--     TheClassIsGos                 `class` is `ClassOf`: what it holds and where the pattern goes on
--     AnExclamationMarkIsAMember    `[!x]` holds `!` and `x`: a `!` does not negate
--     AFirstBracketIsAMember        `[]]` holds `]`
--     ACaretNegates                 `[^x]` holds every character but `x`
--     WithoutClassesABracketIsItself  in `${NAME#pat}` and the like a `[` is itself
--     MatchPartsIsTheReference      `match_parts` (bottom-up) is `Parts`: `**` any number of
--                                   components, any other one, matched as `Match` with classes
--     IgnoredIsTheReference         `ignored`: the last pattern that matches the path or one of its
--                                   parents decides
--     MayTakeBackReturns            `may_take_back` returns
--     NothingTakenBackIsMissed      if a directory is ignored and something below it is not, then
--                                   `may_take_back` of the directory is true: a walk that does not
--                                   look into the ignored directories for which it is false drops
--                                   no file
--     ADotDotOnlyLeads              `pattern_components` returns, `..` is only at the start of the
--                                   result, and nowhere for a pattern that starts with `/`
--
--   Trusted: Charon and Aeneas (../../pins) and the models Aeneas has of the library; Lean itself.
--
--   Not claimed:
--   - that the reference is Go's `filepath.Match` or what BuildKit does: it is written here and read
--     by a reviewer.  It knowingly differs from Go: `/` is not special (the callers match one
--     component at a time), and a malformed pattern is not an error, it matches nothing (`[a`) or
--     itself (a `\` at the end);
--   - that `may_take_back` is exact: it says yes for every `!` pattern with a `*`, `?`, `[`, `]`,
--     `^` or `\`, wherever it could match.  And it says no for some `!` patterns that match below
--     the directory: those that match the directory itself too (`!a/**` for `a/b`), where the
--     directory is ignored only if a later pattern leaves it out, with all that is below.  So the
--     claim is about `ignored`, not about one pattern;
--   - that the walk asks `may_take_back` about the right directory and uses `ignored` for the right
--     paths (crates/build: context, copy), and what it does with `--exclude`;
--   - the shell: that the lines of a file are read into the patterns as Docker reads them (`#`, `!`,
--     the white space, two `**` in a row made one), that the code points are those of the text
--     (`chars`), and how a path is cut into components (`components` of the core: not claimed here);
--   - the time it takes (`glob` is at most quadratic, `match_parts` the product of the lengths).
--
-- Notation (the logic symbols and `f x ⦃ r => P r ⦄` are in tools/verify/README.md), here the rest:
--   `decide P` the boolean that is true exactly when `P`; `o.map f` applies `f` inside a `some`.
import Proved
import Extracted.Funs
open Aeneas Aeneas.Std Result velarx_glob_core
namespace GlobCore

/-- The code points of a slice. -/
def Codes (s : Slice Std.U32) : List Nat := s.val.map (·.val)

/-- The components of a path or a pattern, each its code points. -/
def Texts (s : Slice (alloc.vec.Vec Std.U32)) : List (List Nat) :=
  s.val.map (fun v => v.val.map (·.val))

/-- The patterns of a `.containerignore`: the components and whether it is negated (`!`). -/
def Patterns (s : Slice (alloc.vec.Vec (alloc.vec.Vec Std.U32) × Bool)) :
    List (List (List Nat) × Bool) :=
  s.val.map (fun x => (x.1.val.map (fun v => v.val.map (·.val)), x.2))

/-! ## The reference of a pattern and a name -/

/-- The items of a class after the first, up to its `]`: whether one holds `c`, and the pattern
after the `]`.  `none`: there is no `]`.  An item is a character, or a range `a-z` when a `-` and a
character other than `]` follow. -/
def Items (c : Nat) : List Nat → Option (Bool × List Nat)
  | [] => none
  | lo :: 45 :: hi :: rest =>
    if lo = 93 then some (false, 45 :: hi :: rest)
    else if hi = 93 then (Items c (45 :: hi :: rest)).map (fun r => (decide (lo = c) || r.1, r.2))
    else (Items c rest).map (fun r => (decide (lo ≤ c ∧ c ≤ hi) || r.1, r.2))
  | x :: rest =>
    if x = 93 then some (false, rest)
    else (Items c rest).map (fun r => (decide (x = c) || r.1, r.2))

/-- The first item of a class, where a `]` is a character, and those after it. -/
def FirstItem (c : Nat) : List Nat → Option (Bool × List Nat)
  | [] => none
  | lo :: 45 :: hi :: rest =>
    if hi = 93 then (Items c (45 :: hi :: rest)).map (fun r => (decide (lo = c) || r.1, r.2))
    else (Items c rest).map (fun r => (decide (lo ≤ c ∧ c ≤ hi) || r.1, r.2))
  | x :: rest => (Items c rest).map (fun r => (decide (x = c) || r.1, r.2))

/-- The class whose `[` comes before `t`: whether it matches `c` (a `^` negates it) and the pattern
after it; `none` if it is not a class. -/
def ClassOf (c : Nat) : List Nat → Option (Bool × List Nat)
  | 94 :: t => (FirstItem c t).map (fun r => (!r.1, r.2))
  | t => FirstItem c t

/-- What the start of a pattern that is not a `*` makes of the character `c`: the pattern left if it
matches it. -/
def One (classes : Bool) (c : Nat) : List Nat → Option (List Nat)
  | [] => none
  | 63 :: p => some p
  | 91 :: p =>
    if classes then
      match ClassOf c p with
      | some (true, rest) => some rest
      | _ => none
    else if 91 = c then some p else none
  | 92 :: x :: p => if x = c then some p else none
  | x :: p => if x = c then some p else none

/-- The pattern matches all of the name: a `*` stands for nothing or for one character more, any
other start of the pattern takes one character (`One`). -/
inductive Match (classes : Bool) : List Nat → List Nat → Prop
  | nil : Match classes [] []
  | starNone {p s : List Nat} : Match classes p s → Match classes (42 :: p) s
  | starMore {p s : List Nat} {c : Nat} : Match classes (42 :: p) s → Match classes (42 :: p) (c :: s)
  | one {p r s : List Nat} {c : Nat} : p.head? ≠ some 42 → One classes c p = some r →
      Match classes r s → Match classes p (c :: s)

/-! ## The reference of the patterns of a `.containerignore` -/

/-- The component `**`. -/
def Any : List Nat := [42, 42]

/-- The components of a pattern match all those of a path: `**` any number of them, any other
component one, which it matches as `Match` with classes. -/
inductive Parts : List (List Nat) → List (List Nat) → Prop
  | nil : Parts [] []
  | anyNone {p s : List (List Nat)} : Parts p s → Parts (Any :: p) s
  | anyMore {p s : List (List Nat)} {c : List Nat} : Parts (Any :: p) s → Parts (Any :: p) (c :: s)
  | one {p s : List (List Nat)} {q c : List Nat} : q ≠ Any → Match true q c → Parts p s →
      Parts (q :: p) (c :: s)

/-- The pattern matches the path or one of its parents (not the root). -/
def Hits (p path : List (List Nat)) : Prop :=
  ∃ k, 0 < k ∧ k ≤ path.length ∧ Parts p (path.take k)

/-- The last pattern that hits the path leaves it out: it is not negated. -/
def Ignored (patterns : List (List (List Nat) × Bool)) (path : List (List Nat)) : Prop :=
  ∃ before pat after, patterns = before ++ (pat, false) :: after ∧ Hits pat path ∧
    ∀ q ∈ after, ¬ Hits q.1 path

/-! ## The claims -/

def ClassReturns : Prop :=
  ∀ (p : Slice Std.U32) (c : Std.U32), «class» p c ⦃ _ => True ⦄

def GlobReturns : Prop :=
  ∀ (p n : Slice Std.U32) (classes : Bool), glob p n classes ⦃ _ => True ⦄

def GlobIsTheReference : Prop :=
  ∀ (p n : Slice Std.U32) (classes : Bool),
    glob p n classes ⦃ r => r = true ↔ Match classes (Codes p) (Codes n) ⦄

/-- `p` is the pattern from the `[` on; `len` is the length of the class. -/
def TheClassIsGos : Prop :=
  ∀ (p : Slice Std.U32) (c : Std.U32), «class» p c ⦃ r =>
    match r with
    | none => ClassOf c.val (Codes p).tail = none
    | some (m, len) => ClassOf c.val (Codes p).tail = some (m, (Codes p).drop len.val) ∧
        len.val ≤ p.length ⦄

def AnExclamationMarkIsAMember : Prop :=
  ∀ (p n : Slice Std.U32) (x c : Nat), Codes p = [91, 33, x, 93] → Codes n = [c] → x ≠ 93 →
    glob p n true ⦃ r => r = true ↔ c = 33 ∨ c = x ⦄

def AFirstBracketIsAMember : Prop :=
  ∀ (p n : Slice Std.U32) (c : Nat), Codes p = [91, 93, 93] → Codes n = [c] →
    glob p n true ⦃ r => r = true ↔ c = 93 ⦄

def ACaretNegates : Prop :=
  ∀ (p n : Slice Std.U32) (x c : Nat), Codes p = [91, 94, x, 93] → Codes n = [c] →
    glob p n true ⦃ r => r = true ↔ c ≠ x ⦄

def WithoutClassesABracketIsItself : Prop :=
  ∀ (p n : Slice Std.U32) (q : List Nat), Codes p = 91 :: q →
    glob p n false ⦃ r => r = true ↔ ∃ t, Codes n = 91 :: t ∧ Match false q t ⦄

def MatchPartsIsTheReference : Prop :=
  ∀ (p s : Slice (alloc.vec.Vec Std.U32)), s.length < Std.Usize.max →
    match_parts p s ⦃ r => r = true ↔ Parts (Texts p) (Texts s) ⦄

def IgnoredIsTheReference : Prop :=
  ∀ (patterns : Slice (alloc.vec.Vec (alloc.vec.Vec Std.U32) × Bool))
    (path : Slice (alloc.vec.Vec Std.U32)), path.length < Std.Usize.max →
    ignored patterns path ⦃ r => r = true ↔ Ignored (Patterns patterns) (Texts path) ⦄

def MayTakeBackReturns : Prop :=
  ∀ (patterns : Slice (alloc.vec.Vec (alloc.vec.Vec Std.U32) × Bool))
    (dir : Slice (alloc.vec.Vec Std.U32)), may_take_back patterns dir ⦃ _ => True ⦄

/-- `path` is `dir` and then the components `below`. -/
def NothingTakenBackIsMissed : Prop :=
  ∀ (patterns : Slice (alloc.vec.Vec (alloc.vec.Vec Std.U32) × Bool))
    (dir path : Slice (alloc.vec.Vec Std.U32)) (below : List (List Nat)),
    path.length < Std.Usize.max → Texts path = Texts dir ++ below →
    ignored patterns dir = ok true → ignored patterns path = ok false →
    may_take_back patterns dir = ok true

def ADotDotOnlyLeads : Prop :=
  ∀ (pat : Slice Std.U32), pattern_components pat ⦃ r =>
    ∃ (k : Nat) (rest : List (List Nat)),
      r.val.map (fun v => v.val.map (·.val)) = List.replicate k [46, 46] ++ rest ∧
      [46, 46] ∉ rest ∧ ((Codes pat).head? = some 47 → k = 0) ⦄

end GlobCore
