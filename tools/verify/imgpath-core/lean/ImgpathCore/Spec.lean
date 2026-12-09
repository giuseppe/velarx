-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of crates/imgpath-core, the paths in the tree of the image
-- of a base that a build reads, in words and in statements, with no proof.  The shell is
-- velarx-core (services/build/imagetree and copystep): it asks the tree what the walk wants to
-- know.  This file is what a reviewer reads; Lean checks the rest (the proofs are in the other
-- files of ImgpathCore/, and Theorems.lean ties each claim below to its proof).
--
-- Why it is needed: the links of a base image come from an image nobody vouched for.  A COPY
-- or an ADD resolves its source and its destination in that image, following its links, and writes
-- to the path it finds: a link `../../../etc` or a loop of links must not leave the root of the
-- image or keep the build for ever.  The tests of the crate (src/tests.rs) run the walk over
-- 320000 random paths of random trees against a plain model; each claim below is for EVERY tree.
--
-- The tree is not in the crate.  A walk (`Walk`) is a state machine: `step` says what to look up
-- (a name in the directory of a node) or that the path is done, and the shell answers `missing`,
-- `found` or `link`.  The claims are about what the walk does with ANY answers (`Oracle`: for each
-- node and name, nothing, a node or a link), so they hold whatever the images hold.
--
-- Total correctness: each claim about a function says that it RETURNS (no panic, no overflow, no
-- index outside a vector, every loop ends) and what its answer is.  The only assumption is the room
-- of a buffer: the path and each target of a link are at most `usize::MAX / 128` bytes (`Small`),
-- so that the text of a walk (the path and at most 40 targets) fits.
--
-- Index.  What each claim is about:
--
--   Claimed (each for every input):
--
--   The walk
--     EveryCallKeepsTheWalkSound         `Walk::new`, `step`, `missing`, `found` and `link` return on a
--                                        sound walk and leave a sound one, in any order of calls
--     TheResolvedPathIsClean             the path of a walk is `/` or `/a/b/c`, each component not
--                                        empty, not `.`, not `..` and with no `/`: so it never goes above
--                                        the root; it is exactly the components so far
--     ADotDotTakesOneComponentOff        a `..` takes the last component off, and stays at the root
--     AtMostFortyLinks                   `link` is refused exactly when nothing was asked or 40 links
--                                        were followed; the count never goes over 40
--     ADrivenWalkKeepsItsShape           over ANY tree, every state a driven walk reaches is sound: a
--                                        clean path, at most 40 links (the SHAPE of the result only)
--     TheWalkIsTheReference              over ANY tree, every state a driven walk reaches is a configuration
--                                        of a reference resolution written on lists of components (a
--                                        relative link read in the directory it is in, an absolute one from
--                                        the root, `..` clamped at the root, a missing name kept): the walk
--                                        RESOLVES the links as the reference says
--     TheEndOfTheWalkIsTheEndOfTheReference  when the walk is done, the reference has nothing left to
--                                        read and the same components; the path is those components
--     ARefusedLinkIsTheErrorOfTheReference  a refused link is the reference's forty-first link
--     TheReferenceIsOneRun               the reference has one step at most from a configuration
--     TheWalkEnds                        over any tree, no driven run goes on for ever (a loop of links
--                                        ends with the refusal of the 41st)
--
--   The destination and the paths of a COPY
--     ADestinationFollowsALinkOnlyToADirectory  `dest`: a link in the last component is followed only
--                                        to a directory; to a file or to nothing it is replaced
--     ContextRelativeKeepsTheKeptComponents  `context_relative` answers none exactly when a component
--                                        is `..`, else the components not empty and not `.`, joined by `/`
--     ContextRelativeStaysInside         what it answers is never absolute and has no empty, `.` or
--                                        `..` component
--     ThePivotIsAtMostTheComponents      `pivot` counts at most the components that are not empty
--
--   Trusted: Charon and Aeneas (../../pins) and the models Aeneas has of the library; Lean itself.
--
--   Not claimed:
--   - that the shell (crates/core/src/services/build/imagetree.rs) asks the tree what the walk asks and
--     answers what the tree holds: a node that is a link answered as a node, or a name answered for
--     another one, is not seen here.  `TheWalkIsTheReference` is for the answers of any tree
--     (`Oracle`), so it holds for the tree the shell reads when the shell answers truly; that it does
--     is tested (the model tests of the crate; the old and the new code compared on 160000 paths of
--     4000 random trees; a test of `resolve_dest` over generated trees), not proved;
--   - that the reference is what the kernel does.  It is the resolution of an in-root resolver (as Go's
--     securejoin), and it KNOWINGLY differs from Linux in four ways: (a) a link with an EMPTY target
--     disappears and resolves as its own directory (`Comps [] = []`; Linux: no such file); (b) a trailing
--     `/` on a target or a path does not force a directory (`Comps` drops the empty components: a link to
--     `f/` with `f` a file resolves to `/f`); (c) a regular file in the MIDDLE of a path acts as a missing
--     name (`f/x` is kept, `f/..` gives the parent; Linux: not a directory); (d) a `..` after a missing
--     component is lexical (it takes the missing component off).  The reference is written here and read
--     by a reviewer; Examples.lean runs it on five trees traced by hand;
--   - `dest` (the choice of a destination) is a decision table of the kind of the last component and of
--     what its link resolves to; that the shell fills `last` and `target_dir` with the right questions
--     (`resolve_dest`) is tested, not proved;
--   - `glob_in_tree`: its pattern is cut and matched by the shell (`fnmatch` of the build parser),
--     and the paths it builds are built by the shell from the names of the tree and the components of
--     the pattern; they are resolved again by `resolve_in_tree`, whose claims hold, but nothing is
--     claimed of the list itself; `resolve_dest` takes its literal path from `clean_path`
--     (crates/path), which is not part of this crate;
--   - the other resolutions of paths of an image, outside the core (not escapes, pre-existing):
--     `COPY --from=<image>` sources (`StoppedView::stat` and `archive`, and `velarx_wire::cp::walk`, of
--     crates/graph/src/cpview.rs, over the in-memory tree and an empty upper directory) and
--     `RUN --mount from=<image>` (`image_dir`, `MergedTree::resolve`, which follows no link: a directory
--     becomes an image mount with a sub path resolved elsewhere, anything else goes to `cp::walk`);
--   - what the copy does with the paths: `parts` (crates/core/src/services/build/copy.rs) drops the empty
--     and `.` components but not `..`, so the containment of a copy below its upper directory rests on every
--     destination being clean (the walk, `clean_path`, `context_relative` for --parents); `open_path`
--     refuses a `..` as a second guard, tested, not proved;
--   - `url_file_name` (it is made safe by its last check, whatever the decoding does);
--   - the UTF-8 of the names: the shell reads them as it can, a name it cannot read is missing.
--
-- Notation (the logic symbols and `f x ⦃ r => P r ⦄` are in tools/verify/README.md), here the rest:
--   `Bytes l` the numbers (0 to 255) of a list of bytes; `Piece text a b` the bytes of `text` from
--   the place `a` to the place `b`; `CutsAt p cs` says `cs` are the components of the text `p`, cut
--   at its `/`; `Joined cs` the components each written after a `/`; `Relative cs` the components
--   that are kept (`Kept`: not empty, not `.`, not `..`) written with a `/` between them;
--   `Sound w` what a walk keeps (below); `Turn T w' w` and `Drive T w w'`, the turns of a shell that
--   drives a walk over the tree `T`; `Reach T path root w` the states that driving reaches;
--   `Acc (Turn T) w` says that every run of turns that starts at `w` ends.
import Proved
import Extracted.Funs
open Aeneas Aeneas.Std Result velarx_imgpath_core
namespace ImgpathCore

/-- The numbers (0 to 255) of a list of bytes. -/
def Bytes (l : List Std.U8) : List Nat := l.map (·.val)

/-- The bytes of a text between two places. -/
def Piece (text : List Nat) (start stop : Nat) : List Nat := (text.drop start).take (stop - start)

/-- The components written after a `/` each. -/
def Joined (cs : List (List Nat)) : List Nat := cs.flatMap (fun c => 47 :: c)

/-- A component of a clean path: not empty, no `/`, not `.`, not `..`. -/
def IsComponent (c : List Nat) : Prop := c ≠ [] ∧ 47 ∉ c ∧ c ≠ [46] ∧ c ≠ [46, 46]

/-- A clean absolute path: `/`, or components each after a `/`. -/
def IsCleanPath (p : List Nat) : Prop :=
  p = [47] ∨ ∃ cs, cs ≠ [] ∧ (∀ c ∈ cs, IsComponent c) ∧ p = Joined cs

/-- The text of a walk. -/
def TextOf (w : Walk) : List Nat := Bytes w.text.val

/-- A range of a text that is a component of a clean path. -/
def CleanSpan (text : List Nat) (s : Span) : Prop :=
  s.start.val < s.end.val ∧ s.end.val ≤ text.length ∧ IsComponent (Piece text s.start s.end)

/-- A range of a text. -/
def SpanOk (n : Nat) (s : Span) : Prop := s.start.val ≤ s.end.val ∧ s.end.val ≤ n

/-- The bytes still to read. -/
def PendingLen (w : Walk) : Nat :=
  ((w.todo.val.take w.pending.val).map (fun s => s.end.val - s.start.val)).sum

/-- The bytes of the components so far. -/
def NamesLen (w : Walk) : Nat :=
  ((w.names.val.take w.depth.val).map (fun p => p.name.end.val - p.name.start.val)).sum

/-- The bytes of the component asked about. -/
def CurLen (w : Walk) : Nat :=
  match w.cur with
  | none => 0
  | some s => s.end.val - s.start.val

/-- The components so far, as bytes. -/
def Components (w : Walk) : List (List Nat) :=
  (w.names.val.take w.depth.val).map (fun p => Piece (TextOf w) p.name.start p.name.end)

/-- What a walk keeps whatever is called on it, but the account of the bytes. -/
structure Shape (w : Walk) : Prop where
  pending_le : w.pending.val ≤ w.todo.val.length
  todo_ok : ∀ s ∈ w.todo.val.take w.pending.val, SpanOk w.text.val.length s
  depth_le : w.depth.val ≤ w.names.val.length
  names_ok : ∀ p ∈ w.names.val.take w.depth.val, CleanSpan (TextOf w) p.name
  cur_ok : ∀ s, w.cur = some s → CleanSpan (TextOf w) s
  links_le : w.links.val ≤ 40
  todo_len : w.todo.val.length ≤ w.links.val + 1
  names_len : w.names.val.length ≤ w.text.val.length
  text_len : w.text.val.length ≤ (w.links.val + 1) * (Std.Usize.max / 128)

/-- What a walk keeps whatever is called on it: the bytes of the components so far, of the text
still to read and of the component asked about are bytes of the text (so each is read once). -/
structure Sound (w : Walk) : Prop extends Shape w where
  used : NamesLen w + PendingLen w + CurLen w ≤ w.text.val.length

/-- `cs` are the components of the text, cut at its `/`: between two `/`, before the first and after
the last, so there is always one more than the `/`. -/
inductive CutsAt : List Nat → List (List Nat) → Prop
  | last {c : List Nat} : 47 ∉ c → CutsAt c [c]
  | next {c rest : List Nat} {cs : List (List Nat)} : 47 ∉ c → CutsAt rest cs →
      CutsAt (c ++ 47 :: rest) (c :: cs)

/-- `t` is `cs` written, each component followed by a `/`: the components of a path but the last. -/
inductive CutsAtAll : List Nat → List (List Nat) → Prop
  | nil : CutsAtAll [] []
  | cons {c rest : List Nat} {cs : List (List Nat)} : 47 ∉ c → CutsAtAll rest cs →
      CutsAtAll (c ++ 47 :: rest) (c :: cs)

/-- The components a COPY keeps of a source: not empty, not `.`, not `..`. -/
def Kept (c : List Nat) : Prop := c ≠ [] ∧ c ≠ [46] ∧ c ≠ [46, 46]

instance : DecidablePred Kept := fun c => inferInstanceAs (Decidable (c ≠ [] ∧ c ≠ [46] ∧ c ≠ [46, 46]))

/-- The components kept, written with a `/` between them. -/
def Relative (cs : List (List Nat)) : List Nat := List.intercalate [47] (cs.filter (fun c => decide (Kept c)))

/-- What a shell may answer when the walk asks about a name in the directory of a node. -/
inductive Ans where
  | missing : Ans
  | found : Std.Usize → Ans
  | link : Slice Std.U8 → Ans

/-- A tree: what each name of each directory is (it knows nothing but the node and the bytes of
the name, as a real tree does). -/
abbrev Oracle := Std.Usize → List Nat → Ans

/-- One turn of the shell that drives a walk with the tree `T`: a step that asks nothing, or a step
that looks a name up and the answer the tree gives (a link that is refused ends the walk: no turn). -/
inductive Drive (T : Oracle) : Walk → Walk → Prop where
  | again {w w' : Walk} : w.step = ok (Step.Again, w') → Drive T w w'
  | missing {w w1 w' : Walk} {p : Std.Usize} {n : Span} :
      w.step = ok (Step.Look p n, w1) →
      T p (Piece (TextOf w1) n.start n.end) = Ans.missing →
      w1.missing = ok w' → Drive T w w'
  | found {w w1 w' : Walk} {p : Std.Usize} {n : Span} {k : Std.Usize} :
      w.step = ok (Step.Look p n, w1) →
      T p (Piece (TextOf w1) n.start n.end) = Ans.found k →
      w1.found k = ok w' → Drive T w w'
  | link {w w1 w' : Walk} {p : Std.Usize} {n : Span} {t : Slice Std.U8} :
      w.step = ok (Step.Look p n, w1) →
      T p (Piece (TextOf w1) n.start n.end) = Ans.link t →
      w1.link t = ok (true, w') → Drive T w w'

/-- `w'` follows `w` in a driven run, `w` being sound. -/
def Turn (T : Oracle) (w' w : Walk) : Prop := Sound w ∧ Drive T w w'

/-- The states a shell can bring a walk to, driving it over the tree `T` from the start. -/
inductive Reach (T : Oracle) (path : Slice Std.U8) (root : Std.Usize) : Walk → Prop where
  | start {w : Walk} : Walk.new path root = ok w → Reach T path root w
  | turn {w w' : Walk} : Reach T path root w → Drive T w w' → Reach T path root w'

/-! ### The reference: how a path is resolved in a tree

Written without the walk: the components still to read and the components so far, one step at a
time.  A component that is not empty is read in the directory of the last component so far (the
root at the start): `.` is nothing, `..` takes the last component off (nothing at the root), a name
the tree has not is kept as it is, and so is what is below it; a name the tree has as a node is
kept with the node; a name that is a link is replaced by the components of its target, read in the
directory the link is in (from the root when the target begins with `/`).  The forty-first link is
an error. -/

/-- The text `l` after the bytes `acc` (the last first), cut at its `/`: between two `/`, before
the first and after the last, so there is always one more than the `/`. -/
def CutsFrom : List Nat → List Nat → List (List Nat)
  | [], acc => [acc.reverse]
  | x :: xs, acc => if x = 47 then acc.reverse :: CutsFrom xs [] else CutsFrom xs (x :: acc)

/-- The components of a text, cut at its `/`, the empty ones left out (`CutsAt` says the same in
relation form; this one can be run). -/
def Comps (l : List Nat) : List (List Nat) :=
  (CutsFrom l []).filter (fun c => decide (c ≠ []))

/-- A component so far, and the node it is in the tree (none: it is not in the tree). -/
abbrev Entry := List Nat × Option Std.Usize

/-- Where a resolution is: the components so far, those still to read, the links followed. -/
structure Conf where
  stack : List Entry
  todo : List (List Nat)
  links : Nat
deriving DecidableEq

/-- The node a name is looked up in: the root, or the node of the last component (none: it is
not in the tree). -/
def ParentNode (root : Std.Usize) (st : List Entry) : Option Std.Usize :=
  match st.getLast? with
  | none => some root
  | some e => e.2

/-- One step of the reference. -/
inductive RStep (T : Oracle) (root : Std.Usize) : Conf → Conf → Prop where
  | dot {st rest l} : RStep T root ⟨st, [46] :: rest, l⟩ ⟨st, rest, l⟩
  | up {st rest l} : RStep T root ⟨st, [46, 46] :: rest, l⟩ ⟨st.dropLast, rest, l⟩
  | lost {st c rest l} : IsComponent c → ParentNode root st = none →
      RStep T root ⟨st, c :: rest, l⟩ ⟨st ++ [(c, none)], rest, l⟩
  | missing {st c rest l p} : IsComponent c → ParentNode root st = some p → T p c = Ans.missing →
      RStep T root ⟨st, c :: rest, l⟩ ⟨st ++ [(c, none)], rest, l⟩
  | found {st c rest l p k} : IsComponent c → ParentNode root st = some p → T p c = Ans.found k →
      RStep T root ⟨st, c :: rest, l⟩ ⟨st ++ [(c, some k)], rest, l⟩
  | link {st c rest l p t} : IsComponent c → ParentNode root st = some p →
      T p c = Ans.link t → l < 40 →
      RStep T root ⟨st, c :: rest, l⟩
        ⟨if (Bytes t.val).head? = some 47 then [] else st, Comps (Bytes t.val) ++ rest, l + 1⟩

/-- The error of the reference: a forty-first link. -/
inductive RErr (T : Oracle) (root : Std.Usize) : Conf → Prop where
  | link {st c rest p t} : IsComponent c → ParentNode root st = some p →
      T p c = Ans.link t → RErr T root ⟨st, c :: rest, 40⟩

/-- The components so far of a walk, with their nodes. -/
def Entries (w : Walk) : List Entry :=
  (w.names.val.take w.depth.val).map (fun p => (Piece (TextOf w) p.name.start p.name.end, p.node))

/-- The components still to read of a walk, the last range first. -/
def Rest (w : Walk) : List (List Nat) :=
  ((w.todo.val.take w.pending.val).reverse).flatMap
    (fun s => Comps (Piece (TextOf w) s.start s.end))

/-- The walk `w` is where the reference `c` is. -/
def Agrees (w : Walk) (c : Conf) : Prop :=
  Entries w = c.stack ∧ Rest w = c.todo ∧ w.links.val = c.links ∧ w.cur = none ∧ Sound w

/-! ### The claims -/

/-- The room of a buffer: the path and each target of a link are at most a hundred and twenty-eighth
of the address space (so that the text of a walk, with at most 40 targets, fits). -/
abbrev Small (n : Nat) : Prop := n ≤ Std.Usize.max / 128

/-- **Every call keeps a walk sound.**  `Walk.new` makes a sound walk of a path of reasonable
size; `step`, `missing`, `found` and `link` return on a sound walk (no panic, no overflow, no
index outside a vector) and leave a sound one, whatever the shell does with them and in whatever
order (an answer with nothing asked changes nothing; a `link` is given a target of reasonable
size).  `Sound` says, among others: the components so far are each a range of the text that is not
empty, is not `.` or `..` and has no `/`; no more than 40 links were followed.

NOT said: that the shell asks the tree what the walk asked; that what it answers is true. -/
def EveryCallKeepsTheWalkSound : Prop :=
  (∀ (path : Slice Std.U8) (root : Std.Usize), Small path.length →
    Walk.new path root ⦃ w => Sound w ⦄) ∧
  (∀ w : Walk, Sound w → w.step ⦃ r => Sound r.2 ⦄) ∧
  (∀ w : Walk, Sound w → w.missing ⦃ w' => Sound w' ⦄) ∧
  (∀ (w : Walk) (k : Std.Usize), Sound w → w.found k ⦃ w' => Sound w' ⦄) ∧
  (∀ (w : Walk) (t : Slice Std.U8), Sound w → Small t.length → w.link t ⦃ r => Sound r.2 ⦄)

/-- **The path of a walk is clean, so it is inside the root.**  For a sound walk, `resolved`
returns, and the path it gives is `/` or `/a/b/c`: every component is not empty, has no `/`, is
not `.` and is not `..`.  No path made so can name a place above the root of the image.  The path
is exactly the components so far, each after a `/`.

NOT said: that it is the path the tree resolves to (that is `TheWalkIsTheReference`). -/
def TheResolvedPathIsClean : Prop :=
  ∀ w : Walk, Sound w →
    w.resolved ⦃ out =>
      Bytes out.val = (if Components w = [] then [47] else Joined (Components w)) ∧
      IsCleanPath (Bytes out.val) ⦄

/-- **A `..` takes one component off, and stops at the root.**  When the next thing to read is a
component `..` (the piece of the text that begins the last pending range and ends at its first
`/` or at its end), `step` answers nothing to ask, leaves the components as they are and takes
the last one off: the number of components goes down by one, and stays 0 at the root.

NOT said: what the components are (the path of a walk is `TheResolvedPathIsClean`). -/
def ADotDotTakesOneComponentOff : Prop :=
  ∀ (w : Walk), Sound w → ∀ (top : Span) (e : Nat), 1 ≤ w.pending.val →
    w.todo.val[w.pending.val - 1]? = some top → top.start.val < top.end.val →
    top.start.val ≤ e → e ≤ top.end.val → 47 ∉ Piece (TextOf w) top.start e →
    (e < top.end.val → (TextOf w)[e]? = some 47) →
    Piece (TextOf w) top.start e = [46, 46] →
    w.step ⦃ r => r.1 = Step.Again ∧ r.2.names = w.names ∧ r.2.depth.val = w.depth.val - 1 ⦄

/-- **At most 40 links.**  On a sound walk, `link` is refused (it returns `false` and changes
nothing) exactly when nothing was asked or 40 links were followed already; otherwise it follows
the link (`true`), counts it, and the count never goes over 40.

NOT said: where the target is read (that is `TheWalkIsTheReference`). -/
def AtMostFortyLinks : Prop :=
  ∀ (w : Walk) (t : Slice Std.U8), Sound w → Small t.length →
    w.link t ⦃ r =>
      (r.1 = true ↔ (w.cur ≠ none ∧ w.links.val < 40)) ∧
      (r.1 = true → r.2.links.val = w.links.val + 1) ∧ (r.1 = false → r.2 = w) ∧
      r.2.links.val ≤ 40 ⦄

/-- **A driven walk keeps its shape.**  Drive a walk over any tree (`Oracle`: for each node and
name, nothing, a node or a link) with the turns of a shell (`Drive`), as long as it likes: every
state it reaches is sound, so at most 40 links were followed and the path is clean.  The tree is
arbitrary: its links may lead above the root, loop, or point to themselves.

This is a claim about the SHAPE of the result only (a clean path, a count): it says nothing about
which path the walk finds.  That is `TheWalkIsTheReference`. -/
def ADrivenWalkKeepsItsShape : Prop :=
  ∀ (T : Oracle) (path : Slice Std.U8) (root : Std.Usize),
    (∀ p n t, T p n = Ans.link t → Small t.length) → Small path.length →
    ∀ w : Walk, Reach T path root w →
      Sound w ∧ w.links.val ≤ 40 ∧
      w.resolved ⦃ out => IsCleanPath (Bytes out.val) ⦄

/-- **The walk is the reference.**  Drive a walk over any tree with the turns of a shell: at every
state it reaches, its components so far (`Entries`: each with the node the tree gave) and its
components still to read (`Rest`) are those of a configuration of the reference (`RStep`, above)
that the reference reaches from the start (the components of the path, none so far, no link
followed), and it has followed as many links.  So the walk reads a relative link in the directory the
link is in, an absolute one from the root, takes a component off at a `..` and stays at the root, and
keeps a name the tree has not as it is: not for the answers of one tree, but for the answers of
every tree (`Oracle`), whatever it answers.  The reference does not look at the walk: it is
written on lists of components. -/
def TheWalkIsTheReference : Prop :=
  ∀ (T : Oracle) (path : Slice Std.U8) (root : Std.Usize),
    (∀ p n t, T p n = Ans.link t → Small t.length) → Small path.length →
    ∀ w : Walk, Reach T path root w →
      ∃ c, Agrees w c ∧ w.root = root ∧
        Relation.ReflTransGen (RStep T root) ⟨[], Comps (Bytes path.val), 0⟩ c

/-- **The end of the walk is the end of the reference.**  When a driven walk has nothing more to read
(`step` answers `Done`), the reference has reached a configuration with nothing left to read, whose
components so far are those of the walk, and the path of the walk is `/` or the components written
each after a `/`.  Together with `TheWalkIsTheReference`, the path the walk resolves is the
resolution of the reference. -/
def TheEndOfTheWalkIsTheEndOfTheReference : Prop :=
  ∀ (T : Oracle) (path : Slice Std.U8) (root : Std.Usize),
    (∀ p n t, T p n = Ans.link t → Small t.length) → Small path.length →
    ∀ w : Walk, Reach T path root w →
      w.step ⦃ r => r.1 = Step.Done →
        ∃ c, Relation.ReflTransGen (RStep T root) ⟨[], Comps (Bytes path.val), 0⟩ c ∧ c.todo = [] ∧
          Entries w = c.stack ∧
          w.resolved ⦃ out => Bytes out.val =
            (if c.stack = [] then [47] else Joined (c.stack.map Prod.fst)) ⦄ ⦄

/-- **A refused link is the error of the reference.**  When a driven walk is refused a link (its
`link` answers `false` for a component the tree says is a link), the reference, at the configuration
the walk is at, is at its error: it has followed 40 links and meets a forty-first. -/
def ARefusedLinkIsTheErrorOfTheReference : Prop :=
  ∀ (T : Oracle) (path : Slice Std.U8) (root : Std.Usize),
    (∀ p n t, T p n = Ans.link t → Small t.length) → Small path.length →
    ∀ (w w1 w2 : Walk) (p : Std.Usize) (n : Span) (t : Slice Std.U8), Reach T path root w →
      w.step = ok (Step.Look p n, w1) → T p (Piece (TextOf w1) n.start n.end) = Ans.link t →
      w1.link t = ok (false, w2) →
      ∃ c, Relation.ReflTransGen (RStep T root) ⟨[], Comps (Bytes path.val), 0⟩ c ∧ RErr T root c

/-- **The reference is one run.**  From a configuration there is at most one step, and a
configuration that is at the error has none: the reference resolves a path in one way only, so
that `TheWalkIsTheReference` leaves no other resolution the walk could be taken for. -/
def TheReferenceIsOneRun : Prop :=
  ∀ (T : Oracle) (root : Std.Usize) (c c1 c2 : Conf),
    (RStep T root c c1 → RStep T root c c2 → c1 = c2) ∧ (RErr T root c → ¬ RStep T root c c1)

/-- **A driven walk ends.**  Whatever the tree answers (loops of links included), no run of turns
goes on for ever: every turn reads at least a byte of the text or counts a link, and the count is
at most 40.  (With `TheWalkEnds` and `AtMostFortyLinks`, the walk of a loop of links ends with the
refusal of the 41st link.)

NOT said: how many turns it takes, beyond that. -/
def TheWalkEnds : Prop :=
  ∀ (T : Oracle), (∀ p n t, T p n = Ans.link t → Small t.length) → ∀ w : Walk, Acc (Turn T) w

/-- **A destination follows a link only to a directory.**  `dest last target_dir` answers the path
of the target (`Target`) exactly when the last component is a link and what it resolves to is a
directory; a link to a file, or to nothing, is replaced as a file is (`Literal`, not a directory);
a directory is kept (`Literal`, a directory), and so is no entry or any other file (not a
directory).

NOT said: that the shell asks the tree the right questions to fill `last` and `target_dir`. -/
def ADestinationFollowsALinkOnlyToADirectory : Prop :=
  ∀ (last : copy.Last) (td : Bool),
    copy.dest last td ⦃ r =>
      match r with
      | copy.Dest.Target => last = copy.Last.Link ∧ td = true
      | copy.Dest.Literal d => (d = true ↔ last = copy.Last.Dir) ∧ ¬ (last = copy.Last.Link ∧ td = true) ⦄

/-- **A source of COPY as a path of the context.**  For a source (`Small`) cut at its `/` into `cs`
(`CutsAt`), `context_relative` answers `none` exactly when one component is `..`, and else the
components that are not empty and not `.` written with a `/` between them.

NOT said: that the context is read with this path (the shell opens it). -/
def ContextRelativeKeepsTheKeptComponents : Prop :=
  ∀ s : Slice Std.U8, s.length + 2 ≤ Std.Usize.max / 2 →
    copy.context_relative s ⦃ r =>
      ∀ cs, CutsAt (Bytes s.val) cs →
        (r = none ↔ [46, 46] ∈ cs) ∧ (∀ out, r = some out → Bytes out.val = Relative cs) ⦄

/-- **A source of COPY never goes above its context.**  What `context_relative` answers is never
absolute (it does not begin with `/`) and has no component that is empty, `.` or `..`. -/
def ContextRelativeStaysInside : Prop :=
  ∀ s : Slice Std.U8, s.length + 2 ≤ Std.Usize.max / 2 →
    copy.context_relative s ⦃ r =>
      ∀ out, r = some out →
        (Bytes out.val).head? ≠ some 47 ∧
        ∃ ks : List (List Nat), (∀ c ∈ ks, IsComponent c) ∧ Bytes out.val = List.intercalate [47] ks ⦄

/-- **The mark of `--parents`.**  `pivot` returns, and counts at most the components of the source
that are not empty.

NOT said: which component the mark is at (the count is not compared with a reference). -/
def ThePivotIsAtMostTheComponents : Prop :=
  ∀ s : Slice Std.U8, s.length + 2 ≤ Std.Usize.max / 2 →
    copy.pivot s ⦃ r =>
      ∀ cs, CutsAt (Bytes s.val) cs → r.val ≤ (cs.filter (fun c => decide (c ≠ []))).length ⦄

end ImgpathCore
