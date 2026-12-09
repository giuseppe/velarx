-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of crates/stage-core, the order the stages of a Containerfile
-- are built in: which stage a name or a number refers to, which stages a stage uses, which the target
-- needs, which stage may start next when `--jobs` allows several, and in which order what the
-- stages say is flushed.  This file is what a reviewer reads, in words and in statements, with no
-- proof; Lean checks the rest (the other files of StageCore/; Theorems.lean ties each claim below
-- to its proof).
--
-- Why it is needed: the Containerfile, and a remote git context it comes with, is written by someone
-- else.  A stage that starts before the stage it copies from, a build that starts a stage twice or
-- runs more than `--jobs` of them, a build that waits for ever, or a log that comes out in another
-- order than the one of a build one stage after the other are faults of the order, which no test
-- of a few Containerfiles rules out.  The tests of the crate walk every graph of up to five stages;
-- each claim below is for EVERY input.  A claim is worth what its statement says, so each has a
-- comment of what it does NOT say.
--
-- Words.  A stage is a number from 0, in the order of the file; `deps[i]` are the stages before `i`
-- that it uses.  A `Sched` is where a build is: for each stage whether it `started`, is `done`
-- (built, or failed), had its output `flushed`, and whether a stage `failed`.  `On l i` says the
-- list of flags `l` has the flag `i` set.  A stage RUNS when it started and is not done.
-- The shell drives the build by the loop of `Reach` (below): it asks `next_start` what to start
-- and starts it, finishes a running stage when its future ends, asks `next_flush` what to flush
-- and flushes it.  `Reach` is that loop, as the set of the states it can come to; the claims about
-- a state say what is true in EVERY state of every such build.
--
-- Total correctness: each claim says that the function RETURNS (no panic, no overflow, no endless
-- loop) and what its answer is.  What a function needs of its arguments (the lengths of the lists
-- agree, a stage uses only stages before it) is a hypothesis of the claim, and the shell gives it:
-- `dependencies` answers only numbers below `index`, so its answers are well formed.
--
-- Read before this file: the header of crates/stage-core/src/lib.rs, and the shell,
-- crates/core/src/services/build/schedule.rs (`run_stages_together`).
--
-- Index.  What each claim is about:
--
--   Claimed (for every input):
--     TheCaseRule             `eq_ignore_ascii_case`: the same length and every place the same
--                             byte or a capital and its small letter
--     TheNumberRule           `parse_index`: an answer exactly when the text is digits, with a `+`
--                             before them if it likes, and the number fits a `usize`; that number
--     TheNameRule             `stage_before`: the first stage of the first `before` with that name
--                             whatever the case, else the number if it is one of them
--     TheDependencies         `dependencies`: the names that are stages, in order, or all the stages
--                             before the stage if a name has a `$`; all of them before it
--     TheStagesUpToTheTarget  `needed` with `skip_unused` false: exactly the stages 0 to the target
--     TheStagesTheTargetUses  `needed` with `skip_unused` true: exactly the stages the target uses,
--                             transitively, itself included (`Needs`)
--     TheNeededAreClosed      a stage `needed` marks has every stage it uses marked too
--     TheNewSchedule          `sched n`: nothing started, done or flushed, no failure
--     TheRunningCount         `running`: the number of stages started and not done
--     TheNextStart            `next_start`: the first stage that may start, when no stage failed
--                             and fewer than `jobs` run; none exactly when there is no such stage
--     NothingStartsAfterAFailure   `next_start` answers none once a stage failed
--     TheMoves                `start`, `finish`, `flush`: set one flag, `failed` as `finish` says, and
--                             touch nothing else
--     TheSpeaker              `speaker`: the first needed stage whose output is not flushed
--     TheNextFlush            `next_flush`: the speaker, once it is done
--   and of every state of a build of `Reach` whose lists agree and whose stages use earlier stages:
--     AtMostJobsRun           no more than `jobs` stages run (`next_start`, `start`, `finish`)
--     OnlyNeededStagesStart   a stage that started is needed
--     DependenciesComeFirst   a stage that started (`next_start`, `start`) has all the needed stages it uses done
--     TheFlushOrder           (`next_flush`, `flush`) a stage whose output is flushed is done, and so are flushed all the
--                             needed stages before it: the log is the one of a build in order
--     NoDeadlock              when nothing runs, no stage failed and `next_start` offers none, every
--                             needed stage is done (a build does not wait for a stage that is
--                             never started)
--     AllIsFlushed            when every needed stage is done and `next_flush` offers none, every
--                             needed stage is flushed (no output is lost)
--
--   Trusted (not checked here): Charon and Aeneas (the versions in ../../pins) and the models Aeneas
--   has of the library; Lean itself.
--
--   Not claimed (the biggest gap first):
--   - that the shell drives the build as `Reach` says: it starts a stage only when `next_start`
--     offers it, finishes only a stage that runs (and every one it started, once), flushes only what
--     `next_flush` offers, and gives `speaker` the stage whose output it forwards as it goes;
--   - that the shell gives `needed` and `next_start` what `dependencies` answers for each stage (with
--     `index` the stage itself, so that each stage uses only earlier ones);
--   - how the shell finds what a stage uses: the `FROM`, `--from=` and `--mount=` words of the text of
--     the Containerfile and the expansion of the arguments (schedule.rs, `dependencies`), and the
--     `AS` names, which it passes as bytes;
--   - that a stage builds what its instructions say, that a failure cancels the stages that run,
--     and that the target is the stage that runs last;
--   - the text a stage says, and that a name is UTF-8 (the case rule is the ASCII one, as
--     `str::eq_ignore_ascii_case`), and numbers above `Usize.max` of the machine (they are no
--     stage, as `str::parse` says);
--   - that `--jobs 0` means no limit (the shell maps it to `usize::MAX` before it asks), and that
--     `jobs` is at least 1 (`NoDeadlock` says so for itself: with none, nothing starts);
--   - a progress claim about time or fairness: that a running stage finishes (it is the shell's
--     future), only that the build is not left waiting when none runs.
--
-- Notation (the logic symbols and `f x ⦃ r => P r ⦄` are in tools/verify/README.md), here the rest:
--   `l.val` is the list inside a slice or a `Vec`, `l.length` its length, `l[i]?` the element `i` of
--   a list if there is one; `Option.some x` is Rust's `Some(x)`; `Forall₂ R a b` says the lists `a`
--   and `b` have the same length and `R` holds of each pair of elements at the same place;
--   `l.set i x` is the list `l` with the element `i` replaced by `x`; `List.range n` is the list
--   0, 1, ..., n-1; `l.countP p` is how many elements of `l` satisfy `p`; `x.val` is the number a
--   machine integer holds.
import Proved
import Extracted.Funs
open Aeneas Aeneas.Std Result velarx_stage_core
namespace StageCore

/-! ### Names and numbers -/

/-- An ASCII capital. -/
def IsCapital (x : Nat) : Prop := 65 ≤ x ∧ x ≤ 90

/-- Two bytes are the same letter: the same byte, or a capital and its small letter (32 above). -/
def SameLetter (x y : Nat) : Prop :=
  x = y ∨ (IsCapital x ∧ y = x + 32) ∨ (IsCapital y ∧ x = y + 32)

/-- Two texts are the same whatever the case: the same length, every place the same letter. -/
def SameText (a b : List Std.U8) : Prop := List.Forall₂ (fun x y => SameLetter x.val y.val) a b

/-- A decimal digit. -/
def IsDigit (b : Std.U8) : Prop := 48 ≤ b.val ∧ b.val ≤ 57

/-- The number a list of decimal digits writes, read from the left: each digit puts the number so
far one place up. -/
def Value (ds : List Std.U8) : Nat := ds.foldl (fun acc d => 10 * acc + (d.val - 48)) 0

/-- The text is a non-empty list of decimal digits, with or without a `+` before them, and writes
the number `v`. -/
def Reads (text : List Std.U8) (v : Nat) : Prop :=
  ∃ ds, (text = ds ∨ text = 43#u8 :: ds) ∧ ds ≠ [] ∧ (∀ d ∈ ds, IsDigit d) ∧ Value ds = v

/-- The name of the stage `i`, if it has one, is the text `name` whatever the case. -/
def Named (names : List (Option (alloc.vec.Vec Std.U8))) (label : List Std.U8) (i : Nat) : Prop :=
  ∃ n, names[i]? = some (some n) ∧ SameText n.val label

/-- The stage `i` is what `name` says among the first `before`: the first stage with that name, or,
when none of them has it, the stage the text numbers. -/
def Chosen (names : List (Option (alloc.vec.Vec Std.U8))) (label : List Std.U8) (before i : Nat) :
    Prop :=
  (i < before ∧ Named names label i ∧ ∀ j, j < i → ¬ Named names label j) ∨
  ((∀ j, j < before → ¬ Named names label j) ∧ i < before ∧ Reads label i)

/-- The list `l` of stages is what the names `refs` say among the first `before`, in order: a
name that is no stage adds nothing. -/
inductive Uses (names : List (Option (alloc.vec.Vec Std.U8))) (before : Nat) :
    List (List Std.U8) → List Nat → Prop
  | nil : Uses names before [] []
  | hit {r rs l i} : Uses names before rs l → Chosen names r before i →
      Uses names before (rs ++ [r]) (l ++ [i])
  | miss {r rs l} : Uses names before rs l → (∀ i, ¬ Chosen names r before i) →
      Uses names before (rs ++ [r]) l

/-- **Case.**  `eq_ignore_ascii_case a b` returns, and says yes exactly when `a` and `b` are the same
text whatever the case (`SameText`: the same length, and at every place the same byte or a capital and
its small letter).

NOT said: anything of bytes above 127 (they are only equal to themselves, as in Rust). -/
def TheCaseRule : Prop :=
  ∀ (a b : Slice Std.U8), eq_ignore_ascii_case a b ⦃ r => (r = true ↔ SameText a.val b.val) ⦄

/-- **Numbers.**  `parse_index text` returns; it answers `some v` exactly when the text is `Reads`
`v`: one or more decimal digits, with a `+` before them if it likes, writing a number `v` that fits a
`usize`; and none when no `usize` is written (a sign `-`, an empty text, a letter, a space, a number
too large).  This is what `text.parse::<usize>()` reads.

NOT said: that Rust's `parse` is this; it is the definition of `Reads` that says it. -/
def TheNumberRule : Prop :=
  ∀ (text : Slice Std.U8), parse_index text ⦃ r =>
    (∀ v : Std.Usize, r = some v ↔ Reads text.val v.val) ∧
    (r = none ↔ ∀ v : Std.Usize, ¬ Reads text.val v.val) ⦄

/-- **Which stage a name is.**  For `before` at most the number of stages, `stage_before names name
before` returns; `some i` exactly when `Chosen` says `i`, and none when it says no stage.  `Chosen`: of
the first `before` stages, the FIRST whose name is `name` whatever the case; and when none of them
is, the stage `name` numbers if it is one of them.  So a name wins over a number, and a stage does not
refer to itself or to a later one.

NOT said: the names the shell passes (the `AS` words), and that a name has no duplicate (the first
wins). -/
def TheNameRule : Prop :=
  ∀ (names : Slice (Option (alloc.vec.Vec Std.U8))) (label : Slice Std.U8) (before : Std.Usize),
    before.val ≤ names.length →
    stage_before names label before ⦃ r =>
      (∀ i : Std.Usize, r = some i ↔ Chosen names.val label.val before.val i.val) ∧
      (r = none ↔ ∀ i : Nat, ¬ Chosen names.val label.val before.val i) ⦄

/-- **What a stage uses.**  For `index` at most the number of stages, `dependencies names refs
index` returns the stages before `index`.  If a name of `refs` has a `$` (a variable that may name any
stage) they are all of the stages before `index`, in order.  Otherwise they are the stages `Uses` says
the names are: each name in order, a name that is no stage adding nothing, so what is answered is
what `Chosen` says of each name.  Every one is below `index`, which is what `needed` and the
schedule take as given.

NOT said: how the shell finds the names. -/
def TheDependencies : Prop :=
  ∀ (names : Slice (Option (alloc.vec.Vec Std.U8))) (refs : Slice (alloc.vec.Vec Std.U8))
    (index : Std.Usize), index.val ≤ names.length →
    dependencies names refs index ⦃ r =>
      ((∃ ref ∈ refs.val, 36#u8 ∈ ref.val) → r.val.map (·.val) = List.range index.val) ∧
      ((∀ ref ∈ refs.val, 36#u8 ∉ ref.val) →
        Uses names.val index.val (refs.val.map (·.val)) (r.val.map (·.val))) ∧
      (∀ x ∈ r.val, x.val < index.val) ⦄

/-! ### Which stages the build makes -/

/-- Every stage `deps[i]` uses is below `i`. -/
def WfDeps (deps : Slice (alloc.vec.Vec Std.Usize)) : Prop :=
  ∀ (i : Nat) (d : alloc.vec.Vec Std.Usize), deps.val[i]? = some d → ∀ u ∈ d.val, u.val < i

/-- The stage `j` is one the stage `i` uses. -/
def Uses1 (deps : Slice (alloc.vec.Vec Std.Usize)) (i j : Nat) : Prop :=
  ∃ d, deps.val[i]? = some d ∧ ∃ u ∈ d.val, u.val = j

/-- The stages the `target` needs: itself, and every stage a stage it needs uses. -/
inductive Needs (deps : Slice (alloc.vec.Vec Std.Usize)) (target : Nat) : Nat → Prop
  | target : Needs deps target target
  | uses {i j} : Needs deps target i → Uses1 deps i j → Needs deps target j

/-- **Without `--skip-unused-stages`.**  When every stage uses only stages before it and `target` is a
stage, `needed deps target false` returns one flag for each stage, set exactly for the stages 0 to
`target`: all those up to it, none after it (so a build of one stage of a larger file is a build of
one).

NOT said: which stages the target uses. -/
def TheStagesUpToTheTarget : Prop :=
  ∀ (deps : Slice (alloc.vec.Vec Std.Usize)) (target : Std.Usize),
    WfDeps deps → target.val < deps.length →
    needed deps target false ⦃ r =>
      r.length = deps.length ∧
      ∀ i, i < deps.length → (r.val[i]? = some true ↔ i ≤ target.val) ⦄

/-- **With `--skip-unused-stages`.**  `needed deps target true` returns one flag for each stage, set
exactly for the stages the target `Needs`: the target, and every stage a stage it needs uses
(FROM, `COPY --from`, `RUN --mount from=`), however far.  A stage nothing it needs uses is not built.

NOT said: that the stages of `deps` are the ones the Containerfile names (see `TheDependencies`). -/
def TheStagesTheTargetUses : Prop :=
  ∀ (deps : Slice (alloc.vec.Vec Std.Usize)) (target : Std.Usize),
    WfDeps deps → target.val < deps.length →
    needed deps target true ⦃ r =>
      r.length = deps.length ∧
      ∀ i, i < deps.length → (r.val[i]? = some true ↔ Needs deps target.val i) ⦄

/-- **What is needed is closed.**  Whatever `skip_unused` is, a stage that `needed` marks has every
stage it uses marked: the build never lacks the image of a stage it copies from. -/
def TheNeededAreClosed : Prop :=
  ∀ (deps : Slice (alloc.vec.Vec Std.Usize)) (target : Std.Usize) (skip_unused : Bool),
    WfDeps deps → target.val < deps.length →
    needed deps target skip_unused ⦃ r =>
      ∀ i j, r.val[i]? = some true → Uses1 deps i j → r.val[j]? = some true ⦄

/-! ### The schedule -/

/-- The lists of a `Sched` have a place for each of `n` stages. -/
def Shape (n : Nat) (s : Sched) : Prop :=
  s.started.length = n ∧ s.done.length = n ∧ s.flushed.length = n

/-- The flag `i` of a list is set. -/
abbrev On (l : List Bool) (i : Nat) : Prop := l[i]? = some true

/-- How many stages run: started, and not done. -/
def NumRunning (s : Sched) : Nat :=
  (List.range s.started.length).countP
    (fun i => decide (On s.started.val i ∧ ¬ On s.done.val i))

/-- The stage `i` may start, as far as itself goes: it is needed, it has not started, and every
stage it uses that is needed is done. -/
def MayStart (s : Sched) (needed : Slice Bool) (deps : Slice (alloc.vec.Vec Std.Usize))
    (i : Nat) : Prop :=
  On needed.val i ∧ ¬ On s.started.val i ∧
  ∀ d : alloc.vec.Vec Std.Usize, deps.val[i]? = some d → ∀ u ∈ d.val,
    ¬ On needed.val u.val ∨ On s.done.val u.val

/-- A stage may be started: no stage failed and fewer than `jobs` run. -/
def Open (s : Sched) (jobs : Nat) : Prop := s.failed = false ∧ NumRunning s < jobs

/-- The stage `i` is the one that speaks as it goes: the first needed one whose output is not
flushed. -/
def Speaks (s : Sched) (needed : Slice Bool) (i : Nat) : Prop :=
  On needed.val i ∧ ¬ On s.flushed.val i ∧
  ∀ j, j < i → On needed.val j → On s.flushed.val j

/-- **A new build.**  `sched n` returns a schedule of `n` stages in which nothing started, nothing is
done or flushed, and no stage failed. -/
def TheNewSchedule : Prop :=
  ∀ (n : Std.Usize), sched n ⦃ s =>
    s.started.val = List.replicate n.val false ∧ s.done.val = List.replicate n.val false ∧
    s.flushed.val = List.replicate n.val false ∧ s.failed = false ⦄

/-- **Running.**  For a schedule of `n` stages, `running s` returns the number of stages started and
not done (`NumRunning`). -/
def TheRunningCount : Prop :=
  ∀ (n : Nat) (s : Sched), Shape n s → running s ⦃ r => r.val = NumRunning s ⦄

/-- **What starts next.**  For a schedule of `n` stages, `needed` of `n` flags and the stages of
`deps` using stages before them, `next_start s needed deps jobs` returns; it answers the stage `i`
exactly when the schedule is `Open` (no stage failed, fewer than `jobs` run), the stage `i` `MayStart`
(needed, not started, the needed stages it uses done) and no stage before it does.  It answers none
exactly when the schedule is not `Open` or no stage may start.  So a stage starts only after the
stages it uses, once, at most `jobs` at a time, never after a failure, and in the order of the file.

NOT said: that the shell starts what it is offered, or only that. -/
def TheNextStart : Prop :=
  ∀ (n : Nat) (s : Sched) (needed : Slice Bool) (deps : Slice (alloc.vec.Vec Std.Usize))
    (jobs : Std.Usize),
    Shape n s → needed.length = n → deps.length = n → WfDeps deps →
    next_start s needed deps jobs ⦃ r =>
      (∀ i : Std.Usize, r = some i ↔
        Open s jobs.val ∧ MayStart s needed deps i.val ∧
          ∀ j, j < i.val → ¬ MayStart s needed deps j) ∧
      (r = none ↔ ¬ Open s jobs.val ∨ ∀ j, j < n → ¬ MayStart s needed deps j) ⦄

/-- **A failure stops the starts.**  Once a stage failed, `next_start` answers none, whatever else is
true: no stage starts after a failure (those that run stop). -/
def NothingStartsAfterAFailure : Prop :=
  ∀ (s : Sched) (needed : Slice Bool) (deps : Slice (alloc.vec.Vec Std.Usize)) (jobs : Std.Usize),
    s.failed = true → next_start s needed deps jobs ⦃ r => r = none ⦄

/-- **The moves.**  For a schedule of `n` stages and a stage `i` below `n`, `start s i` returns the
schedule with the flag `started` of `i` set; `finish s i ok` that with the flag `done` of `i` set,
and `failed` set if `ok` is false (and as it was if not); `flush s i` that with the flag `flushed`
set; and in each the other lists and flags are as they were.

NOT said: when the shell makes a move (see `Reach`). -/
def TheMoves : Prop :=
  ∀ (n : Nat) (s : Sched) (i : Std.Usize), Shape n s → i.val < n →
    start s i ⦃ t => t.started.val = s.started.val.set i.val true ∧ t.done = s.done ∧
      t.flushed = s.flushed ∧ t.failed = s.failed ⦄ ∧
    (∀ ok : Bool, finish s i ok ⦃ t => t.done.val = s.done.val.set i.val true ∧ t.started = s.started ∧
      t.flushed = s.flushed ∧ t.failed = (s.failed || !ok) ⦄) ∧
    flush s i ⦃ t => t.flushed.val = s.flushed.val.set i.val true ∧ t.started = s.started ∧
      t.done = s.done ∧ t.failed = s.failed ⦄

/-- **Who speaks.**  For a schedule of `n` stages and `n` flags `needed`, `speaker s needed` returns the
stage `i` exactly when it `Speaks`: needed, its output not flushed, every needed stage before it
flushed.  It returns none exactly when every needed stage is flushed. -/
def TheSpeaker : Prop :=
  ∀ (n : Nat) (s : Sched) (needed : Slice Bool), Shape n s → needed.length = n →
    speaker s needed ⦃ r =>
      (∀ i : Std.Usize, r = some i ↔ Speaks s needed i.val) ∧
      (r = none ↔ ∀ j, j < n → On needed.val j → On s.flushed.val j) ⦄

/-- **What is flushed next.**  Same arguments, `next_flush s needed` returns the stage `i` exactly when
it `Speaks` and is done; none otherwise.  So the output of the stages comes out one stage after the
other in order, each after its stage is done: what a stage says while an earlier one is not done is
held back. -/
def TheNextFlush : Prop :=
  ∀ (n : Nat) (s : Sched) (needed : Slice Bool), Shape n s → needed.length = n →
    next_flush s needed ⦃ r =>
      (∀ i : Std.Usize, r = some i ↔ Speaks s needed i.val ∧ On s.done.val i.val) ∧
      (r = none ↔ ∀ j, j < n → ¬ (Speaks s needed j ∧ On s.done.val j)) ⦄

/-- The states a build of the shell comes to: it begins with `sched`, then starts the stage
`next_start` offers, finishes a stage that runs (built or not), and flushes the stage `next_flush`
offers, in any order and as many times as it likes.  (`jobs` is at least 1 where it matters.) -/
inductive Reach (needed : Slice Bool) (deps : Slice (alloc.vec.Vec Std.Usize)) (jobs : Std.Usize) :
    Sched → Prop
  | init {s} : sched (Slice.len needed) = ok s → Reach needed deps jobs s
  | start {s t i} : Reach needed deps jobs s → next_start s needed deps jobs = ok (some i) →
      start s i = ok t → Reach needed deps jobs t
  | finish {s t i b} : Reach needed deps jobs s → On s.started.val i.val → ¬ On s.done.val i.val →
      finish s i b = ok t → Reach needed deps jobs t
  | flush {s t i} : Reach needed deps jobs s → next_flush s needed = ok (some i) →
      flush s i = ok t → Reach needed deps jobs t

/-- The flags `needed` and the stages of `deps` are for the same stages, each using only earlier ones. -/
def Wf (needed : Slice Bool) (deps : Slice (alloc.vec.Vec Std.Usize)) : Prop :=
  deps.length = needed.length ∧ WfDeps deps

/-- **At most `jobs` run.**  The functions that move a build are `next_start` and `start` (a stage
starts only when fewer than `jobs` run) and `finish`.  In every state of every build, the number of stages that run is at most
`jobs`. -/
def AtMostJobsRun : Prop :=
  ∀ needed deps jobs, Wf needed deps → ∀ s, Reach needed deps jobs s → NumRunning s ≤ jobs.val

/-- **Only what is needed starts.**  In every state of every build, a stage that started is needed
(and none is started twice: `TheNextStart` offers only a stage not started). -/
def OnlyNeededStagesStart : Prop :=
  ∀ needed deps jobs, Wf needed deps → ∀ s, Reach needed deps jobs s →
    ∀ i, On s.started.val i → On needed.val i

/-- **The stages used come first.**  Driven by `next_start` and `start`, which `finish` only
adds done stages to.  In every state of every build, every stage that started has all
the needed stages it uses done: it did not start before them, and a done stage stays done. -/
def DependenciesComeFirst : Prop :=
  ∀ needed deps jobs, Wf needed deps → ∀ s, Reach needed deps jobs s →
    ∀ i, On s.started.val i → ∀ d : alloc.vec.Vec Std.Usize, deps.val[i]? = some d → ∀ u ∈ d.val,
      ¬ On needed.val u.val ∨ On s.done.val u.val

/-- **The log is in order.**  Driven by `next_flush` and `flush`, as `Reach` says.  In every state of every build, the output of a stage is flushed only
when the stage is done, and only when the output of every needed stage before it is flushed: what
comes out is the output of the stages one after the other. -/
def TheFlushOrder : Prop :=
  ∀ needed deps jobs, Wf needed deps → ∀ s, Reach needed deps jobs s →
    ∀ i, On s.flushed.val i → On s.done.val i ∧
      ∀ j, j < i → On needed.val j → On s.flushed.val j

/-- **No deadlock.**  With at least one job, in every state of every build in which no stage failed,
none runs and `next_start` offers none, every needed stage is done: the build is not left waiting
for a stage that nothing starts. -/
def NoDeadlock : Prop :=
  ∀ needed deps jobs, Wf needed deps → 0 < jobs.val → ∀ s, Reach needed deps jobs s →
    s.failed = false → NumRunning s = 0 → next_start s needed deps jobs = ok none →
    ∀ i, On needed.val i → On s.done.val i

/-- **No output is lost.**  In every state of every build in which every needed stage is done and
`next_flush` offers none, every needed stage is flushed. -/
def AllIsFlushed : Prop :=
  ∀ needed deps jobs, Wf needed deps → ∀ s, Reach needed deps jobs s →
    (∀ i, On needed.val i → On s.done.val i) → next_flush s needed = ok none →
    ∀ i, On needed.val i → On s.flushed.val i

end StageCore
