-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of crates/tree-core, the namespace tree of a rootless user
-- (ONE pair of a user namespace and a mount namespace per store and boot), in words and in
-- statements, with no proof.  This is the file a reviewer reads; Lean checks the rest (the proofs
-- are in the files named in Theorems.lean).
--
-- Why it is needed: two rootless commands that end up in two trees cannot join each other's
-- containers (`--network container:`, `cp`, pods), and which of them is in which tree depends on
-- the ORDER of their steps and on who dies when.  The claims below are for EVERY order of the
-- steps of N processes (N any number), any of them dying at any time, each running the program of
-- `step` of crates/tree-core/src/lib.rs as Aeneas translated it: `enter`
-- (runtime/src/userns/tree.rs) and then, for a process that starts what outlives it,
-- `register_holder` (nsid/src/tree.rs).
--
-- Read before this file: crates/tree-core/src/lib.rs, and the top of runtime/src/userns/tree.rs.
--
-- What the shells do, and what is tested of it.  The decisions are CALLED by the shells (the
-- compiler knows): `plan` and `needs_write` by `enter_boot` (twice: before the lock, and again
-- under it), `written` by `execute` and `record_pair`, `replaced` and `record` by `record_tree`.
-- The ORDER of the steps is kept by the shells by hand (look, lock, look again, make or join,
-- record, commit) and TESTED: with the feature `trace` of lock-core the shells note each step
-- they take and what they looked at (`traced!`), and a test replays the notes of one process
-- through the `step` proved here (crates/lock-core/src/trace.rs, `Tree`); it fails when a step is
-- out of order, is one the program does not take, comes after the end, goes against a decision,
-- or decides on something the shell did not note it looked at.  The tests
-- (crates/runtime/src/userns/tree.rs): `the_steps_of_a_process_are_a_run_of_the_program` (a
-- process that makes the pair and records itself, one that joins and records itself, a command that
-- joins and records nothing, and one that then starts what outlives it) and
-- `the_steps_of_a_command_that_made_its_own_pair_are_a_run_of_the_program` (a command that made a
-- pair of its own and records it when it starts what outlives it; one that finds a holder of the
-- recorded pair and refuses).
--
-- The model (Model.lean).  The world is the database of the store (the recorded user and mount
-- namespace, and which processes are recorded as holders) and the kernel (which processes live,
-- in which namespaces they are, which namespace files a process holds open).  A namespace is
-- named by the process that made it.  A process looks at the holders (`W.obs`): a holder that
-- lives and is in the recorded namespace, and whose namespace file this process can open, is
-- `Found`; when none is but a holder lives whose file it cannot open (`hidden`: a holder that is
-- not dumpable, looked at from another user namespace) it is `Unknown`; else `Absent`.  The
-- transaction of the database writes at its `Commit` (an uncommitted one is invisible to the
-- others and is dropped when its process dies).  The write lock of the database is one lock, given
-- to one process; a process that dies lets it go.
--
-- The claims about one step:
--   The decisions            ThePlanOfAProcess, TheNeedToWrite, TheWriteOfAPlan,
--                            TheRecordOfAProcess
--   The lock                 TheLockIsHeldFromBeginToCommit, TheLockIsAskedOnlyToRecord,
--                            ABlockedPlanIsRefusedAtOnce
-- The claims about every order:
--   The lock                 TheWriteLockIsExclusive, TheDatabaseIsWrittenOnlyUnderTheLock,
--                            NoDeadlock
--   One tree                 AtMostOnePairHasHolders, AHolderIsNeverWithoutAPairToJoin,
--                            ThePairIsReplacedOnlyWhereNoHolderLives, WhenNobodyDiesOnePairIsMade
--   Joining                  ANamespaceIsRecordedOrJoinedOnlyWhenMade,
--                            AJoinTakesTheNamespaceItOpened,
--                            ALookOpensOnlyTheNamespaceOfALiveHolder
--
-- Not claimed (the biggest gap first):
--   - that the shells run the program in every case: only the runs of the tests above are
--     replayed.  NOT replayed, so by reading only: a plan that is `Blocked` (the decision is
--     tested alone, not the run), the shell of a process that is started inside the tree, and
--     the order of the steps of several processes (the replay is of ONE process: the notes are of
--     one thread, the world is not noted, and what the shell notes it looked at is believed).
--     What is noted from what the shell DID: the begin (after the transaction began), the end of
--     the transaction (a commit noted after the real one, an abort when the transaction is dropped
--     without one: `TxNotes` of nsid/src/tree.rs), the `unshare`, the id maps, the joins.  What is
--     noted from the DECISION: what the commit wrote (`written` of the plan, or what
--     `record_tree` decided), the look (noted where the plan is made), and the arguments of the
--     join.  So a shell that begins a deferred transaction, or writes something else than it
--     noted, is not seen by the replay;
--   - `register_holder` of a process that RECORDED ITSELF already (`RECORDED`: `enter` made the
--     holder row), for a pid that is not its own (a child: the monitor, pasta, the DNS server):
--     it takes the write lock and writes a row, and the program has no step for it (`Entered`
--     of a recorded process goes to `Done`, the model records a process for itself only).  The
--     replay of such a run reports a step after the end.  The row it writes is that of a process
--     in the pair of its parent, which is recorded: the invariants are of the model, not of this
--     step;
--   - `hidden` (a holder whose namespace file cannot be opened) is a fixed property of each holder
--     in the model; in reality it depends on who looks (a holder that is not dumpable is opened
--     by the user namespaces that own its own and by no other): the same holder is `Found` for
--     one process and `Unknown` for another.  The claims are for any `hidden`, but a run in
--     which it changes with the looker is not one of the model;
--   - SQLite and the kernel: that a transaction is invisible until its commit and is dropped
--     with its process, that the write lock is one lock, that `setns` and `unshare` do what the
--     model says, that a descriptor of a namespace keeps it alive, and that the time of a start
--     (`start_time`) tells a pid from another that has its number; the model gives the process one
--     name for ever;
--   - a crash in the middle of a step (an I/O error of a write, a failing `setns`, `newuidmap`
--     that refuses): a step is whole or the process dies; a failing step that does not die is not
--     a step (the process of the shell returns the error and nothing is written, as an abort is);
--   - the start of a run: it is an EMPTY store (nothing recorded, no holder).  A store that
--     records a pair from an earlier run, a process that is started INSIDE the tree (it inherits
--     the namespaces of its parent and calls `register_holder` without `enter`: the monitor of a
--     container, pasta), and the holder that `register_holder` records for another pid than its
--     own (a child): the model records the process itself;
--   - the holders that are gone are forgotten (`remove_holders`): not modelled, the rows of the
--     dead stay (a row says nothing of a process that does not live);
--   - that the namespaces a process joined stay as long as it lives, and what happens in them (the
--     mounts, the maps' contents, `newuidmap`, the working directory);
--   - that a process that did not record itself (a command that only reads) lives in the
--     recorded pair after another replaced it: it may not (it is in the pair that was recorded
--     when it joined, a pair with no recorded holder), and `register_holder` of such a process
--     either refuses (a holder lives in the pair now recorded) or records its pair: the model
--     has both (Refuse, Do Fresh), the claims count holders only;
--   - the lock of the store and the lock of the volumes (flock, crates/lock-core): they are not
--     in the model.  What `NoDeadlock` rests on is that no step of this program asks for a lock
--     while it holds the write lock; that the other holders of the write lock (every write of the
--     database by the engine) ask for nothing while they hold it, and that the shells take the
--     flocks before the write lock and never the other way, is by reading, not modelled;
--   - time: how long anything waits, and that a process that holds the lock lets it go
--     (a process that holds it for ever is not a step).
--
-- Notation (the logic symbols and `f x ⦃ r => P r ⦄` are in tools/verify/README.md), here the rest:
--   - `Reach g` is "a run of the processes of `g` can be in this state"; `g.pc i` is where the
--     process `i` is, `g.w` the world; `Move g g'` is "one process takes a step, or one dies";
--   - `g.w.alive i`, `g.w.row i`: process `i` lives; the database records it as a holder;
--     `g.w.recU`, `g.w.recM`: the recorded user and mount namespace (`none`: none is recorded);
--     `g.w.uns i`, `g.w.mns i`: the user and mount namespace process `i` is in;
--   - `heldB pc` is whether a process at `pc` holds the write lock (`held` of the crate).
import TreeCore.Model
open Aeneas Aeneas.Std Result velarx_tree_core
namespace TreeCore

/-! ## The decisions the shells call -/

/-- **The plan of a process.**  For a process that is (or is not) in the recorded user and mount
namespaces, given what was seen of the holders of each: it is inside exactly when it is in both;
a pair is MADE exactly when it is not in the recorded user namespace and no holder was seen there,
one that could not be looked at counting as seen (so it is refused, `Blocked`); a mount namespace
is made exactly when it is not in the recorded one and no holder was seen there, again with a holder
that could not be looked at refusing; in every other case the process joins the user namespace
(exactly when it is not in it) and the mount namespace the way it needs. -/
def ThePlanOfAProcess : Prop :=
  ∀ in_user in_mnt user mnt, plan in_user in_mnt user mnt ⦃ p =>
    (p = Plan.Inside ↔ (in_user = true ∧ in_mnt = true)) ∧
    (p = Plan.Fresh ↔ (in_user = false ∧ user = Seen.Absent)) ∧
    (p = Plan.Blocked Kind.User ↔ (in_user = false ∧ user = Seen.Unknown)) ∧
    (p = Plan.Blocked Kind.Mnt ↔
      ((in_user = true ∨ user = Seen.Found) ∧ in_mnt = false ∧ mnt = Seen.Unknown)) ∧
    (∀ u way, p = Plan.Join u way →
      u = !in_user ∧ (way = MntWay.Stay ↔ in_mnt = true) ∧
      (way = MntWay.Join ↔ (in_mnt = false ∧ mnt = Seen.Found)) ∧
      (way = MntWay.Make ↔ (in_mnt = false ∧ mnt = Seen.Absent))) ⦄

/-- **When the write lock is taken.**  A process takes it exactly when it is asked to record itself
and its plan is to join or to make: not when it is inside already, not when its plan is refused. -/
def TheNeedToWrite : Prop :=
  ∀ p register, needs_write p register ⦃ b =>
    (b = true ↔ (register = true ∧ (p = Plan.Fresh ∨ ∃ u way, p = Plan.Join u way))) ⦄

/-- **What a plan records.**  A pair that was made is recorded as the pair (and the holders before
are forgotten); a mount namespace that was made, as the mount namespace; a join, the process as a
holder; an inside process, nothing. -/
def TheWriteOfAPlan : Prop :=
  ∀ p, written p ⦃ w =>
    (w = Write.Fresh ↔ p = Plan.Fresh) ∧
    (w = Write.NewMnt ↔ ∃ u, p = Plan.Join u MntWay.Make) ∧
    (w = Write.Add ↔ ∃ u way, p = Plan.Join u way ∧ way ≠ MntWay.Make) ⦄

/-- **What a process records when it starts what outlives it.**  It replaces the pair when it is not
in the user namespace recorded, the mount namespace when it is in the user namespace and not in the
mount namespace; it records exactly when no holder was seen in what it replaces, one that could not
be looked at counting as seen (the record is refused: a second tree would be made).  A process in
the pair is recorded as a holder with nothing replaced. -/
def TheRecordOfAProcess : Prop :=
  (∀ in_user in_mnt, replaced in_user in_mnt ⦃ x =>
    (x = Replaced.Nothing ↔ (in_user = true ∧ in_mnt = true)) ∧
    (x = Replaced.User ↔ in_user = false) ∧
    (x = Replaced.Mnt ↔ (in_user = true ∧ in_mnt = false)) ⦄) ∧
  (∀ x seen, record x seen ⦃ v =>
    (v = Record.Refuse ↔ (x ≠ Replaced.Nothing ∧ seen ≠ Seen.Absent)) ∧
    (v = Record.Do Write.Fresh ↔ (x = Replaced.User ∧ seen = Seen.Absent)) ∧
    (v = Record.Do Write.NewMnt ↔ (x = Replaced.Mnt ∧ seen = Seen.Absent)) ∧
    (v = Record.Do Write.Add ↔ x = Replaced.Nothing) ⦄)

/-! ## The lock, in one step -/

/-- **The lock is held from `Begin` to `Commit` (or `Abort`).**  A step that begins the transaction
finds the lock not held by the process, and the process holds it after; a step that commits or
aborts finds it held and the process holds it no more; every other step leaves what is held.  No
process ends (`Done`, `Failed`) holding it.  Since `Begin` is the only step that asks for a lock
and no step of a process that holds it is a `Begin`, a process that holds the write lock waits for
nothing. -/
def TheLockIsHeldFromBeginToCommit : Prop :=
  heldB Pc.Done = false ∧ heldB Pc.Failed = false ∧
  ∀ pc obs r, pc ≠ Pc.Done → pc ≠ Pc.Failed → step pc obs = ok r →
    (r.op = Op.Begin → heldB pc = false ∧ heldB r.next = true) ∧
    ((r.op = Op.Abort ∨ ∃ w, r.op = Op.Commit w) → heldB pc = true ∧ heldB r.next = false) ∧
    (r.op ≠ Op.Begin → r.op ≠ Op.Abort → (∀ w, r.op ≠ Op.Commit w) → heldB r.next = heldB pc)

/-- **The lock is asked to record, and for nothing else.**  The step that begins the transaction
is the one of a process that was told to take the lock, or the one of `register_holder`; and a
process that is not asked to record itself (`register` false: a command that only reads) goes from
its first look to a plan that takes no lock. -/
def TheLockIsAskedOnlyToRecord : Prop :=
  (∀ pc obs r, step pc obs = ok r → r.op = Op.Begin → pc = Pc.Want ∨ pc = Pc.RegStart) ∧
  (∀ obs r, step Pc.Start obs = ok r → r.next = Pc.Want → obs.register = true)

/-- **A refused plan changes nothing.**  A process whose plan is `Blocked` goes to `Failed` at once,
with no step that makes, joins or writes anything (it lets go of the lock if it holds it), and a
process at `Failed` takes no step that changes anything.  The same for the record that is refused:
`register_holder` ends in `Failed` with an abort. -/
def ABlockedPlanIsRefusedAtOnce : Prop :=
  (∀ k l obs, step (Pc.Run (Plan.Blocked k) l) obs ⦃ r =>
    (r.op = Op.Nop ∨ r.op = Op.Abort) ∧ r.next = Pc.Failed ⦄) ∧
  (∀ obs, step Pc.Failed obs ⦃ r => r.op = Op.Nop ∧ r.next = Pc.Failed ⦄) ∧
  (∀ obs r, step Pc.RegLocked obs = ok r → r.op = Op.Abort → r.next = Pc.Failed)

/-! ## Every order -/

/-- **The write lock is exclusive.**  In every order: of two processes that live, at most one holds
it (a process that died let it go). -/
def TheWriteLockIsExclusive : Prop :=
  ∀ (n : Nat) (g : G n), Reach g → ∀ i j, i ≠ j → g.w.alive i = true → g.w.alive j = true →
    heldB (g.pc i) = true → heldB (g.pc j) = false

/-- **The database is written only under the lock.**  In every order: a move that changes a row or
the recorded pair is made while a process that lives holds the write lock (and, the lock being
exclusive, it is the one that writes). -/
def TheDatabaseIsWrittenOnlyUnderTheLock : Prop :=
  ∀ (n : Nat) (g g' : G n), Reach g → Move g g' →
    (g'.w.row ≠ g.w.row ∨ g'.w.recU ≠ g.w.recU ∨ g'.w.recM ≠ g.w.recM) →
    ∃ i, g.w.alive i = true ∧ heldB (g.pc i) = true

/-- **No deadlock.**  In every order, in every state a run can reach, either every process that
lives has ended or some process can take a step.  PROVED for the processes of this program: the
write lock is the only lock they ask for, and a process asks for it holding no other lock of this
program (`TheLockIsHeldFromBeginToCommit`: no step of a process that holds it is a `Begin`), so a
process that waits for it waits for one that does not wait.  ARGUED, not proved, for the store lock
and the volumes lock (flock) of lock-core: the shells that call `register_holder` (a create, a
start) hold them from before the `Begin` to after the `Commit`, no step of this program asks
for them, and the order of the locks is lease, store, volumes, write lock (the first three in order
by `TheLocksAreTakenInOrder` of lock-core): a cycle of waits would need an edge out of a process
that holds the write lock, and there is none.  See Not claimed. -/
def NoDeadlock : Prop :=
  ∀ (n : Nat) (g : G n), Reach g →
    (∀ i, g.w.alive i = true → g.pc i = Pc.Done ∨ g.pc i = Pc.Failed) ∨ ∃ g', Run g g'

/-- **At most one pair has holders.**  In every order: two holders that live are in the same user
namespace and the same mount namespace, whatever died before.  (A process that is not a holder
may live in another pair, the one that was recorded when it joined.) -/
def AtMostOnePairHasHolders : Prop :=
  ∀ (n : Nat) (g : G n), Reach g → ∀ i j, g.w.alive i = true → g.w.row i = true →
    g.w.alive j = true → g.w.row j = true → g.w.uns i = g.w.uns j ∧ g.w.mns i = g.w.mns j

/-- **A holder is never recorded without a pair to join.**  In every order: a holder that lives
is in the recorded user namespace and the recorded mount namespace, and both are made. -/
def AHolderIsNeverWithoutAPairToJoin : Prop :=
  ∀ (n : Nat) (g : G n), Reach g → ∀ i, g.w.alive i = true → g.w.row i = true →
    ∃ a b, g.w.recU = some a ∧ g.w.recM = some b ∧ g.w.complete a = true ∧
      g.w.complete b = true ∧ g.w.uns i = some a ∧ g.w.mns i = some b

/-- **The pair is replaced only where no holder lives.**  In every order: a move that records
another user namespace or another mount namespace is made while no holder lives, in any namespace
and whatever the holder is (one that could not be looked at included). -/
def ThePairIsReplacedOnlyWhereNoHolderLives : Prop :=
  ∀ (n : Nat) (g g' : G n), Reach g → Move g g' →
    (g'.w.recU ≠ g.w.recU ∨ g'.w.recM ≠ g.w.recM) →
    ∀ j, ¬ (g.w.alive j = true ∧ g.w.row j = true)

/-- **When nobody dies, one pair is made.**  In every order: once a pair is recorded, and while
every process lives, no move records another one: of N processes that start together on an empty
store, the first that records makes the pair and the others join it. -/
def WhenNobodyDiesOnePairIsMade : Prop :=
  ∀ (n : Nat) (g g' : G n), Reach g → Move g g' → (∀ i, g.w.alive i = true) →
    g.w.recU ≠ none → g'.w.recU = g.w.recU ∧ g'.w.recM = g.w.recM

/-- **A namespace is recorded or joined only when it is made.**  In every order: the recorded
namespaces, and every namespace of which a process holds a descriptor, have their id maps written
(the namespace of a `unshare` that is not followed by its maps is never found). -/
def ANamespaceIsRecordedOrJoinedOnlyWhenMade : Prop :=
  ∀ (n : Nat) (g : G n), Reach g →
    (∀ a, g.w.recU = some a → g.w.complete a = true) ∧
    (∀ a, g.w.recM = some a → g.w.complete a = true) ∧
    (∀ j a, g.w.pinU j = some a → g.w.complete a = true) ∧
    (∀ j a, g.w.pinM j = some a → g.w.complete a = true)

/-- **A join takes the namespace it opened.**  In every order: a process about to join the user
namespace (or the mount namespace) holds the descriptor of one it opened, and under the lock it is
the recorded one, with no change since it looked (what is recorded changes only under the lock).
NOT said: that a holder still lives in it (see `ALookOpensOnlyTheNamespaceOfALiveHolder`; the
descriptor keeps the namespace alive for the join). -/
def AJoinTakesTheNamespaceItOpened : Prop :=
  ∀ (n : Nat) (g : G n), Reach g → ∀ i u way l, g.pc i = Pc.Run (Plan.Join u way) l →
    g.w.alive i = true →
    (u = true → ∃ a, g.w.pinU i = some a) ∧ (way = MntWay.Join → ∃ b, g.w.pinM i = some b) ∧
    (l = true → (u = true → g.w.pinU i = g.w.recU) ∧ (way = MntWay.Join → g.w.pinM i = g.w.recM))

/-- **A look opens only the namespace of a holder that lives.**  A move that changes the
descriptor a process holds sets it to the recorded namespace, and a holder that lives is in it
and can be opened. -/
def ALookOpensOnlyTheNamespaceOfALiveHolder : Prop :=
  ∀ (n : Nat) (g g' : G n), Move g g' → ∀ i,
    (g'.w.pinU i ≠ g.w.pinU i →
      g'.w.pinU i = g.w.recU ∧ ∃ j, g.w.alive j = true ∧ g.w.row j = true ∧
        g.w.hidden j = false ∧ g.w.recU ≠ none ∧ g.w.uns j = g.w.recU) ∧
    (g'.w.pinM i ≠ g.w.pinM i →
      g'.w.pinM i = g.w.recM ∧ ∃ j, g.w.alive j = true ∧ g.w.row j = true ∧
        g.w.hidden j = false ∧ g.w.recM ≠ none ∧ g.w.mns j = g.w.recM)

end TreeCore
