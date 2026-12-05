-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of crates/lock-core, the protocols of the engine that hold
-- file locks, in words and in statements, with no proof.  This is the file a reviewer reads; Lean
-- checks the rest (the proofs are in the files named in Theorems.lean).
--
-- Why it is needed: the races of the review of the engine (a prune that removes the volume a
-- create just made, a service that ends the monitor of a container being started, two creates of
-- one name, a sweep that removes a staging a pull is taking the lease of) were all an ORDER of
-- steps nobody had thought of.  The claims below are for EVERY order of the steps of N actors
-- (N any number, the actors any mix of the kinds below), each actor running the program of
-- `step` of crates/lock-core/src/<protocol>.rs, as Aeneas translated it.
--
-- Read before this file: crates/lock-core/src/lib.rs, and the module of each protocol.
--
-- The shells (what the real code is) are NOT proved to run the programs.  Some are TESTED: with the
-- feature `trace` of lock-core the shell notes each step it takes and what it looked at to decide
-- (`traced!`), and a test replays the notes through the `step` proved here (crates/lock-core/src/
-- trace.rs).  The test fails when, in the notes of one actor, a step is out of order, a step is
-- one the program does not take, a step comes after the end, a step goes against a verdict, or the
-- program decides on something the shell did not note it looked at.  That is all it says: the
-- limits are listed below.  The release of a lock is noted by the drop of the guard that holds it
-- (`VolumesLock`, `StoreHeld`, `VolumesHeld`, `LayerHeld`), so it stands where the lock really goes;
-- the other steps are noted next to the call that makes them.  The tests, by program:
--   - volume `VolumeStart`: `VolumeService::create` (services/volume.rs), made and refused;
--     `RemoveStart`: `remove` (removed, refused for a user, refused as absent; `rm -f` looks at no
--     user, so the replay of it is refused as a decision on what was not looked at);
--     `SettleStart`: `prepare` and `finish` of settle/remove.rs, one anonymous volume, no `--rmi`
--     (a test pins what `--rmi` notes: the shared hold let go, the exclusive one taken);
--   - lease `PullerStart`: `lease_stem_if` and the drop of the lease; `SweeperStart`: `sweep`, for a
--     layer leased by another, one a pull pins, and one nobody holds (content, staged_fetch.rs);
--   - claim `Start`: `create` with a free id (ends `Committed`) and with a bundle that is there
--     (ends `Refused`, nothing of the bundle touched); tests/integration/container_tests.rs.
-- What a test does not see: the other actors (the notes are of one thread, one actor at a time: not
-- how the steps of several interleave); the world (what the shell notes it looked at is believed,
-- and `create_with` notes "no row" without looking: a row goes with its directory, and the move
-- into place that succeeded shows there was none); a step the shell takes and does not note, unless
-- the program wants it before one that is noted; the order of the two writes inside `take_away` of
-- the database (they are noted after the call, on the thread of the shell; the database thread's
-- notes are not seen); a note that is not tied to its step by anything but its place in the source
-- (a step moved away from its note is not seen); the paths that are not one of the lines above
-- (errors, the preview, a create that tries again after its level was taken: its notes start the
-- program again).
--
-- What each shell must keep, tested or not:
--
--   volume (services/volume.rs `create_with`, `remove`, `prune`, container/create.rs,
--   settle/remove.rs `prepare`):
--   - the store lock is taken before the volumes lock, both by a settle and a create; nothing
--     else is taken while the volumes lock is held;
--   - a create holds the volumes lock SHARED from the moment it looks at the volume (or makes it)
--     to the insert of the row of its container; a take-away holds it EXCLUSIVE from the check
--     of the users to the delete of the row (the mode is `volumes_mode`, the check `verdict`);
--   - the directory is moved to a `.dead-` name and the row deleted before the lock is let go;
--     the tree is deleted after (`take_away` of db/volumes.rs does the two writes in that order);
--   - the users a settle looks at are the containers other than the one it removes (its own row
--     names the volume until the settle ends): `users` of the model is those;
--   - `rm -f` skips the check of the users (the user asked): it is not a program here.
--   Where the shell differs from the program, and why it is the same for the claims: a container
--   create takes the volumes lock shared a second time in `create_with` (`flock` gives a shared
--   lock while an exclusive one waits, so it waits for no one); it does not refuse a directory
--   with no row at once (`AlreadyExists` of `create_with`) but looks the row up again in `mount`,
--   which fails while there is none.
--   adopt (lifecycle/adopt.rs `adopt`, lifecycle/start.rs `start`):
--   - the starter holds the start lock from its read of the row to its write of `running` or
--     the removal of the container; the service holds it from its read of the row to the end of
--     the monitor and the write of `stopped`, and decides with `adopt_verdict` of the row it read
--     once it holds the lock.
--   claim (container/create.rs): the bundle is made with `mkdir` (not `create_dir_all`); the
--   create that finds it made removes nothing of the bundle; the rollback of a create that owns
--   the bundle removes the bundle, never another; the row is one insert whose unique indexes
--   decide (`insert_verdict`).  NOT kept: the volumes are made before the bundle (the anonymous
--   ones are named after the id, so two creates of one id find the same); the rollback removes
--   a volume it made only when no container uses it, with the volume protocol's check.
--   lease (content/pull/staged.rs `lease_stem_if`, staged_fetch.rs `sweep`): the puller and the
--   sweep both take the lease the same way, and the sweep removes a staging only when it holds
--   the lease (`sweep_may_remove`); every remover (also `remove_layer`, `forget_earlier_boots`
--   and the drop of a staging) holds the lease and removes the lease file LAST (`remove_stem`):
--   the program removes the staging and the lease file in one step, the shell in several.
--
-- Index.  What each claim is about:
--   Functions the shells call   TheModeOfAVolumeOperation, TheModeOfACollection,
--                               TheVerdictOfAVolumeToTakeAway, TheEnsureOfAVolumeName,
--                               TheVerdictOfAnAdoption, TheCheckOfALease,
--                               TheSweepRemovesOnlyWhatItLeases
--   The rule of the unique      TheVerdictOfAnInsert (the database decides in the real code;
--   indexes, as modelled        no shell calls this function)
--   Volumes                     TheLocksHeldAreTheLocksTaken, TheLocksAreTakenInOrder,
--                               AVolumeChangesOnlyUnderItsLock, ATreeIsDeletedWithNoLock,
--                               ExclusiveExcludes, ACollectionExcludesEveryone,
--                               ADirectoryIsMadeOnlyWhereNoneIs, ACreateKeepsItsMountSource,
--                               AContainerRowKeepsItsVolume, NoDirectoryWithoutARowAtRest,
--                               NoDeadlock
--   Start lock                  TheStartLockIsExclusive, TheStartLockIsHeldFromLockToUnlock,
--                               AnAdopterEndsOnlyAloneOnACreatedRow,
--                               AStarterKeepsItsMonitor, ARemovedRowStaysRemoved
--   Claim of an id and a name   OnlyOneCreateWinsAName, OnlyOneCreateWinsAnId,
--                               ABundleIsMadeOnlyWhereNoneIs, ACreateThatFindsABundleIsRefused,
--                               AFileIsTouchedOnlyByItsOwner, ACreateOwnsTheBundleItTouches,
--                               ALoserLeavesNothing, TheWinnerKeepsItsFiles, SomeCreateWins,
--                               ExactlyOneCreateWinsAName
--   Lease of a staging          TheLeaseIsHeldFromLockToUnlock, TheSweepRemovesOnlyWhatStaysFree,
--                               AFileHasOneLockHolder, ALeasedStagingStays,
--                               TheSweepNeverRemovesALeasedStaging, OnlyOnePullerLeases
--
-- Not claimed (the biggest gap first):
--   - that the shells run the programs: the list above is what each must keep.  The tests above
--     replay the steps of the shells listed there; NOT replayed, so by reading only: the start
--     lock (the starter `start`, and `adopt`: it is reached with a live monitor only), the
--     volume steps of a container create (the second shared hold of `create_with`, the late
--     refusal in `mount`), the refusal of the row of a create by the unique indexes and the
--     removal of its bundle (it takes two creates at once), the `--rmi` of a settle, a collection
--     (no shell takes `collection_mode`), `volume rm -f`, `prune` as its own program, and the
--     removers of a staging other than the sweep;
--   - the world is ONE volume name, ONE container, ONE staging and ONE set of creates: what two
--     names share (the store lock, the volumes directory) is the locks only; that actors on
--     other names do not disturb these is not claimed;
--   - failures: an I/O error in the middle of a program (the rollbacks of a create that fails
--     after its directory, the move back of a directory when the row cannot be deleted, a crash)
--     is not a step; the check that removes the `.dead-` trees and the orphans after a crash
--     (volcheck) and `volume rename`, `volume rm -f`, the restart of a stopped container,
--     the removal of a container (`rm`), and the forced removal of an image are not programs; nor is
--     the `--rmi` of a settle (it lets the shared store go and takes it exclusive
--     for the image rows alone: the model keeps the settle shared to its end);
--   - the removers of a staging other than the sweep;
--   - that a layer stays unpinned and not lazily staged while the sweep removes it: the sweep
--     looks at both at the step before it removes, and the world does not change them, so
--     TheSweepRemovesOnlyWhatStaysFree is a claim about that step, not about every order;
--   - whether a collection is taken by the real code in `collection_mode`: the store lock of
--     the engine is its own code (crates/storage), and no shell calls the function;
--   - that a `.dead-` directory is deleted (a deletion that fails leaves it for the check);
--   - the kernel: that `flock` is given as `Grants` and `Locked` say (shared with shared,
--     exclusive with nothing), that `mkdir` and the unique indexes give one winner, that an open
--     file keeps its inode, and that the file system is atomic where the models say a step is;
--   - a container that exists before the run (the claims of the creates are for ids and names
--     nobody has when the run starts);
--   - time: how long anything waits.
--
-- Notation (the logic symbols and `f x ⦃ r => P r ⦄` are in tools/verify/README.md), here the rest:
--   - `Reach g` is "a run of the actors of `g` can be in this state"; `g.pc i` is where the actor
--     `i` is; `g.w` is the world; `Move g g'` is "one actor takes one step";
--   - `Volume.holds pc l` is how much of the lock `l` an actor at `pc` holds (`volume::held`);
--   - `ok r` is "the function returned `r`".
import LockCore.VolumeModel
import LockCore.StartModel
import LockCore.ClaimModel
import LockCore.LeaseModel
open Aeneas Aeneas.Std Result velarx_lock_core
namespace LockCore

/-! ## The functions the shells call -/

/-- **The mode of a volume operation.**  A volume is made, and a container that names one is
created, with the lock of the volumes shared; a volume is taken away (`volume rm`, `volume prune`,
the `--rm` of a container) with it exclusive.  NOT said: where the shells take the lock. -/
def TheModeOfAVolumeOperation : Prop :=
  volume.volumes_mode volume.Role.Make = ok Mode.Shared ∧
  volume.volumes_mode volume.Role.Take = ok Mode.Exclusive

/-- **The mode of a collection.**  Whatever collects the store (a collection, the removal of an
image) takes the store lock exclusive.  NOT said: where the shells take it. -/
def TheModeOfACollection : Prop :=
  volume.collection_mode = ok Mode.Exclusive

/-- **What a create finds of a volume name.**  It uses a volume that has a row; it makes one only
where there is neither a row nor a directory; it refuses a directory that no row names. -/
def TheEnsureOfAVolumeName : Prop :=
  ∀ row dir, volume.ensure row dir ⦃ v =>
    (v = volume.Ensure.Use ↔ row = true) ∧
    (v = volume.Ensure.Make ↔ (row = false ∧ dir = false)) ∧
    (v = volume.Ensure.Refuse ↔ (row = false ∧ dir = true)) ⦄

/-- **What is done with a volume asked to go.**  With the lock held exclusive: it goes exactly
when it has a row and no container uses it; it has no row (it is gone) or a container uses it
otherwise.  NOT said: how the users are found. -/
def TheVerdictOfAVolumeToTakeAway : Prop :=
  ∀ row users, volume.verdict row users ⦃ v =>
    (v = volume.Verdict.Go ↔ (row = true ∧ users = false)) ∧
    (v = volume.Verdict.Absent ↔ row = false) ⦄

/-- **What the service does with a container it reads under the start lock.**  It ends the monitor
exactly when the row says `created`; a container whose row is gone (its starter failed and
removed it) is left as gone, one in any other state is left to be observed.  NOT said: what a
starter did before. -/
def TheVerdictOfAnAdoption : Prop :=
  ∀ row, start.adopt_verdict row ⦃ v =>
    (v = start.Adopt.End ↔ row = start.Row.Created) ∧
    (v = start.Adopt.Gone ↔ row = start.Row.Absent) ⦄

/-- **What the unique indexes say to a row.**  The row is inserted exactly when its name and its
id are free; a taken name is refused as a taken name, whatever the id. -/
def TheVerdictOfAnInsert : Prop :=
  ∀ name_free id_free, claim.insert_verdict name_free id_free ⦃ v =>
    (v = claim.Insert.Inserted ↔ (name_free = true ∧ id_free = true)) ∧
    (name_free = false → v = claim.Insert.NameTaken) ⦄

/-- **The look at the inode of a lease.**  Whoever got the lock keeps the lease exactly when the
path still names the file it holds; else it lets go and starts again. -/
def TheCheckOfALease : Prop :=
  ∀ same, lease.check same ⦃ v => (v = lease.Check.Held ↔ same = true) ⦄

/-- **What the sweep removes.**  The staging of a layer, exactly when the sweep holds its lease
and the layer is not staged lazily and no pull pins it. -/
def TheSweepRemovesOnlyWhatItLeases : Prop :=
  ∀ leased lazily pinned, lease.sweep_may_remove leased lazily pinned ⦃ r =>
    (r = true ↔ (leased = true ∧ lazily = false ∧ pinned = false)) ⦄

/-! ## Volumes -/

/-- **What an actor holds is what its steps took.**  A step that asks for a lock finds it not held
by the actor, and the actor holds it, in the mode asked, after; a step that lets go of a lock
finds it held, and the actor holds none of it after; every other step leaves what is held. -/
def TheLocksHeldAreTheLocksTaken : Prop :=
  ∀ pc obs r, volume.step pc obs = ok r →
    (∀ l m, r.op = volume.Op.Lock l m →
      Volume.holds pc l = Hold.No ∧
      Volume.holds r.next l = (match m with | Mode.Shared => Hold.Shared | Mode.Exclusive => Hold.Exclusive) ∧
      ∀ l', l' ≠ l → Volume.holds r.next l' = Volume.holds pc l') ∧
    (∀ l, r.op = volume.Op.Unlock l →
      Volume.holds pc l ≠ Hold.No ∧ Volume.holds r.next l = Hold.No ∧
      ∀ l', l' ≠ l → Volume.holds r.next l' = Volume.holds pc l') ∧
    ((∀ l m, r.op ≠ volume.Op.Lock l m) → (∀ l, r.op ≠ volume.Op.Unlock l) →
      ∀ l, Volume.holds r.next l = Volume.holds pc l)

/-- **The order of the locks.**  An actor asks for a lock it does not hold, and asks for none
while it holds the volumes lock: the store lock is taken before the volumes lock and never the
other way, so the locks wait for each other in one direction only. -/
def TheLocksAreTakenInOrder : Prop :=
  ∀ pc obs r l m, volume.step pc obs = ok r → r.op = volume.Op.Lock l m →
    Volume.holds pc l = Hold.No ∧ Volume.holds pc volume.Lock.Volumes = Hold.No

/-- **A volume changes only under its lock.**  The directory is made, the row is written and a
container row that names the volume is written only by an actor that holds the volumes lock
(shared is enough); the directory is taken away and the row deleted only by one that holds it
exclusive. -/
def AVolumeChangesOnlyUnderItsLock : Prop :=
  ∀ pc obs r, volume.step pc obs = ok r →
    (r.op = volume.Op.MakeDir ∨ r.op = volume.Op.StoreRow ∨ r.op = volume.Op.InsertUser →
      Volume.holds pc volume.Lock.Volumes ≠ Hold.No) ∧
    (r.op = volume.Op.MoveAway ∨ r.op = volume.Op.DeleteRow →
      Volume.holds pc volume.Lock.Volumes = Hold.Exclusive)

/-- **A tree is deleted with no lock of the volumes held.**  The data of a volume that was taken
away is deleted after the lock is let go, so a create never waits for the walk of a tree. -/
def ATreeIsDeletedWithNoLock : Prop :=
  ∀ pc obs r, volume.step pc obs = ok r → r.op = volume.Op.DeleteTree →
    Volume.holds pc volume.Lock.Volumes = Hold.No

/-- **Exclusive excludes.**  In every order: an actor that holds a lock exclusive is the only one
that holds it, whatever the others are. -/
def ExclusiveExcludes : Prop :=
  ∀ (n : Nat) (g : Volume.G n), Volume.Reach g → ∀ i j, i ≠ j → ∀ l,
    Volume.holds (g.pc i) l = Hold.Exclusive → Volume.holds (g.pc j) l = Hold.No

/-- **A collection excludes everyone.**  In every order: while an actor is in a collection, no
other actor holds the store lock, in any mode, so no create, no settle and no other collection is
at work.  (It is what `ExclusiveExcludes` says of an actor that holds it exclusive, here for the
actor of the collection, whatever mode its program asks for.) -/
def ACollectionExcludesEveryone : Prop :=
  ∀ (n : Nat) (g : Volume.G n), Volume.Reach g → ∀ i, g.pc i = volume.Pc.GcHeld →
    ∀ j, j ≠ i → Volume.holds (g.pc j) volume.Lock.Storage = Hold.No

/-- **A directory is made only where there is none.**  A step that makes the directory of a
volume is taken only when the volume has neither its directory nor its row: a directory that is
there (a volume, or one that no row names) is never made over. -/
def ADirectoryIsMadeOnlyWhereNoneIs : Prop :=
  ∀ pc obs r, volume.step pc obs = ok r → r.op = volume.Op.MakeDir →
    obs.row = false ∧ obs.dir = false

/-- **A create keeps its mount source.**  In every order: a container create that holds the
volumes lock after it found or made the volume (up to the insert of its container row, and until it
lets go) finds the directory and the row of the volume there.  NOT said: after it let go (the
next claim), and the volume of `rm -f`. -/
def ACreateKeepsItsMountSource : Prop :=
  ∀ (n : Nat) (g : Volume.G n), Volume.Reach g → ∀ i, Volume.Holding (g.pc i) →
    g.w.dir = true ∧ g.w.row = true

/-- **A container row keeps its volume.**  In every order: when a container row names the volume,
the volume has its directory and its row (no `volume rm` or `volume prune`, and no `--rm`
settle of another container, takes a volume a container uses).  NOT said: `volume rm -f`, and the
row of the container a settle removes (its volume goes before its row). -/
def AContainerRowKeepsItsVolume : Prop :=
  ∀ (n : Nat) (g : Volume.G n), Volume.Reach g → g.w.users = true →
    g.w.dir = true ∧ g.w.row = true

/-- **No directory without a row, no row without a directory.**  In every order, whenever no actor
holds the volumes lock: the volume has its directory exactly when it has its row (a directory
being deleted has a `.dead-` name, which is not the name of the volume).  So after a create and a
remove of one name, whatever the order, the volume is whole or not there; it is never a volume
on disk that no row names, nor a row of a volume with no data. -/
def NoDirectoryWithoutARowAtRest : Prop :=
  ∀ (n : Nat) (g : Volume.G n), Volume.Reach g →
    (∀ i, Volume.holds (g.pc i) volume.Lock.Volumes = Hold.No) → g.w.row = g.w.dir

/-- **No deadlock.**  In every order, in every state a run can reach, either every actor is done or
some actor can take a step. -/
def NoDeadlock : Prop :=
  ∀ (n : Nat) (g : Volume.G n), Volume.Reach g →
    (∀ i, g.pc i = volume.Pc.Done) ∨ ∃ g', Volume.Move g g'

/-! ## The start lock -/

/-- **The start lock is exclusive.**  In every order, at most one actor holds it. -/
def TheStartLockIsExclusive : Prop :=
  ∀ (n : Nat) (g : Start.G n), Start.Reach g → ∀ i j, i ≠ j →
    Start.heldB (g.pc i) = true → Start.heldB (g.pc j) = false

/-- **The start lock is held from the lock to the unlock.**  A step that asks for the start lock
finds it not held by the actor, and the actor holds it after; a step that lets go finds it held
and the actor holds it no more; every other step leaves what is held.  So no actor ends (reaches
`Done`) holding the lock: the step that ends the program of a starter or an adopter lets go. -/
def TheStartLockIsHeldFromLockToUnlock : Prop :=
  ∀ pc obs r, start.step pc obs = ok r →
    (r.op = start.Op.Lock → Start.heldB pc = false ∧ Start.heldB r.next = true) ∧
    (r.op = start.Op.Unlock → Start.heldB pc = true ∧ Start.heldB r.next = false) ∧
    (r.op ≠ start.Op.Lock → r.op ≠ start.Op.Unlock → Start.heldB r.next = Start.heldB pc)

/-- **An adopter ends a monitor only alone, and only for a created container.**  In every order:
an adopter that is about to end a monitor holds the start lock, no starter is between its monitor
and its start (it holds the lock, so it would be here), and the row still says `created`. -/
def AnAdopterEndsOnlyAloneOnACreatedRow : Prop :=
  ∀ (n : Nat) (g : Start.G n), Start.Reach g → ∀ i, Start.Ending (g.pc i) →
    g.w.row = start.Row.Created ∧ ∀ j, ¬ Start.Mid (g.pc j)

/-- **A starter keeps its monitor.**  In every order: a starter that made the monitor and has not
started or removed the container finds the monitor there and the row still `created`. -/
def AStarterKeepsItsMonitor : Prop :=
  ∀ (n : Nat) (g : Start.G n), Start.Reach g → ∀ i, Start.Mid (g.pc i) →
    g.w.monitor = true ∧ g.w.row = start.Row.Created

/-- **A removed container stays removed.**  In every order: when the row is gone (the starter
that failed removed the container) no step writes it again: the adopter that waited for the lock
leaves the container, it does not resurrect the row with `stopped`. -/
def ARemovedRowStaysRemoved : Prop :=
  ∀ (n : Nat) (g g' : Start.G n), Start.Reach g → Start.Move g g' →
    g.w.row = start.Row.Absent → g'.w.row = start.Row.Absent

/-! ## The claim of an id and a name -/

/-- **Only one create wins a name.**  In every order, for any asks of ids and names: two creates
that have the row of a name are one create. -/
def OnlyOneCreateWinsAName : Prop :=
  ∀ (n : Nat) (a : Claim.Ask n) (g : Claim.G n), Claim.Reach a g → ∀ i j,
    g.pc i = claim.Pc.Committed → g.pc j = claim.Pc.Committed → a.nameOf i = a.nameOf j → i = j

/-- **Only one create wins an id.**  Likewise for an id. -/
def OnlyOneCreateWinsAnId : Prop :=
  ∀ (n : Nat) (a : Claim.Ask n) (g : Claim.G n), Claim.Reach a g → ∀ i j,
    g.pc i = claim.Pc.Committed → g.pc j = claim.Pc.Committed → a.idOf i = a.idOf j → i = j

/-- **A bundle is made only where there is none.**  A create takes the step that makes the bundle
of its id (`mkdir`) only when no bundle of that id is there: it never makes one over the bundle
of another. -/
def ABundleIsMadeOnlyWhereNoneIs : Prop :=
  ∀ (n : Nat) (a : Claim.Ask n) (g : Claim.G n) (i : Fin n) r,
    claim.step (g.pc i) (g.w.obs a i) = ok r → r.op = claim.Op.ClaimBundle →
      g.w.bundle (a.idOf i) = none

/-- **A create that finds the bundle is refused.**  At its start, a create that finds a bundle of
its id does nothing and is refused (it removes nothing: it owns nothing). -/
def ACreateThatFindsABundleIsRefused : Prop :=
  ∀ obs, obs.bundle_free = false → claim.step claim.Pc.Start obs ⦃ r =>
    r.op = claim.Op.Nop ∧ r.next = claim.Pc.Refused ⦄

/-- **Files are touched only by their owner.**  A create makes the files of a bundle, inserts a row
or removes a bundle only at a step where it owns the bundle of its id (for the files and the
removal) or after it made the files (for the row). -/
def AFileIsTouchedOnlyByItsOwner : Prop :=
  ∀ pc obs r, claim.step pc obs = ok r →
    (r.op = claim.Op.MakeFiles ∨ r.op = claim.Op.RemoveBundle ∨ r.op = claim.Op.InsertRow →
      Claim.ownsB pc = true)

/-- **A create owns the bundle it touches.**  In every order: a create at a step where it owns its
bundle finds the bundle of its id there, made by it. -/
def ACreateOwnsTheBundleItTouches : Prop :=
  ∀ (n : Nat) (a : Claim.Ask n) (g : Claim.G n), Claim.Reach a g → ∀ i,
    Claim.ownsB (g.pc i) = true → g.w.bundle (a.idOf i) = some i

/-- **The loser leaves nothing.**  In every order: a create that was refused, or whose insert
failed and that removed its bundle, has no bundle and no row. -/
def ALoserLeavesNothing : Prop :=
  ∀ (n : Nat) (a : Claim.Ask n) (g : Claim.G n), Claim.Reach a g → ∀ i,
    (g.pc i = claim.Pc.Refused ∨ g.pc i = claim.Pc.Failed) →
      g.w.bundle (a.idOf i) ≠ some i ∧ g.w.nameRow (a.nameOf i) ≠ some i ∧
      g.w.idRow (a.idOf i) ≠ some i

/-- **The winner keeps its files.**  In every order: a create that has its row has its bundle and
the rows of its name and its id. -/
def TheWinnerKeepsItsFiles : Prop :=
  ∀ (n : Nat) (a : Claim.Ask n) (g : Claim.G n), Claim.Reach a g → ∀ i,
    g.pc i = claim.Pc.Committed →
      g.w.bundle (a.idOf i) = some i ∧ g.w.nameRow (a.nameOf i) = some i ∧
      g.w.idRow (a.idOf i) = some i

/-- **Some create wins.**  In every order, when every create has ended, one has the row (the
refused and the failed always have another to thank: a create with no rival wins).  NOT said:
that a create does not fail for another reason (an I/O error). -/
def SomeCreateWins : Prop :=
  ∀ (n : Nat) (a : Claim.Ask n) (g : Claim.G n), Claim.Reach a g → 0 < n →
    (∀ i, Claim.Final (g.pc i)) → ∃ i, g.pc i = claim.Pc.Committed

/-- **Exactly one create wins a shared name.**  In every order, when several creates ask for one
name and every one has ended, exactly one has the row. -/
def ExactlyOneCreateWinsAName : Prop :=
  ∀ (n : Nat) (a : Claim.Ask n) (g : Claim.G n), Claim.Reach a g → 0 < n →
    (∀ i j, a.nameOf i = a.nameOf j) → (∀ i, Claim.Final (g.pc i)) →
      ∃ i, g.pc i = claim.Pc.Committed ∧ ∀ j, g.pc j = claim.Pc.Committed → j = i

/-! ## The lease of a staging -/

/-- **The lease is held from the lock to the unlock.**  A step that asks for the lock of the
lease file finds it not held by the actor, and the actor holds it after; a step that lets go of
the file leaves the actor with no lock; every other step leaves what is held.  So no puller and no
sweeper reaches `Done` holding a lock: the step that ends its program lets go. -/
def TheLeaseIsHeldFromLockToUnlock : Prop :=
  ∀ pc obs r, lease.step pc obs = ok r →
    ((r.op = lease.Op.Lock ∨ r.op = lease.Op.TryLock) →
      Lease.lockedB pc = false ∧ Lease.lockedB r.next = true) ∧
    (r.op = lease.Op.Unlock → Lease.lockedB r.next = false) ∧
    (r.op ≠ lease.Op.Lock → r.op ≠ lease.Op.TryLock → r.op ≠ lease.Op.Unlock →
      Lease.lockedB r.next = Lease.lockedB pc)

/-- **The sweep removes only a staging nothing else needs.**  The step into the removal of a
staging is taken by a sweeper that holds the lock and whose path still names its file, on a layer
that is not staged lazily and that no pull pins (this is `sweep_may_remove`, which the program
of the sweeper calls). -/
def TheSweepRemovesOnlyWhatStaysFree : Prop :=
  ∀ pc obs r, lease.step pc obs = ok r → r.next = lease.Pc.SweeperRemoving →
    pc = lease.Pc.SweeperLocked ∧ obs.same_inode = true ∧
    obs.lazily_staged = false ∧ obs.pinned = false

/-- **A file has one lock holder.**  In every order: two actors that hold the lock of the lease
file hold the lock of two different files. -/
def AFileHasOneLockHolder : Prop :=
  ∀ (n : Nat) (g : Lease.G n), Lease.Reach g → ∀ i j, i ≠ j →
    Lease.lockedB (g.pc i) = true → Lease.lockedB (g.pc j) = true → g.fd i ≠ g.fd j

/-- **A leased staging stays.**  In every order: a puller that holds its lease finds the directory
of the staging there and the path of the lease naming the file it holds. -/
def ALeasedStagingStays : Prop :=
  ∀ (n : Nat) (g : Lease.G n), Lease.Reach g → ∀ i, Lease.Leased (g.pc i) →
    g.w.dir = true ∧ g.w.lease = some (g.fd i)

/-- **The sweep never removes a leased staging.**  In every order: when the sweep removes a
staging, no puller holds its lease (the sweep holds it itself, on the file the path names). -/
def TheSweepNeverRemovesALeasedStaging : Prop :=
  ∀ (n : Nat) (g : Lease.G n), Lease.Reach g → ∀ i, Lease.Removing (g.pc i) →
    ∀ j, ¬ Lease.Leased (g.pc j)

/-- **Only one puller leases a staging.**  In every order: two pullers that hold the lease of the
same staging are one puller. -/
def OnlyOnePullerLeases : Prop :=
  ∀ (n : Nat) (g : Lease.G n), Lease.Reach g → ∀ i j,
    Lease.Leased (g.pc i) → Lease.Leased (g.pc j) → i = j

end LockCore
