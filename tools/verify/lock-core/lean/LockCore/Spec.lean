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
--   - volume `VolumeStart`: `VolumeService::create` (services/volume.rs), made and refused, and
--     refused for half of a volume (a row with no directory, a directory with no row);
--     `RemoveStart`: `remove` (removed, refused for a user, refused as absent; `rm -f` looks at no
--     user, so the replay of it is refused as a decision on what was not looked at) and `prune`
--     (ONE run: the lock is taken once, exclusive, and the record goes on from one name to the
--     next with the line `Next`; the volumes it looks at, the one a container uses refused, the
--     data of those that went deleted once, after the lock is let go: the program deletes data
--     only after a name that went, so the replay is of a prune whose last name goes);
--     `SettleStart`: `prepare` and `finish` of settle/remove.rs, one anonymous volume and three
--     (one of them used by another container, refused; one hold for the three names); with `--rmi`
--     the record is a `SettleStart` run (the store let go when the files are gone) and then a
--     `GcStart` run (the store taken exclusive for the image rows), the two one after the other;
--     `CreateStart`: `create` of a container (container/create.rs, mounts.rs, `resolve_mount_new`)
--     on a volume that is there, on one it makes, on a directory no row names and on a row no
--     directory has (both refused at the look, with `ensure`, the locks let go and no row
--     written); tests/integration/container_tests.rs.  The shell differs from the program on
--     purpose in one place, and the test maps it: the second shared hold of the volumes lock
--     that `create_with` takes inside the create's own is no step of the program (the test drops
--     it, with its release, from the record);
--   - rename `Start` (rename.rs): `rename` of services/volume.rs, for a volume that goes (the
--     lock, the look at the volume, its users and the new name, the move of its directory, the
--     replace of its row, the release), and for four refusals (a volume that is not there, one a
--     container uses, a new name that is taken, one that is half of a volume; no move);
--   - start lock `AdopterStart`: `adopt` of lifecycle/adopt.rs, for a container whose row still
--     says `created` (the monitor is ended, the row says `stopped`), one that its starter
--     started, and one removed meanwhile (tests/integration/container_tests.rs); `StarterMade`:
--     the start of a container whose monitor waits (a fixture monitor, as `init` leaves it): the
--     record from the monitor on, `start_created` with the answer of the start and the step
--     `Start`, then the release of the lock; the part of the starter before the monitor
--     (`create_in_monitor`: the network, the cgroups, a runtime of the host) is noted
--     (`MakeMonitor`) and not replayed, there is no test harness for it short of the bats tests;
--   - lease `PullerStart`: `lease_stem_if` and the drop of the lease; `SweeperStart`: `sweep`, for a
--     layer leased by another, one a pull pins, and one nobody holds (content, staged_fetch.rs);
--   - store `RmStart false`: `ImageService::remove` with the release of its layers
--     (`release_unused_layers`: the layer is looked at once and removed; the replay of a release of
--     several layers is not claimed), and refused for an image a container uses (the pins of the
--     builds are noted, under the exclusive store; the forced removal, `RmStart true`, and the build,
--     `BuildStart`, are not replayed); `PullStart`: `already_stored`, for an
--     image stored (its names added) and one not there (services/image/pull.rs); `SettleStart`:
--     `prepare` and `finish` of settle/remove.rs, with and without `--rmi` (the row of the
--     container, then the image under the exclusive store; an `--rmi` that only untags an image
--     that has other names is not a step of the program); `CreateStart`: a create from an image
--     that is not there (refused, the store let go) and from one that is (its bundle made; the
--     steps after the bundle of a create that fails are not a program step and are not
--     replayed); every door of the store lock (`StoreHeld`: the lock, the try, the release; the
--     settle's own guard for the shared and the exclusive hold) is noted for every shell that
--     takes it;
--   - claim `Start`: `create` with a free id (ends `Committed`) and with a bundle that is there
--     (ends `Refused`, nothing of the bundle touched); tests/integration/container_tests.rs.
-- What a test does not see: the other actors (the notes are of one thread, one actor at a time: not
-- how the steps of several interleave); the world (what the shell notes it looked at is believed:
-- each note stands next to the lookup it reports, and for a decision the shell takes from a lookup
-- made BEFORE the lock was taken the note, being after the lock in the record, would say the
-- lookup was made under it: the notes of the removal of an image and of a pull are made at the
-- lookup for that reason, so a lookup moved before its lock shows as a decision on what was not
-- seen); a step the shell takes and does not note, unless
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
--   - a name that has a row or a directory but not both (what a death of a creator or of a remover
--     leaves) is not taken by a create or a rename: `look` (services/volume.rs) reads the row and
--     the directory under the lock and decides with `ensure`; it is refused, the row and the
--     directory stay as they were, and the check (or `volume rm`, which finishes a removal)
--     completes it.  A volume create used to replace the row of a name whose directory was
--     gone; it does not any more.  `volume rename` decides with `rename_verdict` from the
--     volume, the users and whether the new name has neither a row nor a directory.
--   Where the shell differs from the program, and why it is the same for the claims: a container
--   create takes the volumes lock shared a second time in `create_with` (`flock` gives a shared
--   lock while an exclusive one waits, so it waits for no one).
--   check (volcheck.rs `check`, `scan`): the check holds the volumes lock exclusive (and nothing
--   else) from before it looks to after its repairs, and takes `repair` of what it finds: a
--   directory with its data and no row gets its row, a row with no directory is deleted, a
--   `.dead-` directory is removed with its data; it removes no directory of a name.
--   adopt (lifecycle/adopt.rs `adopt`, lifecycle/start.rs `start`):
--   - the starter holds the start lock from its read of the row to its write of `running` or
--     the removal of the container; the service holds it from its read of the row to the end of
--     the monitor and the write of `stopped`, and decides with `adopt_verdict` of the row it read
--     once it holds the lock.
--   store (storage/src/lock.rs `StoreHeld`, services/image.rs `remove_checked`, gc.rs, unowned.rs,
--   image/pull.rs, settle/remove.rs):
--   - what adds to the store or relies on what it has (a pull from its look to its begin, and again
--     from the commit of its layers to the record of its image; a create for its whole length; a
--     settle) holds it SHARED, and what takes away (a collection, `release_unused_layers`, the
--     removal of an image, the sweep of unowned files, `sweep_layer_files`) EXCLUSIVE: the mode is
--     `store_mode`;
--   - the removal of an image asks whether a container uses it, and whether the hold of a live build
--     pins it, AFTER it holds the lock (`image_verdict`), and so does the `--rmi` of a settle (it is
--     one transaction under the exclusive lock); a removal that is not forced leaves an image a build
--     pins, a forced one (`rmi -f`) takes it;
--   - a build (the engine's `ImagePin` for `velarx-build`, services/image/commit.rs `pin_image`)
--     holds the store shared, looks that the image is there and appends its pin to its hold, which
--     velarx-build keeps open; the hold ends with no lock when the build ends or dies; a collection decides a layer with `layer_verdict`, from the rows (image,
--     container) and what a pull in flight pins;
--   - a pull drops its hold (the pin) before the store lock it holds from the commit of its layers,
--     and records its image before it drops the pin; it takes the lease of its layers before the
--     store; the collection takes a lease only with a try, while it holds the store
--     (`remove_layer_unless_leased`);
--   - the sweep of unowned files tries the store and never waits for it, and the create holds the
--     store from its bundle to its row.
--   Where the shell differs from the program: a collection removes the staging of every layer, not
--   of one, and removes layers in batches; the program has one of each (the claims are about one
--   layer, the others are the same).  The first look of a pull and its second (the one under which
--   it pins) are two holds, as in the program.  A pull found staged (a lazy pull) and the images of
--   a read-only store are not in the world.  A create reads its image with `image_for_create`,
--   which also finds an image being pulled (staged) and may complete it; its look is
--   `create_verdict`'s of "the image is there", which for a staged pull is the pull (it has no
--   row; its layers are held by the pull's pin and then by the container's rows).  The program
--   does not say anything of the layers of a staged image, and a create from a directory
--   (`--rootfs`) looks at no image: neither is replayed.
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
--   Functions the shells call   TheModeOfAVolumeOperation, TheModeOfTheStore,
--                               ThePullFindsOnlyAWholeImage, TheVerdictOfALayer,
--                               TheVerdictOfAnImage, TheVerdictOfACreate,
--                               TheSweepRemovesOnlyWhatNoRowNames, TheVerdictOfAVolumeToTakeAway, TheEnsureOfAVolumeName,
--                               TheVerdictOfARename,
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
--   Store                       TheStoreLocksHeldAreTheLocksTaken, TheStoreLocksAreTakenInOrder,
--                               TheStoreChangesOnlyUnderItsLock, TheStoreNoActorEndsHolding,
--                               TheStoreExcludes, ACollectionExcludesWhatRelies,
--                               ACollectionRemovesOnlyAFreeLayer, OnlyACollectionRemovesALayer,
--                               AnImageGoesOnlyWhenNoContainerUsesIt, AnImageKeepsItsLayer,
--                               AContainerRowKeepsItsImage, ACreateKeepsItsImage,
--                               TheSweepTakesNoBundleOfACreate,
--                               APullFindingIsKeptWhileItAddsNames, APinKeepsALayerThePullFound,
--                               APullKeepsItsImageUntilItLetsGo, AFinishedActorHasNoPin,
--                               AStagingIsRemovedOnlyUnderItsLease, TheStoreHasNoDeadlock,
--                               ABuildPinsOnlyAnImageThatIsThere, ABuildHoldsItsPin,
--                               OnlyAForcedRemovalTakesTheImageOfABuild
--   Deaths, the check and       TheRepairOfTheCheck, TheCheckEndsAtRest,
--   several names               TheCheckRemovesNoDirectory, TheCheckHoldsTheVolumesExclusive,
--                               TheCheckRunsAlone, ADeathChangesNothingButItsLocks,
--                               TheDeadHoldNoLock, ExclusiveExcludesAfterDeaths,
--                               NoDeadlockWithTheDead, ACreateKeepsItsMountSourceAfterDeaths,
--                               AContainerRowKeepsItsVolumeAfterDeaths, WhatDeathsLeave,
--                               NoDirectoryWithoutARowAtRestOnEveryName,
--                               TheOtherNamesStayAsTheyWere, TheLocksStayToTheNextName
--   A rename                    TheLockOfARenameIsExclusive,
--                               TheLockOfARenameIsHeldFromTakeToRelease,
--                               ARenameMovesAVolumeExactlyWhenItGoes, ARenameFindsWhatItMoved,
--                               NoNameIsHalfOutsideARename,
--                               AContainerRowKeepsItsVolumeThroughARename
--   Start lock                  TheStartLockIsExclusive, TheStartLockIsHeldFromLockToUnlock,
--                               AnAdopterEndsOnlyAloneOnACreatedRow,
--                               AStarterKeepsItsMonitor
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
--     replay the steps of the shells listed there; NOT replayed, so by reading only: the STARTER
--     of the start lock (`start_checked` of lifecycle/start.rs: a start needs a monitor, a
--     runtime, a root file system and a network, which only the bats tests have, and the
--     start of a container that makes its monitor itself; the program's failure path is the
--     shell's now: a start that fails returns the error and lets the lock go, and a removal
--     that follows is another hold of the lock, in `remove`; a restart of a stopped container, a row the
--     program calls `Other`, makes the monitor, which the program does not); a create that tries again after its level was
--     taken (the store stays held, so its second run does not start at `CreateStart`); the
--     refusal of the row of a create by the unique indexes and the removal of its bundle (it
--     takes two creates at once), `collect` (its steps are not noted: it removes the staging of many layers, one try each), the sweep of unowned files (no unit test runs it), the cancel of a pull (it takes the store exclusive for the look at the containers and the mark; a pull handed to the engine that completes it is marked after the lock is let go), `volume rm -f`, and the removers of
--     a staging other than the sweep;
--   - the world of the sections up to "The start lock" is ONE volume name and nobody dies; that of
--     the section "Deaths, the check and several names" is M volume names and any actor may die.
--     In both, ONE container, ONE staging and ONE set of creates for the other protocols; what
--     two names share (the store lock, the volumes directory) is the locks only: the frame
--     lemma says a step of an actor changes the volume of its name and no other;
--   - failures other than a death: an I/O error that the code answers with a rollback (the
--     rollbacks of a create that fails after its directory, the move back of a directory when the
--     row cannot be deleted) is not a step: only the death that leaves the world as it was is
--     modelled.  A death is a move of the model, not of `step`: no shell takes it.  The model
--     counts the `.dead-` directories of a name, it does not name them (so it does not say that
--     one exists where a remover died: it says that a remover stopped there); `.new-`
--     directories (a create that died while it built its directory) are not in the model: they
--     carry no volume name and no row, and the check removes them (volcheck.rs);
--   - the check (volcheck.rs) as a whole: the claims are about what `repair` decides for the
--     existence of the row, the directory (with its data) and the `.dead-` directories; the
--     checks of the mode and of `volume.json`, a directory of another owner or a name that is
--     no volume name or has a `_data` that is no directory (findings left as they are: the world
--     of such a name is not at rest after the check), a directory with no `_data` and nothing
--     else (to the core there is no directory: the shell removes it with `unlink` and `rmdir`,
--     and the row), and the removal itself (`remove_dir_all_confined`) are the shell's.  A
--     `volume rm` that deletes its tree while the check deletes the same `.dead-` one is not
--     modelled (both end with the data gone; one may report a missing file);  A check that only looks
--     (no `repair`) takes the lock and lets it go without the step `Check`;
--   - `volume rename` is a program of its own (rename.rs: two names, the directory moved before
--     the row, an exclusive hold), with a world of its own, because the world of the volume model
--     has one name per actor and a rename works on two.  The two worlds are NOT put together: the
--     creates, the removals and the check are not actors of the rename model, and the renames are
--     not actors of the volume model; that the others wait for a rename is the exclusive lock's
--     (proved in the volume model for its own actors, by the same `volumes_mode`), and that a
--     rename that dies between the move of its directory and the replace of its row leaves the
--     new name a directory with no row and the old one a row with no directory, which the check
--     completes, is NOT modelled (no death in the rename model); `volume rm -f`, the
--     restart of a stopped container, the removal of a container (`rm`), and the forced removal
--     of an image are not programs either; nor is the `--rmi` of a settle ONE program of the
--     volume protocol (it lets the shared store go and takes it exclusive for the image rows
--     alone): there its two holds are replayed as two actors, a `SettleStart` run and a
--     `GcStart` run, and no volume claim holds of them as one actor (the store protocol has
--     it as one: `SettleRmi*`).  `volume prune` and a settle of several volumes are one hold over
--     several names, as the model has it (`Move.next_name`), and the shells do it: the data of
--     the names is deleted once after the hold, which the model counts and does not name;
--   - the removers of a staging other than the sweep;
--   - that a layer stays unpinned and not lazily staged while the sweep removes it: the sweep
--     looks at both at the step before it removes, and the world does not change them, so
--     TheSweepRemovesOnlyWhatStaysFree is a claim about that step, not about every order;
--   - the STORE protocol's world: ONE image, ONE layer it names, one pin, bundle directory and
--     container row per actor.  What many layers or images share (a layer that two images name,
--     the files two layers share, the batches of a collection) is not here: a layer another image
--     names is `named` for `layer_verdict`, which the SQL answers; that the SQL answers it right is
--     not claimed.  The initial world is assumed consistent (the image has its layer, a container
--     row has its image): a store that is not (a crash, the images of a read-only store, a
--     container whose image was removed by an engine that did not look) is `check`'s to repair;
--   - in the store protocol: the files of a layer (the removal of its rows is not the removal of its
--     objects and its EROFS image: `collect_storage` does that after, under the same lock, and a
--     layer a mount holds is kept by `unused_batches`, a look the model does not have), a lazy pull
--     (its staged layers are pinned in the staging area), the lock of the volumes (volume
--     protocol: store before volumes, proved there), the build's pin of an image
--     (`image_is_pinned`), `check` and `reset` (they take the store exclusive and are not
--     programs), and a pull that fails (its pin and its locks go with the guard: the drop of
--     `LetGo` is not a step);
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
--   - in the section "Deaths, the check and several names": `Crash.Reach g` is "a run of the actors
--     of `g`, any of which may die, on any number of volume names, can be in this state";
--     `g.ws a` is the world of the volume name `a` (`.row`, `.dir`, `.users`, `.dead`: its row, its
--     directory, a container row that mounts it, the number of `.dead-` directories not deleted),
--     `g.nm i` the name the actor `i` works on, `g.died i` whether it died, `g.holds i l` what it
--     holds of the lock `l` (nothing once it died), `g.Enabled i r` "the actor `i` can take the
--     step `r`", `w.check` the world `w` after the check;
--   - `ok r` is "the function returned `r`".
import LockCore.VolumeModel
import LockCore.CrashModel
import LockCore.RenameModel
import LockCore.StartModel
import LockCore.ClaimModel
import LockCore.LeaseModel
import LockCore.StoreModel
open Aeneas Aeneas.Std Result velarx_lock_core
namespace LockCore

/-! ## The functions the shells call -/

/-- **The mode of a volume operation.**  A volume is made, and a container that names one is
created, with the lock of the volumes shared; a volume is taken away (`volume rm`, `volume prune`,
the `--rm` of a container) with it exclusive.  NOT said: where the shells take the lock. -/
def TheModeOfAVolumeOperation : Prop :=
  volume.volumes_mode volume.Role.Make = ok Mode.Shared ∧
  volume.volumes_mode volume.Role.Take = ok Mode.Exclusive

/-- **What a create finds of a volume name.**  It uses a volume that has a row and its directory;
it makes one only where there is neither a row nor a directory; it refuses half of a volume (a
directory that no row names, or a row that has no directory: another create or a removal is
between its two writes, or one died there).  The shells call it (`look` of services/volume.rs:
a volume create, the mounts of a container create); a create refuses half of a volume and
writes nothing of it.  NOT said: how the row and the directory are found. -/
def TheEnsureOfAVolumeName : Prop :=
  ∀ row dir, volume.ensure row dir ⦃ v =>
    (v = volume.Ensure.Use ↔ (row = true ∧ dir = true)) ∧
    (v = volume.Ensure.Make ↔ (row = false ∧ dir = false)) ∧
    (v = volume.Ensure.Refuse ↔ row ≠ dir) ⦄

/-- **What a rename finds.**  With the lock held exclusive: the volume goes to its new name exactly
when it has a row, no container uses it and the new name has neither a row nor a directory; it
has no row (it is gone), a container uses it, or the new name is taken (half of a volume is
taken), otherwise, in that order.  The shell (`rename` of services/volume.rs) calls it.  NOT
said: the steps of a rename: see the section "A rename". -/
def TheVerdictOfARename : Prop :=
  ∀ row users free, volume.rename_verdict row users free ⦃ v =>
    (v = volume.Rename.Go ↔ (row = true ∧ users = false ∧ free = true)) ∧
    (v = volume.Rename.Absent ↔ row = false) ∧
    (v = volume.Rename.InUse ↔ (row = true ∧ users = true)) ∧
    (v = volume.Rename.Taken ↔ (row = true ∧ users = false ∧ free = false)) ⦄

/-- **What is done with a volume asked to go.**  With the lock held exclusive: it goes exactly
when it has a row and no container uses it; it has no row (it is gone) or a container uses it
otherwise.  NOT said: how the users are found. -/
def TheVerdictOfAVolumeToTakeAway : Prop :=
  ∀ row users, volume.verdict row users ⦃ v =>
    (v = volume.Verdict.Go ↔ (row = true ∧ users = false)) ∧
    (v = volume.Verdict.Absent ↔ row = false) ⦄

/-- **What the service does with a container it reads under the start lock.**  It ends the monitor
exactly when the row says `created`; a container whose row is gone (a removal went first) is left as gone, one in any other state is left to be observed.  NOT said: what a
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


/-! ## The store -/

/-- **The mode of the store lock.**  What adds to the store or relies on what it has (a pull, a
create, a settle) takes the store lock shared; what takes something away (a collection, the removal
of an image, the sweep of what no row names) takes it exclusive.  NOT said: where the shells take
it. -/
def TheModeOfTheStore : Prop :=
  store.store_mode store.Role.Use = ok Mode.Shared ∧
  store.store_mode store.Role.Take = ok Mode.Exclusive

/-- **What a pull finds.**  An image is taken as stored (only its names are added) exactly when it
has its row and its layers; any other case fetches. -/
def ThePullFindsOnlyAWholeImage : Prop :=
  ∀ image layers, store.pull_finds image layers ⦃ v =>
    (v = store.Found.Stored ↔ (image = true ∧ layers = true)) ⦄

/-- **What a collection does with a layer.**  It removes the layer exactly when the layer is there
and no image names it, no container row keeps it and no pull in flight pins it. -/
def TheVerdictOfALayer : Prop :=
  ∀ present named used pinned, store.layer_verdict present named used pinned ⦃ v =>
    (v = store.Layer.Remove ↔
      (present = true ∧ named = false ∧ used = false ∧ pinned = false)) ⦄

/-- **What the removal of an image does.**  With the store held exclusive, the image goes exactly
when it is there, no container uses it, and no live build pins it or the removal is forced; it is
absent when it has no row; a build that pins it keeps it from a removal that is not forced. -/
def TheVerdictOfAnImage : Prop :=
  ∀ present used pinned force, store.image_verdict present used pinned force ⦃ v =>
    (v = store.Image.Go ↔
      (present = true ∧ used = false ∧ (pinned = false ∨ force = true))) ∧
    (v = store.Image.Absent ↔ present = false) ∧
    (v = store.Image.Pinned ↔
      (present = true ∧ used = false ∧ pinned = true ∧ force = false)) ⦄

/-- **What a create does with its image.**  It goes on exactly when its image has a row. -/
def TheVerdictOfACreate : Prop :=
  ∀ image, store.create_verdict image ⦃ v => (v = store.Create.Go ↔ image = true) ⦄

/-- **What the sweep of unowned files removes.**  The files of a container id exactly when no row
names it. -/
def TheSweepRemovesOnlyWhatNoRowNames : Prop :=
  ∀ row, store.orphan_goes row ⦃ r => (r = true ↔ row = false) ⦄

/-- **What an actor holds of the store and the lease is what its steps took.**  A step that waits
for a lock finds it not held by the actor and the actor holds it, in the mode asked, after; a
`TryLock` is for the lock of the program, not held, and is given exactly when no other actor holds
it; a lock let go was held and is held no more; every other step leaves what is held. -/
def TheStoreLocksHeldAreTheLocksTaken : Prop :=
  ∀ pc obs r, store.step pc obs = ok r →
    Store.TakesWhatItAsks pc r ∧ Store.TriesWhatItAsks pc obs r ∧ Store.LetsGoWhatItUnlocks pc r ∧
    Store.KeepsTheRest pc r

/-- **The order of the locks.**  An actor that waits for a lock does not hold it, and waits for the
lease only while it holds no store: the lease is taken before the store, never the other way.  (The
collection asks for a lease with the store held, and only TRIES: see
`TheStoreLocksHeldAreTheLocksTaken`.) -/
def TheStoreLocksAreTakenInOrder : Prop :=
  ∀ pc obs r l m, store.step pc obs = ok r → r.op = store.Op.Lock l m →
    Store.holds pc l = Hold.No ∧ (l = store.Lock.Lease → Store.holds pc store.Lock.Store = Hold.No)

/-- **The world changes only under the store lock.**  A pin, a layer, an image, a bundle
directory, a container row and the pin of a build are written (and a directory and a row of the
actor deleted) only by an actor that holds the store, shared at least; an image, a layer and the
unowned directories are taken away only by one that holds it exclusive.  NOT said of the end of
the hold of a build (`UnpinImage`): it takes no lock (the kernel ends it when the build dies), and
only lets go. -/
def TheStoreChangesOnlyUnderItsLock : Prop :=
  ∀ pc obs r, store.step pc obs = ok r →
    (r.op = store.Op.Pin ∨ r.op = store.Op.Unpin ∨ r.op = store.Op.StoreLayer ∨
        r.op = store.Op.StoreImage ∨ r.op = store.Op.MakeDir ∨ r.op = store.Op.StoreRow ∨
        r.op = store.Op.RemoveDir ∨ r.op = store.Op.DeleteRow ∨ r.op = store.Op.PinImage →
      Store.holds pc store.Lock.Store ≠ Hold.No) ∧
    (r.op = store.Op.DeleteImage ∨ r.op = store.Op.RemoveLayer ∨ r.op = store.Op.RemoveOrphans →
      Store.holds pc store.Lock.Store = Hold.Exclusive)

/-- **No actor ends holding a lock.**  An actor that is done holds neither the lease nor the
store. -/
def TheStoreNoActorEndsHolding : Prop :=
  ∀ l, Store.holds store.Pc.Done l = Hold.No

/-- **Exclusive excludes.**  In every order: an actor that holds a lock exclusive (the store, or a
lease) is the only one that holds it, whatever the others are. -/
def TheStoreExcludes : Prop :=
  ∀ (n : Nat) (g : Store.G n), Store.Reach g → ∀ i j, i ≠ j → ∀ l,
    Store.holds (g.pc i) l = Hold.Exclusive → Store.holds (g.pc j) l = Hold.No

/-- **A collection excludes pulls, creates and removals.**  In every order: while an actor is in a
collection (from the store it took to the one it lets go), no other actor holds the store, so no
pull is between its look at the store and its record, no create and no settle is at work, and no
other collection or removal of an image is. -/
def ACollectionExcludesWhatRelies : Prop :=
  ∀ (n : Nat) (g : Store.G n), Store.Reach g → ∀ i, Store.Collecting (g.pc i) →
    ∀ j, j ≠ i → Store.holds (g.pc j) store.Lock.Store = Hold.No

/-- **A collection removes only a free layer.**  In every order: a collection at the step that
removes the layer finds it there, and no image, no container row and no pin of a pull in flight
that names or keeps it. -/
def ACollectionRemovesOnlyAFreeLayer : Prop :=
  ∀ (n : Nat) (g : Store.G n), Store.Reach g → ∀ i, g.pc i = store.Pc.GcRemoving →
    g.w.layer = true ∧ g.w.image = false ∧ (∀ k, g.w.row k ≠ true) ∧ (∀ k, g.w.pin k ≠ true)

/-- **Only a collection removes a layer.**  The step that removes the layer is taken only at the
place of the program of the collection where it removed the layer after `layer_verdict` said so. -/
def OnlyACollectionRemovesALayer : Prop :=
  ∀ pc obs r, store.step pc obs = ok r → r.op = store.Op.RemoveLayer → pc = store.Pc.GcRemoving

/-- **An image goes only when no container uses it.**  In every order: the step that deletes the
row of the image is taken when the image has its row and no container row exists (a container
row names its image).  NOT said: the containers that mount a directory of an image
(`containers_using_image` finds them; the world has the one kind of row). -/
def AnImageGoesOnlyWhenNoContainerUsesIt : Prop :=
  ∀ (n : Nat) (g : Store.G n), Store.Reach g → ∀ i r,
    store.step (g.pc i) (g.obs i) = ok r → r.op = store.Op.DeleteImage →
      g.w.image = true ∧ ∀ k, g.w.row k ≠ true

/-- **An image has its layer.**  In every order: whenever the image has its row, its layer has
its row (a pull commits the layer before it records the image; only a collection that finds the
image gone removes the layer). -/
def AnImageKeepsItsLayer : Prop :=
  ∀ (n : Nat) (g : Store.G n), Store.Reach g → g.w.image = true → g.w.layer = true

/-- **A container row keeps its image and its layer.**  In every order: a container row names an
image that has its row, and so its layer. -/
def AContainerRowKeepsItsImage : Prop :=
  ∀ (n : Nat) (g : Store.G n), Store.Reach g → ∀ j, g.w.row j = true →
    g.w.image = true ∧ g.w.layer = true

/-- **A create keeps its image for its whole length.**  In every order: a create between its
bundle directory and its row finds the image, its layer and its directory; one that wrote its row
finds the row and the directory (the sweep of unowned files keeps a directory that has a row). -/
def ACreateKeepsItsImage : Prop :=
  ∀ (n : Nat) (g : Store.G n), Store.Reach g → ∀ i,
    (g.pc i = store.Pc.CreateBundled →
      g.w.image = true ∧ g.w.layer = true ∧ g.w.dir i = true) ∧
    (g.pc i = store.Pc.CreateRowed → g.w.row i = true ∧ g.w.dir i = true)

/-- **The sweep of unowned files takes no bundle of a create.**  In every order: the step that
removes the files of the containers no row names is taken when no other actor holds the store,
so no create is between its first look and its end (its bundle has no row yet, and is not
the sweep's to remove). -/
def TheSweepTakesNoBundleOfACreate : Prop :=
  ∀ (n : Nat) (g : Store.G n), Store.Reach g → ∀ i r,
    store.step (g.pc i) (g.obs i) = ok r → r.op = store.Op.RemoveOrphans →
      ∀ j, j ≠ i → Store.holds (g.pc j) store.Lock.Store = Hold.No

/-- **A pull that found its image stored finds it when it adds the names.**  In every order: a
pull between the look that found the image and its layers stored and the release of the store has
the image and its layer. -/
def APullFindingIsKeptWhileItAddsNames : Prop :=
  ∀ (n : Nat) (g : Store.G n), Store.Reach g → ∀ j, Store.Naming (g.pc j) →
    g.w.image = true ∧ g.w.layer = true

/-- **A pin keeps a layer the pull found.**  In every order: a pull that pinned a layer it found
stored (or whose commit has put it there) finds it until it drops its pin, though it holds no store
while it downloads: a collection reads the pin. -/
def APinKeepsALayerThePullFound : Prop :=
  ∀ (n : Nat) (g : Store.G n), Store.Reach g → ∀ j, Store.Found (g.pc j) → g.w.layer = true

/-- **A pull keeps its image until it lets go of the store.**  In every order: a pull that
recorded its image finds it, and its layer, until it has dropped its pin and let go of the
store. -/
def APullKeepsItsImageUntilItLetsGo : Prop :=
  ∀ (n : Nat) (g : Store.G n), Store.Reach g → ∀ j, Store.Recorded (g.pc j) →
    g.w.image = true ∧ g.w.layer = true

/-- **A pull that ends has dropped its pin.**  In every order: an actor that is done has no pin. -/
def AFinishedActorHasNoPin : Prop :=
  ∀ (n : Nat) (g : Store.G n), Store.Reach g → ∀ j, g.pc j = store.Pc.Done → g.w.pin j = false

/-- **A staging is removed only under its lease.**  In every order: the collection at the step
that goes on with a lease it tried holds it exclusive, and no other actor holds it (a puller
that holds the lease and waits for the store does not make the collection wait: it only tried). -/
def AStagingIsRemovedOnlyUnderItsLease : Prop :=
  ∀ (n : Nat) (g : Store.G n), Store.Reach g → ∀ i, g.pc i = store.Pc.GcStaged →
    Store.holds (g.pc i) store.Lock.Lease = Hold.Exclusive ∧
    ∀ j, j ≠ i → Store.holds (g.pc j) store.Lock.Lease = Hold.No

/-- **No deadlock on the store.**  In every order, in every state a run can reach, either every
actor is done or some actor can take a step. -/
def TheStoreHasNoDeadlock : Prop :=
  ∀ (n : Nat) (g : Store.G n), Store.Reach g →
    (∀ i, g.pc i = store.Pc.Done) ∨ ∃ g', Store.Move g g'

/-- **A build pins only an image that is there, under the store.**  The step that pins the image
in the hold of a build is taken by a build that holds the store shared and found the image (its
row): a removal, which holds the store exclusive, comes wholly before the pin (and the build then
finds no image) or wholly after it (and finds the pin). -/
def ABuildPinsOnlyAnImageThatIsThere : Prop :=
  ∀ pc obs r, store.step pc obs = ok r → r.op = store.Op.PinImage →
    pc = store.Pc.BuildLooks ∧ obs.image = true ∧
      Store.holds pc store.Lock.Store = Hold.Shared

/-- **A build holds its pin until its hold ends.**  In every order: the hold of a build pins the
image exactly from the step that pinned it to the end of the hold, though the build holds no store
meanwhile. -/
def ABuildHoldsItsPin : Prop :=
  ∀ (n : Nat) (g : Store.G n), Store.Reach g → ∀ j,
    g.w.hold j = true ↔ Store.Building (g.pc j)

/-- **Only a forced removal takes the image of a build.**  In every order: while a build holds its
pin (from the pin to the end of its hold), the step that deletes the row of the image is taken
only by a removal that is forced (`rmi -f`, as podman's: the build fails when it reads it); a
removal that is not forced, a prune and the `--rmi` of a settle leave it. -/
def OnlyAForcedRemovalTakesTheImageOfABuild : Prop :=
  ∀ (n : Nat) (g : Store.G n), Store.Reach g → ∀ i r j,
    store.step (g.pc i) (g.obs i) = ok r → r.op = store.Op.DeleteImage →
      Store.Building (g.pc j) → g.pc i = store.Pc.RmLooks true
/-! ## Deaths, the check and several names

The model of these claims (CrashModel.lean) puts N actors on any number of volume names, the
actors of the programs above plus the check (`CheckStart`), and lets any actor die at any step:
the world stays as the actor left it, and the locks it held are let go.  An actor that holds the
volumes lock exclusive at the end of a removal may go on to the next name with the lock still
held (`prune`, a settle of several volumes); that is a move of the model that no shell makes
today, and the claims say what would hold if one did. -/

/-- **What the check does about what it finds.**  A directory with its data and a row: nothing; a
directory and no row: the row is written; a row and no directory: the row is deleted; a `.dead-`
directory: it is removed.  (It is `repair` the check calls for each entry it finds.) -/
def TheRepairOfTheCheck : Prop :=
  (∀ row dir, volume.repair row dir false ⦃ v =>
    (v = volume.Repair.Keep ↔ row = dir) ∧
    (v = volume.Repair.WriteRow ↔ (row = false ∧ dir = true)) ∧
    (v = volume.Repair.DropRow ↔ (row = true ∧ dir = false)) ⦄) ∧
  (∀ row dir, volume.repair row dir true = ok volume.Repair.RemoveDead)

/-- **The check ends in a world at rest.**  From ANY world of a name (any of the four ways the row and
the directory can be there or not, any number of `.dead-` directories, a container row or not): after
the check the row is there exactly when the directory is, and no `.dead-` directory is left.  NOT
said: that the repairs of the shell succeed (a directory it cannot read is a finding it leaves),
nor what the check does to a directory that is no volume (see "Not claimed"). -/
def TheCheckEndsAtRest : Prop :=
  ∀ w : Volume.W, w.check.row = w.check.dir ∧ w.check.dead = 0

/-- **The check removes no directory a row names.**  From ANY world of a name: the directory (a
volume with its data) is there after the check exactly when it was before (it is never removed,
only a `.dead-` one is),
a directory that is there has its row after (written when it had none), and the container
rows are as they were.  So the data of a volume a row names is kept; what the check deletes is
the row of a volume with no directory, and the data of the `.dead-` directories. -/
def TheCheckRemovesNoDirectory : Prop :=
  ∀ w : Volume.W, w.check.dir = w.dir ∧ w.check.users = w.users ∧
    (w.dir = true → w.check.row = true)

/-- **The check holds the volumes lock exclusive.**  The step that repairs is taken by an actor
that holds the lock of the volumes exclusive: no create, no removal and no other check is between
two writes meanwhile. -/
def TheCheckHoldsTheVolumesExclusive : Prop :=
  ∀ pc obs r, volume.step pc obs = ok r → r.op = volume.Op.Check →
    Volume.holds pc volume.Lock.Volumes = Hold.Exclusive

/-- **The check runs alone.**  In every order, any actor may die: while a check repairs, no
other actor that is alive holds the lock of the volumes, in any mode. -/
def TheCheckRunsAlone : Prop :=
  ∀ (n : Nat) (g : Crash.F n), Crash.Reach g → ∀ i, g.died i = false →
    g.pc i = volume.Pc.CheckHeld → ∀ j, j ≠ i → g.holds j volume.Lock.Volumes = Hold.No

/-- **A death changes nothing but the locks of the dead.**  The actor that dies stays where it was
(its `pc`, its name), no volume changes, the actors that live hold what they held, and the dead one
holds nothing: `flock` lets go of a lock when the process ends. -/
def ADeathChangesNothingButItsLocks : Prop :=
  ∀ (n : Nat) (g : Crash.F n) (i : Fin n),
    (g.kill i).ws = g.ws ∧ (g.kill i).pc = g.pc ∧ (g.kill i).nm = g.nm ∧
    (∀ l, (g.kill i).holds i l = Hold.No) ∧
    (∀ j, j ≠ i → ∀ l, (g.kill i).holds j l = g.holds j l)

/-- **No lock is held by a dead actor.**  In every order, with any deaths. -/
def TheDeadHoldNoLock : Prop :=
  ∀ (n : Nat) (g : Crash.F n), Crash.Reach g → ∀ i, g.died i = true →
    ∀ l, g.holds i l = Hold.No

/-- **Exclusive excludes, whoever dies.**  In every order, with any deaths, on any number of
names: an actor that holds a lock exclusive is the only one that holds it. -/
def ExclusiveExcludesAfterDeaths : Prop :=
  ∀ (n : Nat) (g : Crash.F n), Crash.Reach g → ∀ i j, i ≠ j → ∀ l,
    g.holds i l = Hold.Exclusive → g.holds j l = Hold.No

/-- **No deadlock, with the dead.**  In every order, with any deaths: either every actor is done
or dead, or some actor that is alive can take a step (a lock it asks for is given by those that
live: the dead hold none). -/
def NoDeadlockWithTheDead : Prop :=
  ∀ (n : Nat) (g : Crash.F n), Crash.Reach g →
    (∀ i, g.died i = true ∨ g.pc i = volume.Pc.Done) ∨ ∃ i r, g.Enabled i r

/-- **A create keeps its mount source, whoever dies.**  In every order, with any deaths and any
number of names: a container create that is alive and holds the volumes lock after it found or made
its volume finds the directory and the row of that volume there. -/
def ACreateKeepsItsMountSourceAfterDeaths : Prop :=
  ∀ (n : Nat) (g : Crash.F n), Crash.Reach g → ∀ i, g.died i = false →
    Volume.Holding (g.pc i) → (g.ws (g.nm i)).dir = true ∧ (g.ws (g.nm i)).row = true

/-- **A container row keeps its volume, whoever dies.**  In every order, with any deaths, for
every name: when a container row names the volume, the volume has its directory and its row. -/
def AContainerRowKeepsItsVolumeAfterDeaths : Prop :=
  ∀ (n : Nat) (g : Crash.F n), Crash.Reach g → ∀ a, (g.ws a).users = true →
    (g.ws a).dir = true ∧ (g.ws a).row = true

/-- **What deaths leave.**  In every order, when every actor is done or dead, each volume name is
in one of three states: at rest (its row exactly when its directory); a directory and no row,
because a create died between its directory and its row; or a row and no directory, because a
removal died between the move of the directory away and the delete of the row.  There is no
other state: a death never leaves a row with half a directory, and never a row that names a
directory that was never made.  (The data of the removal that died is in a `.dead-` directory;
the model counts those and does not say there is one here.  The check ends all three states, and
a create (of a volume or of a container on one) or a rename that finds the second or the third
state does not take it: see `TheEnsureOfAVolumeName`; a removal finishes the third.) -/
def WhatDeathsLeave : Prop :=
  ∀ (n : Nat) (g : Crash.F n), Crash.Reach g →
    (∀ i, g.died i = true ∨ g.pc i = volume.Pc.Done) → ∀ a,
      (g.ws a).row = (g.ws a).dir ∨
      ((g.ws a).dir = true ∧ (g.ws a).row = false ∧
        ∃ i, g.died i = true ∧ Volume.Made (g.pc i) ∧ g.nm i = a) ∨
      ((g.ws a).row = true ∧ (g.ws a).dir = false ∧
        ∃ i, g.died i = true ∧ Volume.Moved (g.pc i) ∧ g.nm i = a)

/-- **No directory without a row, no row without a directory, on every name.**  In every order, when
nobody died and no actor holds the volumes lock: every volume name has its directory exactly when
it has its row. -/
def NoDirectoryWithoutARowAtRestOnEveryName : Prop :=
  ∀ (n : Nat) (g : Crash.F n), Crash.Reach g → (∀ i, g.died i = false) →
    (∀ i, Volume.holds (g.pc i) volume.Lock.Volumes = Hold.No) → ∀ a, (g.ws a).row = (g.ws a).dir

/-- **The other names stay as they were.**  A step of an actor changes the volume of its name and no
other (the check, which repairs every name, is the one step that does). -/
def TheOtherNamesStayAsTheyWere : Prop :=
  ∀ (n : Nat) (g : Crash.F n) (i : Fin n) (r : volume.Step), g.Enabled i r →
    r.op ≠ volume.Op.Check → ∀ a, a ≠ g.nm i → (g.after i r).ws a = g.ws a

/-- **The locks stay to the next name.**  An actor at the end of a removal (or its refusal) that goes on to
the check of the next name holds exactly what it held (the volumes lock exclusive, and the store
shared for a settle), no volume changes, and its next step is the check of the verdict. -/
def TheLocksStayToTheNextName : Prop :=
  ∀ (n : Nat) (g : Crash.F n) (i : Fin n) (s : Bool) (b : Nat), g.died i = false →
    (g.pc i = volume.Pc.RemoveRowGone s ∨ g.pc i = volume.Pc.RemoveRefused s) →
    (∀ l, (g.goNext i s b).holds i l = g.holds i l) ∧ (g.goNext i s b).ws = g.ws ∧
    (g.goNext i s b).pc i = volume.Pc.RemoveCheck s ∧ (g.goNext i s b).nm i = b

/-! ## A rename -/

/-- **The lock of a rename is exclusive.**  In every order of N renames, at most one holds the
lock of the volumes when one holds it exclusive: the others hold nothing, so none looks at a
volume or moves it meanwhile.  NOT said: that the creates, the removals and the check, which are
not actors of this model, wait for it (that is `ExclusiveExcludes`, of the volume model). -/
def TheLockOfARenameIsExclusive : Prop :=
  ∀ (n : Nat) (g : Rename.G n), Rename.Reach g → ∀ i j, i ≠ j →
    Rename.holdOf (g.pc i) = Hold.Exclusive → Rename.holdOf (g.pc j) = Hold.No

/-- **The lock of a rename is held from its take to its release.**  A step that asks for the lock
asks for it exclusive, finds the actor holding nothing and leaves it holding it exclusive; the step
that lets go finds it held and leaves nothing held; every other step leaves what is held.  So the
look at the volume, the move of the directory and the replace of the row are all under the lock,
and no rename ends holding it. -/
def TheLockOfARenameIsHeldFromTakeToRelease : Prop :=
  ∀ pc obs r, rename.step pc obs = ok r →
    (∀ m, r.op = rename.Op.Lock m → m = Mode.Exclusive ∧ Rename.holdOf pc = Hold.No ∧
        Rename.holdOf r.next = Hold.Exclusive) ∧
    (r.op = rename.Op.Unlock → Rename.holdOf pc = Hold.Exclusive ∧ Rename.holdOf r.next = Hold.No) ∧
    ((∀ m, r.op ≠ rename.Op.Lock m) → r.op ≠ rename.Op.Unlock →
      Rename.holdOf r.next = Rename.holdOf pc)

/-- **A rename moves a volume exactly when it goes.**  The directory is moved at the look, and only
when the volume has a row, no container row mounts it and the new name has neither a row nor a
directory (`rename_verdict`: a refused rename takes no step that changes a name); the row is
replaced at the step after the move and at no other. -/
def ARenameMovesAVolumeExactlyWhenItGoes : Prop :=
  ∀ pc obs r, rename.step pc obs = ok r →
    (r.op = rename.Op.MoveDir ↔
      (pc = rename.Pc.Check ∧ obs.row = true ∧ obs.users = false ∧ obs.free = true)) ∧
    (r.op = rename.Op.MoveRow ↔ pc = rename.Pc.Moved)

/-- **A rename finds what it moved.**  In every order: a rename between the move of its directory
and the replace of its row finds the directory at the new name and the row at the old one, no
container row on the volume, and no row at the new name (nobody took it meanwhile). -/
def ARenameFindsWhatItMoved : Prop :=
  ∀ (n : Nat) (g : Rename.G n), Rename.Reach g → ∀ i, g.pc i = rename.Pc.Moved →
    (g.ws (g.src i)).dir = false ∧ (g.ws (g.src i)).row = true ∧ (g.ws (g.src i)).users = false ∧
    (g.ws (g.dst i)).dir = true ∧ (g.ws (g.dst i)).row = false ∧ (g.ws (g.dst i)).users = false

/-- **No name is half of a volume outside a rename.**  In every order, with no rename between the
move of its directory and the replace of its row: every volume name has its row exactly when it
has its directory.  NOT said: a rename that dies between the two (see "Not claimed"). -/
def NoNameIsHalfOutsideARename : Prop :=
  ∀ (n : Nat) (g : Rename.G n), Rename.Reach g → (∀ i, g.pc i ≠ rename.Pc.Moved) →
    ∀ a, (g.ws a).row = (g.ws a).dir

/-- **A container row keeps its volume through a rename.**  In every order, for every name: when a
container row mounts the volume, the name has its row and its directory. -/
def AContainerRowKeepsItsVolumeThroughARename : Prop :=
  ∀ (n : Nat) (g : Rename.G n), Rename.Reach g → ∀ a, (g.ws a).users = true →
    (g.ws a).row = true ∧ (g.ws a).dir = true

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
started the container finds the monitor there and the row still `created`. -/
def AStarterKeepsItsMonitor : Prop :=
  ∀ (n : Nat) (g : Start.G n), Start.Reach g → ∀ i, Start.Mid (g.pc i) →
    g.w.monitor = true ∧ g.w.row = start.Row.Created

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
