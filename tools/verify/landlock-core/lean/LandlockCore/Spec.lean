-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of crates/landlock-core, the rights of a Landlock
-- ruleset, in words and in statements, with no proof.  This file is what a reviewer reads; Lean
-- checks the rest (the proofs are in Table.lean and Claims.lean).
--
-- Why it is needed: Landlock confines the processes that parse what an image or a registry
-- sends.  Two bugs of the rights of a ruleset stopped Velarx from working on every kernel before
-- Linux 7.1: a rule masked down to nothing (the kernel refuses an empty rule), and a ruleset
-- that REQUIRED the rights of ABI 9 (no pull could start).  `velarx-sys` now makes every
-- ruleset from the numbers of this crate (`confine.rs`: the raw system calls of the monitor;
-- `ruleset.rs`: the `landlock` crate, for everything else).  Each claim below is for EVERY
-- kernel ABI (a number of 32 bits) and every request over all 64 bits.  A proof is worth what its
-- statement says, so each claim has a comment of what it claims and of what it does NOT.
--
-- Total correctness: each claim says that the function RETURNS, whatever the input (a few
-- comparisons and bit operations: no loop, no division, no index), and that its answer is as
-- stated.
--
-- Upper and lower bounds: "no rule has more than ..." alone is satisfied by a function that
-- always answers with nothing.  So the claims come in two kinds: what may NOT be (an empty rule,
-- a right beyond the kernel, a requirement beyond the floor) and what MUST be (a right the kernel
-- has is kept, every right the kernel knows is handled, the floor is required).
--
-- Read before this file: lib.rs of crates/landlock-core.
--
-- Index.  What each claim is about, what is trusted and what is not claimed:
--
--   Claimed (each for every input; the function returns, and):
--     NothingPanics                      all five functions return, always
--     TheRightsOfEachAbi                 what a kernel of each ABI handles: the file system rights
--                                        (13, 14, 15, 16, 17 of them), TCP from ABI 4, the scopes
--                                        from ABI 6
--     RightsGrowWithTheAbi               a later ABI handles all that an earlier one does
--     EveryKnownRightIsHandled           a ruleset handles every right of its kernel, and scopes
--                                        what was asked and the kernel has
--     NoRuleIsEmpty                      a rule that is made has a right
--     ARuleIsWithinTheHandled            its rights were asked for, and the kernel handles them
--     NoRightTheKernelHasIsDropped       a right asked for that the kernel handles stays in the
--                                        rule (the rule is not made only when there is none)
--     TheFirstRightsAreAlwaysRequired    the 13 rights of ABI 1 are required, for every ruleset
--     TheFloorIsRequired                 `everything`: the rights up to the floor, the TCP rights
--                                        asked for and the scopes asked for are required
--     NothingBeyondTheFloorIsRequired    the rights of a later ABI are never required
--     ARefusalIsOfAnOlderKernel          `everything` with scopes: a kernel refuses the process
--                                        exactly when it is older than the floor (and has Landlock)
--     LaterRightsAreBestEffort           the rights after the floor are asked for, not required
--
--   Trusted: Charon and Aeneas (../../pins) and the models of the standard library Aeneas
--   itself has (the integer operations); no model is written by hand.
--   Assumed: `Refused` below, the rule by which the `landlock` crate refuses a process (a hard
--   requirement the kernel does not handle all of); the crate and the kernel are not translated,
--   so ARefusalIsOfAnOlderKernel holds of the crate only as far as this rule does.  That the
--   numbers of `fs_rights` are the rights of the kernel is the table `FsRightsOfAbi`, which a
--   reviewer compares with <linux/landlock.h>; a test of `velarx-sys` checks it against the
--   `landlock` crate.
--
-- Not claimed: the system calls themselves and what the kernel does with a ruleset; the
--   rule of a path (the shell opens it, and makes the rule of `rule`); the `landlock` crate's
--   own compatibility logic; which rights each process is given (a list of the shell); that
--   the kernel's ABI is read correctly.
--
-- Notation:
--   - `f x ⦃ answer => P answer ⦄` reads: the Rust function `f`, given `x`, returns (it does not
--     panic) and its answer satisfies `P answer`.
--   - A set of rights is a `u64` `s`; `Has s i` says bit `i` of `s` is 1, that is, right `i` is in
--     the set.  `Within a b` says `a` is a part of `b`.
--   - `∀ x, P` is "for every x, P"; `∃ x, P` is "there is an x such that P"; `∧` is "and",
--     `∨` is "or", `→` is "if ... then", `↔` is "exactly when", `¬` is "not".
--   - `some m` and `none` are the two answers of `rule`: a rule with the rights `m`, or no rule.
import Extracted.Funs

open Aeneas Aeneas.Std Result velarx_landlock_core

namespace LandlockCore

/-- Right `i` is in the set `s`: bit `i` of the `u64` is 1 (bit 0 is the lowest). -/
def Has (s : Std.U64) (i : Fin 64) : Prop :=
  s.bv[i] = true

/-- Every right of `a` is in `b`: `a` is a part of `b` (`a` may be equal to `b`). -/
def Within (a b : Std.U64) : Prop :=
  ∀ i, Has a i → Has b i

/-- How many file system rights a kernel of ABI `abi` has: they are bits 0 to this number
minus one.  13 in ABI 1, REFER in ABI 2, TRUNCATE in ABI 3, IOCTL_DEV in ABI 5 and
RESOLVE_UNIX in ABI 9 (the ABIs 4, 6, 7 and 8 add none); none for ABI 0, a kernel without
Landlock.  This is the table of <linux/landlock.h>, as a reviewer reads it. -/
def FsRightsOfAbi (abi : Nat) : Nat :=
  if abi = 0 then 0 else if abi = 1 then 13 else if abi = 2 then 14
  else if abi ≤ 4 then 15 else if abi ≤ 8 then 16 else 17

/-- The file system rights of the floor, the oldest kernel Velarx runs on (ABI 6). -/
def FsRightsOfTheFloor : Nat :=
  FsRightsOfAbi 6

/-- A kernel that handles `kernel` cannot enforce the rights `hard`: some right of `hard` is not
handled.

An assumption, not proved: that this is when the process is refused.  The `landlock` crate,
given `hard` as a hard requirement (`CompatLevel::HardRequirement`), is taken to refuse the
process exactly when the kernel does not handle some right of it.  That is the crate's code
and the kernel's, which are not translated; the claims that use `Refused` are worth what this
assumption is. -/
def Refused (hard kernel : Rights) : Prop :=
  ¬ (Within hard.fs kernel.fs ∧ Within hard.net kernel.net ∧ Within hard.scope kernel.scope)

/-- **Every function returns.**  `fs_rights`, `handled`, `ruleset`, `rule` and `required` return
for every ABI and every request: no panic, no overflow.

Not said: what they return (the claims below). -/
def NothingPanics : Prop :=
  (∀ abi : Std.U32, fs_rights abi ⦃ _ => True ⦄) ∧
  (∀ abi : Std.U32, handled abi ⦃ _ => True ⦄) ∧
  (∀ (abi : Std.U32) (scope : Std.U64), ruleset abi scope ⦃ _ => True ⦄) ∧
  (∀ (abi : Std.U32) (asked : Std.U64), rule abi asked ⦃ _ => True ⦄) ∧
  (∀ (abi : Std.U32) (net : Std.U64) (scopes everything : Bool),
    required abi net scopes everything ⦃ _ => True ⦄)

/-- **The rights of each ABI.**  `handled abi` is what a kernel of that ABI handles:
- the file system rights `0 .. FsRightsOfAbi abi - 1`, exactly (see `FsRightsOfAbi`);
- the TCP rights (bind and connect, bits 0 and 1) from ABI 4, none before;
- the scopes (abstract UNIX sockets and signals, bits 0 and 1) from ABI 6, none before.

Not said: that this is what the kernel does (the table is read from the kernel's header and
checked against the `landlock` crate by a test of `velarx-sys`); the rights of the network
other than TCP (the engine uses no other). -/
def TheRightsOfEachAbi : Prop :=
  ∀ abi : Std.U32, handled abi ⦃ k =>
    (∀ i : Fin 64, Has k.fs i ↔ i.val < FsRightsOfAbi abi.val) ∧
    (∀ i : Fin 64, Has k.net i ↔ (4 ≤ abi.val ∧ i.val < 2)) ∧
    (∀ i : Fin 64, Has k.scope i ↔ (6 ≤ abi.val ∧ i.val < 2)) ⦄

/-- **A later ABI handles all that an earlier one does**: for `a ≤ b`, every right of `handled a`
(file system, TCP, scopes) is in `handled b`.

Not said: that a later ABI handles more (it often does not: ABIs 4, 6, 7 and 8 add no file
system right). -/
def RightsGrowWithTheAbi : Prop :=
  ∀ a b : Std.U32, a.val ≤ b.val → handled a ⦃ ka => handled b ⦃ kb =>
    Within ka.fs kb.fs ∧ Within ka.net kb.net ∧ Within ka.scope kb.scope ⦄ ⦄

/-- **A ruleset handles every right its kernel knows.**  `ruleset abi scope` is the ruleset that
`confine.rs` makes on a kernel of ABI `abi`, scoping what `scope` names.  It handles exactly the
file system and TCP rights of `handled abi`, so a right the kernel has is never silently allowed
to everyone; its scopes are exactly those of `scope` that the kernel has.

Not said: that `scope` is the right one for a thread (the shell chooses); that a ruleset is
made on a kernel without Landlock (it is not: ABI 0 makes none). -/
def EveryKnownRightIsHandled : Prop :=
  ∀ (abi : Std.U32) (scope : Std.U64), ruleset abi scope ⦃ r =>
    handled abi ⦃ k =>
      r.fs = k.fs ∧ r.net = k.net ∧ ∀ i, Has r.scope i ↔ (Has k.scope i ∧ Has scope i) ⦄ ⦄

/-- **No rule is empty.**  `rule abi asked` is the rule `allow_beneath` makes of the rights
`asked` on a kernel of ABI `abi`: when it is a rule `some m`, `m` is not 0, so the kernel never
gets the empty rule it refuses (ENOMSG: the monitor's threads did not run before Linux 7.1).

Not said: which rights `m` has (the two claims below). -/
def NoRuleIsEmpty : Prop :=
  ∀ (abi : Std.U32) (asked : Std.U64), rule abi asked ⦃ answer =>
    ∀ m, answer = some m → m ≠ 0#u64 ⦄

/-- **A rule is within what was asked and what is handled.**  When `rule abi asked` is `some m`,
every right of `m` was asked for, and is a file system right of ABI `abi`: the kernel is never
given a right it does not know (it would refuse the rule).

Not said: that the rights asked for are kept (the next claim). -/
def ARuleIsWithinTheHandled : Prop :=
  ∀ (abi : Std.U32) (asked : Std.U64), rule abi asked ⦃ answer =>
    ∀ m, answer = some m → ∀ i : Fin 64, Has m i → Has asked i ∧ i.val < FsRightsOfAbi abi.val ⦄

/-- **No right the kernel has is dropped.**  For every right `i` asked for that a kernel of ABI
`abi` has (`i < FsRightsOfAbi abi`), `rule abi asked` is a rule that has it.  So a rule is
left out (`none`) only when none of the rights asked for exists on the kernel.

Not said: anything of the rights the kernel lacks (they are left out, as the claim above says). -/
def NoRightTheKernelHasIsDropped : Prop :=
  ∀ (abi : Std.U32) (asked : Std.U64), rule abi asked ⦃ answer =>
    ∀ i : Fin 64, Has asked i → i.val < FsRightsOfAbi abi.val → ∃ m, answer = some m ∧ Has m i ⦄

/-- **The rights of ABI 1 are always required.**  For every request, `hard` (what the kernel
must enforce) has all 13 file system rights of the first ABI, `everything` or not.

Not said: that more is required (the next claim). -/
def TheFirstRightsAreAlwaysRequired : Prop :=
  ∀ (abi : Std.U32) (net : Std.U64) (scopes everything : Bool),
    required abi net scopes everything ⦃ r => ∀ i : Fin 64, i.val < 13 → Has r.hard.fs i ⦄

/-- **The floor is required.**  For `everything`, with `1 ≤ abi`:
- `hard` has exactly the file system rights of the ABI `abi`, or of the floor if that is older
  (`FsRightsOfAbi (min abi 6)`);
- its TCP rights are `net`, as asked, and its scopes are both of them when `scopes`, none when not.
For a ruleset that is not `everything` (`Must::Files`), `hard` has the 13 rights of ABI 1 only:
no TCP, no scope.

Not said: what the kernel does when it cannot enforce them (`Refused`, the claims below). -/
def TheFloorIsRequired : Prop :=
  ∀ (abi : Std.U32) (net : Std.U64) (scopes everything : Bool), 1 ≤ abi.val →
    required abi net scopes everything ⦃ r =>
      (everything = true →
        (∀ i : Fin 64, Has r.hard.fs i ↔ i.val < FsRightsOfAbi (min abi.val 6)) ∧
        r.hard.net = net ∧
        (∀ i : Fin 64, Has r.hard.scope i ↔ (scopes = true ∧ i.val < 2))) ∧
      (everything = false →
        (∀ i : Fin 64, Has r.hard.fs i ↔ i.val < 13) ∧ r.hard.net = 0#u64 ∧
        r.hard.scope = 0#u64) ⦄

/-- **Nothing beyond the floor is required.**  For every request whose TCP rights are TCP
rights, the rights of `hard` are within what a kernel of the floor ABI (6) handles: the
rights of the ABIs after it (the sockets looked up by name, ABI 9) are never required, so a
kernel of Linux 6.12 can start every process.

Not said: that the floor kernel enforces them (the claims below). -/
def NothingBeyondTheFloorIsRequired : Prop :=
  ∀ (abi : Std.U32) (net : Std.U64) (scopes everything : Bool), Within net 3#u64 →
    required abi net scopes everything ⦃ r =>
      handled 6#u32 ⦃ k =>
        Within r.hard.fs k.fs ∧ Within r.hard.net k.net ∧ Within r.hard.scope k.scope ⦄ ⦄

/-- **A refusal is of an older kernel, exactly.**  For every ABI and request whose TCP rights are
TCP rights, and a kernel `kernel` that has Landlock (ABI 1 or later), `hard` is refused by that
kernel (`Refused`) in these cases, and only in them:
- a kernel of the floor or later never refuses (any request, `everything` or not);
- a kernel older than the floor refuses `everything` with scopes, whatever the ABI asked for.

So the process is refused exactly when the kernel is older than Linux 6.12, never because of an
ABI 9 right.

Not said: a kernel without Landlock (ABI 0: the shell starts no process); the refusal for an
`everything` ruleset without scopes on a kernel between 4 and 6 (it depends on the rights
asked for, and no claim is made). -/
def ARefusalIsOfAnOlderKernel : Prop :=
  ∀ (abi : Std.U32) (net : Std.U64) (scopes everything : Bool) (kernel : Std.U32),
    Within net 3#u64 → 1 ≤ kernel.val →
    required abi net scopes everything ⦃ r => handled kernel ⦃ k =>
      (6 ≤ kernel.val → ¬ Refused r.hard k) ∧
      (kernel.val < 6 → everything = true → scopes = true → Refused r.hard k) ⦄ ⦄

/-- **The rights after the floor are best effort.**  For `1 ≤ abi` and every request:
- `soft` (what is asked for from the kernel, as far as it has it) has exactly the file system
  rights of the ABI `abi` (the ones `hard` has are among them);
- every file system right of the ABI `abi` after the floor's (bit 16, RESOLVE_UNIX, for ABI 9) is
  in `soft` and not in `hard`: it is asked for and never required.
- the TCP rights and the scopes of `hard` are within `soft`'s.

Not said: that a kernel that has them enforces them (the kernel's and the crate's). -/
def LaterRightsAreBestEffort : Prop :=
  ∀ (abi : Std.U32) (net : Std.U64) (scopes everything : Bool), 1 ≤ abi.val →
    required abi net scopes everything ⦃ r =>
      (∀ i : Fin 64, Has r.soft.fs i ↔ i.val < FsRightsOfAbi abi.val) ∧
      (∀ i : Fin 64, FsRightsOfTheFloor ≤ i.val → i.val < FsRightsOfAbi abi.val →
        Has r.soft.fs i ∧ ¬ Has r.hard.fs i) ∧
      Within r.hard.net r.soft.net ∧ Within r.hard.scope r.soft.scope ⦄

end LandlockCore
