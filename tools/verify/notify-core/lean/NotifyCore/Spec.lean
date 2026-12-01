-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of crates/notify-core, the rule by which the monitor lets
-- the messages of a container reach the service manager that runs the engine (the `sd_notify`
-- protocol), in words and in statements, with no proof.  This file is what a reviewer reads; Lean
-- checks the rest (the proofs are in the other files of NotifyCore/, and Theorems.lean ties each
-- claim below to its proof).
--
-- Why it is needed: a container is given a socket (`NOTIFY_SOCKET`) to say it is ready, to report a
-- status or to ping a watchdog, and the monitor forwards what it sends to the manager of the
-- engine's own unit.  The same protocol lets a sender name the main process of the unit
-- (`MAINPID=`), store file descriptors (`FDSTORE=`) and widen who may send (`NOTIFYACCESS=`).  A
-- forged `MAINPID` would make the manager track, and on a stop kill, a process the container
-- picks.  So only a short list of lines is forwarded.  The unit tests of the crate check the rule
-- on examples and a fuzz target on arbitrary bytes; each claim below is the rule for EVERY line
-- and every message.  A proof is worth what its statement says, so each claim has a comment of
-- what it claims and of what it does NOT.
--
-- Words.  A MESSAGE is a list of bytes; its LINES are cut at a newline `\n`, or at `\r\n` (the `\r`
-- is not part of the line); what follows the last newline is a line too, when it is not empty.
-- A line is ALLOWED when it is `NAME=value` with a name and a value from the list in `Allowed`
-- below, whose value is at most 4096 bytes and has no NUL and no control byte but the tab.
--
-- Total correctness: each claim says that the function RETURNS (no panic, no overflow), and what
-- its answer is, for every input.
--
-- Both directions: "nothing but allowed lines is forwarded" alone is satisfied by a filter that
-- forwards nothing.  So the claims say what is forwarded exactly: every allowed line, in order.
--
-- Read before this file: the header of crates/notify-core/src/lib.rs, and monitor/notify.rs of
-- crates/runtime, which calls it.
--
-- Index.  What each claim is about, what is trusted and what is not claimed:
--
--   Claimed (each for every input):
--     AllowedIsWhatItSays                 `allowed` answers true exactly for the lines of `Allowed`
--     TheEnginesNamesAreNeverAllowed      no line named MAINPID, FDSTORE, NOTIFYACCESS or FDNAME is
--     FilterIsTheAllowedLines             `filter` answers the allowed lines of the message, each
--                                         followed by a newline, in order, and nothing else (for a
--                                         message of fewer than half the places of memory)
--
--   Trusted: Charon and Aeneas (../../pins) and the models of the standard library Aeneas itself
--   has (the integer operations, `Vec` and slices); no model is written by hand.
--
--   Not claimed: that the datagram is UTF-8 (the monitor refuses what is not, before the call);
--   that the service manager does what a name means (the list is of names the manager reads and
--   that a container may be allowed to set on its own unit: the choice of the names is the
--   engine's); that the container is the sender (the socket is open to all users of the host: the
--   monitor sees the bytes and not the process that sent them); the size of a message (the monitor
--   reads at most 8192 bytes).
--
-- Notation:
--   - `f x ⦃ r => P r ⦄` reads: the Rust function `f`, given `x`, returns (it does not panic) and
--     its answer `r` satisfies `P r`.
--   - `l.val` is the list of bytes of a slice or of a `Vec`; `Text "abc"` the bytes of the word.
--   - `∀ x, P` is "for every x, P"; `∃ x, P` is "there is an x such that P"; `∧` is "and", `∨` is
--     "or", `→` is "if ... then", `↔` is "exactly when", `¬` is "not", `x ∈ l` is "x is in the list
--     l", `a ++ b` is the list `a` followed by `b`, `x :: l` the list `l` with `x` before it.
import Extracted.Funs

open Aeneas Aeneas.Std Result velarx_notify_core

namespace NotifyCore

/-- The bytes of a word. -/
def Text (word : String) : List Std.U8 :=
  word.toList.map (fun letter => ⟨BitVec.ofNat 8 letter.toNat⟩)

/-- A byte a value may not have: a NUL or a control byte that is not a tab. -/
def Control (c : Std.U8) : Prop := c.val = 0 ∨ (c.val < 32 ∧ c.val ≠ 9)

/-- The lines a container may send: `key=value`, the key with no `=` in it, the value of at most
4096 bytes with no control byte, and the name and its value one of
- `READY`, `STOPPING` or `RELOADING` with the value `1`,
- `WATCHDOG` with the value `1` or `trigger`,
- `STATUS`, `MONOTONIC_USEC`, `ERRNO`, `BUSERROR` or `WATCHDOG_USEC` with any value. -/
def Allowed (line : List Std.U8) : Prop :=
  ∃ key value, line = key ++ 61#u8 :: value ∧ 61#u8 ∉ key ∧ value.length ≤ 4096 ∧
    (∀ c ∈ value, ¬ Control c) ∧
    ((key ∈ [Text "READY", Text "STOPPING", Text "RELOADING"] ∧ value = Text "1") ∨
     (key = Text "WATCHDOG" ∧ (value = Text "1" ∨ value = Text "trigger")) ∨
     key ∈ [Text "STATUS", Text "MONOTONIC_USEC", Text "ERRNO", Text "BUSERROR",
            Text "WATCHDOG_USEC"])

open Classical in
/-- What the monitor forwards of a message: its lines that are allowed, each followed by a newline.
The first line is what comes before the first newline (`raw`), without its `\r` when the newline is
there and the `\r` ends the line; the rest is what follows the newline. -/
noncomputable def Forwarded (message : List Std.U8) : List Std.U8 :=
  if empty : message = [] then []
  else
    let raw := message.takeWhile (fun c => c != 10#u8)
    let line := if raw.length < message.length ∧ raw.getLast? = some 13#u8 then raw.dropLast
                else raw
    (if Allowed line then line ++ [10#u8] else []) ++ Forwarded (message.drop (raw.length + 1))
termination_by message.length
decreasing_by
  simp only [List.length_drop]
  have := List.length_pos_iff.mpr empty
  omega

/-- **`allowed` answers exactly for the lines of `Allowed`.**  Not claimed: what the name means to
the manager. -/
def AllowedIsWhatItSays : Prop :=
  ∀ line : Slice Std.U8, allowed line ⦃ r => r = true ↔ Allowed line.val ⦄

/-- **The names that are the engine's are never allowed**: a line that begins with `MAINPID=`,
`FDSTORE=`, `NOTIFYACCESS=` or `FDNAME=` is not an allowed line, whatever follows.  Not claimed: that
no other name is allowed; `Allowed` has the list. -/
def TheEnginesNamesAreNeverAllowed : Prop :=
  ∀ value : List Std.U8, ¬ Allowed (Text "MAINPID=" ++ value) ∧ ¬ Allowed (Text "FDSTORE=" ++ value) ∧
    ¬ Allowed (Text "NOTIFYACCESS=" ++ value) ∧ ¬ Allowed (Text "FDNAME=" ++ value)

/-- **`filter` answers what `Forwarded` says of the message**, and always returns: every allowed
line, each followed by a newline, in order, and nothing else.  The message is shorter than half
of the places of memory (the monitor takes 8192 bytes at most): the answer is a `Vec`, and one
as long as the whole of memory could not be made.  Not claimed: that the message is UTF-8. -/
def FilterIsTheAllowedLines : Prop :=
  ∀ message : Slice Std.U8, message.length < Usize.max / 2 →
    filter message ⦃ out => out.val = Forwarded message.val ⦄

end NotifyCore
