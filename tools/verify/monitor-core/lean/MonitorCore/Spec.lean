-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of crates/monitor-core, the decisions of the monitor on
-- numbers and flags: when the output of the container is not read, how many clients are served
-- and which of them are dropped for being slow or idle, the timeout of `poll(2)`, which calls are
-- served in which state of the container, what `Remove` does, and the status a container exits
-- with, in words and in statements, with no proof.  This file is what a reviewer reads; Lean
-- checks the rest (the proofs are in Claims.lean).
--
-- Why it is needed: the monitor is the process that holds a container and its clients for as long
-- as it lives.  A client that is not read for ever must not make it queue without end or stop
-- reading the container; a timeout that wraps to a negative number makes `poll(2)` wait for ever
-- (the fault of a deadline thirty years away); a call served in the wrong state (a `Remove` of a
-- running container without `force`, a `Stop` of one never started) is a fault no test of a few
-- states rules out.  Each claim below is for EVERY input.
--
-- Words.  The flags and counts are what the monitor knows; `Phase` is where the container is in
-- its life (`Created`, `Running`, `Paused`, `Stopping`, `Exited`, `Removing`, `Removed`).  A
-- "reader" is a client that takes the output of the container (an attach client, or the owner of
-- an exec that runs).  "Held" is a reader that has more bytes queued than the high-water mark.
--
-- Read before this file: the header of crates/monitor-core/src/lib.rs, and the shell, which
-- calls each function at the place its comment names: crates/runtime/src/monitor/server.rs,
-- server/rpc.rs, server/exit.rs, server/streams.rs and clients.rs.
--
-- Index.  What each claim is about:
--
--   Claimed (for every input; the function returns, and):
--     TheHoldRule              `holds_output`: a client holds the output back exactly when it is a
--                              reader and more than the high-water mark is queued for it
--     TheReadRule              `reads_output`: the output is read exactly when the init exited or
--                              no client holds it back
--     AHeldOutputWaits         `holds_output` then `reads_output`: a reader over the mark of a
--                              container whose init runs: the output is not read
--     TheDrainIsAlwaysRead     `reads_output`: once the init exited the output is read whatever
--                              clients hold
--     TheDropRule              `over_limit`: a client is too slow exactly when more than the
--                              maximum is queued for it (the limit itself is not a drop)
--     TheClientLimit           `accepts_client`: a connection is taken exactly when its peer is
--                              trusted and fewer than the maximum are open
--     NeverMoreClientsThanTheMaximum  `accepts_client`: taking a connection with at most the
--                              maximum open leaves at most the maximum open
--     TheExpiryRule            `expired`: a client that has been idle, stalled or closing for
--                              `elapsed` ms goes exactly when `elapsed` has reached the limit (at
--                              the limit, not before)
--     TheTimeLeft              `time_left`: the limit minus the time gone, 0 once it is reached
--     TheTimeLeftEndsAtTheLimit  `time_left` is 0 exactly when `expired` is true: the poll wakes
--                              for a limit when it is reached
--     TheSoonest               `soonest`: the sooner of two deadlines, none only for none and none
--     TheIdleRule              `idle_limited`: a connection goes after the hello limit exactly
--                              when it is fresh and has nothing going on (no stream, no reply
--                              queued, not closing, no call waiting for an answer)
--     ActivityKeepsAConnection each of those four, or a connection that is not fresh, makes
--                              `idle_limited` false
--     ThePollMs                `poll_ms`: the number of milliseconds clamped to 0 .. 2147483647
--     NoDeadlineWaitsWithoutEnd  `poll_timeout none` is -1 (wait without end)
--     ThePollTimeout          `poll_timeout (some l)`: a millisecond more than what is left, 1 for
--                              a deadline that passed, never above 2147483647 (so never negative:
--                              a wrapped number would wait for ever)
--     ThePollTimeoutDoesNotFall  a later deadline never gets a shorter timeout (so the earliest
--                              deadline gives the shortest wait)
--     TheStateClientsAreTold   `run_state`: exactly when each of the seven states is answered
--     TheBootRule              `boot_admits`: until the container is made only `Create` is served
--                              on the boot connection
--     TheStopRule              `stop_admits`: `Stop` is refused exactly in the state `Created`
--     TheKillRule              `kill_admits`: `Kill` is served exactly for an init that has not
--                              exited, of a container that was started
--     TheQuitRule              `quit_admits`: `Quit` is served exactly in the state `Created`
--     AStopOrAQuit             in every state exactly one of `Stop` and `Quit` is served
--     ThePauseRule             `pause_admits`: `Pause` only for a running container that is not
--                              paused, `Resume` only for one that is
--     TheHealthCheckRule       `health_check_admits`: `RunHealthCheck` only with a health check,
--                              in the state `Running`, with the init not exited
--     TheRemoveRefusal         `remove_verdict`: `Refused` exactly when the monitor does not remove
--     TheRemoveTable           `remove_verdict`: for every state and `force`, what `Remove` does
--     ARunningContainerNeedsForce  `remove_verdict` answers `Remove` for a running, paused or
--                              stopping container only with `force`
--     TheExitCode              `exit_code`: 0 after a checkpoint, else -1 after the time limit,
--                              else the status of the init, else 255
--
--   Trusted (not checked here): Charon and Aeneas (the versions in ../../pins) and the models
--   Aeneas has of the library; Lean itself.
--
--   Not claimed (the biggest gap first):
--   - that the shell calls these functions with the right facts and acts on the answer: that
--     `backpressure` asks every client and the exec sessions, that the poll set leaves out exactly
--     the descriptors `reads_output` says, that `tick` drops the clients whose time is up, that
--     `Remove` after `Refused`/`Wait`/... does what each name says, that the state handed to
--     `remove_verdict` is the one `run_state` answers; these are read and tested, not proved;
--   - the clock: that the shell measures the time from the right instant (`since`, `stalled`,
--     `closing` of the client, the deadlines of the container) and converts it to whole
--     milliseconds (`Instant` arithmetic, not translated); the limits are whole milliseconds, so
--     a client goes at the first poll that finds its limit reached, up to a millisecond after it;
--     that every deadline is offered to `soonest` in `next_timeout` and every limit to `expired`
--     in `tick`;
--   - that the queue of a client never exceeds the maximum plus one read (`MAX_CLIENT_QUEUE +
--     READ_CHUNK`): the core never sees a queue, only the number the shell reads off it; the bound
--     follows from the shell calling `over_limit` after every push (`send_data` of clients.rs)
--     and every read being at most `READ_CHUNK`, which is the shell's;
--   - which calls exist and what the admitted ones do (the replies, the signals, the freezing);
--   - the values of the limits (`HIGH_WATER`, `MAX_CLIENT_QUEUE`, `MAX_CLIENTS`, the hello and
--     linger times): they are arguments, chosen by the shell.
--
-- Notation (the logic symbols and `f x ⦃ r => P r ⦄` are in tools/verify/README.md), here the rest:
--   `x.val` is the number a machine integer holds; `x ≠ y` is "x is not y"; `min`, `max` are the
--   smaller and the larger of two numbers; `some x`, `none` are Rust's `Some(x)`, `None`.
import Proved
import Extracted.Funs
open Aeneas Aeneas.Std Result velarx_monitor_core
namespace MonitorCore

/-- **A client holds the output back.**  `holds_output reader queued high_water` returns, and
answers yes exactly when `reader` is true and `queued` is more than `high_water`.

NOT said: how the shell counts `queued` (the bytes of the output not yet sent to the client). -/
def TheHoldRule : Prop :=
  ∀ (reader : Bool) (queued high_water : Std.Usize),
    holds_output reader queued high_water ⦃ r =>
      (r = true ↔ reader = true ∧ high_water.val < queued.val) ⦄

/-- **The output is read.**  `reads_output held init_exited` returns, and answers yes exactly when
the init exited or no client holds the output back.  (The monitor reads the output of a container
that exited whatever its clients hold: what its pipes have left is all there is.) -/
def TheReadRule : Prop :=
  ∀ (held init_exited : Bool),
    reads_output held init_exited ⦃ r => (r = true ↔ init_exited = true ∨ held = false) ⦄

/-- **A held output waits.**  A reader with more than the mark queued holds the output back, and
then, with the init running, the output is not read. -/
def AHeldOutputWaits : Prop :=
  ∀ (queued high_water : Std.Usize), high_water.val < queued.val →
    holds_output true queued high_water ⦃ held =>
      reads_output held false ⦃ r => r = false ⦄ ⦄

/-- **The drain is read.**  Whatever clients hold, `reads_output _ true` returns yes. -/
def TheDrainIsAlwaysRead : Prop :=
  ∀ (held : Bool), reads_output held true ⦃ r => r = true ⦄

/-- **A slow client is dropped above the maximum.**  `over_limit queued max_queue` returns, and
answers yes exactly when `queued` is more than `max_queue`: a client with exactly the maximum
queued is not dropped, one byte more is. -/
def TheDropRule : Prop :=
  ∀ (queued max_queue : Std.Usize),
    over_limit queued max_queue ⦃ r => (r = true ↔ max_queue.val < queued.val) ⦄

/-- **The clients are limited.**  `accepts_client clients max trusted` returns, and answers yes
exactly when `trusted` is true and `clients < max`. -/
def TheClientLimit : Prop :=
  ∀ (clients max_clients : Std.Usize) (trusted : Bool),
    accepts_client clients max_clients trusted ⦃ r =>
      (r = true ↔ trusted = true ∧ clients.val < max_clients.val) ⦄

/-- **Never more than the maximum.**  If at most `max` connections are open and a connection is
taken, at most `max` are open after it. -/
def NeverMoreClientsThanTheMaximum : Prop :=
  ∀ (clients max_clients : Std.Usize) (trusted : Bool), clients.val ≤ max_clients.val →
    accepts_client clients max_clients trusted ⦃ r =>
      r = true → clients.val + 1 ≤ max_clients.val ⦄

/-- **The idle rule.**  `idle_limited fresh stream replies closing waiting` returns, and answers
yes exactly when `fresh` is true and `stream`, `replies`, `closing` and `waiting` are all false.

NOT said: after how long such a connection goes (the shell). -/
def TheIdleRule : Prop :=
  ∀ (fresh stream replies closing waiting : Bool),
    idle_limited fresh stream replies closing waiting ⦃ r =>
      (r = true ↔ fresh = true ∧ stream = false ∧ replies = false ∧ closing = false ∧
        waiting = false) ⦄

/-- **Activity keeps a connection.**  A connection with a stream, a reply queued, a close under
way or a call waiting for its answer, or one that is not fresh, is never `idle_limited`. -/
def ActivityKeepsAConnection : Prop :=
  ∀ (fresh stream replies closing waiting : Bool),
    (fresh = false ∨ stream = true ∨ replies = true ∨ closing = true ∨ waiting = true) →
    idle_limited fresh stream replies closing waiting ⦃ r => r = false ⦄

/-- **A limit is reached at its time.**  `expired elapsed limit` returns, and answers yes exactly
when `limit ≤ elapsed`: not before the limit, at it.  The shell asks it, in milliseconds, for the
hello limit of an idle connection, the stall limit of a client that does not read and the linger
of a connection that closes. -/
def TheExpiryRule : Prop :=
  ∀ (elapsed limit : Std.I64), expired elapsed limit ⦃ r => (r = true ↔ limit.val ≤ elapsed.val) ⦄

/-- **The time left.**  For a time gone that is not negative, `time_left elapsed limit` returns,
and is `max 0 (limit - elapsed)`: the rest of the limit, 0 once it is reached, never negative. -/
def TheTimeLeft : Prop :=
  ∀ (elapsed limit : Std.I64), 0 ≤ elapsed.val →
    time_left elapsed limit ⦃ r => r.val = max 0 (limit.val - elapsed.val) ⦄

/-- **The wake-up is at the limit.**  For a time gone that is not negative, `time_left` is 0
exactly when `expired` is true: the poll is made to wake for a limit (the timeout is one
millisecond more than what is left) once it is reached, and not with time to spare. -/
def TheTimeLeftEndsAtTheLimit : Prop :=
  ∀ (elapsed limit : Std.I64), 0 ≤ elapsed.val →
    time_left elapsed limit ⦃ d => expired elapsed limit ⦃ x => (d.val = 0 ↔ x = true) ⦄ ⦄

/-- **The sooner deadline.**  `soonest a b` (deadlines in milliseconds from now) is none for none
and none, the one deadline there is, or the smaller of two: with `poll_timeout` not falling
(`ThePollTimeoutDoesNotFall`) the poll waits for the earliest deadline. -/
def TheSoonest : Prop :=
  soonest none none ⦃ r => r = none ⦄ ∧
  (∀ (x : Std.I64), soonest (some x) none ⦃ r => r = some x ⦄) ∧
  (∀ (y : Std.I64), soonest none (some y) ⦃ r => r = some y ⦄) ∧
  (∀ (x y : Std.I64), soonest (some x) (some y) ⦃ r => ∃ z, r = some z ∧ z.val = min x.val y.val ⦄)

/-- **The clamp.**  `poll_ms ms` returns the number `ms` kept between 0 and 2147483647
(`i32::MAX`): `max 0 (min ms 2147483647)`, for every `ms`, a negative one too. -/
def ThePollMs : Prop :=
  ∀ (ms : Std.I64), poll_ms ms ⦃ r => r.val = max 0 (min ms.val 2147483647) ⦄

/-- **The timeout of the poll.**  `poll_timeout (some l)`, for a deadline `l` milliseconds away,
returns `min (max 0 l + 1) 2147483647`: a millisecond more than what is left (so that the
deadline has passed when `poll(2)` returns), 1 when it is due (`l ≤ 0`), and never above
`i32::MAX`.  So it is never below 1 (a negative number waits for ever) and, for a deadline less
than 2147483647 away, always more than the time left.

NOT said: how the shell reads the clock (`l` is what it computes). -/
def ThePollTimeout : Prop :=
  ∀ (l : Std.I64),
    poll_timeout (some l) ⦃ r =>
      r.val = min (max 0 l.val + 1) 2147483647 ∧ 1 ≤ r.val ∧ r.val ≤ 2147483647 ⦄

/-- **No deadline waits without end.**  `poll_timeout none` returns -1, the timeout of `poll(2)`
that waits until something happens. -/
def NoDeadlineWaitsWithoutEnd : Prop :=
  poll_timeout none ⦃ r => r.val = -1 ⦄

/-- **A later deadline waits no less.**  For `a ≤ b`, `poll_timeout (some a)` is at most
`poll_timeout (some b)`. -/
def ThePollTimeoutDoesNotFall : Prop :=
  ∀ (a b : Std.I64), a.val ≤ b.val →
    poll_timeout (some a) ⦃ x => poll_timeout (some b) ⦃ y => x.val ≤ y.val ⦄ ⦄

/-- **The state clients are told.**  `run_state state removing_created removing_exited running
paused stopping` returns:
 - `Removing` exactly for `Removing`, for `Created` with `removing_created` and for `Exited` with
   `removing_exited`;
 - `Paused` exactly for `Paused` and for `Running` with `running` and `paused`;
 - `Stopping` exactly for `Stopping` and for `Running` with `running`, not `paused` and `stopping`;
 - `Running` exactly for `Running` unless `running` and one of `paused`, `stopping`;
 - `Created` exactly for `Created` without `removing_created`, `Exited` for `Exited` without
   `removing_exited`, `Removed` exactly for `Removed`. -/
def TheStateClientsAreTold : Prop :=
  ∀ (s : Phase) (rc re running paused stopping : Bool),
    run_state s rc re running paused stopping ⦃ r =>
      (r = Phase.Removing ↔
        (s = Phase.Created ∧ rc = true) ∨ (s = Phase.Exited ∧ re = true) ∨ s = Phase.Removing) ∧
      (r = Phase.Paused ↔
        s = Phase.Paused ∨ (s = Phase.Running ∧ running = true ∧ paused = true)) ∧
      (r = Phase.Stopping ↔
        s = Phase.Stopping ∨
          (s = Phase.Running ∧ running = true ∧ paused = false ∧ stopping = true)) ∧
      (r = Phase.Running ↔
        s = Phase.Running ∧ ¬ (running = true ∧ (paused = true ∨ stopping = true))) ∧
      (r = Phase.Created ↔ s = Phase.Created ∧ rc = false) ∧
      (r = Phase.Exited ↔ s = Phase.Exited ∧ re = false) ∧
      (r = Phase.Removed ↔ s = Phase.Removed) ⦄

/-- **The boot connection.**  `boot_admits waiting is_create` returns, and answers yes exactly
when the container is made (`waiting` false) or the call is `Create`: until then nothing but
`Create` is served. -/
def TheBootRule : Prop :=
  ∀ (waiting is_create : Bool),
    boot_admits waiting is_create ⦃ r => (r = true ↔ waiting = false ∨ is_create = true) ⦄

/-- **Stop.**  `stop_admits s` is yes exactly when `s` is not `Created`. -/
def TheStopRule : Prop :=
  ∀ (s : Phase), stop_admits s ⦃ r => (r = true ↔ s ≠ Phase.Created) ⦄

/-- **Kill.**  `kill_admits has_init exited s` is yes exactly when there is an init, it has not
exited and `s` is not `Created`. -/
def TheKillRule : Prop :=
  ∀ (has_init init_exited : Bool) (s : Phase),
    kill_admits has_init init_exited s ⦃ r =>
      (r = true ↔ has_init = true ∧ init_exited = false ∧ s ≠ Phase.Created) ⦄

/-- **Quit.**  `quit_admits s` is yes exactly when `s` is `Created`. -/
def TheQuitRule : Prop :=
  ∀ (s : Phase), quit_admits s ⦃ r => (r = true ↔ s = Phase.Created) ⦄

/-- **A stop or a quit.**  In every state exactly one of `Stop` and `Quit` is served: a container
never started is ended by `Quit`, any other by `Stop`. -/
def AStopOrAQuit : Prop :=
  ∀ (s : Phase), stop_admits s ⦃ a => quit_admits s ⦃ b => (a = true ↔ b = false) ⦄ ⦄

/-- **Pause and resume.**  `pause_admits pause paused running` is yes exactly when the container
runs and either it is a `Pause` (`pause`) of one that is not paused or a `Resume` of one that is. -/
def ThePauseRule : Prop :=
  ∀ (pause paused running : Bool),
    pause_admits pause paused running ⦃ r =>
      (r = true ↔ running = true ∧
        ((pause = true ∧ paused = false) ∨ (pause = false ∧ paused = true))) ⦄

/-- **The health check on demand.**  `health_check_admits has_tracker s exited` is yes exactly when
there is a health check, `s` is `Running` and the init has not exited. -/
def TheHealthCheckRule : Prop :=
  ∀ (has_tracker : Bool) (s : Phase) (init_exited : Bool),
    health_check_admits has_tracker s init_exited ⦃ r =>
      (r = true ↔ has_tracker = true ∧ s = Phase.Running ∧ init_exited = false) ⦄

/-- **A monitor that does not remove.**  With `plan_absent` true `remove_verdict` answers `Refused`
in every state, with or without `force`. -/
def TheRemoveRefusal : Prop :=
  ∀ (s : Phase) (force : Bool), remove_verdict true s force ⦃ r => r = Removal.Refused ⦄

/-- **What `Remove` does.**  When the monitor removes (`plan_absent` false), for each state and
for `force` either way: `Removed` answers `AlreadyRemoved`, `Removing` waits (`Wait`), `Created`
is removed where it is (`RemoveCreated`), `Exited` is removed (`Remove`); `Running`, `Paused`
and `Stopping` are `NeedsForce` without `force` and `Remove` with it. -/
def TheRemoveTable : Prop :=
  ∀ (force : Bool),
    remove_verdict false Phase.Removed force ⦃ r => r = Removal.AlreadyRemoved ⦄ ∧
    remove_verdict false Phase.Removing force ⦃ r => r = Removal.Wait ⦄ ∧
    remove_verdict false Phase.Created force ⦃ r => r = Removal.RemoveCreated ⦄ ∧
    remove_verdict false Phase.Exited force ⦃ r => r = Removal.Remove ⦄ ∧
    (∀ s, (s = Phase.Running ∨ s = Phase.Paused ∨ s = Phase.Stopping) →
      remove_verdict false s force ⦃ r =>
        r = if force = true then Removal.Remove else Removal.NeedsForce ⦄)

/-- **A running container is removed only by force.**  Whatever the state and the answer, if
`remove_verdict` answers `Remove` for a running, paused or stopping container, `force` is true. -/
def ARunningContainerNeedsForce : Prop :=
  ∀ (plan_absent : Bool) (s : Phase) (force : Bool),
    remove_verdict plan_absent s force ⦃ r =>
      r = Removal.Remove →
        (s = Phase.Running ∨ s = Phase.Paused ∨ s = Phase.Stopping) → force = true ⦄

/-- **The exit status.**  `exit_code checkpointed timed_out status` returns 0 after a checkpoint
(whatever else), else -1 when the time limit ended the container, else the status of the init
when there is one, else 255.

NOT said: that the shell sets `checkpointed` and `timed_out` when it should. -/
def TheExitCode : Prop :=
  (∀ (timed_out : Bool) (status : Option Std.I32),
      exit_code true timed_out status ⦃ r => r.val = 0 ⦄) ∧
  (∀ (status : Option Std.I32), exit_code false true status ⦃ r => r.val = -1 ⦄) ∧
  (∀ (c : Std.I32), exit_code false false (some c) ⦃ r => r = c ⦄) ∧
  exit_code false false none ⦃ r => r.val = 255 ⦄

end MonitorCore
