-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of a model, written by hand, of the rules of
-- crates/nri-core, in words and in statements, with no proof.  The claims are of the model, not
-- of the Rust code.  This is the file a reviewer reads; the models are Merge.lean and
-- Policy.lean, the proofs MergeClaims.lean and PolicyClaims.lean.
--
-- Why it is needed: NRI plugins are trusted code of the node, but a plugin has bugs, and two
-- plugins can disagree.  The merge (`Merged`) must give each field to one plugin, and fail when
-- two want it, whichever order the plugins are called in.  The policy (`policy::check`) must make
-- sure that whatever the plugins ask for, the container keeps what velarx states of it: its image
-- mounts are not hidden, `/proc` and `/sys` are not remounted, the device cgroup still denies
-- what it did, the seccomp filter stays, the namespaces and the cgroups path are the engine's.
-- The unit tests, the exhaustive tests and the fuzz targets of the crate check examples and random
-- adjustments; each claim below is the rule for EVERY table of owners and EVERY adjustment of the
-- model.  A proof is worth what its statement says, so each claim has a comment of what it
-- claims and of what it does NOT.
--
-- What the model is.  The merge is the rules of owners.rs for one keyed field (annotations, mounts
-- by destination, ...): `Table` is who owns each key.  The policy is `check` and `apply` for the
-- parts of a container the policy protects, with a path as the list of its components.  Neither
-- is the Rust code, which is not translated: it has maps of strings, 40 fields and a sort, none
-- of which Lean's translation of Rust has a model of.  What keeps the model and the code the
-- same is the tests of the crate, which write the rules as plainly as here (tests/properties.rs)
-- and run `policy::kept`, the invariants below as a Rust function, on every random adjustment that
-- passes the check.
--
-- Read before this file: the headers of crates/nri-core/src/owners.rs and policy.rs, and
-- Merge.lean and Policy.lean.
--
-- Index.  What each claim is about:
--   The merge     MergeCommutesWhenDisjoint, AnOwnedKeyCannotBeSet, OnlyTheRemoverSetsAgain,
--                 AKeyTwiceInOneAnswerConflicts, ARemovalTakesBack,
--                 ARemovalOfWhatNobodyOwnsIsFree, AReplacementTakesOver
--   The policy    PolicyKeepsInvariants
--
-- Not claimed: the order of the entries of the environment and of the hooks (the order of the
-- plugins changes it, on purpose); the fields the merge does not own (hooks accumulate); that the
-- values the plugins set are sensible (resources, environment, arguments); the check of the things
-- that are not paths or sets of keys (the type and source of a mount, the numbers of a device and
-- that it is not negative, the range of the OOM score, the text of a refusal); the text of a path
-- (its cleaning, a NUL byte the runtime would end it at, a `.` or `..` component the Rust policy
-- refuses: a path of the model is a list of names);
-- that no name of a path of a mount or of a device is a symbolic link of the image or of the
-- directory of a `--rootfs` container (the engine looks the names up one at a time, in the layers
-- or below a descriptor of the directory: the paths of the model are the places the Rust policy
-- judges as text, and the policy is not proved to refuse a path through a link: an adversarial
-- image or directory is tested; a path of more than 64 names or of a name of more than 255 bytes,
-- a name the engine cannot read and a directory of another mount than the root's are refused; a
-- link made after the plugins were judged, by another container that shares the directory, by the
-- operator, or by the container itself in its writable layer after a first run, is not seen); where
-- the mounts of the container itself are when a link of the image is in their path (the engine
-- follows the links of the image to their place, up to 40, and the Rust policy compares with that
-- place; the following is tested, not proved, and a place it cannot find, or a mount under a volume
-- that can hold links, closes the mounts that can hold links, or all of them, of the adjustment);
-- that the links of the image under what a fresh file system of the container hides are not
-- looked at; that the flags of a scheduler and of a memory policy are at most 16;
-- that a mount the
-- container has is removed only when no mount or device is under it (the model has no such
-- dependency of one mount on another); that the name of an
-- RDT group is a plain name, not a file of resctrl and not an existing group when schemata are
-- written (and that a new group, with schemata or without, is named for its container, that the
-- name the engine writes is a name of resctrl, that the group is removed with the container, or
-- that the names of resctrl could be read), that the supplementary groups are not added to, and that nothing is
-- mounted under a mount that can hold links, that no mount or device the container has is put
-- under such a mount of the adjustment, or under a link of /dev, and that an adjustment has at
-- most 4096 mounts and devices (the model has no such fields, no mount types and no sizes); that
-- the CDI devices a plugin names are
-- made before the check and that what they add is judged too (the model has no CDI); which hooks of
-- hooks.d are chosen, and that a plugin does not change what a hook that runs reads, the
-- environment, the arguments, the annotations, the mounts and the devices (that is the engine's,
-- after the plugins); that the shell converts
-- the protobuf of a plugin and the OCI spec of the engine to the model and
-- back faithfully; that `Facts` says what is true of the container; the order of the mounts (they
-- are sorted by depth after the edits).
--
-- Notation: `∀ x, P` is "for every x, P"; `∃ x, P` is "there is an x such that P"; `∧` is "and",
-- `∨` is "or", `→` is "if ... then", `¬` is "not", `≠` is "is not equal to"; `x ∈ l` is "x is an
-- element of l"; `t k = some s` is "the table has the slot s for the key k"; `merge p a t` is
-- "the merge of the answer a of the plugin p into the owners t", which is `none` for a conflict.
import NriModel.Merge
import NriModel.Policy

namespace NriModel

/-! ## The merge -/

/-- Two plugins whose answers touch different keys merge the same in either order: the merge of
`a` then `b` is the merge of `b` then `a`, the same owners or the same conflict (there is none,
the keys are different).  It does NOT say that two plugins whose answers meet merge the same in
either order: they do not (the one that comes second conflicts), and that is the next claims. -/
def MergeCommutesWhenDisjoint : Prop :=
  ∀ (p q : Plugin) (a b : List Edit), (∀ e ∈ a, ∀ f ∈ b, e.key ≠ f.key) → ∀ t : Table,
    (merge p a t).bind (merge q b) = (merge q b t).bind (merge p a)

/-- A key that a plugin set cannot be set by another, or by the same: there is no winner.  `t k`
is `some (.set p)`, the plugin `q` (maybe `p`) sets `k`, and the merge fails.  It does NOT say who
may take it back: the claim of removals. -/
def AnOwnedKeyCannotBeSet : Prop :=
  ∀ (p q : Plugin) (k : Key) (t : Table), t k = some (.set p) → merge q [.set k] t = none

/-- A key that a plugin took back (removed what another had set) can be set again only by that
plugin: every other plugin conflicts, and the plugin itself takes the key.  It does NOT say that a
key removed that nobody set is closed to the others: it is not (`ARemovalOfWhatNobodyOwnsIsFree`). -/
def OnlyTheRemoverSetsAgain : Prop :=
  (∀ (r q : Plugin) (k : Key) (t : Table), t k = some (.removed (some r)) → q ≠ r →
      merge q [.set k] t = none) ∧
  (∀ (r : Plugin) (k : Key) (t : Table), t k = some (.removed (some r)) →
      merge r [.set k] t = some (put t k (.set r)))

/-- A plugin that sets one key twice in its answer conflicts with itself, whatever the owners
are.  It does NOT say that two different keys conflict. -/
def AKeyTwiceInOneAnswerConflicts : Prop :=
  ∀ (q : Plugin) (k : Key) (t : Table), merge q [.set k, .set k] t = none

/-- A plugin that removes a key that another plugin set takes it back with no conflict: the key
is removed, and the plugin that removed it owns the removal.  It does NOT say that the other
plugin is told. -/
def ARemovalTakesBack : Prop :=
  ∀ (p q : Plugin) (k : Key) (t : Table), t k = some (.set p) →
    merge q [.remove k] t = some (put t k (.removed (some q)))

/-- A plugin that removes a key that nobody touched (an entry of the container the engine
generated) owns nothing by it: the key is removed with no owner, and any plugin may set it after.
It does NOT say the removal is kept in the end result: it is (the adjustment has the removal),
which is the code's and not the model's. -/
def ARemovalOfWhatNobodyOwnsIsFree : Prop :=
  ∀ (q s : Plugin) (k : Key) (t : Table), t k = none →
    (merge q [.remove k] t).bind (merge s [.set k]) =
      some (put (put t k (.removed none)) k (.set s))

/-- A plugin that removes and sets a key in one answer replaces what another plugin set, with no
conflict, and owns the key.  It does NOT say that a plugin may do so to a key that a plugin
removed: that one conflicts (`OnlyTheRemoverSetsAgain`). -/
def AReplacementTakesOver : Prop :=
  ∀ (p q : Plugin) (k : Key) (t : Table), t k = some (.set p) →
    merge q [.remove k, .set k] t = some (put (put t k (.removed (some q))) k (.set q))

/-! ## The policy -/

/-- A place where a plugin's mount may be: not `/`, not over, at or under a mount of the image
(`Under d t` is "`d` is `t` or below it"), and not at or under `/proc` or `/sys` of a container
that is not privileged. -/
def Placed (f : Facts) (d : Path) : Prop :=
  d ≠ [] ∧ (∀ t ∈ f.image, Under d t = false ∧ Under t d = false) ∧ System f d = false

/-- A place whose mounts a plugin may not remove: at or under a mount of the image, or in the
system directories of a container that is not privileged. -/
def Guarded (f : Facts) (d : Path) : Prop :=
  (∃ t ∈ f.image, Under d t = true) ∨ System f d = true

/-- What the policy keeps of a container after an adjustment that the check let through:
- the mounts: every mount of the result was there before, or is at a place where a mount may be
  (`Placed`); and no mount at a place that is guarded (`Guarded`) went;
- the device cgroup: the rules it had are the first ones, and the rules that follow allow one
  major and one minor (never every one);
- the seccomp filter: a container that is not privileged and had one still has one; and if it is
  other than before, it is a policy of a plugin that the operator allows, and that does not allow
  everything unless the container is privileged;
- the namespaces and the path of the cgroups are those it had;
- the annotations that are reserved have the value they had (or none);
- the cgroup files that have another value than before are files a plugin may write. -/
def Keeps (pol : Policy) (f : Facts) (before after : Container) : Prop :=
  (∀ m ∈ after.mounts, m ∈ before.mounts ∨ Placed f m.dest) ∧
  (∀ m ∈ before.mounts, Guarded f m.dest → m ∈ after.mounts) ∧
  (∃ extra : List Rule, after.rules = before.rules ++ extra ∧
      ∀ r ∈ extra, r.allow = true ∧ r.major.isSome = true ∧ r.minor.isSome = true) ∧
  (f.privileged = false → before.seccomp ≠ .none → after.seccomp ≠ .none) ∧
  (after.seccomp ≠ before.seccomp →
      ∃ e, after.seccomp = .policy e ∧ pol.allowSeccomp = true ∧ (f.privileged = true ∨ e = false)) ∧
  after.namespaces = before.namespaces ∧
  after.cgroupsPath = before.cgroupsPath ∧
  (∀ k, f.reserved k = true → after.annotations k = before.annotations k) ∧
  (∀ k, after.files k ≠ before.files k → f.fileOk k = true)

/-- A plugin cannot widen a container beyond the policy: for every container, every adjustment and
every policy and facts, when `check` lets the adjustment through, `apply` makes a container that
`Keeps` all of the above.  It does NOT say that the check lets through what is sensible (an
adjustment can be refused for no reason a plugin could guess), that the values the adjustment sets
are good, or anything of the fields the model does not have. -/
def PolicyKeepsInvariants : Prop :=
  ∀ (pol : Policy) (f : Facts) (c : Container) (a : Adj),
    check pol f a = true → Keeps pol f c (apply c a)

end NriModel
