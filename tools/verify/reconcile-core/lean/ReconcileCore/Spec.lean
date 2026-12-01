-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of crates/reconcile-core, the rules by which a store that
-- several engines use decides what it may remove, and by which an engine decides whether the store
-- went back, in words and in statements, with no proof.  This file is what a reviewer reads; Lean
-- checks the rest (the proofs are in the other files of ReconcileCore/, and Theorems.lean ties
-- each claim below to its proof).
--
-- Why it is needed: a store keeps the layers and the files of several engines (its TENANTS).  Each
-- tenant declares what it keeps (`keep`, from its last collection), what its rows name (`live`,
-- from its last sweep) and what it put since (`journal`); the store removes a key only when no
-- tenant retains it.  If that rule were wrong in one key, one engine would lose an image of
-- another.  And an engine that finds the store at an earlier count of its syncs than the one it
-- recorded knows the store went back (it was restored from a copy) and has to pull again what the
-- store lacks.  The unit tests of the crate and a random walk of ten thousand histories check the
-- rules on examples; each claim below is the rule for EVERY input.  A proof is worth what its
-- statement says, so each claim has a comment of what it claims and of what it does NOT.
--
-- Words.  A KEY is a list of bytes; a SET is a list of keys in strictly increasing order, `Before`
-- (the order of the bytes, the first difference deciding, a key that is the beginning of another
-- before it).  A tenant RETAINS a key when it is in its `keep`, its `live` or its `journal`.
-- `Has keys k` is "the key k is among the keys".
--
-- Total correctness: each claim says that the function RETURNS (no panic, no overflow), and what
-- its answer is, for every input that the claim names.
--
-- Both directions: "nothing retained is removed" alone is satisfied by a store that removes
-- nothing.  So the claim of what is removable says what is, exactly: the keys held that no tenant
-- retains.
--
-- Read before this file: the header of crates/reconcile-core/src/lib.rs, and
-- crates/graph/src/varlink/serve/retention.rs, which calls it.
--
-- Index.  What each claim is about, what is trusted and what is not claimed:
--
--   Claimed (each for every input it names):
--     NothingRetainedIsRemoved            `removable` answers exactly the keys held that no tenant
--                                         retains (the sets are sets)
--     ADeclarationTouchesOnlyItsTenant    a declaration changes its tenant (its set, an empty
--                                         journal) and `replace` leaves every other tenant as it is
--     APutIsKeptUntilItsTenantDeclares    a put adds its keys to the journal and nothing else;
--                                         a declaration ends the journal: the tenant then retains
--                                         exactly what it declared and its other set
--     NoFalseAlarm                        a store that never went back is never found behind, and
--                                         the generation an engine records never goes down
--     BehindIsExact                       `verdict` says behind exactly for the same store at a
--                                         smaller generation, another store exactly for another id
--     MissingIsExact                      `missing` answers the places of the `false` of the
--                                         answers of the store, in order, and no other
--
--   Trusted: Charon and Aeneas (../../pins), the models of the standard library Aeneas itself has
--   (the integer operations, `Vec` and slices) and Models.lean (`Vec::default`, which no claim
--   speaks of).
--
--   Not claimed: that the shells keep what the functions are given (the journal on disk, the locks,
--   the transaction of the engine's database, the state of the store after a crash); that a store
--   obeys the rule (a store is trusted to store); that `union` answers a set when its inputs are
--   (the claims need it only as "the keys of both", which is what is proved); that the keys of a
--   tenant are sets (the shell makes them so when it reads them).
--
-- Notation:
--   - `f x ⦃ r => P r ⦄` reads: the Rust function `f`, given `x`, returns (it does not panic) and
--     its answer `r` satisfies `P r`.
--   - `l.val` is the list inside a slice or a `Vec`; `l.length` its length; `l[i]?` its element at
--     the place `i`, if there is one.
--   - `∀ x, P` is "for every x, P"; `∃ x, P` is "there is an x such that P"; `∧` is "and", `∨` is
--     "or", `→` is "if ... then", `↔` is "exactly when", `¬` is "not", `x ∈ l` is "x is in the list
--     l", `List.Pairwise R l` is "R holds of every two elements of l, the first one before the
--     other".
import Extracted.Funs

open Aeneas Aeneas.Std Result velarx_reconcile_core

namespace ReconcileCore

/-- The order of keys, as bytes: `Before x y` is "x is before y": at the first place where they
differ the byte of `x` is smaller, or `x` is the beginning of `y` and shorter.  It is the order of
`compare`, and of the sets. -/
inductive Before : List Std.U8 → List Std.U8 → Prop
  | shorter (b : Std.U8) (bs : List Std.U8) : Before [] (b :: bs)
  | smaller (a b : Std.U8) (xs ys : List Std.U8) : a.val < b.val → Before (a :: xs) (b :: ys)
  | same (a : Std.U8) (xs ys : List Std.U8) : Before xs ys → Before (a :: xs) (a :: ys)

/-- A list of keys, as a slice or a `Vec` holds them. -/
abbrev Keys := List (alloc.vec.Vec Std.U8)

/-- `Has keys k`: the key `k` is one of `keys`. -/
def Has (keys : Keys) (k : List Std.U8) : Prop := ∃ x ∈ keys, x.val = k

/-- `IsSet keys`: the keys are in strictly increasing order, each before the next. -/
def IsSet (keys : Keys) : Prop := keys.Pairwise (fun x y => Before x.val y.val)

/-- The tenant retains the key `k`: it is in what its last collection kept, what its last sweep
named, or what it put since. -/
def Retains (t : Tenant) (k : List Std.U8) : Prop :=
  Has t.keep.val k ∨ Has t.live.val k ∨ Has t.journal.val k

/-- The three lists of the tenant are sets. -/
def Sets (t : Tenant) : Prop := IsSet t.keep.val ∧ IsSet t.live.val ∧ IsSet t.journal.val

/-- **`removable` answers exactly the keys of `held` that no tenant retains**, and always
returns: a key it answers is held and retained by none, and a key that is held and retained by
none is answered.  `held` and the three lists of each tenant are sets.  Not claimed: that the
answer is itself in order (it is, the code takes keys away from `held` and keeps their order; the
shells need no more than the keys). -/
def NothingRetainedIsRemoved : Prop :=
  ∀ (held : Slice (alloc.vec.Vec Std.U8)) (tenants : Slice Tenant),
    IsSet held.val → (∀ t ∈ tenants.val, Sets t) →
    removable held tenants ⦃ r =>
      ∀ k, Has r.val k ↔ Has held.val k ∧ ∀ t ∈ tenants.val, ¬ Retains t k ⦄

/-- **A declaration is about its tenant.**  `declare_keep` gives the tenant the keys it kept, its
`live` as it was and an empty journal (a collection runs when no put of its engine is in flight);
`declare_live` is the same for what its sweep named; and `replace`, which puts the changed tenant
back in the list of the tenants, leaves every other tenant as it was and the list as long.  Not
claimed: what the store does with the lists (it persists them). -/
def ADeclarationTouchesOnlyItsTenant : Prop :=
  (∀ (t : Tenant) (keep : alloc.vec.Vec (alloc.vec.Vec Std.U8)),
    declare_keep t keep ⦃ r => r.keep = keep ∧ r.live = t.live ∧ r.journal.val = [] ⦄) ∧
  (∀ (t : Tenant) (live : alloc.vec.Vec (alloc.vec.Vec Std.U8)),
    declare_live t live ⦃ r => r.keep = t.keep ∧ r.live = live ∧ r.journal.val = [] ⦄) ∧
  (∀ (tenants : Slice Tenant) («at» : Std.Usize) (t : Tenant),
    replace tenants «at» t ⦃ r =>
      r.val.length = tenants.length ∧
      ∀ u, u < tenants.length → u ≠ «at».val → r.val[u]? = tenants.val[u]? ⦄)

/-- **A put is kept until its tenant declares.**  `put` adds the keys to the journal of the tenant
and changes nothing else: the tenant retains them (`Retains`).  A declaration ends the journal,
and the tenant then retains exactly what it declared and its other set: a key it put and did not
name is let go by its own declaration, and by no other tenant's.  Not claimed: when a store is
asked to declare (the engine does, under its exclusive lock of the store, so that no put of its
tenant is in flight); a put whose journal and keys do not fit in the places of memory together
(the `Vec` could not be made). -/
def APutIsKeptUntilItsTenantDeclares : Prop :=
  (∀ (t : Tenant) (keys : Slice (alloc.vec.Vec Std.U8)),
    t.journal.val.length + keys.length ≤ Usize.max →
    put t keys ⦃ r => r.keep = t.keep ∧ r.live = t.live ∧
      ∀ k, Has r.journal.val k ↔ Has t.journal.val k ∨ Has keys.val k ⦄) ∧
  (∀ (t : Tenant) (keep : alloc.vec.Vec (alloc.vec.Vec Std.U8)),
    declare_keep t keep ⦃ r => ∀ k, Retains r k ↔ Has keep.val k ∨ Has t.live.val k ⦄) ∧
  (∀ (t : Tenant) (live : alloc.vec.Vec (alloc.vec.Vec Std.U8)),
    declare_live t live ⦃ r => ∀ k, Retains r k ↔ Has t.keep.val k ∨ Has live.val k ⦄)

/-- **A store that never went back is never found behind, and what an engine records never goes
down.**  If the generation the store says is at least the one recorded, `verdict` is not
`StoreBehind`, whatever the ids; and `record` answers the greater of the generation recorded and
the one returned.  Not claimed: that a store does not go back (a restored store does, and that is
what `StoreBehind` is for). -/
def NoFalseAlarm : Prop :=
  (∀ (recorded : Option Recorded) (found : Slice Std.U8) (generation : Std.U64),
    (∀ r, recorded = some r → r.generation.val ≤ generation.val) →
    verdict recorded found generation ⦃ v => v ≠ Verdict.StoreBehind ⦄) ∧
  (∀ (recorded returned : Std.U64),
    record recorded returned ⦃ r =>
      recorded.val ≤ r.val ∧ returned.val ≤ r.val ∧ (r = recorded ∨ r = returned) ⦄)

/-- **`verdict` says what the engine found, exactly.**  `Fresh` when nothing was recorded;
`OtherStore` when a store was recorded and its id is not the one found; `StoreBehind` when it is
the same store and the generation found is smaller than the recorded; `Same` otherwise.  Not
claimed: what the engine does about each (the shell warns, reconciles or refuses). -/
def BehindIsExact : Prop :=
  ∀ (recorded : Option Recorded) (found : Slice Std.U8) (generation : Std.U64),
    verdict recorded found generation ⦃ v =>
      (v = Verdict.Fresh ↔ recorded = none) ∧
      (v = Verdict.OtherStore ↔ ∃ r, recorded = some r ∧ r.store.val ≠ found.val) ∧
      (v = Verdict.StoreBehind ↔ ∃ r, recorded = some r ∧ r.store.val = found.val ∧
        generation.val < r.generation.val) ∧
      (v = Verdict.Same ↔ ∃ r, recorded = some r ∧ r.store.val = found.val ∧
        r.generation.val ≤ generation.val) ⦄

/-- **`missing` answers the places of the `false` of the store's answers**, in order, and no
other: with `has` the answer of `HasLayers` for each layer asked, the layers the engine marks
incomplete are exactly those the store lacks.  Not claimed: that the store tells the truth. -/
def MissingIsExact : Prop :=
  ∀ has : Slice Bool, missing has ⦃ r =>
    r.val.map (fun i => i.val) =
      (List.range has.length).filter (fun i => has.val[i]? = some false) ⦄

end ReconcileCore
