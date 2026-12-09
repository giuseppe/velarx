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
--     NothingRetainedIsRemoved            `removable` never answers a key some tenant retains,
--                                         whatever lists it is given (it answers nothing when one
--                                         is not a set); for sets it answers exactly the keys
--                                         held that no tenant retains
--     RetainedByAnyIsExact                `retained_by_any` (what a collection, a sweep and the
--                                         removal of a tenant hand the driver) answers exactly the
--                                         keys some tenant retains, the first tenant's included
--     ADeclarationTouchesOnlyItsTenant    a declaration changes its tenant (its set, an empty
--                                         journal), and `replace` puts it at its place and leaves
--                                         every other tenant as it is
--     ACollectionKeepsWhatEveryOtherTenantRetains
--     ASweepKeepsWhatEveryOtherTenantRetains
--                                         `collection` and `sweeping` (what the store does on a
--                                         collection and on a sweep) answer exactly what the
--                                         declaring tenant declared and what the tenant at EVERY
--                                         other place retains: none skipped, none required
--     ARemovalFreesWhatNoTenantRetains    `forgetting` (a removal of files) frees exactly the
--                                         files asked for that no tenant retains afterwards, and
--                                         answers none (frees nothing) from a list that is no
--                                         set; for sets it never answers none
--     ForgetLetsGoOfExactlyWhatIsAsked    `forget` takes the files asked for from `live` and
--                                         `journal` and nothing else
--     SetsStaySets                        what the functions build from sets (`union`,
--                                         `declare_*`, `put`, `forget`, `replace`, `retained*`)
--                                         is sets, so the "sets" the other claims ask for are
--                                         the shell's to meet once, where it reads and sorts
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
--   Not claimed:
--     - that the lists the shell hands the functions are sets (strictly increasing), which is
--       needed for COMPLETENESS only: what a removal frees.  Safety does not depend on it:
--       `removable` and `forgetting` check `are_sets` and free nothing (the shell then answers an
--       error) when a list is not one, so no key a tenant retains is ever freed, whatever the
--       lists.  What is left is that a store that is handed a list that is not a set does not free
--       what it could.  The lists are sets because `read_keys` and `journal`
--       (crates/graph/src/varlink/serve/tenants.rs) and `keys_of` (retention.rs) sort and remove
--       repeats with the byte order of `Vec<u8>`, which is that of `compare`; that is Rust that is
--       not translated, and tests of the crates check it (a list written out of order, with
--       repeats and bytes above 0x7f, is read as a set; `compare` is the order of `Vec<u8>`).
--       `SetsStaySets` proves that what the functions build from sets is sets;
--     - that the shell calls these functions for the tenant that asked and with what it read:
--       `Shared::collect`, `sweep` and `remove_files` of retention.rs look the tenant up by name
--       (`tenants_with`) and hand `collection`, `sweeping` and `forgetting` the list and the
--       place; what the driver does with the answer is trusted;
--     - that the shells keep what the functions are given (the journal on disk, the locks, the
--       transaction of the engine's database, the state of the store after a crash);
--     - that `union` and `difference` answer a set when an input is not one (they need not: the
--       claims ask sets of their inputs);
--     - that a store obeys the rule (a store is trusted to store);
--     - that all the keys of all the tenants fit in the places of memory together: the claims
--       about `retained_by_any`, `collection`, `sweeping` and `put` say so as a condition.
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

/-- How many keys the three lists of the tenant have together. -/
def Size (t : Tenant) : Nat := t.keep.val.length + t.live.val.length + t.journal.val.length

/-- **`removable` never answers a key some tenant retains, whatever lists it is given; and for
sets it answers exactly the keys of `held` that no tenant retains.**  First, for any `held` and any
tenants (their lists need not be sets): a key `removable` answers is held and retained by no
tenant.  `removable` first checks that `held` and every list are sets (`are_sets`) and answers
nothing when one is not, because a merge of lists that are not in order could pass over a key a
tenant retains.  Second, when they are sets: every key that is held and retained by none is
answered.  Not claimed: that the answer is itself in order (it is; the shells need no more than
the keys); what a refusal costs (a store handed a list that is not a set frees nothing:
`forgetting` says so by answering none). -/
def NothingRetainedIsRemoved : Prop :=
  (∀ (held : Slice (alloc.vec.Vec Std.U8)) (tenants : Slice Tenant),
    removable held tenants ⦃ r =>
      ∀ k, Has r.val k → Has held.val k ∧ ∀ t ∈ tenants.val, ¬ Retains t k ⦄) ∧
  (∀ (held : Slice (alloc.vec.Vec Std.U8)) (tenants : Slice Tenant),
    IsSet held.val → (∀ t ∈ tenants.val, Sets t) →
    removable held tenants ⦃ r =>
      ∀ k, Has r.val k ↔ Has held.val k ∧ ∀ t ∈ tenants.val, ¬ Retains t k ⦄)

/-- **A declaration is about its tenant.**  `declare_keep` gives the tenant the keys it kept, its
`live` as it was and an empty journal (a collection runs when no put of its engine is in flight);
`declare_live` is the same for what its sweep named; and `replace`, which puts the changed tenant
back in the list of the tenants, puts it at its place, leaves every other tenant as it was and the
list as long.  Not
claimed: what the store does with the lists (it persists them). -/
def ADeclarationTouchesOnlyItsTenant : Prop :=
  (∀ (t : Tenant) (keep : alloc.vec.Vec (alloc.vec.Vec Std.U8)),
    declare_keep t keep ⦃ r => r.keep = keep ∧ r.live = t.live ∧ r.journal.val = [] ⦄) ∧
  (∀ (t : Tenant) (live : alloc.vec.Vec (alloc.vec.Vec Std.U8)),
    declare_live t live ⦃ r => r.keep = t.keep ∧ r.live = live ∧ r.journal.val = [] ⦄) ∧
  (∀ (tenants : Slice Tenant) («at» : Std.Usize) (t : Tenant),
    replace tenants «at» t ⦃ r =>
      r.val.length = tenants.length ∧
      (∀ u, u < tenants.length → u ≠ «at».val → r.val[u]? = tenants.val[u]?) ∧
      (∀ u, u < tenants.length → u = «at».val → r.val[u]? = some t) ⦄)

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

/-- **`retained_by_any` answers exactly the keys that some tenant retains**: the keys the store
hands its driver as the ones to keep (a collection and a sweep keep what it answers and the driver
removes the rest, and the removal of a tenant that is gone does too).  A key that some tenant
retains in its `keep`, its `live` or its `journal` is in the answer, whichever tenant it is (the
first and the last included), and a key in the answer is retained by some tenant.  The same for
`retained`, the keys of one tenant.  The lists need not be sets, and the answers are of the size of
the lists: all the keys of all the tenants together fit in the places of memory.  Not claimed: that
the answer is in order (see `SetsStaySets`), what the driver does with it. -/
def RetainedByAnyIsExact : Prop :=
  (∀ t : Tenant, Size t ≤ Usize.max →
    retained t ⦃ r => ∀ k, Has r.val k ↔ Retains t k ⦄) ∧
  (∀ tenants : Slice Tenant, (tenants.val.map Size).sum ≤ Usize.max →
    retained_by_any tenants ⦃ r => ∀ k, Has r.val k ↔ ∃ t ∈ tenants.val, Retains t k ⦄)

/-- **A collection hands the driver exactly what every tenant retains, the first and the last
included.**  `collection` is what the store does when the tenant at the place `at` declares
`keep`: the tenant it declares (`keep` as given, its `live` as it was, an empty journal) and the
keys the driver is told to keep, the rest being removed.  Those keys are exactly: what the
declaring tenant declared and still has in `live`, and what the tenant at every OTHER place
retains (its `keep`, `live` and `journal`).  So a loop that began at the second tenant, a tenant
left out, or `any` read as `all`, is a different answer for some tenant list; and the journal of
the declaring tenant (what it put, not yet declared) is let go, not kept.  The lists need not be
sets; all the keys of all the tenants and `keep` fit in the places of memory together.  Not
claimed: what the driver does with the keys, that the tenant at `at` is the one that called (the
shell looks it up by name). -/
def ACollectionKeepsWhatEveryOtherTenantRetains : Prop :=
  ∀ (tenants : Slice Tenant) («at» : Std.Usize) (keep : alloc.vec.Vec (alloc.vec.Vec Std.U8))
    (t0 : Tenant), tenants.val[«at».val]? = some t0 →
    (tenants.val.map Size).sum + keep.val.length ≤ Usize.max →
    collection tenants «at» keep ⦃ r =>
      r.1.keep = keep ∧ r.1.live = t0.live ∧ r.1.journal.val = [] ∧
      ∀ k, Has r.2.val k ↔ Has keep.val k ∨ Has t0.live.val k ∨
        ∃ i, i ≠ «at».val ∧ ∃ u, tenants.val[i]? = some u ∧ Retains u k ⦄

/-- **A sweep hands the driver exactly what every tenant retains, the first and the last
included**: the same as `ACollectionKeepsWhatEveryOtherTenantRetains` for a tenant that declares
`live`, which keeps its `keep` as it was.  Not claimed: as there. -/
def ASweepKeepsWhatEveryOtherTenantRetains : Prop :=
  ∀ (tenants : Slice Tenant) («at» : Std.Usize) (live : alloc.vec.Vec (alloc.vec.Vec Std.U8))
    (t0 : Tenant), tenants.val[«at».val]? = some t0 →
    (tenants.val.map Size).sum + live.val.length ≤ Usize.max →
    sweeping tenants «at» live ⦃ r =>
      r.1.keep = t0.keep ∧ r.1.live = live ∧ r.1.journal.val = [] ∧
      ∀ k, Has r.2.val k ↔ Has t0.keep.val k ∨ Has live.val k ∨
        ∃ i, i ≠ «at».val ∧ ∃ u, tenants.val[i]? = some u ∧ Retains u k ⦄

/-- **A removal frees exactly the files asked for that no tenant retains afterwards, and frees
nothing from a list that is no set.**  `forgetting` is what the store does when the tenant at `at`
asks to remove the files `asked`: none when `asked` or a list of a tenant is not a set (nothing is
freed, the shell answers an error), else the tenant it leaves (`forget`) and the files of `asked`
the store may remove.  First, whatever the input: every answer is exact.  The tenant left has no
file of `asked` in its `live` and `journal`, its `keep` as it was, and the files freed are exactly
those asked for that the tenant itself does not keep in its `keep` and that the tenant at no other
place retains: a file one other tenant names is never freed, whichever place that tenant has.
Second, when `asked` and every list are sets, the answer is not none.  Not claimed: what the store
does with the files freed. -/
def ARemovalFreesWhatNoTenantRetains : Prop :=
  ∀ (tenants : Slice Tenant) («at» : Std.Usize) (asked : Slice (alloc.vec.Vec Std.U8))
    (t0 : Tenant), tenants.val[«at».val]? = some t0 →
    forgetting tenants «at» asked ⦃ r =>
      (∀ p, r = some p → p.1.keep = t0.keep ∧
        (∀ k, Has p.1.live.val k ↔ Has t0.live.val k ∧ ¬ Has asked.val k) ∧
        (∀ k, Has p.1.journal.val k ↔ Has t0.journal.val k ∧ ¬ Has asked.val k) ∧
        ∀ k, Has p.2.val k ↔ Has asked.val k ∧ ¬ Has t0.keep.val k ∧
          ∀ i, i ≠ «at».val → ∀ u, tenants.val[i]? = some u → ¬ Retains u k) ∧
      ((∀ u ∈ tenants.val, Sets u) → IsSet asked.val → ∃ p, r = some p) ⦄

/-- **`forget` lets go of exactly the files asked for.**  When a tenant forgets the files `keys`,
the files of its `live` and of its `journal` that are not among `keys` stay, those that are among
them go, nothing else is added, and its `keep` is as it was (a file is no part of a collection).
So the tenant retains no file of `keys` any more, and every other key it retained it retains still.
`keys` and the two lists are sets.  Not claimed: that the file is then removed (that is
`removable`, for what no other tenant retains), nor what the store does with the files. -/
def ForgetLetsGoOfExactlyWhatIsAsked : Prop :=
  ∀ (t : Tenant) (keys : Slice (alloc.vec.Vec Std.U8)),
    IsSet t.live.val → IsSet t.journal.val → IsSet keys.val →
    forget t keys ⦃ r => r.keep = t.keep ∧
      (∀ k, Has r.live.val k ↔ Has t.live.val k ∧ ¬ Has keys.val k) ∧
      (∀ k, Has r.journal.val k ↔ Has t.journal.val k ∧ ¬ Has keys.val k) ⦄

/-- **What the functions build from sets is sets**, which is what the claims about `removable` and
`forget` ask of the lists: `union`, `declare_keep`, `declare_live`, `put`, `forget`, `replace`,
`retained` and `retained_by_any` answer sets (tenants whose three lists are sets) when they are
given sets.  So the one thing the shell has to meet is that what it reads from its state, and the
keys it puts, are sets when they enter (a sort and a removal of the repeated keys, in the byte
order that `compare` has: `read_keys` and `journal` of tenants.rs and `keys_of` of retention.rs do
so, and the tests of the crates check it).  Not claimed: that the shell does (it is Rust that is
not translated), and that `union` and `difference` of two lists that are not sets answer a set
(they need not). -/
def SetsStaySets : Prop :=
  (∀ (t : Tenant) (keep : alloc.vec.Vec (alloc.vec.Vec Std.U8)),
    Sets t → IsSet keep.val → declare_keep t keep ⦃ r => Sets r ⦄) ∧
  (∀ (t : Tenant) (live : alloc.vec.Vec (alloc.vec.Vec Std.U8)),
    Sets t → IsSet live.val → declare_live t live ⦃ r => Sets r ⦄) ∧
  (∀ (t : Tenant) (keys : Slice (alloc.vec.Vec Std.U8)),
    t.journal.val.length + keys.length ≤ Usize.max → Sets t → IsSet keys.val →
    put t keys ⦃ r => Sets r ⦄) ∧
  (∀ (t : Tenant) (keys : Slice (alloc.vec.Vec Std.U8)),
    Sets t → IsSet keys.val → forget t keys ⦃ r => Sets r ⦄) ∧
  (∀ (tenants : Slice Tenant) («at» : Std.Usize) (t : Tenant),
    (∀ u ∈ tenants.val, Sets u) → Sets t →
    replace tenants «at» t ⦃ r => ∀ u ∈ r.val, Sets u ⦄) ∧
  (∀ a b : Slice (alloc.vec.Vec Std.U8), a.length + b.length ≤ Usize.max → IsSet a.val →
    IsSet b.val → union a b ⦃ r => IsSet r.val ⦄) ∧
  (∀ t : Tenant, Size t ≤ Usize.max → Sets t → retained t ⦃ r => IsSet r.val ⦄) ∧
  (∀ tenants : Slice Tenant, (tenants.val.map Size).sum ≤ Usize.max →
    (∀ u ∈ tenants.val, Sets u) → retained_by_any tenants ⦃ r => IsSet r.val ⦄)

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
