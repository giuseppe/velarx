-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the one function of the Rust standard library that crates/reconcile-core
-- has a model of, written by hand and TRUSTED: `Vec::default`, behind the derived `Default` of
-- `Tenant`.  Aeneas translates the crate, but not the standard library: a function of the library
-- it has no model of becomes an `axiom` nothing is known of (../../run makes those from the
-- template Aeneas writes, but for the names defined here).
--
-- Why it is needed: `Tenant::default()` is the tenant that declared nothing, and the shell of the
-- store makes one for each new tenant.  No claim of Spec.lean speaks of it; the model is here so
-- that the template has no axiom left but the three functions of the derived `Debug` and
-- `PartialEq` of the types, which no claim uses either.
--
-- Read before this file: nothing.
--
-- Notation: `Result T` is what a Rust function returns (`ok x`, or a panic: `fail`).
module
public import Aeneas
@[expose] public section
open Aeneas Aeneas.Std Result Error

/-- `Vec::default`: "Creates an empty `Vec<T>`." -/
def alloc.vec.Vec.Insts.CoreDefaultDefault.default (T : Type _) :
    Result (alloc.vec.Vec T) :=
  ok (alloc.vec.Vec.new T)
