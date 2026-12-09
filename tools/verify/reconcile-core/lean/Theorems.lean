-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the list of what is proved of crates/reconcile-core.  The statements are in
-- ReconcileCore/Spec.lean, the proofs in ReconcileCore/Removable.lean, ReconcileCore/Tenants.lean,
-- ReconcileCore/Retained.lean, ReconcileCore/Sets.lean, ReconcileCore/Verdict.lean and
-- ReconcileCore/Missing.lean (which use the files before them in
-- ReconcileCore/).
-- ../../run ends on this file: it fails unless every line `#proved T` below prints "proved: T".
--
-- Why it is needed: Lean checks a proof when it is read, but nothing says that the theorem is the
-- one of the statement or that no `sorry` or new axiom is behind it.  `#proved T`
-- (../../Proved.lean) prints the axioms `T` rests on and fails unless they are the three of Lean
-- and the library functions the crate has no model of (the run prints none for this crate).
--
-- Read before this file: ReconcileCore/Spec.lean.
import Proved
import ReconcileCore.Removable
import ReconcileCore.Tenants
import ReconcileCore.Retained
import ReconcileCore.Sets
import ReconcileCore.Decisions
import ReconcileCore.Verdict
import ReconcileCore.Missing

-- Each theorem is a proof of the statement of that name in Spec.lean: Lean checks the type of each
-- line below, so Theorems.lean and Spec.lean suffice.
example : ReconcileCore.NothingRetainedIsRemoved :=
  ReconcileCore.nothing_retained_is_removed
example : ReconcileCore.ADeclarationTouchesOnlyItsTenant :=
  ReconcileCore.a_declaration_touches_only_its_tenant
example : ReconcileCore.APutIsKeptUntilItsTenantDeclares :=
  ReconcileCore.a_put_is_kept_until_its_tenant_declares
example : ReconcileCore.RetainedByAnyIsExact :=
  ReconcileCore.retained_by_any_is_exact
example : ReconcileCore.ForgetLetsGoOfExactlyWhatIsAsked :=
  ReconcileCore.forget_lets_go_of_exactly_what_is_asked
example : ReconcileCore.ACollectionKeepsWhatEveryOtherTenantRetains :=
  ReconcileCore.a_collection_keeps_what_every_other_tenant_retains
example : ReconcileCore.ASweepKeepsWhatEveryOtherTenantRetains :=
  ReconcileCore.a_sweep_keeps_what_every_other_tenant_retains
example : ReconcileCore.ARemovalFreesWhatNoTenantRetains :=
  ReconcileCore.a_removal_frees_what_no_tenant_retains
example : ReconcileCore.SetsStaySets :=
  ReconcileCore.sets_stay_sets
example : ReconcileCore.NoFalseAlarm :=
  ReconcileCore.no_false_alarm
example : ReconcileCore.BehindIsExact :=
  ReconcileCore.behind_is_exact
example : ReconcileCore.MissingIsExact :=
  ReconcileCore.missing_is_exact

#proved ReconcileCore.nothing_retained_is_removed
#proved ReconcileCore.a_declaration_touches_only_its_tenant
#proved ReconcileCore.a_put_is_kept_until_its_tenant_declares
#proved ReconcileCore.retained_by_any_is_exact
#proved ReconcileCore.forget_lets_go_of_exactly_what_is_asked
#proved ReconcileCore.a_collection_keeps_what_every_other_tenant_retains
#proved ReconcileCore.a_sweep_keeps_what_every_other_tenant_retains
#proved ReconcileCore.a_removal_frees_what_no_tenant_retains
#proved ReconcileCore.sets_stay_sets
#proved ReconcileCore.no_false_alarm
#proved ReconcileCore.behind_is_exact
#proved ReconcileCore.missing_is_exact
