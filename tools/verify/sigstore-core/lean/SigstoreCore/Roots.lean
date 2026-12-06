-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: `check` of crates/sigstore-core/src/roots.rs refuses the trust roots of a
-- `sigstoreSigned` requirement exactly when one of the rules of containers/image is broken (see
-- `RootsOk` in Spec.lean), and a refusal names a rule that is broken.
--
-- Why it is needed: the roots say which keys a signature may be checked against; one source of
-- keys, Rekor with Fulcio and not with a PKI, are what keeps a requirement from being read in a
-- way its author did not mean.  The function takes counts and flags, so every case of them is
-- checked here.
--
-- Read before this file: Spec.lean and roots.rs.
--
-- Notation: `cases x` splits a Boolean into true and false; `by_cases h : P` splits into P and not
-- P; `simp_all` simplifies every fact with every other; `scalar_tac` decides linear arithmetic.
import SigstoreCore.Spec

open Aeneas Aeneas.Std Result velarx_sigstore_core

namespace SigstoreCore

/-- `check` of any roots returns, and its answer is as `CheckIsTheRules` says. -/
theorem check_is_the_rules (r : roots.Roots) : roots.check r ⦃ x =>
    (x = none ↔ RootsOk r) ∧
    (x = some .Sources → ¬ OneSource r) ∧
    (x = some .FulcioWithoutRekor → r.fulcio = true ∧ r.rekor_keys.val = 0) ∧
    (x = some .PkiWithRekor → r.pki = true ∧ 0 < r.rekor_keys.val) ∧
    (x = some .FulcioIncomplete → r.fulcio = true ∧ r.fulcio_incomplete = true) ∧
    (x = some .PkiNameless → r.pki = true ∧ r.pki_nameless = true) ⦄ := by
  obtain ⟨pk, fu, fi, rk, pki, pn⟩ := r
  unfold roots.check
  simp only [OneSource, RootsOk]
  -- every case of the five flags and of the two counts (zero or not)
  cases fu <;> cases pki <;> cases fi <;> cases pn <;>
  by_cases hpk : 0 < pk.val <;> by_cases hrk : 0 < rk.val <;>
  simp_all [UScalar.lt_equiv, UScalar.eq_equiv, WP.spec_ok] <;> scalar_tac

end SigstoreCore
