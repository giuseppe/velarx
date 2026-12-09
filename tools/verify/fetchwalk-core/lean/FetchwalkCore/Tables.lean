-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the claims about the functions that are tables of choices:
-- `asks`, `tripped`, `after_call`, `tells` and `merge`.
-- Why it is needed: Claims.lean ties each claim of Spec.lean to its proof.
-- Read before this file: Spec.lean.
-- Notation: as in Spec.lean; `cases x <;> simp [f]` runs `f` on each choice of `x`.
import Steps
import FetchwalkCore.Spec
open Aeneas Aeneas.Std Result velarx_fetchwalk_core
namespace FetchwalkCore

theorem asks_says : TheFetchersAsked := by
  intro usable with_origin is_origin
  unfold asks
  cases usable <;> cases with_origin <;> cases is_origin <;> simp [WP.spec_ok]

theorem tripped_says : TheTripping := by
  intro fault
  cases fault <;> simp [tripped, WP.spec_ok]

theorem after_call_says : TheEndOfACall := by
  intro fatal ended is_origin
  unfold after_call
  cases fatal <;> rcases ended with _ | _ | _ | f <;> (try cases f) <;> cases is_origin <;>
    simp [tripped, WP.spec_ok]

theorem tells_says : TheFetchersTold := by
  intro missed asked has_table reads_table
  unfold tells
  cases missed <;> cases asked <;> cases has_table <;> cases reads_table <;> simp [WP.spec_ok]

theorem merge_says : TheMergeOfAReply := by
  intro has_table told_by_origin is_origin
  unfold merge
  cases has_table <;> cases told_by_origin <;> simp [WP.spec_ok]

end FetchwalkCore
