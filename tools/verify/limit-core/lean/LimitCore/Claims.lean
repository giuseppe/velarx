-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the claims of Spec.lean, from the results of the other files.
-- Why it is needed: Theorems.lean ties each claim to its proof here.
-- Read before this file: SizeExact.lean.
-- Notation: `f x ⦃ r => P r ⦄` is "the Rust `f` returns on `x`, with no panic and no endless loop,
--    and its answer `r` satisfies `P`"; `step` goes through one line of the Rust function and
--    `scalar_tac` proves a fact about machine numbers by arithmetic; `↑x` (or `x.val`) is the number
--    a machine integer is.
import LimitCore.SizeExact
open Aeneas Aeneas.Std Aeneas.Data.Coinductive Result velarx_limit_core
namespace LimitCore

/-- Proof of `TheSharesOfWeight`. -/
theorem shares_of_weight_spec : TheSharesOfWeight := fun weight =>
  WP.spec_mono (shares_of_weight_post weight) (fun _ h => ⟨h.1, h.2.1, h.2.2.1, h.2.2.2.1⟩)

/-- Proof of `TheSharesOfWeightIsTheFirst`: the search keeps every count below its low end short
of the weight, which needs the weight to grow with the shares. -/
theorem shares_of_weight_first : TheSharesOfWeightIsTheFirst := fun mono weight _ _ =>
  WP.spec_mono (shares_of_weight_post weight) (fun _ h n h2 hn => h.2.2.2.2 mono n h2 hn)

/-- Proof of `TheCpuMax`. -/
theorem cpu_max_spec : TheCpuMax := cpu_max_post

/-- Proof of `TheNanoCpus`: the three parts. -/
theorem nano_cpus_spec : TheNanoCpus :=
  ⟨nano_cpus_max_post, nano_cpus_of_post, nano_round_trip⟩

/-- Proof of `TheQuotaOfASecond`. -/
theorem quota_per_sec_spec : TheQuotaOfASecond := quota_per_sec_post

/-- Proof of `TheOomScore`. -/
theorem oom_score_spec : TheOomScore := oom_post

/-- Proof of `TheSandboxLimits`: the five parts. -/
theorem sandbox_limits_spec : TheSandboxLimits :=
  ⟨with_overhead_post, sandbox_shares_post, sandbox_swap_post, sandbox_quota_post,
    sandbox_period_post⟩

/-- Proof of `TheCpusetMask`. -/
theorem cpuset_mask_spec : TheCpusetMask := cpuset_mask_post

/-- Proof of `TheCpusetAnswers`. -/
theorem cpuset_answers : TheCpusetAnswers := fun list mask short fine =>
  cpuset_mask_answers list mask short fine

/-- Proof of `TheSizeIsBelowTheTop`. -/
theorem size_is_below_the_top : TheSizeIsBelowTheTop := parse_size_post

/-- Proof of `TheSizeOfWholeNumbers`: the reader of both bases, with the unit of powers of 1024. -/
theorem size_of_whole_numbers : TheSizeOfWholeNumbers :=
  fun s neg d u shift hs hd h19 hu => by
    unfold parse_size
    exact parse_size_in_whole s false neg d u shift (2 ^ shift) (by simp) hs hd h19 hu

/-- Proof of `TheSizeWithNoNumberIsRefused`: both sizes are `parse_size_in`. -/
theorem size_with_no_number_is_refused : TheSizeWithNoNumberIsRefused := fun s h =>
  ⟨by unfold parse_size; exact parse_size_in_no_number s false h,
   by unfold parse_size_decimal; exact parse_size_in_no_number s true h⟩

/-- Proof of `TheUnitOutsideTheTableIsRefused`: both sizes are `parse_size_in`. -/
theorem unit_outside_the_table_is_refused : TheUnitOutsideTheTableIsRefused :=
  fun s neg d u hs hd h19 hno hu =>
  ⟨by unfold parse_size; exact parse_size_in_bad_unit s false neg d u hs hd h19 hno hu,
   by unfold parse_size_decimal; exact parse_size_in_bad_unit s true neg d u hs hd h19 hno hu⟩

/-- Proof of `TheDecimalSizeIsBelowTheTop`. -/
theorem decimal_size_is_below_the_top : TheDecimalSizeIsBelowTheTop := parse_size_decimal_post

/-- Proof of `TheDecimalSizeOfWholeNumbers`: the same reader, with the unit of powers of 1000. -/
theorem decimal_size_of_whole_numbers : TheDecimalSizeOfWholeNumbers :=
  fun s neg d u shift hs hd h19 hu => by
    unfold parse_size_decimal
    exact parse_size_in_whole s true neg d u shift (1000 ^ (shift / 10)) (by simp) hs hd h19 hu

/-- Each function returns: the claim about its answer says so. -/
theorem every_function_returns : EveryFunctionReturns := by
  have t := fun {α : Type} {m : Result α} {P : α → Prop} (h : m ⦃ r => P r ⦄) =>
    WP.spec_mono h (fun _ _ => trivial)
  refine ⟨fun a => t (weight_of_shares_spec a), fun a => t (shares_of_weight_spec a),
    fun a => t (shares_ok_spec a), fun a => t (io_weight_spec.1 a), fun a => t (limit_of_spec a),
    fun a b => t (swap_max_spec a b), fun a b => t (cpu_max_spec a b),
    fun a => t (nano_cpus_spec.1 a), fun a b => t (nano_cpus_spec.2.1 a b),
    fun a b => t (quota_per_sec_spec a b), fun a => t (oom_score_spec a),
    fun a b => t (sandbox_limits_spec.1 a b), fun a b => t (sandbox_limits_spec.2.1 a b),
    fun a b c => t (sandbox_limits_spec.2.2.1 a b c),
    fun a b c d => t (sandbox_limits_spec.2.2.2.1 a b c d),
    fun a b => t (sandbox_limits_spec.2.2.2.2 a b),
    fun a b h => t (cpuset_mask_spec a b h), fun a h => t (size_is_below_the_top a h)⟩

end LimitCore
