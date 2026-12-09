-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the claims of Spec.lean: what `counts`, `judge`,
-- `failures_allowed`, `startup`, `kept_results`, `excess_results` and `exit_is_stale` answer.
-- Why it is needed: Theorems.lean ties each claim to its proof.
-- Read before this file: Spec.lean.
-- Notation: `f x ⦃ r => P r ⦄` is "the Rust `f` returns on `x`, with no panic and no endless loop,
--    and its answer `r` satisfies `P`"; `step*` runs the lines of a Rust function one after the
--    other, `scalar_tac` and `omega` prove facts about machine numbers by arithmetic; `x.val` is
--    the number a machine integer is.
import Steps
import HealthCore.Spec
open Aeneas Aeneas.Std Result velarx_health_core
namespace HealthCore

/-- `saturating_add` of two `u64` is the sum, or the greatest `u64`. -/
@[step]
theorem saturating_add_u64_step (x y : Std.U64) :
    lift (core.num.U64.saturating_add x y) ⦃ r => r.val = min Std.U64.max (x.val + y.val) ⦄ := by
  simp [lift, WP.spec_ok, saturating_add_val]

/-- `saturating_add` of two `u32` is the sum, or the greatest `u32`. -/
theorem saturating_add_u32_val (x y : Std.U32) :
    (core.num.U32.saturating_add x y).val = min (x.val + y.val) Std.U32.max := by
  unfold core.num.U32.saturating_add UScalar.saturating_add
  simp only [UScalar.val, BitVec.toNat_ofNat]
  rw [Nat.mod_eq_of_lt (by scalar_tac), Nat.min_comm]
  congr 1
  scalar_tac

@[step]
theorem saturating_add_u32_step (x y : Std.U32) :
    lift (core.num.U32.saturating_add x y) ⦃ r => r.val = min (x.val + y.val) Std.U32.max ⦄ := by
  simp [lift, WP.spec_ok, saturating_add_u32_val]

/-- `saturating_sub` of two `usize` is the difference, or 0. -/
theorem saturating_sub_usize_val (x y : Std.Usize) :
    (core.num.Usize.saturating_sub x y).val = x.val - y.val := by
  have hb : x.val < 2 ^ System.Platform.numBits := x.hBounds
  show (BitVec.ofNat _ (Max.max 0 (x.val - y.val))).toNat = x.val - y.val
  rw [BitVec.toNat_ofNat]
  simp
  apply Nat.mod_eq_of_lt
  omega

@[step]
theorem saturating_sub_usize_step (x y : Std.Usize) :
    lift (core.num.Usize.saturating_sub x y) ⦃ r => r.val = x.val - y.val ⦄ := by
  simp [lift, WP.spec_ok, saturating_sub_usize_val]

@[step]
theorem in_start_period_says (rules : Rules) (end_ : Std.U64) :
    in_start_period rules end_ ⦃ r =>
      (r = true ↔ InStartPeriod rules.start_period_ns.val rules.started_ns.val end_.val) ⦄ := by
  unfold in_start_period
  split
  · rename_i h
    have : rules.start_period_ns.val = 0 := by scalar_tac
    simp [WP.spec_ok, InStartPeriod, this]
  · rename_i h
    split
    · rename_i h2
      simp [WP.spec_ok, InStartPeriod]
      scalar_tac
    · rename_i h2
      step as ⟨ i, hi ⟩
      simp [WP.spec_ok, InStartPeriod]
      scalar_tac

@[step]
theorem counts_says (status : Status) (rules : Rules) (end_ : Std.U64) :
    counts status rules end_ ⦃ r =>
      (r = true ↔ CountsFor status rules.start_period_ns.val rules.started_ns.val end_.val) ⦄ := by
  unfold counts
  cases status <;> simp [WP.spec_ok, CountsFor] <;> step*

theorem the_counting : TheCounting := counts_says

@[step]
theorem failures_allowed_says (retries : Std.U32) :
    failures_allowed retries ⦃ r => r.val = Allowed retries.val ⦄ := by
  have hc := U32.cast_U64_val_eq retries
  unfold failures_allowed
  split
  · rename_i h
    have : retries.val = 0 := by scalar_tac
    simp [WP.spec_ok, Allowed, this]
  · rename_i h
    have : 1 ≤ retries.val := by scalar_tac
    simp [WP.spec_ok, Allowed, hc, this]

theorem the_failures_allowed : TheFailuresAllowed := failures_allowed_says

@[step]
theorem longer_says (streak : Std.U64) (counts : Bool) :
    longer streak counts ⦃ r => r.val = min (streak.val + counts.toNat) Std.U64.max ⦄ := by
  unfold longer
  split
  · rename_i h
    have e := saturating_add_val streak 1#u64
    have one : (1#u64).val = 1 := by scalar_tac
    rw [one] at e
    rw [WP.spec_ok, e, h]
    first | omega | (simp; omega)
  · rename_i h
    have h' : counts = false := by simpa using h
    rw [WP.spec_ok, h']
    simp
    scalar_tac

theorem the_judgement : TheJudgement := by
  intro state rules passed end_
  unfold judge
  cases passed
  · simp only [Bool.false_eq_true, ↓reduceIte]
    step*
  · simp [WP.spec_ok]

theorem a_pass_heals : APassHeals := by
  intro state rules end_
  obtain ⟨x, hx, post⟩ := spec_ok_eq (the_judgement state rules true end_)
  rw [hx, WP.spec_ok]
  exact post.1 rfl

theorem the_start_period : TheStartPeriod := by
  intro state rules end_ inside
  obtain ⟨x, hx, post⟩ := spec_ok_eq (the_judgement state rules false end_)
  constructor
  · intro h
    rw [hx, WP.spec_ok]
    exact (post.2 rfl).2.1 (fun hc => hc.elim h (fun nc => nc inside))
  · intro h
    rw [hx, WP.spec_ok]
    exact (post.2 rfl).1 (Or.inl h)

theorem unhealthy_at_the_retries : UnhealthyAtTheRetries := by
  intro state rules end_ hne
  obtain ⟨x, hx, post⟩ := spec_ok_eq (the_judgement state rules false end_)
  rw [hx, WP.spec_ok]
  obtain ⟨_, _, up, down⟩ := post.2 rfl
  constructor
  · intro h
    by_contra hlt
    have := down (by omega)
    exact hne (this.symm.trans h)
  · exact up

@[step]
theorem bump_says (n : Std.U32) (counted : Bool) :
    bump n counted ⦃ r => r.val = min (n.val + counted.toNat) Std.U32.max ⦄ := by
  unfold bump
  split
  · rename_i h
    have e := saturating_add_u32_val n 1#u32
    have one : (1#u32).val = 1 := by scalar_tac
    rw [one] at e
    rw [WP.spec_ok, e, h]
    first | omega | (simp; omega) | simp
  · rename_i h
    have h' : counted = false := by simpa using h
    rw [WP.spec_ok, h']
    simp
    scalar_tac

@[step]
theorem passes_needed_says (successes : Std.U32) :
    passes_needed successes ⦃ r => r.val = max successes.val 1 ⦄ := by
  unfold passes_needed
  split
  · rename_i h
    have : successes.val = 0 := by scalar_tac
    simp [WP.spec_ok, this]
  · rename_i h
    have : 1 ≤ successes.val := by scalar_tac
    simp [WP.spec_ok]
    omega

theorem the_startup_rule : TheStartupRule := by
  intro passes failures successes retries passed
  unfold startup
  step*
  all_goals
    simp_all
    scalar_tac

theorem no_restart_without_retries : NoRestartWithoutRetries := by
  intro ok failed successes passed
  obtain ⟨x, hx, p1, p2, p3⟩ := spec_ok_eq (the_startup_rule ok failed successes 0#u32 passed)
  rw [hx, WP.spec_ok]
  intro hr
  have h0 : (0#u32).val = 0 := by scalar_tac
  by_cases hp : max successes.val 1 ≤ min (ok.val + passed.toNat) Std.U32.max
  · have := (p1 hp).1
    rw [hr] at this
    cases this
  · have := (p3 (by omega) (Or.inl h0)).1
    rw [hr] at this
    cases this

theorem the_kept_results : TheKeptResults := by
  intro asked
  have hc := U32.cast_Usize_val_eq asked
  unfold kept_results
  step*
  all_goals
    simp_all
    first | scalar_tac | omega

theorem the_excess : TheExcess := by
  intro len kept
  unfold excess_results
  step*
  simp only [saturating_sub_usize_val]
  omega

theorem the_stale_rule : TheStaleRule := by
  intro exit_run current_run
  unfold exit_is_stale
  cases exit_run <;> cases current_run <;> simp [WP.spec_ok]

theorem a_run_is_not_stale_to_itself : ARunIsNotStaleToItself := by
  intro e c h
  obtain ⟨x, hx, post⟩ := spec_ok_eq (the_stale_rule (some e) (some c))
  rw [hx, WP.spec_ok]
  cases hb : x
  · rfl
  · rw [hb] at post
    obtain ⟨e', c', he, hc, lt⟩ := post.mp rfl
    cases he
    cases hc
    omega

theorem an_unknown_run_is_never_stale : AnUnknownRunIsNeverStale := by
  intro exit_run current_run h
  obtain ⟨x, hx, post⟩ := spec_ok_eq (the_stale_rule exit_run current_run)
  rw [hx, WP.spec_ok]
  cases hb : x
  · rfl
  · rw [hb] at post
    obtain ⟨e', c', he, hc, lt⟩ := post.mp rfl
    rcases h with h | h <;> simp [he, hc] at h

end HealthCore
