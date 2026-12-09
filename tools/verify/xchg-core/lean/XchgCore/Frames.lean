-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `admit`, `unreadable` and `read_payload` answer for one frame, and what every exchange the daemon lets go on keeps true (`Reach`): the bytes accepted and the budget left are the budget it began with, the events are in order, and the state is clean exactly after a reply or an error.
-- Why it is needed: an exchange is a list of frames; each claim about the whole is the same rule kept by every step.
-- Read before this file: Spec.lean, Basics.lean.
-- Notation: `f x ⦃ r => P r ⦄` is "the Rust `f` returns on `x`, with no panic and no endless loop, and its answer `r` satisfies `P`"; `step as ⟨ x, hx ⟩` runs one line of a Rust function and names its result `x` and what is known of it `hx`; `scalar_tac` and `omega` prove facts about machine numbers by arithmetic; `x.val` is the number a machine integer holds. `induction h with` goes over how `Reach` can be made, case by case.
import Steps
import XchgCore.Spec
import XchgCore.Basics
open Aeneas Aeneas.Std Result velarx_xchg_core
namespace XchgCore

theorem data_is_taken_from_the_budget : DataIsTakenFromTheBudget := by
  intro s len
  obtain ⟨budget, pending, clean⟩ := s
  unfold admit unreadable
  cases pending <;> cases clean <;> simp [WP.spec_ok]
  step as ⟨ l, hl ⟩
  have hl' : l.val = len.val := by rw [hl, cast_usize_u64]
  by_cases h : budget.val < l.val
  · simp [h, WP.spec_ok]
    scalar_tac
  · simp [h]
    step as ⟨ b, hb ⟩
    simp
    constructor <;> scalar_tac

theorem only_an_empty_reply_or_error_ends : OnlyAnEmptyReplyOrErrorEnds := by
  constructor
  · intro s len
    obtain ⟨budget, pending, clean⟩ := s
    unfold admit unreadable
    cases pending <;> cases clean <;> simp [WP.spec_ok]
    by_cases h : len = 0#usize
    · simp [h]
    · have : len.val ≠ 0 := by scalar_tac
      simp [this]
  · intro s len
    obtain ⟨budget, pending, clean⟩ := s
    unfold admit unreadable
    cases pending <;> cases clean <;> simp [WP.spec_ok]
    by_cases h : len = 0#usize
    · simp [h]
    · have : len.val ≠ 0 := by scalar_tac
      simp [this]

theorem auth_requests_change_nothing : AuthRequestsChangeNothing := by
  intro s len
  obtain ⟨budget, pending, clean⟩ := s
  unfold admit unreadable
  cases pending <;> cases clean <;> simp [WP.spec_ok]
  by_cases h : len = 0#usize
  · simp [h]
  · have : len.val ≠ 0 := by scalar_tac
    simp [this]

theorem only_the_daemon_sends_requests : OnlyTheDaemonSendsRequests := by
  intro s len k hk
  obtain ⟨budget, pending, clean⟩ := s
  unfold admit unreadable
  rcases hk with rfl | rfl <;> cases pending <;> cases clean <;> simp [WP.spec_ok, Accepted]

theorem nothing_is_read_after_the_end : NothingIsReadAfterTheEnd := by
  refine ⟨?_, ?_, ?_⟩
  · intro s k len hp
    obtain ⟨budget, pending, clean⟩ := s
    simp only at hp
    subst hp
    unfold admit unreadable
    simp [WP.spec_ok]
  · intro s k len hp hc
    obtain ⟨budget, pending, clean⟩ := s
    simp only at hp hc
    subst hp hc
    unfold admit unreadable
    simp [WP.spec_ok]
  · intro s
    obtain ⟨budget, pending, clean⟩ := s
    unfold unreadable
    cases pending <;> cases clean <;> simp [WP.spec_ok]

theorem a_refusal_changes_nothing : ARefusalChangesNothing := by
  intro s k len
  obtain ⟨budget, pending, clean⟩ := s
  unfold admit unreadable
  cases pending <;> cases clean <;> simp [WP.spec_ok, Accepted]
  cases k <;> simp [WP.spec_ok]
  · step as ⟨ l, hl ⟩
    by_cases h : budget.val < l.val
    · simp [h, WP.spec_ok]
    · simp [h]
      step as ⟨ b, hb ⟩
      simp
  all_goals (by_cases h : len.val = 0 <;> simp [h, WP.spec_ok])

theorem a_payload_is_read_once : APayloadIsReadOnce := by
  intro s
  unfold read_payload
  simp [WP.spec_ok]

/-- What an accepted frame is, as numbers (not claimed: the steps of the claims below). -/
theorem admit_cases (s : State) (k : Kind) (len : Std.Usize) :
    admit s k len ⦃ r => Accepted r.2 →
      s.pending = false ∧ s.clean = false ∧
      ((k = Kind.Data ∧ r.2 = Verdict.Data ∧ len.val ≤ s.budget.val ∧
          r.1.budget.val + len.val = s.budget.val ∧ r.1.pending = true ∧ r.1.clean = false) ∨
       ((k = Kind.Reply ∧ r.2 = Verdict.Reply ∨ k = Kind.Error ∧ r.2 = Verdict.Error) ∧
          len.val = 0 ∧ r.1 = { s with clean := true }) ∨
       (k = Kind.AuthRequest ∧ r.2 = Verdict.Auth ∧ len.val = 0 ∧ r.1 = s)) ⦄ := by
  obtain ⟨budget, pending, clean⟩ := s
  unfold admit unreadable
  cases pending <;> cases clean <;> simp [WP.spec_ok, Accepted]
  cases k <;> simp [WP.spec_ok]
  · step as ⟨ l, hl ⟩
    have hl' : l.val = len.val := by rw [hl, cast_usize_u64]
    by_cases h : budget.val < l.val
    · simp [h, WP.spec_ok]
    · simp [h]
      step as ⟨ b, hb ⟩
      simp
      constructor <;> scalar_tac
  all_goals (by_cases h : len.val = 0 <;> simp [h, WP.spec_ok])


/-- The last event, or `prev` if there is none. -/
def lastOr (prev : Option Event) (l : List Event) : Option Event :=
  match l.getLast? with
  | some x => some x
  | none => prev

theorem orderly_snoc (prev : Option Event) (l : List Event) (e : Event) :
    Orderly prev (l ++ [e]) ↔ Orderly prev l ∧ Follows (lastOr prev l) e := by
  induction l generalizing prev with
  | nil => simp [Orderly, lastOr]
  | cons x rest ih =>
    simp only [List.cons_append, Orderly, ih]
    have : lastOr prev (x :: rest) = lastOr (some x) rest := by
      simp only [lastOr]
      cases rest <;> simp [List.getLast?_cons]
    rw [this, and_assoc]

theorem lastOr_none (l : List Event) : lastOr none l = l.getLast? := by
  simp only [lastOr]; cases l.getLast? <;> rfl

theorem ready_last (last : Option Event) (nodata : ¬ ∃ n, last = some (Event.data n))
    (noend : ¬ Ends last) :
    last = none ∨ last = some Event.auth ∨ last = some Event.payload := by
  rcases last with _ | x
  · simp
  · cases x with
    | data n => exact absurd ⟨n, rfl⟩ nodata
    | payload => simp
    | auth => simp
    | reply => exact absurd trivial noend
    | error => exact absurd trivial noend

/-- What every exchange that can be reached keeps true. -/
def Inv (b0 : Std.U64) (s : State) (evs : List Event) : Prop :=
  totalData evs + s.budget.val = b0.val ∧ Orderly none evs ∧
  (s.clean = true ↔ Ends evs.getLast?) ∧
  (s.pending = true ↔ ∃ n, evs.getLast? = some (Event.data n))

theorem totalData_append (l m : List Event) : totalData (l ++ m) = totalData l + totalData m := by
  induction l with
  | nil => simp [totalData]
  | cons x rest ih => cases x <;> simp [totalData, ih] ; omega

theorem reach_inv {b0 : Std.U64} {s : State} {evs : List Event} (h : Reach b0 s evs) :
    Inv b0 s evs := by
  induction h with
  | start hnew =>
    simp only [State.new, Result.ok.injEq] at hnew
    subst hnew
    simp [Inv, totalData, Orderly, Ends]
  | @frame s s' evs k len v e hreach hadmit hacc hevent ih =>
    obtain ⟨hbudget, hord, hclean, hpend⟩ := ih
    obtain ⟨x, hx, P⟩ := spec_ok_eq (admit_cases s k len)
    rw [hadmit] at hx
    simp only [Result.ok.injEq] at hx
    subst hx
    obtain ⟨np, nc, cases⟩ := P hacc
    dsimp only at cases
    have nodata : ¬ ∃ n, evs.getLast? = some (Event.data n) := by
      intro h; exact absurd (hpend.mpr h) (by simp [np])
    have noend : ¬ Ends evs.getLast? := by
      intro h; exact absurd (hclean.mpr h) (by simp [nc])
    have ready := ready_last _ nodata noend
    have follow : ∀ e', e' ≠ Event.payload → Follows (lastOr none evs) e' := by
      intro e' hne
      rw [lastOr_none]
      cases e' <;> simp [Follows] at hne ⊢ <;> simpa using ready
    rcases cases with ⟨rfl, rfl, hl, hb, hp, hc⟩ | ⟨hk, hl0, hs⟩ | ⟨rfl, rfl, hl0, hs⟩
    · simp [eventOf] at hevent
      subst hevent
      refine ⟨?_, ?_, ?_, ?_⟩
      · rw [totalData_append]; simp [totalData]; omega
      · rw [orderly_snoc]; exact ⟨hord, follow _ (by simp)⟩
      · simp [hc, Ends]
      · simp [hp]
    · subst hs
      rcases hk with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ <;>
      · simp [eventOf] at hevent
        subst hevent
        refine ⟨?_, ?_, ?_, ?_⟩
        · rw [totalData_append]; simp [totalData]; omega
        · rw [orderly_snoc]; exact ⟨hord, follow _ (by simp)⟩
        · simp [Ends]
        · simp [np]
    · subst hs
      simp [eventOf] at hevent
      subst hevent
      refine ⟨?_, ?_, ?_, ?_⟩
      · rw [totalData_append]; simp [totalData]; omega
      · rw [orderly_snoc]; exact ⟨hord, follow _ (by simp)⟩
      · simp [nc, Ends]
      · simp [np]
  | @payload s s' evs hreach hread ih =>
    obtain ⟨hbudget, hord, hclean, hpend⟩ := ih
    simp only [read_payload, Result.ok.injEq, Prod.mk.injEq] at hread
    obtain ⟨hs, hp⟩ := hread
    subst hs
    obtain ⟨n, hn⟩ := hpend.mp hp
    have nc : s.clean = false := by
      cases hc : s.clean
      · rfl
      · have := hclean.mp hc; simp [hn, Ends] at this
    refine ⟨?_, ?_, ?_, ?_⟩
    · rw [totalData_append]; simpa [totalData] using hbudget
    · rw [orderly_snoc]
      refine ⟨hord, ?_⟩
      rw [lastOr_none]
      exact ⟨n, hn⟩
    · simp [nc, Ends]
    · simp

theorem no_more_is_accepted_than_asked : NoMoreIsAcceptedThanAsked := by
  intro b0 s evs h
  exact (reach_inv h).1

theorem the_frames_of_an_exchange : TheFramesOfAnExchange := by
  intro b0 s evs h
  obtain ⟨_, ord, clean, pend⟩ := reach_inv h
  exact ⟨ord, clean, pend⟩

theorem every_payload_is_read_before_the_end : EveryPayloadIsReadBeforeTheEnd := by
  intro b0 s evs h hc
  obtain ⟨_, ord, clean, _⟩ := reach_inv h
  have ends := clean.mp hc
  rcases List.eq_nil_or_concat evs with rfl | ⟨before, e, rfl⟩
  · simp [Ends] at ends
  · refine ⟨before, e, by simp, ?_, ?_⟩
    · simp at ends
      cases e <;> simp [Ends] at ends ⊢
    · rw [List.concat_eq_append] at ord
      have follow := ((orderly_snoc none before e).mp ord).2
      rw [lastOr_none] at follow
      intro n hn
      rw [hn] at follow
      simp at ends
      cases e <;> simp [Ends, Follows] at ends follow
end XchgCore
