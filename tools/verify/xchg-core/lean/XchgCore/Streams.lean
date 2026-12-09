-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `stream_next` and `stream_done` answer, and that the frames a stream takes tile the places from 0 to the bytes so far.
-- Why it is needed: a blob, a layer and a url are streams: the bytes come in order or the pull is wrong.
-- Read before this file: Spec.lean, Basics.lean, Frames.lean.
-- Notation: `f x ⦃ r => P r ⦄` is "the Rust `f` returns on `x`, with no panic and no endless loop, and its answer `r` satisfies `P`"; `step as ⟨ x, hx ⟩` runs one line of a Rust function and names its result `x` and what is known of it `hx`; `scalar_tac` and `omega` prove facts about machine numbers by arithmetic; `x.val` is the number a machine integer holds. `Tiles a frames b` is in Spec.lean.
import Steps
import XchgCore.Spec
import XchgCore.Basics
import XchgCore.Frames
open Aeneas Aeneas.Std Result velarx_xchg_core
namespace XchgCore

theorem the_next_piece_of_a_stream : TheNextPieceOfAStream := by
  constructor
  · intro at' tag offset len
    unfold stream_next
    by_cases h1 : tag = 0#usize
    · by_cases h2 : offset = at'
      · subst h1 h2
        simp
        step as ⟨ l, hl ⟩
        have hl' : l.val = len.val := by rw [hl, cast_usize_u64]
        rcases checked_add_cases offset l with ⟨z, hz, hzv, hle⟩ | ⟨hz, hbig⟩
        · rw [hz]
          simp
          constructor <;> omega
        · rw [hz]
          simp
          omega
      · simp [h1, h2, WP.spec_ok]
    · simp [h1, WP.spec_ok]
      intro h
      exact absurd (by scalar_tac) h1
  · intro at' size
    unfold stream_done
    simp [WP.spec_ok]
    exact ⟨fun h => by rw [h], UScalar.eq_of_val_eq⟩

theorem tiles_snoc (a : Nat) (frames : List (Nat × Nat)) (b n : Nat) (h : Tiles a frames b) :
    Tiles a (frames ++ [(b, n)]) (b + n) := by
  induction frames generalizing a with
  | nil => simp only [Tiles] at h ⊢; subst h; simp [Tiles]
  | cons f rest ih =>
    obtain ⟨o, l⟩ := f
    simp only [List.cons_append, Tiles] at h ⊢
    exact ⟨h.1, ih _ h.2⟩

theorem streams_inv {b0 : Std.U64} {s : State} {at' : Std.U64} {frames : List (Nat × Nat)}
    (h : Streams b0 s at' frames) :
    Tiles 0 frames at'.val ∧ at'.val + s.budget.val = b0.val ∧ s.pending = false := by
  induction h with
  | start hnew =>
    simp only [State.new, Result.ok.injEq] at hnew
    subst hnew
    simp [Tiles]
  | @piece s s' s'' at' next frames tag offset len hs hadmit hnext hread ih =>
    obtain ⟨htiles, hbudget, hpend⟩ := ih
    obtain ⟨x, hx, P⟩ := spec_ok_eq (admit_cases s Kind.Data len)
    rw [hadmit] at hx
    simp only [Result.ok.injEq] at hx
    subst hx
    obtain ⟨np, nc, cases⟩ := P (Or.inl rfl)
    dsimp only at cases
    obtain ⟨_, _, hl, hb, hp, hc⟩ : Kind.Data = Kind.Data ∧ Verdict.Data = Verdict.Data ∧
        len.val ≤ s.budget.val ∧ s'.budget.val + len.val = s.budget.val ∧ s'.pending = true ∧
        s'.clean = false := by
      rcases cases with H | ⟨H, _⟩ | H
      · exact H
      · rcases H with ⟨hk, _⟩ | ⟨hk, _⟩ <;> cases hk
      · cases H.1
    have step := the_next_piece_of_a_stream.1
    obtain ⟨y, hy, Q⟩ := spec_ok_eq (step at' tag offset len)
    rw [hnext] at hy
    simp only [Result.ok.injEq] at hy
    subst hy
    obtain ⟨hnext_val, hsome⟩ := Q
    have conds := hsome.mp (by simp)
    simp only [read_payload, Result.ok.injEq, Prod.mk.injEq] at hread
    obtain ⟨hs'', _⟩ := hread
    subst hs''
    have off : offset.val = at'.val := by rw [conds.2.1]
    refine ⟨?_, ?_, rfl⟩
    · have := tiles_snoc 0 frames at'.val len.val htiles
      rw [off, hnext_val next rfl]
      exact this
    · simp only
      rw [hnext_val next rfl]
      omega

theorem a_stream_is_whole_or_not_done : AStreamIsWholeOrNotDone := by
  intro b0 s at' frames h
  obtain ⟨tiles, budget, pending⟩ := streams_inv h
  refine ⟨tiles, budget, pending, fun size hdone => ?_⟩
  have hv := the_next_piece_of_a_stream.2 at' size
  rw [hdone, WP.spec_ok] at hv
  have : at'.val = size.val := hv.mp rfl
  rw [← this]
  exact tiles
end XchgCore
