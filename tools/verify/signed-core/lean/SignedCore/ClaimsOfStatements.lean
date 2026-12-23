-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the claims of SignedCore/Spec.lean.  Each claim is read
-- from the bytes the functions return (LayoutIfOk.lean): a label, then the fields.
-- Why it is needed: Spec.lean has the statements only.
-- Read before this file: Spec.lean, Bytes.lean, Layout.lean, LayoutIfOk.lean.
-- Notation: `l[i]?` is the element `i` of the list `l` if there is one; `l <+: l'` reads `l` is
-- the start of `l'`.
import SignedCore.Spec
import SignedCore.LayoutIfOk
open Aeneas Aeneas.Std Result velarx_signed_core
namespace SignedCore

/-! ### The labels -/

theorem broadcast_label_is : BROADCAST.val = [118#u8, 101#u8, 108#u8, 97#u8, 114#u8, 120#u8, 45#u8,
    112#u8, 50#u8, 112#u8, 32#u8, 98#u8, 114#u8, 111#u8, 97#u8, 100#u8, 99#u8, 97#u8, 115#u8,
    116#u8, 32#u8, 49#u8, 0#u8] := by
  unfold BROADCAST; simp [Array.to_slice, Array.make]

theorem open_label_is : OPEN.val = [118#u8, 101#u8, 108#u8, 97#u8, 114#u8, 120#u8, 45#u8, 112#u8,
    50#u8, 112#u8, 32#u8, 115#u8, 116#u8, 114#u8, 101#u8, 97#u8, 109#u8, 32#u8, 111#u8, 112#u8,
    101#u8, 110#u8, 32#u8, 49#u8, 0#u8] := by
  unfold OPEN; simp [Array.to_slice, Array.make]

theorem answer_label_is : ANSWER.val = [118#u8, 101#u8, 108#u8, 97#u8, 114#u8, 120#u8, 45#u8,
    112#u8, 50#u8, 112#u8, 32#u8, 115#u8, 116#u8, 114#u8, 101#u8, 97#u8, 109#u8, 32#u8, 97#u8,
    110#u8, 115#u8, 119#u8, 101#u8, 114#u8, 32#u8, 49#u8, 0#u8] := by
  unfold ANSWER; simp [Array.to_slice, Array.make]

theorem enrolment_label_is : ENROLMENT.val = [118#u8, 101#u8, 108#u8, 97#u8, 114#u8, 120#u8,
    45#u8, 101#u8, 110#u8, 114#u8, 111#u8, 108#u8, 109#u8, 101#u8, 110#u8, 116#u8, 47#u8, 49#u8] := by
  unfold ENROLMENT; simp [Array.to_slice, Array.make]

/-! ### Facts about lists -/

/-- Two lists that begin with labels that differ at a place both have are different. -/
theorem labels_differ {A B x y : List Std.U8} {i : Nat} (hA : i < A.length) (hB : i < B.length)
    (hne : A[i]? ≠ B[i]?) : A ++ x ≠ B ++ y := by
  intro h
  have := congrArg (fun l => l[i]?) h
  simp only [List.getElem?_append_left hA, List.getElem?_append_left hB] at this
  exact hne this

theorem split8 {x y : List Std.U8} {a b : Std.U64} (h : Be8 a ++ x = Be8 b ++ y) :
    a = b ∧ x = y := by
  obtain ⟨h1, h2⟩ := List.append_inj h (by rw [be8_length, be8_length])
  exact ⟨be8_inj h1, h2⟩

theorem length_of_cast {t t' : Slice Std.U8}
    (h : UScalar.cast .U64 t.len = UScalar.cast .U64 t'.len) : t.val.length = t'.val.length := by
  have := congrArg UScalar.val h
  rw [cast_len_val, cast_len_val] at this
  simpa using this

/-! ### The claims -/

/-- A statement of any kind is a label and then the rest. -/
theorem broadcast_is_label (topic payload : Slice Std.U8) (sent nonce : Std.U64)
    (r : alloc.vec.Vec Std.U8) (h : broadcast topic sent nonce payload = ok r) :
    ∃ rest, r.val = BROADCAST.val ++ rest := by
  have := Ok.eq (broadcast_if_ok topic sent nonce payload) h
  rw [this]
  simp only [List.append_assoc]
  exact ⟨_, rfl⟩

theorem open_is_label (exporter : Array Std.U8 32#usize) (service : Slice Std.U8)
    (r : alloc.vec.Vec Std.U8) (h : stream_open exporter service = ok r) :
    ∃ rest, r.val = OPEN.val ++ rest := by
  have := Ok.eq (stream_open_if_ok exporter service) h
  rw [this]
  simp only [List.append_assoc]
  exact ⟨_, rfl⟩

theorem answer_is_label (exporter : Array Std.U8 32#usize) (service : Slice Std.U8)
    (status : Std.U8) (r : alloc.vec.Vec Std.U8) (h : stream_answer exporter service status = ok r) :
    ∃ rest, r.val = ANSWER.val ++ rest := by
  have := Ok.eq (stream_answer_if_ok exporter service status) h
  rw [this]
  simp only [List.append_assoc]
  exact ⟨_, rfl⟩

theorem enrolment_is_label (key : Slice Std.U8) (r : alloc.vec.Vec Std.U8)
    (h : enrolment key = ok r) : ∃ rest, r.val = ENROLMENT.val ++ rest := by
  have := Ok.eq (enrolment_if_ok key) h
  rw [this]
  simp only [List.append_assoc]
  exact ⟨_, rfl⟩

theorem each_kind_is_injective : EachKindIsInjective := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro topic payload topic' payload' sent nonce sent' nonce' r r' h1 h2 h
    have e1 := Ok.eq (broadcast_if_ok topic sent nonce payload) h1
    have e2 := Ok.eq (broadcast_if_ok topic' sent' nonce' payload') h2
    rw [e1, e2] at h
    simp only [List.append_assoc] at h
    have h := List.append_cancel_left h
    obtain ⟨hl, h⟩ := split8 h
    have hl := length_of_cast hl
    obtain ⟨ht, h⟩ := List.append_inj h hl
    obtain ⟨hs, h⟩ := split8 h
    obtain ⟨hn, h⟩ := split8 h
    obtain ⟨_, hp⟩ := split8 h
    exact ⟨ht, hs, hn, hp⟩
  · intro exporter exporter' service service' r r' h1 h2 h
    have e1 := Ok.eq (stream_open_if_ok exporter service) h1
    have e2 := Ok.eq (stream_open_if_ok exporter' service') h2
    rw [e1, e2] at h
    simp only [List.append_assoc] at h
    have h := List.append_cancel_left h
    obtain ⟨hx, hs⟩ := List.append_inj h (by simp)
    exact ⟨hx, hs⟩
  · intro exporter exporter' service service' status status' r r' h1 h2 h
    have e1 := Ok.eq (stream_answer_if_ok exporter service status) h1
    have e2 := Ok.eq (stream_answer_if_ok exporter' service' status') h2
    rw [e1, e2] at h
    simp only [List.append_assoc] at h
    have h := List.append_cancel_left h
    obtain ⟨hx, h⟩ := List.append_inj h (by simp)
    -- the service is of any length, the status the last byte
    have h' := congrArg List.reverse h
    simp only [List.reverse_append, List.reverse_cons, List.reverse_nil, List.nil_append,
      List.singleton_append, List.cons.injEq] at h'
    obtain ⟨hst, hsv⟩ := h'
    exact ⟨hx, List.reverse_injective hsv, hst⟩
  · intro key key' r r' h1 h2 h
    have e1 := Ok.eq (enrolment_if_ok key) h1
    have e2 := Ok.eq (enrolment_if_ok key') h2
    rw [e1, e2] at h
    simp only [List.append_assoc, List.singleton_append] at h
    have h := List.append_cancel_left h
    simpa using h

theorem statements_of_two_kinds_differ : StatementsOfTwoKindsDiffer := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro topic payload service sent nonce exporter r r' h1 h2 h
    obtain ⟨x, hx⟩ := broadcast_is_label topic payload sent nonce r h1
    obtain ⟨y, hy⟩ := open_is_label exporter service r' h2
    rw [hx, hy, broadcast_label_is, open_label_is] at h
    exact labels_differ (i := 11) (by decide) (by decide) (by decide) h
  · intro topic payload service sent nonce exporter status r r' h1 h2 h
    obtain ⟨x, hx⟩ := broadcast_is_label topic payload sent nonce r h1
    obtain ⟨y, hy⟩ := answer_is_label exporter service status r' h2
    rw [hx, hy, broadcast_label_is, answer_label_is] at h
    exact labels_differ (i := 11) (by decide) (by decide) (by decide) h
  · intro topic payload key sent nonce r r' h1 h2 h
    obtain ⟨x, hx⟩ := broadcast_is_label topic payload sent nonce r h1
    obtain ⟨y, hy⟩ := enrolment_is_label key r' h2
    rw [hx, hy, broadcast_label_is, enrolment_label_is] at h
    exact labels_differ (i := 7) (by decide) (by decide) (by decide) h
  · intro exporter exporter' service service' status r r' h1 h2 h
    obtain ⟨x, hx⟩ := open_is_label exporter service r h1
    obtain ⟨y, hy⟩ := answer_is_label exporter' service' status r' h2
    rw [hx, hy, open_label_is, answer_label_is] at h
    exact labels_differ (i := 18) (by decide) (by decide) (by decide) h
  · intro exporter service key r r' h1 h2 h
    obtain ⟨x, hx⟩ := open_is_label exporter service r h1
    obtain ⟨y, hy⟩ := enrolment_is_label key r' h2
    rw [hx, hy, open_label_is, enrolment_label_is] at h
    exact labels_differ (i := 7) (by decide) (by decide) (by decide) h
  · intro exporter service key status r r' h1 h2 h
    obtain ⟨x, hx⟩ := answer_is_label exporter service status r h1
    obtain ⟨y, hy⟩ := enrolment_is_label key r' h2
    rw [hx, hy, answer_label_is, enrolment_label_is] at h
    exact labels_differ (i := 7) (by decide) (by decide) (by decide) h

end SignedCore
