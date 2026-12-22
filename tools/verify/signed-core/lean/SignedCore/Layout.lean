-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what each function of the crate builds, in the cases where it returns:
-- the label of the kind, then each field in its order (the lengths of the topic and the payload,
-- the exporter, the status), as a list of bytes.
-- Why it is needed: every claim of Spec.lean reads a statement through this layout.
-- Read before this file: Spec.lean, Bytes.lean.
import SignedCore.Bytes
open Aeneas Aeneas.Std Result velarx_signed_core
namespace SignedCore

/-! The labels of the kinds, as lists of bytes. -/

theorem broadcast_label : BROADCAST.val.length = 23 := by
  unfold BROADCAST; simp [Array.to_slice, Array.make]
theorem open_label : OPEN.val.length = 25 := by
  unfold OPEN; simp [Array.to_slice, Array.make]
theorem answer_label : ANSWER.val.length = 27 := by
  unfold ANSWER; simp [Array.to_slice, Array.make]
theorem enrolment_label : ENROLMENT.val.length = 18 := by
  unfold ENROLMENT; simp [Array.to_slice, Array.make]

/-- What `broadcast` returns, byte by byte, when what it makes fits in a `usize`. -/
theorem broadcast_layout (topic : Slice Std.U8) (sent nonce : Std.U64) (payload : Slice Std.U8)
    (h : topic.val.length + payload.val.length + 64 ≤ Std.Usize.max) :
    broadcast topic sent nonce payload ⦃ r =>
      r.val = BROADCAST.val ++ Be8 (UScalar.cast .U64 topic.len) ++ topic.val ++ Be8 sent ++
        Be8 nonce ++ Be8 (UScalar.cast .U64 payload.len) ++ payload.val ⦄ := by
  unfold broadcast
  simp only [lift, bind_ok]
  step with extend_appends (alloc.vec.Vec.new Std.U8) BROADCAST
    (by simp [broadcast_label, alloc.vec.Vec.new]; scalar_tac) as ⟨ b, hb ⟩
  step with extend_be8 b _ (by simp [alloc.vec.Vec.length, hb, broadcast_label, alloc.vec.Vec.new]; scalar_tac)
    as ⟨ b1, hb1 ⟩
  step with extend_appends b1 topic
    (by simp [alloc.vec.Vec.length, hb1, hb, be8_length, broadcast_label, alloc.vec.Vec.new]; scalar_tac)
    as ⟨ b2, hb2 ⟩
  step with extend_be8 b2 sent
    (by simp [alloc.vec.Vec.length, hb2, hb1, hb, be8_length, broadcast_label, alloc.vec.Vec.new]; scalar_tac)
    as ⟨ b3, hb3 ⟩
  step with extend_be8 b3 nonce
    (by simp [alloc.vec.Vec.length, hb3, hb2, hb1, hb, be8_length, broadcast_label, alloc.vec.Vec.new]; scalar_tac)
    as ⟨ b4, hb4 ⟩
  step with extend_be8 b4 _
    (by simp [alloc.vec.Vec.length, hb4, hb3, hb2, hb1, hb, be8_length, broadcast_label, alloc.vec.Vec.new]; scalar_tac)
    as ⟨ b5, hb5 ⟩
  step with extend_appends b5 payload
    (by simp [alloc.vec.Vec.length, hb5, hb4, hb3, hb2, hb1, hb, be8_length, broadcast_label, alloc.vec.Vec.new]; scalar_tac)
    as ⟨ b6, hb6 ⟩
  simp [hb6, hb5, hb4, hb3, hb2, hb1, hb, alloc.vec.Vec.new]

/-- What `stream_open` returns: the label, the exporter, the service. -/
theorem stream_open_layout (exporter : Array Std.U8 32#usize) (service : Slice Std.U8)
    (h : service.val.length + 64 ≤ Std.Usize.max) :
    stream_open exporter service ⦃ r => r.val = OPEN.val ++ exporter.val ++ service.val ⦄ := by
  unfold stream_open
  simp only [lift, bind_ok]
  have hx : exporter.val.length = 32 := by simp
  step with extend_appends (alloc.vec.Vec.new Std.U8) OPEN
    (by simp [open_label, alloc.vec.Vec.new]; scalar_tac) as ⟨ b, hb ⟩
  step with extend_appends b exporter.to_slice
    (by simp [alloc.vec.Vec.length, hb, hx, open_label, Array.to_slice, alloc.vec.Vec.new]; scalar_tac)
    as ⟨ b1, hb1 ⟩
  step with extend_appends b1 service
    (by simp [alloc.vec.Vec.length, hb1, hb, hx, open_label, Array.to_slice, alloc.vec.Vec.new]; scalar_tac)
    as ⟨ b2, hb2 ⟩
  simp [hb2, hb1, hb, Array.to_slice, alloc.vec.Vec.new]

/-- What `stream_answer` returns: the label, the exporter, the service, the status. -/
theorem stream_answer_layout (exporter : Array Std.U8 32#usize) (service : Slice Std.U8)
    (status : Std.U8) (h : service.val.length + 64 ≤ Std.Usize.max) :
    stream_answer exporter service status ⦃ r =>
      r.val = ANSWER.val ++ exporter.val ++ service.val ++ [status] ⦄ := by
  unfold stream_answer
  simp only [lift, bind_ok]
  have hx : exporter.val.length = 32 := by simp
  step with extend_appends (alloc.vec.Vec.new Std.U8) ANSWER
    (by simp [answer_label, alloc.vec.Vec.new]; scalar_tac) as ⟨ b, hb ⟩
  step with extend_appends b exporter.to_slice
    (by simp [alloc.vec.Vec.length, hb, hx, answer_label, Array.to_slice, alloc.vec.Vec.new]; scalar_tac)
    as ⟨ b1, hb1 ⟩
  step with extend_appends b1 service
    (by simp [alloc.vec.Vec.length, hb1, hb, hx, answer_label, Array.to_slice, alloc.vec.Vec.new]; scalar_tac)
    as ⟨ b2, hb2 ⟩
  step as ⟨ b3, hb3 ⟩
  case h =>
    simp [hb2, hb1, hb, hx, answer_label, Array.to_slice, alloc.vec.Vec.new]
    scalar_tac
  case a => simp [hb3, hb2, hb1, hb, Array.to_slice, alloc.vec.Vec.new]

/-- What `enrolment` returns: the label, a space, the key. -/
theorem enrolment_layout (key : Slice Std.U8) (h : key.val.length + 64 ≤ Std.Usize.max) :
    enrolment key ⦃ r => r.val = ENROLMENT.val ++ [32#u8] ++ key.val ⦄ := by
  unfold enrolment
  step with extend_appends (alloc.vec.Vec.new Std.U8) ENROLMENT
    (by simp [enrolment_label, alloc.vec.Vec.new]; scalar_tac) as ⟨ b, hb ⟩
  step as ⟨ b1, hb1 ⟩
  case h =>
    simp [hb, enrolment_label, alloc.vec.Vec.new]
    scalar_tac
  case a =>
    step with extend_appends b1 key
      (by simp [alloc.vec.Vec.length, hb1, hb, enrolment_label, alloc.vec.Vec.new]; scalar_tac)
      as ⟨ b2, hb2 ⟩
    simp [hb2, hb1, hb, alloc.vec.Vec.new]

end SignedCore
