-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what each function of the crate returns, byte by byte, IF it returns (no
-- assumption of the size of the fields: a call that panics satisfies every claim of `Ok`, and
-- Layout.lean says when it does not).
-- Why it is needed: the claims of injectivity speak of two statements that exist (`= ok r`), and
-- from "it returned" the bytes follow.
-- Read before this file: Bytes.lean, Layout.lean.
-- Notation: `Ok m P` is "if `m` returns, what it returns satisfies `P`" (tools/verify/Ok.lean).
import Ok
import SignedCore.Layout
open Aeneas Aeneas.Std Result velarx_signed_core
namespace SignedCore

theorem extend_ok (v : alloc.vec.Vec Std.U8) (s : Slice Std.U8) :
    Ok (alloc.vec.Vec.extend_from_slice core.clone.CloneU8 v s) (fun r => r.val = v.val ++ s.val) := by
  by_cases room : v.length + s.length ≤ Std.Usize.max
  · exact Ok.of_spec (extend_appends v s room)
  · unfold alloc.vec.Vec.extend_from_slice
    simp only [room, ↓reduceDIte]
    exact Ok.fail

theorem extend_be8_ok (v : alloc.vec.Vec Std.U8) (x : Std.U64) :
    Ok (alloc.vec.Vec.extend_from_slice core.clone.CloneU8 v (core.num.U64.to_be_bytes x).to_slice)
      (fun r => r.val = v.val ++ Be8 x) := by
  apply Ok.mono (extend_ok v _)
  intro r hr
  simpa [Be8, Array.to_slice] using hr

theorem push_ok (v : alloc.vec.Vec Std.U8) (x : Std.U8) :
    Ok (alloc.vec.Vec.push v x) (fun r => r.val = v.val ++ [x]) := by
  by_cases room : v.val.length < Std.Usize.max
  · exact Ok.of_spec (alloc.vec.Vec.push_spec v x room)
  · unfold alloc.vec.Vec.push
    dsimp only
    split
    · rename_i h
      exfalso
      simp only [Bool.or_eq_true, decide_eq_true_eq] at h
      scalar_tac
    · exact Ok.fail

theorem broadcast_if_ok (topic : Slice Std.U8) (sent nonce : Std.U64) (payload : Slice Std.U8) :
    Ok (broadcast topic sent nonce payload) (fun r =>
      r.val = BROADCAST.val ++ Be8 (UScalar.cast .U64 topic.len) ++ topic.val ++ Be8 sent ++
        Be8 nonce ++ Be8 (UScalar.cast .U64 payload.len) ++ payload.val) := by
  unfold broadcast
  simp only [lift, bind_ok]
  apply Ok.bind (extend_ok (alloc.vec.Vec.new Std.U8) BROADCAST); intro b hb
  apply Ok.bind (extend_be8_ok b _); intro b1 hb1
  apply Ok.bind (extend_ok b1 topic); intro b2 hb2
  apply Ok.bind (extend_be8_ok b2 sent); intro b3 hb3
  apply Ok.bind (extend_be8_ok b3 nonce); intro b4 hb4
  apply Ok.bind (extend_be8_ok b4 _); intro b5 hb5
  apply Ok.mono (extend_ok b5 payload); intro b6 hb6
  simp [hb6, hb5, hb4, hb3, hb2, hb1, hb, alloc.vec.Vec.new]

theorem stream_open_if_ok (exporter : Array Std.U8 32#usize) (service : Slice Std.U8) :
    Ok (stream_open exporter service) (fun r => r.val = OPEN.val ++ exporter.val ++ service.val) := by
  unfold stream_open
  simp only [lift, bind_ok]
  apply Ok.bind (extend_ok (alloc.vec.Vec.new Std.U8) OPEN); intro b hb
  apply Ok.bind (extend_ok b exporter.to_slice); intro b1 hb1
  apply Ok.mono (extend_ok b1 service); intro b2 hb2
  simp [hb2, hb1, hb, Array.to_slice, alloc.vec.Vec.new]

theorem stream_answer_if_ok (exporter : Array Std.U8 32#usize) (service : Slice Std.U8)
    (status : Std.U8) :
    Ok (stream_answer exporter service status) (fun r =>
      r.val = ANSWER.val ++ exporter.val ++ service.val ++ [status]) := by
  unfold stream_answer
  simp only [lift, bind_ok]
  apply Ok.bind (extend_ok (alloc.vec.Vec.new Std.U8) ANSWER); intro b hb
  apply Ok.bind (extend_ok b exporter.to_slice); intro b1 hb1
  apply Ok.bind (extend_ok b1 service); intro b2 hb2
  apply Ok.mono (push_ok b2 status); intro b3 hb3
  simp [hb3, hb2, hb1, hb, Array.to_slice, alloc.vec.Vec.new]

theorem enrolment_if_ok (key : Slice Std.U8) :
    Ok (enrolment key) (fun r => r.val = ENROLMENT.val ++ [32#u8] ++ key.val) := by
  unfold enrolment
  apply Ok.bind (extend_ok (alloc.vec.Vec.new Std.U8) ENROLMENT); intro b hb
  apply Ok.bind (push_ok b 32#u8); intro b1 hb1
  apply Ok.mono (extend_ok b1 key); intro b2 hb2
  simp [hb2, hb1, hb, alloc.vec.Vec.new]

end SignedCore
