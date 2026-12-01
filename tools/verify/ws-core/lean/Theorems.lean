-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the list of what is proved of crates/ws-core.  The statements are in
-- WsCore/Spec.lean, the proofs in WsCore/Head.lean and WsCore/Unmask.lean (which use the files
-- before them in WsCore/).
-- ../../run ends on this file: it fails unless every line `#proved T` below prints "proved: T".
--
-- Why it is needed: Lean checks a proof when it is read, but nothing says that the theorem is the
-- one of the statement or that no `sorry` or new axiom is behind it.  `#proved T`
-- (../../Proved.lean) prints the axioms `T` rests on and fails unless they are the three of Lean
-- and the library functions the crate has no model of (the run prints none for this crate).
--
-- Read before this file: WsCore/Spec.lean.
import Proved
import WsCore.Unmask

-- Each theorem is a proof of the statement of that name in Spec.lean: Lean checks the type of each
-- line below, so Theorems.lean and Spec.lean suffice.
example : WsCore.HeadIsWhatTheBytesSay :=
  WsCore.head_is_what_the_bytes_say
example : WsCore.UnmaskIsXor :=
  WsCore.unmask_is_xor

#proved WsCore.head_is_what_the_bytes_say
#proved WsCore.unmask_is_xor
