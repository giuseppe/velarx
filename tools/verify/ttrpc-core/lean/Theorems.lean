-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the list of what is proved of crates/ttrpc-core.  The statements are in
-- TtrpcCore/Spec.lean, the proofs in TtrpcCore/Bytes.lean, Heads.lean and Readback.lean.
-- ../../run ends on this file: it fails unless every line `#proved T` below prints "proved: T".
--
-- Why it is needed: Lean checks a proof when it is read, but nothing says that the theorem is the
-- one of the statement or that no `sorry` or new axiom is behind it.  `#proved T`
-- (../../Proved.lean) prints the axioms `T` rests on and fails unless they are the three of Lean
-- and the library functions the crate has no model of (the run prints none for this crate).
--
-- Read before this file: TtrpcCore/Spec.lean.
import Proved
import TtrpcCore.Readback

-- Each theorem is a proof of the statement of that name in Spec.lean: Lean checks the type of each
-- line below, so Theorems.lean and Spec.lean suffice.
example : TtrpcCore.MuxHeadIsWhatTheBytesSay :=
  TtrpcCore.mux_head_is_what_the_bytes_say
example : TtrpcCore.HeadIsWhatTheBytesSay :=
  TtrpcCore.head_is_what_the_bytes_say
example : TtrpcCore.AMuxHeadIsReadBack :=
  TtrpcCore.a_mux_head_is_read_back
example : TtrpcCore.AHeadIsReadBack :=
  TtrpcCore.a_head_is_read_back
example : TtrpcCore.OversizeIsOverTheLimit :=
  TtrpcCore.oversize_is_over_the_limit
example : TtrpcCore.FromClientIsOdd :=
  TtrpcCore.from_client_is_odd

#proved TtrpcCore.mux_head_is_what_the_bytes_say
#proved TtrpcCore.head_is_what_the_bytes_say
#proved TtrpcCore.a_mux_head_is_read_back
#proved TtrpcCore.a_head_is_read_back
#proved TtrpcCore.oversize_is_over_the_limit
#proved TtrpcCore.from_client_is_odd
