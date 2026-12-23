-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the list of what is proved of crates/broadcast-core.  The statements are in
-- BroadcastCore/Spec.lean; the proofs are in BroadcastCore/ClaimsOf*.lean, which use what the other files
-- of BroadcastCore/ say of the loops of the crate.
-- ../../run ends on this file: it fails unless every line `#proved T` below prints "proved: T".
--
-- Why it is needed: Lean checks a proof when it is read, but nothing says that the theorem is the
-- one of the statement or that no `sorry` or new axiom is behind it.  `#proved T`
-- (../../Proved.lean) prints the axioms `T` rests on and fails unless they are the three of Lean
-- and the library functions the crate has no model of (there are none).
--
-- Read before this file: BroadcastCore/Spec.lean.
import Proved
import BroadcastCore.ClaimsOfRate

example : BroadcastCore.NewBucketIsFull :=
  BroadcastCore.new_bucket_is_full
example : BroadcastCore.SpendIsExact :=
  BroadcastCore.spend_is_exact
example : BroadcastCore.AfterASecondIdleTheRatePasses :=
  BroadcastCore.after_a_second_idle_the_rate_passes
example : BroadcastCore.ForgettingAFullBucketChangesNothing :=
  BroadcastCore.forgetting_a_full_bucket_changes_nothing
example : BroadcastCore.NoMoreThanTheRateWhateverTheTimes :=
  BroadcastCore.no_more_than_the_rate_whatever_the_times
example : BroadcastCore.ATimelyMessageIsRememberedWhileItIsTimely :=
  BroadcastCore.a_timely_message_is_remembered_while_it_is_timely

#proved BroadcastCore.new_bucket_is_full
#proved BroadcastCore.spend_is_exact
#proved BroadcastCore.after_a_second_idle_the_rate_passes
#proved BroadcastCore.forgetting_a_full_bucket_changes_nothing
#proved BroadcastCore.no_more_than_the_rate_whatever_the_times
#proved BroadcastCore.a_timely_message_is_remembered_while_it_is_timely
