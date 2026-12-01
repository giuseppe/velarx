-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the list of what is proved of the model of the serve loop.
-- The statements are in ActivationModel/Spec.lean, the proofs in ActivationModel/Claims.lean.
-- ../../run ends on this file: it fails unless every line `#proved T` below
-- prints "proved: T".
--
-- Why it is needed: Lean checks a proof when it is read, but nothing says that the
-- theorem is the one of the statement or that no `sorry` or new axiom is behind it.
-- `#proved T` (../../Proved.lean) prints the axioms `T` rests on and fails unless they are
-- the three of Lean.
--
-- Read before this file: ActivationModel/Spec.lean.
import Proved
import ActivationModel.Claims

example : ActivationModel.NoExitWhileServed :=
  ActivationModel.no_exit_while_served
example : ActivationModel.AKeepIsOnlyLostInTheWindow :=
  ActivationModel.a_keep_is_only_lost_in_the_window
example : ActivationModel.TheWindowIsReal :=
  ActivationModel.the_window_is_real
example : ActivationModel.TheFirstWaitIgnoresKeeps :=
  ActivationModel.the_first_wait_ignores_keeps

#proved ActivationModel.no_exit_while_served
#proved ActivationModel.a_keep_is_only_lost_in_the_window
#proved ActivationModel.the_window_is_real
#proved ActivationModel.the_first_wait_ignores_keeps
