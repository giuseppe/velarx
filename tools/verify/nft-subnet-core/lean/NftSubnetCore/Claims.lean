-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the three claims of Spec.lean: `subnet` answers the rule of
-- Model.lean (`subnet_exprs`, Loops.lean), and that rule accepts the prefix, has the sizes nft
-- requires and cuts a long prefix (Reference.lean).
-- Why it is needed: Theorems.lean ties each claim to its proof here.
-- Read before this file: Loops.lean.
-- Notation: `f x ⦃ r => P r ⦄` is "the Rust `f` returns on `x`, with no panic and no endless loop,
--    and its answer `r` satisfies `P`"; `↑x` (or `x.val`) is the number a machine integer is.
import NftSubnetCore.Loops
open Aeneas Aeneas.Std Result velarx_nft_subnet_core
namespace NftSubnetCore

/-- Proof of `SubnetIsThePrefix`. -/
theorem subnet_is_the_prefix : SubnetIsThePrefix := by
  intro w net addr len ne hs hw ha hlen
  refine WP.spec_mono (subnet_exprs net len hs) (fun s h => ?_)
  rw [h w ne]
  have hnl : (toBytes net.val).length = w := by simpa [toBytes, Slice.length] using hw
  have hal : (toBytes addr).length = w := by simpa [toBytes] using ha
  exact reference_is_the_prefix w (toBytes net.val) (toBytes addr) len.val ne hnl hal
    (by simpa [toBytes, Slice.length] using hlen)

/-- Proof of `SizesAgree`. -/
theorem sizes_agree : SizesAgree := by
  intro w net len ne hs hw hpos
  refine WP.spec_mono (subnet_exprs net len hs) (fun s h => ?_)
  rw [h w ne]
  exact reference_sizes_agree w (toBytes net.val) len.val ne
    (by simpa [toBytes, Slice.length] using hw) hpos

/-- Proof of `TooLongIsTheWholeAddress`. -/
theorem too_long_is_the_whole_address : TooLongIsTheWholeAddress := by
  intro net len whole hs hlong hwhole
  refine WP.spec_mono (subnet_exprs net len hs) (fun s h => ?_)
  refine WP.spec_mono (subnet_exprs net whole hs) (fun s' h' => ?_)
  intro w ne
  rw [h w ne, h' w ne, hwhole]
  have hnl : (toBytes net.val).length = net.length := by simp [toBytes, Slice.length]
  have := reference_too_long w (toBytes net.val) len.val ne (by rw [hnl]; exact hlong)
  rwa [hnl] at this

end NftSubnetCore
