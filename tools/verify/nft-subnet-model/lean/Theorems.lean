-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the list of what is proved of the model of the nft
-- match of a subnet.  The statements are in NftSubnetModel/Spec.lean, the proofs in
-- NftSubnetModel/Claims.lean.
-- ../../run ends on this file: it fails unless every line `#proved T` below
-- prints "proved: T".
--
-- Why it is needed: `#proved T` (../../Proved.lean) prints the axioms `T`
-- rests on and fails unless they are the three of Lean.
--
-- Read before this file: NftSubnetModel/Spec.lean.
import Proved
import NftSubnetModel.Claims

example : NftSubnetModel.SubnetIsThePrefix :=
  NftSubnetModel.subnet_is_the_prefix
example : NftSubnetModel.SizesAgree :=
  NftSubnetModel.sizes_agree
example : NftSubnetModel.TooLongIsTheWholeAddress :=
  NftSubnetModel.too_long_is_the_whole_address

#proved NftSubnetModel.subnet_is_the_prefix
#proved NftSubnetModel.sizes_agree
#proved NftSubnetModel.too_long_is_the_whole_address
