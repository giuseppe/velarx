-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the list of what is proved of crates/nft-subnet-core.  The statements are
-- in NftSubnetCore/Spec.lean, the proofs in NftSubnetCore/Claims.lean.
-- ../../run ends on this file: it fails unless every line `#proved T` below prints "proved: T".
--
-- Why it is needed: Lean checks a proof when it is read, but nothing says that the theorem is the
-- one of the statement or that no `sorry` or new axiom is behind it.  `#proved T`
-- (../../Proved.lean) prints the axioms `T` rests on and fails unless they are the three of Lean
-- and the library functions the crate has no model of (the run prints none for this crate).
--
-- Read before this file: NftSubnetCore/Spec.lean.
import Proved
import NftSubnetCore.Claims

example : NftSubnetCore.SubnetIsThePrefix := NftSubnetCore.subnet_is_the_prefix
example : NftSubnetCore.SizesAgree := NftSubnetCore.sizes_agree
example : NftSubnetCore.TooLongIsTheWholeAddress := NftSubnetCore.too_long_is_the_whole_address

#proved NftSubnetCore.subnet_is_the_prefix
#proved NftSubnetCore.sizes_agree
#proved NftSubnetCore.too_long_is_the_whole_address
