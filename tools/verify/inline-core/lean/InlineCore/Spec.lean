-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of crates/inline-core, the inline threshold: which regular
-- files the EROFS image of a layer holds itself, in words and in statements, with no proof.  This
-- file is what a reviewer reads; Lean checks the rest (the proof is in Claims.lean).
--
-- Why it is needed: the threshold decides, for every file of every layer, whether its bytes are in
-- the image or in the object store.  The writer of the image, the lazy pull, the composefs driver
-- and the store check all ask `holds_inline`; a disagreement, or a threshold that wrapped, gives
-- an image that does not match what the store believes.  The test of the crate looks at a few
-- sizes; the claim below is for EVERY threshold and EVERY size.
--
-- Read before this file: `holds_inline` of crates/inline-core/src/lib.rs.
--
-- Index.
--
--   Claimed (for every threshold and size; the function returns, and):
--     TheInlineThreshold    `holds_inline`: exactly the files with content when the threshold is
--                           -1, those of at most the threshold bytes when it is above 0, and none
--                           when it is 0 or below -1
--
--   Trusted (not checked here): Charon and Aeneas (the versions in ../../pins) and the models
--   Aeneas has of the library; Lean itself.
--
--   Not claimed:
--   - that the other crates call it for every file they place (the writer of the image,
--     crates/fuse/src/layer_erofs.rs, the lazy pull and the store check do; tools/verify/
--     inline-model says what the layer does with the answer, and is not linked to this code);
--   - that the size the callers give is the size of the file.
--
-- Notation (the logic symbols and `f x ⦃ r => P r ⦄` are in tools/verify/README.md), here the rest:
--   `x.val` is the number a machine integer holds.
import Proved
import Extracted.Funs
open Aeneas Aeneas.Std Result velarx_inline_core
namespace InlineCore

/-- **The inline threshold.**  `holds_inline threshold size` returns, and answers yes exactly when
the file has content (`0 < size`) and either the threshold is -1 (every file) or it is above 0 and
the size is at most the threshold.  So a file of 0 bytes is never held, a threshold of 0 or below
-1 holds nothing, and the limit itself is held (`size = threshold`).

NOT said: anything of the callers (see the index). -/
def TheInlineThreshold : Prop :=
  ∀ (threshold : Std.I64) (size : Std.U64),
    holds_inline threshold size ⦃ r =>
      (r = true ↔ 0 < size.val ∧
        (threshold.val = -1 ∨ (0 < threshold.val ∧ (size.val : Int) ≤ threshold.val))) ⦄

end InlineCore
