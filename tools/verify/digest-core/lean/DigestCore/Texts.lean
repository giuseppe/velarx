-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the four readers of a whole text, `parse`, `parse_fsverity`, `parse_toc_fsverity`
-- and `parse_key`, are `parse_named` with the names of their grammar (`parse_named_says` of Readers.lean),
-- and `parse_key` picks between the first two by the first bytes of the text.
-- Why it is needed: Spec.lean says the same of each reader; here each is tied to the one proof.
-- Read before this file: Spec.lean and Readers.lean.
-- Notation: as in Pieces.lean.
import DigestCore.Readers
open Aeneas Aeneas.Std Result velarx_digest_core
namespace DigestCore

/-- One list of bytes begins the other exactly when its numbers begin theirs. -/
theorem bytes_prefix_iff (a b : List Std.U8) : Bytes a <+: Bytes b ↔ a <+: b := by
  constructor
  · intro h
    have := List.prefix_iff_eq_take.1 h
    have len : (Bytes a).length = a.length := by simp [Bytes]
    rw [len, ← bytes_take, bytes_inj] at this
    exact List.prefix_iff_eq_take.2 this
  · intro h
    exact h.map (·.val)

/-- No name of the grammar holds a `:`. -/
theorem names_have_no_colon :
    (∀ a, 58 ∉ AlgName a) ∧ (∀ a, 58 ∉ FsverityName a) ∧ (∀ a, 58 ∉ TocName a) := by
  refine ⟨?_, ?_, ?_⟩ <;> intro a <;> cases a <;> decide

/-- `parse` is `parse_named` with the name of the algorithm alone. -/
theorem parse_says (text : Slice Std.U8) (out : Array Std.U8 64#usize) :
    parse text out ⦃ q =>
      (∀ k a, q.1 = core.result.Result.Ok ⟨k, a⟩ ↔
        (k = Kind.Content ∧ Spells AlgName a (Bytes text.val))) ∧
      (∀ e, q.1 = core.result.Result.Err e ↔
        NamedRefusal AlgName velarx_digest_core.Error.UnknownAlgorithm (Bytes text.val) e) ∧
      (∀ k a ds, q.1 = core.result.Result.Ok ⟨k, a⟩ → Bytes text.val = AlgName a ++ 58 :: ds →
        DecodedBytes a ds (Bytes out.val) (Bytes q.2.val)) ⦄ := by
  unfold parse
  exact parse_named_says text NOTHING NOTHING Kind.Content out AlgName
    velarx_digest_core.Error.UnknownAlgorithm
    (fun a => by simp [nothing_is_empty, Bytes]) names_have_no_colon.1 (fun c => rfl)

/-- `parse_fsverity` is `parse_named` with `fsverity-`, the name and `-12`. -/
theorem parse_fsverity_says (text : Slice Std.U8) (out : Array Std.U8 64#usize) :
    parse_fsverity text out ⦃ q =>
      (∀ k a, q.1 = core.result.Result.Ok ⟨k, a⟩ ↔
        (k = Kind.FsVerity ∧ Spells FsverityName a (Bytes text.val))) ∧
      (∀ e, q.1 = core.result.Result.Err e ↔
        NamedRefusal FsverityName velarx_digest_core.Error.UnknownKind (Bytes text.val) e) ∧
      (∀ k a ds, q.1 = core.result.Result.Ok ⟨k, a⟩ → Bytes text.val = FsverityName a ++ 58 :: ds →
        DecodedBytes a ds (Bytes out.val) (Bytes q.2.val)) ⦄ := by
  unfold parse_fsverity
  exact parse_named_says text FSVERITY BLOCK_12 Kind.FsVerity out FsverityName
    velarx_digest_core.Error.UnknownKind
    (fun a => by rw [fsverity_is_fsverity, block_12_is_minus_12]; rfl) names_have_no_colon.2.1
    (fun c => rfl)

/-- `parse_toc_fsverity` is `parse_named` with the name and `-12`. -/
theorem parse_toc_fsverity_says (text : Slice Std.U8) (out : Array Std.U8 64#usize) :
    parse_toc_fsverity text out ⦃ q =>
      (∀ k a, q.1 = core.result.Result.Ok ⟨k, a⟩ ↔
        (k = Kind.FsVerity ∧ Spells TocName a (Bytes text.val))) ∧
      (∀ e, q.1 = core.result.Result.Err e ↔
        NamedRefusal TocName velarx_digest_core.Error.UnknownKind (Bytes text.val) e) ∧
      (∀ k a ds, q.1 = core.result.Result.Ok ⟨k, a⟩ → Bytes text.val = TocName a ++ 58 :: ds →
        DecodedBytes a ds (Bytes out.val) (Bytes q.2.val)) ⦄ := by
  unfold parse_toc_fsverity
  exact parse_named_says text NOTHING BLOCK_12 Kind.FsVerity out TocName
    velarx_digest_core.Error.UnknownKind
    (fun a => by rw [nothing_is_empty, block_12_is_minus_12]; simp [Bytes, TocName]) names_have_no_colon.2.2
    (fun c => rfl)

/-- A text written as the name of an algorithm and a `:` does not begin with `fsverity-`. -/
theorem alg_text_is_no_key (a : Alg) (rest : List Nat) :
    ¬ IsFsverityKey (AlgName a ++ rest) := by
  unfold IsFsverityKey
  rintro ⟨u, hu⟩
  cases a <;> simp [AlgName, Ascii] at hu

/-- A text written as `fsverity-`, a name and `-12` and a `:` begins with `fsverity-`. -/
theorem fsverity_text_is_a_key (a : Alg) (ds : List Nat) :
    IsFsverityKey (FsverityName a ++ 58 :: ds) :=
  ⟨AlgName a ++ Ascii "-12" ++ 58 :: ds, by simp [FsverityName]⟩

/-- `parse_key` is `parse_fsverity` for a text that begins with `fsverity-` and `parse` for any other. -/
theorem parse_key_says (text : Slice Std.U8) (out : Array Std.U8 64#usize) :
    parse_key text out ⦃ q =>
      (∀ k a, q.1 = core.result.Result.Ok ⟨k, a⟩ ↔
        ((k = Kind.Content ∧ Spells AlgName a (Bytes text.val)) ∨
         (k = Kind.FsVerity ∧ Spells FsverityName a (Bytes text.val)))) ∧
      (∀ e, q.1 = core.result.Result.Err e ↔
        ((IsFsverityKey (Bytes text.val) →
          NamedRefusal FsverityName velarx_digest_core.Error.UnknownKind (Bytes text.val) e) ∧
         (¬ IsFsverityKey (Bytes text.val) →
          NamedRefusal AlgName velarx_digest_core.Error.UnknownAlgorithm (Bytes text.val) e))) ∧
      (∀ k a ds, q.1 = core.result.Result.Ok ⟨k, a⟩ →
        (Bytes text.val = AlgName a ++ 58 :: ds ∨ Bytes text.val = FsverityName a ++ 58 :: ds) →
        DecodedBytes a ds (Bytes out.val) (Bytes q.2.val)) ⦄ := by
  unfold parse_key
  step as ⟨ b, hb ⟩
  have is_key : b = true ↔ IsFsverityKey (Bytes text.val) := by
    rw [hb]
    unfold IsFsverityKey
    rw [← fsverity_is_fsverity, bytes_prefix_iff, List.drop_zero, Nat.zero_add]
    constructor
    · exact fun h => h.2
    · intro prefix_
      exact ⟨prefix_.length_le, prefix_⟩
  split
  · rename_i key
    have is_key' : IsFsverityKey (Bytes text.val) := is_key.1 key
    refine WP.spec_mono (parse_fsverity_says text out) ?_
    rintro q ⟨accepts, refuses, decodes⟩
    refine ⟨fun k a => ?_, fun e => ?_, fun k a ds h spelled => ?_⟩
    · rw [accepts]
      constructor
      · exact Or.inr
      · rintro (⟨_, ds, _, spelled⟩ | right)
        · exact absurd (spelled ▸ alg_text_is_no_key a (58 :: ds)) (not_not.2 is_key')
        · exact right
    · rw [refuses]
      exact ⟨fun h => ⟨fun _ => h, fun not_key => absurd is_key' not_key⟩, fun h => h.1 is_key'⟩
    · rcases spelled with spelled | spelled
      · exact absurd (spelled ▸ alg_text_is_no_key a (58 :: ds)) (not_not.2 is_key')
      · exact decodes k a ds h spelled
  · rename_i not_key
    have no_key : ¬ IsFsverityKey (Bytes text.val) := fun h => not_key (is_key.2 h)
    refine WP.spec_mono (parse_says text out) ?_
    rintro q ⟨accepts, refuses, decodes⟩
    refine ⟨fun k a => ?_, fun e => ?_, fun k a ds h spelled => ?_⟩
    · rw [accepts]
      constructor
      · exact Or.inl
      · rintro (left | ⟨_, ds, _, spelled⟩)
        · exact left
        · exact absurd (spelled ▸ fsverity_text_is_a_key a ds) no_key
    · rw [refuses]
      exact ⟨fun h => ⟨fun is_key => absurd is_key no_key, fun _ => h⟩, fun h => h.2 no_key⟩
    · rcases spelled with spelled | spelled
      · exact decodes k a ds h spelled
      · exact absurd (spelled ▸ fsverity_text_is_a_key a ds) no_key

end DigestCore
