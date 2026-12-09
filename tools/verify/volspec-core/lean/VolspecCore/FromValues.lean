-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `from_values` makes of the values it is given: the type, the source
-- and the sub path as given, the target cleaned, the options through `parse_options`, and the
-- rules of `validate`.
-- Why it is needed: every mount of values (the REST API, a build's VOLUME, the volumes of an
-- image's config) is made here, from strings that are not the user's; no option, `,` or `..` of
-- them may get into the mount.
-- Read before this file: Spec.lean, Clean.lean, ParseOptions.lean, Validate.lean.
import VolspecCore.Clean
import VolspecCore.ParseOptions
import VolspecCore.Validate
open Aeneas Aeneas.Std Result velarx_volspec_core
set_option linter.unusedSimpArgs false
namespace VolspecCore

/-- Pieces of the beginning of a text are the pieces of the longer text. -/
theorem pieces_prefix (a b : List Nat) (items : List Span) (h : ∀ o ∈ items, o.end.val ≤ a.length) :
    Pieces (a ++ b) items = Pieces a items := by
  unfold Pieces
  apply List.map_congr_left
  intro o ho
  exact piece_of_prefix a b _ _ (h o ho)

/-- What `from_values` promises of its answer (see `FromValuesKeepsTheValues` and
`FromValuesBuildsOnlyAllowedMounts`). -/
@[reducible] def FromValuesPost (text : alloc.vec.Vec Std.U8) (kind : Kind) (source : Option Span)
    (target : Span) (options : Slice Span) (subpath : Option Span)
    (r : core.result.Result Spec Fault × alloc.vec.Vec Std.U8) : Prop :=
  ∃ app : List Std.U8, r.2.val = text.val ++ app ∧
    ∀ s, r.1 = core.result.Result.Ok s →
      (s.kind = kind ∧ s.source = source ∧ s.subpath = subpath ∧
        ∃ cs, CutsAt (Piece (Bytes text.val) target.start target.end) cs ∧
          s.target.start.val = text.val.length ∧ s.target.end.val = r.2.val.length ∧
          Bytes app = Joined (CleanComponents cs)) ∧
      (IsCleanPath (Piece (Bytes r.2.val) s.target.start s.target.end) ∧
        AreOptions (Pieces (Bytes text.val) options.val) ∧
        NoInjection (Bytes r.2.val) options.val s ∧
        OverlayRules (Bytes r.2.val) s ∧ MountRules (Bytes r.2.val) s)

theorem from_values_says (text : alloc.vec.Vec Std.U8) (kind : Kind) (source : Option Span)
    (target : Span) (options : Slice Span) (subpath : Option Span)
    (well : WellValues text source target options subpath)
    (room : text.val.length + (target.end.val - target.start.val) + 2 ≤ Std.Usize.max) :
    from_values text kind source target options subpath ⦃ r =>
      FromValuesPost text kind source target options subpath r ⦄ := by
  unfold from_values
  obtain ⟨wsrc, ⟨tord, tin⟩, wopt, wsub⟩ := well
  simp only [blank, Std.bind_ok]
  apply Std.WP.spec_bind (clean_target_says text target tord tin (by omega))
  intro ⟨r, text1⟩ hcp
  have hcp' := hcp
  obtain ⟨app, e, _, iff, errs, oks⟩ := hcp
  dsimp only at e
  cases r with
  | Err f =>
    simp
    exact ⟨app, e, fun s h => (by cases h)⟩
  | Ok val =>
    simp
    dsimp only at iff oks
    obtain ⟨tstart, tend, tcut⟩ := oks val rfl
    have dv : text1.deref.val = text1.val := by simp [alloc.vec.Vec.deref]
    have dl : text1.deref.length = text1.val.length := by simp [alloc.vec.Vec.deref]
    have len1 : text1.val.length = text.val.length + app.length := by rw [e]; simp
    obtain ⟨abs, nonul, cs, cut, ne⟩ := iff.mp ⟨val, rfl⟩
    have jl : app.length = (Joined (CleanComponents cs)).length := by
      rw [← tcut cs cut]; simp [Bytes]
    have jlen : (Joined (CleanComponents cs)).length ≤ target.end.val - target.start.val + 1 := by
      have := cuts_joined_length cut
      rw [piece_length _ _ _ tord (by simp [Bytes]; exact tin)] at this
      have sub := (joined_sublist (clean_components_sublist cs)).length_le
      omega
    have tl1 : text1.deref.length = text.val.length + (Joined (CleanComponents cs)).length := by
      rw [dl, len1, jl]
    have room1 : text1.deref.length < Std.Usize.max := by omega
    have wopt1 : ∀ o ∈ options.val, o.start.val ≤ o.end.val ∧ o.end.val ≤ text1.deref.length := by
      intro o ho; obtain ⟨a, b⟩ := wopt o ho; exact ⟨a, by rw [tl1]; omega⟩
    apply Std.WP.spec_bind (parse_options_says text1.deref options _ wopt1 room1 (by simp)
      (by intro d hd; cases hd) (by intro d hd; cases hd))
    intro ⟨r1, s2⟩ ⟨h1, h2⟩
    dsimp only at h1 h2 ⊢
    obtain ⟨hk, hso, ht, hsb, himg, hdata, ⟨new, hex, hlen, hnew⟩, hup, hwk, him⟩ := h2
    cases r1 with
    | Err f =>
      simp
      exact ⟨app, e, fun s h => (by cases h)⟩
    | Ok u =>
      simp
      have ao := (h1.mp rfl)
      have wsp : WellSpans text1.deref { s2 with subpath := subpath } := by
        refine ⟨fun src hs => ?_, fun sub hs => ?_⟩
        · have e1 : s2.source = source := hso
          have hs' : s2.source = some src := hs
          have : source = some src := by rw [← e1]; exact hs'
          obtain ⟨a, b⟩ := wsrc src this
          exact ⟨a, by rw [tl1]; omega⟩
        · obtain ⟨a, b⟩ := wsub sub hs
          exact ⟨a, by rw [tl1]; omega⟩
      apply Std.WP.spec_bind (validate_says text1.deref { s2 with subpath := subpath } wsp room1)
      intro r2 hr2
      cases r2 with
      | Err f =>
        simp
        exact ⟨app, e, fun s h => (by cases h)⟩
      | Ok u2 =>
        simp
        refine ⟨app, e, fun s hs => ?_⟩
        cases hs
        simp only [dv] at h1 hr2 hup hwk him ao hnew
        have tb : Bytes text1.val = Bytes text.val ++ Bytes app := by rw [e]; simp [Bytes]
        have post1 := clean_of_post hcp' val rfl
        have ao_opts : AreOptions (Pieces (Bytes text.val) options.val) := by
          have := ao.1
          rw [tb, pieces_prefix _ _ _ (fun o ho => by simpa [Bytes] using (wopt o ho).2)] at this
          exact this
        have mr := hr2.mp trivial
        refine ⟨⟨hk, hso, rfl, cs, cut, ?_, ?_, tcut cs cut⟩, ?_, ao_opts, ?_, ao.2, mr⟩
        · have : s2.target = val := ht
          show s2.target.start.val = text.val.length
          rw [this]; exact tstart
        · have : s2.target = val := ht
          show s2.target.end.val = text1.val.length
          rw [this]; exact tend
        · have : s2.target = val := ht
          show IsCleanPath (Piece (Bytes text1.val) s2.target.start s2.target.end)
          rw [this]; exact post1.2.2
        · refine ⟨?_, ?_, ?_, ?_, ?_⟩
          · show s2.data.val = []
            rw [hdata]; simp
          · intro x hx
            have hx' : x ∈ s2.extra.val := hx
            rw [hex] at hx'
            have : x ∈ new := by simpa using hx'
            exact hnew x this
          · intro d hd
            rcases hup d hd with h | ⟨o, ho, v⟩
            · cases h
            · exact ⟨o, ho, v⟩
          · intro d hd
            rcases hwk d hd with h | ⟨o, ho, v⟩
            · cases h
            · exact ⟨o, ho, v⟩
          · intro d hd
            rcases him d hd with h | ⟨o, ho, v⟩
            · cases h
            · exact ⟨o, ho, v⟩



theorem from_values_keeps_the_values : FromValuesKeepsTheValues := by
  intro text kind source target options subpath well room
  apply Std.WP.spec_mono (from_values_says text kind source target options subpath well room)
  intro r ⟨app, e, h⟩
  exact ⟨app, e, fun s hs => (h s hs).1⟩

theorem from_values_builds_only_allowed_mounts : FromValuesBuildsOnlyAllowedMounts := by
  intro text kind source target options subpath well room
  apply Std.WP.spec_mono (from_values_says text kind source target options subpath well room)
  intro r ⟨app, e, h⟩
  exact fun s hs => (h s hs).2

end VolspecCore
