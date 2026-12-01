-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof of each claim of Spec.lean, from the facts of the files before it:
-- the statement of each is its name in Spec.lean, and its proof says which fact it is (the facts
-- are proved for the functions one by one; a claim joins them, and for the IPAM a function after
-- the other).
--
-- Why it is needed: Spec.lean has the statements and no proof; Theorems.lean ties each claim to the
-- theorem here that proves it.
--
-- Read before this file: NetAddrCore/Spec.lean, and the facts it uses in Blocks.lean, Picks.lean
-- and Pools.lean.
--
-- Notation: `WP.spec_mono` weakens what a call is known to return; `intro` takes the "for every x"
-- of a claim as a given; `⟨a, b⟩` is a proof of "a and b".
import NetAddrCore.Pools

open Aeneas Aeneas.Std Result velarx_net_addr_core

namespace NetAddrCore

/-- Claim `TheBlockOfASubnet`. -/
theorem the_block_of_a_subnet : TheBlockOfASubnet := by
  intro bits net «prefix» hb
  exact ⟨first_is bits net «prefix» hb, last_is bits net «prefix» hb⟩

/-- Claim `InBlockIsTheBlock`. -/
theorem in_block_is_the_block : InBlockIsTheBlock := by
  intro bits net «prefix» ip hb
  exact in_block_is bits net «prefix» ip hb

/-- Claim `OverlapIsSharing`. -/
theorem overlap_is_sharing : OverlapIsSharing := by
  intro bits a a_prefix b b_prefix hb
  exact overlaps_is bits a a_prefix b b_prefix hb

/-- Claim `HostsAreStrictlyInsideTheBlock`. -/
theorem hosts_are_strictly_inside_the_block : HostsAreStrictlyInsideTheBlock :=
  ⟨fun net «prefix» ip => is_host_v4_is net «prefix» ip,
   fun net «prefix» ip => is_host_v6_is net «prefix» ip⟩

/-- Claim `TheSpanIsTheHosts`. -/
theorem the_span_is_the_hosts : TheSpanIsTheHosts :=
  ⟨fun net «prefix» lo hi => span_v4_is net «prefix» lo hi,
   fun net «prefix» => span_v6_is net «prefix»⟩

/-- Claim `ThePickIsFree`. -/
theorem the_pick_is_free : ThePickIsFree := by
  intro first last after used excluded small
  refine WP.spec_mono (pick_is first last after used excluded small) ?_
  intro r ⟨some_c, _⟩ c is_c
  obtain ⟨above, below, free, _⟩ := some_c c is_c
  exact ⟨above, below, free⟩

/-- Claim `ThePickFindsOneWheneverThereIsOne`. -/
theorem the_pick_finds_one_whenever_there_is_one : ThePickFindsOneWheneverThereIsOne := by
  intro first last after used excluded small
  refine WP.spec_mono (pick_is first last after used excluded small) ?_
  intro r ⟨_, none_means⟩
  exact none_means

/-- Claim `ThePickTurnsRound`. -/
theorem the_pick_turns_round : ThePickTurnsRound := by
  intro first last after used excluded small
  refine WP.spec_mono (pick_is first last after used excluded small) ?_
  intro r ⟨some_c, _⟩ c is_c
  obtain ⟨_, _, _, round⟩ := some_c c is_c
  exact round

/-- What a span says of the addresses it holds (`same`) bounds how far apart its ends are when the
addresses it may hold are (`bounded`), so that `pick` may be asked about it. -/
theorem span_is_small (s : Std.U128 × Std.U128) (hosts : Nat → Prop)
    (same : ∀ x, (s.1.val ≤ x ∧ x ≤ s.2.val) ↔ hosts x)
    (bounded : ∀ x y, hosts x → hosts y → y - x < 2 ^ 64) :
    s.2.val - s.1.val < 2 ^ 64 := by
  by_cases empty : s.1.val ≤ s.2.val
  · exact bounded s.1.val s.2.val ((same _).1 ⟨le_refl _, empty⟩) ((same _).1 ⟨empty, le_refl _⟩)
  · have : s.2.val - s.1.val = 0 := by omega
    omega

/-- Claim `TheIpamGivesAHost`. -/
theorem the_ipam_gives_a_host : TheIpamGivesAHost := by
  constructor
  · intro net «prefix» lo hi after used excluded
    refine WP.spec_mono (span_v4_is net «prefix» lo hi) ?_
    intro s span
    have small : s.2.val - s.1.val < 2 ^ 64 := by
      refine span_is_small s (fun x => IsHost4 net.val «prefix».val x ∧ lo.val ≤ x ∧ x ≤ hi.val)
        span ?_
      rintro x y ⟨⟨x1, x2⟩, _⟩ ⟨⟨y1, y2⟩, _⟩
      have : 2 ^ (32 - «prefix».val) ≤ 2 ^ 32 := Nat.pow_le_pow_right (by omega) (by omega)
      rw [last_eq] at x2 y2
      have : 2 ^ 32 < 2 ^ 64 := by norm_num
      omega
    refine WP.spec_mono (pick_is s.1 s.2 after used excluded small) ?_
    intro r ⟨some_c, none_means⟩
    refine ⟨fun c is_c => ?_, fun is_none x host above below => ?_⟩
    · obtain ⟨above, below, free, _⟩ := some_c c is_c
      exact ⟨((span c.val).1 ⟨above, below⟩).1, ((span c.val).1 ⟨above, below⟩).2.1,
        ((span c.val).1 ⟨above, below⟩).2.2, free⟩
    · obtain ⟨a, b⟩ := (span x).2 ⟨host, above, below⟩
      exact none_means is_none x a b
  · intro net «prefix» after used excluded
    refine WP.spec_mono (span_v6_is net «prefix») ?_
    intro s span
    have small : s.2.val - s.1.val < 2 ^ 64 := by
      refine span_is_small s
        (fun x => IsHost6 net.val «prefix».val x ∧ x ≤ First 128 net.val «prefix».val + 2 ^ 20)
        span ?_
      rintro x y ⟨⟨x1, x2⟩, x3⟩ ⟨⟨y1, y2⟩, y3⟩
      have : 2 ^ 20 < 2 ^ 64 := by norm_num
      omega
    refine WP.spec_mono (pick_is s.1 s.2 after used excluded small) ?_
    intro r ⟨some_c, none_means⟩
    refine ⟨fun c is_c => ?_, fun is_none x host cap => ?_⟩
    · obtain ⟨above, below, free, _⟩ := some_c c is_c
      exact ⟨((span c.val).1 ⟨above, below⟩).1, free⟩
    · obtain ⟨a, b⟩ := (span x).2 ⟨host, cap⟩
      exact none_means is_none x a b

/-- Claim `ThePoolGivesTheFirstFreeSubnet`. -/
theorem the_pool_gives_the_first_free_subnet : ThePoolGivesTheFirstFreeSubnet := by
  intro base base_prefix size used ipv4
  exact pick_subnet_is base base_prefix size used ipv4

end NetAddrCore
