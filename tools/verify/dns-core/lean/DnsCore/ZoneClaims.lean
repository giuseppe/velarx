-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the four readable claims about the answers of the zone
-- (`ZoneKeepsTheNetworkInside`, `ZoneForwardsExactlyTheForeign`, `ZoneAnswersOnlyTheNetwork`, and
-- `ZoneAnswerIsWhatItSays` that they come from), as consequences of `zone_answer_says` (Zone.lean).
--
-- Why it is needed: `ZoneSays` is exact and long; each claim of Spec.lean is a short reading of it.
-- Here there is no function of the crate any more, only what `ZoneSays` says of a zone, a name, a type
-- and a class.
--
-- Read before this file: Spec.lean (`ZoneSays`, `Seen`, `LookedUp`), Zone.lean.
--
-- Notation: `Seen r = none` is "the name is forwarded", `Seen r = some (code, records)` is "the
-- answer has this code and these records"; `rcases h with ⟨a, b⟩ | c` takes `h` apart in its cases.
import DnsCore.Zone

open Aeneas Aeneas.Std Result velarx_dns_core

namespace DnsCore

/-- A name that is not forwarded is an answer. -/
theorem seen_none_is_forward (r : Zoned) : Seen r = none ↔ r = Zoned.Forward := by
  cases r <;> simp [Seen]

/-- A name that is under the domain is the name looked up that `LookedUp` says: its `X`. -/
theorem looked_up_under_the_domain (full domain : List Nat) (under : UnderTheDomain full domain) :
    ∃ asked, LookedUp full domain asked := by
  obtain ⟨x, not_empty, is_full⟩ := under
  exact ⟨x, Or.inl ⟨not_empty, is_full⟩⟩

/-- A name that is not under the domain is the name looked up. -/
theorem looked_up_outside_the_domain (full domain : List Nat) (outside : ¬ UnderTheDomain full domain) :
    LookedUp full domain full :=
  Or.inr ⟨outside, rfl⟩

/-- The names of the network are not forwarded. -/
theorem the_zone_does_not_forward_the_network (zone : List Host) (full domain : List Nat)
    (qtype qclass : Nat) (reverse : List Nat) (r : Zoned)
    (zone_says : ZoneSays zone full domain qtype qclass reverse r) (under : UnderTheDomain full domain) :
    ∃ code rrs, r = Zoned.Records code rrs := by
  cases r with
  | Records code rrs => exact ⟨code, rrs, rfl⟩
  | Forward =>
    exfalso
    obtain ⟨not_in, _, named⟩ := zone_says
    by_cases is_in : qclass = 1
    · have not_reverse : ¬ IsAReverseQuestion full domain qtype qclass reverse :=
        fun ⟨_, _, outside, _⟩ => outside under
      obtain ⟨asked, looked_up⟩ := looked_up_under_the_domain full domain under
      have seen := named is_in not_reverse asked looked_up
      have none_seen : Seen Zoned.Forward = none := rfl
      rw [none_seen] at seen
      split at seen <;> simp at seen
    · have seen := not_in is_in
      have none_seen : Seen Zoned.Forward = none := rfl
      rw [none_seen] at seen
      simp [under] at seen

/-- A name is forwarded exactly when it is not the network's. -/
theorem the_zone_forwards_the_foreign (zone : List Host) (full domain : List Nat)
    (qtype qclass : Nat) (reverse : List Nat) (r : Zoned)
    (zone_says : ZoneSays zone full domain qtype qclass reverse r) :
    (r = Zoned.Forward ↔ ¬ UnderTheDomain full domain ∧
      (qclass ≠ 1 ∨
        (IsAReverseQuestion full domain qtype qclass reverse ∧ ∀ h ∈ zone, reverse ∉ AddressesOf4 h) ∨
        (qclass = 1 ∧ ¬ IsAReverseQuestion full domain qtype qclass reverse ∧
          ∀ h ∈ zone, ¬ HasName full h))) := by
  rw [← seen_none_is_forward]
  obtain ⟨not_in, reverse_question, named⟩ := zone_says
  by_cases is_in : qclass = 1
  · by_cases is_reverse : IsAReverseQuestion full domain qtype qclass reverse
    · have outside : ¬ UnderTheDomain full domain := is_reverse.2.2.1
      rw [(reverse_question is_reverse).1]
      constructor
      · intro all
        exact ⟨outside, Or.inr (Or.inl ⟨is_reverse, all⟩)⟩
      · rintro ⟨_, h | ⟨_, all⟩ | ⟨_, not_reverse, _⟩⟩
        · exact absurd is_in h
        · exact all
        · exact absurd is_reverse not_reverse
    · by_cases under : UnderTheDomain full domain
      · obtain ⟨asked, looked_up⟩ := looked_up_under_the_domain full domain under
        have seen := named is_in is_reverse asked looked_up
        constructor
        · intro none_seen
          rw [seen] at none_seen
          split at none_seen <;> simp at none_seen
        · rintro ⟨outside, _⟩
          exact absurd under outside
      · have := named is_in is_reverse full (looked_up_outside_the_domain full domain under)
        have outside : UnderTheDomain full domain = False := eq_false under
        simp only [outside, ite_false] at this
        rw [this]
        constructor
        · intro none_seen
          have no_host : ¬ ∃ h ∈ zone, HasName full h := by
            intro e
            simp [e] at none_seen
          exact ⟨under, Or.inr (Or.inr ⟨is_in, is_reverse,
            fun h inside named => no_host ⟨h, inside, named⟩⟩)⟩
        · rintro ⟨_, h | ⟨reverse_q, _⟩ | ⟨_, _, no_host⟩⟩
          · exact absurd is_in h
          · exact absurd reverse_q is_reverse
          · have : ¬ ∃ h ∈ zone, HasName full h := fun ⟨h, inside, named⟩ => no_host h inside named
            simp [this]
  · have not_reverse : ¬ IsAReverseQuestion full domain qtype qclass reverse :=
      fun ⟨is_in', _⟩ => absurd is_in' is_in
    rw [not_in is_in]
    by_cases under : UnderTheDomain full domain
    · simp [under]
    · simp [under, is_in]

open Classical in
/-- A record that `RecordsByName` holds is an address of a host that has the name, of the type that
holds it. -/
theorem a_record_of_the_zone_is_an_address (zone : List Host) (asked : List Nat) (qtype : Nat)
    (ty : Nat) (data : List Nat) (inside : (ty, data) ∈ RecordsByName zone asked qtype) :
    (ty = 1 ∧ ∃ h ∈ zone, HasName asked h ∧ data ∈ AddressesOf4 h) ∨
    (ty = 28 ∧ ∃ h ∈ zone, HasName asked h ∧ data ∈ AddressesOf6 h) := by
  simp only [RecordsByName, List.mem_flatMap, List.mem_filter, decide_eq_true_eq,
    List.mem_append] at inside
  obtain ⟨h, ⟨in_zone, named⟩, in_host⟩ := inside
  rcases in_host with ipv4 | ipv6
  · split at ipv4
    · simp only [List.mem_map, Prod.mk.injEq] at ipv4
      obtain ⟨d, member, rfl, rfl⟩ := ipv4
      exact Or.inl ⟨rfl, h, in_zone, named, member⟩
    · simp at ipv4
  · split at ipv6
    · simp only [List.mem_map, Prod.mk.injEq] at ipv6
      obtain ⟨d, member, rfl, rfl⟩ := ipv6
      exact Or.inr ⟨rfl, h, in_zone, named, member⟩
    · simp at ipv6

/-- A reply with no record has none. -/
theorem no_record_when_none (rrs : List Rr) (rr : Rr) (inside : rr ∈ rrs) (empty : Recs rrs = []) :
    False := by
  have : (rr.ty.val, Bytes rr.data.val) ∈ Recs rrs := List.mem_map.mpr ⟨rr, inside, rfl⟩
  rw [empty] at this
  simp at this

/-- Every record of an answer of the zone is the network's. -/
theorem the_zone_answers_only_the_network (zone : List Host) (full domain : List Nat)
    (qtype qclass : Nat) (reverse : List Nat) (r : Zoned)
    (zone_says : ZoneSays zone full domain qtype qclass reverse r) (code : Std.U16)
    (rrs : alloc.vec.Vec Rr) (is_records : r = Zoned.Records code rrs) (rr : Rr)
    (inside : rr ∈ rrs.val) :
    (rr.ty.val = 1 ∧ ∃ h ∈ zone, ∃ asked, LookedUp full domain asked ∧
      HasName asked h ∧ Bytes rr.data.val ∈ AddressesOf4 h) ∨
    (rr.ty.val = 28 ∧ ∃ h ∈ zone, ∃ asked, LookedUp full domain asked ∧
      HasName asked h ∧ Bytes rr.data.val ∈ AddressesOf6 h) ∨
    (IsAReverseQuestion full domain qtype qclass reverse ∧ ∃ h ∈ zone,
      reverse ∈ AddressesOf4 h ∧ IsAPtrOf (NamesOf h) rr) := by
  subst is_records
  obtain ⟨not_in, reverse_question, named⟩ := zone_says
  -- (the records the zone holds: a record of the list `RecordsByName` is a host's)
  have of_the_zone : ∀ asked, LookedUp full domain asked →
      Recs rrs.val = RecordsByName zone asked qtype →
      (rr.ty.val = 1 ∧ ∃ h ∈ zone, ∃ asked, LookedUp full domain asked ∧
        HasName asked h ∧ Bytes rr.data.val ∈ AddressesOf4 h) ∨
      (rr.ty.val = 28 ∧ ∃ h ∈ zone, ∃ asked, LookedUp full domain asked ∧
        HasName asked h ∧ Bytes rr.data.val ∈ AddressesOf6 h) ∨
      (IsAReverseQuestion full domain qtype qclass reverse ∧ ∃ h ∈ zone,
        reverse ∈ AddressesOf4 h ∧ IsAPtrOf (NamesOf h) rr) := by
    intro asked looked_up recs
    have member : (rr.ty.val, Bytes rr.data.val) ∈ RecordsByName zone asked qtype := by
      rw [← recs]
      exact List.mem_map.mpr ⟨rr, inside, rfl⟩
    rcases a_record_of_the_zone_is_an_address _ _ _ _ _ member with
      ⟨ty, h, in_zone, has_name, address⟩ | ⟨ty, h, in_zone, has_name, address⟩
    · exact Or.inl ⟨ty, h, in_zone, asked, looked_up, has_name, address⟩
    · exact Or.inr (Or.inl ⟨ty, h, in_zone, asked, looked_up, has_name, address⟩)
  by_cases is_in : qclass = 1
  · by_cases is_reverse : IsAReverseQuestion full domain qtype qclass reverse
    · obtain ⟨_, good⟩ := reverse_question is_reverse
      obtain ⟨_, h, in_zone, has_ip, all_ptr⟩ := good code rrs rfl
      exact Or.inr (Or.inr ⟨is_reverse, h, in_zone, has_ip, all_ptr rr inside⟩)
    · by_cases under : UnderTheDomain full domain
      · obtain ⟨asked, looked_up⟩ := looked_up_under_the_domain full domain under
        have seen := named is_in is_reverse asked looked_up
        by_cases hosts : ∃ h ∈ zone, HasName asked h
        · simp only [Seen, hosts, ite_true, Option.some.injEq, Prod.mk.injEq] at seen
          exact of_the_zone asked looked_up seen.2
        · simp only [Seen, hosts, ite_false, under, ite_true, Option.some.injEq, Prod.mk.injEq] at seen
          exact (no_record_when_none _ rr inside seen.2).elim
      · have looked_up := looked_up_outside_the_domain full domain under
        have seen := named is_in is_reverse full looked_up
        by_cases hosts : ∃ h ∈ zone, HasName full h
        · simp only [Seen, hosts, ite_true, Option.some.injEq, Prod.mk.injEq] at seen
          exact of_the_zone full looked_up seen.2
        · simp only [Seen, hosts, ite_false, under] at seen
          simp at seen
  · have seen := not_in is_in
    by_cases under : UnderTheDomain full domain
    · simp only [Seen, under, ite_true, Option.some.injEq, Prod.mk.injEq] at seen
      exact (no_record_when_none _ rr inside seen.2).elim
    · simp only [Seen, under, ite_false] at seen
      simp at seen

end DnsCore
