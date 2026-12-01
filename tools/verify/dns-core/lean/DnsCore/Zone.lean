-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what the functions of `zone_answer` that look into the zone do: `by_name`
-- gives the records of the hosts that have a name, `first_with` finds the first host that has an
-- address, `ptr_records` gives the names of a host as records.
--
-- Why it is needed: these are the places where the answer of the name server is taken from the zone:
-- each record that goes to a container is made here, from a host of the network.
--
-- Read before this file: Spec.lean (`RecordsByName`, `FitsInAWord`), ZoneBytes.lean, and the
-- functions in lib.rs.
--
-- Notation: `l.take k` is the first `k` elements; `l.filter p` those that satisfy `p`;
-- `l.flatMap f` the lists `f` of each, one after the other; `l ++ [h]` is `l` and then `h`;
-- `zone[k]` is the host `k` (counted from 0).
import DnsCore.ZoneBytes
import DnsCore.EncodeName

open Aeneas Aeneas.Std Result velarx_dns_core

namespace DnsCore

/-- The records a host gives (type, data) for the type asked: what `RecordsByName` collects. -/
noncomputable def GivenBy (qtype : Nat) (h : Host) : List (Nat × List Nat) :=
  (if qtype = 1 ∨ qtype = 255 then (AddressesOf4 h).map fun d => (1, d) else []) ++
  (if qtype = 28 ∨ qtype = 255 then (AddressesOf6 h).map fun d => (28, d) else [])

open Classical in
/-- One more host at the end of the zone adds its records after the others, if it has the name. -/
theorem records_by_name_snoc (zone : List Host) (h : Host) (x : List Nat) (qtype : Nat) :
    RecordsByName (zone ++ [h]) x qtype =
      RecordsByName zone x qtype ++ (if HasName x h then GivenBy qtype h else []) := by
  simp only [RecordsByName, GivenBy, List.filter_append, List.flatMap_append, List.filter_cons,
    List.filter_nil]
  by_cases has : HasName x h <;> simp [has]

/-- A host gives no more records than it holds addresses. -/
theorem a_host_gives_at_most_its_weight (qtype : Nat) (h : Host) :
    (GivenBy qtype h).length ≤ Weight h := by
  simp only [GivenBy, Weight, AddressesOf4, AddressesOf6, List.length_append]
  split <;> split <;> simp; omega

open Classical in
/-- An answer has at most as many records as the weight of the hosts it comes from. -/
theorem records_by_name_are_few (zone : List Host) (x : List Nat) (qtype : Nat) :
    (RecordsByName zone x qtype).length ≤ (zone.map Weight).sum := by
  induction zone using List.reverseRecOn with
  | nil => simp [RecordsByName]
  | append_singleton zone h ih =>
    rw [records_by_name_snoc]
    simp only [List.length_append, List.map_append, List.sum_append, List.map_cons, List.map_nil,
      List.sum_cons, List.sum_nil, Nat.add_zero]
    have := a_host_gives_at_most_its_weight qtype h
    split <;> simp <;> omega

/-- The records (type, data) of the addresses of a list, all of the type `ty`. -/
def AsRecords (ty : Nat) (list : List (alloc.vec.Vec Std.U8)) : List (Nat × List Nat) :=
  (NamesIn list).map fun d => (ty, d)

/-- `add_addresses` adds, after the records it is given, a record of the type `ty` for each address
of the list, in order, when it is `wanted`, and nothing when not. -/
theorem add_addresses_adds (rrs : alloc.vec.Vec Rr) (list : Slice (alloc.vec.Vec Std.U8))
    (ty : Std.U16) (wanted : Bool) (room : rrs.length + list.length < Std.Usize.max) :
    add_addresses rrs list ty wanted ⦃ r =>
      Recs r.val = Recs rrs.val ++ (if wanted = true then AsRecords ty.val list.val else []) ⦄ := by
  unfold add_addresses add_addresses_loop
  apply loop.spec_decr_nat (fun q => if wanted = true then list.length - q.2.val else 0)
    (fun q => q.2.val ≤ list.length ∧ q.1.length = rrs.length + (if wanted = true then q.2.val else 0) ∧
      Recs q.1.val = Recs rrs.val ++
        (if wanted = true then AsRecords ty.val (list.val.take q.2.val) else []))
  · rintro ⟨out, i⟩ ⟨i_le, out_length, out_is⟩
    simp only at i_le out_length out_is ⊢
    unfold add_addresses_loop.body
    split
    · rename_i is_wanted
      subst is_wanted
      simp only [ite_true] at out_length out_is ⊢
      split
      · rename_i below
        step as ⟨ v, v_post ⟩
        step with take_copies_the_first_bytes v.deref v.len as ⟨ copy, copy_post ⟩
        have v_len : v.len.val = v.val.length := alloc.vec.Vec.len_val v
        have copy_is : Bytes copy.val = Bytes v.val := by
          rw [copy_post, deref_has_the_bytes, v_len, List.take_of_length_le (by simp)]
        have not_full : out.length < Std.Usize.max := by omega
        step with alloc.vec.Vec.push_spec out { ty := ty, data := copy } not_full
          as ⟨ out1, out1_post ⟩
        step as ⟨ i1, i1_post ⟩
        have v_is : list.val[i.val]'(by scalar_tac) = v := v_post.symm
        have taken : list.val.take (i.val + 1) = list.val.take i.val ++ [v] := by
          rw [List.take_add_one, List.getElem?_eq_getElem (by scalar_tac)]
          simp [v_is]
        refine ⟨by scalar_tac, ?_, ?_, by scalar_tac⟩
        · have l1 : out1.val.length = out.val.length + 1 := by simp [out1_post]
          have e1 : out1.length = out1.val.length := rfl
          have e0 : out.length = out.val.length := rfl
          omega
        · rw [i1_post, taken, out1_post]
          simp [Recs, AsRecords, NamesIn, copy_is] at out_is ⊢
          rw [out_is]
          simp [Bytes]
      · rename_i past_the_end
        simp only [WP.spec_ok]
        have : i.val = list.length := by scalar_tac
        rw [this, List.take_length] at out_is
        exact out_is
    · rename_i not_wanted
      simp only [Bool.not_eq_true] at not_wanted
      subst not_wanted
      simp only [WP.spec_ok]
      simpa using out_is
  · refine ⟨by simp, ?_, ?_⟩ <;> split <;> simp [AsRecords, NamesIn]

/-- The numbers of the first elements of a list add up to no more than the numbers of all of it. -/
theorem sum_of_a_prefix (l : List Nat) (n : Nat) : (l.take n).sum ≤ l.sum := by
  have := List.take_append_drop n l
  have h : (l.take n ++ l.drop n).sum = l.sum := by rw [this]
  rw [List.sum_append] at h
  omega

/-- In plain words: the host at the place `k` of the first `k + 1` hosts is the last. -/
theorem the_host_taken_last (zone : List Host) (k : Nat) (h : Host) (is_h : zone[k]? = some h) :
    zone.take (k + 1) = zone.take k ++ [h] := by
  rw [List.take_add_one, is_h]
  rfl

/-- `has_name` says whether the host has the name asked: the name is not empty and is one of the
host's names. -/
theorem has_name_says_it (h : Host) (asked : Slice Std.U8) :
    has_name h asked ⦃ has => (has = true ↔ HasName (Bytes asked.val) h) ⦄ := by
  unfold has_name
  step as ⟨ b, b_post ⟩
  have empty : asked.length = 0 ↔ Bytes asked.val = [] := by
    simp [Bytes, Slice.length]
  split
  · rename_i is_empty
    simp only [WP.spec_ok, Bool.false_eq_true, false_iff, HasName]
    intro ⟨not_empty, _⟩
    apply not_empty
    rw [← empty]
    simpa [b_post] using is_empty
  · rename_i not_empty
    step with holds_finds_the_name h.names.deref asked as ⟨ found, found_post ⟩
    have same_names : (alloc.vec.Vec.deref h.names).val = h.names.val := deref_has_the_bytes _
    rw [same_names] at found_post
    have : ¬ Bytes asked.val = [] := fun e => not_empty (by simpa [b_post] using empty.mpr e)
    simp only [HasName, NamesOf, NamesIn] at found_post ⊢
    rw [found_post]
    simp [this]

/-- The A records a host gives are asked for when it has the name and the type is A or ANY. -/
theorem a_records_are_asked_for (qtype : Std.U16) (has : Bool) :
    (if has = true then if qtype = TYPE_A then (ok true : Result Bool) else ok (decide (qtype = TYPE_ANY))
      else ok false) = ok (decide (has = true ∧ (qtype.val = 1 ∨ qtype.val = 255))) := by
  have a : TYPE_A.val = 1 := by simp [global_simps]
  have any : TYPE_ANY.val = 255 := by simp [global_simps]
  have is_a : qtype = TYPE_A ↔ qtype.val = 1 := by
    rw [UScalar.eq_equiv, a]
  have is_any : qtype = TYPE_ANY ↔ qtype.val = 255 := by
    rw [UScalar.eq_equiv, any]
  cases has <;> simp [is_a, is_any]; by_cases h : qtype.val = 1 <;> simp [h]

/-- The AAAA records a host gives are asked for when it has the name and the type is AAAA or ANY. -/
theorem aaaa_records_are_asked_for (qtype : Std.U16) (has : Bool) :
    (if has = true then if qtype = TYPE_AAAA then (ok true : Result Bool) else ok (decide (qtype = TYPE_ANY))
      else ok false) = ok (decide (has = true ∧ (qtype.val = 28 ∨ qtype.val = 255))) := by
  have a : TYPE_AAAA.val = 28 := by simp [global_simps]
  have any : TYPE_ANY.val = 255 := by simp [global_simps]
  have is_a : qtype = TYPE_AAAA ↔ qtype.val = 28 := by
    rw [UScalar.eq_equiv, a]
  have is_any : qtype = TYPE_ANY ↔ qtype.val = 255 := by
    rw [UScalar.eq_equiv, any]
  cases has <;> simp [is_a, is_any]; by_cases h : qtype.val = 28 <;> simp [h]

/-- `by_name` says whether some host of the zone has the name asked, and collects the records of
the hosts that have it. -/
theorem by_name_collects (zone : Slice Host) (asked : Slice Std.U8) (qtype : Std.U16)
    (fits : FitsInAWord zone.val) :
    by_name zone asked qtype ⦃ r =>
      (r.1 = true ↔ ∃ h ∈ zone.val, HasName (Bytes asked.val) h) ∧
      Recs r.2.val = RecordsByName zone.val (Bytes asked.val) qtype.val ⦄ := by
  unfold by_name by_name_loop
  apply loop.spec_decr_nat (fun q => zone.length - q.2.2.val)
    (fun q => q.2.2.val ≤ zone.length ∧
      (q.1 = true ↔ ∃ h ∈ zone.val.take q.2.2.val, HasName (Bytes asked.val) h) ∧
      Recs q.2.1.val = RecordsByName (zone.val.take q.2.2.val) (Bytes asked.val) qtype.val ∧
      q.2.1.length ≤ ((zone.val.take q.2.2.val).map Weight).sum)
  · rintro ⟨found, out, k⟩ ⟨k_le, found_is, out_is, out_short⟩
    simp only at k_le found_is out_is out_short ⊢
    unfold by_name_loop.body
    dsimp only
    split
    · rename_i below
      step as ⟨ host, host_post ⟩
      step with has_name_says_it host asked as ⟨ has, has_post ⟩
      rw [a_records_are_asked_for, aaaa_records_are_asked_for]
      have host_is : zone.val[k.val]? = some host := by
        simp [host_post, List.getElem?_eq_getElem (by scalar_tac : k.val < zone.val.length)]
      have taken := the_host_taken_last zone.val k.val host host_is
      have total : ((zone.val.take (k.val + 1)).map Weight).sum ≤ (zone.val.map Weight).sum := by
        rw [List.map_take]
        exact sum_of_a_prefix _ _
      have weight : Weight host ≤ ((zone.val.take (k.val + 1)).map Weight).sum := by
        rw [taken]
        simp
      simp only [bind_ok]
      have dl6 : host.ips6.deref.length = host.ips6.length := by
        show (alloc.vec.Vec.deref host.ips6).val.length = _
        rw [deref_has_the_bytes]
      have ips_room : out.length + host.ips.deref.length < Std.Usize.max := by
        unfold FitsInAWord at fits
        simp only [Weight, taken, List.map_append, List.sum_append, List.map_cons, List.map_nil,
          List.sum_cons, List.sum_nil] at total out_short weight ⊢
        have dl : host.ips.deref.length = host.ips.length := by
          show (alloc.vec.Vec.deref host.ips).val.length = _
          rw [deref_has_the_bytes]
        omega
      have found1_eq : (if found = true then (ok true : Result Bool) else ok has) =
          ok (found || has) := by cases found <;> simp
      rw [found1_eq]
      simp only [bind_ok]
      have type_a : TYPE_A.val = 1 := by simp [global_simps]
      have type_aaaa : TYPE_AAAA.val = 28 := by simp [global_simps]
      step with add_addresses_adds out host.ips.deref TYPE_A
        (decide (has = true ∧ (qtype.val = 1 ∨ qtype.val = 255))) ips_room as ⟨ out1, out1_post ⟩
      have out1_length : out1.length ≤ out.length + host.ips.length := by
        have := congrArg List.length out1_post
        have dl : host.ips.deref.length = host.ips.length := by
          show (alloc.vec.Vec.deref host.ips).val.length = _
          rw [deref_has_the_bytes]
        simp only [Recs, List.length_map, List.length_append, AsRecords, NamesIn] at this
        have e1 : out1.length = out1.val.length := rfl
        have e0 : out.length = out.val.length := rfl
        split at this <;> simp_all
      have ips6_room : out1.length + host.ips6.deref.length < Std.Usize.max := by
        unfold FitsInAWord at fits
        simp only [Weight, taken, List.map_append, List.sum_append, List.map_cons, List.map_nil,
          List.sum_cons, List.sum_nil] at total out_short weight ⊢
        omega
      step with add_addresses_adds out1 host.ips6.deref TYPE_AAAA
        (decide (has = true ∧ (qtype.val = 28 ∨ qtype.val = 255))) ips6_room
        as ⟨ out2, out2_post ⟩
      step as ⟨ k1, k1_post ⟩
      have k1_is : k1.val = k.val + 1 := k1_post
      have has_name : has = true ↔ HasName (Bytes asked.val) host := has_post
      have ips_is : AsRecords TYPE_A.val host.ips.deref.val =
          (AddressesOf4 host).map fun d => (1, d) := by
        simp [AsRecords, NamesIn, AddressesOf4, type_a, deref_has_the_bytes]
      have ips6_is : AsRecords TYPE_AAAA.val host.ips6.deref.val =
          (AddressesOf6 host).map fun d => (28, d) := by
        simp [AsRecords, NamesIn, AddressesOf6, type_aaaa, deref_has_the_bytes]
      refine ⟨by scalar_tac, ?_, ?_, ?_, by scalar_tac⟩
      · rw [k1_is, taken]
        simp only [List.mem_append, List.mem_singleton, Bool.or_eq_true, found_is, has_name]
        constructor
        · rintro (⟨h, inside, named⟩ | named)
          · exact ⟨h, Or.inl inside, named⟩
          · exact ⟨host, Or.inr rfl, named⟩
        · rintro ⟨h, inside | is_host, named⟩
          · exact Or.inl ⟨h, inside, named⟩
          · rw [is_host] at named
            exact Or.inr named
      · rw [k1_is, taken, records_by_name_snoc, out2_post, out1_post, out_is]
        by_cases named : HasName (Bytes asked.val) host
        · have has_true : has = true := has_name.mpr named
          simp [named, has_true, ips_is, ips6_is, GivenBy, List.append_assoc]
        · have has_false : ¬ has = true := fun h => named (has_name.mp h)
          simp [named, has_false]
      · rw [k1_is, taken]
        have e2 : out2.length ≤ out1.length + host.ips6.length := by
          have := congrArg List.length out2_post
          simp only [Recs, List.length_map, List.length_append, AsRecords, NamesIn] at this
          have e2' : out2.length = out2.val.length := rfl
          have e1' : out1.length = out1.val.length := rfl
          have dl6' : host.ips6.deref.length = host.ips6.length := dl6
          split at this <;> simp_all
        simp only [List.map_append, List.sum_append, List.map_cons, List.map_nil, List.sum_cons,
          List.sum_nil, Weight]
        omega
    · rename_i past_the_end
      simp only [WP.spec_ok]
      have : k.val = zone.length := by scalar_tac
      rw [this, List.take_length] at found_is out_is
      exact ⟨found_is, out_is⟩
  · refine ⟨by simp, by simp, by simp [RecordsByName, Recs], by simp⟩

/-- `first_with` finds the first host that has the address: the hosts before the place it gives do
not have it, and either that place is the end of the zone, or the host there has it. -/
theorem first_with_finds (zone : Slice Host) (ip : Slice Std.U8) :
    first_with zone ip ⦃ k =>
      k.val ≤ zone.length ∧ (∀ h ∈ zone.val.take k.val, Bytes ip.val ∉ AddressesOf4 h) ∧
      (k.val < zone.length → ∃ h, zone.val[k.val]? = some h ∧ Bytes ip.val ∈ AddressesOf4 h) ⦄ := by
  unfold first_with first_with_loop
  apply loop.spec_decr_nat (fun k => zone.length - k.val)
    (fun k => k.val ≤ zone.length ∧ ∀ h ∈ zone.val.take k.val, Bytes ip.val ∉ AddressesOf4 h)
  · intro k ⟨k_le, before⟩
    unfold first_with_loop.body
    dsimp only
    split
    · rename_i below
      step as ⟨ host, host_post ⟩
      step with holds_finds_the_name host.ips.deref ip as ⟨ has, has_post ⟩
      have host_is : zone.val[k.val]? = some host := by
        simp [host_post, List.getElem?_eq_getElem (by scalar_tac : k.val < zone.val.length)]
      have same_ips : (alloc.vec.Vec.deref host.ips).val = host.ips.val := deref_has_the_bytes _
      rw [same_ips] at has_post
      split
      · rename_i found
        simp only [WP.spec_ok]
        refine ⟨by scalar_tac, before, fun _ => ⟨host, host_is, ?_⟩⟩
        have := has_post.mp found
        simpa [AddressesOf4, NamesIn] using this
      · rename_i not_found
        step as ⟨ k1, k1_post ⟩
        have taken := the_host_taken_last zone.val k.val host host_is
        refine ⟨by scalar_tac, ?_, by scalar_tac⟩
        rw [show k1.val = k.val + 1 by scalar_tac, taken]
        intro h inside
        simp only [List.mem_append, List.mem_singleton] at inside
        rcases inside with inside | rfl
        · exact before h inside
        · intro member
          apply not_found
          apply has_post.mpr
          simpa [AddressesOf4, NamesIn] using member
    · rename_i past_the_end
      simp only [WP.spec_ok]
      exact ⟨k_le, before, fun h => absurd h (by scalar_tac)⟩
  · exact ⟨by simp, by simp⟩

/-- `ptr_records` gives a PTR record for names of the list, and only for them: each record has the
wire form of one of the names. -/
theorem ptr_records_are_names_of_the_host (names : Slice (alloc.vec.Vec Std.U8)) :
    ptr_records names ⦃ r => ∀ rr ∈ r.val, IsAPtrOf (NamesIn names.val) rr ⦄ := by
  unfold ptr_records ptr_records_loop
  apply loop.spec_decr_nat (fun q => names.length - q.2.val)
    (fun q => q.2.val ≤ names.length ∧ q.1.length ≤ q.2.val ∧
      ∀ rr ∈ q.1.val, IsAPtrOf (NamesIn names.val) rr)
  · rintro ⟨out, i⟩ ⟨i_le, out_short, out_good⟩
    simp only at i_le out_short out_good ⊢
    unfold ptr_records_loop.body
    dsimp only
    split
    · rename_i below
      step as ⟨ v, v_post ⟩
      step with encode_name_writes_the_wire v.deref as ⟨ o, wire_post ⟩
      have v_in : Bytes v.val ∈ NamesIn names.val := by
        simp only [NamesIn, List.mem_map]
        exact ⟨v, by rw [v_post]; exact List.getElem_mem _, rfl⟩
      simp only [lift, bind_ok]
      have not_full : out.length < Std.Usize.max := by scalar_tac
      cases o with
      | none =>
        simp only [core.option.Option.unwrap_or_none]
        step as ⟨ b, b_post ⟩
        have b_true : b = true := by simp [b_post, alloc.vec.Vec.new]
        simp only [b_true, ite_true, bind_ok]
        step as ⟨ i1, i1_post ⟩
        exact ⟨by scalar_tac, by scalar_tac, out_good, by scalar_tac⟩
      | some wire =>
        simp only [core.option.Option.unwrap_or_some]
        step as ⟨ b, b_post ⟩
        split
        · rename_i is_empty
          simp only [bind_ok]
          step as ⟨ i1, i1_post ⟩
          exact ⟨by scalar_tac, by scalar_tac, out_good, by scalar_tac⟩
        · rename_i not_empty
          step with alloc.vec.Vec.push_spec out { ty := TYPE_PTR, data := wire } not_full
            as ⟨ out1, out1_post ⟩
          step as ⟨ i1, i1_post ⟩
          have type_ptr : TYPE_PTR.val = 12 := by simp [global_simps]
          have good_wire := wire_post wire rfl
          refine ⟨by scalar_tac, ?_, ?_, by scalar_tac⟩
          · have l1 : out1.val.length = out.val.length + 1 := by simp [out1_post]
            have e1 : out1.length = out1.val.length := rfl
            have e0 : out.length = out.val.length := rfl
            scalar_tac
          · intro rr inside
            rw [out1_post] at inside
            simp only [List.mem_append, List.mem_singleton] at inside
            rcases inside with inside | rfl
            · exact out_good rr inside
            · obtain ⟨labels, writable, joined, on_wire⟩ := good_wire
              exact ⟨type_ptr, Bytes v.val, v_in, labels, writable,
                by rw [← deref_has_the_bytes v]; exact joined, on_wire⟩
    · rename_i past_the_end
      simp only [WP.spec_ok]
      exact out_good
  · exact ⟨by simp, by simp [alloc.vec.Vec.new], by simp [alloc.vec.Vec.new]⟩

open Classical in
/-- `named` looks up the name asked: the first `cut` bytes of the name when `cut` is not 0, the whole
name otherwise.  When some host has it, the answer has the code 0 and the records of the hosts that
have it (`RecordsByName`); when none has it, the answer is NXDOMAIN with no record if `cut` is not 0
(the name is under the domain), and the name is forwarded if it is. -/
theorem named_looks_the_name_up (zone : Slice Host) (full : Slice Std.U8) (cut : Std.Usize)
    (qtype : Std.U16) (fits : FitsInAWord zone.val) :
    named zone full cut qtype ⦃ r =>
      Seen r =
        if ∃ h ∈ zone.val, HasName ((Bytes full.val).take (if 0 < cut.val then cut.val else full.length)) h
        then some (0, RecordsByName zone.val
          ((Bytes full.val).take (if 0 < cut.val then cut.val else full.length)) qtype.val)
        else if 0 < cut.val then some (3, []) else none ⦄ := by
  unfold named
  have code_nxdomain : RCODE_NXDOMAIN.val = 3 := by simp [global_simps]
  by_cases positive : cut > 0#usize
  · have positive' : 0 < cut.val := by simpa using positive
    simp only [positive, ite_true, bind_ok]
    step with take_copies_the_first_bytes full cut as ⟨ asked, asked_post ⟩
    step with by_name_collects zone asked.deref qtype fits as ⟨ found, rrs, found_post, rrs_post ⟩
    have same_asked : Bytes asked.deref.val = (Bytes full.val).take cut.val := by
      rw [deref_has_the_bytes, asked_post]
    rw [same_asked] at found_post rrs_post
    have if_cut : (if 0 < cut.val then cut.val else full.length) = cut.val := by simp [positive']
    rw [if_cut]
    split
    · rename_i is_found
      simp only [WP.spec_ok, Seen]
      have exists_host := found_post.mp is_found
      simp only [exists_host, ite_true]
      simp [rrs_post]
    · rename_i not_found
      simp only [WP.spec_ok, Seen]
      have no_host : ¬ ∃ h ∈ zone.val, HasName ((Bytes full.val).take cut.val) h :=
        fun e => not_found (found_post.mpr e)
      simp only [no_host, ite_false, code_nxdomain]
      have empty : RecordsByName zone.val ((Bytes full.val).take cut.val) qtype.val = [] := by
        simp only [RecordsByName]
        have : (zone.val.filter fun h => decide (HasName ((Bytes full.val).take cut.val) h)) = [] := by
          rw [List.filter_eq_nil_iff]
          intro h inside has
          exact no_host ⟨h, inside, by simpa using has⟩
        simp [this]
      rw [empty] at rrs_post
      simp [rrs_post]
  · have zero : ¬ 0 < cut.val := by simpa using positive
    simp only [positive, ite_false, bind_ok]
    step with take_copies_the_first_bytes full full.len as ⟨ asked, asked_post ⟩
    step with by_name_collects zone asked.deref qtype fits as ⟨ found, rrs, found_post, rrs_post ⟩
    have same_asked : Bytes asked.deref.val = (Bytes full.val).take full.length := by
      rw [deref_has_the_bytes, asked_post]
      rfl
    rw [same_asked] at found_post rrs_post
    simp only [zero, ite_false]
    split
    · rename_i is_found
      simp only [WP.spec_ok, Seen]
      have exists_host := found_post.mp is_found
      simp only [exists_host, ite_true]
      simp [rrs_post]
    · rename_i not_found
      have no_host : ¬ ∃ h ∈ zone.val, HasName ((Bytes full.val).take full.length) h :=
        fun e => not_found (found_post.mpr e)
      simp only [WP.spec_ok, Seen, no_host, ite_false]

/-- In plain words: the name looked up for a name that is under the domain (`cut` is the length of
the `X` of `X.domain`) is the first `cut` bytes, and the name looked up for another is all of it. -/
theorem the_name_looked_up (full domain : List Nat) (cut : Nat)
    (cut_is : (cut = 0 ↔ ¬ UnderTheDomain full domain) ∧
      (∀ x, x ≠ [] → full = x ++ 46 :: domain → cut = x.length)) (asked : List Nat) :
    LookedUp full domain asked ↔
      asked = full.take (if 0 < cut then cut else full.length) := by
  obtain ⟨zero_iff, length_of⟩ := cut_is
  constructor
  · rintro (⟨not_empty, is_full⟩ | ⟨not_under, rfl⟩)
    · have := length_of asked not_empty is_full
      have positive : 0 < cut := by
        have := List.length_pos_iff.mpr not_empty
        omega
      rw [show (if 0 < cut then cut else full.length) = cut by simp [positive], this]
      conv_rhs => rw [is_full]
      simp
    · have : cut = 0 := zero_iff.mpr not_under
      simp [this]
  · intro is_asked
    by_cases under : UnderTheDomain full domain
    · have positive : 0 < cut := by
        have : cut ≠ 0 := fun z => (zero_iff.mp z) under
        omega
      obtain ⟨x, not_empty, is_full⟩ := under
      have := length_of x not_empty is_full
      left
      rw [show (if 0 < cut then cut else full.length) = cut by simp [positive], this] at is_asked
      conv at is_asked => rhs; rw [is_full]
      have asked_is : asked = x := by simpa using is_asked
      rw [asked_is]
      exact ⟨not_empty, is_full⟩
    · right
      have : cut = 0 := zero_iff.mpr under
      simp [this] at is_asked
      exact ⟨under, is_asked⟩

open Classical in
/-- A question of the class IN that is not for the names of an address is answered by looking up
the name: `named` says it, in terms of the bytes cut, and this puts it in the terms of `ZoneSays`. -/
theorem the_name_is_looked_up_in_the_zone (zone : List Host) (full domain : List Nat)
    (qtype qclass : Nat) (reverse : List Nat) (cut : Nat) (r : Zoned)
    (cut_is : (cut = 0 ↔ ¬ UnderTheDomain full domain) ∧
      (∀ x, x ≠ [] → full = x ++ 46 :: domain → cut = x.length))
    (is_in : qclass = 1) (not_reverse : ¬ IsAReverseQuestion full domain qtype qclass reverse)
    (seen : Seen r = if ∃ h ∈ zone, HasName (full.take (if 0 < cut then cut else full.length)) h
      then some (0, RecordsByName zone (full.take (if 0 < cut then cut else full.length)) qtype)
      else if 0 < cut then some (3, []) else none) :
    ZoneSays zone full domain qtype qclass reverse r := by
  have under_iff : 0 < cut ↔ UnderTheDomain full domain := by
    constructor
    · intro positive
      by_contra not_under
      have := cut_is.1.mpr not_under
      omega
    · intro under
      by_contra zero
      exact (cut_is.1.mp (by omega)) under
  refine ⟨fun not_in => absurd is_in not_in, fun reverse_question => absurd reverse_question not_reverse,
    fun _ _ asked looked_up => ?_⟩
  rw [(the_name_looked_up full domain cut cut_is asked).mp looked_up]
  rw [seen]
  simp only [under_iff]

/-- A host that has the address gives names, as `ptr_records` writes them. -/
theorem the_names_of_the_host (h : Host) : NamesOf h = NamesIn h.names.deref.val := by
  simp [NamesOf, NamesIn, deref_has_the_bytes]

open Classical in
/-- `zone_answer` says what `ZoneSays` says of its answer, for every zone that fits in a word. -/
theorem zone_answer_says (zone : Slice Host) (full domain : Slice Std.U8) (qtype qclass : Std.U16)
    (reverse : Slice Std.U8) (fits : FitsInAWord zone.val) :
    zone_answer zone full domain qtype qclass reverse ⦃ r =>
      ZoneSays zone.val (Bytes full.val) (Bytes domain.val) qtype.val qclass.val
        (Bytes reverse.val) r ⦄ := by
  unfold zone_answer
  have class_in : CLASS_IN.val = 1 := by simp [global_simps]
  have type_ptr : TYPE_PTR.val = 12 := by simp [global_simps]
  have code_nxdomain : RCODE_NXDOMAIN.val = 3 := by simp [global_simps]
  step with domain_cut_finds_the_domain full domain as ⟨ cut, cut_zero, cut_length ⟩
  have cut_is : (cut.val = 0 ↔ ¬ UnderTheDomain (Bytes full.val) (Bytes domain.val)) ∧
      (∀ x, x ≠ [] → Bytes full.val = x ++ 46 :: Bytes domain.val → cut.val = x.length) :=
    ⟨cut_zero, cut_length⟩
  have under_iff : 0 < cut.val ↔ UnderTheDomain (Bytes full.val) (Bytes domain.val) := by
    constructor
    · intro positive
      by_contra not_under
      have := cut_zero.mpr not_under
      omega
    · intro under
      by_contra zero
      exact (cut_zero.mp (by omega)) under
  split
  · -- the class is not IN
    rename_i not_in
    have not_in' : qclass.val ≠ 1 := fun is_in => by
      have : qclass = CLASS_IN := UScalar.eq_of_val_eq (by rw [is_in, class_in])
      simp [this] at not_in
    split
    · rename_i positive
      simp only [WP.spec_ok]
      unfold ZoneSays
      refine ⟨fun _ => ?_, fun reverse_question => absurd reverse_question.1 not_in',
        fun is_in => absurd is_in not_in'⟩
      have under' := under_iff.mp (by simpa using positive)
      simp only [Seen, code_nxdomain, under', ite_true]
      simp [Recs]
    · rename_i not_positive
      have not_under : ¬ UnderTheDomain (Bytes full.val) (Bytes domain.val) :=
        fun under => not_positive (by simpa using under_iff.mpr under)
      simp only [WP.spec_ok]
      unfold ZoneSays
      refine ⟨fun _ => ?_, fun reverse_question => absurd reverse_question.1 not_in',
        fun is_in => absurd is_in not_in'⟩
      simp only [Seen, not_under, ite_false]
  · -- the class is IN
    rename_i is_in
    have is_in' : qclass.val = 1 := by
      have : qclass = CLASS_IN := UScalar.eq_of_val_eq (by simpa using is_in)
      rw [this, class_in]
    have full_length : (Bytes full.val).length = full.length := by simp
    -- (the name is looked up: the three ways to `named`)
    have by_name_lookup : ¬ IsAReverseQuestion (Bytes full.val) (Bytes domain.val) qtype.val
        qclass.val (Bytes reverse.val) →
        named zone full cut qtype ⦃ r => ZoneSays zone.val (Bytes full.val) (Bytes domain.val)
          qtype.val qclass.val (Bytes reverse.val) r ⦄ := by
      intro not_reverse
      apply WP.spec_mono (named_looks_the_name_up zone full cut qtype fits)
      intro r seen
      rw [← full_length] at seen
      exact the_name_is_looked_up_in_the_zone _ _ _ _ _ _ _ _ cut_is is_in' not_reverse seen
    split
    · rename_i cut_zero'
      have no_cut : cut.val = 0 := by simpa using congrArg UScalar.val cut_zero'
      have not_under : ¬ UnderTheDomain (Bytes full.val) (Bytes domain.val) := fun under =>
        by have := under_iff.mpr under; omega
      split
      · rename_i is_ptr
        have qtype_is : qtype.val = 12 := by rw [is_ptr, type_ptr]
        step as ⟨ b, b_post ⟩
        split
        · rename_i empty
          apply by_name_lookup
          intro ⟨_, _, _, not_empty⟩
          apply not_empty
          have : reverse.length = 0 := Eq.mp b_post empty
          simpa [Bytes, Slice.length] using this
        · rename_i not_empty
          have reverse_is_nothing : Bytes reverse.val ≠ [] := by
            intro e
            apply not_empty
            have : reverse.length = 0 := by simpa [Bytes, Slice.length] using e
            exact Eq.mpr b_post this
          have is_reverse : IsAReverseQuestion (Bytes full.val) (Bytes domain.val) qtype.val
              qclass.val (Bytes reverse.val) := ⟨is_in', qtype_is, not_under, reverse_is_nothing⟩
          step with first_with_finds zone reverse as ⟨ k, k_le, before, at_k ⟩
          split
          · rename_i below
            have below' : k.val < zone.length := by scalar_tac
            step as ⟨ host, host_post ⟩
            obtain ⟨h, h_is, has_ip⟩ := at_k below'
            have host_is : host = h := by
              have : zone.val[k.val]? = some host := by
                simp [host_post, List.getElem?_eq_getElem below']
              rw [this] at h_is
              exact Option.some.inj h_is
            subst host_is
            step with ptr_records_are_names_of_the_host host.names.deref as ⟨ v, v_good ⟩
            unfold ZoneSays
            refine ⟨fun not_in => absurd is_in' not_in, fun _ => ?_, fun _ not_reverse => absurd is_reverse not_reverse⟩
            refine ⟨⟨fun e => by simp [Seen] at e, fun none_have => ?_⟩, ?_⟩
            · exact absurd has_ip (none_have host (List.mem_of_getElem? h_is))
            · intro code rrs is_records
              simp only [Zoned.Records.injEq] at is_records
              obtain ⟨rfl, rfl⟩ := is_records
              refine ⟨by simp, host, List.mem_of_getElem? h_is, has_ip, ?_⟩
              intro rr inside
              rw [the_names_of_the_host]
              exact v_good rr inside
          · rename_i not_below
            simp only [WP.spec_ok]
            have k_is : k.val = zone.length := by scalar_tac
            rw [k_is, List.take_length] at before
            unfold ZoneSays
            refine ⟨fun not_in => absurd is_in' not_in, fun _ => ?_,
              fun _ not_reverse => absurd is_reverse not_reverse⟩
            refine ⟨⟨fun _ => before, fun _ => rfl⟩, fun code rrs is_records => ?_⟩
            simp at is_records
      · rename_i not_ptr
        apply by_name_lookup
        intro ⟨_, qtype_is, _⟩
        exact not_ptr (UScalar.eq_of_val_eq (by rw [qtype_is, type_ptr]))
    · rename_i cut_positive
      apply by_name_lookup
      intro ⟨_, _, not_under, _⟩
      have nonzero : 0 < cut.val := by
        have : cut.val ≠ 0 := by simpa using cut_positive
        omega
      exact not_under (under_iff.mp nonzero)

end DnsCore
