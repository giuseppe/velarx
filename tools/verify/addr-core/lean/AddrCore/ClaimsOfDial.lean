-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the claims of Spec.lean about the addresses a node does not dial
--   (`TheDialFunctionsAlwaysReturn`, `TheDialClassesAreExactly`, `TheEmbeddedAddressesHaveTheClassOfTheirV4`,
--   `WhatIsRefusedIsLocal`, `TheDialExamples`).
-- Why it is needed: the dial filter of the p2p service refuses what a peer tells in gossip by this class; an
--   IPv6 form of the loopback or of the metadata address must be refused as the IPv4 address is.
-- Read before this file: Spec.lean, EmbeddedForms.lean, ClaimsOfExamples.lean.
-- Notation: `step as ⟨ r, hr ⟩` runs a function and names its answer `r` and what is known of it `hr`;
--   `split` goes by cases on an `if` of the code.
import AddrCore.ClaimsOfExamples
open Aeneas Aeneas.Std Result velarx_addr_core
namespace AddrCore


/-- a number in the first prefix of a table has its class -/
theorem class_of_hit (bits n : Nat) (q : Nat × Nat × Nat) (rest : List (Nat × Nat × Nat))
    (hit : InPrefix bits n q.1 q.2.1) : ClassOf bits n (q :: rest) = q.2.2 := by
  simp [ClassOf, hit]

/-- a number that is not in the first prefix of a table has the class the rest of the table gives -/
theorem class_of_miss (bits n : Nat) (q : Nat × Nat × Nat) (rest : List (Nat × Nat × Nat))
    (miss : ¬ InPrefix bits n q.1 q.2.1) : ClassOf bits n (q :: rest) = ClassOf bits n rest := by
  simp [ClassOf, miss]

/-- A 32-bit number `n` xor-ed with the start `c` of a prefix of `len` bits and shifted right by `32 - len` bits is zero exactly when `n` is in the prefix. -/
theorem xor_shift_zero_32 (n c i i1 : Std.U32) (first len : Nat) (is_c : c.val = first)
    (hi : i.val = (n ^^^ c).val) (h1 : i1.val = i.val >>> (32 - len)) (aligned : first % 2 ^ (32 - len) = 0) :
    i1 = 0#u32 ↔ InPrefix 32 n.val first len := by
  rw [Std.UScalar.eq_equiv, h1, hi, UScalar.val_xor, InPrefix, is_c]
  simpa using in_block n.val first (32 - len) aligned

/-- `class_number_v4` returns, and answers the class of the number in `DialV4`: it tries the five prefixes in the order of the table, and stops at the first that holds. -/
theorem class_number_v4_is (n : Std.U32) :
    dial.class_number_v4 n ⦃ r => r.val = ClassOf 32 n.val DialV4 ⦄ := by
  unfold dial.class_number_v4
  unfold DialV4
  step as ⟨ i, hi ⟩
  step as ⟨ i1, h1 ⟩
  have p1 := xor_shift_zero_32 n 2130706432#u32 i i1 (Ipv4 127 0 0 0) 8 (by simp [Ipv4]) hi h1 (by unfold Ipv4; norm_num)
  by_cases hit1 : i1 = 0#u32
  · simp only [hit1, ite_true]
    refine (WP.spec_ok _).mpr ?_
    rw [class_of_hit _ _ (Ipv4 127 0 0 0, 8, 1) _ (p1.mp hit1)]; simp [dial.LOOPBACK]
  have not1 := fun h => hit1 (p1.mpr h)
  simp only [hit1, ite_false]
  step as ⟨ i2, h2 ⟩
  have p2 : i2 = 0#u32 ↔ InPrefix 32 n.val (Ipv4 0 0 0 0) 8 := by
    rw [Std.UScalar.eq_equiv, h2]
    simp [Nat.shiftRight_eq_div_pow, InPrefix, Ipv4]
  by_cases hit2 : i2 = 0#u32
  · simp only [hit2, ite_true]
    refine (WP.spec_ok _).mpr ?_
    rw [class_of_miss _ _ (Ipv4 127 0 0 0, 8, 1) _ not1, class_of_hit _ _ (Ipv4 0 0 0 0, 8, 2) _ (p2.mp hit2)]; simp [dial.UNSPECIFIED]
  have not2 := fun h => hit2 (p2.mpr h)
  simp only [hit2, ite_false]
  step as ⟨ i3, h3 ⟩
  step as ⟨ i4, h4 ⟩
  have p3 := xor_shift_zero_32 n 2851995648#u32 i3 i4 (Ipv4 169 254 0 0) 16 (by simp [Ipv4]) h3 h4 (by unfold Ipv4; norm_num)
  by_cases hit3 : i4 = 0#u32
  · simp only [hit3, ite_true]
    refine (WP.spec_ok _).mpr ?_
    rw [class_of_miss _ _ (Ipv4 127 0 0 0, 8, 1) _ not1, class_of_miss _ _ (Ipv4 0 0 0 0, 8, 2) _ not2, class_of_hit _ _ (Ipv4 169 254 0 0, 16, 3) _ (p3.mp hit3)]; simp [dial.LINK_LOCAL]
  have not3 := fun h => hit3 (p3.mpr h)
  simp only [hit3, ite_false]
  step as ⟨ i5, h5 ⟩
  step as ⟨ i6, h6 ⟩
  have p4 := xor_shift_zero_32 n 3758096384#u32 i5 i6 (Ipv4 224 0 0 0) 4 (by simp [Ipv4]) h5 h6 (by unfold Ipv4; norm_num)
  by_cases hit4 : i6 = 0#u32
  · simp only [hit4, ite_true]
    refine (WP.spec_ok _).mpr ?_
    rw [class_of_miss _ _ (Ipv4 127 0 0 0, 8, 1) _ not1, class_of_miss _ _ (Ipv4 0 0 0 0, 8, 2) _ not2, class_of_miss _ _ (Ipv4 169 254 0 0, 16, 3) _ not3, class_of_hit _ _ (Ipv4 224 0 0 0, 4, 4) _ (p4.mp hit4)]; simp [dial.MULTICAST]
  have not4 := fun h => hit4 (p4.mpr h)
  simp only [hit4, ite_false]
  step as ⟨ i7, h7 ⟩
  step as ⟨ i8, h8 ⟩
  have p5 := xor_shift_zero_32 n 4026531840#u32 i7 i8 (Ipv4 240 0 0 0) 4 (by simp [Ipv4]) h7 h8 (by unfold Ipv4; norm_num)
  by_cases hit5 : i8 = 0#u32
  · simp only [hit5, ite_true]
    refine (WP.spec_ok _).mpr ?_
    rw [class_of_miss _ _ (Ipv4 127 0 0 0, 8, 1) _ not1, class_of_miss _ _ (Ipv4 0 0 0 0, 8, 2) _ not2, class_of_miss _ _ (Ipv4 169 254 0 0, 16, 3) _ not3, class_of_miss _ _ (Ipv4 224 0 0 0, 4, 4) _ not4, class_of_hit _ _ (Ipv4 240 0 0 0, 4, 5) _ (p5.mp hit5)]; simp [dial.RESERVED]
  have not5 := fun h => hit5 (p5.mpr h)
  simp only [hit5, ite_false]
  refine (WP.spec_ok _).mpr ?_
  rw [class_of_miss _ _ (Ipv4 127 0 0 0, 8, 1) _ not1, class_of_miss _ _ (Ipv4 0 0 0 0, 8, 2) _ not2, class_of_miss _ _ (Ipv4 169 254 0 0, 16, 3) _ not3, class_of_miss _ _ (Ipv4 224 0 0 0, 4, 4) _ not4, class_of_miss _ _ (Ipv4 240 0 0 0, 4, 5) _ not5]; simp [dial.PUBLIC, ClassOf]


/-- a number in the first form of a list of forms has the class of the IPv4 address inside it -/
theorem embedded_hit (n : Nat) (e : Nat × Nat × Nat) (rest : List (Nat × Nat × Nat))
    (hit : InPrefix 128 n e.1 e.2.1) :
    EmbeddedClass n (e :: rest) = ClassOf 32 (EmbeddedV4 n e.2.2) DialV4 := by
  simp [EmbeddedClass, hit]

/-- a number that is not in the first form has the class the rest of the forms give -/
theorem embedded_miss (n : Nat) (e : Nat × Nat × Nat) (rest : List (Nat × Nat × Nat))
    (miss : ¬ InPrefix 128 n e.1 e.2.1) : EmbeddedClass n (e :: rest) = EmbeddedClass n rest := by
  simp [EmbeddedClass, miss]

/-- A number shifted right by `k` bits is `c` exactly when it is in the block of `2 ^ k` numbers that starts at `c * 2 ^ k`. -/
theorem shr_eq_iff (n c k : Nat) : n >>> k = c ↔ c * 2 ^ k ≤ n ∧ n < c * 2 ^ k + 2 ^ k := by
  have pos : 0 < 2 ^ k := Nat.two_pow_pos k
  rw [Nat.shiftRight_eq_div_pow]
  constructor
  · intro h
    have h1 := Nat.div_mul_le_self n (2 ^ k)
    have h2 := Nat.lt_div_mul_add (a := n) pos
    rw [h] at h1 h2
    constructor <;> omega
  · rintro ⟨h1, h2⟩
    apply Nat.le_antisymm
    · apply Nat.le_of_lt_succ
      rw [Nat.div_lt_iff_lt_mul pos, Nat.succ_mul]
      omega
    · rw [Nat.le_div_iff_mul_le pos]
      omega

/-- A 128-bit number `n` shifted right by `128 - len` bits is `c` exactly when it is in the prefix of `len` bits whose first number is `first = c * 2 ^ (128 - len)`. -/
theorem shr_prefix_128 (n i : Std.U128) (c first len : Nat) (hc : first = c * 2 ^ (128 - len))
    (hi : i.val = n.val >>> (128 - len)) : i.val = c ↔ InPrefix 128 n.val first len := by
  rw [hi, shr_eq_iff, InPrefix, hc]

/-- The same for `n` xor-ed with `x`, the start of the prefix: shifted by `128 - len` it is zero exactly when `n` is in the prefix. -/
theorem xor_shift_zero_128 (n x i i1 : Std.U128) (first len : Nat) (is_x : x.val = first)
    (hi : i.val = (n ^^^ x).val) (h1 : i1.val = i.val >>> (128 - len)) (aligned : first % 2 ^ (128 - len) = 0) :
    i1 = 0#u128 ↔ InPrefix 128 n.val first len := by
  rw [Std.UScalar.eq_equiv, h1, hi, UScalar.val_xor, InPrefix, is_x]
  simpa using in_block n.val first (128 - len) aligned


/-- an address that has the class `c` (not 0) in `DialV6` has it as its class -/
theorem direct_class (n c : Nat) (is_c : ClassOf 128 n DialV6 = c) (nonzero : c ≠ 0) :
    DialClassV6 n = c := by
  simp [DialClassV6, is_c, nonzero]

/-- an address that has no class in `DialV6` has the class of the form it is in -/
theorem embedded_class (n : Nat) (none : ClassOf 128 n DialV6 = 0) :
    DialClassV6 n = EmbeddedClass n Embedded := by
  simp [DialClassV6, none]

/-- the entry `::1` of `DialV6` -/
abbrev D1 : Nat × Nat × Nat := (Ipv6 0 0 0 0 0 0 0 1, 128, 1)
/-- the entry `::` of `DialV6` -/
abbrev D2 : Nat × Nat × Nat := (Ipv6 0 0 0 0 0 0 0 0, 128, 2)
/-- the entry `fe80::/10` of `DialV6` -/
abbrev D3 : Nat × Nat × Nat := (Ipv6 0xfe80 0 0 0 0 0 0 0, 10, 3)
/-- the entry `ff00::/8` of `DialV6` -/
abbrev D4 : Nat × Nat × Nat := (Ipv6 0xff00 0 0 0 0 0 0 0, 8, 4)

/-- `::1` is loopback (class 1) -/
theorem class_one (n : Nat) (h : n = 1) : DialClassV6 n = 1 := by
  apply direct_class _ _ _ (by simp)
  have : InPrefix 128 n D1.1 D1.2.1 := by simp [InPrefix, Ipv6, h]
  unfold DialV6; rw [class_of_hit _ _ D1 _ this]

/-- `::` is unspecified (class 2) -/
theorem class_zero (n : Nat) (h : n = 0) : DialClassV6 n = 2 := by
  apply direct_class _ _ _ (by simp)
  have not1 : ¬ InPrefix 128 n D1.1 D1.2.1 := by simp [InPrefix, Ipv6, h]
  have : InPrefix 128 n D2.1 D2.2.1 := by simp [InPrefix, Ipv6, h]
  unfold DialV6; rw [class_of_miss _ _ D1 _ not1, class_of_hit _ _ D2 _ this]

/-- an address of `fe80::/10` that is not `::` or `::1` is link-local (class 3) -/
theorem class_link_local (n : Nat) (n1 : n ≠ 1) (n0 : n ≠ 0) (h : InPrefix 128 n D3.1 D3.2.1) :
    DialClassV6 n = 3 := by
  apply direct_class _ _ _ (by simp)
  have not1 : ¬ InPrefix 128 n D1.1 D1.2.1 := by simp [InPrefix, Ipv6]; omega
  have not2 : ¬ InPrefix 128 n D2.1 D2.2.1 := by simp [InPrefix, Ipv6]; omega
  unfold DialV6; rw [class_of_miss _ _ D1 _ not1, class_of_miss _ _ D2 _ not2, class_of_hit _ _ D3 _ h]

/-- an address of `ff00::/8` is multicast (class 4) -/
theorem class_multicast (n : Nat) (not3 : ¬ InPrefix 128 n D3.1 D3.2.1) (h : InPrefix 128 n D4.1 D4.2.1) :
    DialClassV6 n = 4 := by
  apply direct_class _ _ _ (by simp)
  have not1 : ¬ InPrefix 128 n D1.1 D1.2.1 := by simp [InPrefix, Ipv6] at h ⊢; omega
  have not2 : ¬ InPrefix 128 n D2.1 D2.2.1 := by simp [InPrefix, Ipv6] at h ⊢; omega
  unfold DialV6; rw [class_of_miss _ _ D1 _ not1, class_of_miss _ _ D2 _ not2, class_of_miss _ _ D3 _ not3, class_of_hit _ _ D4 _ h]

/-- an address that is none of `::1`, `::`, `fe80::/10`, `ff00::/8` has no class of its own in `DialV6` -/
theorem no_direct_class (n : Nat) (n1 : n ≠ 1) (n0 : n ≠ 0) (not3 : ¬ InPrefix 128 n D3.1 D3.2.1)
    (not4 : ¬ InPrefix 128 n D4.1 D4.2.1) : ClassOf 128 n DialV6 = 0 := by
  have not1 : ¬ InPrefix 128 n D1.1 D1.2.1 := by simp [InPrefix, Ipv6]; omega
  have not2 : ¬ InPrefix 128 n D2.1 D2.2.1 := by simp [InPrefix, Ipv6]; omega
  unfold DialV6
  rw [class_of_miss _ _ D1 _ not1, class_of_miss _ _ D2 _ not2, class_of_miss _ _ D3 _ not3, class_of_miss _ _ D4 _ not4]
  rfl

/-- the form `::a.b.c.d` of `Embedded` -/
abbrev E1 : Nat × Nat × Nat := (Ipv6 0 0 0 0 0 0 0 0, 96, 0)
/-- the form `::ffff:a.b.c.d` of `Embedded` -/
abbrev E2 : Nat × Nat × Nat := (Ipv6 0 0 0 0 0 0xffff 0 0, 96, 0)
/-- the form `::ffff:0:a.b.c.d` of `Embedded` -/
abbrev E3 : Nat × Nat × Nat := (Ipv6 0 0 0 0 0xffff 0 0 0, 96, 0)
/-- the form `64:ff9b::a.b.c.d` of `Embedded` -/
abbrev E4 : Nat × Nat × Nat := (Ipv6 0x64 0xff9b 0 0 0 0 0 0, 96, 0)
/-- the form `2002:a.b.c.d::` of `Embedded` -/
abbrev E5 : Nat × Nat × Nat := (Ipv6 0x2002 0 0 0 0 0 0 0, 16, 80)

/-- the five forms of `Embedded`, one by one -/
theorem the_forms : Embedded = [E1, E2, E3, E4, E5] := rfl

/-- `class_number_v6` returns, and answers `DialClassV6`: the code tries `::1`, `::`, `fe80::/10`, `ff00::/8`, then the four forms of 96 bits (the class of the last 32 bits) and 6to4 (the class of the 32 bits after the first 16), in the order of the statement. -/
theorem class_number_v6_is (n : Std.U128) :
    dial.class_number_v6 n ⦃ r => r.val = DialClassV6 n.val ⦄ := by
  unfold dial.class_number_v6
  by_cases is1 : n = 1#u128
  · simp only [is1, ↓reduceIte]
    refine (WP.spec_ok _).mpr ?_
    rw [class_one (1#u128).val (by simp)]; simp [dial.LOOPBACK]
  have n1 : n.val ≠ 1 := fun h => is1 (by simpa [Std.UScalar.eq_equiv] using h)
  simp only [is1, ↓reduceIte]
  by_cases is0 : n = 0#u128
  · simp only [is0, ↓reduceIte]
    refine (WP.spec_ok _).mpr ?_
    rw [class_zero (0#u128).val (by simp)]; simp [dial.UNSPECIFIED]
  have n0 : n.val ≠ 0 := fun h => is0 (by simpa [Std.UScalar.eq_equiv] using h)
  simp only [is0, ↓reduceIte]
  step as ⟨ i, hi ⟩
  step as ⟨ i1, h1 ⟩
  have p3 := xor_shift_zero_128 n 338288524927261089654018896841347694592#u128 i i1 D3.1 10 (by simp [Ipv6]) hi h1 (by norm_num [D3, D4, Ipv6])
  by_cases hit3 : i1 = 0#u128
  · simp only [hit3, ite_true]
    refine (WP.spec_ok _).mpr ?_
    rw [class_link_local _ n1 n0 (p3.mp hit3)]; simp [dial.LINK_LOCAL]
  have not3 := fun h => hit3 (p3.mpr h)
  simp only [hit3, ite_false]
  step as ⟨ i2, h2 ⟩
  have p4 : i2.val = 255 ↔ InPrefix 128 n.val D4.1 D4.2.1 :=
    shr_prefix_128 n i2 255 _ 8 (by norm_num [D3, D4, Ipv6]) (by simpa using h2)
  by_cases hit4 : i2 = 255#u128
  · simp only [hit4, ite_true]
    refine (WP.spec_ok _).mpr ?_
    rw [class_multicast _ not3 (p4.mp (by simp [Std.UScalar.eq_equiv] at hit4; exact hit4))]; simp [dial.MULTICAST]
  have not4 : ¬ InPrefix 128 n.val D4.1 D4.2.1 := fun h => hit4 (by simpa [Std.UScalar.eq_equiv] using p4.mpr h)
  simp only [hit4, ite_false]
  have none := no_direct_class _ n1 n0 not3 not4
  rw [embedded_class _ none, the_forms]
  step as ⟨ i3, h3 ⟩
  have q1 : i3.val = 0 ↔ InPrefix 128 n.val E1.1 E1.2.1 :=
    shr_prefix_128 n i3 0 _ 96 (by norm_num [E1, Ipv6]) (by simpa using h3)
  have q2 : i3.val = 65535 ↔ InPrefix 128 n.val E2.1 E2.2.1 :=
    shr_prefix_128 n i3 65535 _ 96 (by norm_num [E2, Ipv6]) (by simpa using h3)
  have q3 : i3.val = 4294901760 ↔ InPrefix 128 n.val E3.1 E3.2.1 :=
    shr_prefix_128 n i3 4294901760 _ 96 (by norm_num [E3, Ipv6]) (by simpa using h3)
  have q4 : i3.val = 122099644659926101980610560 ↔ InPrefix 128 n.val E4.1 E4.2.1 :=
    shr_prefix_128 n i3 122099644659926101980610560 _ 96 (by norm_num [E4, Ipv6]) (by simpa using h3)
  -- the IPv4 address inside a form of 96 bits is the last 32 bits, which the code casts
  have inside : ∀ i4 : Std.U32, i4 = UScalar.cast UScalarTy.U32 n → EmbeddedV4 n.val 0 = i4.val := by
    intro i4 h4
    rw [h4, UScalar.cast_val_eq]
    simp [EmbeddedV4]
  have inner : ∀ i4 : Std.U32, i4 = UScalar.cast UScalarTy.U32 n →
      dial.class_number_v4 i4 ⦃ r => r.val = ClassOf 32 (EmbeddedV4 n.val 0) DialV4 ⦄ := by
    intro i4 h4
    rw [inside i4 h4]
    exact class_number_v4_is i4
  by_cases hit1 : i3 = 0#u128
  · simp only [hit1, ↓reduceIte]
    step as ⟨ i4, h4 ⟩
    refine WP.spec_mono (inner i4 h4) ?_
    intro r hr
    rw [hr, embedded_hit _ E1 _ (q1.mp (by simp [hit1]))]
  have miss1 : ¬ InPrefix 128 n.val E1.1 E1.2.1 := fun h => hit1 (by simpa [Std.UScalar.eq_equiv] using q1.mpr h)
  simp only [hit1, ↓reduceIte]
  by_cases hit2 : i3 = 65535#u128
  · simp only [hit2, ↓reduceIte]
    step as ⟨ i4, h4 ⟩
    refine WP.spec_mono (inner i4 h4) ?_
    intro r hr
    have hit : i3.val = 65535 := by simpa [Std.UScalar.eq_equiv] using hit2
    rw [hr, embedded_miss _ E1 _ miss1, embedded_hit _ E2 _ (q2.mp hit)]
  have miss2 : ¬ InPrefix 128 n.val E2.1 E2.2.1 := fun h => hit2 (by simpa [Std.UScalar.eq_equiv] using q2.mpr h)
  simp only [hit2, ↓reduceIte]
  by_cases hit3' : i3 = 4294901760#u128
  · simp only [hit3', ↓reduceIte]
    step as ⟨ i4, h4 ⟩
    refine WP.spec_mono (inner i4 h4) ?_
    intro r hr
    have hit : i3.val = 4294901760 := by simpa [Std.UScalar.eq_equiv] using hit3'
    rw [hr, embedded_miss _ E1 _ miss1, embedded_miss _ E2 _ miss2, embedded_hit _ E3 _ (q3.mp hit)]
  have miss3 : ¬ InPrefix 128 n.val E3.1 E3.2.1 := fun h => hit3' (by simpa [Std.UScalar.eq_equiv] using q3.mpr h)
  simp only [hit3', ↓reduceIte]
  by_cases hit4' : i3 = 122099644659926101980610560#u128
  · simp only [hit4', ↓reduceIte]
    step as ⟨ i4, h4 ⟩
    refine WP.spec_mono (inner i4 h4) ?_
    intro r hr
    have hit : i3.val = 122099644659926101980610560 := by simpa [Std.UScalar.eq_equiv] using hit4'
    rw [hr, embedded_miss _ E1 _ miss1, embedded_miss _ E2 _ miss2, embedded_miss _ E3 _ miss3, embedded_hit _ E4 _ (q4.mp hit)]
  have miss4 : ¬ InPrefix 128 n.val E4.1 E4.2.1 := fun h => hit4' (by simpa [Std.UScalar.eq_equiv] using q4.mpr h)
  simp only [hit4', ↓reduceIte]
  step as ⟨ i4, h4 ⟩
  have q5 : i4.val = 8194 ↔ InPrefix 128 n.val E5.1 E5.2.1 :=
    shr_prefix_128 n i4 8194 _ 16 (by norm_num [E5, Ipv6]) (by simpa using h4)
  by_cases hit5 : i4 = 8194#u128
  · simp only [hit5, ↓reduceIte]
    step as ⟨ i5, h5 ⟩
    step as ⟨ i6, h6 ⟩
    have hit : i4.val = 8194 := by simpa [Std.UScalar.eq_equiv] using hit5
    have inside5 : EmbeddedV4 n.val 80 = i6.val := by
      rw [h6, UScalar.cast_val_eq, h5]
      simp [EmbeddedV4, Nat.shiftRight_eq_div_pow]
    refine WP.spec_mono (class_number_v4_is i6) ?_
    intro r hr
    rw [hr, embedded_miss _ E1 _ miss1, embedded_miss _ E2 _ miss2, embedded_miss _ E3 _ miss3,
      embedded_miss _ E4 _ miss4, embedded_hit _ E5 _ (q5.mp hit)]
    show _ = ClassOf 32 (EmbeddedV4 n.val 80) DialV4
    rw [inside5]
  have miss5 : ¬ InPrefix 128 n.val E5.1 E5.2.1 := fun h => hit5 (by simpa [Std.UScalar.eq_equiv] using q5.mpr h)
  simp only [hit5, ↓reduceIte]
  refine (WP.spec_ok _).mpr ?_
  rw [embedded_miss _ E1 _ miss1, embedded_miss _ E2 _ miss2, embedded_miss _ E3 _ miss3,
    embedded_miss _ E4 _ miss4, embedded_miss _ E5 _ miss5]
  simp [dial.PUBLIC, EmbeddedClass]

/-- `dial_class_v4` returns the class of the number of the 4 bytes. -/
@[step]
theorem dial_class_v4_is (a : Std.Array Std.U8 4#usize) :
    dial.dial_class_v4 a ⦃ r => r.val = ClassOf 32 (Number a.val) DialV4 ⦄ := by
  unfold dial.dial_class_v4
  step as ⟨ n, h_n ⟩
  rw [← h_n]
  exact class_number_v4_is n

/-- `dial_class_v6` returns the class of the number of the 16 bytes. -/
@[step]
theorem dial_class_v6_is (a : Std.Array Std.U8 16#usize) :
    dial.dial_class_v6 a ⦃ r => r.val = DialClassV6 (Number a.val) ⦄ := by
  unfold dial.dial_class_v6
  step as ⟨ n, h_n ⟩
  rw [← h_n]
  exact class_number_v6_is n

/-- Proof of `TheDialFunctionsAlwaysReturn`: `dial_class_v4_is` and `dial_class_v6_is` say that the functions return. -/
theorem the_dial_functions_always_return : TheDialFunctionsAlwaysReturn :=
  ⟨fun a => WP.spec_mono (dial_class_v4_is a) (fun _ _ => trivial),
   fun a => WP.spec_mono (dial_class_v6_is a) (fun _ _ => trivial)⟩

/-- Proof of `TheDialClassesAreExactly`: `dial_class_v4_is` and `dial_class_v6_is`. -/
theorem the_dial_classes_are_exactly : TheDialClassesAreExactly :=
  ⟨fun a => dial_class_v4_is a, fun a => dial_class_v6_is a⟩

/-- the first form of `Embedded` an address is in is the form it is in (the forms do not overlap) -/
theorem embedded_class_of (n : Nat) (e : Nat × Nat × Nat) (e_in : e ∈ Embedded)
    (in_e : InPrefix 128 n e.1 e.2.1) :
    EmbeddedClass n Embedded = ClassOf 32 (EmbeddedV4 n e.2.2) DialV4 := by
  have other : ∀ f ∈ Embedded, f ≠ e → ¬ InPrefix 128 n f.1 f.2.1 :=
    fun f f_in ne in_f => ne (forms_unique n f e f_in e_in in_f in_e)
  rw [the_forms] at e_in ⊢
  simp only [List.mem_cons, List.not_mem_nil, or_false] at e_in
  have o1 := other E1 (by simp [the_forms])
  have o2 := other E2 (by simp [the_forms])
  have o3 := other E3 (by simp [the_forms])
  have o4 := other E4 (by simp [the_forms])
  have o5 := other E5 (by simp [the_forms])
  rcases e_in with rfl | rfl | rfl | rfl | rfl
  · rw [embedded_hit _ _ _ in_e]
  · rw [embedded_miss _ E1 _ (o1 (by simp [Ipv6])), embedded_hit _ _ _ in_e]
  · rw [embedded_miss _ E1 _ (o1 (by simp [Ipv6])), embedded_miss _ E2 _ (o2 (by simp [Ipv6])), embedded_hit _ _ _ in_e]
  · rw [embedded_miss _ E1 _ (o1 (by simp [Ipv6])), embedded_miss _ E2 _ (o2 (by simp [Ipv6])),
      embedded_miss _ E3 _ (o3 (by simp [Ipv6])), embedded_hit _ _ _ in_e]
  · rw [embedded_miss _ E1 _ (o1 (by simp [Ipv6])), embedded_miss _ E2 _ (o2 (by simp [Ipv6])),
      embedded_miss _ E3 _ (o3 (by simp [Ipv6])), embedded_miss _ E4 _ (o4 (by simp [Ipv6])), embedded_hit _ _ _ in_e]

/-- an address in a form of `Embedded` that is neither `::` nor `::1` is in none of the classes of `DialV6` -/
theorem form_has_no_direct_class (n : Nat) (e : Nat × Nat × Nat) (e_in : e ∈ Embedded)
    (in_e : InPrefix 128 n e.1 e.2.1) (n1 : n ≠ 1) (n0 : n ≠ 0) : ClassOf 128 n DialV6 = 0 := by
  apply no_direct_class _ n1 n0
  all_goals
    rw [the_forms] at e_in
    simp only [List.mem_cons, List.not_mem_nil, or_false] at e_in
    rcases e_in with rfl | rfl | rfl | rfl | rfl <;> simp [InPrefix, Ipv6] at in_e ⊢ <;> omega

/-- Proof of `TheEmbeddedAddressesHaveTheClassOfTheirV4`: the IPv4 address inside is the number of the bytes `b`; `::` is the one form that has a class of its own, and it is the class of 0.0.0.0; every other address of a form has none, so the class of its form is that of the IPv4 address inside. -/
theorem the_embedded_addresses_have_the_class_of_their_v4 : TheEmbeddedAddressesHaveTheClassOfTheirV4 := by
  intro a b e e_in embeds n1
  obtain ⟨in_e, bytes⟩ := embeds
  have length : a.val.length = 16 := by simp
  have inside : Number b.val = EmbeddedV4 (Number a.val) e.2.2 := by
    rw [embedded_v4_is_its_bytes a.val length e e_in, ← bytes]
  step as ⟨ s, h_s ⟩
  step as ⟨ r, h_r ⟩
  rw [Std.UScalar.eq_equiv, h_r, h_s, inside]
  by_cases n0 : Number a.val = 0
  · rw [class_zero _ n0]
    have : EmbeddedV4 (Number a.val) e.2.2 = 0 := by simp [EmbeddedV4, n0]
    rw [this]
    decide +kernel
  · rw [embedded_class _ (form_has_no_direct_class _ e e_in in_e n1 n0), embedded_class_of _ e e_in in_e]

/-- a number that has a class other than 0 in a table is in a prefix of it -/
theorem class_of_ne_zero (bits n : Nat) (l : List (Nat × Nat × Nat)) (ne : ClassOf bits n l ≠ 0) :
    ∃ q ∈ l, InPrefix bits n q.1 q.2.1 := by
  induction l with
  | nil => simp [ClassOf] at ne
  | cons q rest ih =>
    by_cases hit : InPrefix bits n q.1 q.2.1
    · exact ⟨q, by simp, hit⟩
    · rw [class_of_miss _ _ _ _ hit] at ne
      obtain ⟨r, r_in, in_r⟩ := ih ne
      exact ⟨r, by simp [r_in], in_r⟩

/-- a refused IPv4 number is a local one: every prefix of `DialV4` is a prefix of `LocalV4` -/
theorem dial_v4_is_local (n : Nat) (ne : ClassOf 32 n DialV4 ≠ 0) : IsLocalV4 n := by
  obtain ⟨q, q_in, in_q⟩ := class_of_ne_zero _ _ _ ne
  have sub : ∀ q ∈ DialV4, (q.1, q.2.1) ∈ LocalV4 := by
    unfold DialV4 LocalV4; decide +kernel
  exact ⟨(q.1, q.2.1), sub q q_in, in_q⟩

/-- a form of `Embedded` that has a class other than 0 has an IPv4 address inside that has one -/
theorem embedded_ne_zero (n : Nat) (l : List (Nat × Nat × Nat)) (ne : EmbeddedClass n l ≠ 0) :
    ∃ e ∈ l, InPrefix 128 n e.1 e.2.1 ∧ ClassOf 32 (EmbeddedV4 n e.2.2) DialV4 ≠ 0 := by
  induction l with
  | nil => simp [EmbeddedClass] at ne
  | cons e rest ih =>
    by_cases hit : InPrefix 128 n e.1 e.2.1
    · rw [embedded_hit _ _ _ hit] at ne
      exact ⟨e, by simp, hit, ne⟩
    · rw [embedded_miss _ _ _ hit] at ne
      obtain ⟨f, f_in, in_f, ne_f⟩ := ih ne
      exact ⟨f, by simp [f_in], in_f, ne_f⟩

/-- a refused IPv6 number is a local one -/
theorem dial_v6_is_local (n : Nat) (ne : DialClassV6 n ≠ 0) : IsLocalV6 n := by
  unfold DialClassV6 at ne
  by_cases direct : ClassOf 128 n DialV6 ≠ 0
  · obtain ⟨q, q_in, in_q⟩ := class_of_ne_zero _ _ _ direct
    have sub : ∀ q ∈ DialV6, (q.1, q.2.1) ∈ LocalV6 := by
      unfold DialV6 LocalV6; decide +kernel
    exact Or.inl ⟨(q.1, q.2.1), sub q q_in, in_q⟩
  · simp only [direct, ↓reduceIte] at ne
    obtain ⟨e, e_in, in_e, ne_e⟩ := embedded_ne_zero _ _ ne
    exact Or.inr ⟨e, e_in, in_e, dial_v4_is_local _ ne_e⟩

/-- Proof of `WhatIsRefusedIsLocal`: from the two lemmas above and `local_v4_is`, `local_v6_is`. -/
theorem what_is_refused_is_local : WhatIsRefusedIsLocal := by
  constructor
  · intro a
    step as ⟨ c, h_c ⟩
    step as ⟨ l, h_l ⟩
    rename_i ne
    exact h_l.mpr (dial_v4_is_local _ (by rw [← h_c]; exact ne))
  · intro a
    step as ⟨ c, h_c ⟩
    step as ⟨ l, h_l ⟩
    rename_i ne
    exact h_l.mpr (dial_v6_is_local _ (by rw [← h_c]; exact ne))

/-- Proof of `TheDialExamples`: the exact class of `TheDialClassesAreExactly`, and `decide` computes the class of each number of the lists (the kernel does the arithmetic). -/
theorem the_dial_examples : TheDialExamples := by
  constructor
  · intro a
    refine WP.spec_mono (dial_class_v4_is a) ?_
    intro r same
    rw [same]
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
    · intro listed; revert listed; generalize Number a.val = n; revert n; decide +kernel
    · intro h; rw [h]; decide +kernel
    · intro h; rw [h]; decide +kernel
    · intro h; rw [h]; decide +kernel
    · intro h; rw [h]; decide +kernel
    · intro listed; revert listed; generalize Number a.val = n; revert n; decide +kernel
  · intro a
    refine WP.spec_mono (dial_class_v6_is a) ?_
    intro r same
    rw [same]
    refine ⟨?_, ?_, ?_, ?_, ?_⟩
    · intro listed; revert listed; generalize Number a.val = n; revert n; decide +kernel
    · intro listed; revert listed; generalize Number a.val = n; revert n; decide +kernel
    · intro h; rw [h]; decide +kernel
    · intro listed; revert listed; generalize Number a.val = n; revert n; decide +kernel
    · intro h; rw [h]; decide +kernel

end AddrCore
