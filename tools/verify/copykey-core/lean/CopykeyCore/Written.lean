-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: each function of the core returns and appends exactly the bytes Spec.lean
-- says, when the `Vec` can hold them.
-- Read before this file: Spec.lean.
-- Notation: `Writes m e` is "the call `m`, given a `Vec` that can hold `e` more bytes, returns it
-- with `e` appended".
import CopykeyCore.Spec

open Aeneas Aeneas.Std Result ControlFlow velarx_copykey_core

namespace CopykeyCore

set_option linter.unusedSimpArgs false
set_option linter.unusedVariables false

def Writes (m : alloc.vec.Vec Std.U8 → Result (alloc.vec.Vec Std.U8)) (e : List Nat) : Prop :=
  ∀ o : alloc.vec.Vec Std.U8, o.val.length + e.length ≤ Std.Usize.max →
    m o ⦃ r => Bytes r.val = Bytes o.val ++ e ⦄

theorem Writes.of {f g : alloc.vec.Vec Std.U8 → Result (alloc.vec.Vec Std.U8)} {a : List Nat}
    (hg : Writes g a) (same : ∀ o, f o = g o) {b : List Nat} (bytes : a = b) : Writes f b := by
  subst bytes
  intro o room
  rw [same o]
  exact hg o room

theorem bytes_length (l : List Std.U8) : (Bytes l).length = l.length := by simp [Bytes]

theorem bytes_append (a b : List Std.U8) : Bytes (a ++ b) = Bytes a ++ Bytes b := by simp [Bytes]

theorem le_length (w v : Nat) : (le w v).length = w := by
  induction w generalizing v with
  | zero => rfl
  | succ w ih => simp [le, ih]

/-- One call after another appends what the first and then what the second appends. -/
theorem Writes.seq {f g : alloc.vec.Vec Std.U8 → Result (alloc.vec.Vec Std.U8)} {a b : List Nat}
    (hf : Writes f a) (hg : Writes g b) : Writes (fun o => f o >>= g) (a ++ b) := by
  intro o room
  rw [List.length_append] at room
  apply WP.spec_bind (hf o (by omega))
  intro r written
  have len := congrArg List.length written
  simp only [bytes_length, List.length_append] at len
  refine WP.spec_mono (hg r (by omega)) ?_
  intro r' written'
  rw [written', written, List.append_assoc]

/-- A call that appends, and then what comes after it. -/
theorem Writes.step {f : alloc.vec.Vec Std.U8 → Result (alloc.vec.Vec Std.U8)} {a : List Nat}
    (hf : Writes f a) (o : alloc.vec.Vec Std.U8) (room : o.val.length + a.length ≤ Std.Usize.max)
    {β : Type} {k : alloc.vec.Vec Std.U8 → Result β} {Q : β → Prop}
    (h : ∀ r : alloc.vec.Vec Std.U8, Bytes r.val = Bytes o.val ++ a → k r ⦃ x => Q x ⦄) :
    (f o >>= k) ⦃ x => Q x ⦄ :=
  WP.spec_bind (hf o room) h

theorem push_writes (x : Std.U8) : Writes (fun o => alloc.vec.Vec.push o x) [x.val] := by
  intro o room
  simp only [List.length_singleton] at room
  step with (alloc.vec.Vec.push_spec o x (by omega)) as ⟨ r, r_post ⟩
  simp [r_post, Bytes]

theorem put_tag_writes (t : Std.U8) : Writes (fun o => put_tag o t) [t.val] := by
  unfold put_tag
  exact push_writes t

theorem put_bool_writes (b : Bool) : Writes (fun o => put_bool o b) (EncBool b) := by
  unfold put_bool EncBool
  cases b
  · exact push_writes 0#u8
  · exact push_writes 1#u8

theorem put_le_writes (v : Std.U64) (w : Std.Usize) :
    Writes (fun o => put_le o v w) (le w.val v.val) := by
  intro o0 room
  rw [le_length] at room
  unfold put_le put_le_loop
  apply loop.spec_decr_nat
    (fun (q : alloc.vec.Vec Std.U8 × Std.U64 × Std.Usize) => w.val - q.2.2.val)
    (fun (q : alloc.vec.Vec Std.U8 × Std.U64 × Std.Usize) =>
      q.2.2.val ≤ w.val ∧
      Bytes q.1.val ++ le (w.val - q.2.2.val) q.2.1.val = Bytes o0.val ++ le w.val v.val)
  · rintro ⟨o, rest, i⟩ ⟨ile, same⟩
    simp only [put_le_loop.body] at ile same ⊢
    split
    · rename_i below
      have below' : i.val < w.val := by scalar_tac
      have len := congrArg List.length same
      simp only [List.length_append, bytes_length, le_length] at len
      step as ⟨ i1, i1_post ⟩
      step as ⟨ i2, i2_post ⟩
      step with (alloc.vec.Vec.push_spec o i2 (by omega)) as ⟨ o1, o1_post ⟩
      step as ⟨ rest1, rest1_post ⟩
      step as ⟨ i3, i3_post ⟩
      suffices last : Bytes o1.val ++ le (w.val - i3.val) rest1.val = Bytes o0.val ++ le w.val v.val by
        and_intros
        all_goals omega
      have step_of : w.val - i.val = (w.val - i3.val) + 1 := by omega
      have digit : i2.val = rest.val % 256 := by
        have : i1.val = rest.val % 256 := by simp [i1_post]
        have small : i1.val < 256 := by omega
        rw [i2_post]
        simp [UScalar.cast_val_eq, this]
      have shifted : rest1.val = rest.val / 256 := by simp [rest1_post]
      rw [← same, step_of]
      simp [o1_post, Bytes, le, digit, shifted]
    · rename_i notbelow
      have : i.val = w.val := by scalar_tac
      simp only [WP.spec_ok]
      simpa [this, le] using same
  · simp

theorem put_u32_writes (v : Std.U32) : Writes (fun o => put_u32 o v) (EncU32 v) := by
  intro o room
  unfold put_u32 EncU32
  step as ⟨ i, i_post ⟩
  have same : i.val = v.val := by
    rw [i_post]
    simp [UScalar.cast_val_eq]
    scalar_tac
  have written := put_le_writes i 4#usize o (by simpa [EncU32, le_length] using room)
  simpa [same] using written

theorem put_u64_writes (v : Std.U64) : Writes (fun o => put_u64 o v) (EncU64 v) := by
  intro o room
  unfold put_u64 EncU64
  have written := put_le_writes v 8#usize o (by simpa [EncU64, le_length] using room)
  simpa using written

theorem usize_max_bound : Std.Usize.max ≤ 18446744073709551615 := by
  rcases System.Platform.numBits_eq with h | h <;>
    simp [Std.Usize.max, Std.Usize.numBits, UScalarTy.numBits, h]

theorem usize_fits (n : Std.Usize) : n.val < 2 ^ 64 := by
  have h := usize_max_bound
  have : n.val ≤ Std.Usize.max := by scalar_tac
  omega

/-- A length written as a `u64` is the length (a `usize` fits in one), and then what follows. -/
theorem put_length_writes {α : Type} (n : Std.Usize) (l : List α) (is : n.val = l.length)
    {g : alloc.vec.Vec Std.U8 → Result (alloc.vec.Vec Std.U8)} {e : List Nat} (hg : Writes g e) :
    Writes (fun o => do
      let i ← lift (UScalar.cast .U64 n)
      let o1 ← put_u64 o i
      g o1) (le 8 l.length ++ e) := by
  intro o room
  rw [List.length_append] at room
  step as ⟨ i, i_post ⟩
  have same : i.val = l.length := by
    rw [i_post, ← is]
    simp only [UScalar.cast_val_eq]
    exact Nat.mod_eq_of_lt (usize_fits n)
  have head : EncU64 i = le 8 l.length := by simp [EncU64, same]
  have size : (EncU64 i).length = (le 8 l.length).length := by rw [head]
  refine (put_u64_writes i).step o (by omega) (fun r written => ?_)
  have len := congrArg List.length written
  simp only [bytes_length, List.length_append] at len
  refine WP.spec_mono (hg r (by omega)) ?_
  intro r' written'
  rw [written', written, head, List.append_assoc]

/-- A loop that goes over a list and appends the bytes of each element appends those of all. -/
theorem walk_loop {α : Type} (l : List α) (enc : α → List Nat)
    (body : alloc.vec.Vec Std.U8 × Std.Usize →
      Result (ControlFlow (alloc.vec.Vec Std.U8 × Std.Usize) (alloc.vec.Vec Std.U8)))
    (one : ∀ (o : alloc.vec.Vec Std.U8) (i : Std.Usize) (h : i.val < l.length),
      o.val.length + (enc l[i.val]).length ≤ Std.Usize.max →
      body (o, i) ⦃ c => ∃ o' i', c = cont (o', i') ∧
        Bytes o'.val = Bytes o.val ++ enc l[i.val] ∧ i'.val = i.val + 1 ⦄)
    (stop : ∀ (o : alloc.vec.Vec Std.U8) (i : Std.Usize), ¬ i.val < l.length →
      body (o, i) ⦃ c => c = done o ⦄) :
    Writes (fun o => loop body (o, 0#usize)) (l.map enc).flatten := by
  intro o0 room
  apply loop.spec_decr_nat
    (fun (q : alloc.vec.Vec Std.U8 × Std.Usize) => l.length - q.2.val)
    (fun (q : alloc.vec.Vec Std.U8 × Std.Usize) =>
      q.2.val ≤ l.length ∧ Bytes q.1.val = Bytes o0.val ++ ((l.take q.2.val).map enc).flatten)
  · rintro ⟨o, i⟩ ⟨ile, written⟩
    simp only at ile written ⊢
    by_cases h : i.val < l.length
    · have next : ((l.take (i.val + 1)).map enc).flatten
          = ((l.take i.val).map enc).flatten ++ enc l[i.val] := by
        rw [List.take_add_one, List.getElem?_eq_getElem h]
        simp only [Option.toList_some, List.map_append, List.flatten_append, List.map_cons,
          List.map_nil, List.flatten_cons, List.flatten_nil, List.append_nil]
      have whole : (l.map enc).flatten
          = ((l.take (i.val + 1)).map enc).flatten ++ ((l.drop (i.val + 1)).map enc).flatten := by
        rw [← List.flatten_append, ← List.map_append, List.take_append_drop]
      have len := congrArg List.length written
      simp only [bytes_length, List.length_append] at len
      have total := congrArg List.length whole
      rw [next] at total
      simp only [List.length_append] at total
      refine WP.spec_mono (one o i h (by omega)) ?_
      rintro c ⟨o', i', rfl, more, up⟩
      simp only
      and_intros
      all_goals first | omega | (rw [up, next, more, written, List.append_assoc])
    · refine WP.spec_mono (stop o i h) ?_
      rintro c rfl
      have : i.val = l.length := by omega
      simpa [this] using written
  · simp

theorem flatten_singles (l : List Std.U8) : (l.map (fun b => [b.val])).flatten = Bytes l := by
  induction l with
  | nil => rfl
  | cons x xs ih => simp [Bytes] at ih ⊢; exact ih

theorem put_bytes_writes (s : Slice Std.U8) :
    Writes (fun o => put_bytes o s) (le 8 s.val.length ++ Bytes s.val) := by
  have len := Slice.len_val s
  have walk : Writes (fun o => put_bytes_loop o s 0#usize) (Bytes s.val) := by
    rw [← flatten_singles]
    unfold put_bytes_loop
    apply walk_loop
    · intro o i h room
      simp only [put_bytes_loop.body, List.length_singleton] at room ⊢
      have below : i < Slice.len s := by scalar_tac
      simp only [below, ↓reduceIte]
      step as ⟨ b, b_post ⟩
      step with (alloc.vec.Vec.push_spec o b (by omega)) as ⟨ o1, o1_post ⟩
      step as ⟨ i3, i3_post ⟩
      simp [o1_post, b_post, Bytes, i3_post]
    · intro o i h
      have notbelow : ¬ i < Slice.len s := by scalar_tac
      simp [put_bytes_loop.body, notbelow]
  refine Writes.of (put_length_writes (Slice.len s) s.val len walk) (fun o => by unfold put_bytes; rfl) ?_
  simp [EncParams, EncRecord, EncAttrs, EncList, EncOpt, EncOwner, alloc.vec.Vec.deref]

theorem put_vec_writes (v : alloc.vec.Vec Std.U8) :
    Writes (fun o => put_bytes o (alloc.vec.Vec.deref v)) (EncBytes v) := by
  have h := put_bytes_writes (alloc.vec.Vec.deref v)
  simpa [EncBytes, alloc.vec.Vec.deref] using h

/-- An empty sequence of calls appends nothing: used to read the optional values. -/
theorem put_opt_u32_writes (x : Option Std.U32) :
    Writes (fun o => put_opt_u32 o x) (EncOpt EncU32 x) := by
  cases x with
  | none => simpa [put_opt_u32, EncOpt] using put_tag_writes 0#u8
  | some v =>
    refine Writes.of (Writes.seq (put_tag_writes 1#u8) (put_u32_writes v)) (fun o => by unfold put_opt_u32; rfl) ?_
    simp [EncParams, EncRecord, EncAttrs, EncList, EncOpt, EncOwner, alloc.vec.Vec.deref]

theorem put_opt_u64_writes (x : Option Std.U64) :
    Writes (fun o => put_opt_u64 o x) (EncOpt EncU64 x) := by
  cases x with
  | none => simpa [put_opt_u64, EncOpt] using put_tag_writes 0#u8
  | some v =>
    refine Writes.of (Writes.seq (put_tag_writes 1#u8) (put_u64_writes v)) (fun o => by unfold put_opt_u64; rfl) ?_
    simp [EncParams, EncRecord, EncAttrs, EncList, EncOpt, EncOwner, alloc.vec.Vec.deref]

theorem put_owner_writes (x : Option Owner) :
    Writes (fun o => put_owner o x) (EncOpt EncOwner x) := by
  cases x with
  | none => simpa [put_owner, EncOpt] using put_tag_writes 0#u8
  | some w =>
    have h := Writes.seq (put_tag_writes 1#u8)
      (Writes.seq (put_u32_writes w.uid) (put_u32_writes w.gid))
    refine Writes.of h (fun o => by unfold put_owner; rfl) ?_
    simp [EncParams, EncRecord, EncAttrs, EncList, EncOpt, EncOwner, alloc.vec.Vec.deref]

theorem put_xattrs_writes (s : Slice Xattr) :
    Writes (fun o => put_xattrs o s) (le 8 s.val.length ++ (s.val.map EncXattr).flatten) := by
  have len := Slice.len_val s
  have walk : Writes (fun o => put_xattrs_loop o s 0#usize) (s.val.map EncXattr).flatten := by
    unfold put_xattrs_loop
    apply walk_loop
    · intro o i h room
      have below : i < Slice.len s := by scalar_tac
      simp only [put_xattrs_loop.body, below, ↓reduceIte]
      step as ⟨ x, x_post ⟩
      subst x_post
      have both := Writes.seq (put_vec_writes (s.val[i.val]).«name») (put_vec_writes (s.val[i.val]).value)
      have run := both.step o room (k := fun r => do
          let i2 ← i + 1#usize
          ok (cont (r, i2) : ControlFlow (alloc.vec.Vec Std.U8 × Std.Usize) (alloc.vec.Vec Std.U8)))
        (Q := fun c => ∃ o' i', c = cont (o', i') ∧ Bytes o'.val = Bytes o.val ++ EncXattr (s.val[i.val]) ∧
          i'.val = i.val + 1)
        (fun r written => by
          step as ⟨ i2, i2_post ⟩
          exact ⟨r, i2, rfl, written, i2_post⟩)
      simp only [bind_assoc_eq] at run ⊢
      exact run
    · intro o i h
      have notbelow : ¬ i < Slice.len s := by scalar_tac
      simp [put_xattrs_loop.body, notbelow]
  refine Writes.of (put_length_writes (Slice.len s) s.val len walk) (fun o => by unfold put_xattrs; rfl) ?_
  simp [EncParams, EncRecord, EncAttrs, EncList, EncOpt, EncOwner, alloc.vec.Vec.deref]

theorem put_attrs_writes (a : Attrs) : Writes (fun o => put_attrs o a) (EncAttrs a) := by
  have h := Writes.seq (put_u32_writes a.mode)
    (Writes.seq (put_owner_writes a.owner) (put_xattrs_writes (alloc.vec.Vec.deref a.xattrs)))
  refine Writes.of h (fun o => by unfold put_attrs; rfl) ?_
  simp [EncParams, EncRecord, EncAttrs, EncList, EncOpt, EncOwner, alloc.vec.Vec.deref]

theorem put_opt_attrs_writes (x : Option Attrs) :
    Writes (fun o => put_opt_attrs o x) (EncOpt EncAttrs x) := by
  cases x with
  | none => simpa [put_opt_attrs, EncOpt] using put_tag_writes 0#u8
  | some a =>
    refine Writes.of (Writes.seq (put_tag_writes 1#u8) (put_attrs_writes a)) (fun o => by unfold put_opt_attrs; rfl) ?_
    simp [EncParams, EncRecord, EncAttrs, EncList, EncOpt, EncOwner, alloc.vec.Vec.deref]

theorem put_items_writes (s : Slice Item) :
    Writes (fun o => put_items o s) (le 8 s.val.length ++ (s.val.map EncItem).flatten) := by
  have len := Slice.len_val s
  have walk : Writes (fun o => put_items_loop o s 0#usize) (s.val.map EncItem).flatten := by
    unfold put_items_loop
    apply walk_loop
    · intro o i h room
      have below : i < Slice.len s := by scalar_tac
      simp only [put_items_loop.body, below, ↓reduceIte]
      step as ⟨ x, x_post ⟩
      subst x_post
      have all := Writes.seq (put_vec_writes (s.val[i.val]).src)
        (Writes.seq (put_bool_writes (s.val[i.val]).literal)
          (Writes.seq (put_vec_writes (s.val[i.val]).dst)
            (Writes.seq (put_bool_writes (s.val[i.val]).dest_dir) (put_opt_u64_writes (s.val[i.val]).pivot))))
      have run := all.step o room (k := fun r => do
          let i2 ← i + 1#usize
          ok (cont (r, i2) : ControlFlow (alloc.vec.Vec Std.U8 × Std.Usize) (alloc.vec.Vec Std.U8)))
        (Q := fun c => ∃ o' i', c = cont (o', i') ∧ Bytes o'.val = Bytes o.val ++ EncItem (s.val[i.val]) ∧
          i'.val = i.val + 1)
        (fun r written => by
          step as ⟨ i2, i2_post ⟩
          exact ⟨r, i2, rfl, written, i2_post⟩)
      simp only [bind_assoc_eq] at run ⊢
      exact run
    · intro o i h
      have notbelow : ¬ i < Slice.len s := by scalar_tac
      simp [put_items_loop.body, notbelow]
  refine Writes.of (put_length_writes (Slice.len s) s.val len walk) (fun o => by unfold put_items; rfl) ?_
  simp [EncParams, EncRecord, EncAttrs, EncList, EncOpt, EncOwner, alloc.vec.Vec.deref]

theorem put_parents_writes (s : Slice ParentDir) :
    Writes (fun o => put_parents o s) (le 8 s.val.length ++ (s.val.map EncParent).flatten) := by
  have len := Slice.len_val s
  have walk : Writes (fun o => put_parents_loop o s 0#usize) (s.val.map EncParent).flatten := by
    unfold put_parents_loop
    apply walk_loop
    · intro o i h room
      have below : i < Slice.len s := by scalar_tac
      simp only [put_parents_loop.body, below, ↓reduceIte]
      step as ⟨ x, x_post ⟩
      subst x_post
      have all := Writes.seq (put_vec_writes (s.val[i.val]).path)
        (Writes.seq (put_u32_writes (s.val[i.val]).mode)
          (Writes.seq (put_u32_writes (s.val[i.val]).uid)
            (Writes.seq (put_u32_writes (s.val[i.val]).gid) (put_u64_writes (s.val[i.val]).mtime))))
      have run := all.step o room (k := fun r => do
          let i2 ← i + 1#usize
          ok (cont (r, i2) : ControlFlow (alloc.vec.Vec Std.U8 × Std.Usize) (alloc.vec.Vec Std.U8)))
        (Q := fun c => ∃ o' i', c = cont (o', i') ∧ Bytes o'.val = Bytes o.val ++ EncParent (s.val[i.val]) ∧
          i'.val = i.val + 1)
        (fun r written => by
          step as ⟨ i2, i2_post ⟩
          exact ⟨r, i2, rfl, written, i2_post⟩)
      simp only [bind_assoc_eq] at run ⊢
      exact run
    · intro o i h
      have notbelow : ¬ i < Slice.len s := by scalar_tac
      simp [put_parents_loop.body, notbelow]
  refine Writes.of (put_length_writes (Slice.len s) s.val len walk) (fun o => by unfold put_parents; rfl) ?_
  simp [EncParams, EncRecord, EncAttrs, EncList, EncOpt, EncOwner, alloc.vec.Vec.deref]

theorem put_texts_writes (s : Slice (alloc.vec.Vec Std.U8)) :
    Writes (fun o => put_texts o s) (le 8 s.val.length ++ (s.val.map EncBytes).flatten) := by
  have len := Slice.len_val s
  have walk : Writes (fun o => put_texts_loop o s 0#usize) (s.val.map EncBytes).flatten := by
    unfold put_texts_loop
    apply walk_loop
    · intro o i h room
      have below : i < Slice.len s := by scalar_tac
      simp only [put_texts_loop.body, below, ↓reduceIte]
      step as ⟨ x, x_post ⟩
      subst x_post
      have run := (put_vec_writes (s.val[i.val])).step o room (k := fun r => do
          let i2 ← i + 1#usize
          ok (cont (r, i2) : ControlFlow (alloc.vec.Vec Std.U8 × Std.Usize) (alloc.vec.Vec Std.U8)))
        (Q := fun c => ∃ o' i', c = cont (o', i') ∧ Bytes o'.val = Bytes o.val ++ EncBytes (s.val[i.val]) ∧
          i'.val = i.val + 1)
        (fun r written => by
          step as ⟨ i2, i2_post ⟩
          exact ⟨r, i2, rfl, written, i2_post⟩)
      exact run
    · intro o i h
      have notbelow : ¬ i < Slice.len s := by scalar_tac
      simp [put_texts_loop.body, notbelow]
  refine Writes.of (put_length_writes (Slice.len s) s.val len walk) (fun o => by unfold put_texts; rfl) ?_
  simp [EncParams, EncRecord, EncAttrs, EncList, EncOpt, EncOwner, alloc.vec.Vec.deref]

theorem encode_params_writes (p : Params) :
    Writes (fun o => encode_params p o) (EncParams p) := by
  have h := Writes.seq (put_bool_writes p.image)
    (Writes.seq (put_bool_writes p.add)
    (Writes.seq (put_bool_writes p.mounted)
    (Writes.seq (put_owner_writes p.chown)
    (Writes.seq (put_opt_u32_writes p.chmod)
    (Writes.seq (put_items_writes (alloc.vec.Vec.deref p.items))
    (Writes.seq (put_parents_writes (alloc.vec.Vec.deref p.parents))
    (Writes.seq (put_texts_writes (alloc.vec.Vec.deref p.ignore))
      (put_texts_writes (alloc.vec.Vec.deref p.exclude)))))))))
  refine Writes.of h (fun o => by unfold encode_params; rfl) ?_
  simp [EncParams, EncRecord, EncAttrs, EncList, EncOpt, EncOwner, alloc.vec.Vec.deref]

theorem encode_block_head_writes (offset len : Std.U64) :
    Writes (fun o => encode_block_head offset len o) (EncU64 offset ++ EncU64 len) := by
  have h := Writes.seq (put_u64_writes offset) (put_u64_writes len)
  exact Writes.of h (fun o => by unfold encode_block_head; rfl) rfl

theorem encode_record_writes (rec : Record) :
    Writes (fun o => encode_record rec o) (EncRecord rec) := by
  cases rec with
  | Source found =>
    refine Writes.of (Writes.seq (put_tag_writes 0#u8) (put_u64_writes found)) (fun o => by unfold encode_record; rfl) ?_
    simp [EncParams, EncRecord, EncAttrs, EncList, EncOpt, EncOwner, alloc.vec.Vec.deref]
  | Parent nm attrs =>
    refine Writes.of (Writes.seq (put_tag_writes 1#u8) (Writes.seq (put_vec_writes nm) (put_attrs_writes attrs))) (fun o => by unfold encode_record; rfl) ?_
    simp [EncParams, EncRecord, EncAttrs, EncList, EncOpt, EncOwner, alloc.vec.Vec.deref]
  | File nm attrs size content =>
    refine Writes.of (Writes.seq (put_tag_writes 2#u8) (Writes.seq (put_vec_writes nm)
          (Writes.seq (put_attrs_writes attrs)
            (Writes.seq (put_u64_writes size) (put_vec_writes content))))) (fun o => by unfold encode_record; rfl) ?_
    simp [EncParams, EncRecord, EncAttrs, EncList, EncOpt, EncOwner, alloc.vec.Vec.deref]
  | HardLink nm first =>
    refine Writes.of (Writes.seq (put_tag_writes 3#u8) (Writes.seq (put_vec_writes nm) (put_u64_writes first))) (fun o => by unfold encode_record; rfl) ?_
    simp [EncParams, EncRecord, EncAttrs, EncList, EncOpt, EncOwner, alloc.vec.Vec.deref]
  | Symlink nm attrs target =>
    refine Writes.of (Writes.seq (put_tag_writes 4#u8) (Writes.seq (put_vec_writes nm)
          (Writes.seq (put_attrs_writes attrs) (put_vec_writes target)))) (fun o => by unfold encode_record; rfl) ?_
    simp [EncParams, EncRecord, EncAttrs, EncList, EncOpt, EncOwner, alloc.vec.Vec.deref]
  | Fifo nm attrs =>
    refine Writes.of (Writes.seq (put_tag_writes 5#u8) (Writes.seq (put_vec_writes nm) (put_attrs_writes attrs))) (fun o => by unfold encode_record; rfl) ?_
    simp [EncParams, EncRecord, EncAttrs, EncList, EncOpt, EncOwner, alloc.vec.Vec.deref]
  | Dir nm attrs taken_back =>
    refine Writes.of (Writes.seq (put_tag_writes 6#u8) (Writes.seq (put_vec_writes nm)
          (Writes.seq (put_opt_attrs_writes attrs) (put_bool_writes taken_back)))) (fun o => by unfold encode_record; rfl) ?_
    simp [EncParams, EncRecord, EncAttrs, EncList, EncOpt, EncOwner, alloc.vec.Vec.deref]
  | End =>
    refine Writes.of (put_tag_writes 7#u8) (fun o => by unfold encode_record; rfl) ?_
    simp [EncRecord]
  | Other nm attrs rdev =>
    refine Writes.of (Writes.seq (put_tag_writes 8#u8) (Writes.seq (put_vec_writes nm)
          (Writes.seq (put_attrs_writes attrs) (put_u64_writes rdev)))) (fun o => by unfold encode_record; rfl) ?_
    simp [EncParams, EncRecord, EncAttrs, EncList, EncOpt, EncOwner, alloc.vec.Vec.deref]

end CopykeyCore
