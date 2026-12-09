-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: `packets` does not refuse data that is well formed.  Given the packets that
-- `PacketsRun` reads from the data (old or new format, any length form, partial lengths), and at
-- most `MAX_PACKETS` pieces in all, `old`, `new` (with its loop) and `packets` (with its loop)
-- return them, and nothing else.
--
-- Why it is needed: the claims of Packet.lean say what an accepted packet is; a reader that
-- refused every packet but the simplest ones would satisfy them.  These say that no packet the
-- RFC describes is refused, and so, with those, that `packets` accepts exactly the data
-- `PacketsRun` reads.
--
-- Read before this file: Packet.lean and PacketHeader.lean (the same functions, from the other side:
-- what an accepted answer is).
--
-- Notation: as in Packet.lean.  A loop keeps in `NewAccepts` (for `new`) and `PacketsAccepts` (for
-- `packets`) what has been read and what is left to read; the left part is a `PieceChain` or a
-- `PacketsRun` from where the loop is, so each turn takes the first of what is left.
import SigparseCore.Packet
open Aeneas Aeneas.Std Result velarx_sigparse_core
namespace SigparseCore

/-- A length found at `p` means there is a byte at `p`. -/
theorem piece_length_inside (bytes : List Std.U8) (p tag : Nat) (found : Nat × Nat × Bool)
    (is_found : PieceLengthAt bytes p tag = some found) : p < bytes.length := by
  by_contra not_inside
  have none_there : bytes[p]? = none := List.getElem?_eq_none (by omega)
  simp [PieceLengthAt, none_there] at is_found

/-- A chain of pieces is not empty: it has at least one piece. -/
theorem chain_not_empty (bytes : List Std.U8) (tag p : Nat) (pieces : List (Nat × Nat))
    (q : Nat) (last : Bool) (chain : PieceChain bytes tag p pieces q last) : 1 ≤ pieces.length := by
  cases pieces with
  | nil => exact absurd chain (by simp [PieceChain])
  | cons piece rest => simp

/-- The first piece of a chain: the length at `p` puts it, inside the data; if that length is not
partial it is the only piece and ends at `q`, and if it is the rest is a chain from where it ends. -/
theorem chain_first (bytes : List Std.U8) (tag p : Nat) (piece : Nat × Nat)
    (rest : List (Nat × Nat)) (q : Nat) (chain : PieceChain bytes tag p (piece :: rest) q false) :
    ∃ len begin_ cut, PieceLengthAt bytes p tag = some (len, begin_, cut) ∧
      piece = (begin_, len) ∧ begin_ + len ≤ bytes.length ∧
      (cut = false → rest = [] ∧ q = begin_ + len) ∧
      (cut = true → PieceChain bytes tag (begin_ + len) rest q false) := by
  cases rest with
  | nil =>
    obtain ⟨len, begin_, found, piece_is, inside, q_is⟩ := chain
    exact ⟨len, begin_, false, found, piece_is, inside, fun _ => ⟨rfl, q_is⟩, by simp⟩
  | cons more rest' =>
    obtain ⟨len, begin_, found, piece_is, inside, chain'⟩ := chain
    exact ⟨len, begin_, true, found, piece_is, inside, by simp, fun _ => chain'⟩

/-- The pieces of two lists of packets together are those of the one and of the other. -/
theorem total_pieces_append (first second : List (Nat × List (Nat × Nat))) :
    TotalPieces (first ++ second) = TotalPieces first + TotalPieces second := by
  simp [TotalPieces, List.sum_append]

/-- The pieces `TotalPieces` counts in the parts of some packets are the pieces `Pieces` lists. -/
theorem total_pieces_of_packets (packets : List packet.Packet) :
    TotalPieces (packets.map PacketParts) = (Pieces packets).length := by
  induction packets with
  | nil => simp [TotalPieces, Pieces]
  | cons first rest ih =>
    have head : TotalPieces (PacketParts first :: rest.map PacketParts) =
        (PacketParts first).2.length + TotalPieces (rest.map PacketParts) := by
      simp [TotalPieces]
    rw [List.map_cons, head, ih]
    simp only [Pieces, PacketParts, List.length_cons, List.length_append, List.length_map]
    omega

/-- `old` reads an old format packet whose length `OldLengthAt` finds, inside the data: it returns
the packet the header says, and the offset where the body ends. -/
theorem old_accepts (data : Slice Std.U8) (start : Std.Usize) (first : Std.U8)
    (inside : start.val < data.val.length) (len begin_ : Nat)
    (found : OldLengthAt data.val (start.val + 1) first = some (len, begin_))
    (fits : begin_ + len ≤ data.val.length) :
    packet.old data start first ⦃ r => ∃ pk next, r = core.result.Result.Ok (pk, next) ∧
      PacketParts pk = (first.val / 4 % 16, [(begin_, len)]) ∧ next.val = begin_ + len ⦄ := by
  unfold packet.old
  have := data.property
  step as ⟨ at_, hat ⟩
  step with old_length_exact as ⟨ r, ok_case, err_case ⟩
  cases r with
  | Ok found' =>
    obtain ⟨len', begin'⟩ := found'
    simp only [core.result.Result.Insts.CoreOpsTry.branch, Std.bind_ok]
    have lengths := ok_case len' begin' rfl
    rw [hat, found] at lengths
    simp only [Option.some.injEq, Prod.mk.injEq] at lengths
    obtain ⟨len_is, begin_is⟩ := lengths
    step with take_gives_the_span as ⟨ r, taken, refused ⟩
    cases r with
    | Ok piece =>
      obtain ⟨off_is, len_is', fits'⟩ := taken piece rfl
      step as ⟨ shifted, hshifted ⟩
      step as ⟨ tag, htag ⟩
      step with span_end_is_the_sum as ⟨ stop, hstop ⟩
      have off_val := congrArg UScalar.val off_is
      have len_val := congrArg UScalar.val len_is'
      have tag_is : tag.val = first.val / 4 % 16 := by
        rw [htag]; exact old_tag_bits first shifted hshifted
      refine ⟨_, _, rfl, ?_, by omega⟩
      simp [PacketParts, alloc.vec.Vec.new, tag_is, off_val, len_val]
      omega
    | Err e =>
      have := refused e rfl
      omega
  | Err e =>
    have := err_case e rfl
    rw [hat, found] at this
    simp at this

/-- What the loop of `new` knows at each turn when no length is wrong: `pieces` (the pieces the
header is followed by, the chain of lengths that `PieceChain` reads up to `q`) are what was read
(`read`: the body and the further pieces held) and what is left (`rest`); `at_` is where what is
left begins, and is within the data; there is room for all the pieces; and the loop is only done
when nothing is left. -/
def NewAccepts (data : Slice Std.U8) (tag : Std.U8) (room : Std.Usize) (pieces : List (Nat × Nat))
    (q : Nat) (at_ : Std.Usize) (body : Span) (more : alloc.vec.Vec Span) (have_ done : Bool) :
    Prop :=
  at_.val ≤ data.val.length ∧ pieces.length ≤ room.val ∧
  ∃ read rest, pieces = read ++ rest ∧
    (have_ = true → read = (body.off.val, body.len.val) ::
      more.val.map (fun span => (span.off.val, span.len.val))) ∧
    (have_ = false → read = [] ∧ more.val = []) ∧
    (done = false → PieceChain data.val tag.val at_.val rest q false) ∧
    (done = true → rest = [] ∧ at_.val = q ∧ have_ = true)

/-- The loop of `new` does not refuse the pieces of a chain: given the chain from `at_` that is
left, it ends with no refusal, at `q`, and the pieces it holds are those of the chain. -/
theorem new_loop_accepts (data : Slice Std.U8) (room : Std.Usize) (tag : Std.U8)
    (pieces : List (Nat × Nat)) (q : Nat) (at_ : Std.Usize) (body : Span)
    (more : alloc.vec.Vec Span) (have_ done1 : Bool)
    (accepts : NewAccepts data tag room pieces q at_ body more have_ done1) :
    packet.new_loop data room tag at_ body more have_ none done1 ⦃ r =>
      r.2.2.2 = none ∧ r.1.val = q ∧ (PacketParts ⟨tag, r.2.1, r.2.2.1⟩).2 = pieces ⦄ := by
  unfold packet.new_loop
  apply loop.spec_decr_nat
    (fun q => 2 * (data.val.length - q.1.val) + (if q.2.2.2.2.1.isNone then 1 else 0))
    (fun st => st.2.2.2.2.1 = none ∧
      NewAccepts data tag room pieces q st.1 st.2.1 st.2.2.1 st.2.2.2.1 st.2.2.2.2.2)
  · rintro ⟨at_, body, more, have_, fail1, done1⟩ ⟨unrefused, accepts⟩
    simp only at unrefused accepts ⊢
    obtain ⟨in_data, few, read, rest, pieces_are, taken, untaken, going, finished⟩ := accepts
    unfold packet.new_loop.body
    dsimp only
    have := data.property
    split
    · rename_i is_none
      split
      · -- the last piece has been read
        rename_i finished_now
        have done_true : done1 = true := by simpa using finished_now
        obtain ⟨rest_empty, at_is, have_true⟩ := finished done_true
        have read_is := taken have_true
        simp only [WP.spec_ok]
        refine ⟨unrefused, at_is, ?_⟩
        rw [pieces_are, rest_empty, List.append_nil, read_is]
        rfl
      · rename_i not_finished
        have done_false : done1 = false := by simpa using not_finished
        have chain := going done_false
        dsimp only [Slice.len]
        split
        · -- the data ends where a length should be
          exfalso
          cases rest with
          | nil => exact absurd chain (by simp [PieceChain])
          | cons piece rest' =>
            obtain ⟨len, begin_, cut, found, _⟩ := chain_first _ _ _ _ _ _ chain
            have := piece_length_inside _ _ _ _ found
            scalar_tac
        · rename_i inside
          have inside : at_.val < data.val.length := by scalar_tac
          step with piece_length_both as ⟨ r, lengths, exact_ok, exact_err ⟩
          cases rest with
          | nil => exact absurd chain (by simp [PieceChain])
          | cons piece rest' =>
            obtain ⟨len, begin_, cut, found, piece_is, fits, ends, goes⟩ :=
              chain_first _ _ _ _ _ _ chain
            cases r with
            | Ok found' =>
              obtain ⟨len', begin', is_cut⟩ := found'
              obtain ⟨after_at, within⟩ := lengths len' begin' is_cut rfl
              have found_at := exact_ok len' begin' is_cut rfl
              rw [found] at found_at
              simp only [Option.some.injEq, Prod.mk.injEq] at found_at
              obtain ⟨len_is, begin_is, cut_is⟩ := found_at
              simp only
              have pieces_count := congrArg List.length pieces_are
              simp only [List.length_append, List.length_cons] at pieces_count
              -- the piece after the length is taken, if the room allows
              cases have_ with
              | false =>
                obtain ⟨read_empty, more_empty⟩ := untaken rfl
                simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
                change Std.bind _ _ ⦃ _ ⦄
                step with take_gives_the_span as ⟨ r, taken_piece, refused ⟩
                cases r with
                | Ok piece' =>
                  obtain ⟨off_is, len_is', fits'⟩ := taken_piece piece' rfl
                  have off_val := congrArg UScalar.val off_is
                  have len_val := congrArg UScalar.val len_is'
                  step with span_end_is_the_sum as ⟨ at1, hat1 ⟩
                  have piece_pair : (piece'.off.val, piece'.len.val) = piece := by
                    rw [piece_is]
                    simp only [Prod.mk.injEq]
                    omega
                  have at1_is : at1.val = begin_ + len := by omega
                  have inv : NewAccepts data tag room pieces q at1 piece' more true (!is_cut) := by
                    refine ⟨by omega, few, [piece], rest', ?_, ?_, ?_, ?_, ?_⟩
                    · rw [pieces_are, read_empty]
                      simp
                    · intro _
                      simp [more_empty, piece_pair]
                    · intro h
                      simp at h
                    · intro not_cut
                      have is_cut_true : is_cut = true := by simpa using not_cut
                      have c := goes (by rw [cut_is]; exact is_cut_true)
                      rw [at1_is]
                      exact c
                    · intro done_now
                      have is_cut_false : is_cut = false := by simpa using done_now
                      obtain ⟨rest_empty, q_is⟩ := ends (by rw [cut_is]; exact is_cut_false)
                      exact ⟨rest_empty, by omega, rfl⟩
                  exact ⟨unrefused, inv, by omega⟩
                | Err e =>
                  have := refused e rfl
                  omega
              | true =>
                have read_is := taken rfl
                simp only [↓reduceIte]
                change Std.bind _ _ ⦃ _ ⦄
                step as ⟨ more_plus_two, hmore_plus_two ⟩
                have more_len : more.len.val = more.val.length := by simp [alloc.vec.Vec.len]
                have roomy : more.val.length + 2 ≤ room.val := by
                  rw [read_is] at pieces_count
                  simp only [List.length_cons, List.length_map] at pieces_count
                  omega
                split
                · exfalso
                  scalar_tac
                · rename_i room_left
                  step with take_gives_the_span as ⟨ r, taken_piece, refused ⟩
                  cases r with
                  | Ok piece' =>
                    obtain ⟨off_is, len_is', fits'⟩ := taken_piece piece' rfl
                    have off_val := congrArg UScalar.val off_is
                    have len_val := congrArg UScalar.val len_is'
                    step as ⟨ more1, hmore1 ⟩
                    step with span_end_is_the_sum as ⟨ at1, hat1 ⟩
                    have piece_pair : (piece'.off.val, piece'.len.val) = piece := by
                      rw [piece_is]
                      simp only [Prod.mk.injEq]
                      omega
                    have at1_is : at1.val = begin_ + len := by omega
                    have inv : NewAccepts data tag room pieces q at1 body more1 true (!is_cut) := by
                      refine ⟨by omega, few, read ++ [piece], rest', ?_, ?_, ?_, ?_, ?_⟩
                      · rw [pieces_are]
                        simp
                      · intro _
                        rw [read_is, hmore1]
                        simp [piece_pair]
                      · intro h
                        simp at h
                      · intro not_cut
                        have is_cut_true : is_cut = true := by simpa using not_cut
                        have c := goes (by rw [cut_is]; exact is_cut_true)
                        rw [at1_is]
                        exact c
                      · intro done_now
                        have is_cut_false : is_cut = false := by simpa using done_now
                        obtain ⟨rest_empty, q_is⟩ := ends (by rw [cut_is]; exact is_cut_false)
                        exact ⟨rest_empty, by omega, rfl⟩
                    exact ⟨unrefused, inv, by omega⟩
                  | Err e =>
                    have := refused e rfl
                    omega
            | Err e =>
              have := exact_err e rfl
              rw [found] at this
              simp at this
    · rename_i refused
      exfalso
      rw [unrefused] at refused
      simp [core.option.Option.is_none] at refused
  · exact ⟨rfl, accepts⟩

/-- `new` reads a new format packet whose pieces are the chain of lengths from the byte after the
header, up to `next`, as long as there is room for them: it returns the packet the header says, and
the offset `next`. -/
theorem new_accepts (data : Slice Std.U8) (start : Std.Usize) (first : Std.U8) (room : Std.Usize)
    (inside : start.val < data.val.length) (pieces : List (Nat × Nat)) (next : Nat) (few : pieces.length ≤ room.val)
    (chain : PieceChain data.val (first.val % 64) (start.val + 1) pieces next false) :
    packet.new data start first room ⦃ r => ∃ pk nx, r = core.result.Result.Ok (pk, nx) ∧
      PacketParts pk = (first.val % 64, pieces) ∧ nx.val = next ⦄ := by
  unfold packet.new
  have := data.property
  step as ⟨ tag, htag ⟩
  step as ⟨ at_, hat ⟩
  have tag_is : tag.val = first.val % 64 := by
    rw [htag, UScalar.val_and, show (63#u8).val = 2 ^ 6 - 1 from rfl,
      Nat.and_two_pow_sub_one_eq_mod]
  rw [← tag_is] at chain
  have first_inside : start.val + 1 < data.val.length := by
    cases pieces with
    | nil => exact absurd chain (by simp [PieceChain])
    | cons piece rest =>
      obtain ⟨len, begin_, cut, found, _⟩ := chain_first _ _ _ _ _ _ chain
      exact piece_length_inside _ _ _ _ found
  have looped := new_loop_accepts data room tag pieces next at_ ⟨0#usize, 0#usize⟩
    (alloc.vec.Vec.new Span) false false
    ⟨by omega, few, [], pieces, by simp, by simp, fun _ => ⟨rfl, by simp [alloc.vec.Vec.new]⟩,
      fun _ => by rw [hat]; exact chain, by simp⟩
  step with looped as ⟨ at1, body, more, fail1, no_fail, at1_is, parts_are ⟩
  subst no_fail
  simp only [WP.spec_ok]
  exact ⟨_, _, rfl, Prod.ext tag_is parts_are, at1_is⟩

/-- What the loop of `packets` knows at each turn when no packet is refused: the list `parts` of
packets (tag and pieces) the data is read as is what the packets held are (`read`) and what is left
(`rest`); `at_` is where what is left begins, within the data, and `pieces` counts the pieces held. -/
def PacketsAccepts (data : Slice Std.U8) (parts : List (Nat × List (Nat × Nat)))
    (out : alloc.vec.Vec packet.Packet) (at_ pieces : Std.Usize) : Prop :=
  at_.val ≤ data.val.length ∧ out.val.length ≤ pieces.val ∧
  ∃ read rest, parts = read ++ rest ∧ out.val.map PacketParts = read ∧
    pieces.val = TotalPieces read ∧ PacketsRun data.val at_.val rest data.val.length

/-- The loop of `packets` does not refuse data that `PacketsRun` reads with no more than
`MAX_PACKETS` pieces: given the packets that are left to read, it ends with no refusal and the
packets it holds are those of the list. -/
theorem packets_loop_accepts_all (data : Slice Std.U8) (parts : List (Nat × List (Nat × Nat)))
    (few : TotalPieces parts ≤ 100000) (out : alloc.vec.Vec packet.Packet)
    (at_ pieces : Std.Usize) (accepts : PacketsAccepts data parts out at_ pieces) :
    packet.packets_loop data out at_ pieces none ⦃ r =>
      r.2 = none ∧ r.1.val.map PacketParts = parts ⦄ := by
  unfold packet.packets_loop
  apply loop.spec_decr_nat
    (fun q => 2 * (data.val.length - q.2.1.val) + (if q.2.2.2.isNone then 1 else 0))
    (fun q => q.2.2.2 = none ∧ PacketsAccepts data parts q.1 q.2.1 q.2.2.1)
  · rintro ⟨out, at_, pieces, fail1⟩ ⟨unrefused, accepts⟩
    simp only at unrefused accepts ⊢
    subst unrefused
    obtain ⟨in_data, out_le, read, rest, parts_are, mapped, counted, run⟩ := accepts
    unfold packet.packets_loop.body
    dsimp only
    have := data.property
    simp only [core.option.Option.is_none, Option.isNone_none, ↓reduceIte]
    dsimp only [Slice.len]
    have total : TotalPieces read + TotalPieces rest ≤ 100000 := by
      rw [← total_pieces_append, ← parts_are]
      exact few
    by_cases below : at_.val < data.val.length
    · have below' : at_ < Usize.ofNatCore data.val.length (by scalar_tac) := by scalar_tac
      simp only [below', ↓reduceIte]
      cases rest with
      | nil =>
        simp only [PacketsRun] at run
        omega
      | cons part rest' =>
        obtain ⟨tag, ps⟩ := part
        obtain ⟨next, packet_at, run'⟩ := run
        obtain ⟨first0, is_first0, ge128, old_case, new_case⟩ := packet_at
        have bits := header_bits first0.val (by scalar_tac)
        have sum : TotalPieces ((tag, ps) :: rest') = ps.length + TotalPieces rest' := by
          simp [TotalPieces]
        have ps_one : 1 ≤ ps.length := by
          by_cases old : first0.val < 192
          · obtain ⟨_, len, begin_, _, _, ps_is, _⟩ := old_case old
            rw [ps_is]
            simp
          · obtain ⟨_, chain⟩ := new_case (by omega)
            exact chain_not_empty _ _ _ _ _ _ chain
        have pieces_small : pieces.val < 100000 := by omega
        have not_full : ¬ (pieces ≥ packet.MAX_PACKETS) := by
          have max_is := max_packets_is
          scalar_tac
        simp only [not_full, ↓reduceIte]
        step as ⟨ first, hfirst ⟩
        have first_is : first = first0 := by
          have : data.val[at_.val]? = some first := by simp [hfirst]
          rw [is_first0] at this
          exact (Option.some.inj this).symm
        subst first_is
        step as ⟨ top, htop ⟩
        have top_set : ¬ top = 0#u8 := by
          intro zero
          have := congrArg UScalar.val zero
          rw [htop, UScalar.val_and] at this
          exact bits.1.mpr ge128 (by simpa using this)
        simp only [top_set, ↓reduceIte]
        step as ⟨ second, hsecond ⟩
        by_cases old : first.val < 192
        · -- the old format
          have second_zero : second = 0#u8 := by
            apply UScalar.eq_of_val_eq
            rw [hsecond, UScalar.val_and]
            simpa using (bits.2 ge128).mpr old
          simp only [second_zero, ↓reduceIte]
          obtain ⟨tag_is, len, begin_, found_len, inside_len, ps_is, next_is⟩ := old_case old
          have both := Std.WP.spec_and
            (old_accepts data at_ first below len begin_ found_len inside_len)
            (old_reads data at_ first below)
          step with both as ⟨ r, pk, nx, found, parts_eq, nx_is, read_old ⟩
          subst found
          obtain ⟨laid_pk, _, nx_inside⟩ := read_old pk nx rfl
          obtain ⟨_, inside_pk⟩ := pieces_from_inside _ _ _ laid_pk
          have after_at := inside_pk pk.body List.mem_cons_self
          simp only
          have more_len : pk.more.len.val = pk.more.val.length := by simp [alloc.vec.Vec.len]
          have parts_pk : PacketParts pk = (tag, ps) := by
            rw [parts_eq, tag_is, ps_is]
          have pk_len : ps.length = 1 + pk.more.val.length := by
            have := congrArg (fun x => x.2.length) parts_pk
            simp only [PacketParts, List.length_cons, List.length_map] at this
            omega
          step as ⟨ more_pieces, hmore_pieces ⟩
          step as ⟨ pieces1, hpieces1 ⟩
          step as ⟨ out1, hout1 ⟩
          have next_eq : next = nx.val := by omega
          subst next_eq
          have inv : PacketsAccepts data parts out1 nx pieces1 := by
            refine ⟨by omega, ?_, read ++ [(tag, ps)], rest', ?_, ?_, ?_, run'⟩
            · rw [hout1]
              simp only [List.length_append, List.length_singleton]
              omega
            · rw [parts_are]
              simp
            · rw [hout1, List.map_append, mapped, List.map_singleton, parts_pk]
            · rw [total_pieces_append]
              simp only [TotalPieces, List.map_cons, List.map_nil, List.sum_cons, List.sum_nil,
                Nat.add_zero] at counted ⊢
              omega
          exact ⟨inv, by simp; omega⟩
        · -- the new format
          have new_ge : 192 ≤ first.val := by omega
          have second_set : ¬ second = 0#u8 := by
            intro zero
            have := congrArg UScalar.val zero
            rw [hsecond, UScalar.val_and] at this
            have h := (bits.2 ge128).mp (by simpa using this)
            omega
          simp only [second_set, ↓reduceIte]
          obtain ⟨tag_is, chain⟩ := new_case new_ge
          step as ⟨ room, hroom ⟩
          rw [max_packets_is] at hroom
          subst tag_is
          have both := Std.WP.spec_and
            (new_accepts data at_ first room below ps next (by omega) chain)
            (new_reads data at_ first room below (by omega))
          step with both as ⟨ r, pk, nx, found, parts_eq, nx_is, read_new ⟩
          subst found
          obtain ⟨laid_pk, _, nx_inside, _⟩ := read_new pk nx rfl
          obtain ⟨_, inside_pk⟩ := pieces_from_inside _ _ _ laid_pk
          have after_at := inside_pk pk.body List.mem_cons_self
          simp only
          have more_len : pk.more.len.val = pk.more.val.length := by simp [alloc.vec.Vec.len]
          have pk_len : ps.length = 1 + pk.more.val.length := by
            have := congrArg (fun x => x.2.length) parts_eq
            simp only [PacketParts, List.length_cons, List.length_map] at this
            omega
          step as ⟨ more_pieces, hmore_pieces ⟩
          step as ⟨ pieces1, hpieces1 ⟩
          step as ⟨ out1, hout1 ⟩
          have next_eq : next = nx.val := by omega
          subst next_eq
          have inv : PacketsAccepts data parts out1 nx pieces1 := by
            refine ⟨by omega, ?_, read ++ [(first.val % 64, ps)], rest', ?_, ?_, ?_, run'⟩
            · rw [hout1]
              simp only [List.length_append, List.length_singleton]
              omega
            · rw [parts_are]
              simp
            · rw [hout1, List.map_append, mapped, List.map_singleton, parts_eq]
            · rw [total_pieces_append]
              simp only [TotalPieces, List.map_cons, List.map_nil, List.sum_cons, List.sum_nil,
                Nat.add_zero] at counted ⊢
              omega
          exact ⟨inv, by simp; omega⟩
    · have not_below : ¬ (at_ < Usize.ofNatCore data.val.length (by scalar_tac)) := by
        scalar_tac
      simp only [not_below, ↓reduceIte, WP.spec_ok]
      cases rest with
      | nil =>
        simp only [List.append_nil] at parts_are
        exact ⟨trivial, by rw [mapped, parts_are]⟩
      | cons part rest' =>
        obtain ⟨tag, ps⟩ := part
        obtain ⟨next, packet_at, _⟩ := run
        obtain ⟨first0, is_first0, _⟩ := packet_at
        exfalso
        have none_there : data.val[at_.val]? = none := List.getElem?_eq_none (by omega)
        rw [none_there] at is_first0
        simp at is_first0
  · exact ⟨rfl, accepts⟩

/-- `packets` returns the packets that `PacketsRun` reads from well formed data, with no more than
`MAX_PACKETS` pieces: it does not refuse them. -/
theorem packets_accepts (data : Slice Std.U8) (parts : List (Nat × List (Nat × Nat)))
    (run : PacketsRun data.val 0 parts data.val.length) (few : TotalPieces parts ≤ 100000) :
    packet.packets data ⦃ r => ∃ packets, r = core.result.Result.Ok packets ∧
      packets.val.map PacketParts = parts ⦄ := by
  unfold packet.packets
  have looped := packets_loop_accepts_all data parts few (alloc.vec.Vec.new packet.Packet) 0#usize
    0#usize ⟨by simp, by simp [alloc.vec.Vec.new], [], parts, by simp, by simp [alloc.vec.Vec.new], by simp [TotalPieces], run⟩
  step with looped as ⟨ out, fail1, no_fail, mapped ⟩
  subst no_fail
  exact (WP.spec_ok _).mpr ⟨out, rfl, mapped⟩

end SigparseCore
