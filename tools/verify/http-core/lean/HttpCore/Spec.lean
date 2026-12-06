-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of crates/http-core, the decisions of the registry HTTP
-- client on bytes it got from a stranger, in words and in statements, with no proof: the header
-- of a frame of a pull worker, the size limit of a body, the class of a status, the head of a
-- `WWW-Authenticate` challenge and its parameters, and the `Link` header that names the next page
-- of a listing.  This file is what a reviewer reads; Lean checks the rest (the proofs are in the
-- other files of HttpCore/, and Theorems.lean ties each claim below to its proof).
--
-- Why it is needed: a registry (or whatever answers in its place) writes these bytes.  It must
-- not be able to make the client panic, overflow a number, read a body longer than the limit,
-- allocate what a header says before the limit is checked, or send it to another host for the
-- next page of a list.  The unit tests of the crate check examples; each claim below is the rule
-- for EVERY list of bytes.  A proof is worth what its statement says, so each claim has a
-- comment of what it claims and of what it does NOT.
--
-- The statements are about lists of bytes and plain natural numbers (`Nat`: 0, 1, 2, ... with no
-- largest one, so no overflow can happen in them).  Where a claim says what a text is, it does so
-- with a small function on lists written here (`Word`, `NextParam`, `Unescape`, ...): a second, plain
-- reading of the same rule.  The claim is that the function of the crate answers exactly what
-- that reading does.
--
-- Total correctness: each claim says that the function RETURNS (no panic, no overflow, no index
-- outside the slice, every loop ends), and what its answer is, for every input.  A claim that
-- needs a condition on its input names it.
--
-- Read before this file: the header of crates/http-core/src/lib.rs and the shells that call it
-- (crates/registry/src/client.rs, crates/registry/src/target.rs,
-- crates/registry-lib/src/net/proto.rs).
--
-- Index.  What each claim is about, what is trusted and what is not claimed:
--
--   Claimed (each for every input):
--     ParseHeaderIsTheGrammar     `parse_header` answers exactly what the layout says: the
--                                 length, the kind (1 to 6), the three zero bytes, the lengths
--                                 within the limits, in this order; and the fields are the
--                                 numbers the bytes write
--     WouldExceedIsExact          `would_exceed have chunk limit` is true exactly when
--                                 `have + chunk` is above `limit`, for every three numbers
--     AnswerOfIsExact             401, 403 and 404 are the three refusals, every other status
--                                 (every number) is a failure
--     ChallengeHeadIsTheGrammar   `challenge_head` finds the scheme of a challenge (the word before
--                                 the first space, any case) and where its parameters begin
--     FindParamIsTheLastMatch     `find_param` answers the value of the last parameter of the name
--                                 asked, as the parameters read one after the other say, and the
--                                 places it answers are inside the header
--     UnquoteIsTheUnescape        `unquote` appends the value of a quoted string with its
--                                 backslashes taken out
--     NextPageNamesAPathOfTheList `next_page` returns for every `Link` header, and the page it names
--                                 begins with the list asked for and `?`, holds no `#` and no
--                                 space, and ends at the `>` of the link: never another host
--     NextPageIsTheRelNextLinkOfAPart  a page named comes from a part `<target>; ...` of the header
--                                 with a parameter that is `rel="next"` or `rel=next`, and the
--                                 scheme and host of the target are skipped
--
--   Trusted: Charon and Aeneas (../../pins) and the models of the standard library Aeneas itself
--   has (the integer operations, slices, `Vec`); no model is written by hand.
--
--   Not claimed: the shells (`velarx-registry` and `velarx-registry-lib`: they hold the strings,
--   the maps and the sockets, build the errors and decide what to do with an answer, among them
--   that every chunk of a body goes through `would_exceed` and that a refusal of a status is
--   treated as one); that the bytes of a header are the ones the peer meant, TLS, or that the
--   registry is the one asked; the redirects (crates/send-core); the writing of a frame header
--   (`header_bytes` stays in the shell: only the reading of untrusted bytes is claimed); the JSON
--   of a frame and that the payload is there (the shell reads exactly the announced bytes); that
--   a kind number is the kind the shell names (a match in the shell, on the same numbers); the
--   conversion of the bytes of a challenge to text (`String::from_utf8_lossy` in the shell; a
--   header value `reqwest` gives as text is visible ASCII only); that the realm of a challenge is
--   a place the client may go to (the policy of `netpolicy`); which links of a `Link` header are
--   read: the header is cut at every comma (a comma inside `<...>` ends a part), a link names
--   a next page only with the parameter `rel="next"` or `rel=next` (exactly these, in small
--   letters), and the first part that does so is the one taken: these are in the code and in the
--   unit tests, the claims on `next_page` are only that what is taken is a path of the list from a
--   `rel=next` link; that a header that has a next page gives one, which answer is `End` and
--   which `Unusable` (the shell turns `Unusable` into an error: a link that says it is the next
--   page and cannot be used is not the end of the list; this changed with the claims: a link
--   with a `#`, a space or another list used to end the listing without a word); that the query
--   of the path is the right one.  Conditions the claims name: `FindParamIsTheLastMatch` and
--   the two claims on `next_page` assume `length < Usize.max` of the header: a Rust slice has at
--   most `isize::MAX` (2^63 - 1) bytes, so every slice the shell passes (a `&[u8]` of a header
--   value) meets it; Lean only knows 2^64 and the loops add 1 to a place of the header, which
--   would overflow only at the largest length of a 64-bit number; the functions are not made to
--   accept that length because no slice has it.  `UnquoteIsTheUnescape` assumes that the text is
--   inside the header and that the buffer has room for it.
--
-- Notation (the logic symbols and `f x ⦃ r => P r ⦄` are in tools/verify/README.md), here the rest:
--   - `v : Slice Std.U8` is the Rust slice of bytes; `v.val` the list of bytes inside it;
--     `v.length` its length; `b.val` the number a byte is (65 is `A`, 48 is `0`).
--   - `l.take n` and `l.drop n` are the first `n` bytes of the list `l` and what is after them;
--     `Win v i j` (below) is the bytes of `v` from the place `i` up to the place `j`.
import Extracted.Funs

open Aeneas Aeneas.Std Result velarx_http_core

namespace HttpCore

/-- White space as the code reads it: the space, and the bytes 9 to 13 (tab, line feed, vertical
tab, form feed, carriage return). -/
def IsSpace (b : Std.U8) : Bool := decide (b.val = 32 ∨ (9 ≤ b.val ∧ b.val ≤ 13))

/-- The byte as a small letter when it is a capital of the ASCII, as a number. -/
def Lower (b : Std.U8) : Nat := if 65 ≤ b.val ∧ b.val ≤ 90 then b.val + 32 else b.val

/-- The bytes of `v` from the place `i` up to (not including) the place `j`: what is left to read
of a text that is read up to `j`, when it has been read up to `i`. -/
def Win (v : Slice Std.U8) (i j : Nat) : List Std.U8 := (v.val.take j).drop i

/-- The number the byte at the place `i` of a list is (0 when the list is shorter). -/
def Byte (l : List Std.U8) (i : Nat) : Nat := (l[i]?.map (·.val)).getD 0

/-- The number the four bytes from the place `i` write, the least significant first: the byte
at `i` plus 256 times the next, and so on. -/
def Word (l : List Std.U8) (i : Nat) : Nat :=
  Byte l i + 256 * Byte l (i + 1) + 65536 * Byte l (i + 2) + 16777216 * Byte l (i + 3)

/-- The number the eight bytes from the place `i` write, the least significant first. -/
def Word64 (l : List Std.U8) (i : Nat) : Nat := Word l i + 4294967296 * Word l (i + 4)

/-- A byte of the first place of a header is one of the six kinds of frame. -/
def IsKind (l : List Std.U8) : Prop := 1 ≤ Byte l 0 ∧ Byte l 0 ≤ 6

/-- The three bytes after the kind of a header are zero. -/
def ReservedZero (l : List Std.U8) : Prop := Byte l 1 = 0 ∧ Byte l 2 = 0 ∧ Byte l 3 = 0

/-- **`parse_header` reads the header of a frame exactly as its layout says, for every list of
bytes and every limit**: the header is 24 bytes (else `Short`); then its first byte is a kind,
1 to 6 (else `UnknownKind`); then the three bytes after it are zero (else `Reserved`); then the
JSON is at most 4 MiB (4194304 bytes) and the payload at most `max_payload` (else `TooLarge`);
else it is a `Frame` whose kind is the first byte, whose JSON and payload lengths and tag are the
four bytes at 4, 8 and 12 and whose offset is the eight bytes at 16, each written least
significant byte first.  The first test that fails names the answer, in the order written, and
the lengths of an accepted frame are within the limits.  Not claimed: that the payload and the
JSON are there (the shell reads exactly that many bytes), and the writing of a header. -/
def ParseHeaderIsTheGrammar : Prop :=
  ∀ (b : Slice Std.U8) (max_payload : Std.Usize), parse_header b max_payload ⦃ r =>
    match r with
    | Parsed.Short => b.length ≠ 24
    | Parsed.UnknownKind => b.length = 24 ∧ ¬ IsKind b.val
    | Parsed.Reserved => b.length = 24 ∧ IsKind b.val ∧ ¬ ReservedZero b.val
    | Parsed.TooLarge => b.length = 24 ∧ IsKind b.val ∧ ReservedZero b.val ∧
        (4194304 < Word b.val 4 ∨ max_payload.val < Word b.val 8)
    | Parsed.Frame f => b.length = 24 ∧ IsKind b.val ∧ ReservedZero b.val ∧
        Word b.val 4 ≤ 4194304 ∧ Word b.val 8 ≤ max_payload.val ∧
        f.kind.val = Byte b.val 0 ∧ f.json_len.val = Word b.val 4 ∧
        f.payload_len.val = Word b.val 8 ∧ f.tag.val = Word b.val 12 ∧
        f.offset.val = Word64 b.val 16 ⦄

/-- **`would_exceed` is exactly "the body would be longer than the limit"**: a body of `have`
bytes that gets `chunk` more is longer than `limit` exactly when `have + chunk` is above `limit`,
for every three 64-bit numbers (the sum is not computed, so it cannot wrap).  So a client that
appends a chunk only when this says no never holds more than `limit` bytes.  Not claimed: that
the client calls it for every chunk (the loop is in the shell). -/
def WouldExceedIsExact : Prop :=
  ∀ have_ chunk limit : Std.U64, would_exceed have_ chunk limit ⦃ r =>
    r = true ↔ limit.val < have_.val + chunk.val ⦄

/-- **`answer_of` names the refusals**: the status 401 is `Unauthorized`, 403 is `Forbidden`, 404
is `NotFound`, and every other number is `Failed`.  Not claimed: what the shell does with each. -/
def AnswerOfIsExact : Prop :=
  ∀ code : Std.U16, answer_of code ⦃ r =>
    (r = Answer.Unauthorized ↔ code.val = 401) ∧ (r = Answer.Forbidden ↔ code.val = 403) ∧
    (r = Answer.NotFound ↔ code.val = 404) ∧
    (r = Answer.Failed ↔ code.val ≠ 401 ∧ code.val ≠ 403 ∧ code.val ≠ 404) ⦄

/-- A byte that sits between the parameters of a challenge: a comma or white space. -/
def IsGap (b : Std.U8) : Bool := decide (b.val = 44) || IsSpace b

/-- A byte that ends the name of a parameter: `=` or a comma. -/
def EndsName (b : Std.U8) : Bool := decide (b.val = 61 ∨ b.val = 44)

/-- The text with the white space at its end dropped. -/
def TrimEnd (l : List Std.U8) : List Std.U8 := (l.reverse.dropWhile IsSpace).reverse

/-- What a text between double quotes is: the text up to the first double quote that no backslash
goes before (a backslash and the byte after it are one unit; a lone backslash at the end is a
unit), and what is after that quote.  A quote that is never closed runs to the end. -/
def QuotedValue (l : List Std.U8) : List Std.U8 × List Std.U8 :=
  match l with
  | [] => ([], [])
  | x :: t =>
    if x.val = 34 then ([], t)
    else if x.val = 92 then
      match t with
      | [] => ([x], [])
      | c :: t' => ((x :: c :: (QuotedValue t').1), (QuotedValue t').2)
    else (x :: (QuotedValue t).1, (QuotedValue t).2)

/-- The text of a quoted value read as the registry means it: a backslash before another byte is
dropped and that byte kept (`\"` is a quote); a backslash that ends the text is kept. -/
def Unescape (l : List Std.U8) : List Std.U8 :=
  match l with
  | [] => []
  | x :: t =>
    if x.val = 92 then
      match t with
      | [] => [x]
      | c :: t' => c :: Unescape t'
    else x :: Unescape t

/-- A parameter of a challenge as a person reads it: its name (any case), whether its value was
between double quotes, and the value as written (between the quotes, backslashes still in). -/
structure RefParam where
  label : List Std.U8
  quoted : Bool
  value : List Std.U8

/-- The first parameter of a text and the text after it, read as a person would: drop the commas
and white space; the name is what comes up to the first `=` or `,`, with its trailing white space
dropped.  With no `=` after it there is no parameter (the text left starts at that `,`, or is
empty).  After the `=`: a double quote starts a quoted value (`QuotedValue`); else the value is
what is up to the next `,` with the white space around it dropped. -/
def NextParam (l : List Std.U8) : Option RefParam × List Std.U8 :=
  let l1 := l.dropWhile IsGap
  let label := TrimEnd (l1.takeWhile (fun b => !EndsName b))
  match l1.dropWhile (fun b => !EndsName b) with
  | [] => (none, [])
  | x :: v =>
    if x.val = 61 then
      match v with
      | [] => (some ⟨label, false, []⟩, [])
      | q :: w =>
        if q.val = 34 then (some ⟨label, true, (QuotedValue w).1⟩, (QuotedValue w).2)
        else (some ⟨label, false, TrimEnd ((v.takeWhile (fun b => b.val ≠ 44)).dropWhile IsSpace)⟩,
          v.dropWhile (fun b => b.val ≠ 44))
    else (none, x :: v)

/-- All the parameters of a text, in order, reading one `NextParam` after the other for at most
`fuel` rounds (the number of bytes is enough: a round takes at least one byte). -/
def ParamsOf : Nat → List Std.U8 → List RefParam
  | 0, _ => []
  | _ + 1, [] => []
  | f + 1, l => (match (NextParam l).1 with | some p => [p] | none => []) ++ ParamsOf f (NextParam l).2

/-- The header of a challenge with the white space at its start and at its end dropped. -/
def Trimmed (h : Slice Std.U8) : List Std.U8 :=
  TrimEnd ((Win h 0 h.length).dropWhile IsSpace)

/-- The scheme of a challenge: the word at the start of the trimmed header, up to the first space. -/
def SchemeWord (h : Slice Std.U8) : List Std.U8 := (Trimmed h).takeWhile (fun b => b.val ≠ 32)

/-- **`challenge_head` reads the scheme of a challenge exactly**: after the white space at its
start, the scheme is the word up to the first space (the white space at the end of the header is
not part of it); `Basic` and `Bearer` are those words in any case, `Other` is any other word (the
shell names it in its error); `rest` is where the parameters begin, one place after the word when
the header goes on after it, and the end of the word when it does not.  Not claimed: that the
parameters are well formed (`FindParamIsTheLastMatch`). -/
def ChallengeHeadIsTheGrammar : Prop :=
  ∀ h : Slice Std.U8, challenge_head h ⦃ r =>
    r.start.val + ((Win h 0 h.length).dropWhile IsSpace).length = h.length ∧
    r.end.val = r.start.val + (SchemeWord h).length ∧
    (r.scheme = Scheme.Basic ↔ (SchemeWord h).map Lower = [98, 97, 115, 105, 99]) ∧
    (r.scheme = Scheme.Bearer ↔ (SchemeWord h).map Lower = [98, 101, 97, 114, 101, 114]) ∧
    r.rest.val = r.end.val + (if (SchemeWord h).length < (Trimmed h).length then 1 else 0) ⦄

/-- **`find_param` answers the value of the LAST parameter of that name**: of the parameters of
`h` from the place `from_` (`ParamsOf`), those whose name, in small letters, is `key` are the
matches.  With none, `found` is false.  With some, `found` is true, `quoted` says whether the
last one was in double quotes, and the places `start` to `end` are inside the header (`start` is
not after `end`) and hold its value as written.  The function returns for every header, every
place and every key (no panic, every loop ends).  Not claimed: the unescaping of a quoted value
(`UnquoteIsTheUnescape`). -/
def FindParamIsTheLastMatch : Prop :=
  ∀ (h : Slice Std.U8) (from_ : Std.Usize) (key : Slice Std.U8), h.length < Std.Usize.max →
    find_param h from_ key ⦃ p =>
    match ((ParamsOf h.length (Win h from_.val h.length)).filter
        (fun e => e.label.map Lower = key.val.map (·.val))).getLast? with
    | none => p.found = false
    | some e => p.found = true ∧ p.quoted = e.quoted ∧ p.start.val ≤ p.end.val ∧
        p.end.val ≤ h.length ∧ Win h p.start.val p.end.val = e.value ⦄

/-- **`unquote` appends the unescaped value**: for a quoted value `h[from..to]` that lies inside
the header, and a buffer with room for it, `unquote` returns the buffer with `Unescape` of the
value after what it held. -/
def UnquoteIsTheUnescape : Prop :=
  ∀ (h : Slice Std.U8) (from_ stop : Std.Usize) (out : alloc.vec.Vec Std.U8), stop.val ≤ h.length →
    out.val.length + (stop.val - from_.val) ≤ Std.Usize.max → unquote h from_ stop out ⦃ out' =>
      out'.val = out.val ++ Unescape (Win h from_.val stop.val) ⦄

/-- **`next_page` names only a path of the list asked for**: for every `Link` header (and every
list, such as `/v2/_catalog`), the function returns, and when it names a page (`Next.Page s e`: the
places `s` to `e` of the header) the path is a real one: it begins with the list and a `?` and has
more after it, it holds no `#` and no space, it is inside the header and the byte at `e` is the `>`
that closes the target of the link.  So the client asks the registry it is already talking to for a
page of the list it is reading: a link that names another host gives only what comes after the host,
and a path of another list is never a page (it is `Next.Unusable`, which the shell refuses, or
`Next.End`).  Not claimed: which link of the header is taken, or that a header with a next page names
one (see `NextPageIsTheRelNextLinkOfAPart` for the rest of what a page is, and the tests of the crate
for which answer is `End` and which `Unusable`); that the query is the right one; the registry's
answer to the request.  A slice is at most 2^63 bytes in Rust, which Lean does not know: the claim
assumes `link.length < Usize.max`, which every slice meets. -/
def NextPageNamesAPathOfTheList : Prop :=
  ∀ link list : Slice Std.U8, link.length < Std.Usize.max → next_page link list ⦃ r =>
    ∀ s e, r = Next.Page s e → s.val + list.length < e.val ∧ e.val < link.length ∧
      link.val[e.val]? = some 62#u8 ∧
      ((Win link s.val e.val).map (·.val)).take (list.length + 1) = list.val.map (·.val) ++ [63] ∧
      (∀ b ∈ Win link s.val e.val, b.val ≠ 35 ∧ b.val ≠ 32) ⦄

/-- The two texts of a parameter that says "this is the next page", as the numbers of their bytes:
`rel="next"` and `rel=next`. -/
def RelNextTexts : List (List Nat) :=
  [[114, 101, 108, 61, 34, 110, 101, 120, 116, 34], [114, 101, 108, 61, 110, 101, 120, 116]]

/-- A parameter of a link (the bytes between two `;`) is `rel="next"` or `rel=next` once the white
space at its two ends is dropped (in small letters, exactly these). -/
def IsRelNext (param : List Std.U8) : Prop :=
  ((param.dropWhile IsSpace).reverse.dropWhile IsSpace).reverse.map (·.val) ∈ RelNextTexts

/-- **A page is the target of a link whose parameters say `rel=next`, and its host is skipped**:
when `next_page` names a page (`Next.Page s e`), the header has, between two of its commas, a part
`<target>  ;  parameters`: a `<` at `a`, the target from `a + 1` to the `>` at `e`, then only white
space up to the first `;` (at `semi`); and one of the parameters after that `;` (between two `;`, or
the last one) is `rel="next"` or `rel=next` (`IsRelNext`).  So a link that is a `rel="prev"` (or no
`rel` at all) is never the page.  The path `s` begins at the target (a path or a query), or after
`http://` or `https://` (in any case) and a host, which holds no `/`, `?` or `#`: the host of a
link is skipped, never read as part of the path.  Not claimed: that the part is the first one that
says `rel=next` (the crate's tests check that), that every such part is found, or what the host is.
A slice is at most 2^63 bytes in Rust: the claim assumes `link.length < Usize.max`. -/
def NextPageIsTheRelNextLinkOfAPart : Prop :=
  ∀ link list : Slice Std.U8, link.length < Std.Usize.max → next_page link list ⦃ r =>
    ∀ s e, r = Next.Page s e → ∃ a semi hi s0 e0 : Nat,
      a < s.val ∧ link.val[a]? = some 60#u8 ∧ e.val < semi ∧ semi < hi ∧ hi ≤ link.length ∧
      link.val[semi]? = some 59#u8 ∧ (∀ b ∈ Win link (e.val + 1) semi, IsSpace b = true) ∧
      (∀ b ∈ Win link a hi, b.val ≠ 44) ∧
      semi < s0 ∧ s0 ≤ e0 ∧ e0 ≤ hi ∧ link.val[s0 - 1]? = some 59#u8 ∧
      (e0 = hi ∨ link.val[e0]? = some 59#u8) ∧ IsRelNext (Win link s0 e0) ∧
      (s.val = a + 1 ∨ ∃ n, (n = 7 ∨ n = 8) ∧
        ((Win link (a + 1) e.val).take n).map Lower =
          (if n = 8 then [104, 116, 116, 112, 115, 58, 47, 47] else [104, 116, 116, 112, 58, 47, 47]) ∧
        a + 1 + n ≤ s.val ∧
        ∀ b ∈ Win link (a + 1 + n) s.val, b.val ≠ 47 ∧ b.val ≠ 63 ∧ b.val ≠ 35) ⦄

end HttpCore
