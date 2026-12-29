-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of crates/volspec-core, the grammar of the mounts a user
-- asks for (`-v`, `--mount`, `--tmpfs`), in words and in statements, with no proof.  The shell is
-- velarx-core (services/volume), which hands the text over and turns the spans it gets back into
-- strings; the engine builds the text of `--mount` that it makes from names that are not the
-- user's (a Docker `Mounts` of the REST API, a glob mount, a checkpoint import) with `push_field`.
-- This file is
-- what a reviewer reads; Lean checks the rest (the proofs are in the other files of VolspecCore/,
-- and Theorems.lean ties each claim below to its proof).
--
-- Why it is needed: the text comes from a user, an image nobody vouched for, a REST body or a kube
-- file, and becomes mounts of the host.  A `,` in a path that makes an option, or a `:` that makes
-- another mount, is a way to mount what nobody asked for.  The tests of the crate (src/rules.rs,
-- src/walk.rs) check the grammar on every short string over a small alphabet; each claim below is
-- the same rule for EVERY input.  A proof is worth what its statement says, so each claim has a
-- comment of what it claims and of what it does NOT.
--
-- The statements are written first about plain lists of numbers (`Bytes`: each byte a number from
-- 0 to 255) and about what CSV IS (`ReadsField`, `ReadsRecord`: a field that has no `,` and no `"`
-- says itself, a field in quotes says what is inside, a doubled `"` being one; a record is fields
-- with a `,` between them).  That is the CSV of Go's `encoding/csv`, which podman and Docker read
-- `--mount` with, EXCEPT for the two bytes `\r` and `\n`: here they are ordinary bytes of a field.
-- Go ends a record only at an UNQUOTED `\n` and folds `\r\n` to `\n`; it keeps a `\n` inside quotes,
-- keeps a lone `\r` in a field (`a\rb,c` reads as `["a\rb","c"]`) and drops a `\r` at the end of the
-- input.  So that the two readers cannot differ, whatever the case,
-- `parse_mount` refuses a `\r` or a `\n` anywhere in its argument before it reads the fields (a
-- test, `a_line_break_in_a_mount_argument_is_refused`, and `Why::LineBreak`; not proved), and
-- `push_field` writes them as it writes any byte, so such a field is written and then refused,
-- never misread.  None of it is the Rust code written again, so a claim that the code writes
-- what CSV reads says something.
--
-- Total correctness: each claim about a function says that it RETURNS (no panic, no overflow, no
-- index outside the text, every loop ends) and what its answer is.  The only assumption is the
-- room of a buffer (a `Vec` holds at most `usize::MAX` bytes): `push_field` is claimed when the
-- field, quoted and doubled, fits; the parsers of the three options when the buffer and the argument
-- are less than a quarter of `usize::MAX` (`TheParsersAnswerOnlyAllowedMounts`).
--
-- Both directions: "what is written is read" alone is satisfied by a writer that writes nothing,
-- so `push_field` is claimed to write exactly `WriteField`, a record has ONE reading
-- (`ARecordHasOneReading`), and a volume name is accepted exactly when it is podman's.
--
-- Index.  What each claim is about:
--
--   Claimed (each for every input):
--
--   The grammar of CSV (about no code)
--     WrittenFieldsAreRead               the fields written by `WriteField` and joined by `,` are
--                                        read as exactly those fields, whatever bytes they hold
--     ARecordHasOneReading               a text is the record of one list of fields only
--
--   The writer (what the API builds the text of `--mount` with)
--     PushFieldWritesTheField            `push_field` writes a `,` if the text has a field, then
--                                        the field, in quotes (a `"` doubled) when it has a `,`
--                                        or a `"`
--     PushingAFieldAddsThatField         a record with `push_field` is the record with that one
--                                        field more, of any bytes: no other field, no option
--
--   The reader (what the engine reads the text of `--mount` with)
--     FieldsReadTheRecord                `fields` returns; its answer `Ok` exactly when the text IS
--                                        a CSV record, and then the text of its spans is the
--                                        fields of that record (but the empty ones), in order
--                                        (and `Err` exactly when it is not)
--
--   Names and sub paths
--     ValidSubpathIsExact                `valid_subpath` says `true` exactly for a sub path that is not
--                                        empty, has no NUL and no component `..` (cut at the `/`)
--     ASubpathHasOneCut                  a path is cut at its `/` in one way only
--     ValidVolumeNameIsExact             `valid_volume_name` says `true` exactly for podman's
--                                        names: 1 to 255 bytes, a letter or a digit, then
--                                        letters, digits, `_`, `.`, `-`
--
--   The options of `-v` (what `parse_volume` and `from_values` read their options with)
--     OptionsAreExactlyTheTable          `parse_options` says `Ok` exactly when every option is of the
--                                        table (`TableOption`), at most one is `bind` or `rbind`, and
--                                        the mount keeps the rules of an overlay (`OverlayRules`); any
--                                        other option is refused
--     OptionsChangeOnlyWhatTheTableSays  the mount it leaves has the same type, source, target, sub
--                                        path and data; the extra options are runtime options with no
--                                        value; `upperdir`, `workdir`, `idmap` are the old ones or
--                                        text from an option, with no `,`
--
--   The propagations
--     ThePropagationWordsAreTheirNames   `propagation` and `propagation_word` are inverse on the eight
--                                        words (`private`, `rprivate`, `shared`, `rshared`, `slave`,
--                                        `rslave`, `unbindable`, `runbindable`): the word of each is
--                                        found as it, and what is found is the one whose word it is
--
--   The argument of `-v`
--     TheVolumeIsCutAtItsColons          an accepted `-v` is `SOURCE:TARGET` or `SOURCE:TARGET:OPTIONS` (or a
--                                        bare target): the source is what is before the first colon, the
--                                        rest has at most one colon more; the source is a bind mount exactly
--                                        when it begins with `/`, else a volume name (so never `.` or `~`)
--
--   The target of a mount
--     CleanTargetCleansAsGoDoes          `clean_target` accepts a target exactly when it begins with `/`,
--                                        has no NUL and does not clean to `/`, and then appends the
--                                        components that `filepath.Clean` of Go keeps (`CleanComponents`,
--                                        a stack of the components, `..` taking one off), each after a `/`
--     AcceptedTargetIsClean              what it appends is a clean absolute path: it begins with `/`, has
--                                        no NUL, and no component that is empty, `.` or `..`
--
--   What a mount must keep, and a mount of values
--     ValidateRefusesExactlyTheseMounts  `validate` says `Ok` exactly when `MountRules` holds: the source of
--                                        the kind, `rro` and `O` with their kinds and flags, the sub path
--                                        with `U`, `idmap` and the kinds, the relabeling, a sub path with no
--                                        `..` (the list of the pairs it refuses is in `MountRules`)
--     FromValuesKeepsTheValues           `from_values` answers a mount of the type given, with the very
--                                        span given as source and as sub path (a `:`, `,` or `"` in a
--                                        path is a byte of it), the target cleaned as Go does
--     FromValuesBuildsOnlyAllowedMounts  and that mount has a clean target, only options of the table
--                                        (no value with a `,`, no extra option but a runtime one with
--                                        no value), the rules of an overlay and `MountRules`
--
--   What the parsers answer
--     TheParsersAnswerOnlyAllowedMounts  `parse_volume`, `parse_mount` and `parse_tmpfs` return on every
--                                        argument (no panic, no overflow, every loop ends), and an `Ok`
--                                        has a clean target; `-v` and `--mount` keep `MountRules`, `-v`
--                                        also `AreOptions`, `OverlayRules` and `NoInjection` (the extra
--                                        options each named by an option of the argument)
--
--   Trusted: Charon and Aeneas (../../pins) and Lean; nothing else (the crate calls no function
--   of the standard library that has to be modelled by hand).
--
--   Not claimed:
--   - what `parse_volume`, `parse_mount` and `parse_tmpfs` answer beyond `TheParsersAnswerOnlyAllowedMounts`:
--     which word or key sets which field of the mount (that `ro` makes it read-only, `z` the relabel,
--     `O` the overlay, `U` the chown, that the word `shared` sets the propagation of the mount, what each key of `--mount` gives:
--     the claims say what an option may CHANGE, and that the words that give an extra option are the
--     ones of the argument, not that each flag is set by its word), that the target of `-v` is the
--     second part and the options the third (`TheVolumeIsCutAtItsColons` ties the source and the kind),
--     the kind of a `--mount`, that `parse_mount` knows the keys of podman (the table of `key_word`), that `parse_tmpfs` reads `ro`, `rw`, `U` and the rest as
--     it should and gives the mount to `validate` (it does not), and that the extra options of
--     `--mount` and `--tmpfs` are named by a key or a word of the argument (only `-v` is tied);
--   - that `from_values` refuses what it should: the claims about it are about the mounts it
--     answers (`Ok`), not about which inputs it refuses (`parse_options`, `validate` and `clean_target`
--     are claimed to refuse exactly, each: composed, `from_values` refuses when one of them does);
--     which fault it names; and that the shell (`MountSpec::lift`, `str_of`) turns the spans into the
--     strings they are and builds the text of `--mount` from them with `push_field`;
--   - that the table of words is podman's, and it is not: a reviewer compares `OptionTable`,
--     `RuntimeWords`, `PropagationWords` and `IgnoredWords` with the Rust and with podman
--     (containers/common `ValidateVolumeOpts`).  The differences, for `-v`: velarx folds the case of
--     ro/readonly/rw/nocopy/copy/bind/rbind, of the propagations, of the runtime words and of the
--     ignored words, where podman is case sensitive; accepts `readonly`, fourteen more runtime words
--     than exec/noexec/dev/nodev/suid/nosuid (sync, dirsync, async, the atime family, symfollow,
--     nosymfollow, rro) and Docker's `consistent` and `default`; accepts a repeated option (the last
--     wins) but `bind` with `rbind`, where podman refuses two ro/rw, two propagations, any two of
--     z/Z/O and two U; and is stricter on `upperdir=`, `workdir=` and `idmap=` (no `,`).  The
--     divergences from podman, `-v` and `--mount`, are one issue of the tracker;
--   - a print and parse round trip of a whole mount: the core has no printer of a `Spec` (the shell
--     writes the text of `--mount` with `push_field`, whose round trip with `fields` is claimed);
--   - the room of `clean_target` (the buffer holds at most `usize::MAX` bytes), and a link in the
--     path of the container (the runtime follows it);
--   - the room of `parse_options` (the vector of extra options holds at most `usize::MAX`), and
--     that the empty options are skipped by their place (they are: `AreOptions` allows `[]`);
--   - that `parse_mount` refuses a line break (see above: tested);
--   - the faults (which one `fields` names);
--   - that `mount_arg` of velarx-core calls `push_field` for each field in order (it is a loop of
--     three lines of the shell), and what the shell does with the spans;
--   - a buffer so long that the quoted field does not fit a `usize` (no shell gives one).
--
-- Notation (the logic symbols and `f x ⦃ r => P r ⦄` are in tools/verify/README.md), here the rest:
--   - `s : Slice Std.U8` is a Rust slice of bytes, `v : alloc.vec.Vec Std.U8` a vector; `.val` is
--     the list inside it, `.length` its length.  `l ++ l'` is `l` and then `l'`; `x :: l` is `l`
--     with `x` before; `l.map f` applies `f` to each element; `[]` is the empty list; `l.head?` is
--     the first byte of `l` (`some b`, or `none` when `l` is empty); `l.count x` is how many times
--     `x` is in `l`.  The bytes are numbers: 58 is `:`, 46 is `.`, 126 is `~`, 47 is `/`, 44 is `,`.
--   - `Joined cs` is the components `cs` written, each after a `/`; `CleanComponents cs` the components
--     that are left of `cs` (an empty one and `.` change nothing, `..` takes the last off, any other
--     is kept); `CutsAt p cs` says `cs` are the components of the path `p` cut at its `/`.
--   - `W "ro"` is the bytes of the text `ro`; `Fold b` is the byte `b`, a letter `A`-`Z` in lower
--     case; `l.map Fold` the list so changed; `Piece text a b` the bytes of the text from the place
--     `a` to `b`; `l[k]!` the element `k` of the list `l`; `l <+: l'` "`l` begins `l'`".
--   - `inductive ReadsField` lists the ways a text reads as a field: each line `| name : conditions
--     → conclusion` is a rule, and a text reads as a field exactly by one of them.
import Extracted.Funs

open Aeneas Aeneas.Std Result velarx_volspec_core

namespace VolspecCore

open Classical

noncomputable section

/-- The bytes of a slice as plain numbers from 0 to 255. -/
def Bytes (l : List Std.U8) : List Nat := l.map (·.val)

/-- The bytes of `text` from the place `start` up to, not including, the place `stop`. -/
def Piece (text : List Nat) (start stop : Nat) : List Nat := (text.drop start).take (stop - start)

/-- A letter or a digit (ASCII). -/
def IsAlnum (b : Nat) : Prop := (48 ≤ b ∧ b ≤ 57) ∨ (65 ≤ b ∧ b ≤ 90) ∨ (97 ≤ b ∧ b ≤ 122)

/-- A volume name, as podman allows it: one to 255 bytes, a letter or a digit first, then letters,
digits, `_` (95), `.` (46) and `-` (45). -/
def IsVolumeName (nm : List Nat) : Prop :=
  0 < nm.length ∧ nm.length ≤ 255 ∧
    ∃ b rest, nm = b :: rest ∧ IsAlnum b ∧ ∀ c ∈ rest, IsAlnum c ∨ c = 95 ∨ c = 46 ∨ c = 45

/-- **A volume name is podman's.**  `valid_volume_name` returns, and says `true` exactly when the
name is `IsVolumeName`. -/
def ValidVolumeNameIsExact : Prop :=
  ∀ (nm : Slice Std.U8), valid_volume_name nm ⦃ r => r = true ↔ IsVolumeName (Bytes nm.val) ⦄

/-! ### CSV, as podman reads `--mount` -/

/-- A field's content with each `"` doubled. -/
def Doubled : List Nat → List Nat
  | [] => []
  | c :: l => (if c = 34 then [34, 34] else [c]) ++ Doubled l

/-- A field in quotes: `"`, the content with each `"` doubled, `"`. -/
def QuotedText (f : List Nat) : List Nat := 34 :: (Doubled f ++ [34])

/-- A field that has a `,` or a `"` must be in quotes. -/
def NeedsQuotes (f : List Nat) : Prop := 44 ∈ f ∨ 34 ∈ f

/-- A field as CSV writes it: in quotes when it has a `,` or a `"`, as it is otherwise. -/
def WriteField (f : List Nat) : List Nat := if NeedsQuotes f then QuotedText f else f

/-- The text of a record that is `fs` written: the fields, one after the other, a `,` between them. -/
def WriteRecord : List (List Nat) → List Nat
  | [] => []
  | [f] => WriteField f
  | f :: g :: l => WriteField f ++ 44 :: WriteRecord (g :: l)

/-- `t` is the text of ONE field of a record and `f` is what it says: a field that has no `,` and
no `"` says itself; a field in quotes says what is inside, a doubled `"` being one. -/
inductive ReadsField : List Nat → List Nat → Prop
  | plain (t : List Nat) : (∀ c ∈ t, c ≠ 44 ∧ c ≠ 34) → ReadsField t t
  | quoted (f : List Nat) : ReadsField (QuotedText f) f

/-- `t` is the text of a record of the fields `fs`: fields, a `,` between them. -/
inductive ReadsRecord : List Nat → List (List Nat) → Prop
  | last {t f} : ReadsField t f → ReadsRecord t [f]
  | next {t f r fs} : ReadsField t f → ReadsRecord r fs → ReadsRecord (t ++ 44 :: r) (f :: fs)

/-- **`push_field` writes the field as CSV does.**  When the buffer has room (the field and its
quotes and doubled quotes fit a `usize`), `push_field out f` returns, and its buffer is the buffer
it was given, then a `,` if that was not empty, then `WriteField` of the field: the field as it is
when it has no `,` and no `"`, else in quotes with each `"` doubled.

Not said: that the buffer holds a record that was read before (see `PushingAFieldAddsThatField`). -/
def PushFieldWritesTheField : Prop :=
  ∀ (out : alloc.vec.Vec Std.U8) (f : Slice Std.U8),
    out.val.length + 2 * f.val.length + 3 ≤ Std.Usize.max →
    push_field out f ⦃ r =>
      Bytes r.val = Bytes out.val ++ (if out.val = [] then [] else [44]) ++
        WriteField (Bytes f.val) ⦄

/-- **What `push_field` writes is read back as the fields given.**  The text of a `--mount`
that the engine builds with `push_field` is, for the one who reads it as CSV (as modelled here: `\r` and `\n`
are ordinary bytes, `parse_mount` refuses them; `fields` of this crate), the list of the fields given, each of ANY bytes: a `,` or a `"` in a path
or a name makes no other field and no option.  Exactly: when the buffer holds a record of the
fields `fs`, `push_field` makes it the record of `fs` and the field, and when it is empty, the
record of that one field; and `ReadsRecord` has one reading (`ARecordHasOneReading`), so no other
list of fields is what the text says.

Not said: that the engine reads the text with a reader that agrees with `ReadsRecord` (that is
`FieldsReadTheRecord`), nor that the field is a good source or target (that is `validate`). -/
def PushingAFieldAddsThatField : Prop :=
  ∀ (out : alloc.vec.Vec Std.U8) (f : Slice Std.U8),
    out.val.length + 2 * f.val.length + 3 ≤ Std.Usize.max →
    (out.val ≠ [] → ∀ fs, ReadsRecord (Bytes out.val) fs →
      push_field out f ⦃ r => ReadsRecord (Bytes r.val) (fs ++ [Bytes f.val]) ⦄) ∧
    (out.val = [] →
      push_field out f ⦃ r => ReadsRecord (Bytes r.val) [Bytes f.val] ⦄)

/-- **A text has one reading as a record**: if `t` is the record of the fields `fs` and of the
fields `fs'`, they are the same list.  So the reading is not a guess: no text of a `--mount` is
two records.

Not said: that every text is a record (a `"` in the middle of a field is not one: it is refused). -/
def ARecordHasOneReading : Prop :=
  ∀ (t : List Nat) (fs fs' : List (List Nat)), ReadsRecord t fs → ReadsRecord t fs' → fs = fs'

/-- **What is written is read.**  The fields `f :: fs`, each written by `WriteField` and joined by
`,` (`WriteRecord`), are a record of exactly those fields, whatever bytes they hold.

Not said: anything of the Rust code (the two claims before are about it). -/
def WrittenFieldsAreRead : Prop :=
  ∀ (f : List Nat) (fs : List (List Nat)), ReadsRecord (WriteRecord (f :: fs)) (f :: fs)

/-- `t` is a path cut at its `/`: `cs` are the components, `l = c1 ++ [47] ++ c2 ++ ...`, none of
them holding a `/`.  (There is one cut of each text: `ASubpathHasOneCut`.) -/
inductive CutsAt : List Nat → List (List Nat) → Prop
  | last {c : List Nat} : 47 ∉ c → CutsAt c [c]
  | next {c rest : List Nat} {cs : List (List Nat)} : 47 ∉ c → CutsAt rest cs →
      CutsAt (c ++ 47 :: rest) (c :: cs)

/-- A sub path is a path that stays inside the volume or the image: it is not empty, has no NUL
byte, and none of its components, cut at the `/`, is `..`. -/
def IsSubpath (l : List Nat) : Prop :=
  l ≠ [] ∧ 0 ∉ l ∧ ∀ cs, CutsAt l cs → [46, 46] ∉ cs

/-- `t` is `cs` written, each component followed by a `/`: the components of a path but the last. -/
inductive CutsAtAll : List Nat → List (List Nat) → Prop
  | nil : CutsAtAll [] []
  | cons {c rest : List Nat} {cs : List (List Nat)} : 47 ∉ c → CutsAtAll rest cs →
      CutsAtAll (c ++ 47 :: rest) (c :: cs)

/-- `t` is `fs` written, each field followed by a `,`: the fields of a record but the last. -/
inductive ReadsFieldsAndCommas : List Nat → List (List Nat) → Prop
  | nil : ReadsFieldsAndCommas [] []
  | cons {t g r gs} : ReadsField t g → ReadsFieldsAndCommas r gs →
      ReadsFieldsAndCommas (t ++ 44 :: r) (g :: gs)

/-- **A sub path is checked against `..` and NUL.**  For a span of the buffer, `valid_subpath`
returns, and says `true` exactly when the text of the span is a sub path: not empty, no NUL byte,
and no component `..` (the text cut at its `/`).  So `a/../b`, `..`, `a/..` and `../a` are refused,
`a/..b`, `..a` and `a/b..` are accepted.

Not said: a text of `usize::MAX` bytes (no slice has one); that a link in the volume does not lead out (the start looks the sub path up inside the
source again, `subpath_root`), and the span of the shell is well formed (it is: the parsers make
it). -/
def ValidSubpathIsExact : Prop :=
  ∀ (text : Slice Std.U8) (sp : Span), sp.start.val ≤ sp.end.val → sp.end.val ≤ text.length →
    text.length < Std.Usize.max →
    valid_subpath text sp ⦃ r => (r = true ↔ IsSubpath (Piece (Bytes text.val) sp.start sp.end)) ⦄

/-- **A path has one cut.**  The same text is not cut at its `/` in two ways: the components are
the bytes between the slashes. -/
def ASubpathHasOneCut : Prop :=
  ∀ (l : List Nat) (cs cs' : List (List Nat)), CutsAt l cs → CutsAt l cs' → cs = cs'

/-- **`fields` reads the text of a `--mount` as CSV.**  For an argument that is a range of the
buffer, with room for what `fields` appends (the unquoted text of the quoted fields: at most the
argument), `fields` returns, the buffer is the buffer given and then the bytes it appended (no more than the argument has), and:
when it says `Ok spans`, the argument IS a record (`ReadsRecord`) of some fields `fs`, every span
is a range of the buffer, and the text of the spans, one after the other, is `fs` without the
empty fields (and there are at most as many spans as the argument has bytes, and one more); when it says `Err`, the argument is NOT a record of any fields.  Together with
`ARecordHasOneReading`: there is no other list of fields that the argument says, and no argument
that is a record is refused.

Not said: which fault it names (the shell has the words); the order of the fields is that of
the text (it is, by `ReadsRecord`, and the spans are in that order). -/
def FieldsReadTheRecord : Prop :=
  ∀ (text : alloc.vec.Vec Std.U8) (arg : Span),
    arg.start.val ≤ arg.end.val → arg.end.val ≤ text.val.length →
    text.val.length + (arg.end.val - arg.start.val) + 1 ≤ Std.Usize.max →
    fields text arg ⦃ r =>
      ∃ app : List Std.U8, r.2.val = text.val ++ app ∧ app.length ≤ arg.end.val - arg.start.val ∧
      (∀ spans, r.1 = core.result.Result.Ok spans →
        ∃ fs, ReadsRecord (Piece (Bytes text.val) arg.start.val arg.end.val) fs ∧
          (∀ s ∈ spans.val, s.start.val ≤ s.end.val ∧ s.end.val ≤ r.2.val.length) ∧
          spans.val.map (fun s => Piece (Bytes r.2.val) s.start.val s.end.val) =
            fs.filter (· ≠ []) ∧
          spans.val.length ≤ arg.end.val - arg.start.val + 1) ∧
      (∀ f, r.1 = core.result.Result.Err f →
        ¬ ∃ fs, ReadsRecord (Piece (Bytes text.val) arg.start.val arg.end.val) fs) ⦄


/-! ### The options of `-v` -/

/-- The bytes of an ASCII text, as numbers. -/
def W (s : String) : List Nat := s.toList.map Char.toNat

/-- A letter `A` to `Z` in lower case, any other byte as it is (the reading of the options that
ignore the case). -/
def Fold (b : Nat) : Nat := if 65 ≤ b ∧ b ≤ 90 then b + 32 else b

/-- The words of the runtime options of `-v` and `--mount` (`suid`, `nosuid`, ...), by their
number: the first twenty-two are those that `-v` and `--tmpfs` accept as they are, the last seven are
the options of one kind of mount (`noswap`, `copy-symlink`, `uid`, `gid`, `ptmxmode`,
`newinstance`, `max`). -/
def RuntimeWords : List (List Nat) :=
  [W "suid", W "nosuid", W "dev", W "nodev", W "exec", W "noexec", W "sync", W "dirsync",
   W "async", W "atime", W "noatime", W "diratime", W "nodiratime", W "relatime", W "norelatime",
   W "strictatime", W "nostrictatime", W "symfollow", W "nosymfollow", W "rro",
   W "src-nofollow", W "dest-nofollow", W "noswap", W "copy-symlink", W "uid", W "gid", W "ptmxmode", W "newinstance", W "max"]

/-- The options of other tools that mean nothing here, and are accepted. -/
def IgnoredWords : List (List Nat) := [W "delegated", W "cached", W "consistent", W "default"]

/-- The propagations, by their number. -/
def PropagationWords : List (List Nat) :=
  [W "private", W "rprivate", W "shared", W "rshared", W "slave", W "rslave", W "unbindable",
   W "runbindable"]

/-- The words of the table of the options of `-v`, by their place.  The first six are the whole
option (the case matters), the next three the beginning of one, the rest the whole option in any
case. -/
def OptionTable : List (List Nat) :=
  [W "z", W "Z", W "O", W "U", W "idmap", W "no-dereference", W "upperdir=", W "workdir=",
   W "idmap=", W "ro", W "readonly", W "rw", W "nocopy", W "copy", W "bind", W "rbind"]

/-- The option is the word at the place `i` of the table. -/
def OptMatch (i : Nat) (p : List Nat) : Prop :=
  (i < 6 ∧ p = OptionTable[i]!) ∨ (6 ≤ i ∧ i < 9 ∧ ∃ rest, p = OptionTable[i]! ++ rest) ∨
  (9 ≤ i ∧ i < 16 ∧ p.map Fold = OptionTable[i]!)

/-- A propagation, a runtime option (of the first twenty-two) or an ignored one, in any case. -/
def OtherOption (p : List Nat) : Prop :=
  (∃ k, k < 8 ∧ p.map Fold = PropagationWords[k]!) ∨
  (∃ k, k < 22 ∧ p.map Fold = RuntimeWords[k]!) ∨
  (∃ k, k < 4 ∧ p.map Fold = IgnoredWords[k]!)

/-- **An option of `-v`.**  The options of the table (above), and no other: a word of the table,
with no `,` in the value of `upperdir=`, `workdir=` and `idmap=` (the engine joins the options
with commas), or a propagation, a runtime option or an ignored one. -/
def TableOption (o : List Nat) : Prop :=
  (∃ i, i < 16 ∧ OptMatch i o ∧ (6 ≤ i → i < 9 → 44 ∉ o)) ∨ OtherOption o

/-- `bind` or `rbind`: a bind mount is recursive unless one of them says otherwise, and only one
of the two may be given. -/
def IsRecursion (o : List Nat) : Prop := OptMatch 14 o ∨ OptMatch 15 o


/-- The span `d` is the value of the option `o` that begins with the word `w`: what follows it. -/
def ValueOf (text w : List Nat) (o d : Span) : Prop :=
  d.start.val = o.start.val + w.length ∧ d.end = o.end ∧ d.start.val ≤ d.end.val ∧
    d.end.val ≤ text.length ∧
    Piece text o.start.val o.end.val = w ++ Piece text d.start.val d.end.val ∧
    44 ∉ Piece text d.start.val d.end.val

/-- The extra option `e` is the one that the option `o` (a span of `text`) names: `e.id` is the
number of the word `o` is in the list of the runtime options (in any case: `Nosuid` is `nosuid`), or
23 (`copy-symlink`) for `no-dereference`.  So `nodev` never gives `dev`, and no option gives a
runtime option that no option of the caller names. -/
def ExtraOf (text : List Nat) (e : Extra) (o : Span) : Prop :=
  (e.id.val < 22 ∧ (Piece text o.start.val o.end.val).map Fold = RuntimeWords[e.id.val]!) ∨
  (e.id.val = 23 ∧ Piece text o.start.val o.end.val = W "no-dereference")

/-- **What the options of `-v` may change of a mount.**  `s'` is `s` after options that are among
`items` (spans of `text`): the type, the source, the target, the sub path, the image's `rw` and
the file system data are the same; the extra options are those of `s` and new ones that are no more than the options, each with no
value and each the runtime option that an option of `items` names (`ExtraOf`); a directory of an overlay (`upperdir`, `workdir`) is the same or
the text after `upperdir=` or `workdir=` of an option, and has no `,`; the `idmap` is the same or
an option that is `idmap`, or `idmap=` and a text with no `,`.  (`z`, `Z`, `O`, `U`, `ro`, `rw`,
`nocopy`, `copy`, `bind`, `rbind` and the propagation are flags: any value they take is one of
the type.) -/
def OnlyTable (text : List Nat) (items : List Span) (s s' : Spec) : Prop :=
  s'.kind = s.kind ∧ s'.source = s.source ∧ s'.target = s.target ∧ s'.subpath = s.subpath ∧
  s'.image_rw = s.image_rw ∧ s'.data.val = s.data.val ∧
  (∃ new, s'.extra.val = s.extra.val ++ new ∧ new.length ≤ items.length ∧
    ∀ e ∈ new, e.value = none ∧ ∃ o ∈ items, ExtraOf text e o) ∧
  (∀ d, s'.upperdir = some d → s.upperdir = some d ∨
    ∃ o ∈ items, ValueOf text (W "upperdir=") o d) ∧
  (∀ d, s'.workdir = some d → s.workdir = some d ∨
    ∃ o ∈ items, ValueOf text (W "workdir=") o d) ∧
  (∀ d, s'.idmap = some d → s.idmap = some d ∨
    ∃ o ∈ items, d = o ∧ (Piece text o.start.val o.end.val = W "idmap" ∨
      ∃ r, Piece text o.start.val o.end.val = W "idmap=" ++ r ∧ 44 ∉ r))


/-- The pieces of the text that the spans of `items` are. -/
def Pieces (text : List Nat) (items : List Span) : List (List Nat) :=
  items.map (fun o => Piece text o.start.val o.end.val)

/-- At most one of the options is `bind` or `rbind`. -/
def AtMostOneRecursion (ps : List (List Nat)) : Prop :=
  ps.countP (fun p => decide (IsRecursion p)) ≤ 1

/-- Each option is empty (the empty ones are skipped) or a table option, and at most one is `bind`
or `rbind`. -/
def AreOptions (ps : List (List Nat)) : Prop :=
  (∀ p ∈ ps, p = [] ∨ TableOption p) ∧ AtMostOneRecursion ps

/-- An absolute path with no `:` (the text of `-v` could not say it). -/
def AbsoluteDir (l : List Nat) : Prop := l.head? = some 47 ∧ 58 ∉ l

/-- **What a mount of options must keep**: `upperdir` and `workdir` only with `O`, both or none,
each an absolute directory; `O` with none of `z`, `Z`, `U` and `idmap`. -/
def OverlayRules (text : List Nat) (s : Spec) : Prop :=
  (s.overlay = false → s.upperdir = none ∧ s.workdir = none) ∧
  (s.upperdir.isSome = s.workdir.isSome) ∧
  (∀ d, s.upperdir = some d → AbsoluteDir (Piece text d.start.val d.end.val)) ∧
  (∀ d, s.workdir = some d → AbsoluteDir (Piece text d.start.val d.end.val)) ∧
  (s.overlay = true → s.relabel = none ∧ s.chown = false ∧ s.idmap = none)


/-- The directory, if there is one, is a piece of the text. -/
def WellDir (text : Slice Std.U8) (dir : Option Span) : Prop :=
  ∀ d, dir = some d → d.start.val ≤ d.end.val ∧ d.end.val ≤ text.length

/-- **`parse_options` accepts exactly the options of the table.**  Given the options of `-v`, one
span each (the empty ones are skipped), `parse_options` returns, and says `Ok` exactly when: each
option is a `TableOption` (`z`, `Z`, `O`, `U`, `idmap`, `idmap=V`, `no-dereference`, `upperdir=V`,
`workdir=V` with no `,` in `V`, `ro`, `readonly`, `rw`, `nocopy`, `copy`, `bind`, `rbind` and the
propagations, the runtime options and the ignored ones, in any case where the table says so), at
most one of them is `bind` or `rbind`, and the mount it leaves keeps the rules of an overlay
(`OverlayRules`: `upperdir` and `workdir` only with `O`, both or none, each an absolute path with
no `:`; `O` takes none of `z`, `Z`, `U` and `idmap`).  Any other option, `--privileged` or a
typo, is refused.

The overlay rules on the right are about the mount `parse_options` LEAVES (`r.2`), not about the
text: which flag a word sets is not claimed, so an `O,z` is refused if `z` set the relabel, and
the claim does not say that it does.  The same for `ro`/`rw`, `U`, `idmap` and the propagations.

Not said: which fault it names, which flag each word sets (only what the options may change:
`OptionsChangeOnlyWhatTheTableSays`), a text of `usize::MAX` bytes. -/
def OptionsAreExactlyTheTable : Prop :=
  ∀ (text : Slice Std.U8) (items : Slice Span) (s : Spec),
    (∀ o ∈ items.val, o.start.val ≤ o.end.val ∧ o.end.val ≤ text.length) →
    text.length < Std.Usize.max → s.extra.val.length + items.length ≤ Std.Usize.max →
    WellDir text s.upperdir → WellDir text s.workdir →
    parse_options text items s ⦃ r =>
      (r.1 = core.result.Result.Ok () ↔
        (AreOptions (Pieces (Bytes text.val) items.val) ∧ OverlayRules (Bytes text.val) r.2)) ⦄

/-- **The options change only what the table says.**  Whatever `parse_options` answers (also when it
refuses), the mount it leaves is the mount it was given but for what `OnlyTable` lists: the type,
the source, the target, the sub path, the `rw` of an image and the data are the same; the extra
options are the old ones and at most one new for each option, of the runtime list and with no
value; `upperdir`, `workdir` and `idmap` are the old ones or, from an option, a text with no `,`
(the engine joins the options of a mount with commas, so no `,` goes into a value).  The source,
the target and the sub path of a mount are never touched by an option.

Not said: that a flag takes the value the option means. -/
def OptionsChangeOnlyWhatTheTableSays : Prop :=
  ∀ (text : Slice Std.U8) (items : Slice Span) (s : Spec),
    (∀ o ∈ items.val, o.start.val ≤ o.end.val ∧ o.end.val ≤ text.length) →
    text.length < Std.Usize.max → s.extra.val.length + items.length ≤ Std.Usize.max →
    WellDir text s.upperdir → WellDir text s.workdir →
    parse_options text items s ⦃ r => OnlyTable (Bytes text.val) items.val s r.2 ⦄


/-! ### The target of a mount -/

/-- One component of a path met when it is cleaned, as Go's `filepath.Clean` does: an empty one
and `.` change nothing, `..` takes the last one that is kept off (and nothing, at the root), any
other is kept. -/
def CleanStep (kept : List (List Nat)) (c : List Nat) : List (List Nat) :=
  if c = [] ∨ c = [46] then kept else if c = [46, 46] then kept.dropLast else kept ++ [c]

/-- The components that are left of a path cut at its `/`. -/
def CleanComponents (cs : List (List Nat)) : List (List Nat) := cs.foldl CleanStep []

/-- Components written, each after a `/`: `/a/b`. -/
def Joined (cs : List (List Nat)) : List Nat := cs.flatMap (fun c => 47 :: c)

/-- **A clean absolute path**: it begins with `/`, has no NUL, and none of its components (the text
after the first `/`, cut at the `/`) is empty (so no `//`, no `/` at the end, and it is not `/`),
`.` or `..`. -/
def IsCleanPath (p : List Nat) : Prop :=
  p.head? = some 47 ∧ 0 ∉ p ∧
    ∀ cs, CutsAt p.tail cs → ∀ c ∈ cs, c ≠ [] ∧ c ≠ [46] ∧ c ≠ [46, 46]

/-- **`clean_target` cleans a path as Go does.**  For a range `s` of the buffer, with room for the
cleaned path after it (it is no longer than the range), `clean_target` returns; the buffer is the
buffer it was given and then the bytes `app` it appended (at most as many as the range has, and one; nothing when it refuses); and it answers
`Ok t` exactly when the range begins with `/`, has no NUL byte, and cleans to more than the root,
and then `t` is the place of `app` in the buffer and `app` is the components that are left of the
path (`CleanComponents` of the path cut at its `/`), each after a `/`.  A target that is not
absolute, that has a NUL or that is `/` (also `/.` and `/a/..`) is refused.

Not said: which fault it names (`TargetNotAbsolute`, `TargetRoot`). -/
def CleanTargetCleansAsGoDoes : Prop :=
  ∀ (text : alloc.vec.Vec Std.U8) (s : Span), s.start.val ≤ s.end.val → s.end.val ≤ text.val.length →
    text.val.length + (s.end.val - s.start.val) + 1 ≤ Std.Usize.max →
    clean_target text s ⦃ r =>
      ∃ app : List Std.U8, r.2.val = text.val ++ app ∧ app.length ≤ s.end.val - s.start.val + 1 ∧
      ((∃ t, r.1 = core.result.Result.Ok t) ↔
        ((Piece (Bytes text.val) s.start s.end).head? = some 47 ∧
          0 ∉ Piece (Bytes text.val) s.start s.end ∧
          ∃ cs, CutsAt (Piece (Bytes text.val) s.start s.end) cs ∧ Joined (CleanComponents cs) ≠ [])) ∧
      (∀ f, r.1 = core.result.Result.Err f → app = []) ∧
      (∀ t, r.1 = core.result.Result.Ok t →
        t.start.val = text.val.length ∧ t.end.val = r.2.val.length ∧
        ∀ cs, CutsAt (Piece (Bytes text.val) s.start s.end) cs → Bytes app = Joined (CleanComponents cs)) ⦄

/-- **The target of an accepted mount is clean.**  What `clean_target` appends and answers `Ok` for
is a clean absolute path (`IsCleanPath`): it begins with `/`, has no NUL, and no component that is
empty, `.` or `..`.  A `..` in a target never reaches the runtime, and neither does `//` or a NUL.

Not said: that a link in the path of the container does not lead out (the runtime follows it). -/
def AcceptedTargetIsClean : Prop :=
  ∀ (text : alloc.vec.Vec Std.U8) (s : Span), s.start.val ≤ s.end.val → s.end.val ≤ text.val.length →
    text.val.length + (s.end.val - s.start.val) + 1 ≤ Std.Usize.max →
    clean_target text s ⦃ r =>
      ∀ t, r.1 = core.result.Result.Ok t →
        t.start.val ≤ t.end.val ∧ t.end.val ≤ r.2.val.length ∧
        IsCleanPath (Piece (Bytes r.2.val) t.start t.end) ⦄


/-! ### What a mount must keep -/

/-- A tmpfs, a ramfs or a devpts mount: in memory, with no file system under it. -/
def IsMemoryKind (k : Kind) : Prop := k = Kind.Tmpfs ∨ k = Kind.Ramfs ∨ k = Kind.Devpts

/-- A bind or a volume mount. -/
def IsBindOrVolume (k : Kind) : Prop := k = Kind.Bind ∨ k = Kind.Volume

/-- A path that names a directory, so that a link at its end is followed: two or more bytes that
end in `/` (byte 47), or in `/.` or `/..` (46 is `.`). -/
def EndsAsDirectory (p : List Nat) : Prop :=
  (∃ rest a, p = rest ++ [a, 47]) ∨ (∃ rest, p = rest ++ [47, 46]) ∨ (∃ rest, p = rest ++ [47, 46, 46])

/-- **What `validate` refuses**, as a list of the pairs that go together, whatever the text said:

- a bind mount has an absolute source; a volume has none (an anonymous one) or a name that is
  podman's; an image has a source that is not empty
- `rro` (the runtime option) needs a bind or volume mount that is read-only and recursive
- `O` (an overlay) needs a bind or volume mount, a source and no sub path
- a sub path is of a bind, volume or image mount, not of memory; `U` and `idmap` do not go together;
  `U` and a sub path do not go together on a bind mount; `idmap` is not of memory
- a tmpfs, an image and a ramfs take no SELinux relabeling (`z`, `Z`)
- a sub path is not empty, has no NUL and no component `..` (`IsSubpath`)
- `copy-symlink` (`no-dereference`) goes with neither `src-nofollow` nor `dest-nofollow`
- `src-nofollow` and `copy-symlink` go with neither `O` nor a sub path, which follow the source,
  nor with a source that ends as a directory (`EndsAsDirectory`).

Anything else goes through. -/
def MountRules (text : List Nat) (s : Spec) : Prop :=
  (s.kind = Kind.Bind → ∃ src, s.source = some src ∧
    (Piece text src.start.val src.end.val).head? = some 47) ∧
  (s.kind = Kind.Volume → ∀ src, s.source = some src →
    IsVolumeName (Piece text src.start.val src.end.val)) ∧
  (s.kind = Kind.Image → ∃ src, s.source = some src ∧ Piece text src.start.val src.end.val ≠ []) ∧
  ((∃ e ∈ s.extra.val, e.id.val = 19) →
    IsBindOrVolume s.kind ∧ s.read_only = true ∧ s.non_recursive = false) ∧
  (s.overlay = true → IsBindOrVolume s.kind ∧ s.source ≠ none ∧ s.subpath = none) ∧
  (s.subpath ≠ none → ¬ IsMemoryKind s.kind) ∧
  ¬ (s.chown = true ∧ s.idmap ≠ none) ∧
  ¬ (s.subpath ≠ none ∧ s.chown = true ∧ s.kind = Kind.Bind) ∧
  (s.idmap ≠ none → ¬ IsMemoryKind s.kind) ∧
  ((s.kind = Kind.Tmpfs ∨ s.kind = Kind.Image ∨ s.kind = Kind.Ramfs) → s.relabel = none) ∧
  (∀ sub, s.subpath = some sub → IsSubpath (Piece text sub.start.val sub.end.val)) ∧
  ¬ ((∃ e ∈ s.extra.val, e.id.val = 23) ∧
    ((∃ e ∈ s.extra.val, e.id.val = 20) ∨ (∃ e ∈ s.extra.val, e.id.val = 21))) ∧
  (((∃ e ∈ s.extra.val, e.id.val = 20) ∨ (∃ e ∈ s.extra.val, e.id.val = 23)) →
    s.overlay = false ∧ s.subpath = none ∧
    ∀ src, s.source = some src → ¬ EndsAsDirectory (Piece text src.start.val src.end.val))

/-- The source and the sub path of the mount are pieces of the text. -/
def WellSpans (text : Slice Std.U8) (s : Spec) : Prop :=
  (∀ src, s.source = some src → src.start.val ≤ src.end.val ∧ src.end.val ≤ text.length) ∧
  (∀ sub, s.subpath = some sub → sub.start.val ≤ sub.end.val ∧ sub.end.val ≤ text.length)

/-- **`validate` refuses exactly the mounts that break `MountRules`.**  For a mount whose source and
sub path are pieces of the text, `validate` returns, and says `Ok` exactly when `MountRules` holds:
each kind of mount has the source it needs, `rro` and `O` the kind and the flags they need, the
sub path, `U` and `idmap` the kinds they go with, the relabeling the kinds that take it, the sub
path is a sub path (no `..`, no NUL, not empty), `copy-symlink` is not given with a `nofollow`
option, and neither it nor `src-nofollow` with `O`, a sub path or a source that ends as a directory.
No other pair is refused, and none that is listed goes through.

Not said: which fault it names. -/
def ValidateRefusesExactlyTheseMounts : Prop :=
  ∀ (text : Slice Std.U8) (s : Spec), WellSpans text s → text.length < Std.Usize.max →
    validate text s ⦃ r => (r = core.result.Result.Ok () ↔ MountRules (Bytes text.val) s) ⦄


/-! ### A mount of values -/

/-- The parts of a mount given as values are pieces of the buffer: the source (if any), the target,
each option and the sub path (if any). -/
def WellValues (text : alloc.vec.Vec Std.U8) (source : Option Span) (target : Span)
    (options : Slice Span) (subpath : Option Span) : Prop :=
  (∀ src, source = some src → src.start.val ≤ src.end.val ∧ src.end.val ≤ text.val.length) ∧
  (target.start.val ≤ target.end.val ∧ target.end.val ≤ text.val.length) ∧
  (∀ o ∈ options.val, o.start.val ≤ o.end.val ∧ o.end.val ≤ text.val.length) ∧
  (∀ sub, subpath = some sub → sub.start.val ≤ sub.end.val ∧ sub.end.val ≤ text.val.length)

/-- **What the options of a mount of values leave of it**: no data of a tmpfs; the extra options are
runtime options with no value; a directory of an overlay is what follows `upperdir=` or `workdir=` in
an option, and `idmap` is an option that is `idmap` or `idmap=` and a text, with no `,` in any value
(the engine joins the options of a mount with commas). -/
def NoInjection (text : List Nat) (options : List Span) (s : Spec) : Prop :=
  s.data.val = [] ∧
  (∀ e ∈ s.extra.val, e.value = none ∧ ∃ o ∈ options, ExtraOf text e o) ∧
  (∀ d, s.upperdir = some d → ∃ o ∈ options, ValueOf text (W "upperdir=") o d) ∧
  (∀ d, s.workdir = some d → ∃ o ∈ options, ValueOf text (W "workdir=") o d) ∧
  (∀ d, s.idmap = some d → ∃ o ∈ options, d = o ∧ (Piece text o.start.val o.end.val = W "idmap" ∨
    ∃ r, Piece text o.start.val o.end.val = W "idmap=" ++ r ∧ 44 ∉ r))

/-- **`from_values` keeps the values it is given.**  A mount of values (the REST API, a build's
VOLUME, the volumes of an image's config, `--volumes-from`: what `MountSpec::at`, `of`, `bind`,
`volume` and `image` call) is made of the type, the source, the target, the options and the sub
path as the caller gives them, one value each, and nothing is split: when `from_values` answers
`Ok s`, `s` has the type given, the very span of the source and of the sub path that was given (so
a `:`, a `,` or a `"` in a path is a byte of it, and the text of the source and of the sub path is
the one that was pushed), and the target is the path given, cleaned as Go does (`CleanTargetCleansAsGoDoes`)
and appended to the buffer.

Not said: that the shell turns the spans into the strings they are (it does: `str_of`). -/
def FromValuesKeepsTheValues : Prop :=
  ∀ (text : alloc.vec.Vec Std.U8) (kind : Kind) (source : Option Span) (target : Span)
    (options : Slice Span) (subpath : Option Span),
    WellValues text source target options subpath →
    text.val.length + (target.end.val - target.start.val) + 2 ≤ Std.Usize.max →
    from_values text kind source target options subpath ⦃ r =>
      ∃ app : List Std.U8, r.2.val = text.val ++ app ∧
      ∀ s, r.1 = core.result.Result.Ok s →
        s.kind = kind ∧ s.source = source ∧ s.subpath = subpath ∧
        ∃ cs, CutsAt (Piece (Bytes text.val) target.start target.end) cs ∧
          s.target.start.val = text.val.length ∧ s.target.end.val = r.2.val.length ∧
          Bytes app = Joined (CleanComponents cs) ⦄

/-- **A mount of values is built of allowed parts only.**  When `from_values` answers `Ok s`: the
target is a clean absolute path (no `..`, no `//`, no NUL); the options are options of the table
(`AreOptions`) and add to the mount only what `NoInjection` says: runtime options with no value, and
directories and an `idmap` with no `,`; the mount keeps the rules of an overlay (`OverlayRules`) and
`MountRules` (the source the type needs, `rro` and `O` with their kinds, a sub path with no `..` and
no NUL, the pairs of options that go together).  `from_values` starts from a blank mount, so the
extra options and the data it has are only what `NoInjection` lists: each extra option is the
runtime option that an option given by the caller names (`nodev` never gives `dev`, and nothing
gives `suid` that no option says), and no value of an option can hold a `,`.

Not said: that a flag (`ro`, `nocopy`, a propagation, `z`, `U`, `O`) is set by its word, which fault
it names, and that the engine writes what it builds as it reads it (`PushingAFieldAddsThatField`
and `FieldsReadTheRecord` are about that). -/
def FromValuesBuildsOnlyAllowedMounts : Prop :=
  ∀ (text : alloc.vec.Vec Std.U8) (kind : Kind) (source : Option Span) (target : Span)
    (options : Slice Span) (subpath : Option Span),
    WellValues text source target options subpath →
    text.val.length + (target.end.val - target.start.val) + 2 ≤ Std.Usize.max →
    from_values text kind source target options subpath ⦃ r =>
      ∀ s, r.1 = core.result.Result.Ok s →
        IsCleanPath (Piece (Bytes r.2.val) s.target.start s.target.end) ∧
        AreOptions (Pieces (Bytes text.val) options.val) ∧
        NoInjection (Bytes r.2.val) options.val s ∧
        OverlayRules (Bytes r.2.val) s ∧ MountRules (Bytes r.2.val) s ⦄


/-! ### Totality of the parsers -/

/-- **What the parsers of `-v`, `--mount` and `--tmpfs` answer.**  For an argument that is a range
of the buffer, when the buffer and the argument are less than a quarter of `usize::MAX` bytes
(the address space is not more, and the real limits are 16 MiB for a REST body and 1 MiB for the
rest), each parser returns (no index outside the text, no sum that wraps, no vector that overflows,
every loop ends), and when it answers `Ok s`:

- `parse_volume`: the target is a clean path (`IsCleanPath`), `MountRules` and `OverlayRules` hold,
  and there are spans of the argument, `options`, that are options of the table (`AreOptions`) and
  that give the mount only what `NoInjection` says (extra options each named by one of them, no data,
  directories and `idmap` with no `,`);
- `parse_mount`: the target is a clean path and `MountRules` holds;
- `parse_tmpfs`: the target is a clean path (a tmpfs is not given to `validate`).

Not said: which word or key sets which field of the mount for `--mount` and `--tmpfs` (that `ro`
makes it read-only, which extra options a key gives): for `-v` only the extra options are tied to the
words, as `NoInjection` says; the kind a `-v` or `--mount` has; that the answer is the one podman
gives (tested on every short string); the room (a quarter of `usize::MAX`, not the whole). -/
def TheParsersAnswerOnlyAllowedMounts : Prop :=
  (∀ (text : alloc.vec.Vec Std.U8) (arg : Span), arg.start.val ≤ arg.end.val →
    arg.end.val ≤ text.val.length →
    4 * (text.val.length + (arg.end.val - arg.start.val)) + 8 ≤ Std.Usize.max →
    parse_volume text arg ⦃ r => ∀ s, r.1 = core.result.Result.Ok s →
      IsCleanPath (Piece (Bytes r.2.val) s.target.start s.target.end) ∧
      MountRules (Bytes r.2.val) s ∧ OverlayRules (Bytes r.2.val) s ∧
      ∃ options : List Span, (∀ o ∈ options, arg.start.val ≤ o.start.val ∧ o.start.val ≤ o.end.val ∧
          o.end.val ≤ arg.end.val) ∧
        AreOptions (Pieces (Bytes r.2.val) options) ∧ NoInjection (Bytes r.2.val) options s ⦄) ∧
  (∀ (text : alloc.vec.Vec Std.U8) (arg : Span) (rootless : Bool), arg.start.val ≤ arg.end.val →
    arg.end.val ≤ text.val.length →
    4 * (text.val.length + (arg.end.val - arg.start.val)) + 8 ≤ Std.Usize.max →
    parse_mount text arg rootless ⦃ r => ∀ s, r.1 = core.result.Result.Ok s →
      IsCleanPath (Piece (Bytes r.2.val) s.target.start s.target.end) ∧
      MountRules (Bytes r.2.val) s ⦄) ∧
  (∀ (text : alloc.vec.Vec Std.U8) (arg : Span), arg.start.val ≤ arg.end.val →
    arg.end.val ≤ text.val.length →
    4 * (text.val.length + (arg.end.val - arg.start.val)) + 8 ≤ Std.Usize.max →
    parse_tmpfs text arg ⦃ r => ∀ s, r.1 = core.result.Result.Ok s →
      IsCleanPath (Piece (Bytes r.2.val) s.target.start s.target.end) ⦄)

end

/-- **The words of the propagations are their names.**  `propagation_word` gives each of the eight
propagations its word, and `propagation` of that word answers that propagation (not another);
and whenever `propagation` of any word answers a propagation `p`, the word is the word of `p`, byte
for byte.  So the two functions are inverse on the eight words, and a word of another spelling answers
nothing.  (That `propagation` answers nothing for a text that is none of the eight is the first
half of what `OptionsAreExactlyTheTable` uses.)

Not said: that the words are those of the kernel or of podman (`private` and the rest: a reviewer reads
`PropagationWords`), which mount flag a propagation gives the runtime, and the case folding of the
`-v` options (`propagation_fold` lowers the letters before it asks; here the word is exact). -/
def ThePropagationWordsAreTheirNames : Prop :=
  (∀ p : Propagation, ∃ w, propagation_word p = ok w ∧ propagation w ⦃ r => r = some p ⦄) ∧
  (∀ w : Slice Std.U8, propagation w ⦃ r => ∀ p, r = some p →
    ∃ w', propagation_word p = ok w' ∧ Bytes w'.val = Bytes w.val ⦄)

/-- The mount `s` that `-v` made of the argument `arg` (a range of `text`) is cut at its colons: a
bind mount or a volume; with no colon in the argument it is a volume with no source (an anonymous volume);
else its source is what is before the first colon (so it has none), and after that colon there
is at most one more.  The argument is then `SOURCE:TARGET` or `SOURCE:TARGET:OPTIONS`, and the
source, the target and the options have no colon. -/
def IsCutAtColons (text : List Nat) (arg : Span) (s : Spec) : Prop :=
  (s.kind = Kind.Bind ∨ s.kind = Kind.Volume) ∧
  ((58 ∉ Piece text arg.start.val arg.end.val ∧ s.source = none ∧ s.kind = Kind.Volume) ∨
    ∃ src, s.source = some src ∧ src.start = arg.start ∧
      58 ∉ Piece text src.start.val src.end.val ∧
      ∃ rest, Piece text arg.start.val arg.end.val =
        Piece text src.start.val src.end.val ++ 58 :: rest ∧ rest.count 58 ≤ 1)

/-- **`-v` is cut at its colons.**  For an argument of `-v` that `parse_volume` accepts (`Ok s`), the
mount is cut at the colons of the argument (`IsCutAtColons`): it is a bind mount or a volume; an argument
with no colon is an anonymous volume with no source; else the source is the bytes before the first
colon, and the rest has at most one colon more, so an argument with four or more parts is refused.
And the source tells the kind: it is a bind mount exactly when the source begins with `/`, a volume
when it is a volume name, and a source that begins with `.` or `~` is neither, so it is refused.

Not said: that the target is the second part (only that it is a clean path, `AcceptedTargetIsClean`),
and that the options are the third (`TheParsersAnswerOnlyAllowedMounts` says they are spans of the
argument and of the table); which fault a refusal names; that the answer is podman's. -/
def TheVolumeIsCutAtItsColons : Prop :=
  ∀ (text : alloc.vec.Vec Std.U8) (arg : Span), arg.start.val ≤ arg.end.val →
    arg.end.val ≤ text.val.length →
    4 * (text.val.length + (arg.end.val - arg.start.val)) + 8 ≤ Std.Usize.max →
    parse_volume text arg ⦃ r => ∀ s, r.1 = core.result.Result.Ok s →
      IsCutAtColons (Bytes r.2.val) arg s ∧
      ∀ src, s.source = some src →
        ((Piece (Bytes r.2.val) src.start.val src.end.val).head? = some 47 ↔ s.kind = Kind.Bind) ∧
        (Piece (Bytes r.2.val) src.start.val src.end.val).head? ≠ some 46 ∧
        (Piece (Bytes r.2.val) src.start.val src.end.val).head? ≠ some 126 ⦄

end VolspecCore
