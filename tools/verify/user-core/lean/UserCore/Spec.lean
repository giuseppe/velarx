-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of crates/user-core, the user a container runs as: the
-- `--user` of a run, the `User` of an image or the user of a pod (`NAME`, `UID`, `NAME:GROUP`,
-- `UID:GID`) against the `/etc/passwd` and `/etc/group` of the image.  `resolve` turns them into a
-- uid, a gid, a home and the supplementary groups, or refuses.  This file is what a reviewer reads,
-- in words and in statements, with no proof; Lean checks the rest (the other files of UserCore/;
-- Theorems.lean ties each claim below to its proof).
--
-- Why it is needed: both files come from the image, so they are bytes nobody vouched for, and they
-- decide the uid and the groups of a process.  The tests of the crate (src/rules.rs, src/walk.rs)
-- check the rules on every small input; each claim below is the same rule for EVERY byte string.
-- A proof is worth what its statement says, so each claim has a comment of what it claims and of
-- what it does NOT.
--
-- Words.  A LINE of a file ends at a newline (a carriage return before it is no part of it).  A
-- passwd ENTRY is a line with at least six colons, whose third field (uid) and fourth (gid) are
-- ids; the first field is the name, the sixth the home.  A group line has at least three colons,
-- an id in the third field, and the members (separated by commas) after the next one; a line that
-- starts with `#` is a comment.  An ID is one or more digits whose value is below 4294967295
-- (`ParsedId`).  The USER PART of a user string is what comes before its first colon, the GROUP
-- PART what comes after (`UserPart`, `GroupPart`); the empty string is read as `0`
-- (`UserString`).  `Lists` says a name is a whole member between commas.
--
-- Total correctness: each claim says that the function RETURNS (no panic, no overflow, no byte
-- read outside the data) and what its answer is.  The one condition a claim names is `Short`: a
-- Rust slice is never as long as `Usize.max`, so that the place after its end fits in a `usize`.
--
-- Read before this file: the header of crates/user-core/src/lib.rs, and rules.rs.
--
-- Index.  What each claim is about:
--
--   Claimed (each for every passwd, group, user string, list of added groups and `strict`;
--   `passwd_find`, `has_gid` and `home` for every file and argument):
--     ResolveAlwaysReturns             `resolve` and its helpers return on any bytes
--     AnIdIsTheNumberWritten           `parse_id`: exactly the digits, below 4294967295
--     PasswdFindIsTheFirstMatch        `passwd_find` answers the first entry with the name or uid,
--                                      none exactly when there is none; `has_uid` likewise
--     ANumericUserKeepsItsId           a numeric user keeps the uid written, and with no entry of
--                                      that uid the gid is 0 and there is no home
--     ANumericUserTakesTheFirstEntryOfItsUid   with an entry of that uid, its home and gid
--     ANamedUserIsAnEntryOfTheFile     a named user is an entry of a line of the passwd file
--     ANamedUserIsTheFirstEntryOfItsName   the first entry of that name; `NoUser` exactly when
--                                      there is none
--     TheGroupsAreIdsOnceAndBounded    gid first, no gid twice, at most 65536, ids below the limit
--     WhereAGroupComesFrom             each group is the gid, a `group_add`, or a group listing the user
--     TheGroupsAreComplete             and each such group is there: the gid of the group part,
--                                      every `group_add`, every group line that lists the user
--     ABadGroupAddIsRefused            a `group_add` that names no gid (digits that are no id, a
--                                      name no group line has) gives a refusal, never an answer
--     TheRefusalsAreOnlyThese          every refusal has its reason: a number is never `NoUser`,
--                                      `TooManyGroups` only with 65537 different gids of the user,
--                                      `BadGroupId` and `NoGroup` only for a group that names none
--     TheRefusalsOfTheUserString       `Malformed` and `BadUserId` exactly when
--     TheEmptyUserIsZero               the empty user string is `0`
--     ABadGroupPartIsRefused           a group part that names no gid gives a refusal, never an answer
--     AGroupIdIsInTheFileExactly       `has_gid` is true exactly when a group line has that gid
--     HomeIsChosenAsSaid               `home`: an empty home is `/`, a home is the entry's, none is
--                                      `/` or the working directory by `workdir_empty`
--
--   Mutations the claims catch (each fails the claim named): a `passwd_find` that answers none,
--   or the last matching entry (`PasswdFindIsTheFirstMatch`, `ANamedUserIsTheFirstEntryOfItsName`);
--   a numeric user with an entry that gets gid 0 (`ANumericUserTakesTheFirstEntryOfItsUid`); a
--   `group_gid` that finds nothing (`TheRefusalsAreOnlyThese`) or the last group
--   (`TheGroupsAreComplete`); a group left out of, or added to, the list of a user
--   (`TheGroupsAreComplete`, `WhereAGroupComesFrom`); a `has_gid` that tests `!=` for `==`, that
--   skips a line or stops at the first group line (`AGroupIdIsInTheFileExactly`); a group part
--   that names no gid and is answered all the same (`ABadGroupPartIsRefused`); `home` with the
--   empty and the non-empty home, or `/` and the working directory, swapped
--   (`HomeIsChosenAsSaid`).  No claim about `resolve` is stated through `has_uid`, `has_gid` or
--   `passwd_find`: they are stated over the lines of the file.
--
--   Trusted (not checked here):
--     Charon and Aeneas (the versions in ../../pins) and the models Aeneas has of the library;
--     Models.lean, the three functions of the standard library written by hand: `Option::branch`
--     and `Option::from_residual` (the `?` on an option) and `Option::eq`; Lean itself.
--
--   Not claimed (the biggest gap first):
--     - which of `BadGroupId` and `NoGroup` is answered when a group is bad, and that
--       `TooManyGroups` is answered, rather than some other refusal, when more than 65536 gids
--       are asked for (an answer there is shown impossible, not what the refusal is);
--     - the order of the groups beyond the gid first (the `group_add` in their order, then the
--       groups of the file in the order of the file are tested, not proved);
--     - what the shell does with the answer: reads of the files below the root and their bounds,
--       the words of the errors, `keep-groups`, the entries added for a user the image has not
--       (crates/runtime/src/container/userspec.rs:278,285 calls `has_uid` and `has_gid` to decide
--       which entries to add: only what those two answer is claimed, not that the shell asks);
--     - the time and the memory used.
--
-- Notation: `f x ⦃ r => P r ⦄` is "the Rust `f` returns on `x`, with no panic and no endless loop,
-- and its answer `r` satisfies `P`"; `↑x` is the number of a machine integer; `l[i]?` is the
-- byte at the place `i` of `l`, if there is one; `∀`, `∃`, `∧`, `∨`, `→`, `↔` are "for all",
-- "there is", "and", "or", "if ... then", "exactly when".
import Extracted.Funs
open Aeneas Aeneas.Std Result velarx_user_core
namespace UserCore

/-- The byte is an ASCII digit, `0` to `9`. -/
def IsDigit (b : Std.U8) : Prop := 48 ≤ b.val ∧ b.val ≤ 57
/-- The bytes are one or more digits. -/
def IsDigits (s : List Std.U8) : Prop := s ≠ [] ∧ ∀ b ∈ s, IsDigit b
/-- The number that digits write in decimal. -/
def Value (s : List Std.U8) : Nat := s.foldl (fun n b => 10 * n + (b.val - 48)) 0
/-- 4294967295, which means "no id" to the kernel: never an id of ours. -/
def NoId : Nat := 4294967295

/-- The byte is a colon. -/
def Colon (b : Std.U8) : Bool := b.val == 58
/-- The user string `u` as it is read: the empty one is `0`. -/
def UserString (u : List Std.U8) : List Std.U8 := if u = [] then [48#u8] else u
/-- The user part of a user string: the bytes before the first colon. -/
def UserPart (u : List Std.U8) : List Std.U8 := u.takeWhile (fun b => !Colon b)
/-- The group part of a user string: the bytes after the first colon, if it has one. -/
def GroupPart (u : List Std.U8) : Option (List Std.U8) :=
  if u.any Colon then some (u.drop ((UserPart u).length + 1)) else none

/-- The byte at the place `i` is the number `c`. -/
def ByteAt (d : List Std.U8) (i c : Nat) : Prop := d[i]?.map (·.val) = some c

/-- Whether the byte at a place is a given number can be decided. -/
instance (d : List Std.U8) (i c : Nat) : Decidable (ByteAt d i c) := by unfold ByteAt; infer_instance

/-- No byte from the place `a` to before `b` is `c`. -/
def NoByte (d : List Std.U8) (c a b : Nat) : Prop := ∀ i, a ≤ i → i < b → ¬ ByteAt d i c

/-- `start` to `stop` is a line of `d`: it starts the file or follows a newline, has no newline in
it and ends at the end of the file, at a newline, or at a carriage return before a newline; a
carriage return before a newline is no part of the line, so a line has one `stop`. -/
def IsLine (d : List Std.U8) (start stop : Nat) : Prop :=
  start ≤ stop ∧ stop ≤ d.length ∧ (start = 0 ∨ ByteAt d (start - 1) 10) ∧ NoByte d 10 start stop ∧
    (stop = d.length ∨ (ByteAt d stop 10 ∧ ¬ (start < stop ∧ ByteAt d (stop - 1) 13)) ∨
      (ByteAt d stop 13 ∧ ByteAt d (stop + 1) 10))

/-- The places of the colons from `start` to before `stop`. -/
def Colons (d : List Std.U8) (start stop : Nat) : List Nat :=
  (List.range' start (stop - start)).filter (fun i => decide (ByteAt d i 58))

/-- `s` is the written form of the id `n`. -/
def ParsedId (s : List Std.U8) (n : Std.U32) : Prop := IsDigits s ∧ Value s = n.val ∧ n.val < NoId

/-- `e` is the passwd entry that a line of `d` makes: it has at least six colons, and the name, the
uid, the gid, the gecos and the home are what lies between them. -/
def IsPasswdEntry (d : List Std.U8) (start stop : Nat) (e : Passwd) : Prop :=
  ∃ c0 c1 c2 c3 c4 c5 rest, Colons d start stop = c0 :: c1 :: c2 :: c3 :: c4 :: c5 :: rest ∧
    e.name.1.val = start ∧ e.name.2.val = c0 ∧
    ParsedId (List.slice (c1 + 1) c2 d) e.uid ∧ ParsedId (List.slice (c2 + 1) c3 d) e.gid ∧
    e.gecos.1.val = c3 + 1 ∧ e.gecos.2.val = c4 ∧ e.home.1.val = c4 + 1 ∧ e.home.2.val = c5

/-- The name, the gid and the members of `g` lie between the first colons of the line. -/
def GroupColons (d : List Std.U8) (start stop : Nat) (g : GroupLine) : Prop :=
  ∃ c0 c1 c2 rest, Colons d start stop = c0 :: c1 :: c2 :: rest ∧
    g.name.1.val = start ∧ g.name.2.val = c0 ∧ ParsedId (List.slice (c1 + 1) c2 d) g.gid ∧
    g.members.1.val = c2 + 1 ∧ g.members.2.val = (rest.head?.getD stop)

/-- `g` is the group line of `d` from `start` to `stop`: not a comment, and with the colons. -/
def IsGroupEntry (d : List Std.U8) (start stop : Nat) (g : GroupLine) : Prop :=
  ¬ (start < stop ∧ ByteAt d start 35) ∧ GroupColons d start stop g

/-- The entry `e` of the passwd file `d` has the name or the uid asked for. -/
def Matches (d : List Std.U8) (who : Option (Slice Std.U8)) (uid : Option Std.U32)
    (e : Passwd) : Prop :=
  (∃ n, who = some n ∧ List.slice e.name.1.val e.name.2.val d = n.val) ∨ uid = some e.uid

/-- `e` is an entry of the passwd file `d` that has the name or the uid asked for. -/
def FoundEntry (d : List Std.U8) (who : Option (Slice Std.U8)) (uid : Option Std.U32)
    (e : Passwd) : Prop :=
  ∃ start stop, IsLine d start stop ∧ IsPasswdEntry d start stop e ∧ Matches d who uid e

/-- `e` is the FIRST entry of the passwd file `d` that has the name or the uid asked for: an entry
of a line of `d` with it, and no entry of an earlier line has it. -/
def FirstEntry (d : List Std.U8) (who : Option (Slice Std.U8)) (uid : Option Std.U32)
    (e : Passwd) : Prop :=
  ∃ start stop, IsLine d start stop ∧ IsPasswdEntry d start stop e ∧ Matches d who uid e ∧
    ∀ start' stop' e', IsLine d start' stop' → start' < start → IsPasswdEntry d start' stop' e' →
      ¬ Matches d who uid e'

/-- No line of the passwd file `d` is an entry with the name or the uid asked for. -/
def NoEntry (d : List Std.U8) (who : Option (Slice Std.U8)) (uid : Option Std.U32) : Prop :=
  ¬ ∃ start stop e, IsLine d start stop ∧ IsPasswdEntry d start stop e ∧ Matches d who uid e

/-- `a` to `b` is one of the comma separated fields of the members `m0` to `m1` of `d`. -/
def FieldOf (d : List Std.U8) (m0 m1 a b : Nat) : Prop :=
  m0 ≤ a ∧ a ≤ b ∧ b ≤ m1 ∧ (a = m0 ∨ ByteAt d (a - 1) 44) ∧ (b = m1 ∨ ByteAt d b 44) ∧
    NoByte d 44 a b

/-- `word` is one of the comma separated members `m` of `d`, whole. -/
def Lists (d : List Std.U8) (m : Nat × Nat) (word : List Std.U8) : Prop :=
  ∃ a b, FieldOf d m.1 m.2 a b ∧ List.slice a b d = word

/-- `gid` is that of a group line of `d` of the name `word`. -/
def GroupNamed (d : List Std.U8) (word : List Std.U8) (gid : Std.U32) : Prop :=
  ∃ start stop g, IsLine d start stop ∧ IsGroupEntry d start stop g ∧ g.gid = gid ∧
    List.slice g.name.1.val g.name.2.val d = word

/-- `x` is the gid of the FIRST group line of `d` of the name `word`: a group line of that name, and
no earlier group line has that name. -/
def FirstGroupNamed (d : List Std.U8) (word : List Std.U8) (x : Std.U32) : Prop :=
  ∃ start stop g, IsLine d start stop ∧ IsGroupEntry d start stop g ∧ g.gid = x ∧
    List.slice g.name.1.val g.name.2.val d = word ∧
    ∀ start' stop' g', IsLine d start' stop' → start' < start → IsGroupEntry d start' stop' g' →
      List.slice g'.name.1.val g'.name.2.val d ≠ word

/-- No line of the group file `d` is a group line of the name `word`. -/
def NoGroupNamed (d : List Std.U8) (word : List Std.U8) : Prop :=
  ¬ ∃ start stop g, IsLine d start stop ∧ IsGroupEntry d start stop g ∧
    List.slice g.name.1.val g.name.2.val d = word

/-- The group `g` of `--group-add` or of the user string is read as the gid `x`, whatever the file
has to say about the name: it is written as an id, or it is not all digits and `x` is the gid of the
first group line of that name. -/
def GroupIs (d : List Std.U8) (g : List Std.U8) (x : Std.U32) : Prop :=
  ParsedId g x ∨ (¬ IsDigits g ∧ FirstGroupNamed d g x)

/-- The group `g` of `--group-add` or of the user string names the gid `x`: it is written as an id,
or (not all digits) it is the name of a group line of the file. -/
def NamesGroup (group : List Std.U8) (g : List Std.U8) (x : Std.U32) : Prop :=
  ParsedId g x ∨ (¬ IsDigits g ∧ GroupNamed group g x)

/-- `e` is the entry of the passwd file `d` that the user part `n` of a user string with the uid
`uid`
stands for: the first entry with that uid when `n` is digits, the first entry of that name else. -/
def TheEntryOf (d : List Std.U8) (n : List Std.U8) (uid : Std.U32) (e : Passwd) : Prop :=
  (IsDigits n ∧ FirstEntry d none (some uid) e) ∨
    (¬ IsDigits n ∧ ∃ nm : Slice Std.U8, nm.val = n ∧ FirstEntry d (some nm) none e)

/-- A refusal that comes from the groups of the request. -/
def GroupRefusal (r : Refusal) : Prop :=
  r = Refusal.TooManyGroups ∨ (∃ w, r = Refusal.BadGroupId w) ∨ (∃ w, r = Refusal.NoGroup w)

/-- A list of 65537 gids, each different from the others, that are the gid `g0`, or that a group of
`--group-add` names, or for which `member` holds: more gids than a process may have groups. -/
def FullList (group : Slice Std.U8) (ga : Slice (alloc.vec.Vec Std.U8)) (g0 : Std.U32)
    (member : Std.U32 → Prop) : Prop :=
  ∃ L : List Std.U32, L.Nodup ∧ L.length = 65537 ∧ ∀ x ∈ L, x = g0 ∨
    (∃ (k : Nat) (s : alloc.vec.Vec Std.U8), ga.val[k]? = some s ∧ NamesGroup group.val s.val x) ∨
    member x

/-- `g` is the text of the group `w` of the request: the group part of the user string, or the group
of `group_add` at that place. -/
def GroupOf (ga : Slice (alloc.vec.Vec Std.U8)) (gp : Option (List Std.U8)) (w : Group)
    (g : List Std.U8) : Prop :=
  (w = Group.OfUser ∧ gp = some g) ∨
    ∃ (i : Std.Usize) (s : alloc.vec.Vec Std.U8), w = Group.Add i ∧ ga.val[i.val]? = some s ∧
      s.val = g

/-- `e` is the entry of the passwd file `d` that the user part `n` of a user string stands for: the
first entry of the uid written when `n` is digits, the first entry of that name else. -/
def UsersEntry (d : List Std.U8) (n : List Std.U8) (e : Passwd) : Prop :=
  (∃ uid : Std.U32, ParsedId n uid ∧ FirstEntry d none (some uid) e) ∨
    (¬ IsDigits n ∧ ∃ nm : Slice Std.U8, nm.val = n ∧ FirstEntry d (some nm) none e)

/-- `g0` is the gid of the user with the user part `n` and the group part `gp`: the gid that the
group
part is read as when there is one, else the gid of the user's entry, else 0 (a number that no entry
has). -/
def UsersGid (passwd group : Slice Std.U8) (n : List Std.U8) (gp : Option (List Std.U8))
    (g0 : Std.U32) : Prop :=
  (∃ g, gp = some g ∧ GroupIs group.val g g0) ∨
    (gp = none ∧ ((∃ e, UsersEntry passwd.val n e ∧ e.gid = g0) ∨
      (g0 = 0#u32 ∧ IsDigits n ∧ ∀ uid : Std.U32,
        ParsedId n uid → NoEntry passwd.val none (some uid))))

/-- `x` is the gid of a group line of `d` that lists `who` among its members. -/
def ListedIn (d : List Std.U8) (who : List Std.U8) (x : Std.U32) : Prop :=
  ∃ start stop g, IsLine d start stop ∧ IsGroupEntry d start stop g ∧ g.gid = x ∧
    Lists d (g.members.1.val, g.members.2.val) who

/-- `parse_id s` is `some n` exactly when `s` is one or more digits whose decimal value is `n` and
`n` is below 4294967295: `007` is 7; `-1`, `+1`, ` 1`, `1x`, the empty string and a number that does
not fit are no id, never taken modulo 2^32.  NOT said: how long it takes. -/
def AnIdIsTheNumberWritten : Prop :=
  ∀ s : Slice Std.U8, parse_id s ⦃ r => ∀ n : Std.U32, r = some n ↔ ParsedId s.val n ⦄


/-- The files are shorter than `Usize.max` bytes, so that the place after the end of each fits in a
`usize` (a Rust slice is never as long as `Usize.max`). -/
def Short (passwd group : Slice Std.U8) : Prop :=
  passwd.length < Std.Usize.max ∧ group.length < Std.Usize.max

/-- `resolve` returns, whatever the bytes of the files, the user string and the groups added (no
panic, no overflow, no endless loop), and so do the helpers `parse_id`, `split_user`, `passwd_find`,
`has_uid`, `has_gid` and `home`.  NOT said: the time or memory used (what `home` answers is
`HomeIsChosenAsSaid`). -/
def ResolveAlwaysReturns : Prop :=
  (∀ passwd group user ga strict, Short passwd group →
    resolve passwd group user ga strict ⦃ _ => True ⦄) ∧
  (∀ s, parse_id s ⦃ _ => True ⦄) ∧
  (∀ user, split_user user ⦃ _ => True ⦄) ∧
  (∀ passwd who uid, passwd.length < Std.Usize.max → passwd_find passwd who uid ⦃ _ => True ⦄) ∧
  (∀ passwd uid, passwd.length < Std.Usize.max → has_uid passwd uid ⦃ _ => True ⦄) ∧
  (∀ group gid, group.length < Std.Usize.max → has_gid group gid ⦃ _ => True ⦄) ∧
  (∀ h w, home h w ⦃ _ => True ⦄)

/-- When the user part is digits and `resolve` answers, the uid is the number written (an id, never
modulo 2^32); and for a uid that no entry of the passwd file has (no line is an entry with that
uid), there is no home and, with no group part, the gid is 0.  NOT said: that the digits are no id
(see `TheRefusalsOfTheUserString`), nor what the answer is when an entry has the uid (see
`ANumericUserTakesTheFirstEntryOfItsUid`). -/
def ANumericUserKeepsItsId : Prop :=
  ∀ passwd group user ga strict, Short passwd group →
    IsDigits (UserPart (UserString user.val)) →
    resolve passwd group user ga strict ⦃ r => ∀ res, r = core.result.Result.Ok res →
      ParsedId (UserPart (UserString user.val)) res.uid ∧
      ∀ id : Std.U32, ParsedId (UserPart (UserString user.val)) id →
        (¬ ∃ start stop e, IsLine passwd.val start stop ∧ IsPasswdEntry passwd.val start stop e ∧
          e.uid = id) →
        res.home = none ∧ (GroupPart (UserString user.val) = none → res.gid = 0#u32) ⦄

/-- When the user part is digits and the passwd file has an entry with that uid, `resolve` takes the
FIRST such entry (the first line that is an entry with that uid, as `FirstEntry` says): the home is
its home and, with no group part, the gid is its gid (not 0, and not that of a later line).  NOT
said: the groups, which are as in `WhereAGroupComesFrom`. -/
def ANumericUserTakesTheFirstEntryOfItsUid : Prop :=
  ∀ passwd group user ga strict, Short passwd group →
    IsDigits (UserPart (UserString user.val)) →
    resolve passwd group user ga strict ⦃ r => ∀ res, r = core.result.Result.Ok res →
      ∀ e, FirstEntry passwd.val none (some res.uid) e →
        res.home = some e.home ∧ (GroupPart (UserString user.val) = none → res.gid = e.gid) ⦄

/-- `passwd_find` answers the FIRST entry of the passwd file that has the name or the uid asked for:
some entry `e` exactly when `e` is an entry of a line with it and no earlier line is an entry with
it (`FirstEntry`), and none exactly when no line is an entry with it; and `has_uid` says true
exactly when some line is an entry with that uid.  NOT said: how long it takes. -/
def PasswdFindIsTheFirstMatch : Prop :=
  (∀ (passwd : Slice Std.U8) (who : Option (Slice Std.U8)) (uid : Option Std.U32),
    passwd.length < Std.Usize.max →
    passwd_find passwd who uid ⦃ r =>
      (∀ e, r = some e ↔ FirstEntry passwd.val who uid e) ∧
      (r = none ↔ ¬ ∃ start stop e, IsLine passwd.val start stop ∧
        IsPasswdEntry passwd.val start stop e ∧ Matches passwd.val who uid e) ⦄) ∧
  (∀ (passwd : Slice Std.U8) (uid : Std.U32), passwd.length < Std.Usize.max →
    has_uid passwd uid ⦃ b => b = true ↔
      ∃ start stop e, IsLine passwd.val start stop ∧ IsPasswdEntry passwd.val start stop e ∧
        e.uid = uid ⦄)

/-- When the user part is not digits and `resolve` answers, its uid, its home and (with no group
part) its gid are those of an entry that is a line of the passwd file: seven or more fields, uid and
gid written as ids, a name equal to the user part.  NOT said: that it is the FIRST line of that name
(see `ANamedUserIsTheFirstEntryOfItsName`). -/
def ANamedUserIsAnEntryOfTheFile : Prop :=
  ∀ passwd group user ga strict, Short passwd group →
    ¬ IsDigits (UserPart (UserString user.val)) →
    resolve passwd group user ga strict ⦃ r => ∀ res, r = core.result.Result.Ok res →
      ∃ (e : Passwd) (start stop : Nat), IsLine passwd.val start stop ∧
        IsPasswdEntry passwd.val start stop e ∧
        List.slice e.name.1.val e.name.2.val passwd.val = UserPart (UserString user.val) ∧
        res.uid = e.uid ∧ res.home = some e.home ∧
        (GroupPart (UserString user.val) = none → res.gid = e.gid) ⦄

/-- For a user part that is not digits and a user string that is not malformed, `resolve` refuses
with `NoUser` exactly when no line of the passwd file is an entry with that name; and when it
answers, it takes the FIRST line that is an entry with that name (`FirstEntry`): the uid, the home
and, with no group part, the gid are its.  NOT said: the groups (see `WhereAGroupComesFrom`). -/
def ANamedUserIsTheFirstEntryOfItsName : Prop :=
  ∀ passwd group user ga strict, Short passwd group →
    ¬ IsDigits (UserPart (UserString user.val)) →
    ¬ (UserPart (UserString user.val) = [] ∨ GroupPart (UserString user.val) = some []) →
    ∀ nm : Slice Std.U8, nm.val = UserPart (UserString user.val) →
    resolve passwd group user ga strict ⦃ r =>
      (r = core.result.Result.Err Refusal.NoUser ↔
        ¬ ∃ start stop e, IsLine passwd.val start stop ∧ IsPasswdEntry passwd.val start stop e ∧
          Matches passwd.val (some nm) none e) ∧
      ∀ res, r = core.result.Result.Ok res → ∀ e, FirstEntry passwd.val (some nm) none e →
        res.uid = e.uid ∧ res.home = some e.home ∧
          (GroupPart (UserString user.val) = none → res.gid = e.gid) ⦄

/-- In an answer the gid comes first in `gids`, no gid is twice, there are at most 65536, and the
uid, the gid and every group are below 4294967295.  NOT said: which groups (see
`WhereAGroupComesFrom`). -/
def TheGroupsAreIdsOnceAndBounded : Prop :=
  ∀ passwd group user ga strict, Short passwd group →
    resolve passwd group user ga strict ⦃ r => ∀ res, r = core.result.Result.Ok res →
      res.gids.val.head? = some res.gid ∧ res.gids.val.Nodup ∧ res.gids.val.length ≤ 65536 ∧
      res.uid.val < NoId ∧ res.gid.val < NoId ∧ ∀ x ∈ res.gids.val, x.val < NoId ⦄

/-- Each group of an answer is the gid, or the gid a `group_add` names (as an id or as a group name
of the file), or, with no group part and no `strict`, the gid of a group line of the group file that
lists the name of the entry (not empty) whole between commas.  The gid itself is that of the group
part when there is one.  NOT said: that every such group is in the answer (see
`TheGroupsAreComplete`), nor their order beyond the gid first. -/
def WhereAGroupComesFrom : Prop :=
  ∀ passwd group user ga strict, Short passwd group →
    resolve passwd group user ga strict ⦃ r => ∀ res, r = core.result.Result.Ok res →
      (∀ g, GroupPart (UserString user.val) = some g → NamesGroup group.val g res.gid) ∧
      ∀ x ∈ res.gids.val, x = res.gid ∨
        (∃ (k : Nat) (s : alloc.vec.Vec Std.U8), ga.val[k]? = some s ∧ NamesGroup group.val s.val x) ∨
        (GroupPart (UserString user.val) = none ∧ strict = false ∧
          ∃ (e : Passwd) (start stop : Nat), IsLine passwd.val start stop ∧
            IsPasswdEntry passwd.val start stop e ∧ e.uid = res.uid ∧ res.home = some e.home ∧
            e.name.1.val < e.name.2.val ∧
            ListedIn group.val (List.slice e.name.1.val e.name.2.val passwd.val) x) ⦄

/-- When `resolve` answers, the groups asked for are in the answer.  With a group part, the gid is
the one that group is read as (`GroupIs`: the id written, or the gid of the first group line of that
name); every group of `group_add` is in `gids` as the gid it is read as; and, with no group part and
no `strict`, every group line of the file that lists the name of the user's entry (the first entry
with the uid or the name, `TheEntryOf`, with a name that is not empty) has its gid in `gids`.  NOT
said: when a refusal is the answer instead (see `TheRefusalsAreOnlyThese`), the order of the groups
beyond the gid first. -/
def TheGroupsAreComplete : Prop :=
  ∀ passwd group user ga strict, Short passwd group →
    resolve passwd group user ga strict ⦃ r => ∀ res, r = core.result.Result.Ok res →
      (∀ g, GroupPart (UserString user.val) = some g → ∀ x, GroupIs group.val g x → res.gid = x) ∧
      (∀ (k : Nat) (s : alloc.vec.Vec Std.U8), ga.val[k]? = some s →
        ∀ x, GroupIs group.val s.val x → x ∈ res.gids.val) ∧
      (GroupPart (UserString user.val) = none → strict = false →
        ∀ e, TheEntryOf passwd.val (UserPart (UserString user.val)) res.uid e →
          e.name.1.val < e.name.2.val →
          ∀ x, ListedIn group.val (List.slice e.name.1.val e.name.2.val passwd.val) x →
            x ∈ res.gids.val) ⦄

/-- **A refusal is given only for a reason.**  Whenever `resolve` refuses, it is `Malformed` or
`BadUserId` (see `TheRefusalsOfTheUserString`), or:
- `NoUser`: the user part is not digits (a number is never an unknown user: `--user 1000` on an
  image with no uid 1000 is accepted as it is) and no line of the passwd file is an entry of that
  name;
- `TooManyGroups`: there are more gids than a process may have groups, 65537 different ones, each
  the gid of the user (`UsersGid`: that of the group part, else of the user's entry, else 0), or
  one a group of `group_add` names, or, with no group part and no `strict`, one that a group line
  lists the user's own entry under;
- `BadGroupId`: the group part or the `group_add` it is about is digits that are no id;
- `NoGroup`: it is not digits and no group line of the file has that name.
NOT said: that a refusal is answered whenever one of these reasons holds (a `group_add` that is no
id and no name could be left out of an answer). -/
def TheRefusalsAreOnlyThese : Prop :=
  ∀ passwd group user ga strict, Short passwd group →
    resolve passwd group user ga strict ⦃ r => ∀ ref, r = core.result.Result.Err ref →
      ref = Refusal.Malformed ∨ ref = Refusal.BadUserId ∨
      (ref = Refusal.NoUser ∧ ¬ IsDigits (UserPart (UserString user.val)) ∧
        ∀ nm : Slice Std.U8, nm.val = UserPart (UserString user.val) →
          ¬ ∃ start stop e, IsLine passwd.val start stop ∧ IsPasswdEntry passwd.val start stop e ∧
            Matches passwd.val (some nm) none e) ∨
      (ref = Refusal.TooManyGroups ∧ ∃ g0,
        UsersGid passwd group (UserPart (UserString user.val)) (GroupPart (UserString user.val)) g0
          ∧
        FullList group ga g0 (fun x => GroupPart (UserString user.val) = none ∧ strict = false ∧
          ∃ e, UsersEntry passwd.val (UserPart (UserString user.val)) e ∧
            e.name.1.val < e.name.2.val ∧
            ListedIn group.val (List.slice e.name.1.val e.name.2.val passwd.val) x)) ∨
      (∃ w g, ref = Refusal.BadGroupId w ∧
        GroupOf ga (GroupPart (UserString user.val)) w g ∧ IsDigits g ∧ NoId ≤ Value g) ∨
      (∃ w g, ref = Refusal.NoGroup w ∧ GroupOf ga (GroupPart (UserString user.val)) w g ∧
        ¬ IsDigits g ∧ NoGroupNamed group.val g) ⦄

/-- For the user string as read, `Malformed` is answered exactly for an empty user part or an empty
group part, and `BadUserId` exactly when neither is empty and the user part is digits that are no
id.  NOT said: the other refusals (`NoUser`, the group ones) beyond what the other claims say. -/
def TheRefusalsOfTheUserString : Prop :=
  ∀ passwd group user ga strict, Short passwd group →
    resolve passwd group user ga strict ⦃ r =>
      (r = core.result.Result.Err Refusal.Malformed ↔
        (UserPart (UserString user.val) = [] ∨ GroupPart (UserString user.val) = some [])) ∧
      (r = core.result.Result.Err Refusal.BadUserId ↔
        (¬ (UserPart (UserString user.val) = [] ∨ GroupPart (UserString user.val) = some []) ∧
          IsDigits (UserPart (UserString user.val)) ∧ NoId ≤ Value (UserPart (UserString user.val)))) ⦄

/-- The empty user string is read as `0`: `resolve` of it is `resolve` of `0`. -/
def TheEmptyUserIsZero : Prop :=
  ∀ passwd group user ga strict, user.val = [] → ∀ zero : Slice Std.U8, zero.val = [48#u8] →
    resolve passwd group user ga strict = resolve passwd group zero ga strict

/-- **A `group_add` that names no gid is refused**: when one of the groups of `group_add` is digits
that are no id (a number that is not below 4294967295) or a name that no group line of the file has,
`resolve` answers a refusal (and no user): it never leaves that group out of an answer.  Which
refusal it is (it may be another one that comes first: a user that is unknown, a group part that is
bad, more gids than a process may have) is not said here; `TheRefusalsAreOnlyThese` says why each
refusal is given.  This is the other side of `TheGroupsAreComplete`: that says every group that
names a gid is in an answer, this that no answer is given while one does not. -/
def ABadGroupAddIsRefused : Prop :=
  ∀ passwd group user ga strict, Short passwd group →
    (∃ (k : Nat) (s : alloc.vec.Vec Std.U8), ga.val[k]? = some s ∧
      ¬ ∃ x, NamesGroup group.val s.val x) →
    resolve passwd group user ga strict ⦃ r => ∃ ref, r = core.result.Result.Err ref ⦄

/-- **A group part that names no gid is refused**: when the group part of the user string is digits
that are no id or a name that no group line of the file has, `resolve` answers a refusal (and no
user).  Which refusal it is (it may be another one that comes first) is not said here.  This is the
group part's side of `ABadGroupAddIsRefused`. -/
def ABadGroupPartIsRefused : Prop :=
  ∀ passwd group user ga strict, Short passwd group →
    (∃ g, GroupPart (UserString user.val) = some g ∧ ¬ ∃ x, NamesGroup group.val g x) →
    resolve passwd group user ga strict ⦃ r => ∃ ref, r = core.result.Result.Err ref ⦄

/-- `has_gid` answers true exactly when some line of the group file is a group line with that gid
(not a comment, with its colons and its gid written as an id), and false when none is.  NOT said:
how long it takes. -/
def AGroupIdIsInTheFileExactly : Prop :=
  ∀ (group : Slice Std.U8) (gid : Std.U32), group.length < Std.Usize.max →
    has_gid group gid ⦃ b => b = true ↔
      ∃ start stop g, IsLine group.val start stop ∧ IsGroupEntry group.val start stop g ∧
        g.gid = gid ⦄

/-- `home` of the home of an entry, if there is one, and of whether the container has no working
directory: an empty home is `/`, any other is the entry's own; with no entry it is `/` when the
working directory is empty and the working directory else.  NOT said: what the shell does with it. -/
def HomeIsChosenAsSaid : Prop :=
  ∀ (h : Option (Slice Std.U8)) (w : Bool),
    home h w ⦃ r =>
      (∀ s, h = some s → (s.val = [] → r = Home.Root) ∧ (s.val ≠ [] → r = Home.Entry)) ∧
      (h = none → (w = true → r = Home.Root) ∧ (w = false → r = Home.Workdir)) ⦄

end UserCore
