-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of crates/limit-core, the arithmetic of resource limits: what a
-- number of a request (the CRI, the REST API, the pod specs) becomes in a cgroup v2 file, or is
-- refused.  This file is what a reviewer reads, in words and in statements, with no proof; Lean
-- checks the rest (the other files of LimitCore/; Theorems.lean ties each claim below to its proof).
--
-- Why it is needed: every number comes from a client, and a number that wrapped would write another
-- limit than the one asked (or no limit at all).  The tests of the crate (src/rules.rs, src/walk.rs)
-- check the rules on a small world of inputs; each claim below is the same rule for EVERY input.
-- A proof is worth what its statement says, so each claim has a comment of what it claims and of
-- what it does NOT.
--
-- Words.  The answers are stated in unbounded integers (`Int`, `Nat`): an answer that is
-- `min (a * b / c) (2^64 - 1)` is exactly that, so no step of the arithmetic wrapped.  A PERIOD of
-- 0 is the default one (`PeriodOf`).  `Short` says a list of bytes is shorter than 2^62, a bound
-- no memory of a machine reaches, which keeps the counters of the parsers from overflowing, and than
-- `Usize.max`.
--
-- Total correctness: each claim says that the function RETURNS (no panic, no overflow, no division
-- by zero, no endless loop) and what its answer is.
--
-- Read before this file: the header of crates/limit-core/src/lib.rs (the rules), and Models.lean.
--
-- Index.  What each claim is about:
--
--   Claimed (each for every argument; the two parsers for every list of bytes that is `Short`):
--     EveryFunctionReturns        all the functions return
--     TheWeightOfShares           `weight_of_shares`: 0, 1, 10000 at the ends, never outside 1 to 10000
--     TheSharesOfWeight           `shares_of_weight`: 2 to 262144, its weight reaches the weight asked (a constant 262144 passes this alone)
--     TheSharesOfWeightIsTheFirst `shares_of_weight` is the FIRST count that reaches it, if `WeightGrowsWithShares` (assumed): rules out the constant
--     TheSharesAreChecked         `shares_ok`: 0 or 2 to 262144
--     TheBlockIoWeight            `io_weight_of_blkio`: exact formula, 1 to 10000, never smaller for more
--     TheLimitOfARequest          `limit_of`: not set, no limit, that many bytes, or invalid
--     TheSwapOfTheCgroup          `swap_max`: the swap alone, or invalid; never a wrapped difference
--     TheCpuMax                   `cpu_max`: exact table; a positive quota is never "no limit"
--     TheNanoCpus                 `nano_cpus_max`, `nano_cpus_of`: exact, rounded down, no wrap
--     TheQuotaOfASecond           `quota_per_sec`: exact, saturated at the top, never for what `cpu_max` takes
--     TheOomScore                 `oom_score_adj`: -1000 to 1000 kept as written, any other number refused
--     TheSandboxLimits            `with_overhead` and the `sandbox_*`: exact sums, saturated, never smaller
--     TheCpusetMask               `cpuset_mask`: IF it answers, the list is good and the mask has exactly the CPUs named (a `cpuset_mask` that always answers `None` passes)
--     TheCpusetAnswers            `cpuset_mask`: a good list is always answered, so with the claim above it answers exactly the good lists
--     TheSizeIsBelowTheTop        `parse_size`: an answer is not negative and below `i64::MAX`
--     TheSizeOfWholeNumbers       `parse_size` of `[-]digits unit`: exact value, `-5g` refused, too large refused
--     TheUnitOutsideTheTableIsRefused   `parse_size`, `parse_size_decimal` of `[-]digits unit` with a unit outside the table (`5bb`, `5x`, `5kix`): an error, never a size
--     TheSizeWithNoNumberIsRefused      `parse_size`, `parse_size_decimal` of a text with no digit, dot or space (empty, `kb`, `-`): `Invalid`
--     TheDecimalSizeIsBelowTheTop       `parse_size_decimal` (the log sizes): an answer is not negative and below `i64::MAX`
--     TheDecimalSizeOfWholeNumbers      `parse_size_decimal` of `[-]digits unit`: exact value in powers of 1000, `-5g` refused, too large refused
--
--   Trusted (not checked here):
--     Charon and Aeneas (the versions in ../../pins) and the models Aeneas has of the library;
--     Models.lean, the three functions Aeneas has no model of: `float::weight`, which returns some
--     number (see it), and the two halves of `?` on an option, `Option::branch` and
--     `Option::from_residual`; Lean itself.
--
--   Assumed (not proved, marked `@[not_a_claim]`):
--     WeightGrowsWithShares   `weight_of_shares` never gives a smaller weight for more shares; it
--                             rests on the `f64` math of `float::weight`, of which nothing is
--                             modelled, and the tests of the crate check it at every count of shares.
--                             Only `TheSharesOfWeightIsTheFirst` uses it.
--
--   Not claimed (the biggest gap first):
--   - the weight `float::weight` gives for a count of shares between the ends, and that
--     `shares_of_weight` is the first count that reaches a weight (only under `WeightGrowsWithShares`);
--     the crun formula itself is trusted, the tests of the crate check it at every count of shares;
--   - `parse_size` and `parse_size_decimal` (one function, `parse_size_in`, with the base as an argument)
--     of anything but `[-]digits unit` with at most 19 digits (`TheSizeOfWholeNumbers`,
--     `TheDecimalSizeOfWholeNumbers`):
--     fractions, exponents, a space before the unit, a `+` sign; and the refusal of any other text
--     (it is claimed only for a text with no number, `TheSizeWithNoNumberIsRefused`, and for a whole
--     number with a unit outside the table, `TheUnitOutsideTheTableIsRefused`), and which error such
--     a text gets (the errors are named only where those claims say; for the rest only that an answer
--     is below `i64::MAX`, `TheSizeIsBelowTheTop`, `TheDecimalSizeIsBelowTheTop`); that it reads these as go-units does is checked by the tests
--     against a model of the code the crate replaced;
--   - the mask `cpuset_mask` leaves when it answers `None` (it may be half written; the shell
--     drops it), which the tests of the crate check;
--   - the time and the memory used.
--
-- Notation: `f x ⦃ r => P r ⦄` is "the Rust `f` returns on `x`, with no panic and no endless loop,
-- and its answer `r` satisfies `P`"; `↑x` (or `x.val`) is the number a machine integer is;
-- `∀`, `∃`, `∧`, `∨`, `→`, `↔` are "for all", "there is", "and", "or", "if ... then", "exactly when".
import Proved
import Extracted.Funs
open Aeneas Aeneas.Std Result velarx_limit_core
namespace LimitCore

/-- The period a request says: 0 is the default, 100000 microseconds. -/
def PeriodOf (p : Nat) : Nat := if p = 0 then 100000 else p

/-- The greatest quota the kernel takes: 2^44 - 1 microseconds. -/
def MaxQuota : Nat := 2 ^ 44 - 1

/-- The greatest `i64`. -/
def MaxI64 : Int := 2 ^ 63 - 1

/-- A list of bytes is shorter than 2^62 and than the largest `usize`: no memory is that large, and
a Rust slice is never as long as `usize::MAX`. -/
def Short (s : List Std.U8) : Prop := s.length < 2 ^ 62 ∧ s.length < Std.Usize.max

/-- `weight` is the block IO weight `w` as `io.weight`: 0 for 0, else the weight held in 10 to 1000
and moved linearly onto 1 to 10000. -/
def IoWeightOf (w : Nat) : Nat :=
  if w = 0 then 0 else 1 + (min 1000 (max 10 w) - 10) * 9999 / 990

/-- The answer `r` is the limit that the signed number `v` of a request is, said by what each kind
of answer means and not by a table of `v`: `Unset` exactly for 0, `Unlimited` exactly for -1,
`Invalid` exactly below -1, and `Bytes b` only for a positive `v` with `b` equal to `v` (not its
absolute value, not wrapped), and for every positive `v` the answer is some `Bytes b`. -/
def LimitIs (v : Int) (r : Limit) : Prop :=
  (r = Limit.Unset ↔ v = 0) ∧ (r = Limit.Unlimited ↔ v = -1) ∧ (r = Limit.Invalid ↔ v < -1) ∧
  (∀ b : Std.U64, r = Limit.Bytes b → 0 < v ∧ ↑b = v) ∧
  (0 < v → ∃ b : Std.U64, r = Limit.Bytes b)

/-- The answer `r` is the swap of the cgroup for a memory limit `m` and a memory and swap limit `s`
of a request, said by what each kind of answer means: `Unlimited` exactly when `s` is 0 or -1 and
`m` is not below -1; `Invalid` exactly when `s` is below -1, or `s` is 0 or -1 with `m` below -1, or
`s` is positive and `m` is not a positive number up to `s`; `Max x` only for a positive `m` up to
`s`, and then `x` is `s - m` (never a wrapped difference), and for every such pair the answer is some
`Max x`. -/
def SwapIs (m s : Int) (r : Swap) : Prop :=
  (r = Swap.Unlimited ↔ (s = 0 ∨ s = -1) ∧ -1 ≤ m) ∧
  (r = Swap.Invalid ↔ s < -1 ∨ (s ≤ 0 ∧ m < -1) ∨ (0 < s ∧ (m ≤ 0 ∨ s < m))) ∧
  (∀ x : Std.U64, r = Swap.Max x → 0 < m ∧ m ≤ s ∧ ↑x = s - m) ∧
  (0 < m → m ≤ s → ∃ x : Std.U64, r = Swap.Max x)

/-- The answer `r` is the `cpu.max` of a quota and a period: a period that is out of range is
invalid, even with no quota; no quota (0 or -1) is `Unlimited`; a quota that is not 1000 to 2^44 - 1
is invalid; else it is the quota and the period as they are. -/
def CpuMaxIs (quota : Int) (period : Nat) (r : CpuMax) : Prop :=
  if PeriodOf period < 1000 ∨ 1000000 < PeriodOf period then r = CpuMax.Invalid
  else if quota = 0 ∨ quota = -1 then r = CpuMax.Unlimited
  else if quota < 1000 ∨ ↑MaxQuota < quota then r = CpuMax.Invalid
  else ∃ q p : Std.U64, r = CpuMax.Quota q p ∧ ↑q = quota ∧ ↑p = PeriodOf period

/-- The limit of a sandbox: the sum of the containers' `r` and the overhead `o` (none if it is
negative) when `r` is set, saturated at `i64::MAX`; `r` as it is when it is not. -/
def WithOverhead (r o : Int) : Int := if 0 < r then min (r + max o 0) MaxI64 else r

/-- The quota of a sandbox: when all four numbers are positive, the sum of `r` and the overhead's
quota `o` of its own period `op` converted to the sandbox's period `rp` (rounded down), saturated;
else `WithOverhead`. -/
def SandboxQuotaOf (r rp o op : Int) : Int :=
  if 0 < r ∧ 0 < o ∧ 0 < op ∧ 0 < rp then min (r + o * rp / op) MaxI64 else WithOverhead r o

/-- Every function returns on every argument (no panic, no overflow, no division by zero, no endless
loop): the conversions of the limits, the sandbox sums, `cpuset_mask` of any list of bytes and any
mask, and `parse_size` of any bytes.  NOT said: what they answer (the claims below). -/
def EveryFunctionReturns : Prop :=
  (∀ shares, weight_of_shares shares ⦃ _ => True ⦄) ∧
  (∀ weight, shares_of_weight weight ⦃ _ => True ⦄) ∧
  (∀ shares, shares_ok shares ⦃ _ => True ⦄) ∧
  (∀ weight, io_weight_of_blkio weight ⦃ _ => True ⦄) ∧
  (∀ v, limit_of v ⦃ _ => True ⦄) ∧
  (∀ m s, swap_max m s ⦃ _ => True ⦄) ∧
  (∀ quota period, cpu_max quota period ⦃ _ => True ⦄) ∧
  (∀ nano, nano_cpus_max nano ⦃ _ => True ⦄) ∧
  (∀ quota period, nano_cpus_of quota period ⦃ _ => True ⦄) ∧
  (∀ quota period, quota_per_sec quota period ⦃ _ => True ⦄) ∧
  (∀ v, oom_score_adj v ⦃ _ => True ⦄) ∧
  (∀ r o, with_overhead r o ⦃ _ => True ⦄) ∧
  (∀ r o, sandbox_shares r o ⦃ _ => True ⦄) ∧
  (∀ rs os om, sandbox_swap rs os om ⦃ _ => True ⦄) ∧
  (∀ r rp o op, sandbox_quota r rp o op ⦃ _ => True ⦄) ∧
  (∀ rp op, sandbox_period rp op ⦃ _ => True ⦄) ∧
  (∀ list mask, Short list.val → cpuset_mask list mask ⦃ _ => True ⦄) ∧
  (∀ s, Short s.val → parse_size s ⦃ _ => True ⦄)

/-- `weight_of_shares` of 0 is 0 (nothing to write), of 1 or 2 is 1, of 262144 or more is 10000,
and of any other number of shares is a weight of 1 to 10000, WHATEVER `float::weight` answers.  NOT
said: which weight it is between the ends, nor that more shares never give a smaller one. -/
def TheWeightOfShares : Prop :=
  ∀ shares : Std.U64, weight_of_shares shares ⦃ w =>
    (shares.val = 0 → w.val = 0) ∧ (0 < shares.val → 1 ≤ w.val ∧ w.val ≤ 10000) ∧
    (shares.val ≤ 2 → 0 < shares.val → w.val = 1) ∧ (262144 ≤ shares.val → w.val = 10000) ⦄

/-- `shares_of_weight` of 0 is 0; of any other weight it is a count of 2 to 262144 shares; for a
weight of 10000 or less the weight (`weight_of_shares`) of that count is at least the weight asked,
whatever `float::weight` answers (the search only keeps a count whose weight it saw reach it); for a
weight above 10000, which no count reaches, it is 262144.  NOTE: a constant answer of 262144 satisfies
this claim by itself; what rules it out is `TheSharesOfWeightIsTheFirst` (the first count that reaches
the weight), which needs `WeightGrowsWithShares`. -/
def TheSharesOfWeight : Prop :=
  ∀ weight : Std.U64, shares_of_weight weight ⦃ r =>
    (weight.val = 0 → r.val = 0) ∧
    (0 < weight.val → 2 ≤ r.val ∧ r.val ≤ 262144) ∧
    (weight.val ≤ 10000 → weight_of_shares r ⦃ w => weight.val ≤ w.val ⦄) ∧
    (10000 < weight.val → r.val = 262144) ⦄

/-- ASSUMPTION, not proved: `weight_of_shares` never gives a smaller weight for more shares.  It
rests on the `f64` math of `float::weight` (a quadratic in the logarithm of the shares, then a
power), of which nothing is modelled (Models.lean); the tests of the crate check it at every count
of shares from 2 to 262144.  Used only as the hypothesis of `TheSharesOfWeightIsTheFirst`, and
marked `@[not_a_claim]`: it is not proved. -/
@[not_a_claim] def WeightGrowsWithShares : Prop :=
  ∀ a b : Std.U64, a.val ≤ b.val →
    weight_of_shares a ⦃ x => weight_of_shares b ⦃ y => x.val ≤ y.val ⦄ ⦄

/-- IF `WeightGrowsWithShares`, then `shares_of_weight` of a weight of 1 to 10000 is the FIRST
count of shares that reaches it: every count of 2 shares or more below the answer has a weight below
the one asked.  Together with `TheSharesOfWeight` (the answer reaches the weight) the answer is
exactly the least count whose weight is at least the weight asked. -/
def TheSharesOfWeightIsTheFirst : Prop :=
  WeightGrowsWithShares → ∀ weight : Std.U64, 0 < weight.val → weight.val ≤ 10000 →
    shares_of_weight weight ⦃ r => ∀ n : Std.U64, 2 ≤ n.val → n.val < r.val →
      weight_of_shares n ⦃ w => w.val < weight.val ⦄ ⦄

/-- `shares_ok` is true exactly for 0 and the counts of 2 to 262144. -/
def TheSharesAreChecked : Prop :=
  ∀ shares : Std.U64, shares_ok shares ⦃ b =>
    (b = true ↔ shares.val = 0 ∨ (2 ≤ shares.val ∧ shares.val ≤ 262144)) ⦄

/-- `io_weight_of_blkio` is `IoWeightOf` (0 for 0, else 1 + (weight held in 10 to 1000 - 10) *
9999 / 990), so it is 1 to 10000 for a weight that is set; and a greater weight never gives a
smaller `io.weight`. -/
def TheBlockIoWeight : Prop :=
  (∀ w : Std.U64, io_weight_of_blkio w ⦃ r =>
    r.val = IoWeightOf w.val ∧ (0 < w.val → 1 ≤ r.val ∧ r.val ≤ 10000) ⦄) ∧
  (∀ a b : Std.U64, a.val ≤ b.val → io_weight_of_blkio a ⦃ x =>
    io_weight_of_blkio b ⦃ y => x.val ≤ y.val ⦄ ⦄)

/-- `limit_of` is `LimitIs`: 0 is not set, -1 no limit, a positive number that many bytes (the same
number, not its absolute value, not a wrapped one), any other number invalid. -/
def TheLimitOfARequest : Prop :=
  ∀ v : Std.I64, limit_of v ⦃ r => LimitIs v.val r ⦄

/-- `swap_max` is `SwapIs`.  NOT said: anything of what the kernel does with the swap. -/
def TheSwapOfTheCgroup : Prop :=
  ∀ m s : Std.I64, swap_max m s ⦃ r => SwapIs m.val s.val r ⦄

/-- `cpu_max` is `CpuMaxIs`; so a positive quota is never turned into "no limit", and the quota
and the period of an answer are the ones asked (a period of 0 the default). -/
def TheCpuMax : Prop :=
  ∀ (quota : Std.I64) (period : Std.U64), cpu_max quota period ⦃ r =>
    CpuMaxIs quota.val period.val r ∧ (0 < quota.val → r ≠ CpuMax.Unlimited) ⦄

/-- `nano_cpus_max` of no more than 0 is `Unlimited`; of a positive count it is invalid below
10000 (a quota of 0 would be no limit), else it is `cpu_max` of the quota `nano / 10000` of the
default period, and never `Unlimited`.  `nano_cpus_of` is the count of a quota and a period,
`quota * 1000000000 / period` rounded down and saturated at `i64::MAX`, 0 for no quota; and for a
count that `nano_cpus_max` made a quota of, it is at most the count and less than 10000 below it. -/
def TheNanoCpus : Prop :=
  (∀ nano : Std.I64, nano_cpus_max nano ⦃ r =>
    (nano.val ≤ 0 → r = CpuMax.Unlimited) ∧
    (0 < nano.val → nano.val < 10000 → r = CpuMax.Invalid) ∧
    (10000 ≤ nano.val → CpuMaxIs (nano.val / 10000) 100000 r) ∧
    (0 < nano.val → r ≠ CpuMax.Unlimited) ⦄) ∧
  (∀ (quota : Std.I64) (period : Std.U64), nano_cpus_of quota period ⦃ n =>
    n.val = if quota.val ≤ 0 then 0
      else min (quota.val * 1000000000 / (PeriodOf period.val : Int)) MaxI64 ⦄) ∧
  (∀ nano : Std.I64, nano_cpus_max nano ⦃ r => ∀ (q p : Std.U64) (i : Std.I64),
    r = CpuMax.Quota q p → i.val = q.val →
      nano_cpus_of i 100000#u64 ⦃ n => n.val ≤ nano.val ∧ nano.val - n.val < 10000 ⦄ ⦄)

/-- `quota_per_sec` is `quota * 1000000 / period` rounded down and saturated at 2^64 - 1; for a
quota of 1000 to 2^44 - 1 and a period that `cpu_max` takes (0 or 1000 to 1000000) it is the
quotient itself, never saturated. -/
def TheQuotaOfASecond : Prop :=
  ∀ quota period : Std.U64, quota_per_sec quota period ⦃ r =>
    r.val = min (quota.val * 1000000 / PeriodOf period.val) (2 ^ 64 - 1) ∧
    (1000 ≤ quota.val → quota.val ≤ MaxQuota →
      (period.val = 0 ∨ (1000 ≤ period.val ∧ period.val ≤ 1000000)) →
      r.val = quota.val * 1000000 / PeriodOf period.val) ⦄

/-- `oom_score_adj` of -1000 to 1000 is that number (not its low bits), of any other number none. -/
def TheOomScore : Prop :=
  ∀ v : Std.I64, oom_score_adj v ⦃ r =>
    (-1000 ≤ v.val → v.val ≤ 1000 → ∃ s : Std.I32, r = some s ∧ s.val = v.val) ∧
    ((v.val < -1000 ∨ 1000 < v.val) → r = none) ⦄

/-- `with_overhead` is `WithOverhead`; `sandbox_shares` is that, at most 262144; `sandbox_swap` is
`WithOverhead` with the greater of the overhead's swap and memory; `sandbox_quota` is
`SandboxQuotaOf`; `sandbox_period` is the containers' period when it is set, else the overhead's.
So a limit that is set stays set and never shrinks (no wrap), and one that is not set stays so. -/
def TheSandboxLimits : Prop :=
  (∀ r o : Std.I64, with_overhead r o ⦃ x => x.val = WithOverhead r.val o.val ∧
    (0 < r.val → r.val ≤ x.val) ∧ (r.val ≤ 0 → x.val = r.val) ⦄) ∧
  (∀ r o : Std.I64, sandbox_shares r o ⦃ x => x.val = min (WithOverhead r.val o.val) 262144 ⦄) ∧
  (∀ rs os om : Std.I64, sandbox_swap rs os om ⦃ x =>
    x.val = WithOverhead rs.val (max os.val om.val) ⦄) ∧
  (∀ r rp o op : Std.I64, sandbox_quota r rp o op ⦃ x =>
    x.val = SandboxQuotaOf r.val rp.val o.val op.val ∧ (0 < r.val → r.val ≤ x.val) ⦄) ∧
  (∀ rp op : Std.I64, sandbox_period rp op ⦃ x => x.val = if 0 < rp.val then rp.val else op.val ⦄)

/-- The byte is a digit `0` to `9`. -/
def IsDigit (c : Std.U8) : Prop := 48 ≤ c.val ∧ c.val ≤ 57

/-- A non-empty list of digits. -/
def Digits (d : List Std.U8) : Prop := d ≠ [] ∧ ∀ c ∈ d, IsDigit c

/-- The number that a list of digits writes in decimal (`NumberOf [1, 2, 3]` is 123). -/
def NumberOf (d : List Std.U8) : Nat := d.foldl (fun n c => n * 10 + (c.val - 48)) 0

/-- The part of a list of CPUs names the CPUs `a` to `b`: it is one number (`a`, and `b` is the same),
or a number, a dash and a number (`a-b`). -/
def PartNames (part : List Std.U8) (a b : Nat) : Prop :=
  (Digits part ∧ a = NumberOf part ∧ b = a) ∨
  (∃ x y, part = x ++ 45#u8 :: y ∧ Digits x ∧ Digits y ∧ a = NumberOf x ∧ b = NumberOf y)

/-- A part is as it should be: empty (it names no CPU), or it names the CPUs `a` to `b`, with `a`
not above `b` and `b` below 8192 (the CPUs the mask has room for). -/
def PartIsFine (part : List Std.U8) : Prop :=
  part = [] ∨ ∃ a b, PartNames part a b ∧ a ≤ b ∧ b < 8192

/-- The bytes `i` to `j` of the list are one of its parts: what lies between two commas, or between
an end of the list and a comma, with no comma inside. -/
def IsPart (list : List Std.U8) (i j : Nat) : Prop :=
  i ≤ j ∧ j ≤ list.length ∧ (i = 0 ∨ list[i - 1]? = some 44#u8) ∧
  (j = list.length ∨ list[j]? = some 44#u8) ∧ ∀ k, i ≤ k → k < j → list[k]? ≠ some 44#u8

/-- The bytes `i` to `j` of a list. -/
def Seg (list : List Std.U8) (i j : Nat) : List Std.U8 := (list.drop i).take (j - i)

/-- Every part of the list of CPUs is as it should be (`PartIsFine`). -/
def ListIsFine (list : List Std.U8) : Prop :=
  ∀ i j, IsPart list i j → PartIsFine (Seg list i j)

/-- The CPU `n` is one of those the list names: one of its parts names the CPUs `a` to `b` and
`n` is from `a` to `b`. -/
def ListNames (list : List Std.U8) (n : Nat) : Prop :=
  ∃ i j, IsPart list i j ∧ ∃ a b, PartNames (Seg list i j) a b ∧ a ≤ n ∧ n ≤ b

/-- The bit `n` of a mask (its bytes as a list): bit `n % 8` of the byte `n / 8`. -/
def BitOf (bytes : List Std.U8) (n : Nat) : Prop :=
  ∃ c, bytes[n / 8]? = some c ∧ c.val / 2 ^ (n % 8) % 2 = 1

/-- When `cpuset_mask` answers `Some used`, the list of CPUs is a good one (`ListIsFine`: every part
is empty, `N` or `N-M` with digits and nothing else, `N` not above `M`, `M` below 8192), and for every
CPU `n` below 8192 its bit in the answer is set exactly when it was set in the mask given or the list
names it (`ListNames`); `used` is at most 1024, the number of bytes of the mask up to the highest CPU
named (that CPU `/ 8 + 1`, or 0 when the list names none); and the bytes from `used` on are as they
were.  So a list that is not good is refused, and the mask of a good one has the right CPUs.

NOT said: that a good list is answered (that is `TheCpusetAnswers`), what the mask is when the answer
is `None` (it may be half written), and which bits of the mask were set before (any: they stay). -/
def TheCpusetMask : Prop :=
  ∀ (list : Slice Std.U8) (mask : Std.Array Std.U8 1024#usize), Short list.val →
    cpuset_mask list mask ⦃ r =>
      ∀ used, r.1 = some used → ListIsFine list.val ∧ used.val ≤ 1024 ∧
        (∀ i, used.val ≤ i → i < 1024 → r.2.val[i]? = mask.val[i]?) ∧
        (∀ n, n < 8192 → (BitOf r.2.val n ↔ BitOf mask.val n ∨ ListNames list.val n)) ∧
        ((used.val = 0 ∧ ∀ n, ¬ ListNames list.val n) ∨
          ∃ top, ListNames list.val top ∧ (∀ n, ListNames list.val n → n ≤ top) ∧
            used.val = top / 8 + 1) ⦄

/-- **A good list is always answered.**  When every part of the list of CPUs is as it should be
(`ListIsFine`: empty, `N` or `N-M` with digits and nothing else, `N` not above `M`, `M` below 8192),
`cpuset_mask` returns and answers `Some`, never `None`, whatever the mask it is given.  With
`TheCpusetMask`, `cpuset_mask` answers exactly the good lists.

NOT said: what the mask is when the list is not good (it may be half written). -/
def TheCpusetAnswers : Prop :=
  ∀ (list : Slice Std.U8) (mask : Std.Array Std.U8 1024#usize), Short list.val →
    ListIsFine list.val → cpuset_mask list mask ⦃ r => ∃ used, r.1 = some used ⦄

/-- When `parse_size` answers a size, it is not negative and below `i64::MAX`: a size that does not
fit is refused, never saturated and never wrapped.  NOT said: which text makes which size, nor the
refusals. -/
def TheSizeIsBelowTheTop : Prop :=
  ∀ s : Slice Std.U8, Short s.val → parse_size s ⦃ r =>
    ∀ n, r = core.result.Result.Ok n → 0 ≤ n.val ∧ n.val < MaxI64 ⦄

/-- The byte is a digit, a dot or a space: what a number can end with. -/
def EndsNumber (c : Std.U8) : Prop := (48 ≤ c.val ∧ c.val ≤ 57) ∨ c.val = 46 ∨ c.val = 32

/-- **A text with no number in it is refused.**  When no byte of the text is a digit, a dot or a
space (the empty text, `kb`, `-`, `g`), `parse_size` and `parse_size_decimal` answer `Invalid`, never
a size (not 0).  NOT said: the refusals of texts that have a number (which error, and where). -/
def TheSizeWithNoNumberIsRefused : Prop :=
  ∀ s : Slice Std.U8, (∀ c ∈ s.val, ¬ EndsNumber c) →
    parse_size s ⦃ r => r = core.result.Result.Err SizeError.Invalid ⦄ ∧
    parse_size_decimal s ⦃ r => r = core.result.Result.Err SizeError.Invalid ⦄

/-- A byte as a lower case letter: `A` to `Z` become `a` to `z`, any other byte is itself. -/
def Lower (c : Std.U8) : Nat := if 65 ≤ c.val ∧ c.val ≤ 90 then c.val + 32 else c.val

/-- The letter of a unit (lower case) and the power of two it stands for. -/
def LetterShift (letter shift : Nat) : Prop :=
  letter = 107 ∧ shift = 10 ∨ letter = 109 ∧ shift = 20 ∨ letter = 103 ∧ shift = 30 ∨
  letter = 116 ∧ shift = 40 ∨ letter = 112 ∧ shift = 50

/-- The unit `u` (bytes after the number) means the power of two `shift`: nothing or `b` is 0, and
`k`, `m`, `g`, `t`, `p` alone or followed by `b` or `ib` are 10, 20, 30, 40, 50, whatever the case. -/
def UnitShiftIs (u : List Std.U8) (shift : Nat) : Prop :=
  (u = [] ∧ shift = 0) ∨
  (∃ c, u = [c] ∧ Lower c = 98 ∧ shift = 0) ∨
  (∃ c, u = [c] ∧ LetterShift (Lower c) shift) ∨
  (∃ c d, u = [c, d] ∧ LetterShift (Lower c) shift ∧ Lower d = 98) ∨
  (∃ c d e, u = [c, d, e] ∧ LetterShift (Lower c) shift ∧ Lower d = 105 ∧ Lower e = 98)

/-- **A size that is a whole number and a unit is exact.**  For a text that is, in this order, an
optional minus sign, 1 to 19 digits (`d`) and a unit of the table (`UnitShiftIs`: nothing or `b`, or
`k`, `m`, `g`, `t`, `p` alone or followed by `b` or `ib`, in either case), `parse_size` is, with `v`
the number the digits write times 2 raised to the unit's power:
- with a minus sign and a number that is not 0 (`-5g`): refused as `Invalid`, never read as 5 GiB;
- otherwise (no sign, or `-0`): `v` when it is below `i64::MAX`, exactly, and `Invalid` when it is
  not (never saturated, never wrapped).

NOT said: fractions (`1.5g`), exponents (`1e3`), a space before the unit, a `+` sign, numbers of
more than 19 digits, the refusals of texts that are not of this shape (which error, and where), and
that a text that is not of this shape is read as go-units reads it: the tests of the crate check
these against a model of the code the crate replaced. -/
def TheSizeOfWholeNumbers : Prop :=
  ∀ (s : Slice Std.U8) (neg : Bool) (d u : List Std.U8) (shift : Nat),
    s.val = (if neg then [45#u8] else []) ++ d ++ u → Digits d → d.length ≤ 19 →
    UnitShiftIs u shift →
    parse_size s ⦃ r =>
      (neg = true → NumberOf d ≠ 0 → r = core.result.Result.Err SizeError.Invalid) ∧
      ((neg = false ∨ NumberOf d = 0) →
        (NumberOf d * 2 ^ shift < 2 ^ 63 - 1 →
          ∃ n, r = core.result.Result.Ok n ∧ n.val = ((NumberOf d * 2 ^ shift : Nat) : Int)) ∧
        (2 ^ 63 - 1 ≤ NumberOf d * 2 ^ shift → r = core.result.Result.Err SizeError.Invalid)) ⦄

/-- **A whole number followed by a unit outside the table is refused.**  For a text that is an
optional minus sign, 1 to 19 digits `d` and bytes `u` that have no digit, dot or space and are none
of the units of the table (`UnitShiftIs`: `5bb`, `5x`, `5kix`, `5kb2`... without the `2`), both
sizes answer an error, never a size: `Invalid` for a negative number that is not 0, else `Suffix k`
with `k` the place the unit starts (the length of the sign and the digits).  NOT said: units that
contain a digit, a dot or a space (the number then ends later), numbers of more than 19 digits,
fractions and exponents before the unit. -/
def TheUnitOutsideTheTableIsRefused : Prop :=
  ∀ (s : Slice Std.U8) (neg : Bool) (d u : List Std.U8),
    s.val = (if neg then [45#u8] else []) ++ d ++ u → Digits d → d.length ≤ 19 →
    (∀ c ∈ u, ¬ EndsNumber c) → (∀ shift, ¬ UnitShiftIs u shift) →
    (parse_size s ⦃ r =>
      (neg = true → NumberOf d ≠ 0 → r = core.result.Result.Err SizeError.Invalid) ∧
      ((neg = false ∨ NumberOf d = 0) → ∃ k : Std.Usize, k.val = (if neg then 1 else 0) + d.length ∧
        r = core.result.Result.Err (SizeError.Suffix k)) ⦄) ∧
    (parse_size_decimal s ⦃ r =>
      (neg = true → NumberOf d ≠ 0 → r = core.result.Result.Err SizeError.Invalid) ∧
      ((neg = false ∨ NumberOf d = 0) → ∃ k : Std.Usize, k.val = (if neg then 1 else 0) + d.length ∧
        r = core.result.Result.Err (SizeError.Suffix k)) ⦄)

/-- The same of `parse_size_decimal`, the size of the log options (go-units' `FromHumanSize`): an
answer is not negative and below `i64::MAX`. -/
def TheDecimalSizeIsBelowTheTop : Prop :=
  ∀ s : Slice Std.U8, Short s.val → parse_size_decimal s ⦃ r =>
    ∀ n, r = core.result.Result.Ok n → 0 ≤ n.val ∧ n.val < MaxI64 ⦄

/-- **A decimal size that is a whole number and a unit is exact.**  The text is as in
`TheSizeOfWholeNumbers` and the unit is the same (`UnitShiftIs`, whose power of two `shift` is a
multiple of 10 that names the unit: 10 for `k`, 20 for `m`), but the answer is the number times 1000
raised to `shift / 10`: `10m` is 10000000.  The same function reads both, so the number and the unit
are read as there.  NOT said: what `TheSizeOfWholeNumbers` does not say. -/
def TheDecimalSizeOfWholeNumbers : Prop :=
  ∀ (s : Slice Std.U8) (neg : Bool) (d u : List Std.U8) (shift : Nat),
    s.val = (if neg then [45#u8] else []) ++ d ++ u → Digits d → d.length ≤ 19 →
    UnitShiftIs u shift →
    parse_size_decimal s ⦃ r =>
      (neg = true → NumberOf d ≠ 0 → r = core.result.Result.Err SizeError.Invalid) ∧
      ((neg = false ∨ NumberOf d = 0) →
        (NumberOf d * 1000 ^ (shift / 10) < 2 ^ 63 - 1 →
          ∃ n, r = core.result.Result.Ok n ∧ n.val = ((NumberOf d * 1000 ^ (shift / 10) : Nat) : Int)) ∧
        (2 ^ 63 - 1 ≤ NumberOf d * 1000 ^ (shift / 10) → r = core.result.Result.Err SizeError.Invalid)) ⦄

end LimitCore
