// SPDX-License-Identifier: Apache-2.0
//! The order the stages of a Containerfile are built in: which stage a
//! reference names, which stages the target needs, which stage may start
//! next (`--jobs`), and in which order what the stages say is flushed.
//!
//! Written to be translated (tools/verify): loops over indices, no
//! iterators.  What it answers, for every input, is proved in Lean
//! (tools/verify/stage-core).  Stages are numbered from 0 in the order of
//! the Containerfile; a stage uses only stages before it.

/// A byte, with an ASCII capital as the small letter.
#[allow(clippy::manual_range_contains)] // (`contains` is a library call the proofs would model)
fn lower(b: u8) -> u8 {
    if b'A' <= b && b <= b'Z' {
        b + 32
    } else {
        b
    }
}

/// `a` and `b` are the same bytes, a capital and its small letter being the
/// same.
pub fn eq_ignore_ascii_case(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() && lower(a[i]) == lower(b[i]) {
        i += 1;
    }
    i >= a.len()
}

/// The number a text of decimal digits is, with a `+` before them if it
/// likes (what `str::parse::<usize>` reads); none for any other text, for
/// no digit and for a number above the largest `usize`.
#[allow(clippy::manual_range_contains)] // (as above)
pub fn parse_index(text: &[u8]) -> Option<usize> {
    let mut start = 0;
    if start < text.len() && text[start] == b'+' {
        start = 1;
    }
    let mut i = start;
    while i < text.len() && b'0' <= text[i] && text[i] <= b'9' {
        i += 1;
    }
    if start >= text.len() || i < text.len() {
        return None;
    }
    let mut value: usize = 0;
    let mut fits = true;
    i = start;
    while i < text.len() {
        let digit = (text[i] - b'0') as usize;
        // (`value * 10 + digit` fits exactly when this holds)
        if fits && value <= (usize::MAX - digit) / 10 {
            value = value * 10 + digit;
        } else {
            fits = false;
        }
        i += 1;
    }
    if fits {
        Some(value)
    } else {
        None
    }
}

/// The stage has the name `name`, whatever the case.
fn is_named(stage: &Option<Vec<u8>>, name: &[u8]) -> bool {
    match stage {
        Some(n) => eq_ignore_ascii_case(n, name),
        None => false,
    }
}

/// The stage `name` among the first `before` of the stages (`names`: the
/// `AS` name of each, if it has one): the first whose name is `name`
/// whatever the case, or else the stage numbered `name` if it is one of
/// those `before`.  `before` is at most the number of stages.
pub fn stage_before(names: &[Option<Vec<u8>>], name: &[u8], before: usize) -> Option<usize> {
    let mut i = 0;
    while i < before && !is_named(&names[i], name) {
        i += 1;
    }
    if i < before {
        return Some(i);
    }
    if let Some(k) = parse_index(name) {
        if k < before {
            return Some(k);
        }
    }
    None
}

/// A text has a byte `b`.
fn has_byte(text: &[u8], b: u8) -> bool {
    let mut i = 0;
    while i < text.len() && text[i] != b {
        i += 1;
    }
    i < text.len()
}

/// Some name of `refs` has a byte `b`.
fn any_has_byte(refs: &[Vec<u8>], b: u8) -> bool {
    let mut r = 0;
    while r < refs.len() && !has_byte(&refs[r], b) {
        r += 1;
    }
    r < refs.len()
}

/// The stages before the stage `index` that it uses, given what it names
/// (`refs`: the base of FROM, each `COPY --from`, each `RUN --mount from=`,
/// after expansion): those the names are, in the order named, and every
/// stage before it if a name has a `$` (a variable may name any of them).
/// `index` is at most the number of stages.
pub fn dependencies(names: &[Option<Vec<u8>>], refs: &[Vec<u8>], index: usize) -> Vec<usize> {
    let mut found = Vec::new();
    if any_has_byte(refs, b'$') {
        let mut i = 0;
        while i < index {
            found.push(i);
            i += 1;
        }
    } else {
        let mut r = 0;
        while r < refs.len() {
            if let Some(i) = stage_before(names, &refs[r], index) {
                found.push(i);
            }
            r += 1;
        }
    }
    found
}

/// The stages the build makes, as a flag for each of the `deps.len()`
/// stages (`deps[i]`: the stages before `i` that it uses): those the
/// `target` uses, itself included, transitively, or with `skip_unused`
/// false all those up to it; none after it.  Every stage of `deps[i]` is
/// below `i`, and `target` is a stage.
pub fn needed(deps: &[Vec<usize>], target: usize, skip_unused: bool) -> Vec<bool> {
    let mut need = Vec::new();
    let mut i = 0;
    while i < deps.len() {
        need.push(!skip_unused && i <= target);
        i += 1;
    }
    need[target] = true;
    let mut i = target + 1;
    while i > 0 {
        i -= 1;
        if need[i] {
            let mut k = 0;
            while k < deps[i].len() {
                need[deps[i][k]] = true;
                k += 1;
            }
        }
    }
    need
}

/// Where a build of stages together is: which stages started, which are
/// done (built, or failed), which had their output flushed, and whether one
/// failed.
pub struct Sched {
    pub started: Vec<bool>,
    pub done: Vec<bool>,
    pub flushed: Vec<bool>,
    pub failed: bool,
}

/// Nothing started, for `n` stages.
pub fn sched(n: usize) -> Sched {
    let mut started = Vec::new();
    let mut done = Vec::new();
    let mut flushed = Vec::new();
    let mut i = 0;
    while i < n {
        started.push(false);
        done.push(false);
        flushed.push(false);
        i += 1;
    }
    Sched {
        started,
        done,
        flushed,
        failed: false,
    }
}

/// How many stages run: started and not done.
pub fn running(s: &Sched) -> usize {
    let mut count = 0;
    let mut i = 0;
    while i < s.started.len() {
        if s.started[i] && !s.done[i] {
            count += 1;
        }
        i += 1;
    }
    count
}

/// The stages of `deps` that are needed are all done.
fn deps_done(deps: &[usize], needed: &[bool], done: &[bool]) -> bool {
    let mut k = 0;
    while k < deps.len() && (!needed[deps[k]] || done[deps[k]]) {
        k += 1;
    }
    k >= deps.len()
}

/// The stage `i` may start: it is needed, not started, and its needed
/// dependencies are done.
fn startable(s: &Sched, i: usize, needed: &[bool], deps: &[Vec<usize>]) -> bool {
    needed[i] && !s.started[i] && deps_done(&deps[i], needed, &s.done)
}

/// The stage to start now: the first that may start, unless a stage failed
/// or `jobs` stages run.
pub fn next_start(s: &Sched, needed: &[bool], deps: &[Vec<usize>], jobs: usize) -> Option<usize> {
    if s.failed || running(s) >= jobs {
        return None;
    }
    let mut i = 0;
    while i < needed.len() && !startable(s, i, needed, deps) {
        i += 1;
    }
    if i < needed.len() {
        Some(i)
    } else {
        None
    }
}

/// The stage `i` is started.
pub fn start(s: &mut Sched, i: usize) {
    s.started[i] = true;
}

/// The stage `i` is done, and built if `ok`.
pub fn finish(s: &mut Sched, i: usize, ok: bool) {
    s.done[i] = true;
    if !ok {
        s.failed = true;
    }
}

/// The stage that speaks as it goes: the first needed one whose output is
/// not flushed.
pub fn speaker(s: &Sched, needed: &[bool]) -> Option<usize> {
    let mut i = 0;
    while i < needed.len() && (!needed[i] || s.flushed[i]) {
        i += 1;
    }
    if i < needed.len() {
        Some(i)
    } else {
        None
    }
}

/// The stage whose output is flushed now: the speaker, once it is done.
pub fn next_flush(s: &Sched, needed: &[bool]) -> Option<usize> {
    match speaker(s, needed) {
        Some(i) if s.done[i] => Some(i),
        _ => None,
    }
}

/// The output of the stage `i` is flushed.
pub fn flush(s: &mut Sched, i: usize) {
    s.flushed[i] = true;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn case_and_numbers_as_the_library_reads_them() {
        let texts: Vec<&str> = vec![
            "",
            "+",
            "-",
            "-0",
            "0",
            "00",
            "+0",
            "+3",
            "++3",
            "3+",
            "12",
            "007",
            " 1",
            "1 ",
            "a",
            "1a",
            "٣",
            "18446744073709551615",
            "+18446744073709551615",
            "18446744073709551616",
            "99999999999999999999",
            "184467440737095516150",
        ];
        for t in &texts {
            assert_eq!(parse_index(t.as_bytes()), t.parse::<usize>().ok(), "{t:?}");
        }
        for a in [
            "", "A", "a", "Build", "bUILD", "build1", "ÀB", "àb", "@`", "[{",
        ] {
            for b in [
                "", "A", "a", "Build", "build", "BUILD", "build1", "Àb", "àB", "@`", "`@", "[{",
            ] {
                assert_eq!(
                    eq_ignore_ascii_case(a.as_bytes(), b.as_bytes()),
                    a.eq_ignore_ascii_case(b),
                    "{a:?} {b:?}"
                );
            }
        }
    }

    #[test]
    fn a_name_before_a_number_before_nothing() {
        let names: Vec<Option<Vec<u8>>> = vec![
            Some(b"Base".to_vec()),
            None,
            Some(b"1".to_vec()),
            Some(b"base".to_vec()),
        ];
        assert_eq!(stage_before(&names, b"BASE", 4), Some(0));
        // the first name wins over the number of the same text
        assert_eq!(stage_before(&names, b"1", 4), Some(2));
        assert_eq!(stage_before(&names, b"1", 2), Some(1));
        assert_eq!(stage_before(&names, b"base", 0), None);
        assert_eq!(stage_before(&names, b"3", 3), None);
        assert_eq!(stage_before(&names, b"3", 4), Some(3));
        assert_eq!(stage_before(&names, b"+0", 1), Some(0));
        assert_eq!(stage_before(&names, b"scratch", 4), None);
    }

    #[test]
    fn dependencies_are_the_names_in_order_or_all_before() {
        let names: Vec<Option<Vec<u8>>> =
            vec![Some(b"a".to_vec()), Some(b"b".to_vec()), None, None];
        let refs: Vec<Vec<u8>> = vec![
            b"b".to_vec(),
            b"alpine".to_vec(),
            b"A".to_vec(),
            b"b".to_vec(),
        ];
        assert_eq!(dependencies(&names, &refs, 3), [1, 0, 1]);
        let refs: Vec<Vec<u8>> = vec![b"b".to_vec(), b"${X}".to_vec()];
        assert_eq!(dependencies(&names, &refs, 3), [0, 1, 2]);
        assert_eq!(dependencies(&names, &refs, 0), Vec::<usize>::new());
        // a stage does not use itself, whatever its name
        let refs: Vec<Vec<u8>> = vec![b"a".to_vec()];
        assert_eq!(dependencies(&names, &refs, 0), Vec::<usize>::new());
    }

    /// Every graph of `n` stages in which each uses some of those before it.
    fn graphs(n: usize) -> Vec<Vec<Vec<usize>>> {
        let mut all = vec![Vec::new()];
        for i in 0..n {
            let mut more = Vec::new();
            for g in &all {
                for mask in 0..1u32 << i {
                    let mut h: Vec<Vec<usize>> = g.clone();
                    h.push((0..i).filter(|j| mask >> j & 1 == 1).collect());
                    more.push(h);
                }
            }
            all = more;
        }
        all
    }

    fn uses(deps: &[Vec<usize>], from: usize, to: usize) -> bool {
        from == to || deps[from].iter().any(|d| uses(deps, *d, to))
    }

    #[test]
    fn needed_is_what_the_target_uses_and_nothing_after_it() {
        for n in 1..=5 {
            for deps in graphs(n) {
                for target in 0..n {
                    let all = needed(&deps, target, false);
                    let some = needed(&deps, target, true);
                    for i in 0..n {
                        assert_eq!(all[i], i <= target);
                        assert_eq!(some[i], uses(&deps, target, i), "{deps:?} {target} {i}");
                    }
                }
            }
        }
    }

    /// Every way the shell can drive a build of `deps`: start what is
    /// offered, finish a running stage (built or not), flush what is
    /// offered; the rules are checked in each state.
    fn drive(
        s: &mut Sched,
        needed: &[bool],
        deps: &[Vec<usize>],
        jobs: usize,
        flushes: &mut Vec<usize>,
    ) -> usize {
        let n = needed.len();
        // the invariants
        let running = running(s);
        assert!(running <= jobs);
        for i in 0..n {
            assert!(!s.started[i] || needed[i]);
            assert!(!s.done[i] || s.started[i]);
            assert!(!s.flushed[i] || s.done[i]);
            if s.started[i] {
                assert!(deps[i].iter().all(|d| !needed[*d] || s.done[*d]));
            }
            if s.flushed[i] {
                assert!((0..i).all(|j| !needed[j] || s.flushed[j]));
            }
        }
        let mut ends = 0;
        if let Some(i) = next_start(s, needed, deps, jobs) {
            assert!(needed[i] && !s.started[i] && !s.failed && running < jobs);
            // the first one
            for j in 0..i {
                assert!(
                    !needed[j]
                        || s.started[j]
                        || !deps[j].iter().all(|d| !needed[*d] || s.done[*d])
                );
            }
            let mut t = Sched {
                started: s.started.clone(),
                done: s.done.clone(),
                flushed: s.flushed.clone(),
                failed: s.failed,
            };
            start(&mut t, i);
            return drive(&mut t, needed, deps, jobs, flushes);
        }
        if let Some(i) = next_flush(s, needed) {
            assert!(needed[i] && !s.flushed[i] && s.done[i]);
            let mut t = Sched {
                started: s.started.clone(),
                done: s.done.clone(),
                flushed: s.flushed.clone(),
                failed: s.failed,
            };
            flush(&mut t, i);
            flushes.push(i);
            let r = drive(&mut t, needed, deps, jobs, flushes);
            flushes.pop();
            return r;
        }
        if running == 0 {
            // nothing to do and nothing running: all started stages are
            // done, and a stage is left only after a failure
            let left = (0..n).any(|i| needed[i] && !s.started[i]);
            assert!(!left || s.failed);
            // the output of every started stage was flushed in order
            assert_eq!(flushes.len(), (0..n).filter(|i| s.flushed[*i]).count());
            assert!(flushes.windows(2).all(|w| w[0] < w[1]));
            return 1;
        }
        for i in 0..n {
            if s.started[i] && !s.done[i] {
                for ok in [true, false] {
                    let mut t = Sched {
                        started: s.started.clone(),
                        done: s.done.clone(),
                        flushed: s.flushed.clone(),
                        failed: s.failed,
                    };
                    finish(&mut t, i, ok);
                    assert!(!t.failed || !ok || s.failed);
                    ends += drive(&mut t, needed, deps, jobs, flushes);
                }
            }
        }
        ends
    }

    #[test]
    fn the_schedule_keeps_its_rules_whatever_finishes_when() {
        let mut ends = 0;
        for n in 1..=4 {
            for deps in graphs(n) {
                for target in 0..n {
                    for skip in [false, true] {
                        for jobs in 1..=3 {
                            let need = needed(&deps, target, skip);
                            ends += drive(&mut sched(n), &need, &deps, jobs, &mut Vec::new());
                        }
                    }
                }
            }
        }
        assert!(ends > 1000);
    }

    #[test]
    fn a_failure_starts_nothing_and_a_clean_build_starts_all() {
        let deps = vec![vec![], vec![0], vec![]];
        let need = needed(&deps, 2, false);
        let mut s = sched(3);
        assert_eq!(next_start(&s, &need, &deps, 2), Some(0));
        start(&mut s, 0);
        // stage 1 waits for 0; stage 2 starts beside it
        assert_eq!(next_start(&s, &need, &deps, 2), Some(2));
        assert_eq!(next_start(&s, &need, &deps, 1), None);
        start(&mut s, 2);
        assert_eq!(next_start(&s, &need, &deps, 3), None);
        finish(&mut s, 0, false);
        assert_eq!(next_start(&s, &need, &deps, 3), None);
        assert_eq!(next_flush(&s, &need), Some(0));
        flush(&mut s, 0);
        assert_eq!(next_flush(&s, &need), None);
    }
}
