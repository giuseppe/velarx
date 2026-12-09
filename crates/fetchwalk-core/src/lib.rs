// SPDX-License-Identifier: Apache-2.0
//! The decisions of the walk of a staged fetch: the files of a batch are
//! asked of the fetchers in order, each fetcher of what the ones before it
//! did not stage.
//!
//! The shell (`velarx-content`, `pull/staged_fetch`) makes the calls, hands
//! the files over and counts in atomics; this crate holds what it decides
//! from what it learns: which fetchers are asked, which file of a batch is
//! taken from a reply (once), the bytes counted for each file, what the end
//! of a call means for the walk, how the walk ends, which fetchers are told
//! of a layer, and how the answers of the fetchers to a probe are merged.
//!
//! Written to be translated (tools/verify): loops over indices, no
//! iterators, no closures.  What it answers, for every input, is proved in
//! Lean (tools/verify/fetchwalk-core).  A file of a batch is a place in
//! the batch, from 0; an object of a call is a place in the list `wanted` of
//! the files still wanted when the call was made.

/// A fetcher is asked in a walk: it has not failed in it, and it is not the
/// origin when the walk is not to ask the origin (`with_origin`).
pub fn asks(usable: bool, with_origin: bool, is_origin: bool) -> bool {
    usable && (with_origin || !is_origin)
}

/// The places of the files not handed yet, in order: what the next fetcher
/// is asked for.
pub fn wanted(handed: &[bool]) -> Vec<usize> {
    let mut wanted = Vec::new();
    let mut i = 0;
    while i < handed.len() {
        if !handed[i] {
            wanted.push(i);
        }
        i += 1;
    }
    wanted
}

/// What a fetcher's event names an object as.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Offer {
    /// The object is not one of the call: the fetcher says what is not so.
    Outside,
    /// The file is handed, or is being taken in already: nothing to do.
    Skip,
    /// Take this file of the batch in: it is marked as being taken.
    Take(usize),
}

/// The object `object` of a call (`wanted`: what it asked for) is named as
/// staged.  `handed`: the files of the batch handed; `taking`: those of the
/// call taken in and not handed yet.  A file is offered once: the next
/// offer of it is a `Skip`.
pub fn offer(wanted: &[usize], handed: &[bool], taking: &mut [bool], object: usize) -> Offer {
    if object >= wanted.len() {
        Offer::Outside
    } else {
        let i = wanted[object];
        if handed[i] || taking[i] {
            Offer::Skip
        } else {
            taking[i] = true;
            Offer::Take(i)
        }
    }
}

/// The fetcher tells that it fetched `so_far` bytes of the object `object`
/// (a running total; `seen`: the highest total told for each object of the
/// call).  Returns the bytes to count, those above the highest total told
/// before; a total that is not higher counts nothing, and neither does an
/// object that is not one of the call.
pub fn count(seen: &mut [u64], object: usize, so_far: u64) -> u64 {
    if object >= seen.len() {
        0
    } else {
        let before = seen[object];
        if so_far > before {
            seen[object] = so_far;
            so_far - before
        } else {
            0
        }
    }
}

/// The bytes counted for the files that were not handed: the highest totals
/// (`seen`, by object) of the objects whose file (`wanted[object]`) is not
/// handed, to take back.  There is a place of `wanted` for each of `seen`, and
/// each place of `wanted` is one of `handed`.
pub fn lost(seen: &[u64], wanted: &[usize], handed: &[bool]) -> u64 {
    let mut total: u64 = 0;
    let mut j = 0;
    while j < seen.len() {
        if !handed[wanted[j]] {
            total = total.saturating_add(seen[j]);
        }
        j += 1;
    }
    total
}

/// What a call to a fetcher failed with, as far as the walk cares.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fault {
    /// There was no connection for now.
    Busy,
    /// The connection failed.
    Io,
    /// The fetcher refused the request itself.
    Refused,
    /// Anything else.
    Other,
}

/// What a failed call does to the fetcher.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Tripped {
    /// It is not asked again by this walk.
    pub trips: bool,
    /// Its connection is lost: the scope it was given is gone.
    pub loses: bool,
    /// The layer is to be told to it again.
    pub untells: bool,
}

/// What a fault does to the fetcher it came from.  No connection for now is
/// not a fetcher that failed.
pub fn tripped(fault: Fault) -> Tripped {
    match fault {
        Fault::Busy => Tripped {
            trips: false,
            loses: false,
            untells: false,
        },
        Fault::Io => Tripped {
            trips: true,
            loses: true,
            untells: false,
        },
        Fault::Refused => Tripped {
            trips: true,
            loses: false,
            untells: true,
        },
        Fault::Other => Tripped {
            trips: true,
            loses: false,
            untells: false,
        },
    }
}

/// How a call to a fetcher ended.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ended {
    /// It was read to its end and what it said is so.
    Fine,
    /// What the engine could not do with what it said.
    Failed,
    /// What it said is not so.
    Lied,
    /// The call itself failed.
    Fault(Fault),
}

/// What a walk does at the end of a call.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Outcome {
    /// The pull fails with the error of the event that said so.
    Fatal,
    /// The pull fails with what the engine could not do.
    Failed,
    /// The pull fails: the fetcher said what is not so, and is named.
    Lied,
    /// The origin refused the request: the walk ends with that error.
    Refused,
    /// The walk goes on with the next fetcher, and this one is as told.
    Next(Tripped),
}

/// What the walk does when the call to a fetcher (`is_origin`: the registry
/// fetcher) ended as `ended`; `fatal`: an event of the call said that the
/// pull is to fail.
pub fn after_call(fatal: bool, ended: Ended, is_origin: bool) -> Outcome {
    if fatal {
        Outcome::Fatal
    } else {
        match ended {
            Ended::Fine => Outcome::Next(Tripped {
                trips: false,
                loses: false,
                untells: false,
            }),
            Ended::Failed => Outcome::Failed,
            Ended::Lied => Outcome::Lied,
            Ended::Fault(fault) => match fault {
                Fault::Refused if is_origin => Outcome::Refused,
                _ => Outcome::Next(tripped(fault)),
            },
        }
    }
}

/// How the walk of a batch ends.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Finish {
    /// Every file is handed.
    Whole,
    /// The file is not handed, and a fetcher failed with a cause to report.
    Cause(usize),
    /// The file is not handed, and every fetcher answered: nobody has it.
    Nobody(usize),
    /// The file is not handed, and some fetchers were not asked.
    Unasked(usize),
}

/// How the walk of a batch ends: the first file not handed (if any) with
/// what is known (`failed`: a fetcher left a cause; `tripped`: a fetcher
/// was not asked again).
#[allow(clippy::len_zero)] // (`is_empty` is a library call the proofs would model)
pub fn finish(handed: &[bool], failed: bool, tripped: bool) -> Finish {
    let missing = wanted(handed);
    if missing.len() == 0 {
        Finish::Whole
    } else {
        let i = missing[0];
        if failed {
            Finish::Cause(i)
        } else if tripped {
            Finish::Unasked(i)
        } else {
            Finish::Nobody(i)
        }
    }
}

/// A fetcher is told of a layer: it has not been (`missed`), it is asked in
/// the walk, and a layer with a binary table is told only to a fetcher that
/// reads it.
pub fn tells(missed: bool, asked: bool, has_table: bool, reads_table: bool) -> bool {
    missed && asked && (reads_table || !has_table)
}

/// The first place of `layer` in `layers`.
pub fn place(layers: &[u32], layer: u32) -> Option<usize> {
    let mut i = 0;
    while i < layers.len() && layers[i] != layer {
        i += 1;
    }
    if i < layers.len() {
        Some(i)
    } else {
        None
    }
}

/// Put `layer` in `layers` if it is not there: none, and it is the last.
/// If it is there, its place: nothing changes.
pub fn put(layers: &mut Vec<u32>, layer: u32) -> Option<usize> {
    match place(layers, layer) {
        Some(i) => Some(i),
        None => {
            layers.push(layer);
            None
        }
    }
}

/// The layer a reply of a probe is about, if it is taken: the reply names
/// it by its place in the call (`at`: the layers asked), a place outside the
/// call is dropped, and so is a second reply for a layer (`seen`: those
/// replied to; the layer is added).
pub fn reply_place(at: &[u32], seen: &mut Vec<u32>, reply: u32) -> Option<u32> {
    let reply = reply as usize;
    if reply >= at.len() {
        None
    } else {
        let layer = at[reply];
        match put(seen, layer) {
            Some(_) => None,
            None => Some(layer),
        }
    }
}

/// The layers of `layers` but `layer`, in order.
pub fn without(layers: &[u32], layer: u32) -> Vec<u32> {
    let mut kept = Vec::new();
    let mut i = 0;
    while i < layers.len() {
        if layers[i] != layer {
            kept.push(layers[i]);
        }
        i += 1;
    }
    kept
}

/// The layer has a binary table: `has_table` has a flag for it, and it is
/// set.
fn binary(has_table: &[bool], layer: u32) -> bool {
    let index = layer as usize;
    index < has_table.len() && has_table[index]
}

/// The layers of `wanted` a fetcher is asked in a probe: all of them, but a
/// layer with a binary table (`has_table`, by layer; a layer it has no
/// place for has none) only if the fetcher reads it (`reads_table`).
pub fn asked(wanted: &[u32], has_table: &[bool], reads_table: bool) -> Vec<u32> {
    let mut asked = Vec::new();
    let mut i = 0;
    while i < wanted.len() {
        let layer = wanted[i];
        if reads_table || !binary(has_table, layer) {
            asked.push(layer);
        }
        i += 1;
    }
    asked
}

/// What the walk does with a fetcher's reply for a layer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Merge {
    /// The origin said earlier that it has no table of contents for it:
    /// that reason stays.
    Ignore,
    /// No table of contents: it replaces what was heard, and if it is the
    /// origin's it is the last word.
    Reason { origin: bool },
    /// A table of contents: the layer is not asked of the next fetcher, and
    /// the reply replaces what was heard.
    Table,
}

/// What to do with a reply for a layer that has (`has_table`) a table of
/// contents or none; `told_by_origin`: the origin said it has none;
/// `is_origin`: the reply is the origin's.
pub fn merge(has_table: bool, told_by_origin: bool, is_origin: bool) -> Merge {
    if has_table {
        Merge::Table
    } else if told_by_origin {
        Merge::Ignore
    } else {
        Merge::Reason { origin: is_origin }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every list of flags of up to six places.
    fn flags(n: usize) -> Vec<Vec<bool>> {
        (0..1u32 << n)
            .map(|bits| (0..n).map(|i| bits >> i & 1 == 1).collect())
            .collect()
    }

    #[test]
    fn left_is_the_places_not_given() {
        for n in 0..=6 {
            for handed in flags(n) {
                let want: Vec<usize> = (0..n).filter(|i| !handed[*i]).collect();
                assert_eq!(wanted(&handed), want, "{handed:?}");
            }
        }
    }

    #[test]
    fn a_file_is_offered_once() {
        for n in 1..=4 {
            for handed in flags(n) {
                let wanted = wanted(&handed);
                for object in 0..wanted.len() + 1 {
                    let mut taking = vec![false; n];
                    let first = offer(&wanted, &handed, &mut taking, object);
                    let second = offer(&wanted, &handed, &mut taking, object);
                    match first {
                        Offer::Outside => {
                            assert_eq!((object >= wanted.len(), second), (true, first))
                        }
                        Offer::Take(i) => {
                            assert!(!handed[i] && taking[i] && wanted[object] == i);
                            assert_eq!(second, Offer::Skip);
                        }
                        Offer::Skip => assert_eq!(second, Offer::Skip),
                    }
                }
            }
        }
    }

    #[test]
    fn the_count_is_the_highest_total() {
        let mut seen = [0u64, 0];
        let told = [1000, 400, 1000, 1500, 0];
        let added: u64 = told.iter().map(|t| count(&mut seen, 1, *t)).sum();
        assert_eq!((added, seen), (1500, [0, 1500]));
        assert_eq!(count(&mut seen, 2, 7), 0);
        assert_eq!(count(&mut seen, 1, u64::MAX), u64::MAX - 1500);
    }

    #[test]
    fn what_is_lost_is_the_totals_of_the_files_not_given() {
        let handed = [true, false, false];
        assert_eq!(lost(&[5], &[0], &handed), 0);
        assert_eq!(lost(&[5, 7], &[1, 2], &handed), 12);
        assert_eq!(lost(&[u64::MAX, 1], &[1, 2], &handed), u64::MAX);
    }

    #[test]
    fn a_busy_fetcher_is_not_tripped_and_the_origin_refusing_ends_the_walk() {
        use Fault::*;
        for f in [Busy, Io, Refused, Other] {
            let t = tripped(f);
            assert_eq!(t.trips, f != Busy);
            assert_eq!(t.loses, f == Io);
            assert_eq!(t.untells, f == Refused);
            for origin in [false, true] {
                assert_eq!(after_call(true, Ended::Fault(f), origin), Outcome::Fatal);
                let end = after_call(false, Ended::Fault(f), origin);
                match (f, origin) {
                    (Refused, true) => assert_eq!(end, Outcome::Refused),
                    _ => assert_eq!(end, Outcome::Next(t)),
                }
            }
        }
        assert_eq!(after_call(false, Ended::Lied, false), Outcome::Lied);
        assert_eq!(after_call(false, Ended::Failed, true), Outcome::Failed);
    }

    #[test]
    fn the_walk_ends_with_the_first_file_not_given() {
        assert_eq!(finish(&[true, true], true, true), Finish::Whole);
        let handed = [true, false, false];
        assert_eq!(finish(&handed, true, true), Finish::Cause(1));
        assert_eq!(finish(&handed, false, true), Finish::Unasked(1));
        assert_eq!(finish(&handed, false, false), Finish::Nobody(1));
    }

    #[test]
    fn the_probe_keeps_one_reply_for_a_layer() {
        let mut seen = vec![];
        let at = [9, 4, 9];
        assert_eq!(reply_place(&at, &mut seen, 1), Some(4));
        assert_eq!(reply_place(&at, &mut seen, 1), None);
        assert_eq!(reply_place(&at, &mut seen, 3), None);
        assert_eq!(reply_place(&at, &mut seen, 2), Some(9));
        assert_eq!(reply_place(&at, &mut seen, 0), None);
        assert_eq!(seen, [4, 9]);
        let mut layers = vec![3, 5];
        assert_eq!((put(&mut layers, 5), put(&mut layers, 8)), (Some(1), None));
        assert_eq!(layers, [3, 5, 8]);
        assert_eq!(without(&layers, 5), [3, 8]);
        assert_eq!(asked(&[0, 1, 7], &[true, false], false), [1, 7]);
        assert_eq!(asked(&[0, 1, 7], &[true, false], true), [0, 1, 7]);
        assert_eq!(merge(true, true, false), Merge::Table);
        assert_eq!(merge(false, true, true), Merge::Ignore);
        assert_eq!(merge(false, false, true), Merge::Reason { origin: true });
        assert!(tells(true, true, true, true) && !tells(true, true, true, false));
        assert!(!tells(false, true, false, false) && !tells(true, false, false, true));
        assert!(asks(true, false, false) && !asks(true, false, true) && !asks(false, true, false));
    }
}
