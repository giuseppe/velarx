// SPDX-License-Identifier: Apache-2.0
//! The rules of [`ask`] on every small input: two authorities, a text of up
//! to six heads, the numbers 0, 1, 2 and `u64::MAX`.  A head is checked
//! exactly when it is one of the first two heads of its issuer that are
//! newer than what is held; and `ask` is called as the shell calls it, one
//! part after the other.

use super::*;

const NUMBERS: [u64; 4] = [0, 1, 2, u64::MAX];

type Head = (u64, u64);

fn held_of(held: &[Held], issuer: u64) -> Option<u64> {
    held.iter().find(|h| h.issuer == issuer).map(|h| h.number)
}

/// The places checked, as the loop of the shell asks.
fn checked(held: &[Held], heads: &[Head]) -> Vec<usize> {
    let mut asked = Vec::new();
    let mut out = Vec::new();
    for (i, &(issuer, number)) in heads.iter().enumerate() {
        if ask(held, &asked, issuer, number) {
            asked.push(Held { issuer, number });
            out.push(i);
        }
    }
    out
}

/// What must be checked, by a reference that counts the newer heads before.
fn reference(held: &[Held], heads: &[Head]) -> Vec<usize> {
    let newer = |&(i, n): &Head| held_of(held, i).is_none_or(|h| n > h);
    (0..heads.len())
        .filter(|&j| {
            newer(&heads[j])
                && heads[..j]
                    .iter()
                    .filter(|h| h.0 == heads[j].0 && newer(h))
                    .count()
                    < 2
        })
        .collect()
}

fn texts(n: usize) -> Vec<Vec<Head>> {
    let mut all = vec![Vec::new()];
    for _ in 0..n {
        let mut longer = Vec::new();
        for text in &all {
            for issuer in [0, 1] {
                for number in NUMBERS {
                    let mut t = text.clone();
                    t.push((issuer, number));
                    longer.push(t);
                }
            }
        }
        all.extend(longer);
    }
    all
}

fn states() -> Vec<Vec<Held>> {
    let mut all = Vec::new();
    for a in [None, Some(0), Some(1), Some(2)] {
        for b in [None, Some(1), Some(u64::MAX)] {
            let mut h = Vec::new();
            if let Some(number) = a {
                h.push(Held { issuer: 0, number });
            }
            if let Some(number) = b {
                h.push(Held { issuer: 1, number });
            }
            all.push(h);
        }
    }
    all
}

#[test]
fn the_first_two_newer_heads_of_each_issuer_are_checked_and_no_other() {
    let mut texts_seen = 0;
    for held in states() {
        for text in texts(5) {
            texts_seen += 1;
            let got = checked(&held, &text);
            assert_eq!(got, reference(&held, &text), "{held:?} {text:?}");
            for issuer in [0, 1] {
                assert!(got.iter().filter(|&&j| text[j].0 == issuer).count() <= MOST);
            }
        }
    }
    assert!(texts_seen > 10_000);
}

#[test]
fn junk_of_one_issuer_never_uses_up_the_checks_of_another() {
    for held in states() {
        for text in texts(5) {
            for issuer in [0, 1] {
                // the checks of an issuer are those of the text of its heads alone
                let alone: Vec<Head> = text.iter().copied().filter(|h| h.0 == issuer).collect();
                let in_text: Vec<Head> = checked(&held, &text)
                    .into_iter()
                    .map(|j| text[j])
                    .filter(|h| h.0 == issuer)
                    .collect();
                let apart: Vec<Head> = checked(&held, &alone)
                    .into_iter()
                    .map(|j| alone[j])
                    .collect();
                assert_eq!(in_text, apart, "{held:?} {text:?}");
            }
        }
    }
}

#[test]
fn a_genuine_list_with_fewer_than_two_newer_parts_before_it_is_adopted() {
    // Whatever the text holds before it: the part is verified when it is
    // asked, so what is held after is at least its number.
    for held in states() {
        for text in texts(4) {
            for issuer in [0, 1] {
                for number in NUMBERS {
                    let before = text
                        .iter()
                        .filter(|h| h.0 == issuer && held_of(&held, h.0).is_none_or(|n| h.1 > n));
                    if before.count() >= 2 || held_of(&held, issuer).is_some_and(|n| n >= number) {
                        continue;
                    }
                    // the text: the junk (unverified) and then the genuine part
                    let mut parts: Vec<Part> = Vec::new();
                    let mut asked = Vec::new();
                    for &(i, n) in &text {
                        if ask(&held, &asked, i, n) {
                            asked.push(Held {
                                issuer: i,
                                number: n,
                            });
                            parts.push(Part {
                                issuer: i,
                                number: n,
                                verified: false,
                            });
                        }
                    }
                    assert!(ask(&held, &asked, issuer, number));
                    parts.push(Part {
                        issuer,
                        number,
                        verified: true,
                    });
                    let adopted = adopt(&held, &parts);
                    let mut after = held.clone();
                    for &p in &adopted {
                        let part = parts[p];
                        after.retain(|h| h.issuer != part.issuer);
                        after.push(Held {
                            issuer: part.issuer,
                            number: part.number,
                        });
                    }
                    assert!(
                        held_of(&after, issuer).is_some_and(|n| n >= number),
                        "{held:?} {text:?}"
                    );
                }
            }
        }
    }
}

/// What is false of a whole text (the Spec of the Lean proofs says it too):
/// a node holding 3, and a text of 4, 5, 6, adopts 5 and never 6; and two
/// junk heads before the genuine one hide it.
#[test]
fn what_a_whole_text_does_not_give() {
    let held = [Held {
        issuer: 0,
        number: 3,
    }];
    let text = [(0, 4), (0, 5), (0, 6)];
    assert_eq!(checked(&held, &text), vec![0, 1]);
    let text = [(0, 100), (0, 101), (0, 4)];
    assert_eq!(checked(&held, &text), vec![0, 1]);
}
