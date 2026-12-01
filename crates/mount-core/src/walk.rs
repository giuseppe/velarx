// SPDX-License-Identifier: Apache-2.0
//! The answers of `decide` on a small world, every one of them, against
//! what the standard library says of a path: every directory of up to six
//! bytes of `a`, `.` and `/`, and every list of up to three layers with
//! each flag.

use super::*;

/// Every string of up to `n` bytes of `a`, `.` and `/`.
fn strings(n: usize) -> Vec<Vec<u8>> {
    let mut all = vec![Vec::new()];
    let mut last = all.clone();
    for _ in 0..n {
        last = last
            .iter()
            .flat_map(|s| b"a./".iter().map(move |c| [s.as_slice(), &[*c]].concat()))
            .collect();
        all.extend(last.clone());
    }
    all
}

/// What `beneath` means, said with `split`: every component is a name.
fn reference(sub: &[u8]) -> bool {
    sub.is_empty()
        || sub
            .split(|c| *c == b'/')
            .all(|c| !c.is_empty() && c != b"..")
}

#[test]
fn every_short_directory() {
    let all = strings(6);
    assert_eq!(all.len(), (3usize.pow(7) - 1) / 2);
    for sub in all {
        assert_eq!(
            beneath(&sub),
            reference(&sub),
            "{:?}",
            String::from_utf8_lossy(&sub)
        );
    }
}

#[test]
fn the_directories_of_the_drivers_are_beneath() {
    for sub in [
        "",
        "layer1",
        "layer12",
        "data",
        "layers/0/files",
        ".hidden",
        "a..",
        "..a",
        "a/.../b",
    ] {
        assert!(beneath(sub.as_bytes()), "{sub}");
    }
}

#[test]
fn a_directory_that_leaves_its_mount_is_not() {
    for sub in [
        "..",
        "../..",
        "../../etc",
        "a/../b",
        "a/..",
        "/",
        "/etc",
        "a//b",
        "a/",
        "./..",
        "a/./../b",
    ] {
        assert!(!beneath(sub.as_bytes()), "{sub}");
    }
}

/// The layers of a world: each has one of two directories and a flag.
fn layers(n: usize, bits: u32, subs: [&'static [u8]; 2]) -> Vec<Layer> {
    (0..n)
        .map(|i| Layer {
            mapped: bits >> i & 1 != 0,
            sub: subs[(bits >> (i + 3) & 1) as usize].to_vec(),
        })
        .collect()
}

#[test]
fn every_small_stack() {
    let subs: [&'static [u8]; 2] = [b"layer1", b".."];
    let mut checked = 0;
    for (nl, nd) in (0..=3).flat_map(|l| (0..=2).map(move |d| (l, d))) {
        for lb in 0..1u32 << 6 {
            for db in 0..1u32 << 5 {
                for flags in 0..4 {
                    let (measured, lowest) = (flags & 1 != 0, flags & 2 != 0);
                    let (l, d) = (layers(nl, lb, subs), layers(nd, db, subs));
                    let got = decide(&l, &d, measured, lowest);
                    let bad = |ls: &[Layer]| ls.iter().position(|x| !beneath(&x.sub));
                    match (bad(&l), bad(&d)) {
                        (Some(index), _) => {
                            assert_eq!(got, Err(Escape { data: false, index }));
                            continue;
                        }
                        (None, Some(index)) => {
                            assert_eq!(got, Err(Escape { data: true, index }));
                            continue;
                        }
                        (None, None) => {}
                    }
                    let got = got.unwrap();
                    assert_eq!(got.idmapped, nl > 0 && l.iter().all(|x| x.mapped));
                    assert_eq!(got.verity == Verity::None, !measured);
                    assert_eq!(got.verity == Verity::OnOpen, measured && lowest && nl > 1);
                    assert_eq!(got.require, got.verity != Verity::None);
                    checked += 1;
                }
            }
        }
    }
    assert!(checked > 0);
}
