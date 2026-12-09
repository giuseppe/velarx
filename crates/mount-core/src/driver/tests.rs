// SPDX-License-Identifier: Apache-2.0
//! The answers of `plan`, `held` and `strict` on every combination of the
//! flags (and three relations of the layers to the limit), against the
//! rules written as they are said.

use super::*;

const FSVERITY: [Fsverity; 3] = [Fsverity::Off, Fsverity::On, Fsverity::Require];

/// Every request: the 11 flags, the store's fs-verity and where the
/// number of layers is against the limit.
fn every_ask() -> Vec<Ask> {
    let mut all = Vec::new();
    for bits in 0..(1u32 << 11) {
        let bit = |n: u32| bits & (1 << n) != 0;
        for fsverity in FSVERITY {
            for (layers, limit) in [(0, 0), (3, 4), (4, 4), (5, 4)] {
                all.push(Ask {
                    at_start: bit(0),
                    asked: bit(1),
                    digests_require: bit(2),
                    complete: bit(3),
                    layers,
                    limit,
                    native_ok: bit(4),
                    mapping: bit(5),
                    squash: bit(6),
                    owners_unmapped: bit(7),
                    has_verity: bit(8),
                    unmeasurable: bit(9),
                    fsverity,
                    store_has_verity: bit(10),
                });
            }
        }
    }
    all
}

#[test]
fn a_refusal_is_the_first_reason_that_holds() {
    for a in every_ask() {
        let enforce = a.asked || a.digests_require;
        let lazy = a.at_start && enforce && !a.complete;
        let too_many = a.layers > a.limit;
        let create_without_verity = !a.has_verity && !(a.at_start && !a.unmeasurable);
        let no_verity = enforce && create_without_verity;
        let want = if lazy {
            Some(Refusal::Lazy)
        } else if too_many {
            Some(Refusal::TooManyLayers)
        } else if a.owners_unmapped {
            Some(Refusal::OwnersUnmapped)
        } else if no_verity {
            Some(Refusal::NoVerity)
        } else {
            None
        };
        assert_eq!(plan(&a).err(), want, "{a:?}");
    }
}

#[test]
fn the_kernel_mounts_a_whole_image_that_keeps_its_owners() {
    for a in every_ask() {
        let Ok(p) = plan(&a) else { continue };
        let squashed = a.mapping && a.squash;
        assert_eq!(p.kernel, a.native_ok && a.complete && !squashed, "{a:?}");
        assert_eq!(p.idmapped, p.kernel && a.mapping, "{a:?}");
    }
}

#[test]
fn the_overlay_verity_is_what_the_store_and_the_start_say() {
    for a in every_ask() {
        let Ok(p) = plan(&a) else { continue };
        let enforce = a.asked || a.digests_require;
        let require = enforce || a.fsverity == Fsverity::Require;
        let on = !enforce && a.fsverity == Fsverity::On && a.store_has_verity;
        let want = if require {
            OverlayVerity::Require
        } else if on {
            OverlayVerity::On
        } else {
            OverlayVerity::Off
        };
        assert_eq!(p.verity, want, "{a:?}");
    }
}

#[test]
fn what_is_not_read_does_not_matter() {
    for a in every_ask() {
        if !reads_store(a.asked, a.digests_require, a.fsverity) {
            let b = Ask {
                store_has_verity: !a.store_has_verity,
                ..a
            };
            assert_eq!(plan(&a), plan(&b), "{a:?}");
        }
        if !reads_unmeasurable(a.at_start, a.asked, a.digests_require, a.has_verity) {
            let b = Ask {
                unmeasurable: !a.unmeasurable,
                ..a
            };
            assert_eq!(plan(&a), plan(&b), "{a:?}");
        }
    }
}

#[test]
fn the_lists_are_one_per_layer_when_the_start_enforces() {
    for asked in [false, true] {
        for digests_require in [false, true] {
            for given in 0..4 {
                for layers in 0..4 {
                    let want = match (asked, digests_require, given == layers) {
                        (true, _, true) => Ok(Held::OnePerLayer),
                        (true, _, false) => Err(HeldRefusal::Count),
                        (false, true, _) => Err(HeldRefusal::NotGiven),
                        (false, false, _) => Ok(Held::Recorded),
                    };
                    assert_eq!(held(asked, digests_require, given, layers), want);
                }
            }
        }
    }
}

#[test]
fn an_image_is_measured_strictly_under_lists_or_a_required_store() {
    for fsverity in FSVERITY {
        assert!(strict(Held::OnePerLayer, fsverity));
        assert_eq!(
            strict(Held::Recorded, fsverity),
            fsverity == Fsverity::Require
        );
    }
}

#[test]
fn the_driver_measured_exactly_when_the_lists_are_held() {
    assert!(measures(Held::OnePerLayer));
    assert!(!measures(Held::Recorded));
}
