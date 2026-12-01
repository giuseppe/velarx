// SPDX-License-Identifier: Apache-2.0
//! The rules of the rights of a ruleset, checked on every ABI from 0 to 12
//! (the kernels there are and some beyond them) and on the requests of a
//! small world: the rules of every pair of the 18 file system rights, the
//! TCP rights none, one or both, with and without the scopes, for either
//! kind of ruleset.

use super::*;

/// `a` is within `b`.
fn within(a: u64, b: u64) -> bool {
    a & !b == 0
}

/// What a kernel of ABI `kernel` does with a ruleset that requires `hard`:
/// refuses it when it handles less.
fn refuses(kernel: u32, hard: Rights) -> bool {
    let known = handled(kernel);
    !within(hard.fs, known.fs) || !within(hard.net, known.net) || !within(hard.scope, known.scope)
}

#[test]
fn the_rights_of_each_abi() {
    let table = [
        (0, 0),
        (1, 0x1fff),
        (2, 0x3fff),
        (3, 0x7fff),
        (4, 0x7fff),
        (5, 0xffff),
        (6, 0xffff),
        (7, 0xffff),
        (8, 0xffff),
        (9, 0x1_ffff),
        (10, 0x1_ffff),
    ];
    for (abi, fs) in table {
        assert_eq!(fs_rights(abi), fs, "ABI {abi}");
    }
    assert_eq!(handled(3).net, 0);
    assert_eq!(handled(4).net, NET_TCP);
    assert_eq!(handled(5).scope, 0);
    assert_eq!(handled(6).scope, SCOPE_ALL);
}

#[test]
fn a_rule_of_the_small_world() {
    for abi in 0..=12 {
        let handled = fs_rights(abi);
        for a in 0..18 {
            for b in 0..18 {
                let asked = 1u64 << a | 1u64 << b;
                match rule(abi, asked) {
                    Some(kept) => {
                        assert_ne!(kept, 0, "ABI {abi}: an empty rule for {asked:#x}");
                        assert_eq!(kept, asked & handled, "ABI {abi}: {asked:#x}");
                    }
                    None => assert_eq!(asked & handled, 0, "ABI {abi}: {asked:#x} was dropped"),
                }
            }
        }
    }
}

#[test]
fn a_ruleset_of_every_abi() {
    for abi in 1..=12 {
        for scope in 0..8 {
            let r = ruleset(abi, scope);
            assert_eq!(r.fs, fs_rights(abi), "ABI {abi}");
            assert!(within(r.net, NET_TCP) && within(r.scope, SCOPE_ALL));
            assert!(within(r.scope, scope) && within(r.scope, handled(abi).scope));
            assert_eq!(r.net, handled(abi).net);
        }
    }
}

#[test]
fn the_requirements_of_the_small_world() {
    for abi in 1..=12 {
        for net in 0..4 {
            for scopes in [false, true] {
                for everything in [false, true] {
                    let r = required(abi, net, scopes, everything);
                    let what = format!("ABI {abi}, net {net}, scopes {scopes}, {everything}");
                    assert!(within(r.hard.fs, r.soft.fs), "{what}");
                    assert!(within(r.hard.net, r.soft.net), "{what}");
                    assert!(within(r.hard.scope, r.soft.scope), "{what}");
                    assert_eq!(r.soft.fs, fs_rights(abi) | r.hard.fs, "{what}");
                    // nothing after the floor is required
                    assert!(within(r.hard.fs, fs_rights(FLOOR)), "{what}");
                    for kernel in FLOOR..=12 {
                        assert!(!refuses(kernel, r.hard), "{what}: kernel {kernel}");
                    }
                    for kernel in 1..FLOOR {
                        if everything && scopes {
                            assert!(refuses(kernel, r.hard), "{what}: kernel {kernel}");
                        }
                        if !everything {
                            assert!(!refuses(kernel, r.hard), "{what}: kernel {kernel}");
                        }
                    }
                    if everything {
                        assert_eq!(r.hard.fs, fs_rights(abi.min(FLOOR)), "{what}");
                    }
                }
            }
        }
    }
}
