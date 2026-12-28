// SPDX-License-Identifier: Apache-2.0
use super::*;

fn text(s: &str) -> Vec<u32> {
    s.chars().map(u32::from).collect()
}

fn parts(s: &str) -> Vec<Vec<u32>> {
    components(&text(s))
}

#[test]
fn a_class_takes_one_character() {
    for (p, c, want) in [
        ("[a-c]", 'b', Some((true, 5))),
        ("[^a-c]", 'b', Some((false, 6))),
        ("[!a]", '!', Some((true, 4))),
        ("[]]", ']', Some((true, 3))),
        ("[a-]", '-', Some((true, 4))),
        ("[é]", 'é', Some((true, 3))),
        ("[a", 'a', None),
        ("[", 'a', None),
        ("[^]", ']', None),
    ] {
        assert_eq!(class(&text(p), u32::from(c)), want, "{p} {c}");
    }
    assert!(glob(&text("?"), &text("é"), true));
    assert!(glob(&text("[a"), &text("[a"), false));
    assert!(!glob(&text("[a"), &text("[a"), true));
}

#[test]
fn a_pattern_is_cleaned() {
    for (pat, want) in [
        ("/../a", "a"),
        ("../../a", "../../a"),
        ("a/../..", ".."),
        ("a/b/../c", "a/c"),
        ("./a//b/.", "a/b"),
        ("a/..", ""),
        ("/..", ""),
        ("../a/..", ".."),
        ("a/../b/c/../../d", "d"),
    ] {
        assert_eq!(pattern_components(&text(pat)), parts(want), "{pat}");
    }
}

#[test]
fn a_directory_is_looked_into() {
    let patterns = [(parts("a"), false), (parts("a/b/**"), true)];
    assert!(may_take_back(&patterns, &parts("a")));
    assert!(may_take_back(&patterns, &parts("a/b")));
    assert!(!may_take_back(&patterns, &parts("c")));
    // (the pattern takes back the directory itself)
    assert!(!may_take_back(&patterns, &parts("a/b/c")));
    assert!(!ignored(&patterns, &parts("a/b/c")));
    assert!(!may_take_back(&patterns, &parts("")));
}
