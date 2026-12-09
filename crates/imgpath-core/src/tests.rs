// SPDX-License-Identifier: Apache-2.0
//! The walk against a plain model of resolution, on every tree of a small
//! world, and the invariants of every answer.

use super::*;
use std::collections::HashMap;

/// What a directory holds under a name.
#[derive(Clone, Debug)]
enum Entry {
    Dir(usize),
    File(usize),
    Link(Vec<u8>),
}

/// The nodes are numbers, 0 is the root; `(dir, name)` is the entry.
type Tree = HashMap<(usize, Vec<u8>), Entry>;

fn node_of(e: &Entry) -> Option<usize> {
    match e {
        Entry::Dir(n) | Entry::File(n) => Some(*n),
        Entry::Link(_) => None,
    }
}

/// The path as the shell drives the walk: `Err` for too many links.
fn walk(tree: &Tree, path: &[u8]) -> Result<(Vec<u8>, Option<usize>), ()> {
    let mut w = Walk::new(path, 0);
    loop {
        match w.step() {
            Step::Again => {}
            Step::Done => return Ok((w.resolved(), w.node())),
            Step::Look { parent, name } => {
                let key = (parent, w.text()[name.start..name.end].to_vec());
                match tree.get(&key) {
                    None => w.missing(),
                    Some(Entry::Link(t)) => {
                        if !w.link(t) {
                            return Err(());
                        }
                    }
                    Some(e) => w.found(node_of(e).unwrap()),
                }
            }
        }
    }
}

/// The model: the components as strings, the stack of what is resolved,
/// as the kernel does it (a link replaces its name by its target).
fn model(tree: &Tree, path: &[u8]) -> Result<(Vec<u8>, Option<usize>), ()> {
    fn comps(b: &[u8]) -> Vec<Vec<u8>> {
        b.split(|c| *c == b'/')
            .filter(|c| !c.is_empty() && *c != b".")
            .map(|c| c.to_vec())
            .collect()
    }
    let mut todo: Vec<Vec<u8>> = comps(path);
    todo.reverse();
    let mut stack: Vec<(Vec<u8>, Option<usize>)> = Vec::new();
    let mut links = 0;
    while let Some(c) = todo.pop() {
        if c == b".." {
            stack.pop();
            continue;
        }
        let parent = stack.last().map_or(Some(0), |s| s.1);
        match parent.and_then(|p| tree.get(&(p, c.clone()))) {
            Some(Entry::Link(t)) => {
                links += 1;
                if links > 40 {
                    return Err(());
                }
                if t.first() == Some(&b'/') {
                    stack.clear();
                }
                let mut cs = comps(t);
                cs.reverse();
                todo.extend(cs);
            }
            Some(e) => stack.push((c, node_of(e))),
            None => stack.push((c, None)),
        }
    }
    let mut out = Vec::new();
    for (c, _) in &stack {
        out.push(b'/');
        out.extend_from_slice(c);
    }
    if out.is_empty() {
        out.push(b'/');
    }
    Ok((out, stack.last().map_or(Some(0), |s| s.1)))
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

const NAMES: &[&str] = &["a", "b", "c", "x", "..", ".", "", "a.b", "é"];

fn random_path(r: &mut Rng, max: usize) -> Vec<u8> {
    let mut p = Vec::new();
    if r.below(2) == 0 {
        p.push(b'/');
    }
    for _ in 0..r.below(max) {
        p.extend_from_slice(NAMES[r.below(NAMES.len())].as_bytes());
        p.push(b'/');
        if r.below(4) == 0 {
            p.push(b'/');
        }
    }
    p.pop();
    p
}

fn random_tree(r: &mut Rng) -> Tree {
    let mut t = Tree::new();
    let mut next = 1;
    // a few directories below the root, then entries in them
    let mut dirs = vec![0];
    for _ in 0..(3 + r.below(10)) {
        let dir = dirs[r.below(dirs.len())];
        let name = NAMES[r.below(4)].as_bytes().to_vec();
        let e = match r.below(5) {
            0 | 1 => {
                dirs.push(next);
                next += 1;
                Entry::Dir(next - 1)
            }
            2 => {
                next += 1;
                Entry::File(next - 1)
            }
            _ => Entry::Link(random_path(r, 4)),
        };
        t.insert((dir, name), e);
    }
    t
}

fn parts_are_clean(resolved: &[u8]) {
    assert_eq!(resolved[0], b'/');
    if resolved.len() > 1 {
        for c in resolved[1..].split(|b| *b == b'/') {
            assert!(!c.is_empty() && c != b"." && c != b"..", "{resolved:?}");
        }
    }
}

#[test]
fn the_walk_is_the_model_on_a_large_corpus() {
    let mut r = Rng(0x9e37_79b9_7f4a_7c15);
    let mut done = 0;
    let mut refused = 0;
    for _ in 0..40_000 {
        let tree = random_tree(&mut r);
        for _ in 0..8 {
            let path = random_path(&mut r, 8);
            let got = walk(&tree, &path);
            assert_eq!(got, model(&tree, &path), "{tree:?} {path:?}");
            match got {
                Ok((p, _)) => {
                    parts_are_clean(&p);
                    done += 1;
                }
                Err(()) => refused += 1,
            }
        }
    }
    assert!(done > 100_000 && refused > 100, "{done} {refused}");
}

#[test]
fn a_dot_dot_at_the_root_stays_there() {
    let tree = Tree::new();
    for p in ["..", "../..", "/../../..", "a/../..", "./.."] {
        assert_eq!(
            walk(&tree, p.as_bytes()),
            Ok((b"/".to_vec(), Some(0))),
            "{p}"
        );
    }
}

#[test]
fn forty_links_are_followed_and_the_forty_first_is_refused() {
    // l1 -> l2 -> ... -> ln, a directory: n - 1 links
    for n in [40, 41, 42, 43] {
        let mut tree = Tree::new();
        for i in 1..n {
            tree.insert(
                (0, format!("l{i}").into_bytes()),
                Entry::Link(format!("l{}", i + 1).into_bytes()),
            );
        }
        tree.insert((0, format!("l{n}").into_bytes()), Entry::Dir(1));
        let got = walk(&tree, b"l1");
        if n <= 41 {
            assert_eq!(got, Ok((format!("/l{n}").into_bytes(), Some(1))), "{n}");
        } else {
            assert_eq!(got, Err(()), "{n}");
        }
    }
    // a loop is refused
    let mut tree = Tree::new();
    tree.insert((0, b"l".to_vec()), Entry::Link(b"l".to_vec()));
    assert_eq!(walk(&tree, b"l/x"), Err(()));
}

#[test]
fn an_absolute_link_starts_at_the_root_and_dot_dot_of_it_stays() {
    let mut tree = Tree::new();
    tree.insert((0, b"d".to_vec()), Entry::Dir(1));
    tree.insert((1, b"up".to_vec()), Entry::Link(b"../../../../d".to_vec()));
    tree.insert((1, b"abs".to_vec()), Entry::Link(b"/d".to_vec()));
    assert_eq!(walk(&tree, b"d/up"), Ok((b"/d".to_vec(), Some(1))));
    assert_eq!(walk(&tree, b"d/abs/abs/up"), Ok((b"/d".to_vec(), Some(1))));
    assert_eq!(walk(&tree, b"d/abs/gone/.."), Ok((b"/d".to_vec(), Some(1))));
}

#[test]
fn context_paths() {
    let r = |s: &str| context_relative(s.as_bytes()).map(|v| String::from_utf8(v).unwrap());
    assert_eq!(r("a/b"), Some("a/b".into()));
    assert_eq!(r("/a//./b/"), Some("a/b".into()));
    assert_eq!(r(""), Some(String::new()));
    assert_eq!(r("."), Some(String::new()));
    assert_eq!(r("a/../b"), None);
    assert_eq!(r(".."), None);
    assert_eq!(r("a/..b/.c"), Some("a/..b/.c".into()));
}

#[test]
fn the_pivot() {
    let p = |s: &str| pivot(s.as_bytes());
    assert_eq!(p("a/b/c"), 0);
    assert_eq!(p("a/./b/c"), 1);
    assert_eq!(p("./a/b"), 0);
    assert_eq!(p("/a/b/./c"), 2);
    assert_eq!(p("/./a"), 0);
    assert_eq!(p("a//b/./c"), 2);
    assert_eq!(p("."), 0);
}

#[test]
fn a_link_is_followed_to_a_directory_only() {
    assert_eq!(dest(Last::Missing, true), Dest::Literal { dir: false });
    assert_eq!(dest(Last::Dir, false), Dest::Literal { dir: true });
    assert_eq!(dest(Last::Other, true), Dest::Literal { dir: false });
    assert_eq!(dest(Last::Link, true), Dest::Target);
    assert_eq!(dest(Last::Link, false), Dest::Literal { dir: false });
}

fn put(t: &mut Tree, dir: usize, name: &str, e: Entry) {
    t.insert((dir, name.as_bytes().to_vec()), e);
}

fn link(target: &str) -> Entry {
    Entry::Link(target.as_bytes().to_vec())
}

fn path_of(tree: &Tree, p: &str) -> Result<(String, Option<usize>), ()> {
    let got = walk(tree, p.as_bytes());
    assert_eq!(got, model(tree, p.as_bytes()), "{p}");
    got.map(|(r, n)| (String::from_utf8(r).unwrap(), n))
}

/// Links to directories and files, relative and absolute targets, a
/// target read in the directory of its link, `..` through a link, an
/// empty target, a file in the middle of a path.
#[test]
fn links_are_read_where_they_are() {
    let mut t = Tree::new();
    put(&mut t, 0, "d", Entry::Dir(1));
    put(&mut t, 1, "e", Entry::Dir(2));
    put(&mut t, 2, "f.txt", Entry::File(3));
    put(&mut t, 1, "rel", link("e/f.txt"));
    put(&mut t, 1, "up", link("../d/e"));
    put(&mut t, 1, "abs", link("/d/e"));
    put(&mut t, 1, "empty", link(""));
    put(&mut t, 0, "tofile", link("d/e/f.txt"));
    put(&mut t, 0, "todir", link("d/e/"));
    put(&mut t, 0, "dots", link("./d/./e/../e//"));
    put(&mut t, 0, "toroot", link("/"));
    put(&mut t, 0, "self", link("self"));
    // a relative target is read in the directory of the link, not at the root
    assert_eq!(path_of(&t, "/d/rel"), Ok(("/d/e/f.txt".into(), Some(3))));
    assert_eq!(
        path_of(&t, "/d/up/f.txt"),
        Ok(("/d/e/f.txt".into(), Some(3)))
    );
    assert_eq!(
        path_of(&t, "/d/abs/f.txt"),
        Ok(("/d/e/f.txt".into(), Some(3)))
    );
    // an empty target leaves the directory of the link
    assert_eq!(path_of(&t, "/d/empty"), Ok(("/d".into(), Some(1))));
    assert_eq!(path_of(&t, "/tofile"), Ok(("/d/e/f.txt".into(), Some(3))));
    assert_eq!(
        path_of(&t, "/todir/f.txt"),
        Ok(("/d/e/f.txt".into(), Some(3)))
    );
    assert_eq!(
        path_of(&t, "/dots/f.txt"),
        Ok(("/d/e/f.txt".into(), Some(3)))
    );
    assert_eq!(path_of(&t, "/toroot/d"), Ok(("/d".into(), Some(1))));
    assert_eq!(path_of(&t, "/toroot/.."), Ok(("/".into(), Some(0))));
    // a file in the middle has no children
    assert_eq!(
        path_of(&t, "/d/e/f.txt/x"),
        Ok(("/d/e/f.txt/x".into(), None))
    );
    assert_eq!(path_of(&t, "/d/e/f.txt/.."), Ok(("/d/e".into(), Some(2))));
    // a missing component keeps its place, `..` takes it off
    assert_eq!(path_of(&t, "/d/none/../e"), Ok(("/d/e".into(), Some(2))));
    assert_eq!(path_of(&t, "/none/x/y"), Ok(("/none/x/y".into(), None)));
    // a link to itself is a loop
    assert_eq!(path_of(&t, "/self"), Err(()));
    assert_eq!(path_of(&t, "/self/x"), Err(()));
}

/// Chains of 38 to 42 links, each ending in a directory, a file, nothing,
/// `..`, an empty target or itself: 40 links are followed, the 41st is
/// refused.
#[test]
fn chains_of_links_end_or_are_refused_at_the_forty_first() {
    for end in ["dir", "file", "none", "..", "", "loop"] {
        for n in 38..=42usize {
            let mut t = Tree::new();
            put(&mut t, 0, "d", Entry::Dir(1));
            put(&mut t, 0, "f", Entry::File(2));
            for i in 1..n {
                put(&mut t, 0, &format!("l{i}"), link(&format!("l{}", i + 1)));
            }
            let last = format!("l{n}");
            match end {
                "dir" => put(&mut t, 0, &last, link("d")),
                "file" => put(&mut t, 0, &last, link("f")),
                "none" => put(&mut t, 0, &last, link("nowhere")),
                ".." => put(&mut t, 0, &last, link("..")),
                "" => put(&mut t, 0, &last, link("")),
                _ => put(&mut t, 0, &last, link(&last)),
            }
            // n links to follow in all, but a loop never ends
            let refused = n > 40 || end == "loop";
            let got = path_of(&t, "/l1");
            if refused {
                assert_eq!(got, Err(()), "{end} {n}");
            } else {
                let want = match end {
                    "dir" => ("/d".to_string(), Some(1)),
                    "file" => ("/f".to_string(), Some(2)),
                    "none" => ("/nowhere".to_string(), None),
                    _ => ("/".to_string(), Some(0)),
                };
                assert_eq!(got, Ok(want), "{end} {n}");
            }
        }
    }
}

/// Very long names, very long paths, and paths of odd shapes.
#[test]
fn long_names_and_deep_paths() {
    let mut t = Tree::new();
    let long = "n".repeat(300);
    put(&mut t, 0, &long, Entry::Dir(1));
    assert_eq!(
        path_of(&t, &format!("/{long}/..")),
        Ok(("/".into(), Some(0)))
    );
    assert_eq!(path_of(&t, &long), Ok((format!("/{long}"), Some(1))));
    // 450 components down, then 449 back up
    let down = "a/".repeat(450);
    let up = "../".repeat(449);
    assert_eq!(path_of(&t, &format!("{down}{up}")), Ok(("/a".into(), None)));
    for odd in [
        "", ".", "..", "...", "//", "./", "/./", "a//b/", "./..//.", "/.../x",
    ] {
        let got = path_of(&t, odd).unwrap();
        parts_are_clean(got.0.as_bytes());
    }
    // a deep chain of directories, each with a link back up
    let mut deep = Tree::new();
    for i in 0..400 {
        put(&mut deep, i, "d", Entry::Dir(i + 1));
        put(&mut deep, i, "back", link(".."));
    }
    let p = "d/".repeat(400);
    assert_eq!(path_of(&deep, &p).unwrap().1, Some(400));
    let p = "d/".repeat(399);
    assert_eq!(
        path_of(&deep, &format!("{p}back/back/d")).unwrap().1,
        Some(398)
    );
}

/// 3000 seeded random trees of names `a` to `c` with directories, files
/// and links of a table of targets, 20 random paths of up to four
/// components through each.
#[test]
fn random_small_trees_are_the_model() {
    let names = ["a", "b", "c"];
    let targets = [
        "", "/", "a", "b/c", "../a", "/a/b", "./c/", "..", "a/..", "//b", "c/../..",
    ];
    let mut r = Rng(0x1234_5678_9abc_def1);
    let mut n = 0;
    for _ in 0..3000 {
        let mut t = Tree::new();
        let mut dirs = vec![0usize];
        let mut next = 1;
        for _ in 0..(2 + r.below(8)) {
            let dir = dirs[r.below(dirs.len())];
            let name = names[r.below(3)];
            let e = match r.below(4) {
                0 => {
                    dirs.push(next);
                    next += 1;
                    Entry::Dir(next - 1)
                }
                1 => {
                    next += 1;
                    Entry::File(next - 1)
                }
                _ => link(targets[r.below(targets.len())]),
            };
            put(&mut t, dir, name, e);
        }
        for _ in 0..20 {
            let mut p = String::new();
            for _ in 0..r.below(5) {
                p.push_str(["a", "b", "c", "..", "."][r.below(5)]);
                p.push('/');
            }
            if r.below(2) == 0 {
                p.pop();
            }
            let got = path_of(&t, &p);
            if let Ok((s, _)) = &got {
                parts_are_clean(s.as_bytes());
            }
            n += 1;
        }
    }
    assert!(n > 50_000);
}
