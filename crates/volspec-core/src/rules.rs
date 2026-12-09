// SPDX-License-Identifier: Apache-2.0
//! The rules of the grammar, stated on what an accepted `Spec` holds and
//! not on how the parsers walk the text, and the forms of the text by
//! example.

use super::*;

/// The text of a span, as a string.
pub(crate) fn show(text: &[u8], s: Span) -> String {
    String::from_utf8_lossy(&text[s.start..s.end]).into_owned()
}

pub(crate) type Parsed = Result<(Vec<u8>, Spec), (Vec<u8>, Fault)>;

pub(crate) fn volume(arg: &[u8]) -> Parsed {
    let mut text = arg.to_vec();
    match parse_volume(
        &mut text,
        Span {
            start: 0,
            end: arg.len(),
        },
    ) {
        Ok(s) => Ok((text, s)),
        Err(f) => Err((text, f)),
    }
}

pub(crate) fn mount(arg: &[u8], rootless: bool) -> Parsed {
    let mut text = arg.to_vec();
    match parse_mount(
        &mut text,
        Span {
            start: 0,
            end: arg.len(),
        },
        rootless,
    ) {
        Ok(s) => Ok((text, s)),
        Err(f) => Err((text, f)),
    }
}

pub(crate) fn tmpfs(arg: &[u8]) -> Parsed {
    let mut text = arg.to_vec();
    match parse_tmpfs(
        &mut text,
        Span {
            start: 0,
            end: arg.len(),
        },
    ) {
        Ok(s) => Ok((text, s)),
        Err(f) => Err((text, f)),
    }
}

fn ok(p: Parsed) -> (Vec<u8>, Spec) {
    match p {
        Ok(x) => x,
        Err((t, f)) => panic!("refused: {:?} {:?}", f.why, show(&t, f.value)),
    }
}

fn why(p: Parsed) -> Why {
    match p {
        Ok((t, s)) => panic!("accepted: {:?}", show(&t, s.target)),
        Err((_, f)) => f.why,
    }
}

/// What every accepted `Spec` keeps (rules 2 to 4), for `text`.
pub(crate) fn check_accepted(text: &[u8], s: &Spec) {
    let t = &text[s.target.start..s.target.end];
    assert!(t.first() == Some(&b'/') && t != b"/", "{t:?}");
    assert!(!t.contains(&0));
    assert!(!t.ends_with(b"/"), "{t:?}");
    for c in t[1..].split(|b| *b == b'/') {
        assert!(!c.is_empty() && c != b"." && c != b"..", "{t:?}");
    }
    if let Some(sub) = s.subpath {
        let sub = &text[sub.start..sub.end];
        assert!(!sub.is_empty() && !sub.contains(&0));
        assert!(sub.split(|b| *b == b'/').all(|c| c != b".."), "{sub:?}");
    }
    if let (Kind::Bind, Some(src)) = (s.kind, s.source) {
        assert_eq!(text[src.start], b'/');
    }
    if let (Kind::Volume, Some(src)) = (s.kind, s.source) {
        assert!(valid_volume_name(&text[src.start..src.end]));
    }
    assert_eq!(s.upperdir.is_some(), s.workdir.is_some());
    for d in [s.upperdir, s.workdir].into_iter().flatten() {
        assert!(s.overlay);
        assert_eq!(text[d.start], b'/');
        assert!(!text[d.start..d.end].contains(&b':'));
    }
    if s.overlay {
        assert!(s.relabel.is_none() && !s.chown && s.idmap.is_none());
        assert!(is_bind_or_volume(s.kind) && s.source.is_some() && s.subpath.is_none());
    }
    assert!(!(s.chown && s.idmap.is_some()));
    // (what the engine joins with commas has none)
    let values = s.data.iter().map(|d| Some(d.value));
    let values = values.chain(s.extra.iter().map(|e| e.value));
    for v in values.chain([s.idmap, s.upperdir, s.workdir]).flatten() {
        assert!(!text[v.start..v.end].contains(&b','));
    }
    if has_extra(s, RRO) {
        assert!(is_bind_or_volume(s.kind) && s.read_only && !s.non_recursive);
    }
    if matches!(s.kind, Kind::Ramfs) {
        assert!(s.data.is_empty() && s.relabel.is_none());
    }
    if matches!(s.kind, Kind::Devpts) {
        assert!(s.source.is_none() && !s.read_only && s.relabel.is_none());
    }
    if has_extra(s, NOSWAP) {
        assert!(matches!(s.kind, Kind::Tmpfs));
    }
    // and `validate` says the same of it
    assert!(validate(text, s).is_ok() || matches!(s.kind, Kind::Tmpfs));
}

#[test]
fn a_target_is_cleaned_as_go_cleans_it() {
    for (arg, want) in [
        ("/a", "/a"),
        ("//a//b/", "/a/b"),
        ("/a/./b/../c", "/a/c"),
        ("/../..", "/"),
        ("/a/../../b", "/b"),
        ("/..a/b..", "/..a/b.."),
    ] {
        let mut text = arg.as_bytes().to_vec();
        let at = Span {
            start: 0,
            end: text.len(),
        };
        match clean_target(&mut text, at) {
            Ok(t) => assert_eq!(show(&text, t), want, "{arg}"),
            Err(f) => assert!(want == "/" && f.why == Why::TargetRoot, "{arg}"),
        }
    }
    for bad in ["", "a", "./a", "~/a", "/a\0b"] {
        let mut text = bad.as_bytes().to_vec();
        let at = Span {
            start: 0,
            end: text.len(),
        };
        assert_eq!(
            clean_target(&mut text, at).err().map(|f| f.why),
            Some(Why::TargetNotAbsolute),
            "{bad:?}"
        );
    }
}

#[test]
fn a_volume_name_is_podmans() {
    for ok in ["a", "data", "my_vol.1-x", "0abc", "A"] {
        assert!(valid_volume_name(ok.as_bytes()), "{ok}");
    }
    for bad in ["", ".", "..", "-a", "_a", ".a", "a/b", "a b", "é", "a\0"] {
        assert!(!valid_volume_name(bad.as_bytes()), "{bad:?}");
    }
    assert!(valid_volume_name("a".repeat(255).as_bytes()));
    assert!(!valid_volume_name("a".repeat(256).as_bytes()));
}

#[test]
fn a_subpath_stays_inside() {
    for (sub, good) in [
        ("a", true),
        ("a/b", true),
        ("a/..b", true),
        ("..a", true),
        ("", false),
        ("..", false),
        ("a/..", false),
        ("../a", false),
        ("a/../b", false),
        ("a\0", false),
    ] {
        let at = Span {
            start: 0,
            end: sub.len(),
        };
        assert_eq!(valid_subpath(sub.as_bytes(), at), good, "{sub:?}");
    }
}

#[test]
fn the_forms_of_v() {
    let (t, s) = ok(volume(b"/data"));
    assert!(matches!(s.kind, Kind::Volume) && s.source.is_none());
    assert_eq!(show(&t, s.target), "/data");

    let (t, s) = ok(volume(b"/src:/dst/../x:ro,Z,rslave,nosuid,Nodev"));
    assert!(matches!(s.kind, Kind::Bind));
    assert_eq!(show(&t, s.source.unwrap()), "/src");
    assert_eq!(show(&t, s.target), "/x");
    assert!(s.read_only);
    assert!(matches!(s.relabel, Some(Relabel::Private)));
    assert!(matches!(s.propagation, Propagation::Rslave));
    let ids: Vec<u8> = s.extra.iter().map(|e| e.id).collect();
    assert_eq!(ids, [1, 3]);

    let (t, s) = ok(volume(b"vol:/v:O,upperdir=/u,workdir=/w"));
    assert!(matches!(s.kind, Kind::Volume) && s.overlay);
    assert_eq!(show(&t, s.upperdir.unwrap()), "/u");

    assert_eq!(why(volume(b"a:/b:c:d")), Why::BadVolumeSpec);
    assert_eq!(why(volume(b"./a:/b")), Why::RelativeSource);
    assert_eq!(why(volume(b"~/a:/b")), Why::RelativeSource);
    assert_eq!(why(volume(b"-a:/b")), Why::InvalidName);
    assert_eq!(why(volume(b":/b")), Why::InvalidName);
    assert_eq!(why(volume(b"a:/")), Why::TargetRoot);
    assert_eq!(why(volume(b"a:b")), Why::TargetNotAbsolute);
    assert_eq!(why(volume(b"/a:/b:bind,rbind")), Why::BindAndRbind);
    assert_eq!(why(volume(b"/a:/b:upperdir=/u")), Why::OverlayDirsWithoutO);
    assert_eq!(
        why(volume(b"/a:/b:O,upperdir=/u")),
        Why::OverlayDirsTogether
    );
    assert_eq!(
        why(volume(b"/a:/b:O,upperdir=u,workdir=/w")),
        Why::OverlayDirAbsolute
    );
    assert_eq!(why(volume(b"/a:/b:O,z")), Why::OverlayWithOthers);
    assert_eq!(why(volume(b"/a:/b:U,idmap")), Why::ChownIdmap);
    assert_eq!(why(volume(b"/a:/b:rro")), Why::RroNeedsRo);
    assert_eq!(why(volume(b"/a:/b:ro,rro,bind")), Why::RroNeedsRo);
    assert_eq!(why(volume(b"/a:/b:foo")), Why::InvalidOption);
    ok(volume(b"/a:/b:ro,rro"));
}

#[test]
fn the_forms_of_mount() {
    let (t, s) = ok(mount(
        b"type=bind,src=/s,dst=/d,readonly,bind-propagation=shared,U",
        false,
    ));
    assert!(matches!(s.kind, Kind::Bind) && s.read_only && s.chown);
    assert_eq!(show(&t, s.source.unwrap()), "/s");
    assert!(matches!(s.propagation, Propagation::Shared));

    let (t, s) = ok(mount(
        b"type=tmpfs,target=/t,size=1m,mode=1777,noswap",
        false,
    ));
    assert_eq!(s.data.len(), 2);
    assert_eq!(show(&t, s.data[0].value), "1m");
    assert!(has_extra(&s, NOSWAP));
    assert_eq!(
        why(mount(b"type=tmpfs,target=/t,noswap", true)),
        Why::NoSwapRootless
    );
    assert_eq!(
        why(mount(b"type=bind,src=/s,target=/t,noswap", false)),
        Why::NoSwapNotTmpfs
    );

    let (_, s) = ok(mount(
        b"type=devpts,target=/dev/pts,uid=1,mode=620,max=3",
        false,
    ));
    assert!(matches!(s.kind, Kind::Devpts) && s.extra.len() == 2 && s.data.len() == 1);
    assert_eq!(
        why(mount(b"type=devpts,target=/p,ro", false)),
        Why::InvalidDevptsOption
    );
    assert_eq!(
        why(mount(b"type=bind,src=/s,target=/t,uid=1", false)),
        Why::InvalidOption
    );
    assert_eq!(
        why(mount(b"type=ramfs,target=/t,size=1", false)),
        Why::RamfsOption
    );
    assert_eq!(
        why(mount(b"type=tmpfs,target=/t,size", false)),
        Why::SizeNeedsValue
    );
    assert_eq!(why(mount(b"type=nope,target=/t", false)), Why::UnknownType);
    assert_eq!(why(mount(b"type=bind,src=/s", false)), Why::NoTarget);
    assert_eq!(
        why(mount(b"type=bind,src=/s,target=/t,ro=maybe", false)),
        Why::BadBool
    );
    assert_eq!(
        why(mount(b"type=bind,target=/t", false)),
        Why::BindNeedsSource
    );
    assert_eq!(
        why(mount(b"type=bind,src=/s,target=/t,subpath=a", false)),
        Why::SubpathKind
    );
    assert_eq!(
        why(mount(b"type=image,target=/t", false)),
        Why::ImageNeedsSource
    );
    assert_eq!(
        why(mount(b"type=image,src=i,target=/t,z", false)),
        Why::ImageRelabelShared
    );
    assert_eq!(
        why(mount(b"type=volume,src=v,target=/t,subpath=../x", false)),
        Why::InvalidSubpath
    );
    assert_eq!(
        why(mount(
            b"type=bind,src=/s,target=/t,bind-propagation=x",
            false
        )),
        Why::BadPropagation
    );
    // the last value of a key is the one
    let (t, s) = ok(mount(b"type=bind,src=/a,src=/b,target=/t,ro,rw", false));
    assert_eq!(show(&t, s.source.unwrap()), "/b");
    assert!(!s.read_only && s.image_rw);
    let (_, s) = ok(mount(
        b"src=/a,target=/t,idmap=uids=0-1-2;gids=0-1-2",
        false,
    ));
    assert!(s.idmap.is_some());
}

#[test]
fn the_forms_of_tmpfs() {
    let (t, s) = ok(tmpfs(b"/run/x:ro,size=64m,nosuid,U"));
    assert!(matches!(s.kind, Kind::Tmpfs) && s.read_only && s.chown);
    assert_eq!(show(&t, s.target), "/run/x");
    assert_eq!(show(&t, s.data[0].value), "size=64m");
    assert_eq!(s.extra.len(), 1);
    assert_eq!(why(tmpfs(b"rel")), Why::TargetNotAbsolute);
}

#[test]
fn values_are_taken_as_they_are() {
    let mut text = Vec::new();
    let put = |t: &mut Vec<u8>, s: &str| {
        let start = t.len();
        t.extend_from_slice(s.as_bytes());
        Span {
            start,
            end: t.len(),
        }
    };
    let src = put(&mut text, "/a:b,c=d");
    let dst = put(&mut text, "/t:e,f");
    let opts = [
        put(&mut text, "ro"),
        put(&mut text, ""),
        put(&mut text, "rslave"),
    ];
    let s = from_values(&mut text, Kind::Bind, Some(src), dst, &opts, None).unwrap();
    check_accepted(&text, &s);
    assert_eq!(show(&text, s.source.unwrap()), "/a:b,c=d");
    assert_eq!(show(&text, s.target), "/t:e,f");
    assert!(s.read_only && matches!(s.propagation, Propagation::Rslave));
    // an option is one option: a comma does not make two
    let bad = [put(&mut text, "ro,rw")];
    let e = from_values(&mut text, Kind::Bind, Some(src), dst, &bad, None).err();
    assert_eq!(e.map(|f| f.why), Some(Why::InvalidOption));
}

#[test]
fn an_accepted_mount_is_valid_and_its_words_are_known() {
    for id in 0..=MAX {
        let w = word(id);
        assert!(!w.is_empty());
        for other in 0..id {
            assert_ne!(word(other), w);
        }
    }
    assert_eq!(word(RRO), b"rro");
    assert_eq!(word(NOSWAP), b"noswap");
    for p in [
        Propagation::Private,
        Propagation::Rprivate,
        Propagation::Shared,
        Propagation::Rshared,
        Propagation::Slave,
        Propagation::Rslave,
        Propagation::Unbindable,
        Propagation::Runbindable,
    ] {
        assert_eq!(propagation(propagation_word(p)).unwrap() as u8, p as u8);
    }
}

#[test]
fn the_fields_of_a_mount_are_csv() {
    let (t, s) = ok(mount(br#"type=bind,"src=/a,b",dst=/t"#, false));
    assert_eq!(show(&t, s.source.unwrap()), "/a,b");
    let (t, s) = ok(mount(br#""type=bind","src=/a""b","dst=/t""#, false));
    assert_eq!(show(&t, s.source.unwrap()), "/a\"b");
    // (an empty field is no field)
    ok(mount(br#",type=bind,"",src=/a,dst=/t,"#, false));
    assert_eq!(
        mount(br#"type=bind,src=/a"b,dst=/t"#, false)
            .err()
            .map(|(_, f)| f.why),
        Some(Why::BareQuote)
    );
    for bad in [
        &br#"type=bind,"src=/a,dst=/t"#[..],
        br#"type=bind,"src=/a"x,dst=/t"#,
        br#"type=bind,src=/a,dst=/t,""x"#,
        br#"type=bind,src=/a,dst=/t,""#,
        br#"type=bind,src=/a,dst=/t,""""#,
    ] {
        let at = mount(bad, false);
        assert_eq!(
            at.err().map(|(_, f)| f.why),
            Some(Why::BadQuotedField),
            "{}",
            String::from_utf8_lossy(bad)
        );
    }
}

#[test]
fn a_field_is_written_so_that_it_is_read_back() {
    let mut out = Vec::new();
    push_field(&mut out, b"type=bind");
    push_field(&mut out, b"src=/a,b\"c");
    push_field(&mut out, b"dst=/t");
    push_field(&mut out, b"ro");
    assert_eq!(out, br#"type=bind,"src=/a,b""c",dst=/t,ro"#);
}

#[test]
fn no_value_of_an_option_holds_a_comma() {
    for arg in [
        &br#"type=tmpfs,dst=/t,"size=1m,x=1""#[..],
        br#"type=tmpfs,dst=/t,"mode=1,2""#,
        br#"type=devpts,dst=/p,"uid=1,2""#,
        br#"type=bind,src=/s,dst=/t,"idmap=a,b""#,
    ] {
        assert_eq!(
            mount(arg, false).err().map(|(_, f)| f.why),
            Some(Why::CommaInValue),
            "{}",
            String::from_utf8_lossy(arg)
        );
    }
    let mut text = Vec::new();
    let mut put = |s: &str| {
        let start = text.len();
        text.extend_from_slice(s.as_bytes());
        Span {
            start,
            end: text.len(),
        }
    };
    let (src, dst) = (put("/s"), put("/t"));
    let opts = [put("O"), put("upperdir=/a,b"), put("workdir=/w")];
    let e = from_values(&mut text, Kind::Bind, Some(src), dst, &opts, None).err();
    assert_eq!(e.map(|f| f.why), Some(Why::CommaInValue));
}
