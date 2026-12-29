// SPDX-License-Identifier: Apache-2.0
use super::*;

fn record(r: &Record) -> Vec<u8> {
    let mut out = Vec::new();
    encode_record(r, &mut out);
    out
}

fn params() -> Params {
    Params {
        image: false,
        add: false,
        mounted: false,
        chown: None,
        chmod: None,
        items: Vec::new(),
        parents: Vec::new(),
        ignore: Vec::new(),
        exclude: Vec::new(),
    }
}

#[test]
fn a_value_says_where_it_ends() {
    assert_eq!(record(&Record::End), [7]);
    assert_eq!(
        record(&Record::HardLink(b"a".to_vec(), 258)),
        [3, 1, 0, 0, 0, 0, 0, 0, 0, b'a', 2, 1, 0, 0, 0, 0, 0, 0]
    );
    // the same bytes split elsewhere between a name and a target
    let link = |name: &[u8], target: &[u8]| {
        record(&Record::Symlink(
            name.to_vec(),
            attrs(0o777),
            target.to_vec(),
        ))
    };
    assert_ne!(link(b"ab", b"c"), link(b"a", b"bc"));
}

fn attrs(mode: u32) -> Attrs {
    Attrs {
        mode,
        owner: None,
        xattrs: Vec::new(),
    }
}

#[test]
fn the_head_of_a_block_has_its_place_and_length() {
    let mut out = Vec::new();
    encode_block_head(4096, 2, &mut out);
    assert_eq!(out, [0, 16, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0]);
}

#[test]
fn a_device_has_its_number() {
    let device = |rdev| record(&Record::Other(b"d".to_vec(), attrs(0o020600), rdev));
    assert_ne!(device(0x103), device(0x105));
}

#[test]
fn each_parameter_is_in_the_bytes() {
    let bytes = |p: &Params| {
        let mut out = Vec::new();
        encode_params(p, &mut out);
        out
    };
    let plain = bytes(&params());
    let changed: [fn(&mut Params); 5] = [
        |p| p.image = true,
        |p| p.mounted = true,
        |p| p.chown = Some(Owner { uid: 0, gid: 0 }),
        |p| p.chmod = Some(0),
        |p| p.exclude.push(Vec::new()),
    ];
    for change in changed {
        let mut p = params();
        change(&mut p);
        assert_ne!(bytes(&p), plain);
    }
}
