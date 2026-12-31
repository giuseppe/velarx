// SPDX-License-Identifier: Apache-2.0
//! The value of a POSIX ACL attribute (`system.posix_acl_access` and
//! `_default`), as the kernel reads and writes it: a 32 bit version, then
//! entries of a 16 bit tag, 16 bit permissions and a 32 bit id, all little
//! endian.

pub(crate) const ACCESS: &str = "system.posix_acl_access";
pub(crate) const DEFAULT: &str = "system.posix_acl_default";

const VERSION: u32 = 2;
const USER_OBJ: u16 = 0x01;
const USER: u16 = 0x02;
const GROUP_OBJ: u16 = 0x04;
const GROUP: u16 = 0x08;
const MASK: u16 = 0x10;
const OTHER: u16 = 0x20;

/// The entries of `value`, none when it is not an ACL.
fn entries(value: &[u8]) -> Option<impl Iterator<Item = (u16, u16, u32)> + '_> {
    let (version, rest) = value.split_first_chunk::<4>()?;
    let (records, tail) = rest.as_chunks::<8>();
    if u32::from_le_bytes(*version) != VERSION || !tail.is_empty() {
        return None;
    }
    Some(records.iter().map(|&[t0, t1, p0, p1, i0, i1, i2, i3]| {
        (
            u16::from_le_bytes([t0, t1]),
            u16::from_le_bytes([p0, p1]),
            u32::from_le_bytes([i0, i1, i2, i3]),
        )
    }))
}

/// The mode of a file of mode `mode` that is given the access ACL `value`,
/// as `setxattr` makes it: the owner and the others have their entries, the
/// group bits are the mask, or the owning group without one.  The kernel
/// checks the access of a file with an ACL assuming the two agree.
pub(crate) fn mode_of(value: &[u8], mode: u16) -> u16 {
    let Some(all) = entries(value) else {
        return mode;
    };
    let (mut owner, mut group, mut mask, mut other) = (None, None, None, None);
    for (tag, perm, _) in all {
        let slot = match tag {
            USER_OBJ => &mut owner,
            GROUP_OBJ => &mut group,
            MASK => &mut mask,
            OTHER => &mut other,
            _ => continue,
        };
        *slot = Some(perm & 7);
    }
    match (owner, mask.or(group), other) {
        (Some(u), Some(g), Some(o)) => (mode & !0o777) | (u << 6) | (g << 3) | o,
        _ => mode,
    }
}

/// `value` with the ids of its named users and groups as `uid` and `gid`
/// give them.  An entry whose id has none is left out: no process of the
/// container has that id.
pub(crate) fn map_ids(
    value: &[u8],
    uid: impl Fn(u32) -> Option<u32>,
    gid: impl Fn(u32) -> Option<u32>,
) -> Vec<u8> {
    let Some(all) = entries(value) else {
        return value.to_vec();
    };
    let mut out = VERSION.to_le_bytes().to_vec();
    for (tag, perm, id) in all {
        let id = match tag {
            USER => uid(id),
            GROUP => gid(id),
            _ => Some(id),
        };
        let Some(id) = id else {
            continue;
        };
        out.extend_from_slice(&tag.to_le_bytes());
        out.extend_from_slice(&perm.to_le_bytes());
        out.extend_from_slice(&id.to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn acl(entries: &[(u16, u16, u32)]) -> Vec<u8> {
        let mut out = VERSION.to_le_bytes().to_vec();
        for (tag, perm, id) in entries {
            out.extend_from_slice(&tag.to_le_bytes());
            out.extend_from_slice(&perm.to_le_bytes());
            out.extend_from_slice(&id.to_le_bytes());
        }
        out
    }

    #[test]
    fn test_the_mode_follows_the_access_acl() {
        let mut all = vec![
            (USER_OBJ, 6, u32::MAX),
            (GROUP_OBJ, 6, u32::MAX),
            (OTHER, 4, u32::MAX),
        ];
        assert_eq!(mode_of(&acl(&all), 0o4600), 0o4664);
        all.insert(2, (MASK, 4, u32::MAX));
        assert_eq!(mode_of(&acl(&all), 0o660), 0o644);
        // not an ACL: the mode stays
        assert_eq!(mode_of(b"junk", 0o660), 0o660);
        assert_eq!(mode_of(&acl(&all[..1]), 0o660), 0o660);
    }

    #[test]
    fn test_the_ids_of_an_acl_are_mapped() {
        let value = acl(&[
            (USER_OBJ, 7, u32::MAX),
            (USER, 4, 5),
            (USER, 4, 9),
            (GROUP_OBJ, 5, u32::MAX),
            (GROUP, 1, 7),
            (MASK, 5, u32::MAX),
            (OTHER, 0, u32::MAX),
        ]);
        let mapped = map_ids(&value, |u| (u == 5).then_some(105), |g| Some(g + 200));
        assert_eq!(
            mapped,
            acl(&[
                (USER_OBJ, 7, u32::MAX),
                (USER, 4, 105),
                (GROUP_OBJ, 5, u32::MAX),
                (GROUP, 1, 207),
                (MASK, 5, u32::MAX),
                (OTHER, 0, u32::MAX),
            ])
        );
        assert_eq!(map_ids(b"junk", Some, Some), b"junk");
    }
}
