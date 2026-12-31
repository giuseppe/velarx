// SPDX-License-Identifier: Apache-2.0
//! The name of a file, kept as text.  A name of Linux is any bytes but NUL
//! (and `/` between the components of a path), and the images have some
//! that are not UTF-8, while a table of contents, its JSON and most of the
//! code that reads them have text.  Such a name is kept with each byte that
//! is not part of valid UTF-8 written as a NUL, which no name has, followed
//! by the character of the value of the byte (U+0080 to U+00FF).  A name in
//! UTF-8 is itself; every name has one text, and the text splits at `/` as
//! the bytes do.

use std::borrow::Cow;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;

/// The text of the name `bytes`, which have no NUL.
pub fn from_bytes(bytes: Vec<u8>) -> String {
    let bytes = match String::from_utf8(bytes) {
        Ok(name) => return name,
        Err(e) => e.into_bytes(),
    };
    let mut name = String::with_capacity(bytes.len() * 2);
    for chunk in bytes.utf8_chunks() {
        name.push_str(chunk.valid());
        for &b in chunk.invalid() {
            name.push('\0');
            name.push(char::from(b));
        }
    }
    name
}

/// The text of the name `bytes` of a header or of an attribute, none when it
/// has a NUL, which no name has.
pub fn parse(bytes: &[u8]) -> Option<String> {
    (!bytes.contains(&0)).then(|| from_bytes(bytes.to_vec()))
}

/// The bytes of the name `name`.
pub fn to_bytes(name: &str) -> Cow<'_, [u8]> {
    if !name.contains('\0') {
        return Cow::Borrowed(name.as_bytes());
    }
    let mut bytes = Vec::with_capacity(name.len());
    let mut chars = name.chars();
    while let Some(c) = chars.next() {
        let c = match c {
            '\0' => match chars.next().map(u8::try_from) {
                Some(Ok(b)) => {
                    bytes.push(b);
                    continue;
                }
                _ => '\0',
            },
            c => c,
        };
        bytes.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
    }
    Cow::Owned(bytes)
}

/// [`to_bytes`] as the system takes a path.
pub fn to_os(name: &str) -> Cow<'_, OsStr> {
    match to_bytes(name) {
        Cow::Borrowed(b) => Cow::Borrowed(OsStr::from_bytes(b)),
        Cow::Owned(b) => Cow::Owned(std::os::unix::ffi::OsStringExt::from_vec(b)),
    }
}

/// The text of the name the system gave.
pub fn from_os(name: &OsStr) -> String {
    from_bytes(name.as_bytes().to_vec())
}

/// Whether `name`, a text from outside, is that of a name: the one text of
/// bytes without a NUL.
pub fn valid(name: &str) -> bool {
    if !name.contains('\0') {
        return true;
    }
    let bytes = to_bytes(name);
    !bytes.contains(&0) && from_bytes(bytes.into_owned()) == name
}

/// `name` for a person to read: what is not UTF-8 replaced.
pub fn shown(name: &str) -> Cow<'_, str> {
    match to_bytes(name) {
        Cow::Borrowed(_) => Cow::Borrowed(name),
        Cow::Owned(b) => Cow::Owned(String::from_utf8_lossy(&b).into_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every name of up to three of these bytes comes back from its text,
    /// which is valid and splits at `/` as the bytes do.
    #[test]
    fn a_name_comes_back_from_its_text() {
        let alphabet = [b'a', b'/', 0x7f, 0x80, 0xc3, 0xa9, 0xff];
        let mut names = vec![Vec::new()];
        for _ in 0..3 {
            names = names
                .iter()
                .flat_map(|n: &Vec<u8>| alphabet.map(|b| [n.as_slice(), &[b]].concat()))
                .collect();
            for bytes in &names {
                let text = from_bytes(bytes.clone());
                assert!(valid(&text), "{bytes:?}");
                assert_eq!(&*to_bytes(&text), bytes.as_slice(), "{text:?}");
                let parts: Vec<Vec<u8>> =
                    text.split('/').map(|p| to_bytes(p).into_owned()).collect();
                assert_eq!(parts.join(&b'/'), *bytes);
            }
        }
        assert_eq!(from_bytes("é".into()), "é");
        assert_eq!(from_bytes(vec![b'a', 0xff]), "a\0\u{ff}");
    }

    #[test]
    fn a_text_that_is_not_that_of_a_name_is_not_valid() {
        for text in ["\0", "a\0", "\0a", "\0\0", "\0\u{100}", "\0\u{c3}\0\u{a9}"] {
            assert!(!valid(text), "{text:?}");
        }
    }
}
