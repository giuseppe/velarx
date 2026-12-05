// SPDX-License-Identifier: Apache-2.0
//! Functions of the C library that have no safe equivalent.

/// The name of the user `uid`, looked up through the C library (NSS), so
/// that users that are not in `/etc/passwd` have a name too.
pub fn user_name(uid: u32) -> Option<String> {
    let mut buf = vec![0 as libc::c_char; 4096];
    let mut entry = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut found = std::ptr::null_mut();
    // SAFETY: the buffer outlives the call and `pw_name` is read only
    // when the call reports an entry, while the buffer is still alive.
    unsafe {
        let rc = libc::getpwuid_r(
            uid,
            entry.as_mut_ptr(),
            buf.as_mut_ptr(),
            buf.len(),
            &mut found,
        );
        if rc != 0 || found.is_null() {
            return None;
        }
        std::ffi::CStr::from_ptr((*found).pw_name)
            .to_str()
            .ok()
            .map(str::to_string)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn root_has_a_name() {
        assert_eq!(super::user_name(0).as_deref(), Some("root"));
    }
}
