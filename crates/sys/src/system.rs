// SPDX-License-Identifier: Apache-2.0
//! Facts about the machine.

/// The processors online (`sysconf(_SC_NPROCESSORS_ONLN)`), at least 1.
pub fn online_cpus() -> i64 {
    // SAFETY: sysconf takes an integer and has no preconditions.
    unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) }.max(1)
}

/// The page size (`sysconf(_SC_PAGESIZE)`), which the C library took from
/// the aux vector at startup: no system call and no file, so it works
/// inside the sandboxes (rustix reads the aux vector lazily with
/// `prctl(PR_GET_AUXV)` and `/proc/self/auxv`, both refused once confined).
pub fn page_size() -> usize {
    // SAFETY: sysconf takes an integer and has no preconditions.
    usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap_or(4096)
}

/// At most `arenas` arenas of the C library's allocator for all the threads
/// of the process (`mallopt(M_ARENA_MAX)`), not one for each thread that
/// ever allocated (eight a processor by default): the memory freed in an
/// arena serves only that arena, and a long-lived process keeps what each
/// of them freed.  Before the first thread.  Nothing where the C library is
/// not glibc.
pub fn malloc_arenas(arenas: i32) {
    #[cfg(target_env = "gnu")]
    // SAFETY: mallopt takes two integers and has no preconditions.
    unsafe {
        libc::mallopt(libc::M_ARENA_MAX, arenas);
    }
    #[cfg(not(target_env = "gnu"))]
    let _ = arenas;
}

/// Give the free memory of the C library's heap back to the kernel
/// (`malloc_trim(0)`): what a long-lived process freed after its start.
/// Nothing where the C library is not glibc.
pub fn release_free_heap() {
    #[cfg(target_env = "gnu")]
    // SAFETY: malloc_trim takes a size and has no preconditions.
    unsafe {
        libc::malloc_trim(0);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn there_is_a_processor() {
        assert!(super::online_cpus() >= 1);
    }

    #[test]
    fn the_page_size_is_a_power_of_two() {
        assert!(super::page_size().is_power_of_two());
    }
}
