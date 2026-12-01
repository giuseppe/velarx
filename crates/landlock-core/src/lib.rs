// SPDX-License-Identifier: Apache-2.0
//! The rights of a Landlock ruleset, as numbers: what a kernel of each ABI
//! handles, which of the rights asked for in a rule the kernel can give,
//! and which rights of a ruleset the kernel must enforce for a process to
//! start or may leave out.
//!
//! The rules, for every ABI and every request (see `rules`):
//!
//! 1. A ruleset handles every right of the file system its kernel knows
//!    (a right it does not handle is allowed to everyone), TCP from ABI 4
//!    and the scopes from ABI 6.
//! 2. A rule keeps the rights asked for that the ruleset handles, and is
//!    not made when none is left: the kernel refuses an empty rule.
//! 3. The rights up to ABI [`FLOOR`], the oldest kernel the engine runs
//!    on, are required (a kernel without them refuses the process, for
//!    `Everything`); the later rights are asked for as far as the kernel
//!    has them, and never required.
//!
//! A right is a bit of a `u64` (bit n is right n of the kernel, as in
//! `<linux/landlock.h>`).  What stays in the shell: the system calls, the
//! version of the kernel, the rule of a path, the `landlock` crate with
//! which `velarx-sys` makes the rulesets of the confined processes.
//!
//! Written to be translated (tools/verify): plain integers and structs, no
//! loop, no closure, no iterator adapter.  That these functions return for
//! every ABI and every request, and what they return, is proved in Lean
//! (tools/verify/landlock-core).

/// The ABI of the oldest kernel the engine runs on (6: Linux 6.12): what
/// [`required`] asks of an `everything` ruleset.  The rights of the later
/// ABIs (9: UNIX sockets looked up by name, Linux 7.1) apply where the
/// kernel has them.
pub const FLOOR: u32 = 6;

/// `LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP` (ABI 4).
pub const NET_TCP: u64 = 0b11;

/// `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL` (ABI 6).
pub const SCOPE_ALL: u64 = 0b11;

/// What a ruleset handles: the rights it denies unless a rule gives them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rights {
    /// File system rights (`LANDLOCK_ACCESS_FS_*`)
    pub fs: u64,
    /// Network rights (`LANDLOCK_ACCESS_NET_*`)
    pub net: u64,
    /// Scopes (`LANDLOCK_SCOPE_*`)
    pub scope: u64,
}

/// The file system rights of the ABI `abi` and the earlier ones: 1: the 13
/// of the first; 2: REFER; 3: TRUNCATE; 5: IOCTL_DEV; 9: RESOLVE_UNIX
/// (ABI 4, 6, 7 and 8 add none).  None for ABI 0, a kernel without Landlock.
pub fn fs_rights(abi: u32) -> u64 {
    if abi < 1 {
        0
    } else if abi < 2 {
        0x1fff
    } else if abi < 3 {
        0x3fff
    } else if abi < 5 {
        0x7fff
    } else if abi < 9 {
        0xffff
    } else {
        0x1_ffff
    }
}

/// What a kernel of ABI `abi` handles, as far as the engine uses it: every
/// file system right, TCP from ABI 4, the scopes from ABI 6.
pub fn handled(abi: u32) -> Rights {
    Rights {
        fs: fs_rights(abi),
        net: if abi >= 4 { NET_TCP } else { 0 },
        scope: if abi >= 6 { SCOPE_ALL } else { 0 },
    }
}

/// The ruleset of a kernel of ABI `abi` (not 0: no Landlock, no ruleset)
/// that handles everything it knows, and scopes only `scope`.
pub fn ruleset(abi: u32, scope: u64) -> Rights {
    let known = handled(abi);
    Rights {
        scope: known.scope & scope,
        ..known
    }
}

/// The rights of a rule that asks for `asked` in a ruleset of ABI `abi`:
/// those it handles; none (no rule) when none is left.
pub fn rule(abi: u32, asked: u64) -> Option<u64> {
    let kept = asked & fs_rights(abi);
    if kept == 0 {
        None
    } else {
        Some(kept)
    }
}

/// What the kernel must enforce, and what it is asked for besides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Required {
    /// The kernel refuses the process when it cannot enforce these.
    pub hard: Rights,
    /// Everything asked for, `hard` included: enforced as far as the
    /// kernel has it.
    pub soft: Rights,
}

/// The rights of a ruleset that is asked for the file system rights of ABI
/// `abi`, the TCP rights `net` and (with `scopes`) both scopes.  The rights
/// of ABI 1 are required in every case.  With `everything`, the rights up
/// to ABI [`FLOOR`], `net` and the scopes are required too, and the rights
/// of the ABIs after [`FLOOR`] never.
pub fn required(abi: u32, net: u64, scopes: bool, everything: bool) -> Required {
    let scope = if scopes { SCOPE_ALL } else { 0 };
    let floor = if abi < FLOOR { abi } else { FLOOR };
    let hard = if everything {
        Rights {
            fs: fs_rights(1) | fs_rights(floor),
            net,
            scope,
        }
    } else {
        Rights {
            fs: fs_rights(1),
            net: 0,
            scope: 0,
        }
    };
    let soft = Rights {
        fs: hard.fs | fs_rights(abi),
        net,
        scope,
    };
    Required { hard, soft }
}

#[cfg(test)]
mod rules;
