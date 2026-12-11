// SPDX-License-Identifier: Apache-2.0
//! `ioctl` with a structure as its argument: one function for each request
//! that is made, which owns the structure, so that no caller names a
//! request with a structure of another size.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};

/// `FS_IOC_ENABLE_VERITY`: `_IOW('f', 133, struct fsverity_enable_arg)`.
pub const FS_IOC_ENABLE_VERITY: libc::c_ulong = 0x4080_6685;
/// `FS_IOC_MEASURE_VERITY`: `_IOWR('f', 134, struct fsverity_digest)`.
pub const FS_IOC_MEASURE_VERITY: libc::c_ulong = 0xc004_6686;
/// `FS_IOC_READ_VERITY_METADATA`: `_IOWR('f', 135, struct
/// fsverity_read_metadata_arg)`.
const FS_IOC_READ_VERITY_METADATA: libc::c_ulong = 0xc028_6687;
/// `FS_VERITY_METADATA_TYPE_DESCRIPTOR`.
const FS_VERITY_METADATA_TYPE_DESCRIPTOR: u64 = 2;
/// `FS_IOC_GETFSUUID`: `_IOR(0x15, 0, struct fsuuid)`.
const FS_IOC_GETFSUUID: libc::c_ulong = 0x8011_1500;

/// `struct fsverity_enable_arg` without a salt or a signature.
#[repr(C)]
struct VerityEnableArg {
    version: u32,
    hash_algorithm: u32,
    block_size: u32,
    salt_size: u32,
    salt_ptr: u64,
    sig_size: u32,
    reserved1: u32,
    sig_ptr: u64,
    reserved2: [u64; 11],
}

/// `struct fsverity_digest` with the room of the longest digest (SHA-512).
#[repr(C)]
struct VerityDigest {
    digest_algorithm: u16,
    digest_size: u16,
    digest: [u8; 64],
}

/// `struct fsverity_read_metadata_arg`.
#[repr(C)]
struct VerityReadMetadataArg {
    metadata_type: u64,
    offset: u64,
    length: u64,
    buf_ptr: u64,
    reserved: u64,
}

/// `struct fsuuid`.
#[repr(C)]
struct FsUuid {
    len: u8,
    uuid: [u8; 16],
}

/// Enable fs-verity on the file `fd` (open for reading) with the hash
/// `hash_algorithm` (1: SHA-256, 2: SHA-512) and Merkle tree blocks of
/// `block_size` bytes, with no salt and no signature.
pub fn verity_enable(fd: BorrowedFd<'_>, hash_algorithm: u32, block_size: u32) -> io::Result<()> {
    let arg = VerityEnableArg {
        version: 1,
        hash_algorithm,
        block_size,
        salt_size: 0,
        salt_ptr: 0,
        sig_size: 0,
        reserved1: 0,
        sig_ptr: 0,
        reserved2: [0; 11],
    };
    // SAFETY: the request reads a `fsverity_enable_arg`, the layout of `arg`
    // (no salt or signature: their sizes and pointers are zero).
    unsafe { read_arg(fd, FS_IOC_ENABLE_VERITY, &arg) }.map(drop)
}

/// The algorithm (1: SHA-256, 2: SHA-512) and the digest of the file `fd`
/// that has fs-verity.
pub fn verity_measure(fd: BorrowedFd<'_>) -> io::Result<(u16, Vec<u8>)> {
    let mut d = VerityDigest {
        digest_algorithm: 0,
        // the size of the buffer: the kernel fails with EOVERFLOW when the
        // digest does not fit
        digest_size: 64,
        digest: [0; 64],
    };
    // SAFETY: the request fills a `fsverity_digest` of `digest_size` bytes
    // at most, the room the structure has.
    unsafe { fill_arg(fd, FS_IOC_MEASURE_VERITY, &mut d) }?;
    let digest = d
        .digest
        .get(..usize::from(d.digest_size))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid digest size"))?;
    Ok((d.digest_algorithm, digest.to_vec()))
}

/// Read the descriptor of the fs-verity of the file `fd` into `buf`: the
/// bytes that came.
pub fn verity_descriptor(fd: BorrowedFd<'_>, buf: &mut [u8]) -> io::Result<usize> {
    let arg = VerityReadMetadataArg {
        metadata_type: FS_VERITY_METADATA_TYPE_DESCRIPTOR,
        offset: 0,
        length: buf.len() as u64,
        buf_ptr: buf.as_mut_ptr() as u64,
        reserved: 0,
    };
    // SAFETY: the request reads a `fsverity_read_metadata_arg` and writes at
    // most `length` bytes at `buf_ptr`, which is `buf`.
    let n = unsafe { read_arg(fd, FS_IOC_READ_VERITY_METADATA, &arg) }?;
    Ok(n as usize)
}

/// The UUID of the file system of the directory `fd` (`None`: it has
/// none to tell, which the kernel answers with `ENOTTY`); the descriptor is
/// one that can be asked (not `O_PATH`).
pub fn fs_uuid(fd: BorrowedFd<'_>) -> io::Result<Option<[u8; 16]>> {
    let mut arg = FsUuid {
        len: 0,
        uuid: [0; 16],
    };
    // SAFETY: the request fills a `struct fsuuid`, the layout of `arg`.
    match unsafe { fill_arg(fd, FS_IOC_GETFSUUID, &mut arg) } {
        Err(e) if e.raw_os_error() == Some(libc::ENOTTY) => return Ok(None),
        r => r?,
    };
    Ok((arg.len == 16).then_some(arg.uuid))
}

/// The return value of the call (a count, for some requests) is returned.
///
/// `ioctl(fd, request, arg)` where the kernel reads the `repr(C)`
/// structure `arg`.
///
/// # Safety
///
/// `request` only reads a structure of the layout and size of `T` (and the
/// buffers its fields point to, which are live for the call).
pub(crate) unsafe fn read_arg<T>(
    fd: BorrowedFd<'_>,
    request: libc::c_ulong,
    arg: &T,
) -> io::Result<i32> {
    // SAFETY: `arg` is a valid reference for the call and the request only
    // reads it, by the contract; `fd` is open while borrowed.
    let rc = unsafe { libc::ioctl(fd.as_raw_fd(), request, arg as *const T) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(rc)
}

/// `ioctl(fd, request, arg)` where the kernel fills the `repr(C)`
/// structure `arg`.
///
/// # Safety
///
/// `request` writes at most the size of `T`, only values that are valid
/// for it (and into buffers its fields point to, which are live and sized
/// for the call).
pub(crate) unsafe fn fill_arg<T>(
    fd: BorrowedFd<'_>,
    request: libc::c_ulong,
    arg: &mut T,
) -> io::Result<i32> {
    // SAFETY: `arg` is a valid exclusive reference for the call and the
    // request writes within it, by the contract; `fd` is open while
    // borrowed.
    let rc = unsafe { libc::ioctl(fd.as_raw_fd(), request, arg as *mut T) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(rc)
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;

    #[test]
    fn a_request_the_descriptor_does_not_know_fails() {
        let f = std::fs::File::open("/dev/null").unwrap();
        assert!(super::verity_measure(f.as_fd()).is_err());
        assert!(super::verity_enable(f.as_fd(), 1, 4096).is_err());
        assert!(super::verity_descriptor(f.as_fd(), &mut [0; 4]).is_err());
    }

    #[test]
    fn the_structures_are_the_kernels() {
        use super::*;
        use std::mem::size_of;
        // (the size is in the request number)
        let size = |r: libc::c_ulong| (r >> 16) as usize & 0x3fff;
        assert_eq!(size(FS_IOC_ENABLE_VERITY), size_of::<VerityEnableArg>());
        assert_eq!(size(FS_IOC_MEASURE_VERITY), 4);
        assert_eq!(
            size(FS_IOC_READ_VERITY_METADATA),
            size_of::<VerityReadMetadataArg>()
        );
        assert_eq!(size(FS_IOC_GETFSUUID), 17);
        assert_eq!(size_of::<VerityDigest>(), 4 + 64);
    }

    #[test]
    fn the_uuid_of_a_directory_is_asked() {
        let d = std::fs::File::open("/").unwrap();
        // (a file system that tells none is not an error)
        assert!(super::fs_uuid(d.as_fd()).is_ok());
    }
}
