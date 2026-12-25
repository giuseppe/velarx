// SPDX-License-Identifier: Apache-2.0
//! The small helpers of the async code of the builds.

/// A stream of bytes (an upload, an export).
pub type ByteStream =
    std::pin::Pin<Box<dyn futures::Stream<Item = std::io::Result<bytes::Bytes>> + Send>>;

/// A new id: 64 hex digits of the kernel's random pool.
pub fn new_id() -> String {
    let mut bits = [0u8; 32];
    let mut filled = 0;
    // (the kernel's pool gives up to 256 bytes at once once it is ready;
    // only a wait for it at boot can be interrupted)
    while filled < bits.len() {
        match rustix::rand::getrandom(&mut bits[filled..], rustix::rand::GetRandomFlags::empty()) {
            Ok(n) => filled += n,
            Err(rustix::io::Errno::INTR) => {}
            Err(e) => panic!("getrandom: {e}"),
        }
    }
    hex::encode(bits)
}

/// Run the file work of an async function in one turn of the blocking
/// pool, so that the async threads never wait for a disk.
pub async fn off_thread<R: Send + 'static>(
    work: impl FnOnce() -> std::io::Result<R> + Send + 'static,
) -> std::io::Result<R> {
    // (the answer comes back in a slot: the pool runs one type of task for
    // every caller, where each type of answer would be a task type of its
    // own)
    let slot = std::sync::Arc::new(std::sync::Mutex::new(None));
    let answer = slot.clone();
    let work: Box<dyn FnOnce() + Send> = Box::new(move || {
        let done = work();
        if let Ok(mut a) = answer.lock() {
            *a = Some(done);
        }
    });
    tokio::task::spawn_blocking(work)
        .await
        .map_err(std::io::Error::other)?;
    let done = slot.lock().ok().and_then(|mut a| a.take());
    done.unwrap_or_else(|| Err(std::io::Error::other("the blocking work gave no answer")))
}

/// Run `work`, which blocks, from an async thread that cannot await it.
pub fn blocking<R>(work: impl FnOnce() -> R) -> R {
    match tokio::runtime::Handle::try_current() {
        Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(work)
        }
        _ => work(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_id_is_64_hex_digits_and_new_each_time() {
        let (a, b) = (new_id(), new_id());
        assert_eq!(a.len(), 64);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }
}
