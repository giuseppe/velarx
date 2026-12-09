// SPDX-License-Identifier: Apache-2.0
//! The documents, the pipes and the sealed files of a call.

use super::*;

/// A small document is in the reply, a large one in a pipe the engine
/// fills: the bytes are those of the array, whole.
#[tokio::test]
async fn a_document_is_inline_when_small_and_a_pipe_when_large() {
    let small: Vec<Value> = (0..3).map(|i| serde_json::json!({"Id": i})).collect();
    let (doc, fds) = document_of_bytes(serde_json::to_vec(&small).unwrap()).unwrap();
    assert_eq!(doc.inline, Some(Value::Array(small)));
    assert!(fds.is_empty() && doc.fd.is_none());

    let large: Vec<Value> = (0..4000)
        .map(|i| serde_json::json!({"Id": format!("{i:064}"), "Names": ["x"]}))
        .collect();
    let want = serde_json::to_vec(&large).unwrap();
    assert!(want.len() > INLINE_MAX);
    let (doc, fds) = document_of_bytes(want.clone()).unwrap();
    assert!(doc.inline.is_none());
    assert_eq!(doc.fd, Some(0));
    let read = fds.into_iter().next().unwrap();
    let got = tokio::task::spawn_blocking(move || {
        let mut out = Vec::new();
        std::fs::File::from(read).read_to_end(&mut out).unwrap();
        out
    })
    .await
    .unwrap();
    assert_eq!(got, want, "the pipe holds the array and ends");
}

/// The document of a pipe a call carries is what it holds to its end,
/// never more than the most.
#[tokio::test]
async fn the_content_of_a_pipe_is_all_of_it_and_bounded() {
    use std::io::Write;
    let pipe = |data: &[u8]| {
        let (read, write) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
        std::fs::File::from(write).write_all(data).unwrap();
        read
    };
    assert_eq!(read_pipe(pipe(b"{}"), 8, "x").await.unwrap(), b"{}");
    assert_eq!(read_pipe(pipe(b""), 8, "x").await.unwrap(), b"");
    let e = read_pipe(pipe(b"{}{}{}{}{}"), 8, "x").await.unwrap_err();
    assert!(matches!(e, EngineError::InvalidArgument { .. }), "{e:?}");
    // (a writer that never closes: the call does not wait past the time)
    let (read, _write) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
    let short = std::time::Duration::from_millis(100);
    let e = read_pipe_within(read, 8, "x", short).await.unwrap_err();
    assert!(format!("{e:?}").contains("in time"), "{e:?}");
}

/// The memory file of a secret is read whole; one too large is refused
/// before anything is read; one that can still change, or a pipe, is
/// refused; and no error carries the data.
#[test]
fn secret_data_is_bounded_and_never_in_an_error() {
    use std::io::Write;
    use velarx_wire::wire::SECRET_MAX_SIZE;
    let sealed = |data: &[u8]| vec![velarx_base::sealed::sealed_memory(data).unwrap()];
    let ok = secret_data(sealed(b"hunter"), 0).unwrap();
    assert_eq!(&ok[..], b"hunter");
    match secret_data(sealed(&vec![0u8; SECRET_MAX_SIZE + 1]), 0) {
        Err(EngineError::TooLarge { message, .. }) => {
            assert!(message.contains("larger than"), "{message}");
        }
        other => panic!("{other:?}"),
    }
    // a memory file that is not sealed, and a pipe
    let open = rustix::fs::memfd_create("open", rustix::fs::MemfdFlags::CLOEXEC).unwrap();
    std::fs::File::from(open.try_clone().unwrap())
        .write_all(b"hunter2")
        .unwrap();
    let (read, write) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
    std::fs::File::from(write).write_all(b"hunter2").unwrap();
    for fd in [open, read] {
        let e = format!("{:?}", secret_data(vec![fd], 0).unwrap_err());
        assert!(!e.contains("hunter"), "{e}");
        assert!(matches!(
            secret_data(vec![], 0),
            Err(EngineError::InvalidArgument { .. })
        ));
    }
}

/// The credentials of a call are a sealed memory file: a pipe, or a memory
/// file that can still change, is refused as `InvalidArgument`.
#[test]
fn credentials_that_are_not_a_sealed_memory_file_are_refused() {
    use std::io::Write;
    let json = b"{\"creds\":{\"username\":\"u\",\"password\":\"p\"}}";
    let access = registry_access_of(
        vec![velarx_base::sealed::sealed_memory(json).unwrap()],
        Some(0),
    )
    .unwrap();
    assert_eq!(access.creds.unwrap().username, "u");
    assert!(registry_access_of(Vec::new(), None).unwrap().is_empty());
    let open = rustix::fs::memfd_create("open", rustix::fs::MemfdFlags::CLOEXEC).unwrap();
    std::fs::File::from(open.try_clone().unwrap())
        .write_all(json)
        .unwrap();
    let (read, write) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
    std::fs::File::from(write).write_all(json).unwrap();
    for fd in [open, read] {
        let e = registry_access_of(vec![fd], Some(0)).unwrap_err();
        assert!(matches!(e, EngineError::InvalidArgument { .. }), "{e:?}");
        assert!(!format!("{e:?}").contains("\"p\""), "{e:?}");
    }
    // a descriptor nobody names is refused too
    let two = vec![
        velarx_base::sealed::sealed_memory(json).unwrap(),
        velarx_base::sealed::sealed_memory(json).unwrap(),
    ];
    assert!(registry_access_of(two, Some(0)).is_err());
}

/// A client that stops reading does not pin a document: it is dropped
/// after the time given, and the reader sees the pipe end early.
#[tokio::test]
async fn a_document_nobody_reads_is_dropped() {
    use std::io::Read;
    let (read, write) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
    // (more than a pipe holds: the writer must wait for the reader)
    let bytes = vec![b'x'; 4 << 20];
    let sent = bytes.len();
    fill_pipe_within(write, bytes, std::time::Duration::from_millis(300)).unwrap();
    // the reader comes once the writer gave up: its end of the pipe is
    // closed (a hang-up, which poll reports with no event asked for)
    let got = tokio::task::spawn_blocking(move || {
        let mut fds = [rustix::event::PollFd::new(
            &read,
            rustix::event::PollFlags::empty(),
        )];
        let limit = rustix::time::Timespec {
            tv_sec: 30,
            tv_nsec: 0,
        };
        assert_eq!(
            rustix::event::poll(&mut fds, Some(&limit)),
            Ok(1),
            "the writer gave up"
        );
        assert!(fds[0].revents().contains(rustix::event::PollFlags::HUP));
        let mut out = Vec::new();
        std::fs::File::from(read).read_to_end(&mut out).unwrap();
        out.len()
    })
    .await
    .unwrap();
    assert!(
        got < sent,
        "{got} of {sent} bytes: the document was dropped"
    );
}

/// A reader that is slow but reads gets the whole document, even when
/// it takes longer than the time a reader may stop for.
#[tokio::test]
async fn a_slow_reader_gets_the_whole_document() {
    use std::io::Read;
    let (read, write) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
    let bytes = vec![b'x'; 1 << 20];
    let sent = bytes.len();
    let stall = std::time::Duration::from_millis(300);
    fill_pipe_within(write, bytes, stall).unwrap();
    let started = std::time::Instant::now();
    let got = tokio::task::spawn_blocking(move || {
        let mut file = std::fs::File::from(read);
        let mut buf = vec![0u8; 64 << 10];
        let mut got = 0;
        loop {
            match file.read(&mut buf).unwrap() {
                0 => return got,
                n => got += n,
            }
            // (a slow reader)
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    })
    .await
    .unwrap();
    assert_eq!(got, sent);
    assert!(started.elapsed() > stall * 2, "{:?}", started.elapsed());
}
