// SPDX-License-Identifier: Apache-2.0
//! Builds: the Containerfile parser, and the copies of COPY and ADD run by
//! the confined build worker (a mode of `velarx-build`).

use std::io::Read;
use std::os::unix::fs::symlink;
use std::path::Path;
use velarx_build::copy::{CopyJob, Item, Source};
use velarx_build::filecache::FileCache;
use velarx_build::worker::{JobSource, Runner};
use velarx_build::{Containerfile, Ignore};

fn job(source: Source, items: &[(&str, &str, bool)]) -> CopyJob {
    CopyJob {
        source,
        items: items
            .iter()
            .map(|(s, d, dir)| Item {
                src: s.to_string(),
                dst: d.to_string(),
                dest_dir: *dir,
                ..Default::default()
            })
            .collect(),
        chown: None,
        chmod: None,
        parents: Vec::new(),
        ignore: Vec::new(),
        exclude: Vec::new(),
        add: false,
        limits: Default::default(),
        mounted: false,
        digest: false,
        unchanged_since: None,
        cache: None,
        report: false,
        hidden: Vec::new(),
    }
}

fn worker() -> Runner {
    Runner {
        store: Vec::new(),
        files: None,
        exe: Some(env!("CARGO_BIN_EXE_velarx-build").into()),
        ..Runner::default()
    }
}

#[test]
fn test_parse_a_multistage_containerfile() {
    let text = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../tests/fixtures/build/Containerfile"),
    )
    .unwrap();
    let f = Containerfile::parse(&text).unwrap();
    assert_eq!(f.global_args.len(), 1);
    let names: Vec<_> = f.stages.iter().map(|s| s.name.clone()).collect();
    assert_eq!(names, [Some("builder".into()), Some("assets".into()), None]);
    assert_eq!(f.stages[2].base, "${BASE}");
    let kw: Vec<_> = f.stages[2]
        .instrs
        .iter()
        .map(|i| i.keyword.as_str())
        .collect();
    assert_eq!(kw[..4], ["LABEL", "ENV", "ENV", "WORKDIR"]);
    assert_eq!(f.stages[2].instrs.len(), 19);
    let ig = Ignore::parse(
        &std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../../tests/fixtures/build/.containerignore"),
        )
        .unwrap(),
    );
    assert!(ig.ignored("files/secret.txt"));
    assert!(ig.ignored("files/x.tmp"));
    assert!(!ig.ignored("files/keep.tmp"));
}

#[tokio::test]
async fn test_copies_through_the_worker() {
    let d = tempfile::tempdir().unwrap();
    let (ctx, out, outside) = (
        d.path().join("ctx"),
        d.path().join("out"),
        d.path().join("outside"),
    );
    for p in [&ctx, &out, &outside] {
        std::fs::create_dir(p).unwrap();
    }
    std::fs::write(ctx.join("f"), "content").unwrap();
    std::fs::write(outside.join("secret"), "SECRET").unwrap();
    symlink(&outside, ctx.join("link")).unwrap();
    symlink(&outside, ctx.join("out-link")).unwrap();

    worker()
        .run(
            job(Source::Context, &[("f", "/app/", true)]),
            &out,
            JobSource::Dir(ctx.clone()),
            &velarx_build::Cancel::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(out.join("app/f")).unwrap(),
        "content"
    );

    // A destination with a `..` is refused, nothing goes above `out`.
    let err = worker()
        .run(
            job(Source::Context, &[("f", "/app/../../escape", false)]),
            &out,
            JobSource::Dir(ctx.clone()),
            &velarx_build::Cancel::default(),
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("`..` in the destination"), "{err}");
    assert!(!d.path().join("escape").exists());

    // Nor a `..` or a `.` as the last name: a file would remove what it names.
    std::fs::create_dir(out.join("keep")).unwrap();
    std::fs::write(out.join("keep/inner"), "kept").unwrap();
    for dst in ["/..", "/app/..", "..", "/."] {
        let _ = worker()
            .run(
                job(Source::Context, &[("f", dst, false)]),
                &out,
                JobSource::Dir(ctx.clone()),
                &velarx_build::Cancel::default(),
            )
            .await;
        assert_eq!(
            std::fs::read_to_string(out.join("keep/inner")).unwrap(),
            "kept",
            "{dst}"
        );
        assert!(out.join("app/f").exists(), "{dst}");
        assert!(outside.join("secret").exists(), "{dst}");
    }

    // A link out of the context leads nowhere, `..` neither.
    let err = worker()
        .run(
            job(Source::Context, &[("link/secret", "/leak", false)]),
            &out,
            JobSource::Dir(ctx.clone()),
            &velarx_build::Cancel::default(),
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("no such file"), "{err}");
    assert!(!out.join("leak").exists());

    // A context archive with a link and a file below it.
    let mut b = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_gnu();
    h.set_entry_type(tar::EntryType::Symlink);
    h.set_size(0);
    b.append_link(&mut h, "l", &outside).unwrap();
    let mut h = tar::Header::new_gnu();
    h.set_entry_type(tar::EntryType::Regular);
    h.set_size(1);
    h.set_mode(0o644);
    b.append_data(&mut h, "l/planted", &b"x"[..]).unwrap();
    let archive = d.path().join("ctx.tar");
    std::fs::write(&archive, b.into_inner().unwrap()).unwrap();
    let unpacked = d.path().join("unpacked");
    std::fs::create_dir(&unpacked).unwrap();
    worker()
        .run(
            job(Source::Unpack, &[]),
            &unpacked,
            JobSource::Stream(std::fs::File::open(&archive).unwrap().into()),
            &velarx_build::Cancel::default(),
        )
        .await
        .unwrap();
    assert!(!outside.join("planted").exists());
    assert!(unpacked.join("l").is_dir());
}

#[tokio::test]
async fn test_fifos_and_xattrs_are_copied() {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    let d = tempfile::tempdir().unwrap();
    let (ctx, out) = (d.path().join("ctx"), d.path().join("out"));
    std::fs::create_dir(&ctx).unwrap();
    std::fs::create_dir(&out).unwrap();
    std::fs::write(ctx.join("f"), "x").unwrap();
    std::fs::create_dir(ctx.join("dir")).unwrap();
    rustix::fs::mknodat(
        rustix::fs::CWD,
        ctx.join("pipe"),
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o640),
        0,
    )
    .unwrap();
    // Not every file system of the tests has user xattrs.
    std::fs::create_dir(ctx.join("dir/sub")).unwrap();
    let xattrs = xattr::set(ctx.join("f"), "user.test", b"value").is_ok()
        && xattr::set(ctx.join("dir"), "user.dir", b"d").is_ok()
        && xattr::set(ctx.join("dir/sub"), "user.dir", b"s").is_ok();

    worker()
        .run(
            job(
                Source::Context,
                &[
                    ("f", "/app/", true),
                    ("pipe", "/app/", true),
                    ("dir", "/app/dir", false),
                ],
            ),
            &out,
            JobSource::Dir(ctx.clone()),
            &velarx_build::Cancel::default(),
        )
        .await
        .unwrap();
    let m = std::fs::symlink_metadata(out.join("app/pipe")).unwrap();
    assert!(m.file_type().is_fifo());
    assert_eq!(m.permissions().mode() & 0o7777, 0o640);
    if xattrs {
        assert_eq!(
            xattr::get(out.join("app/f"), "user.test")
                .unwrap()
                .as_deref(),
            Some(&b"value"[..])
        );
        // (the directory a directory is copied to is not the source
        // directory: its xattrs are not copied, its content's are, as
        // buildah's)
        assert_eq!(xattr::get(out.join("app/dir"), "user.dir").unwrap(), None);
        assert_eq!(
            xattr::get(out.join("app/dir/sub"), "user.dir")
                .unwrap()
                .as_deref(),
            Some(&b"s"[..])
        );
    }

    // From a tar (a context sent as one): a fifo, the xattrs of the PAX
    // records, not the ones a copy does not keep, and no device.
    let mut b = tar::Builder::new(Vec::new());
    b.append_pax_extensions([
        ("SCHILY.xattr.user.k", &b"v"[..]),
        ("SCHILY.xattr.trusted.no", &b"x"[..]),
    ])
    .unwrap();
    let mut h = tar::Header::new_gnu();
    h.set_entry_type(tar::EntryType::Regular);
    h.set_size(1);
    h.set_mode(0o644);
    b.append_data(&mut h, "t/file", &b"y"[..]).unwrap();
    let mut h = tar::Header::new_gnu();
    h.set_entry_type(tar::EntryType::Fifo);
    h.set_size(0);
    h.set_mode(0o600);
    b.append_data(&mut h, "t/fifo", std::io::empty()).unwrap();
    let mut h = tar::Header::new_gnu();
    h.set_entry_type(tar::EntryType::Char);
    h.set_size(0);
    h.set_mode(0o666);
    h.set_device_major(1).unwrap();
    h.set_device_minor(3).unwrap();
    b.append_data(&mut h, "t/null", std::io::empty()).unwrap();
    let archive = d.path().join("from.tar");
    std::fs::write(&archive, b.into_inner().unwrap()).unwrap();
    let out2 = d.path().join("out2");
    std::fs::create_dir(&out2).unwrap();
    worker()
        .run(
            job(Source::Unpack, &[]),
            &out2,
            JobSource::Stream(std::fs::File::open(&archive).unwrap().into()),
            &velarx_build::Cancel::default(),
        )
        .await
        .unwrap();
    assert!(std::fs::symlink_metadata(out2.join("t/fifo"))
        .unwrap()
        .file_type()
        .is_fifo());
    assert!(!out2.join("t/null").exists());
    if xattrs {
        assert_eq!(
            xattr::get(out2.join("t/file"), "user.k")
                .unwrap()
                .as_deref(),
            Some(&b"v"[..])
        );
    }
}

#[tokio::test]
async fn test_the_worker_stops_bombs_and_hangs() {
    let d = tempfile::tempdir().unwrap();
    let (ctx, out) = (d.path().join("ctx"), d.path().join("out"));
    std::fs::create_dir(&ctx).unwrap();
    std::fs::create_dir(&out).unwrap();
    // 64 MiB of zeros in a few KiB of gzip.
    let mut b = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_gnu();
    h.set_entry_type(tar::EntryType::Regular);
    h.set_size(64 << 20);
    h.set_mode(0o644);
    b.append_data(&mut h, "zeros", std::io::repeat(0).take(64 << 20))
        .unwrap();
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    std::io::Write::write_all(&mut gz, &b.into_inner().unwrap()).unwrap();
    std::fs::write(ctx.join("bomb.tar.gz"), gz.finish().unwrap()).unwrap();
    let mut j = job(Source::Context, &[("bomb.tar.gz", "/x", false)]);
    j.add = true;
    j.limits.max_bytes = 1 << 20;
    let err = worker()
        .run(
            j,
            &out,
            JobSource::Dir(ctx.clone()),
            &velarx_build::Cancel::default(),
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("bytes to write"), "{err}");

    // A stream that never ends: the worker is killed.
    let (reader, writer) = std::io::pipe().unwrap();
    let runner = Runner {
        store: Vec::new(),
        files: None,
        exe: Some(env!("CARGO_BIN_EXE_velarx-build").into()),
        timeout: std::time::Duration::from_secs(1),
    };
    let err = runner
        .run(
            job(Source::Unpack, &[]),
            &out,
            JobSource::Stream(reader.into()),
            &velarx_build::Cancel::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut, "{err}");
    drop(writer);
}

/// The confined worker is given the table of the files of a context and
/// leaves the new one, and says where it put the large files.
#[tokio::test]
async fn test_the_build_worker_keeps_and_reports_files() {
    let d = tempfile::tempdir().unwrap();
    let (ctx, out, tables) = (
        d.path().join("ctx"),
        d.path().join("out"),
        d.path().join("t"),
    );
    std::fs::create_dir(&ctx).unwrap();
    std::fs::create_dir(&out).unwrap();
    std::fs::write(ctx.join("big"), vec![7u8; 1 << 20]).unwrap();
    let runner = Runner {
        files: Some(FileCache {
            dir: tables.clone(),
        }),
        ..worker()
    };
    let cancel = velarx_build::Cancel::default();
    let items = job(Source::Context, &[("big", "/big", false)]);
    let source = || JobSource::Dir(ctx.clone());
    let plain = worker()
        .digest(items.clone(), &out, source(), &cancel)
        .await
        .unwrap();
    for _ in 0..2 {
        let digest = runner
            .digest(items.clone(), &out, source(), &cancel)
            .await
            .unwrap();
        assert_eq!(digest, plain);
    }
    let copy = CopyJob {
        report: true,
        ..items
    };
    runner.run(copy, &out, source(), &cancel).await.unwrap();
    assert_eq!(std::fs::read(out.join("big")).unwrap().len(), 1 << 20);
}

#[test]
fn test_the_build_worker_is_confined() {
    use std::os::fd::AsRawFd;
    let d = tempfile::tempdir().unwrap();
    let dest = std::fs::File::open(d.path()).unwrap();
    let src = std::fs::File::open(d.path()).unwrap();
    let (dr, sr) = (dest.as_raw_fd(), src.as_raw_fd());
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_velarx-build"));
    cmd.args(["build-worker", "--self-test"])
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped());
    velarx_sys::exec::place_fds(&mut cmd, vec![(dr, 3), (sr, 4)]);
    let mut child = cmd.spawn().unwrap();
    let mut out = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    child.wait().unwrap();
    let report = out
        .strip_prefix("self-test ")
        .unwrap_or_else(|| panic!("{out}"));
    let results: Vec<(String, bool)> = serde_json::from_str(report).unwrap();
    let failed: Vec<_> = results.iter().filter(|(_, ok)| !ok).collect();
    assert!(failed.is_empty(), "{failed:?}");
    assert!(results.len() >= 10);
}

#[test]
fn test_the_git_helper_is_confined() {
    use std::io::Write;
    use std::os::fd::AsRawFd;
    let d = tempfile::tempdir().unwrap();
    let dest = std::fs::File::open(d.path()).unwrap();
    let raw = dest.as_raw_fd();
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_velarx-build"));
    cmd.arg("git-clone")
        .env_clear()
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped());
    velarx_sys::exec::place_fds(&mut cmd, vec![(raw, 3)]);
    let mut child = cmd.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(
            br#"{"source":{"url":"https://h/r.git","reference":"HEAD","subdir":""},"max_bytes":1048576,"max_entries":1000,"ssh_auth_sock":null,"known_hosts":null,"self_test":true}"#,
        )
        .unwrap();
    let out = child.wait_with_output().unwrap();
    let out = String::from_utf8_lossy(&out.stdout);
    let report = out
        .strip_prefix("self-test ")
        .unwrap_or_else(|| panic!("{out}"));
    let results: Vec<(String, bool)> = serde_json::from_str(report).unwrap();
    let failed: Vec<_> = results.iter().filter(|(_, ok)| !ok).collect();
    assert!(failed.is_empty(), "{failed:?}");
    assert!(results.len() >= 10);
}

/// `tar` compressed by the system program `program` (none: not installed).
fn compressed_tar(program: &str, tar: &[u8]) -> Option<Vec<u8>> {
    use std::io::Write;
    let mut child = std::process::Command::new(program)
        .arg("-c")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .ok()?;
    let mut stdin = child.stdin.take().unwrap();
    let data = tar.to_vec();
    let feed = std::thread::spawn(move || stdin.write_all(&data));
    let out = child.wait_with_output().ok()?;
    feed.join().unwrap().ok()?;
    out.status.success().then_some(out.stdout)
}

fn small_tar() -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_gnu();
    h.set_entry_type(tar::EntryType::Regular);
    h.set_size(5);
    h.set_mode(0o644);
    b.append_data(&mut h, "dir/hello", &b"hello"[..]).unwrap();
    b.into_inner().unwrap()
}

/// ADD extracts the xz and bzip2 archives, which the worker leaves to the
/// system programs, from the context and as the stream of a context.
#[tokio::test]
async fn test_add_extracts_xz_and_bzip2_archives() {
    for (program, ext) in [("xz", "xz"), ("bzip2", "bz2")] {
        let Some(archive) = compressed_tar(program, &small_tar()) else {
            eprintln!("{program} is not installed: skipped");
            continue;
        };
        let d = tempfile::tempdir().unwrap();
        let (ctx, out, out2) = (
            d.path().join("ctx"),
            d.path().join("out"),
            d.path().join("out2"),
        );
        for p in [&ctx, &out, &out2] {
            std::fs::create_dir(p).unwrap();
        }
        let name = format!("a.tar.{ext}");
        std::fs::write(ctx.join(&name), &archive).unwrap();
        let mut j = job(Source::Context, &[(&name, "/x", false)]);
        j.add = true;
        worker()
            .run(
                j,
                &out,
                JobSource::Dir(ctx.clone()),
                &velarx_build::Cancel::default(),
            )
            .await
            .unwrap_or_else(|e| panic!("{program}: {e}"));
        assert_eq!(
            std::fs::read_to_string(out.join("x/dir/hello")).unwrap(),
            "hello",
            "{program}"
        );
        // a context that arrives compressed
        let stream = std::fs::File::open(ctx.join(&name)).unwrap();
        worker()
            .run(
                job(Source::Unpack, &[]),
                &out2,
                JobSource::Stream(stream.into()),
                &velarx_build::Cancel::default(),
            )
            .await
            .unwrap_or_else(|e| panic!("{program}: {e}"));
        assert_eq!(
            std::fs::read_to_string(out2.join("dir/hello")).unwrap(),
            "hello",
            "{program}"
        );
    }
}

/// The limits of the worker apply to what the program makes, and a corrupt
/// archive is the program's failure, not a hang or a silent success.
#[tokio::test]
async fn test_add_of_xz_and_bzip2_bombs_and_corrupt_archives() {
    for (program, ext) in [("xz", "xz"), ("bzip2", "bz2")] {
        let mut b = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Regular);
        h.set_size(32 << 20);
        h.set_mode(0o644);
        b.append_data(&mut h, "zeros", std::io::repeat(0).take(32 << 20))
            .unwrap();
        let Some(bomb) = compressed_tar(program, &b.into_inner().unwrap()) else {
            eprintln!("{program} is not installed: skipped");
            continue;
        };
        let d = tempfile::tempdir().unwrap();
        let (ctx, out) = (d.path().join("ctx"), d.path().join("out"));
        std::fs::create_dir(&ctx).unwrap();
        std::fs::create_dir(&out).unwrap();
        let name = format!("bomb.tar.{ext}");
        std::fs::write(ctx.join(&name), &bomb).unwrap();
        let mut j = job(Source::Context, &[(&name, "/x", false)]);
        j.add = true;
        j.limits.max_bytes = 1 << 20;
        let err = worker()
            .run(
                j,
                &out,
                JobSource::Dir(ctx.clone()),
                &velarx_build::Cancel::default(),
            )
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("bytes to write"),
            "{program}: {err}"
        );

        // (cut past its first entry: a file whose first entry cannot be
        // read is no archive, and is copied as it is)
        let mut x = 1u32;
        let noise: Vec<u8> = (0..2 << 20)
            .map(|_| {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                (x >> 16) as u8
            })
            .collect();
        let mut b = tar::Builder::new(Vec::new());
        for (name, data) in [("first", &noise[..5]), ("noise", &noise)] {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            b.append_data(&mut h, name, data).unwrap();
        }
        let mut bad = compressed_tar(program, &b.into_inner().unwrap()).unwrap();
        let n = bad.len();
        bad.truncate(n - n / 8);
        let name = format!("bad.tar.{ext}");
        std::fs::write(ctx.join(&name), &bad).unwrap();
        let mut j = job(Source::Context, &[(&name, "/y", false)]);
        j.add = true;
        j.limits.max_bytes = 16 << 20;
        let err = worker()
            .run(
                j,
                &out,
                JobSource::Dir(ctx.clone()),
                &velarx_build::Cancel::default(),
            )
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains(&format!("{program} -dc")),
            "{program}: {err}"
        );
    }
}

/// What is wrong past the end of the tar of a compressed archive is seen
/// (the decompressor reads to its end), and zeros after it are no fault.
#[tokio::test]
async fn test_add_of_an_archive_corrupt_after_its_tar_ends_fails() {
    // (more than a block of any of them before what is corrupted)
    let mut x = 1u32;
    let noise: Vec<u8> = (0..2 << 20)
        .map(|_| {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            (x >> 16) as u8
        })
        .collect();
    let mut tar = small_tar();
    tar.extend(&noise);
    // (the check of each stream, from its end: the CRC of gzip, the magic of
    // the footer of xz, the stream CRC of bzip2, the checksum of zstd)
    for (program, from_end) in [("gzip", 5), ("xz", 1), ("bzip2", 3), ("zstd", 1)] {
        let Some(good) = compressed_tar(program, &tar) else {
            eprintln!("{program} is not installed: skipped");
            continue;
        };
        let mut padded = good.clone();
        padded.resize(good.len() + 4096, 0);
        let mut bad = good.clone();
        bad[good.len() - from_end] ^= 1;
        for (name, data, ok) in [("padded", &padded, true), ("bad", &bad, false)] {
            let d = tempfile::tempdir().unwrap();
            let (ctx, out, out2) = (
                d.path().join("ctx"),
                d.path().join("out"),
                d.path().join("out2"),
            );
            for p in [&ctx, &out, &out2] {
                std::fs::create_dir(p).unwrap();
            }
            std::fs::write(ctx.join(name), data).unwrap();
            let mut j = job(Source::Context, &[(name, "/x", false)]);
            j.add = true;
            let added = worker()
                .run(
                    j,
                    &out,
                    JobSource::Dir(ctx.clone()),
                    &velarx_build::Cancel::default(),
                )
                .await;
            assert_eq!(added.is_ok(), ok, "{program} {name}: {added:?}");
            // and a context that arrives so
            let stream = std::fs::File::open(ctx.join(name)).unwrap();
            let unpacked = worker()
                .run(
                    job(Source::Unpack, &[]),
                    &out2,
                    JobSource::Stream(stream.into()),
                    &velarx_build::Cancel::default(),
                )
                .await;
            assert_eq!(unpacked.is_ok(), ok, "{program} {name}: {unpacked:?}");
        }
    }
}
