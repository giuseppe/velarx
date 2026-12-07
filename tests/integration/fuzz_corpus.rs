// SPDX-License-Identifier: Apache-2.0
//! The fuzz targets of `fuzz/` in `cargo test`: every file of their
//! corpora (the seeds, and what cargo-fuzz found and was kept) is replayed,
//! then mutations of the seeds are run, so that a parser that panics on an
//! input fails here without a fuzzer.

#![cfg(feature = "fuzzing")]

use std::path::{Path, PathBuf};
use velarx::fuzzing::{run, TARGETS};
use velarx_base::testing::fuzz;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/corpus")
}

#[test]
fn every_target_has_seeds() {
    fuzz::every_target_has_seeds(&root(), &TARGETS, run);
}

#[test]
fn the_corpora_replay() {
    fuzz::the_corpora_replay(&root(), &TARGETS, run);
}

/// A failure happens again: the generator is seeded.
#[test]
fn mutations_of_the_seeds() {
    fuzz::mutations_of_the_seeds(
        &root(),
        &TARGETS,
        run,
        &fuzz::Mutations {
            seed: 0x73_0000,
            interesting: &[0u8, b'"', b'\n', b'/', b'.', 0xff, b'-', b'9', b':'],
            splice_seeds: true,
            // the archive target writes a file a run
            slow: &["archive"],
        },
    );
}
