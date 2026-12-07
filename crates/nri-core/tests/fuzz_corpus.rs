// SPDX-License-Identifier: Apache-2.0
//! The fuzz targets of this crate (`fuzz/`) in `cargo test`: every file of
//! their corpora is replayed, then mutations of the seeds are run, so that
//! a parser that panics on an input fails here without a fuzzer.

use std::path::{Path, PathBuf};
use velarx_base::testing::fuzz;
use velarx_nri_core::fuzzing::{run, TARGETS};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus")
}

#[test]
fn every_target_has_seeds() {
    fuzz::every_target_has_seeds(&root(), TARGETS, run);
}

#[test]
fn the_corpora_replay() {
    fuzz::the_corpora_replay(&root(), TARGETS, run);
}

/// A failure happens again: the generator is seeded.
#[test]
fn mutations_of_the_seeds() {
    fuzz::mutations_of_the_seeds(
        &root(),
        TARGETS,
        run,
        &fuzz::Mutations {
            seed: 0x7e_0000,
            interesting: &[0, 1, 2, 3],
            splice_seeds: false,
            slow: &[],
        },
    );
}
