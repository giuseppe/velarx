// SPDX-License-Identifier: Apache-2.0
//! The fuzz targets of `fuzz/` here without a fuzzer: every file of their
//! corpora, whole and cut at each of a few lengths, goes through the
//! target, which must not panic.

use std::path::{Path, PathBuf};
use velarx_base::testing::fuzz;
use velarx_cri::fuzzing::{run, TARGETS};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/corpus")
}

#[test]
fn every_target_has_seeds() {
    fuzz::every_target_has_seeds(&root(), &TARGETS, run);
}

#[test]
fn the_corpora_replay_whole_and_cut() {
    fuzz::the_corpora_replay_whole_and_cut(&root(), &TARGETS, run);
}
