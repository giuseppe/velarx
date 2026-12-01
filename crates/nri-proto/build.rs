// SPDX-License-Identifier: Apache-2.0
//! The messages of the vendored NRI proto (needs `protoc`), as prost
//! structs.  No service code is generated: the services are ttrpc's.

fn main() {
    let src = "proto/nri/pkg/api/v1alpha1/api.proto";
    println!("cargo:rerun-if-changed={src}");
    prost_build::Config::new()
        .compile_protos(&[src], &["proto"])
        .expect("compiling the NRI proto needs protoc (protobuf-compiler)");
}
