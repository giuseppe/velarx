// SPDX-License-Identifier: Apache-2.0
//! The gRPC code of BuildKit's API, from the vendored protos (needs
//! `protoc`): the control API and the gateway the builder serves, the
//! services of the session it calls (the files, the secrets, the ssh
//! agents, the credentials), and their servers, which the tests serve.

fn main() {
    let root = std::path::Path::new("proto");
    let moby = root.join("github.com/moby/buildkit");
    let protos = [
        moby.join("api/services/control/control.proto"),
        moby.join("frontend/gateway/pb/gateway.proto"),
        moby.join("session/filesync/filesync.proto"),
        moby.join("session/secrets/secrets.proto"),
        moby.join("session/sshforward/ssh.proto"),
        moby.join("session/auth/auth.proto"),
    ];
    println!("cargo:rerun-if-changed=proto");
    tonic_prost_build::configure()
        .build_client(true)
        .build_server(true)
        .compile_protos(&protos, &[root.to_path_buf()])
        .expect("compiling the protos of BuildKit needs protoc (protobuf-compiler)");
}
