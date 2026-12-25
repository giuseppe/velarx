// SPDX-License-Identifier: Apache-2.0
fn main() {
    let startup = velarx_sys::fd::Startup::take().expect("main is the first to take it");
    // (a monitor waits for its container for as long as it runs: one heap)
    velarx_sys::system::malloc_arenas(1);
    let mut args = std::env::args_os().skip(1);
    // (the pause process of the rootless namespaces: `--pause RUN`)
    if args
        .next()
        .is_some_and(|a| a == velarx_runtime::userns::pair::PAUSE_ARG)
    {
        velarx_runtime::userns::pair::pause_main(&startup);
    }
    let mut args = std::env::args_os().skip(1);
    if let (Some(a), None) = (args.next(), args.next()) {
        if a == "--version" || a == "-V" {
            println!(
                "velarx-monitor {} ({})",
                env!("CARGO_PKG_VERSION"),
                env!("VELARX_GIT_COMMIT")
            );
            return;
        }
    }
    let providers = [velarx_runtime::monitor::fsserve::FsProvider {
        name: velarx_composefs::serve::NAME,
        prepare: velarx_composefs::serve::prepare,
    }];
    std::process::exit(velarx_runtime::monitor::main(&startup, &providers));
}
