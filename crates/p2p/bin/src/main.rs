// SPDX-License-Identifier: Apache-2.0
//! The P2P service: libp2p, the DHT, and the overlay network, in one process
//! per server, apart from the daemon and the containers.  Its command line
//! is `velarx_p2p::cli` (shared with the man pages, `make man`).

use clap::Parser;
use velarx_base::sdnotify::Notifier;
use velarx_config::Config;
use velarx_p2p::cli::{Args, CaCommand, Command};
use velarx_p2p::settings::Settings;
use velarx_p2p::{control, overlay_helper, overlay_service, sandbox, service, Role};
use velarx_wire::logging;

mod signer;

/// The settings of the service: those of its source in the configuration
/// file, whose directory the relative paths in them are relative to.
fn load_settings(config: &Config, args: &Args) -> anyhow::Result<Settings> {
    let dir = args.config.parent().unwrap_or(std::path::Path::new(""));
    let mut settings = Settings::load(config, &args.source, dir)?;
    let overlay = matches!(args.command, Some(Command::Overlay));
    if !args.listen.is_empty() {
        settings
            .listen_on(args.listen.clone(), overlay)
            .map_err(|e| anyhow::anyhow!("--listen: {e}"))?;
    }
    if !args.add_peer.is_empty() {
        settings
            .add_peers(args.add_peer.clone(), overlay)
            .map_err(|e| anyhow::anyhow!("--add-peer: {e}"))?;
    }
    if let Some(path) = &args.swarm_key_file {
        // (the node would take the key of the environment first)
        if std::env::var_os("VELARX_P2P_SWARM_KEY").is_some() {
            anyhow::bail!("--swarm-key-file and VELARX_P2P_SWARM_KEY both give a swarm key");
        }
        settings
            .swarm_key_file(path)
            .map_err(|e| anyhow::anyhow!("--swarm-key-file: {e}"))?;
    }
    Ok(settings)
}

/// Ask the running service on its control socket and print the answer.
fn ask(config: &Config, settings: &Settings, command: Command) -> anyhow::Result<()> {
    let request = match &command {
        Command::Status => "status".to_string(),
        Command::Peers => "peers".to_string(),
        Command::Stats => "stats".to_string(),
        Command::Images => "images".to_string(),
        Command::Advertised => "advertised".to_string(),
        Command::Serving => "serving".to_string(),
        Command::Knowledge { layer } => format!("knowledge {}", layer.as_deref().unwrap_or("")),
        Command::Explain { target, .. } => format!("explain {}", target.as_deref().unwrap_or("")),
        Command::GenerateKey { .. }
        | Command::Ca { .. }
        | Command::Serve { .. }
        | Command::Overlay => {
            unreachable!("handled before")
        }
    };
    let json = control::request(&settings.control_socket(config), request.trim_end())?;
    match command {
        Command::Explain { json: false, .. } => {
            let decisions: Vec<control::Decision> = serde_json::from_str(&json).map_err(|_| {
                anyhow::anyhow!(
                    "the service does not answer as this program asks: restart velarx-p2p"
                )
            })?;
            println!("{}", control::render_decisions(&decisions));
        }
        _ => println!("{json}"),
    }
    Ok(())
}

/// `ca`: the operator's tool of the authority, on files.
fn run_ca(command: &CaCommand, args: &Args) -> anyhow::Result<()> {
    use velarx_p2p::ca;
    match command {
        CaCommand::Init { dir, days } => {
            ca::init(dir, *days)?;
            println!("Made the authority in {}", dir.display());
        }
        CaCommand::Request {
            identity,
            pkcs10,
            output,
        } => {
            let file = match identity {
                Some(file) => file.clone(),
                None => {
                    let config = Config::load_or_default(&args.config)?;
                    load_settings(&config, args)?.identity_file(&config)
                }
            };
            let key = velarx_p2p::identity::load_or_create(&file)
                .map_err(|e| anyhow::anyhow!("the identity of the node: {e}"))?;
            let request = if *pkcs10 {
                ca::request_pkcs10(&key)?
            } else {
                ca::request(&key)
            };
            match output {
                Some(file) => std::fs::write(file, &request)
                    .map_err(|e| anyhow::anyhow!("{}: {e}", file.display()))?,
                None => print!("{request}"),
            }
        }
        CaCommand::Sign {
            ca: dir,
            request,
            name,
            zone,
            role,
            days,
            output,
        } => {
            let text = std::fs::read_to_string(request)
                .map_err(|e| anyhow::anyhow!("{}: {e}", request.display()))?;
            let role = role.parse().map_err(|e: String| anyhow::anyhow!(e))?;
            let (pem, who) = ca::sign(dir, &text, name, zone.as_deref(), role, *days)?;
            match output {
                Some(file) => {
                    std::fs::write(file, &pem)
                        .map_err(|e| anyhow::anyhow!("{}: {e}", file.display()))?;
                    eprintln!(
                        "Signed {} ({}) for {days} days: {}",
                        who.name,
                        who.peer_id,
                        file.display()
                    );
                }
                None => {
                    print!("{pem}");
                    eprintln!("Signed {} ({}) for {days} days", who.name, who.peer_id);
                }
            }
        }
        CaCommand::Signer {
            ca: dir,
            kubeconfig,
            name,
            service_account,
            days,
        } => {
            let asked = signer::Asked {
                dir,
                kubeconfig: kubeconfig.as_deref(),
                name,
                service_account,
                days: *days,
            };
            return signer::run(&asked);
        }
        CaCommand::Revoke { ca: dir, peers } => {
            let peers = peers
                .iter()
                .map(|p| {
                    p.parse()
                        .map_err(|e| anyhow::anyhow!("{p}: not a peer id: {e}"))
                })
                .collect::<anyhow::Result<Vec<_>>>()?;
            let list = ca::revoke(dir, &peers)?;
            println!(
                "{}/revoked is the list {}: {} peer(s) revoked.  Give it to the nodes (revocation_path)",
                dir.display(),
                list.number,
                list.peers.len()
            );
        }
        CaCommand::Show { file } => print!("{}", ca::show(file)?),
    }
    Ok(())
}

/// `overlay`: the overlay node.  The helper first (no process is started once
/// confined), then the confinement, before the runtime starts its threads.
fn run_overlay(
    config: Config,
    settings: Settings,
    config_path: &std::path::Path,
    ready: Option<Notifier>,
) -> anyhow::Result<()> {
    let settings = settings.of_overlay(&config)?;
    // (held for the life of the process, and by the helper)
    let lock = overlay_service::only_service(&config, &settings)?;
    let helper = overlay_service::start_overlay_helper(&settings, &lock)?;
    let (listener, socket) = overlay_service::bind_socket(&config, &settings)?;
    // (made or read before: the confined node makes no file)
    let identity = velarx_p2p::identity::load_or_create(&settings.identity_file(&config))
        .map_err(|e| anyhow::anyhow!("the identity of the overlay node: {e}"))?;
    let authority = settings.authority(&identity)?;
    // (removed when this process is gone: once confined it may not)
    let _remover = velarx_base::ipc::remove_when_gone(&[socket], None)
        .map_err(|e| anyhow::anyhow!("cannot start the remover of the socket: {e}"))?;
    sandbox::enter(Role::Overlay, &config, &settings, config_path)
        .map_err(|e| anyhow::anyhow!(e))?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(overlay_service::run_overlay(
        config, settings, helper, listener, identity, authority, ready,
    ));
    runtime.shutdown_background();
    result
}

fn main() -> anyhow::Result<()> {
    // (the version line of the command line reads it: crates/p2p/src/cli.rs)
    velarx_base::buildinfo::set(env!("VELARX_GIT_COMMIT"), env!("VELARX_BUILD_TIME"));
    // The privileged overlay helper the service starts (no thread yet).
    let argv: Vec<String> = std::env::args().collect();
    if argv.get(1).map(String::as_str) == Some(overlay_service::OVERLAY_HELPER) {
        overlay_helper::main(&argv[2..])?;
        return Ok(());
    }
    let startup = velarx_sys::fd::Startup::take().expect("main is the first to take it");
    let args = Args::parse();
    if let Some(Command::GenerateKey { path }) = &args.command {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        control::generate_swarm_key(path)
            .map_err(|e| anyhow::anyhow!("cannot write {}: {e}", path.display()))?;
        println!("Wrote the swarm key to {}", path.display());
        println!(
            "Copy it to the other nodes (keep it private) and set in [sources.external.settings]:"
        );
        println!("  private_key_path = \"{}\"", path.display());
        println!(
            "or start velarx-p2p with --swarm-key-file {}",
            path.display()
        );
        return Ok(());
    }
    // (libp2p walks the DHT when a node starts listening with no peer, and
    // warns that it has none on the first node of a swarm: no fault)
    logging::init_quieter(
        &args.log_level,
        &args.log_format,
        "libp2p_kad::behaviour=error",
    );
    if let Some(Command::Ca { command }) = &args.command {
        return run_ca(command, &args);
    }
    let config = Config::load_or_default(&args.config)?;
    config.validate()?;
    let mut settings = load_settings(&config, &args)?;
    if let Some(Command::Serve { dir }) = &args.command {
        settings.read_swarm_key()?;
        startup.close_from(3);
        let identity = velarx_p2p::identity::load_or_create(&settings.identity_file(&config))
            .map_err(|e| anyhow::anyhow!("the identity of the node: {e}"))?;
        let authority = settings.authority(&identity)?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;
        return runtime.block_on(service::serve_dir(settings, dir, identity, authority));
    }
    let overlay = match args.command {
        None => false,
        Some(Command::Overlay) => true,
        Some(command) => return ask(&config, &settings, command),
    };
    // (once: the confined service reads no file of it)
    settings.read_swarm_key()?;
    // (what it was passed beyond the standard streams, the memory file of
    // the key among them, goes to none of the processes it starts)
    startup.close_from(3);
    // (taken before a process is started: none of them speaks for this one;
    // connected before the confinement, which reaches no socket by name)
    let ready = Notifier::take().map_err(|e| anyhow::anyhow!("NOTIFY_SOCKET: {e}"))?;
    if overlay {
        return run_overlay(config, settings, &args.config, ready);
    }

    // The store service first (no process is started once confined), then
    // the confinement, before the runtime starts its threads.
    let sockets = service::bind_sockets(&config, &settings)?;
    let store = service::start_store_service(&config, &args.config)?;
    // (removed and ended when this process is gone, from here on, however
    // it ends: once confined it may not)
    let _remover = velarx_base::ipc::remove_when_gone(&sockets.paths, store.as_ref())
        .map_err(|e| anyhow::anyhow!("cannot start the remover of the sockets: {e}"))?;
    // (made or read before: the confined service makes no file)
    let identity_file = settings.identity_file(&config);
    let identity = velarx_p2p::identity::load_or_create(&identity_file)
        .map_err(|e| anyhow::anyhow!("the identity of the node: {e}"))?;
    let authority = settings.authority(&identity)?;
    service::reach_store_by_connector(&config)?;
    sandbox::enter(Role::Content, &config, &settings, &args.config)
        .map_err(|e| anyhow::anyhow!(e))?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(async move {
        // (reaped by a thread of the runtime, confined like the others)
        if let Some(mut store) = store {
            tokio::task::spawn_blocking(move || store.wait());
        }
        service::run_with(config, settings, sockets, identity, authority, ready).await
    });
    // (not waiting for the store service: it leaves with this process)
    runtime.shutdown_background();
    result
}
