// SPDX-License-Identifier: Apache-2.0
use super::*;

/// The volumes named, or with `--all` every volume (podman's check).
fn volumes_or_all(
    client: &client::EngineClient,
    all: bool,
    named: Vec<String>,
) -> anyhow::Result<Vec<String>> {
    if all == !named.is_empty() {
        anyhow::bail!("provide one or more volume names or use --all");
    }
    if !all {
        return Ok(named);
    }
    Ok(client
        .list_volumes(&[])?
        .into_iter()
        .map(|v| v.name)
        .collect())
}

pub(super) fn run_volume_command(cmd: VolumeCommands, inv: &Invocation<'_>) -> anyhow::Result<()> {
    let client = get_client(inv)?;

    match cmd {
        VolumeCommands::Create {
            ignore,
            name,
            driver,
            label,
            opt,
            uid,
            gid,
        } => {
            let mut options = parse_pairs(&opt);
            for (key, id) in [("uid", uid), ("gid", gid)] {
                if let Some(id) = id {
                    options.insert(key.to_string(), id.to_string());
                }
            }
            let volume = client.create_volume(
                &velarx_proto::workload::VolumeSpec {
                    name: name.unwrap_or_default(),
                    driver,
                    labels: parse_pairs(&label).into_iter().collect(),
                    options: options.into_iter().collect(),
                    ..Default::default()
                },
                ignore,
            )?;
            println!("{}", volume.name);
        }
        VolumeCommands::Export { name, output } => {
            let mut stream = client.export_volume(&name)?;
            match output {
                Some(path) => {
                    let mut file = std::fs::File::create(&path)?;
                    let result = std::io::copy(&mut stream, &mut file);
                    if result.is_err() {
                        let _ = std::fs::remove_file(&path);
                    }
                    result.map_err(|e| anyhow::anyhow!("exporting the volume: {e}"))?;
                }
                None => {
                    use std::io::IsTerminal;
                    if std::io::stdout().is_terminal() {
                        anyhow::bail!("cannot write to terminal, use command-line redirection or the --output flag");
                    }
                    to_stdout(&mut stream, "exporting the volume")?;
                }
            }
        }
        VolumeCommands::Import { name, file } => {
            client.import_volume(
                &name,
                Box::new(|out| {
                    if file == "-" {
                        std::io::copy(&mut std::io::stdin().lock(), out)?;
                    } else {
                        std::io::copy(&mut std::fs::File::open(&file)?, out)?;
                    }
                    Ok(())
                }),
            )?;
        }
        VolumeCommands::Mount { name } => {
            println!("{}", client.mount_volume(&name)?);
        }
        VolumeCommands::Unmount { name } => {
            client.unmount_volume(&name)?;
            println!("{}", name);
        }
        // (velarx has no volume plugins: every volume is in its store)
        VolumeCommands::Reload => {}
        VolumeCommands::List { all: _, out } => cli::report::volumes(&client, &out)?,
        VolumeCommands::Exists { volume } => {
            exit_with(if client.exists(client::Kind::Volume, &volume)? {
                0
            } else {
                1
            })
        }
        VolumeCommands::Inspect {
            format,
            all,
            volumes,
        } => {
            let volumes = volumes_or_all(&client, all, volumes)?;
            inspect_as_podman(&client, client::Kind::Volume, &volumes, format.as_deref())?
        }
        VolumeCommands::Remove {
            force,
            all,
            time,
            volumes,
        } => {
            if !all && volumes.is_empty() {
                anyhow::bail!("choose either one or more volumes or all");
            }
            let volumes = if all {
                if !volumes.is_empty() {
                    anyhow::bail!("--all takes no volume");
                }
                client
                    .list_volumes(&[])?
                    .into_iter()
                    .map(|v| v.name)
                    .collect()
            } else {
                volumes
            };
            // (podman's -f: a volume that is not there is no error)
            cli::run::each_named_as(&volumes, force, &cli::run::Statuses::VOLUME_RM, |v| {
                client.remove_volume(v, force, time)
            })?
        }
        VolumeCommands::Rename { old_name, new_name } => {
            client.rename_volume(&old_name, &new_name)?;
        }
        VolumeCommands::Prune {
            all,
            dry_run,
            force,
            mut filter,
        } => {
            if dry_run && force {
                anyhow::bail!("--force and --dry-run cannot be used together");
            }
            // (`all=true` of a --filter is --all, read as the engine reads
            // it: 1 or true, in any case)
            let named_too = all
                || filter.iter().any(|f| {
                    f.strip_prefix("all=")
                        .is_some_and(|v| matches!(v.to_lowercase().as_str(), "true" | "1"))
                });
            if all {
                filter.retain(|f| !f.starts_with("all="));
                filter.push("all=true".to_string());
            }
            // (the filters of the command only narrow; those of the engine,
            // podman's, take the named volumes too)
            if !named_too && !filter.iter().any(|f| f.starts_with("anonymous=")) {
                filter.push("anonymous=true".to_string());
            }
            if dry_run {
                println!("Volumes that would be pruned:");
                for name in client.prune_volumes(&filter, true)? {
                    println!("{name}");
                }
                return Ok(());
            }
            if !force {
                // (`--filter anonymous=false` without --all: the named ones)
                let anonymous = filter.iter().any(|f| {
                    f.strip_prefix("anonymous=")
                        .is_some_and(|v| matches!(v.to_lowercase().as_str(), "true" | "1"))
                });
                let mut warning = format!(
                    "WARNING! This will remove {} not used by at least one container. The following volumes will be removed:",
                    match (named_too, anonymous) {
                        (true, _) => "all volumes",
                        (false, true) => "anonymous local volumes",
                        (false, false) => "named local volumes",
                    }
                );
                let names = client.prune_volumes(&filter, true)?;
                if names.is_empty() {
                    println!("{warning}");
                    println!(
                        "No dangling {}volumes found",
                        if anonymous { "anonymous " } else { "" }
                    );
                    return Ok(());
                }
                for name in names {
                    warning.push('\n');
                    warning.push_str(&name);
                }
                if !confirm_prune(&warning)? {
                    return Ok(());
                }
            }
            for name in client.prune_volumes(&filter, false)? {
                println!("{name}");
            }
        }
    }

    Ok(())
}
