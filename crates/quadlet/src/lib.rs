// SPDX-License-Identifier: Apache-2.0
//! Velarx's Quadlet files: the units they make and the commands that
//! manage them.
//!
//! The files (`.container`, `.volume`...) are in one directory of velarx's
//! own per manager: `/etc/velarx/systemd` for the system units,
//! `$XDG_CONFIG_HOME/velarx/systemd` (else `~/.config/velarx/systemd`) for
//! the user units. The translation is podman's generator, which this
//! package runs on that directory with `PODMAN=velarx`; it needs nothing
//! else of podman. `QUADLET_UNIT_DIRS`, when set, is the directory
//! instead (podman's variable, which the tests use). As podman's generator
//! does, the subdirectories are read too: a file is named by its path in
//! the directory, such as `web.container` or `apps/web.container`.

use anyhow::{bail, ensure, Context, Result};
use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

/// podman's generator.
const TRANSLATOR: &str = "/usr/libexec/podman/quadlet";

/// The extensions of the Quadlet files.
const TYPES: [&str; 8] = [
    "container",
    "volume",
    "network",
    "pod",
    "kube",
    "image",
    "build",
    "artifact",
];

/// The manager whose units are made: the kind of a generator is its name,
/// never the user id.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    System,
    User,
}

/// A Quadlet file of the directory and the unit it makes, which is the
/// unit the generator names, never one worked out here.
pub struct Entry {
    pub name: String,
    pub unit: Option<String>,
    pub state: Option<String>,
}

impl Kind {
    /// The directory of the Quadlet files.
    pub fn dir(self) -> Result<PathBuf> {
        if let Some(dir) = std::env::var_os("QUADLET_UNIT_DIRS") {
            return Ok(dir.into());
        }
        match self {
            Kind::System => Ok("/etc/velarx/systemd".into()),
            Kind::User => {
                let config = match std::env::var_os("XDG_CONFIG_HOME") {
                    Some(dir) => PathBuf::from(dir),
                    None => PathBuf::from(std::env::var_os("HOME").context("HOME is not set")?)
                        .join(".config"),
                };
                Ok(config.join("velarx/systemd"))
            }
        }
    }

    fn systemctl(self) -> Command {
        let mut command = Command::new("systemctl");
        if self == Kind::User {
            command.arg("--user");
        }
        command
    }

    /// podman's generator, reading the directory, with the `velarx` beside
    /// this program in the units it writes.
    fn translator(self) -> Result<Command> {
        let mut command = Command::new(TRANSLATOR);
        command
            .env("QUADLET_UNIT_DIRS", self.dir()?)
            .env("PODMAN", std::env::current_exe()?.with_file_name("velarx"));
        if self == Kind::User {
            command.arg("-user");
        }
        Ok(command)
    }

    fn reload(self) -> Result<()> {
        let status = self.systemctl().arg("daemon-reload").status()?;
        ensure!(status.success(), "systemctl daemon-reload failed: {status}");
        Ok(())
    }

    /// The units the generator makes of the directory: the unit of each
    /// Quadlet file (by its `SourcePath=`), and whether the generator found
    /// no error. Its messages go to the standard error. Without podman's
    /// generator no unit is made, as in [`generate`].
    fn translate(self) -> Result<(HashMap<PathBuf, String>, bool)> {
        let out = tempfile::tempdir()?;
        let status = match self
            .translator()?
            .arg("-no-kmsg-log")
            .arg(out.path())
            .status()
        {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok((HashMap::new(), true)),
            status => status.with_context(|| format!("cannot run {TRANSLATOR}"))?,
        };
        let mut units = HashMap::new();
        for entry in fs::read_dir(out.path())? {
            let entry = entry?;
            let unit = entry.file_name().to_string_lossy().into_owned();
            if unit.ends_with(".service") {
                let text = fs::read_to_string(entry.path())?;
                if let Some(source) = text.lines().find_map(|l| l.strip_prefix("SourcePath=")) {
                    units.insert(source.into(), unit);
                }
            }
        }
        Ok((units, status.success()))
    }

    /// The states of the units, from one `systemctl show`.
    fn states(self, units: &[&String]) -> Result<HashMap<String, String>> {
        if units.is_empty() {
            return Ok(HashMap::new());
        }
        let shown = self
            .systemctl()
            .args(["show", "--property=Id,ActiveState"])
            .args(units)
            .output()?;
        ensure!(
            shown.status.success(),
            "systemctl show failed: {}",
            shown.status
        );
        let text = String::from_utf8_lossy(&shown.stdout);
        // one block per unit, with the lines Id= and ActiveState=
        Ok(text
            .split("\n\n")
            .filter_map(|block| {
                let field = |key: &str| {
                    block
                        .lines()
                        .find_map(|l| l.strip_prefix(key))
                        .map(String::from)
                };
                Some((field("Id=")?, field("ActiveState=")?))
            })
            .collect())
    }

    /// The path of the Quadlet file NAME, a path in the directory.
    fn file(self, name: &str) -> Result<PathBuf> {
        let path = Path::new(name);
        ensure!(
            is_quadlet(path) && path.components().all(|c| matches!(c, Component::Normal(_))),
            "{name} is not the name of a Quadlet file of the directory"
        );
        Ok(self.dir()?.join(name))
    }
}

fn is_quadlet(path: &Path) -> bool {
    path.extension()
        .is_some_and(|e| TYPES.iter().any(|t| e == *t))
}

/// The directory of the drop-ins of the file PATH: `PATH.d`.
fn dropins(path: &Path) -> PathBuf {
    let mut dir = path.as_os_str().to_owned();
    dir.push(".d");
    dir.into()
}

/// Add to NAMES the Quadlet files below the directory SUB of DIR, by their
/// paths in DIR.
fn quadlet_files(dir: &Path, sub: &Path, names: &mut Vec<String>) -> std::io::Result<()> {
    for entry in fs::read_dir(dir.join(sub))? {
        let entry = entry?;
        let name = sub.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            quadlet_files(dir, &name, names)?;
        } else if is_quadlet(&name) {
            names.push(name.to_string_lossy().into_owned());
        }
    }
    Ok(())
}

/// Run as the generator of the manager: podman's generator, with the
/// directories systemd gives. It returns, with an error, only when it could
/// not run it; without podman's generator no unit is made and it returns.
pub fn generate(kind: Kind, dirs: impl Iterator<Item = OsString>) -> Result<()> {
    let error = kind.translator()?.args(dirs).exec();
    if error.kind() == ErrorKind::NotFound {
        return Ok(());
    }
    Err(error).context(format!("cannot run {TRANSLATOR}"))
}

/// The Quadlet files of the directory with their units and the states of
/// these (as the generator would make them now: after `daemon-reload`, the
/// units of the manager).
pub fn list(kind: Kind) -> Result<Vec<Entry>> {
    let dir = kind.dir()?;
    let mut names = Vec::new();
    match quadlet_files(&dir, Path::new(""), &mut names) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        result => result?,
    }
    names.sort();
    let (mut units, _) = kind.translate()?;
    let mut entries: Vec<Entry> = names
        .into_iter()
        .map(|name| Entry {
            unit: units.remove(&dir.join(&name)),
            name,
            state: None,
        })
        .collect();
    let mut states = kind.states(
        &entries
            .iter()
            .filter_map(|e| e.unit.as_ref())
            .collect::<Vec<_>>(),
    )?;
    for entry in &mut entries {
        entry.state = entry.unit.as_ref().and_then(|u| states.remove(u));
    }
    Ok(entries)
}

/// The file NAME, then its drop-ins (`NAME.d/*.conf`), each after a line
/// `# PATH`.
pub fn print(kind: Kind, name: &str) -> Result<String> {
    let path = kind.file(name)?;
    let mut files = vec![path.clone()];
    let mut confs = Vec::new();
    if let Ok(dir) = fs::read_dir(dropins(&path)) {
        for entry in dir {
            let entry = entry?.path();
            if entry.extension().is_some_and(|e| e == "conf") {
                confs.push(entry);
            }
        }
    }
    confs.sort();
    files.extend(confs);
    let mut text = String::new();
    for file in files {
        let content = fs::read_to_string(&file).with_context(|| file.display().to_string())?;
        text += &format!("# {}\n{content}", file.display());
        if !content.ends_with('\n') {
            text.push('\n');
        }
    }
    Ok(text)
}

/// Remove the files NAME and their drop-ins. A file whose unit is active is
/// refused, unless `force`, which stops the unit first. The manager is
/// reloaded once, after all of them.
pub fn rm(kind: Kind, names: &[String], force: bool, reload: bool) -> Result<()> {
    let (mut units, _) = kind.translate()?;
    let mut targets = Vec::new();
    for name in names {
        let path = kind.file(name)?;
        ensure!(
            path.is_file(),
            "{name}: no such file in {}",
            kind.dir()?.display()
        );
        targets.push((path.clone(), units.remove(&path)));
    }
    let active = kind.states(
        &targets
            .iter()
            .filter_map(|t| t.1.as_ref())
            .collect::<Vec<_>>(),
    )?;
    for unit in targets.iter().filter_map(|t| t.1.as_ref()) {
        if matches!(
            active.get(unit).map(String::as_str),
            Some("active" | "activating")
        ) {
            ensure!(force, "{unit} is active (--force stops it)");
            let status = kind.systemctl().arg("stop").arg(unit).status()?;
            ensure!(status.success(), "cannot stop {unit}: {status}");
        }
    }
    for (path, _) in &targets {
        fs::remove_file(path)?;
        match velarx_base::tree::remove_dir_all(dropins(path)) {
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
    }
    if reload {
        kind.reload()?;
    }
    Ok(())
}

/// Copy the files into the directory. The generator then runs on the
/// result; when it finds an error, the directory is as it was and the error
/// is its message. The manager is reloaded once, after all of them.
pub fn install(kind: Kind, paths: &[PathBuf], replace: bool, reload: bool) -> Result<()> {
    let dir = kind.dir()?;
    fs::create_dir_all(&dir)?;
    // (the file, what it was: to undo the copy)
    let mut done: Vec<(PathBuf, Option<Vec<u8>>)> = Vec::new();
    let copied = paths.iter().try_for_each(|path| {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| is_quadlet(Path::new(n)))
            .with_context(|| format!("{}: not a Quadlet file", path.display()))?;
        let target = dir.join(name);
        let before = match fs::read(&target) {
            Ok(old) => {
                ensure!(replace, "{name} exists in {} (--replace)", dir.display());
                Some(old)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        fs::copy(path, &target)?;
        done.push((target, before));
        Ok(())
    });
    let accepted = match copied {
        Ok(()) => kind.translate().map(|(_, ok)| ok),
        Err(e) => Err(e),
    };
    if !matches!(accepted, Ok(true)) {
        for (target, before) in done {
            match before {
                Some(old) => fs::write(&target, old)?,
                None => fs::remove_file(&target)?,
            }
        }
    }
    if !accepted? {
        bail!("the generator found errors: nothing is installed");
    }
    if reload {
        kind.reload()?;
    }
    Ok(())
}
