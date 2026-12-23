// SPDX-License-Identifier: Apache-2.0
//! Velarx's Quadlet files: the units they make and the commands that
//! manage them.
//!
//! The files (`.container`, `.volume`...) are in one directory of velarx's
//! own per manager: `/etc/velarx/systemd` for the system units,
//! `$XDG_CONFIG_HOME/velarx/systemd` (else `~/.config/velarx/systemd`) for
//! the user units. `QUADLET_UNIT_DIRS`, when set, is the directory instead
//! (podman's variable, which the tests use). The subdirectories are read
//! too: a file is named by its path in the directory, such as
//! `web.container` or `apps/web.container`. The files are podman's
//! (podman-systemd.unit(5)) and `velarx-quadlet-core` translates them.

mod generator;
#[cfg(test)]
mod generator_tests;

pub use generator::generate;

use anyhow::{bail, ensure, Context, Result};
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use velarx_quadlet_core as core;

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
    /// The file of the same name that the generator reads instead.
    pub hidden_by: Option<String>,
}

impl Kind {
    /// The directory of the Quadlet files.
    pub fn dir(self) -> Result<PathBuf> {
        if let Some(dir) = std::env::var_os("QUADLET_UNIT_DIRS").filter(|d| !d.is_empty()) {
            return Ok(dir.into());
        }
        match self {
            Kind::System => Ok("/etc/velarx/systemd".into()),
            Kind::User => {
                let set = |key| std::env::var_os(key).filter(|d| !d.is_empty());
                let config = match set("XDG_CONFIG_HOME") {
                    Some(dir) => PathBuf::from(dir),
                    None => PathBuf::from(set("HOME").context("HOME is not set")?).join(".config"),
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

    fn reload(self) -> Result<()> {
        let status = self.systemctl().arg("daemon-reload").status()?;
        ensure!(status.success(), "systemctl daemon-reload failed: {status}");
        Ok(())
    }

    /// The units the generator makes of the directory: the unit of each
    /// Quadlet file, and whether there was no error. Its messages go to the
    /// standard error.
    fn translate(self) -> Result<(HashMap<PathBuf, String>, bool)> {
        let mut log = generator::Log::stderr();
        let mut units = HashMap::new();
        for made in generator::translate(self, &mut log)? {
            let path = PathBuf::from(made.path);
            // (an instance of a template may have the path of that)
            let own = path.file_name().is_some_and(|n| n == made.name.as_str());
            if let (true, Ok(service)) = (own, made.service) {
                units.insert(path, service.name);
            }
        }
        Ok((units, !log.failed))
    }

    /// The states of the units, from one `systemctl show`.  A template has
    /// none, and systemctl takes no name of one.
    fn states<'a>(
        self,
        units: impl IntoIterator<Item = &'a String>,
    ) -> Result<HashMap<String, String>> {
        let units: Vec<&String> = units
            .into_iter()
            .filter(|u| !matches!(core::template_parts(u), Some((_, ""))))
            .collect();
        if units.is_empty() {
            return Ok(HashMap::new());
        }
        let shown = self
            .systemctl()
            .args(["show", "--property=Id,ActiveState", "--"])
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
    path.file_name()
        .is_some_and(|n| core::Kind::of(&n.to_string_lossy()).is_some())
}

/// The path of a file as the generator has it: its directory has no links
/// in it.
fn real(path: &Path) -> PathBuf {
    let dir = path.parent().and_then(|dir| fs::canonicalize(dir).ok());
    match (dir, path.file_name()) {
        (Some(dir), Some(name)) => dir.join(name),
        _ => path.to_owned(),
    }
}

/// The directory of the drop-ins of the file PATH: `PATH.d`.
fn dropins(path: &Path) -> PathBuf {
    let mut dir = path.as_os_str().to_owned();
    dir.push(".d");
    dir.into()
}

/// The Quadlet files of the directory DIR and those below it, by their paths
/// in DIR, in the order of the generator (`generator::directories`): links
/// are followed, a directory comes once, and those of drop-ins have none.
fn quadlet_files(dir: &Path) -> Result<Vec<String>> {
    let mut names = Vec::new();
    match fs::read_dir(dir) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(names),
        entries => drop(entries.with_context(|| dir.display().to_string())?),
    }
    below(dir, Path::new(""), &mut HashSet::new(), &mut names);
    Ok(names)
}

/// (A directory that cannot be read has no file for the generator either.)
fn below(dir: &Path, sub: &Path, seen: &mut HashSet<PathBuf>, names: &mut Vec<String>) {
    let Ok(real) = fs::canonicalize(dir.join(sub)) else {
        return;
    };
    if real.as_os_str().as_encoded_bytes().ends_with(b".d") || !seen.insert(real.clone()) {
        return;
    }
    let mut paths = generator::read_dir(&real).unwrap_or_default();
    paths.retain(|path| {
        let is_dir = path.is_dir();
        if let (false, true, Some(name)) = (is_dir, is_quadlet(path), path.file_name()) {
            names.push(sub.join(name).to_string_lossy().into_owned());
        }
        is_dir
    });
    for name in paths.iter().filter_map(|p| p.file_name()) {
        below(dir, &sub.join(name), seen, names);
    }
}

/// The Quadlet files of the directory with their units and the states of
/// these (as the generator would make them now: after `daemon-reload`, the
/// units of the manager).
pub fn list(kind: Kind) -> Result<Vec<Entry>> {
    let dir = kind.dir()?;
    let names = quadlet_files(&dir)?;
    if names.is_empty() {
        return Ok(Vec::new());
    }
    let (mut units, _) = kind.translate()?;
    let mut first: HashMap<OsString, String> = HashMap::new();
    let mut entries: Vec<Entry> = names
        .into_iter()
        .map(|name| {
            let base = Path::new(&name).file_name().unwrap_or_default().to_owned();
            let hidden_by = first.get(&base).cloned();
            if hidden_by.is_none() {
                first.insert(base, name.clone());
            }
            Entry {
                unit: units.remove(&real(&dir.join(&name))),
                name,
                state: None,
                hidden_by,
            }
        })
        .collect();
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    let mut states = kind.states(entries.iter().filter_map(|e| e.unit.as_ref()))?;
    for entry in &mut entries {
        entry.state = entry.unit.as_ref().and_then(|u| states.remove(u));
    }
    Ok(entries)
}

/// The file NAME, then the drop-ins the generator merges into it, each
/// after a line `# PATH`.
pub fn print(kind: Kind, name: &str) -> Result<String> {
    let path = kind.file(name)?;
    let mut files = vec![path.clone()];
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        let mut log = generator::Log::stderr();
        let dirs = generator::directories(kind, &mut log)?;
        files.extend(generator::dropins(&dirs, &path, name, &mut log)?);
    }
    let mut text = String::new();
    for file in files {
        let content = fs::read(&file).with_context(|| file.display().to_string())?;
        let content = String::from_utf8_lossy(&content);
        text += &format!("# {}\n{content}", file.display());
        if !content.ends_with('\n') {
            text.push('\n');
        }
    }
    Ok(text)
}

/// Remove the files NAME and their drop-ins. A file whose unit is active is
/// refused, unless `force`, which stops the unit first. The manager is
/// reloaded once, after all of them, also when one could not be removed.
pub fn rm(kind: Kind, names: &[String], force: bool, reload: bool) -> Result<()> {
    let (mut units, _) = kind.translate()?;
    let mut targets: Vec<(PathBuf, Option<String>)> = Vec::new();
    for name in names {
        let path = kind.file(name)?;
        // (a link may lead nowhere, or to /dev/null)
        match fs::symlink_metadata(&path) {
            Ok(m) if m.is_dir() => bail!("{} is a directory", path.display()),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                bail!("{name}: no such file in {}", kind.dir()?.display())
            }
            found => found.with_context(|| path.display().to_string())?,
        };
        if targets.iter().all(|t| t.0 != path) {
            let unit = units.remove(&real(&path));
            targets.push((path, unit));
        }
    }
    let active = kind.states(targets.iter().filter_map(|t| t.1.as_ref()))?;
    for unit in targets.iter().filter_map(|t| t.1.as_ref()) {
        if matches!(
            active.get(unit).map(String::as_str),
            Some("active" | "activating")
        ) {
            ensure!(force, "{unit} is active (--force stops it)");
            let status = kind.systemctl().args(["stop", "--", unit]).status()?;
            ensure!(status.success(), "cannot stop {unit}: {status}");
        }
    }
    let (removed, result) = remove(targets.iter().map(|t| t.0.as_path()));
    if reload && removed {
        let reloaded = kind.reload();
        return result.and(reloaded);
    }
    result
}

/// Remove the files and their drop-ins, up to the first error: whether
/// something was removed, and that error.
fn remove<'a>(paths: impl Iterator<Item = &'a Path>) -> (bool, Result<()>) {
    let mut removed = false;
    for path in paths {
        if let Err(e) = fs::remove_file(path) {
            return (
                removed,
                Err(e).with_context(|| format!("cannot remove {}", path.display())),
            );
        }
        removed = true;
        let dropins = dropins(path);
        match velarx_base::tree::remove_dir_all(&dropins) {
            Ok(()) => {}
            // what is no directory has no drop-ins and is left alone
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {}
            Err(e) => {
                return (
                    removed,
                    Err(e).with_context(|| format!("cannot remove {}", dropins.display())),
                )
            }
        }
    }
    (removed, Ok(()))
}

/// What an `install` did to a path of the directory, to undo it.
enum Done {
    /// A file, with what it held before (none: it did not exist).
    File(PathBuf, Option<Vec<u8>>),
    /// A directory it made.
    Dir(PathBuf),
}

/// The files to install for the argument PATH, as (source, name in the
/// directory): a file by its name, a directory with what it holds.
fn sources(path: &Path, name: &Path, out: &mut Vec<(PathBuf, PathBuf)>) -> Result<()> {
    if fs::metadata(path)
        .with_context(|| path.display().to_string())?
        .is_dir()
    {
        let mut entries = fs::read_dir(path)?.collect::<std::io::Result<Vec<_>>>()?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            sources(&entry.path(), &name.join(entry.file_name()), out)?;
        }
    } else {
        out.push((path.to_owned(), name.to_owned()));
    }
    Ok(())
}

fn same_file(a: &Path, b: &Path) -> Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let id = |p: &Path| {
        fs::metadata(p)
            .map(|m| (m.dev(), m.ino()))
            .with_context(|| p.display().to_string())
    };
    Ok(id(a)? == id(b)?)
}

/// Copy one file to its place in the directory, recording what to undo.
fn put(dir: &Path, src: &Path, name: &Path, replace: bool, done: &mut Vec<Done>) -> Result<()> {
    let target = dir.join(name);
    let mut missing = Vec::new();
    for parent in target.parent().unwrap().ancestors() {
        if parent.exists() {
            break;
        }
        missing.push(parent.to_owned());
    }
    for parent in missing.into_iter().rev() {
        done.push(Done::Dir(parent.clone()));
        fs::create_dir(&parent).with_context(|| parent.display().to_string())?;
    }
    let shown = || target.display().to_string();
    let before = match fs::symlink_metadata(&target) {
        Ok(m) => {
            ensure!(!m.is_symlink(), "{} is a link: not replaced", shown());
            ensure!(replace, "{} exists (--replace)", shown());
            Some(fs::read(&target).with_context(shown)?)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => return Err(e).with_context(shown),
    };
    // pushed before the copy: a copy that stops half way is undone too
    let same = before.is_some() && same_file(src, &target)?;
    done.push(Done::File(target.clone(), before));
    if !same {
        fs::copy(src, &target).with_context(|| format!("{} to {}", src.display(), shown()))?;
    }
    Ok(())
}

/// An error when a Quadlet file of FILES and another one of the directory
/// have the same name: the generator reads only the first.
fn no_file_is_hidden(dir: &Path, files: &[(PathBuf, PathBuf)]) -> Result<()> {
    let all = quadlet_files(dir)?;
    for (_, new) in files.iter().filter(|(_, name)| is_quadlet(name)) {
        let same = |f: &&String| Path::new(f) != new && Path::new(f).file_name() == new.file_name();
        if let Some(other) = all.iter().find(same) {
            bail!(
                "{} and {other} have the same name: only one of them would make a unit",
                new.display()
            );
        }
    }
    Ok(())
}

/// Copy the files into the directory: Quadlet files, and what they use (a
/// YAML file, a Containerfile, an environment file, a directory of
/// drop-ins), which is accepted only with at least one Quadlet file in the
/// same call. A file that would hide another, or be hidden, is refused.
/// The generator then runs on the result; when it finds an error, the
/// directory is as it was and the error is its message. The
/// manager is reloaded once, after all of them.
pub fn install(kind: Kind, paths: &[PathBuf], replace: bool, reload: bool) -> Result<()> {
    let dir = kind.dir()?;
    let mut files = Vec::new();
    for path in paths {
        let name = path.file_name().with_context(|| {
            format!(
                "{}: a path without a name to install it by: give the files, or the name of \
                     the directory",
                path.display()
            )
        })?;
        sources(path, Path::new(name), &mut files)?;
    }
    ensure!(
        files.iter().any(|(_, name)| is_quadlet(name)),
        "no Quadlet file to install"
    );
    let mut done = Vec::new();
    let copied = files
        .iter()
        .try_for_each(|(src, name)| put(&dir, src, name, replace, &mut done));
    let accepted = copied
        .and_then(|()| no_file_is_hidden(&dir, &files))
        .and_then(|()| kind.translate().map(|(_, ok)| ok));
    if !matches!(accepted, Ok(true)) {
        for step in done.into_iter().rev() {
            match step {
                Done::File(target, Some(old)) => fs::write(&target, old)?,
                Done::File(target, None) => match fs::remove_file(&target) {
                    Err(e) if e.kind() != ErrorKind::NotFound => return Err(e.into()),
                    _ => {}
                },
                Done::Dir(path) => match fs::remove_dir(&path) {
                    Err(e) if e.kind() != ErrorKind::NotFound => return Err(e.into()),
                    _ => {}
                },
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

#[cfg(test)]
mod tests {
    use super::*;

    // the directory is an environment variable: a test that uses it runs
    // in a child (`in_child`) and calls this there
    fn with_dir(f: impl FnOnce(&Path)) {
        let dir = tempfile::tempdir().unwrap();
        // child-only
        std::env::set_var("QUADLET_UNIT_DIRS", dir.path());
        f(dir.path());
    }

    #[test]
    fn print_shows_the_file_then_its_dropins() {
        velarx_base::testing::in_child(|| {
            with_dir(|dir| {
                fs::write(dir.join("web.container"), "[Container]\nImage=x").unwrap();
                fs::create_dir(dir.join("web.container.d")).unwrap();
                fs::write(dir.join("web.container.d/b.conf"), "B\n").unwrap();
                fs::write(dir.join("web.container.d/a.conf"), "A\n").unwrap();
                fs::write(dir.join("web.container.d/skip.txt"), "no\n").unwrap();
                let text = print(Kind::System, "web.container").unwrap();
                let at = |f: &str| text.find(&format!("# {}", dir.join(f).display())).unwrap();
                assert!(at("web.container") < at("web.container.d/a.conf"));
                assert!(at("web.container.d/a.conf") < at("web.container.d/b.conf"));
                assert!(!text.contains("skip.txt"));
                assert!(text.contains("Image=x\n# "), "{text}");
            })
        });
    }

    #[test]
    fn names_outside_the_directory_are_refused() {
        velarx_base::testing::in_child(|| {
            with_dir(|_| {
                for name in ["../web.container", "/etc/web.container", "web.txt", ""] {
                    assert!(print(Kind::System, name).is_err(), "{name}");
                    assert!(
                        rm(Kind::System, &[name.into()], true, false).is_err(),
                        "{name}"
                    );
                }
            })
        });
    }

    #[test]
    fn install_refuses_an_existing_file_without_replace() {
        velarx_base::testing::in_child(|| {
            with_dir(|dir| {
                let src = tempfile::tempdir().unwrap();
                let new = src.path().join("web.container");
                fs::write(&new, "new").unwrap();
                fs::write(dir.join("web.container"), "old").unwrap();
                assert!(install(Kind::System, &[new], false, false).is_err());
                assert_eq!(fs::read(dir.join("web.container")).unwrap(), b"old");
            })
        });
    }

    #[test]
    fn rm_removes_the_file_and_its_dropins() {
        velarx_base::testing::in_child(|| {
            with_dir(|dir| {
                fs::write(dir.join("web.container"), "x").unwrap();
                fs::create_dir(dir.join("web.container.d")).unwrap();
                fs::write(dir.join("web.container.d/a.conf"), "x").unwrap();
                rm(Kind::System, &["web.container".into()], false, false).unwrap();
                assert!(!dir.join("web.container").exists());
                assert!(!dir.join("web.container.d").exists());
            })
        });
    }

    #[test]
    fn print_merges_type_wide_and_prefix_dropins() {
        velarx_base::testing::in_child(|| {
            with_dir(|dir| {
                fs::write(dir.join("foo-bar.container"), "F\n").unwrap();
                for (d, f, c) in [
                    ("container.d", "10.conf", "type10"),
                    ("container.d", "20.conf", "type20"),
                    ("foo-.container.d", "20.conf", "prefix20"),
                    ("foo-bar.container.d", "05.conf", "own05"),
                    ("other-.container.d", "30.conf", "other30"),
                ] {
                    fs::create_dir_all(dir.join(d)).unwrap();
                    fs::write(dir.join(d).join(f), format!("{c}\n")).unwrap();
                }
                let text = print(Kind::System, "foo-bar.container").unwrap();
                let order: Vec<_> = ["own05", "type10", "prefix20"]
                    .iter()
                    .map(|c| text.find(c).unwrap())
                    .collect();
                assert!(
                    order.windows(2).all(|w| w[0] < w[1]) || order[0] > order[1],
                    "{text}"
                );
                // sorted by file name: 05, 10, 20 (the more specific 20)
                assert!(order[0] < order[1] && order[1] < order[2], "{text}");
                assert!(
                    !text.contains("type20") && !text.contains("other30"),
                    "{text}"
                );
            })
        });
    }

    #[test]
    fn rm_leaves_the_shared_dropin_directories() {
        velarx_base::testing::in_child(|| {
            with_dir(|dir| {
                fs::write(dir.join("foo-bar.container"), "x").unwrap();
                fs::create_dir(dir.join("container.d")).unwrap();
                fs::create_dir(dir.join("foo-.container.d")).unwrap();
                rm(Kind::System, &["foo-bar.container".into()], false, false).unwrap();
                assert!(dir.join("container.d").is_dir());
                assert!(dir.join("foo-.container.d").is_dir());
            })
        });
    }

    fn volume(dir: &Path, name: &str) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, "[Volume]\n").unwrap();
        path
    }

    #[test]
    fn install_replace_of_a_link_to_the_file_keeps_it() {
        velarx_base::testing::in_child(|| {
            with_dir(|dir| {
                let file = volume(dir, "data.volume");
                let other = tempfile::tempdir().unwrap();
                let sym = other.path().join("data.volume");
                std::os::unix::fs::symlink(&file, &sym).unwrap();
                let hard_dir = tempfile::tempdir().unwrap();
                let hard = hard_dir.path().join("data.volume");
                fs::hard_link(&file, &hard).unwrap();
                for src in [sym, hard, file.clone()] {
                    install(Kind::System, &[src], true, false).unwrap();
                    assert_eq!(fs::read(&file).unwrap(), b"[Volume]\n");
                }
                // a relative path of the directory itself
                let cwd = std::env::current_dir().unwrap();
                // child-only
                std::env::set_current_dir(dir).unwrap();
                let done = install(Kind::System, &["./data.volume".into()], true, false);
                // child-only
                std::env::set_current_dir(cwd).unwrap();
                done.unwrap();
                assert_eq!(fs::read(&file).unwrap(), b"[Volume]\n");
            })
        });
    }

    #[test]
    fn install_does_not_write_through_a_link() {
        velarx_base::testing::in_child(|| {
            with_dir(|dir| {
                let elsewhere = tempfile::tempdir().unwrap();
                let real = elsewhere.path().join("real");
                fs::write(&real, "keep").unwrap();
                std::os::unix::fs::symlink(&real, dir.join("data.volume")).unwrap();
                let src = tempfile::tempdir().unwrap();
                let new = volume(src.path(), "data.volume");
                assert!(install(Kind::System, &[new], true, false).is_err());
                assert_eq!(fs::read(&real).unwrap(), b"keep");
            })
        });
    }

    #[test]
    fn install_with_supporting_files_needs_a_quadlet_file() {
        velarx_base::testing::in_child(|| {
            with_dir(|dir| {
                let src = tempfile::tempdir().unwrap();
                let yaml = src.path().join("pod.yaml");
                fs::write(&yaml, "kind: Pod\n").unwrap();
                assert!(install(Kind::System, std::slice::from_ref(&yaml), false, false).is_err());
                assert!(!dir.join("pod.yaml").exists());
                let vol = volume(src.path(), "data.volume");
                let dropins = src.path().join("data.volume.d");
                fs::create_dir(&dropins).unwrap();
                fs::write(dropins.join("a.conf"), "[Volume]\n").unwrap();
                install(Kind::System, &[vol, yaml, dropins], false, false).unwrap();
                assert!(dir.join("pod.yaml").is_file());
                assert!(dir.join("data.volume.d/a.conf").is_file());
            })
        });
    }

    #[test]
    fn install_undoes_a_partial_copy_in_reverse() {
        velarx_base::testing::in_child(|| {
            with_dir(|dir| {
                let src = tempfile::tempdir().unwrap();
                let first = src.path().join("a");
                fs::create_dir(&first).unwrap();
                let one = volume(&first, "w.volume");
                let two = src.path().join("w.volume.d");
                fs::create_dir(&two).unwrap();
                fs::write(two.join("a.conf"), "x").unwrap();
                // the second w.volume of the call exists by then: --replace is
                // not given, so the call stops half way
                let second = src.path().join("b");
                fs::create_dir(&second).unwrap();
                let again = volume(&second, "w.volume");
                assert!(install(Kind::System, &[one, two, again], false, false).is_err());
                assert_eq!(fs::read_dir(dir).unwrap().count(), 0);
            })
        });
    }
}
