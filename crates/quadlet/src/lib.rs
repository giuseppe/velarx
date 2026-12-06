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
    fn states<'a>(
        self,
        units: impl IntoIterator<Item = &'a String>,
    ) -> Result<HashMap<String, String>> {
        let units: Vec<&String> = units.into_iter().collect();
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
    let mut states = kind.states(entries.iter().filter_map(|e| e.unit.as_ref()))?;
    for entry in &mut entries {
        entry.state = entry.unit.as_ref().and_then(|u| states.remove(u));
    }
    Ok(entries)
}

/// The drop-in files of the Quadlet file PATH of the directory DIR, as
/// podman's generator merges them: the directories `TYPE.d` (all files of
/// the type), `a-.TYPE.d`, `a-b-.TYPE.d` (the dash prefixes of the name) and
/// `NAME.d`, each looked for in DIR and in the directory of the file. A
/// file of a more specific directory replaces a file of the same name of a
/// less specific one; the result is in the order of the file names.
fn dropin_files(dir: &Path, path: &Path) -> Result<Vec<PathBuf>> {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let (stem, ext) = name.rsplit_once('.').unwrap_or((name, ""));
    let mut dirs = vec![format!("{ext}.d")];
    for (i, _) in stem.match_indices('-') {
        dirs.push(format!("{}-.{ext}.d", &stem[..i]));
    }
    dirs.push(format!("{name}.d"));
    let mut bases = vec![dir];
    if let Some(parent) = path.parent().filter(|p| *p != dir) {
        bases.push(parent);
    }
    let mut found: std::collections::BTreeMap<OsString, PathBuf> = Default::default();
    for d in &dirs {
        for base in &bases {
            let entries = match fs::read_dir(base.join(d)) {
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                entries => entries?,
            };
            for entry in entries {
                let entry = entry?.path();
                if entry.extension().is_some_and(|e| e == "conf") {
                    found.insert(entry.file_name().unwrap().to_owned(), entry);
                }
            }
        }
    }
    Ok(found.into_values().collect())
}

/// The file NAME, then its drop-ins (the files of `NAME.d`), each after a
/// line `# PATH`.
pub fn print(kind: Kind, name: &str) -> Result<String> {
    let path = kind.file(name)?;
    let mut files = vec![path.clone()];
    files.extend(dropin_files(&kind.dir()?, &path)?);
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
    let active = kind.states(targets.iter().filter_map(|t| t.1.as_ref()))?;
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

/// Copy the files into the directory: Quadlet files, and what they use (a
/// YAML file, a Containerfile, an environment file, a directory of
/// drop-ins), which is accepted only with at least one Quadlet file in the
/// same call. The generator then runs on the result; when it finds an
/// error, the directory is as it was and the error is its message. The
/// manager is reloaded once, after all of them.
pub fn install(kind: Kind, paths: &[PathBuf], replace: bool, reload: bool) -> Result<()> {
    let dir = kind.dir()?;
    let mut files = Vec::new();
    for path in paths {
        let name = path
            .file_name()
            .with_context(|| format!("{}: not a file", path.display()))?;
        sources(path, Path::new(name), &mut files)?;
    }
    ensure!(
        files.iter().any(|(_, name)| is_quadlet(name)),
        "no Quadlet file to install"
    );
    fs::create_dir_all(&dir)?;
    let mut done = Vec::new();
    let copied = files
        .iter()
        .try_for_each(|(src, name)| put(&dir, src, name, replace, &mut done));
    let accepted = copied.and_then(|()| kind.translate().map(|(_, ok)| ok));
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
