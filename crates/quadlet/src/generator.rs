// SPDX-License-Identifier: Apache-2.0
//! The generator: finds and reads the Quadlet files and their drop-ins,
//! has them translated (`velarx-quadlet-core`) and writes the services with
//! the links of their `[Install]`.
//!
//! systemd runs it early at boot and at each `daemon-reload`, before there
//! is a journal: it uses no network and no engine, and its messages go to
//! the kernel log and to the standard error.

use anyhow::{anyhow, bail, ensure, Context, Result};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsString;
use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Component, Path, PathBuf};
use velarx_quadlet_core::{self as core, Outcome, Quadlet, Service, Unit};

use crate::Kind;

const NAME: &str = "velarx-quadlet";

/// The most of a message that goes in one record of the kernel log, which
/// refuses one of more than about 1000 bytes.
const RECORD: usize = 800;

/// Where the messages go.
pub(crate) struct Log {
    pub(crate) kmsg: Option<fs::File>,
    verbose: bool,
    /// An error was told.
    pub failed: bool,
}

impl Log {
    /// The standard error alone.
    pub fn stderr() -> Self {
        Self {
            kmsg: None,
            verbose: false,
            failed: false,
        }
    }

    pub(crate) fn write(&mut self, message: &str) {
        let name = format!("{NAME}[{}]: ", std::process::id());
        for line in message.lines() {
            let _ = std::io::stderr().write_all(format!("{name}{line}\n").as_bytes());
            let Some(kmsg) = &mut self.kmsg else {
                continue;
            };
            let mut rest = line;
            while !rest.is_empty() {
                let (record, after) = rest.split_at(rest.floor_char_boundary(RECORD));
                // (a record is one write; one that fails is on the standard error)
                let _ = kmsg.write_all(format!("{name}{record}\n").as_bytes());
                rest = after;
            }
        }
    }

    fn debug(&mut self, message: impl FnOnce() -> String) {
        if self.verbose {
            self.write(&message());
        }
    }

    fn error(&mut self, error: &anyhow::Error) {
        self.failed = true;
        self.write(&format!("{error:#}"));
    }
}

/// The command line of a generator, as podman's takes it: `-name` and
/// `--name` are the same.
#[derive(Default)]
struct Args {
    dry_run: bool,
    no_kmsg: bool,
    user: bool,
    verbose: bool,
    version: bool,
    /// The directory for the services: the first of those systemd gives.
    output: Option<PathBuf>,
}

impl Args {
    fn parse(args: impl Iterator<Item = OsString>) -> Result<Self> {
        let mut parsed = Self::default();
        let mut args = args.peekable();
        while let Some(arg) = args.next_if(|a| a.as_encoded_bytes().starts_with(b"-")) {
            let text = arg.to_string_lossy();
            if text == "--" {
                break;
            }
            let option = text.strip_prefix("--").unwrap_or(&text[1..]);
            let (name, value) = match option.split_once('=') {
                Some((name, value)) => (name, value),
                None => (option, "true"),
            };
            let flag = match name {
                "dryrun" => &mut parsed.dry_run,
                "no-kmsg-log" => &mut parsed.no_kmsg,
                "user" => &mut parsed.user,
                "v" => &mut parsed.verbose,
                "version" => &mut parsed.version,
                _ => bail!(
                    "unknown option {text} (-dryrun, -no-kmsg-log, -user, -v and -version are known)"
                ),
            };
            *flag = match value {
                "true" | "1" => true,
                "false" | "0" => false,
                _ => bail!("{text}: not true or false"),
            };
        }
        parsed.output = args.next().map(PathBuf::from);
        Ok(parsed)
    }
}

/// Run as the generator of the manager, with the arguments systemd gives.
/// A file with an error makes no service and stops no other; the error is
/// returned at the end.
pub fn generate(kind: Kind, args: impl Iterator<Item = OsString>) -> Result<()> {
    let args = Args::parse(args)?;
    let mut stdout = std::io::stdout().lock();
    if args.version {
        writeln!(stdout, "{}", env!("CARGO_PKG_VERSION"))?;
        return Ok(());
    }
    let kind = if args.user { Kind::User } else { kind };
    let mut log = Log::stderr();
    log.verbose = args.verbose || args.dry_run;
    if !args.no_kmsg && !args.dry_run {
        log.kmsg = fs::OpenOptions::new().write(true).open("/dev/kmsg").ok();
    }
    if args.dry_run {
        for service in services(kind, &mut log) {
            writeln!(stdout, "---{}---\n{}", service.name, service.unit)
                .context("cannot write the units")?;
        }
        stdout.flush().context("cannot write the units")?;
    } else {
        let output = args.output.context("missing output directory argument")?;
        let services = services(kind, &mut log);
        if !services.is_empty() {
            fs::create_dir_all(&output).with_context(|| output.display().to_string())?;
        }
        for mut service in services {
            let shown = output.join(&service.name);
            log.debug(|| format!("writing {}", shown.display()));
            if let Err(e) = write(&output, &mut service) {
                log.error(&e.context(format!("cannot write {}", shown.display())));
            }
            enable(&output, &service, &mut log);
        }
    }
    ensure!(!log.failed, "some files have errors");
    Ok(())
}

fn services(kind: Kind, log: &mut Log) -> Vec<Service> {
    let made = translate(kind, log).unwrap_or_else(|e| {
        log.error(&e);
        Vec::new()
    });
    made.into_iter().filter_map(|o| o.service.ok()).collect()
}

/// Translate the files of the manager; the messages of each file go to
/// LOG.
pub(crate) fn translate(kind: Kind, log: &mut Log) -> Result<Vec<Outcome>> {
    let velarx = std::env::current_exe()?.with_file_name("velarx");
    let velarx = velarx
        .to_str()
        .with_context(|| format!("{} is not UTF-8", velarx.display()))?;
    let dirs = directories(kind, log)?;
    let mut files = load(&dirs, log);
    if files.is_empty() {
        log.debug(|| format!("No files parsed from {dirs:?}"));
    }
    instances(&dirs, &mut files, log);
    for file in &mut files {
        if file.error.is_some() {
            continue;
        }
        // (a unit without one of its drop-ins may lack what confines it)
        if let Err(e) = merge_dropins(&dirs, file, log) {
            file.error = Some(format!("{e:#}"));
        }
    }
    let options = core::Options {
        velarx,
        user: kind == Kind::User,
        exists: &|path| !matches!(fs::metadata(path), Err(e) if e.kind() == ErrorKind::NotFound),
    };
    let made = core::translate(files, &options);
    for outcome in &made {
        for warning in &outcome.warnings {
            log.write(&format!("{}: {warning}", outcome.name));
        }
        if let Err(e) = &outcome.service {
            log.error(&anyhow!("converting \"{}\": {e}", outcome.name));
        }
    }
    Ok(made)
}

fn merge_dropins(dirs: &[PathBuf], file: &mut Quadlet, log: &mut Log) -> Result<()> {
    for path in dropins(dirs, Path::new(&file.path), &file.name, log)? {
        log.debug(|| format!("Loading source drop-in file {}", path.display()));
        file.unit.merge(&parse(&path)?);
    }
    Ok(())
}

/// The directory of the manager and those below it, but the drop-in
/// directories: links are followed, each directory comes once.
pub(crate) fn directories(kind: Kind, log: &mut Log) -> Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    match std::env::var_os("QUADLET_UNIT_DIRS").filter(|d| !d.is_empty()) {
        Some(dirs) => {
            for dir in std::env::split_paths(&dirs) {
                if !dir.is_absolute() {
                    log.write(&format!("{} not a valid file path", dir.display()));
                    break;
                }
                descend(&dir, &mut found, &mut seen, log);
            }
        }
        None => descend(&kind.dir()?, &mut found, &mut seen, log),
    }
    Ok(found)
}

fn descend(path: &Path, found: &mut Vec<PathBuf>, seen: &mut HashSet<PathBuf>, log: &mut Log) {
    let entries = fs::canonicalize(path).and_then(|path| {
        if path.as_os_str().as_encoded_bytes().ends_with(b".d")
            || !fs::metadata(&path)?.is_dir()
            || !seen.insert(path.clone())
        {
            return Ok(Vec::new());
        }
        found.push(path.clone());
        read_dir(&path)
    });
    match entries {
        Ok(entries) => {
            for entry in entries {
                descend(&entry, found, seen, log);
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => log.debug(|| format!("cannot read {}: {e}", path.display())),
    }
}

/// The paths of what a directory holds, sorted; none without the directory.
pub(crate) fn read_dir(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let entries = match fs::read_dir(dir) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        entries => entries?,
    };
    let mut paths = entries
        .map(|e| e.map(|e| e.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    paths.sort();
    Ok(paths)
}

/// As `read_dir`, an error told.
fn listed(dir: &Path, log: &mut Log) -> Vec<PathBuf> {
    read_dir(dir).unwrap_or_else(|e| {
        log.error(&anyhow!("error reading directory {}: {e}", dir.display()));
        Vec::new()
    })
}

/// The unit file PATH.  A link to `/dev/null` is an empty one, which hides
/// another of its name; what is no regular file is not opened, as a FIFO
/// would stop the boot.
fn parse(path: &Path) -> Result<Unit> {
    let read = || {
        let real = fs::canonicalize(path)?;
        if real == Path::new("/dev/null") {
            return Ok(Unit::default());
        }
        ensure!(fs::metadata(&real)?.is_file(), "not a regular file");
        Unit::parse(&text(&fs::read(&real)?)?).map_err(anyhow::Error::msg)
    };
    read().with_context(|| format!("error loading {}", path.display()))
}

/// The text of a unit file.  Only a comment may have bytes that are not
/// UTF-8, which are replaced: systemd ignores such a line.
fn text(bytes: &[u8]) -> Result<String> {
    let mut text = String::new();
    for (i, line) in bytes.split_inclusive(|b| *b == b'\n').enumerate() {
        let comment = matches!(line.trim_ascii_start().first(), Some(b'#' | b';'));
        match std::str::from_utf8(line) {
            Ok(line) => text.push_str(line),
            Err(_) if comment => text.push_str(&String::from_utf8_lossy(line)),
            Err(_) => bail!("line {} is not UTF-8", i + 1),
        }
    }
    Ok(text)
}

/// The Quadlet files of the directories.  The first one of a name counts,
/// also with an error: another may lack what that one says.
fn load(dirs: &[PathBuf], log: &mut Log) -> Vec<Quadlet> {
    let mut files = Vec::new();
    let mut seen = HashSet::new();
    for path in dirs.iter().flat_map(|d| listed(d, log)).collect::<Vec<_>>() {
        if !crate::is_quadlet(&path) {
            continue;
        }
        let Some(name) = path.file_name().map(|n| n.to_string_lossy().into_owned()) else {
            continue;
        };
        if !seen.insert(name.clone()) {
            continue;
        }
        let shown = path.to_string_lossy().into_owned();
        log.debug(|| format!("Loading source unit file {shown}"));
        let read = match path.to_str() {
            Some(_) => parse(&path),
            None => Err(anyhow!("the path {shown} is not UTF-8")),
        };
        let (unit, error) = match read {
            Ok(unit) => (unit, None),
            Err(e) => (Unit::default(), Some(format!("{e:#}"))),
        };
        files.push(Quadlet {
            name,
            path: shown,
            unit,
            error,
        });
    }
    files
}

/// Add the instances of the templates that have only a directory of
/// drop-ins (`web@blue.container.d` with `web@.container`).
fn instances(dirs: &[PathBuf], files: &mut Vec<Quadlet>, log: &mut Log) {
    let mut names: HashMap<String, usize> = files
        .iter()
        .enumerate()
        .map(|(i, f)| (f.name.clone(), i))
        .collect();
    for path in dirs.iter().flat_map(|d| listed(d, log)).collect::<Vec<_>>() {
        let Some(name) = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_suffix(".d"))
        else {
            continue;
        };
        let Some(kind) = core::Kind::of(name) else {
            continue;
        };
        let Some((base, instance)) = core::template_parts(name) else {
            continue;
        };
        if base.is_empty() || matches!(instance, "" | ".") || names.contains_key(name) {
            continue;
        }
        let Some(&template) = names.get(&format!("{base}@.{}", kind.extension())) else {
            continue;
        };
        match fs::metadata(&path) {
            Ok(m) if m.is_dir() => {}
            Err(e) if e.kind() != ErrorKind::NotFound => {
                log.error(&anyhow!("reading {}: {e}", path.display()));
                continue;
            }
            _ => continue,
        }
        let file = Quadlet {
            name: name.to_owned(),
            path: files[template].path.clone(),
            unit: files[template].unit.clone(),
            error: files[template].error.clone(),
        };
        log.debug(|| format!("Loading instance {name} from template {}", file.path));
        names.insert(name.to_owned(), files.len());
        files.push(file);
    }
}

/// The drop-in files of the Quadlet file PATH of the name NAME, in the order
/// they are merged, that of their names.  Their directories
/// (`core::dropin_dirs`) are looked for in DIRS and beside the file (what it
/// is a link to); a file of a more specific directory replaces one of its
/// name.  What has the name of such a directory and is none is told: it
/// has no drop-in to miss.
pub(crate) fn dropins(
    dirs: &[PathBuf],
    path: &Path,
    name: &str,
    log: &mut Log,
) -> Result<Vec<PathBuf>> {
    let real = fs::canonicalize(path).unwrap_or_else(|_| path.to_owned());
    let beside = real.parent().map(Path::to_owned);
    let mut seen = HashSet::new();
    let mut found: BTreeMap<OsString, PathBuf> = BTreeMap::new();
    for dropin in core::dropin_dirs(name) {
        for base in dirs.iter().chain(&beside) {
            let dir = base.join(&dropin);
            if !seen.insert(dir.clone()) {
                continue;
            }
            let files = match read_dir(&dir) {
                Err(e) if e.kind() == ErrorKind::NotADirectory => {
                    log.error(&anyhow!("{}: {e}", dir.display()));
                    continue;
                }
                files => files.with_context(|| format!("error reading {}", dir.display()))?,
            };
            for file in files {
                if file.extension().is_some_and(|e| e == "conf") {
                    if let Some(name) = file.file_name() {
                        found.entry(name.to_owned()).or_insert(file);
                    }
                }
            }
        }
    }
    Ok(found.into_values().collect())
}

/// Write the service, whole or not at all.
fn write(output: &Path, service: &mut Service) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let made_by = format!("Automatically generated by {NAME}");
    service.unit.header(&[&made_by, ""]);
    let mut file = tempfile::Builder::new()
        .prefix(".tmp-")
        .permissions(fs::Permissions::from_mode(0o644))
        .tempfile_in(output)?;
    file.write_all(service.unit.to_string().as_bytes())?;
    file.persist(output.join(&service.name))?;
    Ok(())
}

/// Make the links that `systemctl enable` makes for the `[Install]` of a
/// unit, which it cannot do for a generated one.
fn enable(output: &Path, service: &Service, log: &mut Log) {
    let mut links = Vec::new();
    for alias in service.unit.names("Install", "Alias") {
        links.push(PathBuf::from(alias));
    }
    // a template is wanted by its default instance, if it has one
    let name = match core::template_parts(&service.name) {
        Some((base, "")) => service
            .unit
            .get("Install", "DefaultInstance")
            .map(|instance| format!("{base}@{instance}.service")),
        _ => Some(service.name.clone()),
    };
    if let Some(name) = name {
        for (key, dir) in [
            ("WantedBy", "wants"),
            ("RequiredBy", "requires"),
            ("UpheldBy", "upholds"),
        ] {
            for unit in service.unit.names("Install", key) {
                if !unit.contains('/') {
                    links.push(PathBuf::from(format!("{unit}.{dir}/{name}")));
                }
            }
        }
    }
    for link in links {
        log.debug(|| format!("Creating symlink {}", link.display()));
        if let Err(e) = make_link(output, &link, &service.name) {
            log.error(&e.context(format!("cannot make the link {}", link.display())));
        }
    }
}

/// Make LINK, a path below OUTPUT, a link to the service NAME there.
fn make_link(output: &Path, link: &Path, name: &str) -> Result<()> {
    let mut parts = Vec::new();
    for part in link.components() {
        match part {
            Component::Normal(part) => parts.push(part),
            Component::CurDir => {}
            _ => bail!("not a path below the directory of the units"),
        }
    }
    ensure!(!parts.is_empty(), "not the name of a unit");
    // an alias that is the name of the unit
    if parts == [name] {
        return Ok(());
    }
    let target = PathBuf::from("../".repeat(parts.len() - 1)).join(name);
    let path = output.join(link);
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    match fs::remove_file(&path) {
        Err(e) if e.kind() != ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    std::os::unix::fs::symlink(target, &path)?;
    Ok(())
}
