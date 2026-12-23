// SPDX-License-Identifier: Apache-2.0
//! The translation of the files, one function for each type.

use crate::keys::{stem, Kind, KINDS, QUADLET, REFUSED};
use crate::unit::Unit;
use crate::words::{csv_fields, csv_line, join, quote_path, split, Split};
use std::collections::HashMap;

const UNIT: &str = "Unit";
const SERVICE: &str = "Service";

/// The keys of `[Unit]` that name other units, which may be Quadlet files.
const DEPENDENCIES: [&str; 15] = [
    "After",
    "Before",
    "BindsTo",
    "Conflicts",
    "OnFailure",
    "OnSuccess",
    "PartOf",
    "PropagatesReloadTo",
    "PropagatesStopTo",
    "ReloadPropagatedFrom",
    "Requires",
    "Requisite",
    "StopPropagatedFrom",
    "Upholds",
    "Wants",
];

/// A Quadlet file, its drop-ins merged.
pub struct Quadlet {
    /// The name of the file, which decides the type and the names of what
    /// it makes.
    pub name: String,
    /// Where the file is: its relative paths start there.
    pub path: String,
    pub unit: Unit,
    /// What is wrong with the file already (a drop-in that cannot be read):
    /// it makes no service.
    pub error: Option<String>,
}

/// A systemd service.
pub struct Service {
    /// The name of its file.
    pub name: String,
    pub unit: Unit,
}

/// What a Quadlet file became.
pub struct Outcome {
    pub name: String,
    pub path: String,
    pub warnings: Vec<String>,
    pub service: Result<Service, String>,
}

pub struct Options<'a> {
    /// The path of the program the services run.
    pub velarx: &'a str,
    /// The services are for a user manager.
    pub user: bool,
    /// Whether a file exists (the device of `AddDevice=-PATH`).
    pub exists: &'a dyn Fn(&str) -> bool,
}

/// What the other files need to know of one.
struct Info {
    /// The service, without `.service`.
    service: String,
    /// The name of what the service makes; empty: not known.
    resource: String,
    /// The services of the containers that start with a pod.
    containers: Vec<String>,
    /// The file has an error: there is no service.
    failed: bool,
}

type Infos = HashMap<String, Info>;

/// Translate the files, whose names are all different.  A file that names
/// one with an error has an error too: they are translated again until no
/// other has one, as one may name another that comes after it.
pub fn translate(mut files: Vec<Quadlet>, options: &Options) -> Vec<Outcome> {
    files.sort_by_key(|f| Kind::of(&f.name).and_then(|k| KINDS.iter().position(|o| *o == k)));
    let mut failed: HashMap<String, (Vec<String>, String)> = HashMap::new();
    loop {
        let before = failed.len();
        let mut infos: Infos = files
            .iter()
            .filter_map(|f| Some((f.name.clone(), Info::new(Kind::of(&f.name)?, f))))
            .collect();
        for name in failed.keys() {
            if let Some(info) = infos.get_mut(name) {
                info.failed = true;
            }
        }
        let mut made = HashMap::new();
        for file in &files {
            if failed.contains_key(&file.name) {
                continue;
            }
            let mut warnings = Vec::new();
            let service = match Kind::of(&file.name) {
                Some(kind) => Conversion::new(kind, file, options, &mut infos, &mut warnings)
                    .and_then(Conversion::run),
                None => Err("not a type of Quadlet file".into()),
            };
            match service {
                Ok(service) => {
                    made.insert(file.name.clone(), (warnings, service));
                }
                Err(e) => {
                    if let Some(info) = infos.get_mut(&file.name) {
                        info.failed = true;
                    }
                    failed.insert(file.name.clone(), (warnings, e));
                }
            }
        }
        if failed.len() > before {
            continue;
        }
        return files
            .into_iter()
            .filter_map(|file| {
                let (warnings, service) = match failed.remove(&file.name) {
                    Some((warnings, e)) => (warnings, Err(e)),
                    None => {
                        let (warnings, service) = made.remove(&file.name)?;
                        (warnings, Ok(service))
                    }
                };
                Some(Outcome {
                    name: file.name,
                    path: file.path,
                    warnings,
                    service,
                })
            })
            .collect();
    }
}

impl Info {
    fn new(kind: Kind, file: &Quadlet) -> Self {
        Self {
            service: service_name(kind, file),
            resource: known_resource(kind, file),
            containers: Vec::new(),
            failed: false,
        }
    }
}

fn service_name(kind: Kind, file: &Quadlet) -> String {
    if let Some(name) = file.unit.text(kind.group(), "ServiceName") {
        return name.to_owned();
    }
    let stem = stem(&file.name);
    match stem.strip_suffix('@') {
        Some(template) => format!("{template}{}@", kind.suffix()),
        None => format!("{stem}{}", kind.suffix()),
    }
}

/// The name of what the service makes when it is known before the file is
/// translated: files of one type, or of two types that name each other,
/// need it in any order.
fn known_resource(kind: Kind, file: &Quadlet) -> String {
    match kind {
        Kind::Container => {
            // (`%N` is the only specifier known here)
            let name = container_name(file).replace("%N", &service_name(kind, file));
            if name.contains('%') {
                String::new()
            } else {
                name
            }
        }
        Kind::Build => {
            let tags = file.unit.all(kind.group(), "ImageTag");
            tags.first().copied().unwrap_or("").to_owned()
        }
        Kind::Pod => match file.unit.text(kind.group(), "PodName") {
            Some(name) => name.to_owned(),
            None => default_name(file),
        },
        _ => String::new(),
    }
}

/// The name of a pod, a network or a volume whose file gives none.  That of
/// a template has the instance (`%i`), which an instance with a file has in
/// words: the `%i` of its service, and of one that names it, is another.
fn default_name(file: &Quadlet) -> String {
    let stem = literal(stem(&file.name));
    match stem.split_once('@') {
        None => format!("systemd-{stem}"),
        Some((base, "")) => format!("systemd-{base}-%i"),
        Some((base, instance)) => format!("systemd-{base}-{instance}"),
    }
}

fn container_name(file: &Quadlet) -> &str {
    let name = file.unit.text(Kind::Container.group(), "ContainerName");
    name.unwrap_or(if file.name.contains('@') {
        "systemd-%p_%i"
    } else {
        "systemd-%N"
    })
}

/// The translation of one file.
struct Conversion<'a> {
    kind: Kind,
    file: &'a Quadlet,
    options: &'a Options<'a>,
    infos: &'a mut Infos,
    warnings: &'a mut Vec<String>,
    /// The service so far.
    service: Service,
}

/// A command of velarx.
struct Command(Vec<String>);

impl Command {
    fn add<S: Into<String>>(&mut self, words: impl IntoIterator<Item = S>) {
        self.0.extend(words.into_iter().map(Into::into));
    }

    fn option(&mut self, name: &str, value: impl Into<String>) {
        self.0.push(name.to_owned());
        self.0.push(value.into());
    }

    fn flag(&mut self, name: &str, on: bool) {
        self.0.push(if on {
            name.to_owned()
        } else {
            format!("{name}=false")
        });
    }
}

impl<'a> Conversion<'a> {
    /// The service with what every type has.
    fn new(
        kind: Kind,
        file: &'a Quadlet,
        options: &'a Options<'a>,
        infos: &'a mut Infos,
        warnings: &'a mut Vec<String>,
    ) -> Result<Self, String> {
        if let Some(e) = &file.error {
            return Err(e.clone());
        }
        // (they would be more lines of the service)
        if file.path.contains(char::is_control) || file.name.contains(char::is_control) {
            return Err("a control character in the path of the file".into());
        }
        for key in ["User", "Group", "DynamicUser"] {
            if file.unit.last(SERVICE, key).is_some() {
                warnings.push(format!(
                    "Warning: using key {key} in the Service group is not supported - use at your own risk"
                ));
            }
        }
        for (group, known) in [(kind.group(), kind.keys()), ("Quadlet", QUADLET)] {
            if let Some(key) = file.unit.keys(group).find(|key| !known.contains(key)) {
                return Err(format!(
                    "unsupported key '{key}' in group '{group}' in {}",
                    file.path
                ));
            }
        }
        for (key, option, why) in REFUSED {
            if !file.unit.all(kind.group(), key).is_empty() {
                return Err(refused(kind, file, key, option, why));
            }
        }
        // (`no` is what velarx does)
        if kind == Kind::Container
            && file.unit.boolean(kind.group(), "SecurityLabelNested") == Some(true)
        {
            return Err(refused(
                kind,
                file,
                "SecurityLabelNested",
                "--security-opt label=nested",
                "velarx gives no SELinux file system to a container",
            ));
        }
        let name = &infos[&file.name].service;
        if name.is_empty() || name.contains('/') {
            return Err(format!("invalid ServiceName '{name}'"));
        }
        let service = Service {
            name: format!("{name}.service"),
            unit: file.unit.clone(),
        };
        let mut this = Self {
            kind,
            file,
            options,
            infos,
            warnings,
            service,
        };
        this.mounts_dependency()?;
        this.dependencies()?;
        for key in ["Alias", "WantedBy", "RequiredBy", "UpheldBy"] {
            this.names_in("Install", key);
        }
        if file.unit.boolean("Quadlet", "DefaultDependencies") != Some(false) {
            // the user manager has no network-online.target: the service
            // waits for that of the system
            let network = if options.user {
                "velarx-user-wait-network-online.service"
            } else {
                "network-online.target"
            };
            this.service.unit.prepend(UNIT, "After", network);
            this.service.unit.prepend(UNIT, "Wants", network);
        }
        let unit = &mut this.service.unit;
        unit.add(UNIT, "SourcePath", literal(&file.path));
        unit.add(UNIT, "RequiresMountsFor", "%t/containers");
        // (systemd ignores the groups that start with `X-`)
        for group in [kind.group(), "Quadlet"] {
            unit.rename(group, &format!("X-{group}"));
        }
        Ok(this)
    }

    fn run(mut self) -> Result<Service, String> {
        match self.kind {
            Kind::Artifact => self.artifact()?,
            Kind::Image => self.image()?,
            Kind::Network => self.network()?,
            Kind::Volume => self.volume()?,
            Kind::Build => self.build()?,
            Kind::Container => self.container()?,
            Kind::Kube => self.kube()?,
            Kind::Pod => self.pod()?,
        }
        Ok(self.service)
    }

    /// Name the services of the Quadlet files that the keys of `[Unit]` name.
    fn dependencies(&mut self) -> Result<(), String> {
        for key in DEPENDENCIES {
            let mut found = false;
            let mut units = self.names_in(UNIT, key);
            for unit in &mut units {
                if Kind::of(unit).is_some() {
                    let info = self.info(unit, || {
                        format!("unable to translate dependency for {unit}")
                    })?;
                    *unit = format!("{}.service", info.service);
                    found = true;
                }
            }
            if found {
                self.service.unit.unset(UNIT, key);
                self.service.unit.add(UNIT, key, units.join(" "));
            }
        }
        Ok(())
    }

    // ---- the values of the file ----

    /// The value of a key of the group of the type; empty: none.
    fn text(&self, key: &str) -> Option<&'a str> {
        self.file.unit.text(self.kind.group(), key)
    }

    /// As `text`, but an empty value is one.
    fn get(&self, key: &str) -> Option<&'a str> {
        self.file.unit.get(self.kind.group(), key)
    }

    fn boolean(&self, key: &str) -> Option<bool> {
        self.file.unit.boolean(self.kind.group(), key)
    }

    fn all(&self, key: &str) -> Vec<&'a str> {
        self.file.unit.all(self.kind.group(), key)
    }

    fn split(&mut self, key: &str, value: &str, how: Split) -> Vec<String> {
        split(value, how).unwrap_or_else(|e| {
            let warning = format!("{key}={value} is ignored: {e}");
            if !self.warnings.contains(&warning) {
                self.warnings.push(warning);
            }
            Vec::new()
        })
    }

    /// The words of every value of a key that is a list of names.
    fn names(&mut self, key: &str) -> Vec<String> {
        self.names_in(self.kind.group(), key)
    }

    fn names_in(&mut self, group: &str, key: &str) -> Vec<String> {
        let file = self.file;
        for value in file.unit.all(group, key) {
            // for its warning
            self.split(key, value, Split::List);
        }
        file.unit.names(group, key)
    }

    /// The words of every value of a key, split as a command line.
    fn args(&mut self, key: &str) -> Vec<String> {
        let mut args = Vec::new();
        for value in self.all(key) {
            args.extend(self.split(key, value, Split::Args));
        }
        args
    }

    /// As `args`, for a key whose words are things: an empty one is none.
    fn items(&mut self, key: &str) -> Vec<String> {
        let mut items = self.args(key);
        items.retain(|i| !i.is_empty());
        items
    }

    /// The words of the last value of a key.
    fn command_line(&mut self, key: &str) -> Vec<String> {
        match self.file.unit.last(self.kind.group(), key) {
            Some(value) => self.split(key, value, Split::Args),
            None => Vec::new(),
        }
    }

    fn number(&self, key: &str) -> Result<Option<u32>, String> {
        self.text(key)
            .map(|v| number(v).ok_or_else(|| format!("the value '{v}' of {key} is not a number")))
            .transpose()
    }

    /// `path`, from the directory of the file when it is relative.  One that
    /// starts with a specifier is as it is: only systemd knows it.
    fn absolute(&self, path: &str) -> String {
        if is_specifier(path) || path.starts_with('/') {
            path.to_owned()
        } else {
            clean(&format!("{}/{path}", parent(&literal(&self.file.path))))
        }
    }

    /// A YAML file, or the address of one.
    fn yaml(&self, path: &str) -> String {
        if is_web(path) {
            path.to_owned()
        } else {
            self.absolute(path)
        }
    }

    // ---- the parts of a command ----

    /// velarx with the global options of the file.
    fn velarx(&mut self) -> Command {
        let mut command = Command(vec![literal(self.options.velarx)]);
        command.add(self.args("GlobalArgs"));
        command
    }

    fn exec(&mut self, key: &str, command: &Command) {
        self.service.unit.add(SERVICE, key, join(&command.0));
    }

    /// An option for the value of each key that has one.
    fn texts(&self, command: &mut Command, keys: &[(&str, &str)]) {
        for (key, option) in keys {
            if let Some(value) = self.text(key) {
                command.option(option, value);
            }
        }
    }

    /// An option for every value of each key.
    fn lists(&self, command: &mut Command, keys: &[(&str, &str)]) {
        for (key, option) in keys {
            for value in self.all(key) {
                command.option(option, value);
            }
        }
    }

    fn booleans(&self, command: &mut Command, keys: &[(&str, &str)]) {
        for (key, option) in keys {
            if let Some(on) = self.boolean(key) {
                command.flag(option, on);
            }
        }
    }

    /// An option for each NAME=VALUE of the keys, sorted, the last one of a
    /// name.
    fn pairs(&mut self, command: &mut Command, keys: &[(&str, &str)]) {
        for (key, option) in keys {
            let mut pairs = std::collections::BTreeMap::new();
            for word in self.items(key) {
                let name = word.split('=').next().unwrap_or("").to_owned();
                pairs.insert(name, word);
            }
            for word in pairs.into_values() {
                command.option(option, word);
            }
        }
    }

    fn free_args(&mut self, command: &mut Command) {
        command.add(self.args("PodmanArgs"));
    }

    fn log_options(&mut self, command: &mut Command) {
        self.texts(command, &[("LogDriver", "--log-driver")]);
        for option in self.names("LogOpt") {
            command.option("--log-opt", option);
        }
    }

    // ---- other files ----

    fn after(&mut self, binding: &str, service: &str) {
        let service = format!("{service}.service");
        self.service.unit.add(UNIT, binding, &service);
        self.service.unit.add(UNIT, "After", service);
    }

    /// What is known of the file NAME, which has no error; `missing` is the
    /// error without such a file.
    fn info(&self, name: &str, missing: impl FnOnce() -> String) -> Result<&Info, String> {
        let info = self.infos.get(name).ok_or_else(missing)?;
        if info.failed {
            return Err(format!("{name} has an error"));
        }
        Ok(info)
    }

    /// The name of what the file NAME makes; the service starts after that
    /// of the file.
    fn resource(&mut self, name: &str, what: &str) -> Result<String, String> {
        let info = self.info(name, || {
            format!("requested Quadlet {what} {name} was not found")
        })?;
        if info.resource.is_empty() {
            return Err(format!("cannot get the resource name of {name}"));
        }
        let (service, resource) = (info.service.clone(), info.resource.clone());
        self.after("Requires", &service);
        Ok(resource)
    }

    fn set_resource(&mut self, name: String) {
        if let Some(info) = self.infos.get_mut(&self.file.name) {
            info.resource = name;
        }
    }

    /// The name of a network or a volume: `key`, else one made of the name
    /// of the file.
    fn resource_name(&self, key: &str) -> String {
        match self.text(key) {
            Some(name) => name.to_owned(),
            None => default_name(self.file),
        }
    }

    fn image_name(&mut self, image: &str) -> Result<String, String> {
        match Kind::of(image) {
            Some(Kind::Build | Kind::Image) => self.resource(image, "image"),
            _ => Ok(image.to_owned()),
        }
    }

    fn warn_short_name(&mut self) {
        let Some(image) = self.text("Image") else {
            return;
        };
        let is_id = image.starts_with("sha256:")
            || (image.len() == 64 && image.bytes().all(|b| b.is_ascii_hexdigit()));
        let has_registry = image
            .split_once('/')
            .is_some_and(|(host, _)| host.contains(['.', ':']) || host == "localhost");
        if !is_id && !has_registry && !matches!(Kind::of(image), Some(Kind::Build | Kind::Image)) {
            self.warnings.push(format!(
                "Warning: {} specifies the image \"{image}\" which not a fully qualified image name. \
                 This is not ideal for performance and security reasons.",
                self.file.name
            ));
        }
    }

    fn networks(&mut self, command: &mut Command) -> Result<(), String> {
        for network in self.all("Network") {
            let (name, options) = match network.split_once(':') {
                Some((name, options)) => (name, Some(options)),
                None => (network, None),
            };
            let value = match Kind::of(name) {
                Some(Kind::Network) => {
                    let resource = self.resource(name, "unit")?;
                    match options {
                        Some(options) => format!("{resource}:{options}"),
                        None => resource,
                    }
                }
                Some(Kind::Container) => {
                    let resource = self.resource(name, "unit")?;
                    if options.is_some() {
                        return Err("extra options are not supported when joining another container's network".into());
                    }
                    format!("container:{resource}")
                }
                _ => network.to_owned(),
            };
            command.option("--network", value);
        }
        Ok(())
    }

    /// The key that makes the service need the mount of a path, none for no
    /// dependency.
    fn mounts_dependency(&self) -> Result<Option<&'static str>, String> {
        let Some(value) = self.file.unit.get("Quadlet", "SetMountsDependency") else {
            return Ok(Some("RequiresMountsFor"));
        };
        match value.to_ascii_lowercase().as_str() {
            "requires" => Ok(Some("RequiresMountsFor")),
            "wants" => Ok(Some("WantsMountsFor")),
            "none" => Ok(None),
            _ => Err(format!(
                "unsupported value for SetMountsDependency: {value}"
            )),
        }
    }

    fn needs_mount(&mut self, path: &str) -> Result<(), String> {
        if let Some(key) = self.mounts_dependency()? {
            if path.contains(char::is_control) {
                return Err(format!("a control character in the path {path:?}"));
            }
            self.service.unit.add(UNIT, key, quote_path(path));
        }
        Ok(())
    }

    /// The source of a volume or a mount: a path, the name of a file, or a
    /// name.
    fn source(&mut self, source: &str, images: bool) -> Result<String, String> {
        let source = if source.starts_with('.') {
            self.absolute(source)
        } else {
            source.to_owned()
        };
        if source.starts_with('/') {
            self.needs_mount(&source)?;
            return Ok(source);
        }
        match Kind::of(&source) {
            Some(Kind::Volume | Kind::Artifact) => self.resource(&source, "source"),
            Some(Kind::Image) if images => self.resource(&source, "source"),
            _ => Ok(source),
        }
    }

    fn volumes(&mut self, command: &mut Command) -> Result<(), String> {
        for volume in self.all("Volume") {
            let value = match volume.split_once(':') {
                None => volume.to_owned(),
                Some(("", rest)) => rest.split(':').next().unwrap_or("").to_owned(),
                Some((source, rest)) => format!("{}:{rest}", self.source(source, false)?),
            };
            command.option("-v", value);
        }
        Ok(())
    }

    fn mount(&mut self, mount: &str) -> Result<String, String> {
        let mut fields =
            csv_fields(mount).map_err(|e| format!("invalid mount format '{mount}': {e}"))?;
        let kind = fields.iter().position(|f| {
            f.strip_prefix("type=")
                .is_some_and(|kind| !kind.contains('='))
        });
        let kind = match kind {
            Some(at) => fields.remove(at),
            None => "type=volume".to_owned(),
        };
        let name = &kind["type=".len()..];
        if !matches!(name, "volume" | "bind" | "glob" | "image" | "artifact") {
            return Ok(mount.to_owned());
        }
        let mut found = None;
        for (at, field) in fields.iter().enumerate() {
            let (key, value) = match field.split_once('=') {
                Some((key, value)) => (key, Some(value)),
                None => (field.as_str(), None),
            };
            if matches!(key, "source" | "src") {
                let value = value.ok_or("source parameter does not include a value")?;
                found = Some((at, value.to_owned()));
            }
        }
        match found {
            Some((at, source)) if !source.is_empty() => {
                fields[at] = format!("source={}", self.source(&source, true)?);
            }
            _ if name != "volume" => {
                return Err(format!(
                    "source parameter is required for mount type {name}"
                ));
            }
            _ => {}
        }
        fields.insert(0, kind);
        Ok(csv_line(&fields))
    }

    fn user_namespace(&mut self, command: &mut Command) -> Result<(), String> {
        let before = command.0.len();
        self.texts(command, &[("UserNS", "--userns")]);
        for (key, option) in [("UIDMap", "--uidmap"), ("GIDMap", "--gidmap")] {
            for map in self.names(key) {
                command.option(option, map);
            }
        }
        self.texts(
            command,
            &[("SubUIDMap", "--subuidname"), ("SubGIDMap", "--subgidname")],
        );
        if command.0.len() > before {
            let remap = ["RemapUid", "RemapGid", "RemapUsers"];
            if remap.iter().any(|key| self.get(key).is_some()) {
                return Err(
                    "deprecated Remap keys are set along with explicit mapping keys".into(),
                );
            }
            return Ok(());
        }
        let (uids, gids) = (self.names("RemapUid"), self.names("RemapGid"));
        let mut namespace = Vec::new();
        let how = self.get("RemapUsers").unwrap_or("");
        match how {
            "" if !uids.is_empty() => return Err("UidMap set without RemapUsers".into()),
            "" if !gids.is_empty() => return Err("GidMap set without RemapUsers".into()),
            "" => return Ok(()),
            "manual" if self.kind == Kind::Kube => {
                return Err("RemapUsers=manual is not supported".into())
            }
            "manual" => {
                for map in uids {
                    command.option("--uidmap", map);
                }
                for map in gids {
                    command.option("--gidmap", map);
                }
                return Ok(());
            }
            "auto" => {
                namespace.extend(uids.iter().map(|m| format!("uidmapping={m}")));
                namespace.extend(gids.iter().map(|m| format!("gidmapping={m}")));
                match self.number("RemapUidSize") {
                    Ok(None | Some(0)) => {}
                    Ok(Some(size)) => namespace.push(format!("size={size}")),
                    Err(e) => self.warnings.push(format!("{e}: it is ignored")),
                }
            }
            "keep-id" => {
                for (ids, name) in [(&uids, "UID"), (&gids, "GID")] {
                    if ids.len() > 1 {
                        return Err(format!(
                            "RemapUsers=keep-id supports only a single value for {name} mapping"
                        ));
                    }
                }
                namespace.extend(uids.iter().map(|m| format!("uid={m}")));
                namespace.extend(gids.iter().map(|m| format!("gid={m}")));
            }
            _ => return Err(format!("unsupported RemapUsers option '{how}'")),
        }
        let value = if namespace.is_empty() {
            how.to_owned()
        } else {
            format!("{how}:{}", namespace.join(","))
        };
        command.option("--userns", value);
        Ok(())
    }

    // ---- the parts of a service ----

    fn service_key(&self, key: &str) -> Option<&str> {
        self.service.unit.get(SERVICE, key)
    }

    fn service_default(&mut self, key: &str, value: &str) {
        if self.service_key(key).is_none() {
            self.service.unit.set(SERVICE, key, value);
        }
    }

    /// The service of a command that ends.
    fn oneshot(&mut self, remains: bool) {
        self.service_default("SyslogIdentifier", "%N");
        self.service_default("Type", "oneshot");
        if remains {
            self.service_default("RemainAfterExit", "yes");
        }
    }

    /// The kill mode of a service whose main process is a monitor, which
    /// stops the container itself.
    fn kill_mode(&mut self) -> Result<(), String> {
        match self.service_key("KillMode") {
            Some("mixed" | "control-group") => {}
            Some(mode) => return Err(format!("invalid KillMode '{mode}'")),
            None => self.service.unit.set(SERVICE, "KillMode", "mixed"),
        }
        Ok(())
    }

    /// Whether the service tells when it is ready: not a `oneshot` one.
    fn notifies(&self) -> Result<bool, String> {
        match self.service_key("Type") {
            Some("oneshot") => Ok(false),
            Some("notify") | None => Ok(true),
            Some(kind) => Err(format!("invalid service Type '{kind}'")),
        }
    }

    fn set_notify(&mut self) {
        self.service.unit.set(SERVICE, "Type", "notify");
        self.service.unit.set(SERVICE, "NotifyAccess", "all");
    }

    /// The environment that tells `velarx auto-update` which unit to restart.
    fn name_the_unit(&mut self) {
        self.service
            .unit
            .add(SERVICE, "Environment", "PODMAN_SYSTEMD_UNIT=%n");
    }

    /// Set the working directory of the service as `SetWorkingDirectory`
    /// says, and return the build context when it names one.
    fn working_directory(&mut self) -> Result<Option<&'a str>, String> {
        let Some(value) = self.text("SetWorkingDirectory") else {
            return Ok(None);
        };
        let mut context = None;
        let beside = match (value.to_ascii_lowercase().as_str(), self.kind) {
            ("unit", _) => literal(&self.file.path),
            ("yaml", Kind::Kube) => match self.names("Yaml").as_slice() {
                [yaml] if is_web(yaml) => {
                    return Err(format!(
                        "SetWorkingDirectory=yaml needs a file: Yaml={yaml} is an address"
                    ))
                }
                [yaml] => yaml.clone(),
                _ => return Err(
                    "SetWorkingDirectory=yaml is only supported when a single Yaml key is provided"
                        .into(),
                ),
            },
            ("yaml", _) => {
                return Err(format!(
                    "SetWorkingDirectory={value} is only supported in .kube files"
                ))
            }
            ("file", Kind::Build) => self.text("File").ok_or("no File key specified")?.to_owned(),
            ("file", _) => {
                return Err(format!(
                    "SetWorkingDirectory={value} is only supported in .build files"
                ))
            }
            (_, Kind::Build) => {
                context = Some(value);
                if value.starts_with('/') || is_url(value) {
                    return Ok(context);
                }
                literal(&self.file.path)
            }
            _ => {
                return Err(format!(
                    "unsupported value for SetWorkingDirectory: {value}"
                ))
            }
        };
        // (one that the file gives in [Service] stays)
        if self
            .service
            .unit
            .text(SERVICE, "WorkingDirectory")
            .is_some()
        {
            return Ok(None);
        }
        let directory = parent(&self.absolute(&beside));
        self.service
            .unit
            .add(SERVICE, "WorkingDirectory", directory);
        Ok(context)
    }

    // ---- the types ----

    fn artifact(&mut self) -> Result<(), String> {
        let artifact = self.text("Artifact").ok_or("no Artifact key specified")?;
        let mut command = self.velarx();
        command.add(["artifact", "pull"]);
        self.texts(
            &mut command,
            &[
                ("AuthFile", "--authfile"),
                ("CertDir", "--cert-dir"),
                ("Creds", "--creds"),
                ("Retry", "--retry"),
                ("RetryDelay", "--retry-delay"),
            ],
        );
        self.booleans(
            &mut command,
            &[("Quiet", "--quiet"), ("TLSVerify", "--tls-verify")],
        );
        self.free_args(&mut command);
        command.add([artifact]);
        self.exec("ExecStart", &command);
        self.oneshot(true);
        self.set_resource(artifact.to_owned());
        Ok(())
    }

    fn image(&mut self) -> Result<(), String> {
        self.warn_short_name();
        let image = self.text("Image").ok_or("no Image key specified")?;
        let mut command = self.velarx();
        command.add(["image", "pull"]);
        self.texts(
            &mut command,
            &[
                ("Arch", "--arch"),
                ("AuthFile", "--authfile"),
                ("CertDir", "--cert-dir"),
                ("Creds", "--creds"),
                ("OS", "--os"),
                ("Policy", "--policy"),
                ("Variant", "--variant"),
                ("Retry", "--retry"),
                ("RetryDelay", "--retry-delay"),
            ],
        );
        self.booleans(
            &mut command,
            &[("AllTags", "--all-tags"), ("TLSVerify", "--tls-verify")],
        );
        self.free_args(&mut command);
        command.add([image]);
        self.exec("ExecStart", &command);
        self.oneshot(true);
        self.set_resource(self.text("ImageTag").unwrap_or(image).to_owned());
        Ok(())
    }

    fn network(&mut self) -> Result<(), String> {
        let name = self.resource_name("NetworkName");
        if self.boolean("NetworkDeleteOnStop") == Some(true) {
            let mut command = self.velarx();
            command.add(["network", "rm", &name]);
            self.exec("ExecStopPost", &command);
        }
        let mut command = self.velarx();
        command.add(["network", "create", "--ignore"]);
        self.booleans(
            &mut command,
            &[
                ("DisableDNS", "--disable-dns"),
                ("Internal", "--internal"),
                ("IPv6", "--ipv6"),
            ],
        );
        self.texts(
            &mut command,
            &[
                ("Driver", "--driver"),
                ("IPAMDriver", "--ipam-driver"),
                ("InterfaceName", "--interface-name"),
            ],
        );
        self.lists(&mut command, &[("DNS", "--dns")]);
        let subnets = self.all("Subnet");
        let (gateways, ranges) = (self.all("Gateway"), self.all("IPRange"));
        if subnets.is_empty() && !(gateways.is_empty() && ranges.is_empty()) {
            return Err("cannot set gateway or range without subnet".into());
        }
        if gateways.len() > subnets.len() {
            return Err("cannot set more gateways than subnets".into());
        }
        if ranges.len() > subnets.len() {
            return Err("cannot set more ranges than subnets".into());
        }
        for (i, subnet) in subnets.into_iter().enumerate() {
            command.option("--subnet", subnet);
            if let Some(gateway) = gateways.get(i) {
                command.option("--gateway", *gateway);
            }
            if let Some(range) = ranges.get(i) {
                command.option("--ip-range", *range);
            }
        }
        self.pairs(&mut command, &[("Options", "--opt"), ("Label", "--label")]);
        self.free_args(&mut command);
        command.add([&name]);
        self.exec("ExecStart", &command);
        self.oneshot(true);
        self.set_resource(name);
        Ok(())
    }

    fn volume(&mut self) -> Result<(), String> {
        self.warn_short_name();
        let name = self.resource_name("VolumeName");
        let mut command = self.velarx();
        command.add(["volume", "create", "--ignore"]);
        self.texts(
            &mut command,
            &[("UID", "--uid"), ("GID", "--gid"), ("Driver", "--driver")],
        );
        if self.text("Driver") == Some("image") {
            let image = self
                .text("Image")
                .ok_or("the key Image is mandatory when using the image driver")?;
            let image = self.image_name(image)?;
            command.option("--opt", format!("image={image}"));
        } else {
            let mut options = Vec::new();
            for (key, option) in [("User", "uid"), ("Group", "gid")] {
                // (the only name known here, as this reads no file of users)
                let id = match self.text(key) {
                    Some("root") => Some(0),
                    _ => self.number(key)?,
                };
                if let Some(id) = id {
                    options.push(format!("{option}={id}"));
                }
            }
            if let Some(copy) = self.boolean("Copy") {
                command.option("--opt", if copy { "copy" } else { "nocopy" });
            }
            let device = self.text("Device");
            if let Some(device) = device {
                command.option("--opt", format!("device={device}"));
            }
            if let Some(kind) = self.text("Type") {
                let device = device.ok_or("key Type can't be used without Device")?;
                command.option("--opt", format!("type={kind}"));
                if kind == "bind" {
                    self.needs_mount(device)?;
                }
            }
            options.extend(self.text("Options").map(str::to_owned));
            if !options.is_empty() {
                command.option("--opt", format!("o={}", options.join(",")));
            }
        }
        self.pairs(&mut command, &[("Label", "--label")]);
        self.free_args(&mut command);
        command.add([&name]);
        self.exec("ExecStart", &command);
        self.oneshot(false);
        self.set_resource(name);
        Ok(())
    }

    fn build(&mut self) -> Result<(), String> {
        if self.all("ImageTag").is_empty() {
            return Err("no ImageTag key specified".into());
        }
        let mut command = self.velarx();
        command.add(["build"]);
        // (the `=` has to be there: the value is optional)
        if let Some(pull) = self.text("Pull") {
            command.add([format!("--pull={pull}")]);
        }
        self.texts(
            &mut command,
            &[
                ("Arch", "--arch"),
                ("AuthFile", "--authfile"),
                ("IgnoreFile", "--ignorefile"),
                ("Target", "--target"),
                ("Variant", "--variant"),
                ("Retry", "--retry"),
                ("RetryDelay", "--retry-delay"),
            ],
        );
        self.booleans(
            &mut command,
            &[("TLSVerify", "--tls-verify"), ("ForceRM", "--force-rm")],
        );
        self.lists(
            &mut command,
            &[
                ("DNS", "--dns"),
                ("DNSOption", "--dns-option"),
                ("DNSSearch", "--dns-search"),
                ("GroupAdd", "--group-add"),
                ("ImageTag", "--tag"),
            ],
        );
        self.pairs(
            &mut command,
            &[
                ("BuildArg", "--build-arg"),
                ("Environment", "--env"),
                ("Label", "--label"),
                ("Annotation", "--annotation"),
            ],
        );
        self.networks(&mut command)?;
        for secret in self.items("Secret") {
            command.option("--secret", secret);
        }
        self.volumes(&mut command)?;
        let context = self.working_directory()?;
        let directory = self.service.unit.text(SERVICE, "WorkingDirectory");
        let directory = directory.map(str::to_owned);
        let file = self.text("File");
        if context.is_none() && directory.is_none() && file.is_none() {
            return Err("neither SetWorkingDirectory, nor File key specified".into());
        }
        if let Some(file) = file {
            command.option("--file", file);
        }
        self.free_args(&mut command);
        match (context, file) {
            (Some(context), _) => command.add([context]),
            // the directory of the file, as a build without a context has it,
            // but here the working directory would be the context
            (None, Some(file)) if is_specifier(file) || file.starts_with('/') => {
                command.add([parent(file)]);
            }
            (None, Some(file)) if is_url(file) => {}
            _ => command.add([directory
                .ok_or("relative path in File key requires SetWorkingDirectory key to be set")?]),
        }
        self.exec("ExecStart", &command);
        self.oneshot(false);
        Ok(())
    }

    fn container(&mut self) -> Result<(), String> {
        self.warn_short_name();
        let (image, rootfs) = match (self.text("Image"), self.text("Rootfs")) {
            (Some(image), None) => (Some(self.image_name(image)?), ""),
            (None, Some(rootfs)) => (None, rootfs),
            (None, None) => return Err("no Image or Rootfs key specified".into()),
            (Some(_), Some(_)) => {
                return Err(
                    "the Image And Rootfs keys conflict can not be specified together".into(),
                )
            }
        };
        let name = container_name(self.file);
        self.name_the_unit();
        self.kill_mode()?;

        // the container goes with the service; the second command is for a
        // monitor that was killed, when ExecStop does not run
        let mut remove = self.velarx();
        remove.add(["rm", "-v", "-f", "-i", name]);
        self.exec("ExecStop", &remove);
        remove.0[0].insert(0, '-');
        self.exec("ExecStopPost", &remove);
        self.reload(name)?;

        let mut command = self.velarx();
        command.add(["run", "--name", name, "--replace", "--rm"]);
        self.log_options(&mut command);
        self.service.unit.add(SERVICE, "Delegate", "yes");
        match self.text("CgroupsMode") {
            Some(mode) => command.option("--cgroups", mode),
            None => command.add(["--cgroups=split"]),
        }
        // (an empty one clears that of the image)
        if let Some(entrypoint) = self.get("Entrypoint") {
            command.add([format!("--entrypoint={entrypoint}")]);
        }
        self.texts(
            &mut command,
            &[
                ("Timezone", "--tz"),
                ("PidsLimit", "--pids-limit"),
                ("ShmSize", "--shm-size"),
                ("WorkingDir", "--workdir"),
                ("IP", "--ip"),
                ("IP6", "--ip6"),
                ("HostName", "--hostname"),
                ("StopSignal", "--stop-signal"),
                ("StopTimeout", "--stop-timeout"),
                ("Pull", "--pull"),
                ("Memory", "--memory"),
                ("Retry", "--retry"),
                ("RetryDelay", "--retry-delay"),
                ("ImageVolume", "--image-volume"),
                ("Umask", "--umask"),
            ],
        );
        self.lists(
            &mut command,
            &[
                ("NetworkAlias", "--network-alias"),
                ("Ulimit", "--ulimit"),
                ("DNS", "--dns"),
                ("DNSOption", "--dns-option"),
                ("DNSSearch", "--dns-search"),
                ("GroupAdd", "--group-add"),
                ("AddHost", "--add-host"),
                ("Tmpfs", "--tmpfs"),
            ],
        );
        self.booleans(
            &mut command,
            &[
                ("RunInit", "--init"),
                ("EnvironmentHost", "--env-host"),
                ("HttpProxy", "--http-proxy"),
                ("ReadOnlyTmpfs", "--read-only-tmpfs"),
            ],
        );
        self.networks(&mut command)?;
        if self.notifies()? {
            let notify = match self.get("Notify") {
                Some(v) if v.eq_ignore_ascii_case("healthy") => "--sdnotify=healthy",
                _ if self.boolean("Notify") == Some(true) => "--sdnotify=container",
                _ => "--sdnotify=conmon",
            };
            command.add([notify, "-d"]);
            self.set_notify();
        }
        self.service_default("SyslogIdentifier", "%N");
        self.security(&mut command);
        self.user(&mut command)?;
        self.user_namespace(&mut command)?;
        self.volumes(&mut command)?;
        if let Some(update) = self.text("AutoUpdate") {
            command.option("--label", format!("io.containers.autoupdate={update}"));
        }
        for port in self.all("ExposeHostPort") {
            let port = port.trim();
            let range = port
                .strip_suffix("/tcp")
                .or(port.strip_suffix("/udp"))
                .unwrap_or(port);
            if !range.ends_with(|c: char| c.is_ascii_digit()) {
                return Err(format!("invalid port format '{port}'"));
            }
            command.option("--expose", port);
        }
        self.lists(&mut command, &[("PublishPort", "--publish")]);
        self.pairs(
            &mut command,
            &[
                ("Environment", "--env"),
                ("Label", "--label"),
                ("Annotation", "--annotation"),
            ],
        );
        for (key, option) in [("Mask", "mask"), ("Unmask", "unmask")] {
            for path in self.items(key) {
                command.option("--security-opt", format!("{option}={path}"));
            }
        }
        for file in self.items("EnvironmentFile") {
            command.option("--env-file", self.absolute(&file));
        }
        for secret in self.items("Secret") {
            command.option("--secret", secret);
        }
        for mount in self.items("Mount") {
            command.option("--mount", self.mount(&mount)?);
        }
        self.texts(
            &mut command,
            &[
                ("HealthCmd", "--health-cmd"),
                ("HealthInterval", "--health-interval"),
                ("HealthOnFailure", "--health-on-failure"),
                ("HealthLogDestination", "--health-log-destination"),
                ("HealthMaxLogCount", "--health-max-log-count"),
                ("HealthMaxLogSize", "--health-max-log-size"),
                ("HealthRetries", "--health-retries"),
                ("HealthStartPeriod", "--health-start-period"),
                ("HealthTimeout", "--health-timeout"),
                ("HealthStartupCmd", "--health-startup-cmd"),
                ("HealthStartupInterval", "--health-startup-interval"),
                ("HealthStartupRetries", "--health-startup-retries"),
                ("HealthStartupSuccess", "--health-startup-success"),
                ("HealthStartupTimeout", "--health-startup-timeout"),
            ],
        );
        self.join_pod(&mut command)?;
        self.free_args(&mut command);
        match image {
            Some(image) => command.add([image]),
            None => command.option("--rootfs", rootfs),
        }
        command.add(self.command_line("Exec"));
        self.exec("ExecStart", &command);
        Ok(())
    }

    fn reload(&mut self, name: &str) -> Result<(), String> {
        let reload = self.command_line("ReloadCmd");
        let mut command = self.velarx();
        match (reload.is_empty(), self.text("ReloadSignal")) {
            (true, None) => return Ok(()),
            (false, Some(_)) => {
                return Err(
                    "ReloadCmd and ReloadSignal are mutually exclusive but both are set".into(),
                )
            }
            (false, None) => {
                command.add(["exec", name]);
                command.add(reload);
            }
            (true, Some(signal)) => command.add(["kill", "--signal", signal, name]),
        }
        self.exec("ExecReload", &command);
        Ok(())
    }

    fn security(&mut self, command: &mut Command) {
        if self.boolean("NoNewPrivileges") == Some(true) {
            command.add(["--security-opt=no-new-privileges"]);
        }
        if self.boolean("SecurityLabelDisable") == Some(true) {
            command.option("--security-opt", "label=disable");
        }
        for (key, option) in [
            ("SecurityLabelType", "label=type:"),
            ("SecurityLabelFileType", "label=filetype:"),
            ("SecurityLabelLevel", "label=level:"),
            ("AppArmor", "apparmor="),
            ("SeccompProfile", "seccomp="),
        ] {
            if let Some(value) = self.text(key) {
                command.option("--security-opt", format!("{option}{value}"));
            }
        }
        for device in self.names("AddDevice") {
            match device.strip_prefix('-') {
                Some(device) => {
                    let host = device.split(':').next().unwrap_or(device);
                    if (self.options.exists)(host) {
                        command.option("--device", device);
                    }
                }
                None => command.option("--device", device),
            }
        }
        for (key, option) in [
            ("DropCapability", "--cap-drop"),
            ("AddCapability", "--cap-add"),
        ] {
            for capability in self.names(key) {
                command.option(option, capability.to_lowercase());
            }
        }
        for sysctl in self.names("Sysctl") {
            command.option("--sysctl", sysctl);
        }
        self.booleans(command, &[("ReadOnly", "--read-only")]);
        if self.boolean("VolatileTmp") == Some(true) && self.boolean("ReadOnly") != Some(true) {
            command.option("--tmpfs", "/tmp:rw,size=512M,mode=1777");
        }
    }

    fn user(&mut self, command: &mut Command) -> Result<(), String> {
        match (self.text("User"), self.text("Group")) {
            (None, None) => {}
            (None, Some(_)) => return Err("invalid Group set without User".into()),
            (Some(user), None) => command.option("--user", user),
            (Some(user), Some(group)) => command.option("--user", format!("{user}:{group}")),
        }
        Ok(())
    }

    fn join_pod(&mut self, command: &mut Command) -> Result<(), String> {
        let Some(pod) = self.text("Pod") else {
            return Ok(());
        };
        let own = &self.infos[&self.file.name].service;
        let pod = pod.replace("%N", own);
        if Kind::of(&pod) != Some(Kind::Pod) {
            return Err(format!("pod {pod} is not Quadlet based"));
        }
        // (a template is no unit that can start with the pod)
        let starts =
            !stem(&self.file.name).ends_with('@') && self.boolean("StartWithPod") != Some(false);
        let info = self.info(&pod, || format!("quadlet pod unit {pod} does not exist"))?;
        command.option("--pod", &info.resource);
        let service = info.service.clone();
        if starts {
            if let Some(info) = self.infos.get_mut(&pod) {
                info.containers.push(self.service.name.clone());
            }
        }
        self.after("BindsTo", &service);
        Ok(())
    }

    fn kube(&mut self) -> Result<(), String> {
        let yaml: Vec<String> = self
            .names("Yaml")
            .iter()
            .map(|path| self.yaml(path))
            .collect();
        if yaml.is_empty() {
            return Err("no Yaml key specified".into());
        }
        self.kill_mode()?;
        self.name_the_unit();
        if self.notifies()? {
            self.set_notify();
        }
        self.service_default("SyslogIdentifier", "%N");

        let mut command = self.velarx();
        command.add(["kube", "play", "--replace", "--service-container=true"]);
        if let Some(how) = self.text("ExitCodePropagation") {
            command.add([format!("--service-exit-code-propagation={how}")]);
        }
        self.log_options(&mut command);
        self.user_namespace(&mut command)?;
        self.networks(&mut command)?;
        for update in self.names("AutoUpdate") {
            let update = match update.split_once('/') {
                Some((container, how)) => format!("/{container}={how}"),
                None => format!("={update}"),
            };
            command.add([format!("--annotation=io.containers.autoupdate{update}")]);
        }
        for map in self.names("ConfigMap") {
            command.option("--configmap", self.yaml(&map));
        }
        self.lists(&mut command, &[("PublishPort", "--publish")]);
        self.free_args(&mut command);
        command.add(yaml.clone());
        self.exec("ExecStart", &command);

        // (after a failed start too, which leaves what it made)
        let mut command = self.velarx();
        command.add(["kube", "down"]);
        self.booleans(&mut command, &[("KubeDownForce", "--force")]);
        command.add(yaml);
        self.exec("ExecStopPost", &command);
        self.working_directory()?;
        Ok(())
    }

    fn pod(&mut self) -> Result<(), String> {
        let info = &self.infos[&self.file.name];
        let name = info.resource.clone();
        for container in &info.containers {
            self.service.unit.add(UNIT, "Wants", container);
            self.service.unit.add(UNIT, "Before", container);
        }
        self.service_default("SyslogIdentifier", "%N");

        let mut command = self.velarx();
        command.add(["pod", "start", &name]);
        self.exec("ExecStart", &command);

        let mut command = self.velarx();
        let time = format!("--time={}", self.text("StopTimeout").unwrap_or("10"));
        command.add(["pod", "stop", "--ignore", &time, &name]);
        self.exec("ExecStop", &command);

        let mut command = self.velarx();
        command.add(["pod", "rm", "--ignore", "--force", &name]);
        self.exec("ExecStopPost", &command);

        let mut command = self.velarx();
        command.add([
            "pod",
            "create",
            "--infra-conmon-pidfile=%t/%N.pid",
            "--replace",
            "--exit-policy",
            self.text("ExitPolicy").unwrap_or("stop"),
        ]);
        self.user_namespace(&mut command)?;
        self.lists(&mut command, &[("PublishPort", "--publish")]);
        self.pairs(&mut command, &[("Label", "--label")]);
        self.networks(&mut command)?;
        self.texts(
            &mut command,
            &[("IP", "--ip"), ("IP6", "--ip6"), ("ShmSize", "--shm-size")],
        );
        self.lists(
            &mut command,
            &[
                ("NetworkAlias", "--network-alias"),
                ("DNS", "--dns"),
                ("DNSOption", "--dns-option"),
                ("DNSSearch", "--dns-search"),
                ("AddHost", "--add-host"),
                ("HostName", "--hostname"),
            ],
        );
        self.volumes(&mut command)?;
        command.option("--infra-name", format!("{name}-infra"));
        command.option("--name", name);
        self.free_args(&mut command);
        self.exec("ExecStartPre", &command);

        self.name_the_unit();
        self.service.unit.set(SERVICE, "Type", "forking");
        self.service.unit.set(SERVICE, "PIDFile", "%t/%N.pid");
        self.service_default("Restart", "on-failure");
        Ok(())
    }
}

/// The error for a key whose option velarx refuses.
fn refused(kind: Kind, file: &Quadlet, key: &str, option: &str, why: &str) -> String {
    format!(
        "the key '{key}' in group '{}' in {} is not supported: {why} ({option})",
        kind.group(),
        file.path
    )
}

/// A path that has no specifiers, for a line that may have some.
fn literal(path: &str) -> String {
    path.replace('%', "%%")
}

/// A specifier of systemd starts the text (`%%` is a plain `%`).
fn is_specifier(text: &str) -> bool {
    text.starts_with('%') && !text.starts_with("%%")
}

/// What `velarx build` takes as an address and not as a path.
fn is_url(text: &str) -> bool {
    is_web(text) || text.starts_with("git://") || text.starts_with("github.com/")
}

/// What `velarx kube play` and `down` take as an address.
fn is_web(text: &str) -> bool {
    text.starts_with("http://") || text.starts_with("https://")
}

/// A number as systemd writes them: `0x` starts a hexadecimal one, `0` an
/// octal one.
fn number(text: &str) -> Option<u32> {
    let digits = text.strip_prefix('+').unwrap_or(text);
    if !digits.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    let hex = digits.strip_prefix("0x").or(digits.strip_prefix("0X"));
    match hex {
        Some(hex) if hex.starts_with('+') => None,
        Some(hex) => u32::from_str_radix(hex, 16).ok(),
        None if digits.starts_with('0') => u32::from_str_radix(digits, 8).ok(),
        None => digits.parse().ok(),
    }
}

/// The absolute path without its `.`, `..` and empty parts.
fn clean(path: &str) -> String {
    let mut parts = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    format!("/{}", parts.join("/"))
}

/// The directory of an absolute path; a path that starts with a specifier
/// keeps it.
fn parent(path: &str) -> String {
    match path.rsplit_once('/') {
        Some(("", _)) => "/".to_owned(),
        Some((parent, _)) if path.starts_with('/') => clean(parent),
        Some((parent, _)) => parent.to_owned(),
        None => path.to_owned(),
    }
}
