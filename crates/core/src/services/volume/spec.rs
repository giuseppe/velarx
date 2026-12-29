// SPDX-License-Identifier: Apache-2.0
//! The text of `-v`, `--mount` and `--tmpfs`, and the checks of a mount.

use super::{BindPropagation, SelinuxRelabel, VolumeError, VolumeMountOptions, VolumeResult};
use velarx_volspec_core as core;
use velarx_volspec_core::{Fault, Kind, Relabel, Span, Why};

/// A mount specification parsed from -v or --mount
#[derive(Debug, Clone)]
pub struct MountSpec {
    /// Mount type
    pub mount_type: MountType,
    /// Source (host path or volume name)
    pub source: Option<String>,
    /// Target path in container
    pub target: String,
    /// Mount options
    pub options: VolumeMountOptions,
}

/// Mount type
#[derive(Debug, Clone, PartialEq)]
pub enum MountType {
    /// Bind mount from host
    Bind,
    /// Named volume
    Volume,
    /// Tmpfs mount
    Tmpfs,
    /// Ramfs mount: memory that is never swapped and has no size limit
    Ramfs,
    /// Device mount
    Device,
    /// Image mount (mount from image layer)
    Image,
}

/// Whether a link at the source of a mount with these options is what the
/// runtime gets (`src-nofollow` mounts it, `copy-symlink` copies it): the
/// engine does not follow it either.
pub fn keeps_link<S: AsRef<str>>(options: &[S]) -> bool {
    options
        .iter()
        .any(|o| matches!(o.as_ref(), "src-nofollow" | "copy-symlink"))
}

/// A volume name: what podman allows (`[a-zA-Z0-9][a-zA-Z0-9_.-]*`).
pub fn valid_volume_name(name: &str) -> bool {
    core::valid_volume_name(name.as_bytes())
}

/// The range of a whole buffer.
fn whole(text: &[u8]) -> Span {
    Span {
        start: 0,
        end: text.len(),
    }
}

/// `s` at the end of `text`, as a range of it.
fn push(text: &mut Vec<u8>, s: &str) -> Span {
    let start = text.len();
    text.extend_from_slice(s.as_bytes());
    Span {
        start,
        end: text.len(),
    }
}

/// The text of a range of the buffer the core was given (its ends are
/// whole characters: the core cuts at ASCII bytes only).
fn str_of(text: &[u8], s: Span) -> String {
    String::from_utf8_lossy(&text[s.start..s.end]).into_owned()
}

/// The words of a refusal of the core.
fn refusal(text: &[u8], f: Fault) -> VolumeError {
    let key = || str_of(text, f.key);
    let value = || str_of(text, f.value);
    let parse = |m: &str| VolumeError::Parse(m.to_string());
    match f.why {
        Why::TargetNotAbsolute => VolumeError::Parse(format!(
            "invalid container path `{}`, it must be an absolute path",
            value()
        )),
        Why::TargetRoot => parse("a mount cannot replace the root of the container"),
        Why::BadBool => VolumeError::Parse(format!(
            "invalid value `{}` for the mount option `{}`",
            value(),
            key()
        )),
        Why::BadVolumeSpec => VolumeError::Parse(format!("Invalid volume spec: {}", value())),
        Why::RelativeSource => VolumeError::Parse(format!(
            "the source `{}` is a relative path, use an absolute one",
            value()
        )),
        Why::InvalidName => VolumeError::InvalidName(value()),
        Why::UnknownType => VolumeError::Parse(format!("Unknown mount type: {}", value())),
        Why::BadPropagation => {
            VolumeError::Parse(format!("invalid bind-propagation `{}`", value()))
        }
        Why::BadRelabel => {
            VolumeError::Parse(format!("invalid relabel `{}`: shared or private", value()))
        }
        Why::NoSwapRootless => parse(
            "the 'noswap' option is only allowed with rootful tmpfs mounts: must provide an argument for option",
        ),
        Why::NoSwapNotTmpfs => parse(
            "the 'noswap' option is only allowed with tmpfs mounts: invalid mount option",
        ),
        Why::SizeNeedsValue => parse("size needs a value"),
        Why::ModeNeedsValue => parse("mode needs a value"),
        Why::InvalidOption => VolumeError::Parse(format!("invalid mount option `{}`", key())),
        Why::InvalidDevptsOption => VolumeError::Parse(format!(
            "invalid mount option `{}` for a devpts mount",
            key()
        )),
        // (podman's words)
        Why::RamfsOption => VolumeError::Parse(format!(
            "{:?} option not supported for \"ramfs\" mount types",
            key()
        )),
        Why::SubpathKind => parse("subpath is for volumes and images"),
        Why::NoTarget => parse("must set volume destination"),
        Why::BindNeedsSource => parse("a bind mount needs an absolute source path"),
        Why::ImageNeedsSource => parse("an image mount needs a source"),
        Why::RroKind => parse("`rro` (recursive read-only) is for bind mounts"),
        Why::RroNeedsRo => {
            parse("`rro` (recursive read-only) needs a read-only recursive bind mount")
        }
        Why::OverlayKind => {
            parse("overlay volumes (`O`) are for host directories and named volumes")
        }
        Why::OverlayNeedsSource => parse("an overlay volume (`O`) needs a source"),
        Why::OverlaySubpath => parse("an overlay volume (`O`) takes no subpath"),
        Why::ChownSubpathBind => {
            parse("the `U` option is not supported with the subpath of a bind mount")
        }
        Why::ChownIdmap => parse(
            "the `U` and `idmap` options cannot be used together: the ids would be mapped twice",
        ),
        Why::IdmapKind => parse("the idmap option is for bind mounts and volumes"),
        // (podman's words: those of its tmpfs, and of an option it does not
        // know for an image)
        Why::TmpfsRelabel => parse(
            "the 'z' and 'Z' options are not allowed with tmpfs mounts: invalid mount option",
        ),
        Why::ImageRelabelShared => parse("z: invalid mount option"),
        Why::ImageRelabelPrivate => parse("Z: invalid mount option"),
        Why::RamfsRelabel => parse("the SELinux relabeling is for bind mounts and volumes"),
        Why::InvalidSubpath => VolumeError::Parse(format!("invalid subpath `{}`", value())),
        Why::BindAndRbind => parse("only one of 'rbind' and 'bind' can be used"),
        Why::OverlayDirsWithoutO => {
            parse("upperdir and workdir are options of overlay volumes (`O`)")
        }
        Why::OverlayDirsTogether => parse("upperdir and workdir of an overlay volume go together"),
        Why::OverlayDirAbsolute => VolumeError::Parse(format!(
            "the upperdir and workdir of an overlay volume are absolute paths: `{}`",
            value()
        )),
        Why::OverlayWithOthers => parse("an overlay volume (`O`) takes none of z, Z, U and idmap"),
        Why::BareQuote => VolumeError::Parse(format!("bare \" in non-quoted-field: `{}`", value())),
        Why::LineBreak => parse("a line break in the argument of --mount"),
        Why::BadQuotedField => parse("extraneous or missing \" in quoted-field"),
        Why::CopySymlinkNofollow => {
            parse("`no-dereference` cannot be used with `src-nofollow` or `dest-nofollow`")
        }
        Why::NofollowFollows => parse(
            "`src-nofollow` and `no-dereference` cannot be used with `O` or a subpath, which follow the link",
        ),
        Why::NofollowDirectory => parse(
            "a source that ends in `/`, `/.` or `/..` names what a link leads to: `src-nofollow` and `no-dereference` take the path of the link itself",
        ),
        Why::CommaInValue => VolumeError::Parse(format!(
            "a `,` cannot be in the value `{}` of a mount option",
            value()
        )),
    }
}

/// The destination of a mount: absolute, cleaned, not the root.
pub fn clean_target(target: &str) -> VolumeResult<String> {
    let mut text = target.as_bytes().to_vec();
    let at = whole(&text);
    match core::clean_target(&mut text, at) {
        Ok(clean) => Ok(str_of(&text, clean)),
        Err(f) => Err(refusal(&text, f)),
    }
}

/// The fields of an argument of `--mount`, as `parse_mount_arg` reads them
/// (CSV): for the mounts that the engine expands before it parses them.
pub fn mount_fields(arg: &str) -> VolumeResult<Vec<String>> {
    let mut text = arg.as_bytes().to_vec();
    let at = whole(&text);
    let fields = core::fields(&mut text, at).map_err(|f| refusal(&text, f))?;
    Ok(fields.into_iter().map(|f| str_of(&text, f)).collect())
}

/// The argument of `--mount` made of `fields` (`key=value` or `key`, one
/// each), whatever bytes they have: a field with a `,` or a `"` is quoted,
/// so that the text of a path or of a name is one field and never makes an
/// option.
pub fn mount_arg(fields: &[String]) -> String {
    let mut arg = Vec::new();
    for f in fields {
        core::push_field(&mut arg, f.as_bytes());
    }
    // (the fields are text, and the quotes are ASCII)
    String::from_utf8_lossy(&arg).into_owned()
}

impl From<core::Propagation> for BindPropagation {
    fn from(p: core::Propagation) -> Self {
        match p {
            core::Propagation::Private => Self::Private,
            core::Propagation::Rprivate => Self::Rprivate,
            core::Propagation::Shared => Self::Shared,
            core::Propagation::Rshared => Self::Rshared,
            core::Propagation::Slave => Self::Slave,
            core::Propagation::Rslave => Self::Rslave,
            core::Propagation::Unbindable => Self::Unbindable,
            core::Propagation::Runbindable => Self::Runbindable,
        }
    }
}

impl MountSpec {
    /// The mount the core made of `text`.
    fn lift(text: &[u8], s: &core::Spec) -> Self {
        let text_of = |r: Span| str_of(text, r);
        let mount_type = match s.kind {
            Kind::Bind => MountType::Bind,
            Kind::Volume => MountType::Volume,
            Kind::Tmpfs => MountType::Tmpfs,
            Kind::Ramfs => MountType::Ramfs,
            Kind::Devpts => MountType::Device,
            Kind::Image => MountType::Image,
        };
        let extra = s
            .extra
            .iter()
            .map(|e| {
                let word = String::from_utf8_lossy(core::word(e.id)).into_owned();
                match e.value {
                    Some(v) => format!("{word}={}", text_of(v)),
                    None => word,
                }
            })
            .collect();
        let tmpfs = s
            .data
            .iter()
            .map(|d| match d.key {
                core::DataKey::Size => format!("size={}", text_of(d.value)),
                core::DataKey::Mode => format!("mode={}", text_of(d.value)),
                core::DataKey::Raw => text_of(d.value),
            })
            .collect();
        MountSpec {
            mount_type,
            source: s.source.map(text_of),
            target: text_of(s.target),
            options: VolumeMountOptions {
                read_only: s.read_only,
                selinux_relabel: s.relabel.map(|r| match r {
                    Relabel::Shared => SelinuxRelabel::Shared,
                    Relabel::Private => SelinuxRelabel::Private,
                }),
                propagation: s.propagation.into(),
                nocopy: s.nocopy,
                overlay: s.overlay,
                upperdir: s.upperdir.map(text_of),
                workdir: s.workdir.map(text_of),
                idmap: s.idmap.map(text_of),
                chown: s.chown,
                extra,
                subpath: s.subpath.map(text_of),
                non_recursive: s.non_recursive,
                tmpfs,
                image_rw: s.image_rw,
            },
        }
    }

    /// A bind mount given as values: its source is a path whatever
    /// characters it has, its options are those of `-v`, one each.  With
    /// a `subpath`, only the directory or file of it in the source (a
    /// hostPath of kube play): the start looks it up inside the source
    /// again, so a link cannot lead out of it.  Not an option of `--mount`.
    pub fn bind(
        source: &str,
        target: &str,
        options: &[String],
        subpath: Option<&str>,
    ) -> VolumeResult<Self> {
        let mut text = Vec::new();
        let source = push(&mut text, source);
        let target = push(&mut text, target);
        let options: Vec<Span> = options.iter().map(|o| push(&mut text, o)).collect();
        let subpath = subpath.map(|s| push(&mut text, s));
        let spec = core::from_values(
            &mut text,
            Kind::Bind,
            Some(source),
            target,
            &options,
            subpath,
        )
        .map_err(|f| refusal(&text, f))?;
        Ok(Self::lift(&text, &spec))
    }

    /// A host path or a named volume at `target`, given as values: the
    /// source is a path when it begins with `/`, else a volume name (as the
    /// first part of `-v`, but nothing is split: a `:` or a `,` in a value
    /// is a character of it), the options are those of `-v`, one each.
    pub fn of(source: &str, target: &str, options: &[String]) -> VolumeResult<Self> {
        if source.starts_with('/') {
            return Self::bind(source, target, options, None);
        }
        if source.starts_with('.') || source.starts_with('~') {
            return Err(VolumeError::Parse(format!(
                "the source `{source}` is a relative path, use an absolute one"
            )));
        }
        let mut text = Vec::new();
        let source = push(&mut text, source);
        let target = push(&mut text, target);
        let options: Vec<Span> = options.iter().map(|o| push(&mut text, o)).collect();
        let spec = core::from_values(
            &mut text,
            Kind::Volume,
            Some(source),
            target,
            &options,
            None,
        )
        .map_err(|f| refusal(&text, f))?;
        Ok(Self::lift(&text, &spec))
    }

    /// A named volume, or an anonymous one when `name` is empty, at `target`,
    /// with the options of `-v`, one each: all values.
    pub fn volume(name: &str, target: &str, options: &[String]) -> VolumeResult<Self> {
        if !name.is_empty() {
            return Self::of(name, target, options);
        }
        let mut text = Vec::new();
        let target = push(&mut text, target);
        let options: Vec<Span> = options.iter().map(|o| push(&mut text, o)).collect();
        let spec = core::from_values(&mut text, Kind::Volume, None, target, &options, None)
            .map_err(|f| refusal(&text, f))?;
        Ok(Self::lift(&text, &spec))
    }

    /// An anonymous volume, or a tmpfs, at `target` given as a value: the
    /// path is the path, whatever characters it has.
    pub fn at(kind: MountType, target: &str) -> VolumeResult<Self> {
        let kind = match kind {
            MountType::Tmpfs => Kind::Tmpfs,
            _ => Kind::Volume,
        };
        let mut text = Vec::new();
        let target = push(&mut text, target);
        let spec = core::from_values(&mut text, kind, None, target, &[], None)
            .map_err(|f| refusal(&text, f))?;
        Ok(Self::lift(&text, &spec))
    }

    /// A mount of an image (or a directory of it) given as values.
    pub fn image(image: &str, target: &str, subpath: Option<&str>) -> VolumeResult<Self> {
        let mut text = Vec::new();
        let source = push(&mut text, image);
        let target = push(&mut text, target);
        let subpath = subpath
            .filter(|s| !s.is_empty())
            .map(|s| push(&mut text, s));
        let spec = core::from_values(&mut text, Kind::Image, Some(source), target, &[], subpath)
            .map_err(|f| refusal(&text, f))?;
        Ok(Self::lift(&text, &spec))
    }

    /// Parse a -v/--volume argument
    /// Formats:
    ///   - `/host/path:/container/path[:options]`
    ///   - `volume_name:/container/path[:options]`
    ///   - /container/path (anonymous volume)
    pub fn parse_volume_arg(arg: &str) -> VolumeResult<Self> {
        let mut text = arg.as_bytes().to_vec();
        let at = whole(&text);
        let spec = core::parse_volume(&mut text, at).map_err(|f| refusal(&text, f))?;
        Ok(Self::lift(&text, &spec))
    }

    /// Parse a --mount argument
    /// Format: type=bind,source=/src,target=/dst,readonly,bind-propagation=shared
    pub fn parse_mount_arg(arg: &str) -> VolumeResult<Self> {
        // (only `noswap` asks whether the engine is rootless: the core takes the
        // answer as a value, not a closure, because Aeneas reads no closure; the one
        // system fact of the grammar is not read for the other mounts)
        let rootless = arg.contains("noswap") && velarx_base::conf::rootless()?;
        let mut text = arg.as_bytes().to_vec();
        let at = whole(&text);
        let spec = core::parse_mount(&mut text, at, rootless).map_err(|f| refusal(&text, f))?;
        Ok(Self::lift(&text, &spec))
    }

    /// `--tmpfs /path[:options]`
    pub fn parse_tmpfs_arg(arg: &str) -> VolumeResult<Self> {
        let mut text = arg.as_bytes().to_vec();
        let at = whole(&text);
        let spec = core::parse_tmpfs(&mut text, at).map_err(|f| refusal(&text, f))?;
        Ok(Self::lift(&text, &spec))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn volume(arg: &str) -> MountSpec {
        MountSpec::parse_volume_arg(arg).unwrap()
    }

    fn mount(arg: &str) -> MountSpec {
        MountSpec::parse_mount_arg(arg).unwrap()
    }

    #[test]
    fn the_nofollow_options_go_to_the_runtime_and_not_with_no_dereference() {
        let both = ["src-nofollow", "dest-nofollow"];
        for m in [
            volume("/h:/c:src-nofollow,dest-nofollow"),
            mount("type=bind,src=/h,dst=/c,src-nofollow,dest-nofollow"),
        ] {
            assert_eq!(m.options.extra, both);
        }
        for one in both {
            for spec in [
                MountSpec::parse_volume_arg(&format!("/h:/c:no-dereference,{one}")),
                MountSpec::parse_volume_arg(&format!("v:/c:{one},no-dereference")),
                MountSpec::parse_mount_arg(&format!(
                    "type=bind,src=/h,dst=/c,{one},no-dereference"
                )),
                MountSpec::bind("/h", "/c", &["no-dereference".into(), one.into()], None),
            ] {
                let e = spec.unwrap_err().to_string();
                assert!(e.contains("`no-dereference` cannot be used with"), "{e}");
            }
        }
        assert!(MountSpec::parse_mount_arg(
            "type=bind,src=/h,dst=/c,src-nofollow,no-dereference=false"
        )
        .is_ok());
    }

    #[test]
    fn src_nofollow_not_with_what_follows_the_source() {
        for spec in [
            MountSpec::parse_volume_arg("/h:/c:O,src-nofollow"),
            MountSpec::parse_volume_arg("v:/c:SRC-NOFOLLOW,O"),
            MountSpec::parse_mount_arg("type=volume,src=v,dst=/c,subpath=a,src-nofollow"),
            MountSpec::bind("/h", "/c", &["O".into(), "src-nofollow".into()], None),
            MountSpec::parse_volume_arg("/h:/c:no-dereference,O"),
            MountSpec::parse_mount_arg("type=volume,src=v,dst=/c,subpath=a,no-dereference"),
        ] {
            let e = spec.unwrap_err().to_string();
            assert!(e.contains("cannot be used with `O` or a subpath"), "{e}");
        }
        // (the destination has nothing to do with them)
        assert!(MountSpec::parse_volume_arg("/h:/c:O,dest-nofollow").is_ok());
        let m = volume("/h:/c:SRC-NOFOLLOW");
        assert!(keeps_link(&m.options.extra), "{:?}", m.options.extra);
        // (as CRI gives them)
        let m = MountSpec::bind("/h", "/c", &["Src-Nofollow".into()], None).unwrap();
        assert!(keeps_link(&m.options.extra), "{:?}", m.options.extra);
        let m = volume("/h:/c:no-dereference");
        assert!(keeps_link(&m.options.extra), "{:?}", m.options.extra);
        assert!(!keeps_link(&volume("/h:/c:dest-nofollow").options.extra));
    }

    #[test]
    fn a_source_that_names_a_directory_does_not_keep_a_link() {
        for source in ["/h/l/", "/h/l/.", "/h/l/..", "/h/l//"] {
            for o in ["src-nofollow", "no-dereference"] {
                for spec in [
                    MountSpec::parse_volume_arg(&format!("{source}:/c:{o}")),
                    MountSpec::parse_mount_arg(&format!("type=bind,src={source},dst=/c,{o}")),
                    MountSpec::bind(source, "/c", &[o.into()], None),
                ] {
                    let e = spec.unwrap_err().to_string();
                    assert!(
                        e.contains("names what a link leads to"),
                        "{source} {o}: {e}"
                    );
                }
            }
            assert!(MountSpec::parse_volume_arg(&format!("{source}:/c:dest-nofollow")).is_ok());
        }
        for source in ["/", "/h/l", "/h/l.", "/h/..l", "/h/l..", "/h/..."] {
            let spec = MountSpec::bind(source, "/c", &["src-nofollow".into()], None);
            assert!(spec.is_ok(), "{source}");
        }
    }

    /// A host path of a mount given as values is the path, whatever it
    /// holds; the text of `-v` cannot say a colon in it.
    #[test]
    fn a_bind_mount_of_values_keeps_a_colon_and_a_comma_in_its_path() {
        let ro = ["ro".to_string(), "rslave".to_string()];
        for path in ["/data/a:b", "/data/a:b:c", "/data/a,b", "/data/:ro"] {
            let m = MountSpec::bind(path, "/m", &ro, None).unwrap();
            assert_eq!(m.mount_type, MountType::Bind);
            assert_eq!(m.source.as_deref(), Some(path));
            assert_eq!(m.target, "/m");
            assert!(m.options.read_only);
            assert_eq!(m.options.propagation, BindPropagation::Rslave);
        }
        // (the text of -v read the colon as the end of the path)
        assert!(MountSpec::parse_volume_arg("/data/a:b:/m:ro").is_err());
        assert!(MountSpec::bind("relative", "/m", &[], None).is_err());
        assert!(MountSpec::bind("/h", "/m", &["nonsense".to_string()], None).is_err());
    }

    #[test]
    fn an_image_mount_of_values_has_its_subpath_and_a_comma_is_a_name() {
        let m = MountSpec::image("sha256:abc", "/i,x", Some("a,b")).unwrap();
        assert_eq!(m.mount_type, MountType::Image);
        assert_eq!(
            (m.source.as_deref(), m.target.as_str()),
            (Some("sha256:abc"), "/i,x")
        );
        assert_eq!(m.options.subpath.as_deref(), Some("a,b"));
        assert_eq!(
            MountSpec::image("i", "/i", Some(""))
                .unwrap()
                .options
                .subpath,
            None
        );
        assert!(MountSpec::image("", "/i", None).is_err());
    }

    /// The text of `--mount` is CSV, as podman's: a field is quoted to hold
    /// a `,`, and a `"` in it is doubled.
    #[test]
    fn a_quoted_field_of_mount_holds_a_comma() {
        let m = mount(r#"type=bind,"source=/a,rw,b",target=/t"#);
        assert_eq!(m.source.as_deref(), Some("/a,rw,b"));
        assert!(!m.options.read_only);
        let m = mount(r#""type=bind","src=/a""b",dst=/t,"ro""#);
        assert_eq!(m.source.as_deref(), Some("/a\"b"));
        assert!(m.options.read_only);
        // (an empty field is no field, quoted or not)
        assert_eq!(mount(r#"type=bind,"",src=/a,dst=/t,"#).target, "/t");
        for bad in [
            r#"type=bind,src=/a"b,dst=/t"#,
            r#"type=bind,"src=/a,dst=/t"#,
            r#"type=bind,"src=/a"x,dst=/t"#,
            r#"type=bind,src=/a,dst=/t,""x"#,
        ] {
            let e = MountSpec::parse_mount_arg(bad).unwrap_err().to_string();
            assert!(e.contains("quote"), "{bad}: {e}");
        }
    }

    /// Go's CSV reader (podman, Docker) ends a record at a line break and folds
    /// `\r\n` in quotes: a `--mount` argument with one is refused, quoted or not.
    #[test]
    fn a_line_break_in_a_mount_argument_is_refused() {
        for arg in [
            "type=bind,src=/a\nb,dst=/t",
            "type=bind,\"src=/a\nb\",dst=/t",
            "type=bind,src=/a\r,dst=/t",
            "type=bind,src=/a,dst=/t\r\n,ro",
        ] {
            let e = MountSpec::parse_mount_arg(arg).unwrap_err().to_string();
            assert!(e.contains("line break"), "{arg:?}: {e}");
        }
    }

    /// A value that the engine joins into the options of the mount for the
    /// runtime has no `,`: a quoted field could hold one.
    #[test]
    fn a_comma_in_the_value_of_an_option_is_refused() {
        for arg in [
            r#"type=tmpfs,dst=/t,"size=1m,nr_inodes=0""#,
            r#"type=tmpfs,dst=/t,"tmpfs-mode=1777,suid""#,
            r#"type=devpts,dst=/p,"uid=1,gid=2""#,
            r#"type=devpts,dst=/p,"max=3,newinstance""#,
            r#"type=bind,src=/s,dst=/d,"idmap=uids=0-1-2,gids=0-1-2""#,
        ] {
            let e = MountSpec::parse_mount_arg(arg).unwrap_err().to_string();
            assert!(e.contains("cannot be in the value"), "{arg}: {e}");
        }
        let o = |s: &str| vec![s.to_string()];
        for opt in ["upperdir=/u,/v", "idmap=a,b"] {
            let mut options = o("O");
            options.extend(o(opt));
            options.extend(o("workdir=/w"));
            assert!(
                MountSpec::bind("/h", "/i", &options, None).is_err(),
                "{opt}"
            );
        }
        MountSpec::parse_mount_arg(r#"type=tmpfs,dst=/t,"size=1m",mode=1777"#).unwrap();
    }

    /// What `mount_arg` writes is read back as the fields it was given, for
    /// fields of any bytes.
    #[test]
    fn the_fields_of_a_mount_arg_are_read_back() {
        let alphabet = ["a", ",", "\"", "=", "/", " ", ":"];
        let mut values = vec![String::new()];
        for _ in 0..4 {
            let more: Vec<String> = values
                .iter()
                .flat_map(|v| alphabet.iter().map(move |c| format!("{v}{c}")))
                .collect();
            values.extend(more);
        }
        for v in values {
            let fields = [
                "type=bind".to_string(),
                format!("source=/{v}"),
                "target=/t".to_string(),
            ];
            let spec = MountSpec::parse_mount_arg(&mount_arg(&fields)).unwrap();
            assert_eq!(
                spec.source.as_deref(),
                Some(format!("/{v}").as_str()),
                "{v:?}"
            );
            assert_eq!(spec.target, "/t");
            assert!(
                !spec.options.read_only && spec.options.extra.is_empty(),
                "{v:?}"
            );
        }
        // one option is one field: a comma in it does not make two
        let e = MountSpec::parse_mount_arg(&mount_arg(&[
            "type=bind".to_string(),
            "source=/s".to_string(),
            "target=/t".to_string(),
            "ro,rw".to_string(),
        ]));
        assert!(e.is_err());
    }

    /// What an argument parses to, in one line: the type, the source, the
    /// target and the read-only flag, or the error.
    fn shown(r: VolumeResult<MountSpec>) -> String {
        match r {
            Ok(m) => format!(
                "{:?} {} {}{}",
                m.mount_type,
                m.source.as_deref().unwrap_or("-"),
                m.target,
                if m.options.read_only { " ro" } else { "" }
            ),
            Err(e) => format!("err: {e}"),
        }
    }

    /// The edge cases of the three parsers, as they have always answered:
    /// the table of what the grammar does with the arguments that are not
    /// the usual ones.
    #[test]
    fn the_edge_cases_of_the_arguments() {
        let long = |n: usize| "a".repeat(n);
        for (arg, want) in [
            ("", "err: invalid container path ``, it must be an absolute path"),
            (":", "err: invalid container path ``, it must be an absolute path"),
            ("/a", "Volume - /a"),
            ("//a//./b/..", "Volume - /a"),
            ("a", "err: invalid container path `a`, it must be an absolute path"),
            ("/", "err: a mount cannot replace the root of the container"),
            ("v:/b", "Volume v /b"),
            ("v:/b:", "Volume v /b"),
            ("v:/b:,,,", "Volume v /b"),
            ("/s:/t:ro,rw", "Bind /s /t"),
            ("/s:/t:rw,RO,Z", "Bind /s /t ro"),
            ("/s:/t:bind,rbind", "err: only one of 'rbind' and 'bind' can be used"),
            ("./a:/b", "err: the source `./a` is a relative path, use an absolute one"),
            ("~:/b", "err: the source `~` is a relative path, use an absolute one"),
            (":/b", "err: invalid volume name: "),
            ("é:/b", "err: invalid volume name: é"),
            ("a:/b:c:d", "err: Invalid volume spec: a:/b:c:d"),
            ("a:/b:c:d:e", "err: Invalid volume spec: a:/b:c:d:e"),
            ("/s:/t:x", "err: invalid mount option `x`"),
            ("/s:/t:O,z", "err: an overlay volume (`O`) takes none of z, Z, U and idmap"),
            ("/s:/t:U,idmap", "err: the `U` and `idmap` options cannot be used together: the ids would be mapped twice"),
        ] {
            assert_eq!(shown(MountSpec::parse_volume_arg(arg)), want, "{arg:?}");
        }
        assert_eq!(
            shown(MountSpec::parse_volume_arg(&format!("{}:/b", long(255)))),
            format!("Volume {} /b", long(255))
        );
        assert_eq!(
            shown(MountSpec::parse_volume_arg(&format!("{}:/b", long(256)))),
            format!("err: invalid volume name: {}", long(256))
        );
        for (arg, want) in [
            ("", "err: must set volume destination"),
            (",,,", "err: must set volume destination"),
            ("type=bind", "err: must set volume destination"),
            ("src=/s,dst=/d", "Bind /s /d"),
            ("type=bind,src=/s,dst=/d,ro", "Bind /s /d ro"),
            ("type=bind,src=/s,dst=/d,ro=false", "Bind /s /d"),
            ("type=volume,src=v,dst=/d", "Volume v /d"),
            ("type=volume,dst=/d", "Volume - /d"),
            ("type=tmpfs,dst=/t,ro", "Tmpfs - /t ro"),
            ("type=ramfs,dst=/t", "Ramfs - /t"),
            ("type=devpts,dst=/p", "Device - /p"),
            ("type=image,src=img,dst=/i", "Image img /i"),
            ("type=,dst=/d", "err: Unknown mount type: "),
            ("type=x,dst=/d", "err: Unknown mount type: x"),
            ("type,src=/s,dst=/d", "Bind /s /d"),
            ("type=bind,src=/é,dst=/ü", "Bind /é /ü"),
            (r#""type=bind","src=/a,b",dst=/d"#, "Bind /a,b /d"),
            (
                r#"type=bind,src=/a"b,dst=/d"#,
                "err: bare \" in non-quoted-field: `src=/a\"b`",
            ),
            (
                r#"type=bind,"src=/a,dst=/d"#,
                "err: extraneous or missing \" in quoted-field",
            ),
            (
                "type=bind,src=/s,dst=/d,nonsense",
                "err: invalid mount option `nonsense`",
            ),
            (
                "type=bind,src=/s,dst=/d,ro=2",
                "err: invalid value `2` for the mount option `ro`",
            ),
            (
                "type=bind,src=s,dst=/d",
                "err: a bind mount needs an absolute source path",
            ),
            (
                "type=bind,src=/s,dst=/",
                "err: a mount cannot replace the root of the container",
            ),
        ] {
            assert_eq!(shown(MountSpec::parse_mount_arg(arg)), want, "{arg:?}");
        }
        for (arg, want) in [
            ("/t", "Tmpfs - /t"),
            ("/t:", "Tmpfs - /t"),
            ("/t:ro,size=1m,,mode=1777", "Tmpfs - /t ro"),
            ("/t:z", "Tmpfs - /t"),
            (
                "t",
                "err: invalid container path `t`, it must be an absolute path",
            ),
            (
                "",
                "err: invalid container path ``, it must be an absolute path",
            ),
        ] {
            assert_eq!(shown(MountSpec::parse_tmpfs_arg(arg)), want, "{arg:?}");
        }
    }

    /// The mount of values checks what the same mount as text does, in the
    /// same order: `U` with `idmap` is that error also when a sub path is
    /// given.
    #[test]
    fn the_checks_of_a_mount_of_values_keep_their_order() {
        let o = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let e = MountSpec::bind("/h", "/i", &o(&["U", "idmap"]), Some("x")).unwrap_err();
        assert!(e.to_string().starts_with("the `U` and `idmap`"), "{e}");
        let e = MountSpec::bind("/h", "/i", &o(&["U"]), Some("x")).unwrap_err();
        assert!(e.to_string().contains("subpath of a bind"), "{e}");
    }

    /// A mount of values (the API, the config of an image) is its values:
    /// a `:`, a `,` or a `"` in a path or a name is a character of it, and
    /// makes no option and no other mount.
    #[test]
    fn a_mount_of_values_is_its_values() {
        let o = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        for target in ["/d:ro", "/d,ro", "/d\"", "/:/host", "/a:b:c:d:e"] {
            let m = MountSpec::bind("/s:/etc", target, &[], None).unwrap();
            assert_eq!(
                (m.source.as_deref(), m.target.as_str()),
                (Some("/s:/etc"), target)
            );
            assert!(
                !m.options.read_only && m.options.extra.is_empty(),
                "{target}"
            );
            let m = MountSpec::of("/s", target, &o(&["rslave"])).unwrap();
            assert_eq!((m.mount_type, m.target.as_str()), (MountType::Bind, target));
            let m = MountSpec::of("vol", target, &[]).unwrap();
            assert_eq!(m.source.as_deref(), Some("vol"));
            assert_eq!(
                (m.mount_type, m.target.as_str()),
                (MountType::Volume, target)
            );
            assert!(!m.options.read_only);
            let m = MountSpec::at(MountType::Volume, target).unwrap();
            assert_eq!((m.source, m.target.as_str()), (None, target));
            let m = MountSpec::at(MountType::Tmpfs, target).unwrap();
            assert_eq!(
                (m.mount_type, m.target.as_str()),
                (MountType::Tmpfs, target)
            );
            assert!(m.options.extra.is_empty() && m.options.tmpfs.is_empty());
        }
        // (named or anonymous, with options, as the volumes of --volumes-from)
        let m = MountSpec::volume("", "/:/host", &o(&["ro"])).unwrap();
        assert_eq!(
            (m.source, m.target.as_str(), m.options.read_only),
            (None, "/:/host", true)
        );
        let m = MountSpec::volume("v", "/a:b,c", &o(&["noexec"])).unwrap();
        assert_eq!(
            (m.source.as_deref(), m.target.as_str()),
            (Some("v"), "/a:b,c")
        );
        // (a name is a name, a relative path is refused)
        assert!(MountSpec::of("a:b", "/d", &[]).is_err());
        assert!(MountSpec::of("./a", "/d", &[]).is_err());
        assert!(MountSpec::of("v", "/d", &o(&["ro,rw"])).is_err());
        // (an overlay volume)
        let m = MountSpec::of("/s", "/d", &o(&["O", "upperdir=/u", "workdir=/w"])).unwrap();
        assert!(m.options.overlay);
    }

    #[test]
    fn test_volume_names() {
        for ok in ["a", "data", "my_vol.1-x", "0abc", "A"] {
            assert!(valid_volume_name(ok), "{ok}");
        }
        for bad in ["", "-x", ".x", "_x", "a b", "a/b", "a:b", "../x", "é"] {
            assert!(!valid_volume_name(bad), "{bad}");
        }
        assert!(!valid_volume_name(&"a".repeat(256)));
    }

    #[test]
    fn test_volume_arg_forms() {
        let s = volume("/data");
        assert_eq!(
            (s.mount_type, s.source, s.target),
            (MountType::Volume, None, "/data".into())
        );
        let s = volume("vol:/data/");
        assert_eq!(
            (s.mount_type, s.source.as_deref(), s.target.as_str()),
            (MountType::Volume, Some("vol"), "/data")
        );
        let s = volume("/h:/a/../b//c:ro,z");
        assert_eq!((s.mount_type, s.target.as_str()), (MountType::Bind, "/b/c"));
        assert!(s.options.read_only);
        for bad in [
            "",
            "vol:data",
            "vol:/",
            ":/x",
            "/a:/b:c:d",
            "a b:/x",
            "./rel:/x",
            "~/x:/y",
            "/h:/x:bogus",
        ] {
            assert!(MountSpec::parse_volume_arg(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn test_volume_options() {
        let o = volume("/h:/x:U").options;
        assert!(o.chown && o.idmap.is_none());
        let o = volume("v:/x:idmap").options;
        assert_eq!(o.idmap.as_deref(), Some("idmap"));
        let o = volume("v:/x:idmap=uids=0-1000-1;gids=0-1000-1,nocopy").options;
        assert_eq!(
            o.idmap.as_deref(),
            Some("idmap=uids=0-1000-1;gids=0-1000-1")
        );
        assert!(o.nocopy);
        let o = volume("v:/x:copy").options;
        assert!(!o.nocopy);
        let o = volume("/h:/x:nosuid,noexec,rslave,Z").options;
        assert_eq!(o.extra, ["nosuid", "noexec"]);
        assert_eq!(o.propagation, BindPropagation::Rslave);
        assert_eq!(o.selinux_relabel, Some(SelinuxRelabel::Private));
        // recursive read-only: the OCI option after `ro`, on a recursive bind mount
        let oci = volume("/h:/x:ro,rro")
            .to_oci_mount(Path::new("/v"))
            .unwrap();
        let pos = |n: &str| oci.options.iter().position(|o| o == n).unwrap();
        assert!(pos("rbind") < pos("ro") && pos("ro") < pos("rro"));
        for bad in ["/h:/x:rro", "/h:/x:rw,rro", "/h:/x:ro,bind,rro"] {
            assert!(MountSpec::parse_volume_arg(bad).is_err(), "{bad}");
        }
        // recursive unless `bind` says otherwise, as podman's `-v`
        for (arg, recursion) in [
            ("/h:/x", "rbind"),
            ("/h:/x:rbind", "rbind"),
            ("/h:/x:ro,bind", "bind"),
            ("v:/x:bind", "bind"),
        ] {
            let oci = volume(arg).to_oci_mount(Path::new("/v")).unwrap();
            assert_eq!(oci.options[0], recursion, "{arg}: {:?}", oci.options);
            let other = if recursion == "bind" { "rbind" } else { "bind" };
            assert!(!oci.options.iter().any(|o| o == other), "{arg}");
        }
        for twice in ["/h:/x:bind,rbind", "/h:/x:rbind,rbind"] {
            assert!(MountSpec::parse_volume_arg(twice).is_err(), "{twice}");
        }
        assert!(
            MountSpec::parse_mount_arg("type=bind,src=/h,dst=/x,ro,bind-nonrecursive,rro").is_err()
        );
        assert!(MountSpec::parse_mount_arg("type=tmpfs,dst=/x,ro,rro").is_err());
        // Options of other tools that mean nothing here.
        volume("/h:/x:delegated,cached");
        // `U` and `idmap` would map the ids twice.
        assert!(MountSpec::parse_mount_arg("type=bind,src=/h,dst=/x,U,idmap").is_err());
    }

    #[test]
    fn test_mount_arg() {
        let s = mount("type=bind,source=/src,target=/dest,readonly,bind-propagation=shared");
        assert_eq!(s.mount_type, MountType::Bind);
        assert!(s.options.read_only);
        assert_eq!(s.options.propagation, BindPropagation::Shared);
        let s = mount("type=bind,src=/s,dst=/d,ro=false,U=true,relabel=shared");
        assert!(!s.options.read_only && s.options.chown);
        assert_eq!(s.options.selinux_relabel, Some(SelinuxRelabel::Shared));
        let s = mount("type=volume,src=v,dst=/d,volume-nocopy,subpath=a/b");
        assert!(s.options.nocopy);
        assert_eq!(s.options.subpath.as_deref(), Some("a/b"));
        let s = mount("type=bind,src=/s,dst=/d,idmap=uids=0-1-1;gids=0-1-1");
        assert_eq!(
            s.options.idmap.as_deref(),
            Some("idmap=uids=0-1-1;gids=0-1-1")
        );
        let s = mount("type=tmpfs,destination=/t,tmpfs-size=10m,tmpfs-mode=700");
        assert_eq!(s.options.tmpfs, ["size=10m", "mode=700"]);
        let s = mount("type=ramfs,destination=/r,nosuid,ro");
        let oci = s.to_oci_mount(Path::new("/v")).unwrap();
        assert_eq!(
            (
                oci.mount_type.as_str(),
                oci.source.as_str(),
                oci.options.as_slice()
            ),
            (
                "ramfs",
                "ramfs",
                ["ro".to_string(), "nosuid".to_string()].as_slice()
            )
        );
        assert_eq!(
            mount("type=bind,src=/s,dst=/d,Z").options.selinux_relabel,
            Some(SelinuxRelabel::Private)
        );
        let s = mount("type=image,source=alpine,destination=/img,subpath=/etc,rw");
        assert_eq!(s.mount_type, MountType::Image);
        assert!(s.options.image_rw);
        for bad in [
            "type=bind,src=/s",
            "type=bind,dst=/d",
            "type=bind,src=rel,dst=/d",
            "type=weird,src=/s,dst=/d",
            "type=bind,src=/s,dst=/d,unknown=1",
            "type=bind,src=/s,dst=/d,bind-propagation=x",
            "type=bind,src=/s,dst=/d,ro=maybe",
            "type=bind,src=/s,dst=/d,subpath=x",
            "type=tmpfs,dst=/t,subpath=x",
            "type=volume,src=v,dst=/d,subpath=../x",
            "type=volume,src=v,dst=/d,subpath=",
            "type=tmpfs,dst=/t,idmap",
            "type=ramfs,dst=/t,tmpfs-size=1m",
            "type=tmpfs,dst=/t,relabel=shared",
            "type=image,dst=/i",
            "type=volume,src=bad/name,dst=/d",
            "type=bind,src=/s,dst=relative",
            "type=bind,src=/s,dst=/",
        ] {
            assert!(MountSpec::parse_mount_arg(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn test_tmpfs_arg() {
        let s = MountSpec::parse_tmpfs_arg("/run/x:size=1m,mode=1777,ro,noexec").unwrap();
        let c = s.to_mount_config(Path::new("/v")).unwrap();
        assert_eq!(c.mount_type.as_deref(), Some("tmpfs"));
        assert_eq!(c.target, "/run/x");
        assert!(c.options.contains(&"ro".to_string()));
        assert!(c.options.contains(&"noexec".to_string()));
        assert!(c.options.contains(&"size=1m".to_string()));
        // the defaults that the user did not override, podman's: no noexec
        for d in ["nosuid", "nodev", "tmpcopyup"] {
            assert!(c.options.contains(&d.to_string()), "{d}");
        }
        assert_eq!(c.options.iter().filter(|o| *o == "noexec").count(), 1);
        let c = MountSpec::parse_tmpfs_arg("/t:exec,notmpcopyup")
            .unwrap()
            .to_mount_config(Path::new("/v"))
            .unwrap();
        assert!(
            c.options.contains(&"exec".to_string()) && !c.options.contains(&"noexec".to_string())
        );
        assert!(
            !c.options.iter().any(|o| o.ends_with("tmpcopyup")),
            "{:?}",
            c.options
        );
        assert!(MountSpec::parse_tmpfs_arg("rel").is_err());
    }

    /// `--volumes-from` a container whose image had hostile volume keys:
    /// the anonymous volume is taken at its path, as values (a container)
    /// or as the text of `-v` (a pod), and never becomes a host path, a
    /// type or an option; a path the text cannot say is refused.
    #[test]
    fn volumes_from_a_hostile_image_are_its_volumes_only() {
        use velarx_proto::workload::{ContainerMount, MountKind};
        use velarx_wire::request::volumes_from_args;
        let name = "ab".repeat(32);
        let plain = |dest: &str| {
            let mut s = MountSpec::volume(&name, dest, &["nosuid".into()]).unwrap();
            s.target = "/plain".into();
            format!("{s:?}")
        };
        let want = plain("/plain");
        for dest in [
            "/:/host",
            "/a,suid,dev,exec,size=1g",
            "/a,O,upperdir=/u",
            "/type=bind,src=/,dst=/h",
            "/a:/b:Z,U",
            "/\"",
            "/proc",
            "/etc/passwd",
        ] {
            let info = [ContainerMount {
                kind: MountKind::Volume,
                name: name.clone(),
                destination: dest.into(),
                options: ["rbind", "nosuid", "rprivate"].map(String::from).into(),
                ..Default::default()
            }];
            let f = volumes_from_args(&info, "").unwrap().remove(0);
            let mut by_value = MountSpec::volume(&f.source, &f.dest, &f.options).unwrap();
            assert_eq!(by_value.target, dest, "{dest}");
            by_value.target = "/plain".into();
            assert_eq!(format!("{by_value:?}"), want, "{dest}");
            match f.text() {
                Ok(text) => {
                    let mut by_text = MountSpec::parse_volume_arg(&text).unwrap();
                    assert_eq!(by_text.target, dest, "{text}");
                    by_text.target = "/plain".into();
                    assert_eq!(format!("{by_text:?}"), want, "{text}");
                }
                Err(_) => assert!(dest.contains(':'), "{dest}"),
            }
        }
    }

    #[test]
    fn an_anonymous_volume_of_a_value_is_a_path_not_a_mount() {
        for path in [
            "/:/host", "/a:ro", "/a:/b:ro", "/data", "/a,b", "/a\"b", "/a b/é",
        ] {
            let spec = MountSpec::volume("", path, &[]).unwrap();
            assert_eq!(
                (spec.mount_type, spec.source, spec.target.as_str()),
                (MountType::Volume, None, path)
            );
            assert!(!spec.options.read_only);
        }
    }

    /// Whatever the path of an anonymous volume given as a value holds (a
    /// `VOLUME` of a build stage), the container gets an anonymous volume at
    /// the cleaned path, the same mount as any other but its target, or it
    /// is refused: no host path, type or option comes from the text.
    #[test]
    fn no_anonymous_volume_of_a_value_makes_a_host_mount_or_an_option() {
        let mount = |path: &str| MountSpec::volume("", path, &[]);
        let plain = format!("{:?}", mount("/plain").unwrap());
        let long = format!("/{}", "a/".repeat(3000));
        for path in [
            "/:/host",
            "/a,suid,dev,exec,size=1g",
            "/a,O,upperdir=/u,workdir=/w",
            "/a:/b:Z,U,idmap",
            "/type=bind,src=/,dst=/h",
            "/a/../b",
            "/../../etc",
            "/\"",
            "/proc",
            "/sys",
            "/etc/passwd",
            &long,
        ] {
            let mut spec = mount(path).unwrap();
            assert_eq!(spec.target, clean_target(path).unwrap(), "{path}");
            spec.target = "/plain".into();
            assert_eq!(format!("{spec:?}"), plain, "{path}");
        }
        for path in [
            "",
            "relative",
            "a:/b",
            "type=bind,src=/,dst=/h",
            "//",
            "/..",
            "\"",
            "\0",
            "/a\0b",
        ] {
            assert!(mount(path).is_err(), "{path:?}");
        }
    }
}
