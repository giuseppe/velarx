// SPDX-License-Identifier: Apache-2.0
use super::words::{csv_fields, csv_line, join, quote_path, split, Split};
use super::*;

/// Translate the files (name, text), which are in `/q`.
fn run(files: &[(&str, &str)], user: bool) -> Vec<Outcome> {
    let files = files
        .iter()
        .map(|(name, text)| Quadlet {
            name: (*name).to_owned(),
            path: format!("/q/{name}"),
            unit: Unit::parse(text).unwrap(),
            error: None,
        })
        .collect();
    let options = Options {
        velarx: "/bin/velarx",
        user,
        exists: &|path| path == "/dev/null",
    };
    translate(files, &options)
}

fn outcome(files: &[(&str, &str)], name: &str) -> Outcome {
    let found = run(files, false).into_iter().find(|o| o.name == name);
    found.unwrap()
}

fn service(files: &[(&str, &str)], name: &str) -> Service {
    match outcome(files, name).service {
        Ok(service) => service,
        Err(e) => panic!("{name}: {e}"),
    }
}

fn error(files: &[(&str, &str)], name: &str) -> String {
    match outcome(files, name).service {
        Ok(service) => panic!("{name} is a service:\n{}", service.unit),
        Err(e) => e,
    }
}

/// The values of a key of the service, without the path of velarx.
fn values(service: &Service, group: &str, key: &str) -> Vec<String> {
    let values = service.unit.all(group, key);
    values
        .iter()
        .map(|v| v.replace("/bin/velarx ", ""))
        .collect()
}

/// The command of a unit alone in its directory.
fn start(name: &str, text: &str) -> String {
    values(&service(&[(name, text)], name), "Service", "ExecStart").remove(0)
}

/// The options `run` has for the lines of a `[Container]`.
fn options(lines: &str) -> String {
    let text = format!("[Container]\nImage=localhost/i\n{lines}\n[Service]\nType=oneshot\n");
    let command = start("c.container", &text);
    let rest = command
        .strip_prefix("run --name systemd-%N --replace --rm")
        .unwrap();
    rest.replacen(" --cgroups=split", "", 1)
        .strip_suffix(" localhost/i")
        .unwrap()
        .trim_start()
        .to_owned()
}

#[test]
fn a_unit_is_written_as_it_was_read() {
    let text = "# top\n[A]\n# one\nk=v \\x\nk=\n\n[B]\nz=%n\n";
    assert_eq!(Unit::parse(text).unwrap().to_string(), text);
    // a group that comes twice is one
    let unit = Unit::parse("[A]\na=1\n[B]\nb=1\n[A]\na=2\n").unwrap();
    assert_eq!(unit.to_string(), "[A]\na=1\na=2\n\n[B]\nb=1\n");
}

#[test]
fn a_backslash_continues_a_line() {
    let of = |text: &str| Unit::parse(text).unwrap().last("A", "k").map(str::to_owned);
    assert_eq!(of("[A]\nk=a \\\n  b\n"), Some("a b".into()));
    // over comments and empty lines, and with spaces after the backslash
    assert_eq!(of("[A]\nk=a \\  \n# no\n\n; no\nb\n"), Some("a b".into()));
    // at the end of the file too
    assert_eq!(of("[A]\nk=a \\\n"), Some("a ".into()));
    assert_eq!(of("[A]\nk=a \\\n\n"), Some("a ".into()));
}

#[test]
fn what_is_no_unit_file_names_the_line() {
    for (text, line) in [
        ("[A]\nword\n", "line 2: \"word\""),
        ("k=v\n", "line 1: a key before the first group"),
        ("[A]\n\n=v\n", "line 3: \"=v\""),
        ("[]\n", "line 1: invalid group name"),
        ("[A] x\n", "line 1: \"[A] x\""),
    ] {
        let e = Unit::parse(text).err().unwrap();
        assert!(e.starts_with(line), "{text:?}: {e}");
    }
}

#[test]
fn the_values_of_a_key() {
    let unit =
        Unit::parse("[A]\nk=1\nk=\nk=2\nk=3\nq=\"a b\" \nh=\"a\" b\nyes=On\nno=x\n").unwrap();
    assert_eq!(unit.all("A", "k"), ["2", "3"]);
    assert_eq!(unit.get("A", "k"), Some("3"));
    // the quotes go only when they are around all of it
    assert_eq!(unit.get("A", "q"), Some("a b"));
    assert_eq!(unit.get("A", "h"), Some("\"a\" b"));
    assert_eq!(unit.boolean("A", "yes"), Some(true));
    assert_eq!(unit.boolean("A", "no"), Some(false));
    assert_eq!(unit.boolean("A", "none"), None);
}

#[test]
fn words_of_a_command_line() {
    let args = |text| split(text, Split::Args);
    assert_eq!(args(" a  'b c'\"d\"\te ").unwrap(), ["a", "b cd", "e"]);
    assert_eq!(
        args(r#"\x41\101\u00e9\U0001f600\s\t\"'\\'"#).unwrap(),
        ["AA\u{e9}\u{1f600} \t\"\\"]
    );
    // an empty word is a word
    assert_eq!(args(r#"a "" b"#).unwrap(), ["a", "", "b"]);
    // open quotes and a last backslash end with the line
    assert_eq!(args("a 'b c").unwrap(), ["a", "b c"]);
    assert_eq!(args("a \\").unwrap(), ["a"]);
    assert_eq!(args("a\0b c").unwrap(), ["a"]);
    for bad in [
        r"\d",
        r"\x4",
        r"\x00",
        r"\000",
        r"\777",
        r"\Uffffffff",
        r"\é",
    ] {
        assert_eq!(args(bad), Err("unsupported escape char"), "{bad}");
    }
}

#[test]
fn words_of_a_list_keep_the_backslash() {
    let list = |text| split(text, Split::List);
    assert_eq!(list(r#"a\b "c d" 'e'"#).unwrap(), [r"a\b", "c d", "e"]);
    assert_eq!(list("a 'b"), Err("unbalanced quotes"));
}

/// What systemd reads as the words, by its rules (systemd.service(5),
/// "Command lines", and systemd.syntax(7), "Quoting").
#[test]
fn the_words_of_a_command_as_systemd_reads_them() {
    for (word, text) in [
        ("plain", "plain"),
        // for systemd: a specifier, a variable, and their doubled signs
        ("%n", "%n"),
        ("100%%", "100%%"),
        ("$X", "$X"),
        ("${X}$$", "${X}$$"),
        // no word of their own but the first of the line
        ("-x", "-x"),
        ("@:+!|", "@:+!|"),
        // the end of a command, unless it is quoted
        (";", r#"";""#),
        (r"\;", r#""\\;""#),
        (";;", ";;"),
        ("a;", "a;"),
        ("", r#""""#),
        ("a b", r#""a\x20b""#),
        ("\"q\"", r#""\"q\"""#),
        ("it's", r#""it's""#),
        ("a\\", r#""a\\""#),
        (
            "\n\t\r\x07\x08\x0b\x0c\x01\x7f",
            r#""\n\t\r\a\b\v\f\x01\x7f""#,
        ),
        // `\x80` is a byte and no character for systemd
        ("\u{80}\u{e9}", "\u{80}\u{e9}"),
    ] {
        assert_eq!(join(&[word.to_owned()]), text, "{word:?}");
    }
    assert_eq!(join(&["a".into(), ";".into(), "/b".into()]), r#"a ";" /b"#);
}

#[test]
fn a_path_in_a_list_has_no_escapes_of_c() {
    assert_eq!(quote_path("/a/%h"), "/a/%h");
    assert_eq!(quote_path("/a b"), r#""/a b""#);
    assert_eq!(quote_path(r#"/a"b\c'"#), r#""/a\"b\\c'""#);
}

#[test]
fn a_last_backslash_does_not_take_the_next_line() {
    let text = "[Volume]\n[Service]\nEnvironment=X=a\\\\\n";
    let made = service(&[("v.volume", text)], "v.volume").unit.to_string();
    let next = "\nEnvironment=X=a\\\\\nExecStart=/bin/velarx volume create ";
    assert!(made.contains(next), "{made}");
}

#[test]
fn a_value_of_empty_words_is_no_words() {
    for key in [
        "PodmanArgs",
        "GlobalArgs",
        "Exec",
        "Mount",
        "ReloadCmd",
        "EnvironmentFile",
        "Secret",
        "Mask",
        "Unmask",
        "Environment",
    ] {
        for empty in ["\"\"", "''", "\"\" ''"] {
            assert_eq!(options(&format!("{key}={empty}")), "", "{key}={empty}");
        }
    }
    // among others, it is one only where the words are a command line
    assert_eq!(options("PodmanArgs=--a \"\" b"), "--a \"\" b");
    assert_eq!(options("Secret=a \"\" b"), "--secret a --secret b");
}

#[test]
fn a_semicolon_is_no_other_command() {
    let exec = |exec: &str| {
        let text =
            format!("[Container]\nImage=localhost/i\nExec={exec}\n[Service]\nType=oneshot\n");
        let command = start("c.container", &text);
        command.split_once(" localhost/i ").unwrap().1.to_owned()
    };
    assert_eq!(exec(r#"a ";" /b"#), r#"a ";" /b"#);
    assert_eq!(exec("a ; /b"), r#"a ";" /b"#);
    assert_eq!(exec(r"a \; /b"), r#"a ";" /b"#);
    assert_eq!(exec(r"a \;"), r#"a ";""#);
}

#[test]
fn a_path_is_no_text_of_systemd() {
    let run = |path: &str, error: Option<String>| {
        let file = Quadlet {
            name: "c.container".into(),
            path: path.into(),
            unit: Unit::parse(
                "[Container]\nImage=localhost/i\nVolume=./a b:/d\nEnvironmentFile=e\n",
            )
            .unwrap(),
            error,
        };
        let options = Options {
            velarx: "/5%/velarx",
            user: false,
            exists: &|_| true,
        };
        translate(vec![file], &options).remove(0).service
    };
    let service = run("/q%n/c.container", None).ok().unwrap();
    let line = values(&service, "Service", "ExecStart").remove(0);
    assert!(line.starts_with("/5%%/velarx run "), "{line}");
    assert!(line.contains(" --env-file /q%%n/e "), "{line}");
    assert_eq!(
        values(&service, "Unit", "SourcePath"),
        ["/q%%n/c.container"]
    );
    let mounts = values(&service, "Unit", "RequiresMountsFor");
    assert_eq!(mounts, ["%t/containers", r#""/q%%n/a b""#]);
    let e = run("/q\nx/c.container", None).err().unwrap();
    assert!(e.contains("control character"), "{e}");
    assert_eq!(
        run("/q/c.container", Some("no".into())).err().unwrap(),
        "no"
    );
}

#[test]
fn a_mount_is_a_line_of_csv() {
    let fields = csv_fields(r#"a,"b,""c""",,d"#).unwrap();
    assert_eq!(fields, ["a", "b,\"c\"", "", "d"]);
    assert_eq!(csv_line(&fields), r#"a,"b,""c""",,d"#);
    for bad in ["", "a\nb", "a\"b", "\"a", "\"a\"b"] {
        assert!(csv_fields(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn dropins_from_the_most_specific() {
    assert_eq!(
        dropin_dirs("a-b-c.container"),
        [
            "a-b-c.container.d",
            "a-b-.container.d",
            "a-.container.d",
            "container.d"
        ]
    );
    assert_eq!(
        dropin_dirs("a-b@x.pod"),
        [
            "a-b@x.pod.d",
            "a-b@.pod.d",
            "a-@.pod.d",
            "a-.pod.d",
            "pod.d"
        ]
    );
    assert_eq!(template_parts("a@b@c.pod"), Some(("a", "b@c")));
    assert_eq!(template_parts("a.pod"), None);
}

#[test]
fn a_container() {
    let text = "# note\n[Container]\nImage=localhost/i\nExec=sh -c 'echo $x'\n\n[Service]\nRestart=no\n\n[Install]\nWantedBy=default.target\n";
    let service = service(&[("web.container", text)], "web.container");
    assert_eq!(service.name, "web.service");
    assert_eq!(
        service.unit.to_string(),
        "# note
[X-Container]
Image=localhost/i
Exec=sh -c 'echo $x'

[Service]
Restart=no
Environment=PODMAN_SYSTEMD_UNIT=%n
KillMode=mixed
ExecStop=/bin/velarx rm -v -f -i systemd-%N
ExecStopPost=-/bin/velarx rm -v -f -i systemd-%N
Delegate=yes
Type=notify
NotifyAccess=all
SyslogIdentifier=%N
ExecStart=/bin/velarx run --name systemd-%N --replace --rm --cgroups=split --sdnotify=conmon -d localhost/i sh -c \"echo\\x20$x\"

[Install]
WantedBy=default.target

[Unit]
Wants=network-online.target
After=network-online.target
SourcePath=/q/web.container
RequiresMountsFor=%t/containers
"
    );
}

#[test]
fn the_keys_of_a_container_are_options() {
    for (line, option) in [
        (
            "AddCapability=CAP_A CAP_B",
            "--cap-add cap_a --cap-add cap_b",
        ),
        (
            "AddDevice=/dev/a -/dev/null:/x -/dev/none",
            "--device /dev/a --device /dev/null:/x",
        ),
        ("AddHost=h:1.2.3.4", "--add-host h:1.2.3.4"),
        (
            "Annotation=\"a=b c\" d",
            "--annotation \"a=b\\x20c\" --annotation d",
        ),
        (
            "AutoUpdate=registry",
            "--label io.containers.autoupdate=registry",
        ),
        ("Entrypoint=", "--entrypoint="),
        (
            "Environment=B=1 A=2\nEnvironment=B=3",
            "--env A=2 --env B=3",
        ),
        (
            "EnvironmentFile=env %h/e /e",
            "--env-file /q/env --env-file %h/e --env-file /e",
        ),
        ("ExposeHostPort=80-90/udp", "--expose 80-90/udp"),
        (
            "HealthCmd=curl -f x || exit 1",
            "--health-cmd \"curl\\x20-f\\x20x\\x20||\\x20exit\\x201\"",
        ),
        (
            "LogDriver=journald\nLogOpt=a=b",
            "--log-driver journald --log-opt a=b",
        ),
        ("Mask=/a:/b", "--security-opt mask=/a:/b"),
        ("Mount=type=tmpfs,dst=/t", "--mount type=tmpfs,dst=/t"),
        (
            "Mount=dst=/t,src=./d,type=bind",
            "--mount type=bind,dst=/t,source=/q/d",
        ),
        ("Network=host", "--network host"),
        ("NoNewPrivileges=yes", "--security-opt=no-new-privileges"),
        ("NoNewPrivileges=no", ""),
        ("PodmanArgs=--x \"y z\" \"\"", "--x \"y\\x20z\" \"\""),
        (
            "ReadOnly=no\nVolatileTmp=yes",
            "--read-only=false --tmpfs /tmp:rw,size=512M,mode=1777",
        ),
        ("RunInit=yes", "--init"),
        ("SecurityLabelType=t", "--security-opt label=type:t"),
        ("Tmpfs=/t\nTmpfs=\nTmpfs=/u", "--tmpfs /u"),
        ("User=a\nGroup=b", "--user a:b"),
        (
            "RemapUsers=keep-id\nRemapUid=1\nRemapGid=2",
            "--userns keep-id:uid=1,gid=2",
        ),
        (
            "RemapUsers=auto\nRemapUidSize=0x10",
            "--userns auto:size=16",
        ),
        ("RemapUsers=manual\nRemapUid=0:1:2", "--uidmap 0:1:2"),
        (
            "Volume=/s:/d:ro\nVolume=/v\nVolume=../s:/d",
            "-v /s:/d:ro -v /v -v /s:/d",
        ),
    ] {
        assert_eq!(options(line), option, "{line}");
    }
}

#[test]
fn global_arguments_are_in_every_command() {
    let text = "[Container]\nImage=localhost/i\nGlobalArgs=--config \"/a b\"\nReloadSignal=HUP\n";
    let service = service(&[("c.container", text)], "c.container");
    for key in ["ExecStart", "ExecStop", "ExecStopPost", "ExecReload"] {
        let line = values(&service, "Service", key).remove(0);
        assert!(
            line.replace("---", "--")
                .starts_with("--config \"/a\\x20b\" "),
            "{key}: {line}"
        );
    }
}

#[test]
fn a_reload_runs_a_command_or_sends_a_signal() {
    let reload = |lines: &str| {
        let text = format!("[Container]\nImage=localhost/i\nContainerName=n\n{lines}\n");
        values(
            &service(&[("c.container", &text)], "c.container"),
            "Service",
            "ExecReload",
        )
    };
    assert_eq!(reload("ReloadCmd=/r now"), ["exec n /r now"]);
    assert_eq!(reload("ReloadSignal=USR1"), ["kill --signal USR1 n"]);
    assert!(reload("").is_empty());
}

#[test]
fn files_name_what_the_others_make() {
    let files = [
        ("n.network", "[Network]\n"),
        ("v.volume", "[Volume]\nVolumeName=vol\nServiceName=svc\n"),
        ("i.image", "[Image]\nImage=localhost/i\nImageTag=localhost/tag\n"),
        ("b.build", "[Build]\nImageTag=localhost/b\nSetWorkingDirectory=unit\n"),
        ("a.artifact", "[Artifact]\nArtifact=localhost/a\n"),
        ("p.pod", "[Pod]\n"),
        (
            "c.container",
            "[Unit]\nWants=o.container x.service\n[Container]\nImage=i.image\nNetwork=n.network:ip=1.2.3.4\nVolume=v.volume:/v:ro\nMount=type=artifact,src=a.artifact,dst=/a\nPod=p.pod\n",
        ),
        (
            "o.container",
            "[Container]\nImage=b.build\nNetwork=c.container\nPod=p.pod\nStartWithPod=no\n",
        ),
    ];
    let c = service(&files, "c.container");
    let command = values(&c, "Service", "ExecStart").remove(0);
    for part in [
        " --network systemd-n:ip=1.2.3.4 ",
        " -v vol:/v:ro ",
        " --mount type=artifact,source=localhost/a,dst=/a ",
        " --pod systemd-p ",
        " localhost/tag",
    ] {
        assert!(command.contains(part), "{part}: {command}");
    }
    assert_eq!(
        values(&c, "Unit", "Wants"),
        ["network-online.target", "o.service x.service"]
    );
    assert_eq!(
        values(&c, "Unit", "Requires"),
        [
            "i-image.service",
            "n-network.service",
            "svc.service",
            "a-artifact.service"
        ]
    );
    assert_eq!(values(&c, "Unit", "BindsTo"), ["p-pod.service"]);
    let o = values(&service(&files, "o.container"), "Service", "ExecStart").remove(0);
    assert!(o.contains(" --network container:systemd-c "), "{o}");
    assert!(o.ends_with(" localhost/b"), "{o}");
    let p = service(&files, "p.pod");
    assert_eq!(p.name, "p-pod.service");
    assert_eq!(values(&p, "Unit", "Before"), ["c.service"]);
}

#[test]
fn a_pod() {
    let service = service(
        &[("p.pod", "[Pod]\nPodName=n\nPublishPort=80:80\n")],
        "p.pod",
    );
    let of = |key| values(&service, "Service", key).remove(0);
    assert_eq!(
        of("ExecStartPre"),
        "pod create --infra-conmon-pidfile=%t/%N.pid --replace --exit-policy stop --publish 80:80 --infra-name n-infra --name n"
    );
    assert_eq!(of("ExecStart"), "pod start n");
    assert_eq!(of("ExecStop"), "pod stop --ignore --time=10 n");
    assert_eq!(of("ExecStopPost"), "pod rm --ignore --force n");
    assert_eq!(of("Type"), "forking");
    assert_eq!(of("PIDFile"), "%t/%N.pid");
    assert_eq!(of("Restart"), "on-failure");
}

#[test]
fn a_kube_file() {
    let text = "[Kube]\nYaml=a.yaml\nConfigMap=%h/m.yaml\nAutoUpdate=registry web/local\nKubeDownForce=yes\nSetWorkingDirectory=yaml\n";
    let service = service(&[("k.kube", text)], "k.kube");
    let of = |key| values(&service, "Service", key).remove(0);
    assert_eq!(
        of("ExecStart"),
        "kube play --replace --service-container=true --annotation=io.containers.autoupdate=registry --annotation=io.containers.autoupdate/web=local --configmap %h/m.yaml /q/a.yaml"
    );
    assert_eq!(of("ExecStopPost"), "kube down --force /q/a.yaml");
    assert_eq!(of("WorkingDirectory"), "/q");
}

#[test]
fn a_network_and_a_volume() {
    assert_eq!(
        start("n.network", "[Network]\nInternal=yes\nSubnet=10.0.0.0/8\nGateway=10.0.0.1\nSubnet=11.0.0.0/8\nOptions=a=b\n"),
        "network create --ignore --internal --subnet 10.0.0.0/8 --gateway 10.0.0.1 --subnet 11.0.0.0/8 --opt a=b systemd-n"
    );
    assert_eq!(
        start("v.volume", "[Volume]\nUser=010\nGroup=5\nCopy=no\nDevice=/d\nType=bind\nOptions=ro\n"),
        "volume create --ignore --opt nocopy --opt device=/d --opt type=bind --opt o=uid=8,gid=5,ro systemd-v"
    );
    assert_eq!(
        start("v.volume", "[Volume]\nUser=root\n"),
        "volume create --ignore --opt o=uid=0 systemd-v"
    );
    // a template
    assert_eq!(
        start("t@.volume", "[Volume]\n"),
        "volume create --ignore systemd-t-%i"
    );
    assert_eq!(
        service(&[("t@.volume", "[Volume]\n")], "t@.volume").name,
        "t-volume@.service"
    );
}

#[test]
fn a_build_finds_its_context() {
    for (lines, end, directory) in [
        ("SetWorkingDirectory=unit", "/q", Some("/q")),
        ("SetWorkingDirectory=/ctx", "/ctx", None),
        ("SetWorkingDirectory=httpd", "httpd", Some("/q")),
        (
            "SetWorkingDirectory=https://h/x.git",
            "https://h/x.git",
            None,
        ),
        (
            "SetWorkingDirectory=file\nFile=sub/C",
            "--file sub/C /q/sub",
            Some("/q/sub"),
        ),
        ("File=/a/C", "--file /a/C /a", None),
        ("File=%h/d/C", "--file %h/d/C %h/d", None),
        ("File=https://h/C", "--file https://h/C", None),
    ] {
        let text = format!("[Build]\nImageTag=localhost/b\n{lines}\n");
        let service = service(&[("b.build", &text)], "b.build");
        let command = values(&service, "Service", "ExecStart").remove(0);
        assert_eq!(command, format!("build --tag localhost/b {end}"));
        assert_eq!(service.unit.get("Service", "WorkingDirectory"), directory);
    }
}

#[test]
fn a_user_service_waits_with_a_user_unit() {
    let text = "[Volume]\n[Quadlet]\nDefaultDependencies=no\n";
    let made = run(&[("a.volume", "[Volume]\n"), ("b.volume", text)], true);
    let wants: Vec<_> = made
        .iter()
        .map(|o| values(o.service.as_ref().ok().unwrap(), "Unit", "Wants"))
        .collect();
    assert_eq!(wants[0], ["velarx-user-wait-network-online.service"]);
    assert!(wants[1].is_empty());
}

#[test]
fn what_is_refused() {
    for (name, text, said) in [
        ("c.container", "[Container]\nImage=localhost/i\nBogus=1\n", "unsupported key 'Bogus' in group 'Container' in /q/c.container"),
        ("c.volume", "[Quadlet]\nBogus=1\n", "unsupported key 'Bogus' in group 'Quadlet' in /q/c.volume"),
        ("c.pod", "[Pod]\nContainersConfModule=/m\n", "the key 'ContainersConfModule' in group 'Pod' in /q/c.pod is not supported: velarx reads no containers.conf (--module)"),
        ("c.image", "[Image]\nImage=localhost/i\nDecryptionKey=/k\n", "the key 'DecryptionKey' in group 'Image' in /q/c.image is not supported: velarx pulls nothing that is encrypted (--decryption-key)"),
        ("c.container", "[Container]\n", "no Image or Rootfs key specified"),
        ("c.container", "[Container]\nImage=x.image\n", "requested Quadlet image x.image was not found"),
        ("c.container", "[Container]\nImage=localhost/i\nPod=p\n", "pod p is not Quadlet based"),
        ("c.container", "[Container]\nImage=localhost/i\nMount=type=bind,dst=/x\n", "source parameter is required for mount type bind"),
        ("c.container", "[Container]\nImage=localhost/i\nExposeHostPort=x\n", "invalid port format 'x'"),
        ("c.container", "[Container]\nImage=localhost/i\n[Service]\nType=simple\n", "invalid service Type 'simple'"),
        ("c.container", "[Container]\nImage=localhost/i\n[Service]\nKillMode=none\n", "invalid KillMode 'none'"),
        ("c.container", "[Container]\nImage=localhost/i\nServiceName=../x\n", "invalid ServiceName '../x'"),
        ("c.container", "[Unit]\nAfter=x.volume\n[Container]\nImage=localhost/i\n", "unable to translate dependency for x.volume"),
        ("c.volume", "[Volume]\nUser=alice\n", "the value 'alice' of User is not a number"),
        ("c.network", "[Network]\nGateway=1.2.3.4\n", "cannot set gateway or range without subnet"),
        ("c.kube", "[Kube]\nYaml=a b\nSetWorkingDirectory=yaml\n", "SetWorkingDirectory=yaml is only supported when a single Yaml key is provided"),
        ("c.build", "[Build]\nImageTag=t\nFile=C\n", "relative path in File key requires SetWorkingDirectory key to be set"),
    ] {
        assert_eq!(error(&[(name, text)], name), said);
    }
    // the file that names one with an error has one too
    let files = [
        ("v.volume", "[Volume]\nBogus=1\n"),
        (
            "c.container",
            "[Container]\nImage=localhost/i\nVolume=v.volume:/v\n",
        ),
    ];
    assert_eq!(error(&files, "c.container"), "v.volume has an error");
}

#[test]
fn what_is_ignored_is_told() {
    let text = "[Container]\nImage=localhost/i\nRemapUsers=auto\nRemapUidSize=x\n";
    let made = outcome(&[("c.container", text)], "c.container");
    let line = values(&made.service.ok().unwrap(), "Service", "ExecStart").remove(0);
    assert!(line.contains(" --userns auto localhost/i"), "{line}");
    assert_eq!(
        made.warnings,
        ["the value 'x' of RemapUidSize is not a number: it is ignored"]
    );
    let text =
        "[Container]\nImage=short\nExec=a \\d\nSecret=\\q\nAddDevice='x\n[Service]\nUser=u\n";
    let outcome = outcome(&[("c.container", text)], "c.container");
    assert!(outcome.service.is_ok());
    for (at, said) in [
        "using key User in the Service group",
        "\"short\" which not a fully qualified",
        "AddDevice='x is ignored: unbalanced quotes",
        "Secret=\\q is ignored: unsupported escape char",
        "Exec=a \\d is ignored: unsupported escape char",
    ]
    .iter()
    .enumerate()
    {
        assert!(
            outcome.warnings[at].contains(said),
            "{:?}",
            outcome.warnings
        );
    }
    assert_eq!(outcome.warnings.len(), 5);
}

#[test]
fn no_text_makes_it_panic() {
    // every text of up to four pieces, as a file of each type and as the
    // value of keys that are taken apart
    let pieces = [
        "", "[", "]", "=", "\\", "\"", "'", ",", ":", "%", "@", "/", ".", "\n", "\0", "é", "type=",
        "-",
    ];
    let n = pieces.len();
    for i in 0..n * n * n * n {
        let text: String = [i, i / n, i / n / n, i / n / n / n]
            .iter()
            .map(|at| pieces[at % n])
            .collect();
        let _ = Unit::parse(&text);
        if i >= n * n * n {
            continue;
        }
        let keys = [
            "Image",
            "Mount",
            "Volume",
            "Network",
            "Pod",
            "AddDevice",
            "Exec",
            "ServiceName",
            "ExposeHostPort",
        ];
        let container: String = keys.iter().map(|k| format!("{k}={text}\n")).collect();
        let name = format!("{text}.container").replace(['/', '\n'], "");
        for (name, text) in [
            (name.as_str(), format!("[Container]\n{container}")),
            (
                "é@.volume",
                format!("[Volume]\nUser={text}\nType={text}\nDevice={text}\n"),
            ),
            (
                "k.kube",
                format!("[Kube]\nYaml={text}\nSetWorkingDirectory=yaml\n"),
            ),
            (
                "b.build",
                format!("[Build]\nImageTag={text}\nFile={text}\nSetWorkingDirectory={text}\n"),
            ),
        ] {
            let Ok(unit) = Unit::parse(&text) else {
                continue;
            };
            let file = Quadlet {
                name: name.to_owned(),
                path: format!("/q/{name}"),
                unit,
                error: None,
            };
            let options = Options {
                velarx: "velarx",
                user: true,
                exists: &|_| false,
            };
            for made in translate(vec![file], &options) {
                if let Ok(service) = made.service {
                    // what is written is a unit file again
                    Unit::parse(&service.unit.to_string()).unwrap();
                }
            }
            dropin_dirs(name);
        }
    }
}

#[test]
fn an_error_goes_to_every_file_that_names_the_one_with_it() {
    let image = "[Container]\nImage=localhost/i\n";
    for (bad, naming) in [
        ("x.image", "[Container]\nImage=x.image\n".to_owned()),
        ("x.build", "[Container]\nImage=x.build\n".to_owned()),
        ("x.volume", format!("{image}Volume=x.volume:/v\n")),
        ("x.network", format!("{image}Network=x.network\n")),
        ("x.container", format!("{image}Network=x.container\n")),
        ("x.pod", format!("{image}Pod=x.pod\n")),
        ("x.kube", format!("[Unit]\nAfter=x.kube\n{image}")),
        ("x.artifact", format!("[Unit]\nWants=x.artifact\n{image}")),
    ] {
        let kind = Kind::of(bad).unwrap().group();
        let broken = format!("[{kind}]\nBogus=1\n");
        let files = [
            (bad, broken.as_str()),
            ("a.container", naming.as_str()),
            // and to those that name that one, in any order of the types
            ("b.volume", "[Unit]\nBefore=a.container\n[Volume]\n"),
            ("p.pod", "[Pod]\n"),
            ("other.volume", "[Volume]\n"),
        ];
        assert_eq!(error(&files, "a.container"), format!("{bad} has an error"));
        assert_eq!(error(&files, "b.volume"), "a.container has an error");
        assert!(error(&files, bad).starts_with("unsupported key 'Bogus'"));
        service(&files, "other.volume");
    }
    // a pod does not name a container that is not made
    let files = [
        ("p.pod", "[Pod]\n"),
        (
            "a.container",
            "[Unit]\nAfter=z.kube\n[Container]\nImage=localhost/i\nPod=p.pod\n",
        ),
        ("z.kube", "[Kube]\n"),
    ];
    let pod = service(&files, "p.pod");
    assert_eq!(values(&pod, "Unit", "Wants"), ["network-online.target"]);
}

#[test]
fn each_instance_has_a_name_of_its_own() {
    let last = |name: &str, group: &str, key: &str| {
        let text = format!("[{group}]\n");
        let line = values(&service(&[(name, &text)], name), "Service", key).remove(0);
        line.rsplit(' ').next().unwrap().to_owned()
    };
    for (stem, name) in [
        ("p", "systemd-p"),
        ("p@", "systemd-p-%i"),
        ("p@a", "systemd-p-a"),
        ("5%", "systemd-5%%"),
    ] {
        assert_eq!(last(&format!("{stem}.pod"), "Pod", "ExecStart"), name);
        assert_eq!(last(&format!("{stem}.volume"), "Volume", "ExecStart"), name);
        assert_eq!(
            last(&format!("{stem}.network"), "Network", "ExecStart"),
            name
        );
    }
    let container = "[Container]\nImage=localhost/i\nPod=p@.pod\nVolume=v@a.volume:/v\n";
    let files = [
        ("p@.pod", "[Pod]\n"),
        ("v@a.volume", "[Volume]\n"),
        ("c@.container", container),
    ];
    let made = service(&files, "c@.container");
    let line = values(&made, "Service", "ExecStart").remove(0);
    assert!(line.contains(" --pod systemd-p-%i "), "{line}");
    assert!(line.contains(" -v systemd-v-a:/v "), "{line}");
    assert_eq!(values(&made, "Unit", "BindsTo"), ["p-pod@.service"]);
}

#[test]
fn nested_labels_are_refused_only_when_asked_for() {
    assert_eq!(options("SecurityLabelNested=no"), "");
    let text = "[Container]\nImage=localhost/i\nSecurityLabelNested=yes\n";
    let e = error(&[("c.container", text)], "c.container");
    let said =
        "the key 'SecurityLabelNested' in group 'Container' in /q/c.container is not supported: ";
    assert!(e.starts_with(said), "{e}");
}

#[test]
fn a_yaml_may_be_an_address() {
    let text = "[Kube]\nYaml=https://h/a.yaml b.yaml\nConfigMap=http://h/m.yaml\n";
    let made = service(&[("k.kube", text)], "k.kube");
    let start = values(&made, "Service", "ExecStart").remove(0);
    let end = " --configmap http://h/m.yaml https://h/a.yaml /q/b.yaml";
    assert!(start.ends_with(end), "{start}");
    let stop = values(&made, "Service", "ExecStopPost").remove(0);
    assert_eq!(stop, "kube down https://h/a.yaml /q/b.yaml");
    let text = "[Kube]\nYaml=https://h/a.yaml\nSetWorkingDirectory=yaml\n";
    let e = error(&[("k.kube", text)], "k.kube");
    assert!(e.contains("Yaml=https://h/a.yaml is an address"), "{e}");
}
