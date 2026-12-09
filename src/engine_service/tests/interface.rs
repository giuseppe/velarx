// SPDX-License-Identifier: Apache-2.0
//! The definition file of the interface and the types it names.

use super::*;

/// A record with documented fields.
#[derive(zlink::introspect::CustomType)]
#[allow(dead_code)]
struct Documented {
    /// The first
    first: String,
    /// The second,
    /// on two lines
    second: Option<i64>,
    third: bool,
}

/// The comment of a field is written directly above that field, a field
/// a line, and not after the comma of the field before it.
#[test]
fn a_comment_sits_directly_above_its_own_field() {
    use zlink::introspect::CustomType;
    assert_eq!(
        Documented::CUSTOM_TYPE.to_string(),
        "# A record with documented fields.\ntype Documented (\n\t# The first\n\tfirst: string,\n\t# The second,\n\t\
         # on two lines\n\tsecond: ?int,\n\tthird: bool\n)"
    );
}

/// In every interface file a comment is the first thing on its line,
/// and the one before a field is followed by that field; the types,
/// methods and errors of a file have names of their own (they share one
/// namespace, and other parsers, varlinkctl's, refuse a file where a
/// type and a method have the same name).
#[test]
fn the_comments_of_every_interface_file_sit_above_what_they_document() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("interfaces");
    let mut files = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let text = std::fs::read_to_string(&path).unwrap();
        files += 1;
        let mut names = std::collections::HashSet::new();
        for line in text.lines() {
            let mut words = line.split([' ', '(']);
            if let (Some("type" | "method" | "error"), Some(name)) = (words.next(), words.next()) {
                assert!(names.insert(name), "{}: {name} twice", path.display());
            }
        }
        let mut pending = false;
        for (n, line) in text.lines().enumerate() {
            let at = format!("{}:{}: {line}", path.display(), n + 1);
            let code = line.trim_start();
            if code.starts_with('#') {
                pending = true;
                continue;
            }
            assert!(!code.contains(" #"), "a comment after code: {at}");
            if pending && !code.is_empty() {
                // (the comment of a type, a method or an error is
                // above its keyword; that of a field above `name: type`)
                assert!(
                    code.starts_with("type ")
                        || code.starts_with("method ")
                        || code.starts_with("error ")
                        || code.starts_with("interface ")
                        || (line.starts_with('\t') && code.contains(": "))
                        || (line.starts_with('\t')
                            && code
                                .trim_end_matches(',')
                                .chars()
                                .all(|c| c.is_ascii_alphanumeric() || c == '_')),
                    "a comment above something that is not an item: {at}"
                );
            }
            pending = false;
        }
    }
    assert!(files >= 6, "{files} files");
}

/// The methods of the definition: their comment (the lines of `#`
/// before them) and their parameters, by name.
fn idl_methods(text: &str) -> Vec<(String, String, Vec<String>)> {
    let mut out = Vec::new();
    let mut comment = String::new();
    for line in text.lines() {
        if let Some(c) = line.strip_prefix('#') {
            comment.push_str(c);
            comment.push('\n');
            continue;
        }
        if let Some(rest) = line.strip_prefix("method ") {
            let (name, rest) = rest.split_once('(').unwrap();
            let inputs = &rest[..rest.find(") ->").unwrap()];
            let params = inputs
                .split(',')
                .filter_map(|p| p.split_once(':'))
                .map(|(n, _)| n.trim().rsplit(' ').next().unwrap().to_string())
                .collect();
            out.push((name.to_string(), std::mem::take(&mut comment), params));
        } else if !line.starts_with(char::is_whitespace) {
            comment.clear();
        }
    }
    out
}

/// The methods of a Rust trait or impl in `source`: the name in the
/// definition (the one its `rename` attribute gives, if any), whether it
/// passes descriptors, its parameters (not the descriptors, not `more`).
fn rust_methods(source: &str) -> Vec<(String, bool, Vec<String>)> {
    // (the attributes of a method end the text before its `async fn`)
    let attributes = |part: &str| {
        let fds = part.lines().rev().take(4).any(|l| l.contains("return_fds"));
        let renamed = part.lines().rev().take(4).find_map(|l| {
            let (_, rest) = l.split_once("zlink(rename = \"")?;
            Some(rest[..rest.find('"')?].to_string())
        });
        (fds, renamed)
    };
    let mut out = Vec::new();
    let (mut fds, mut renamed) = (false, None);
    for (i, part) in source.split("async fn ").enumerate() {
        if i == 0 {
            (fds, renamed) = attributes(part);
            continue;
        }
        let Some((name, rest)) = part.split_once('(') else {
            continue;
        };
        let Some(end) = rest.find("->") else {
            continue;
        };
        let args = rest[..end].trim_end().trim_end_matches(')');
        let mut params = Vec::new();
        let mut takes = fds;
        for arg in args.split(',') {
            let arg = arg.trim();
            if arg.contains("zlink(fds)") {
                takes = true;
                continue;
            }
            if let Some((n, _)) = arg.split_once(':') {
                let n = n.trim();
                if n != "more" {
                    params.push(n.to_string());
                }
            }
        }
        let camel: String = renamed.take().unwrap_or_else(|| {
            name.split('_')
                .map(|w| {
                    let mut c = w.chars();
                    c.next()
                        .map(|f| f.to_ascii_uppercase().to_string() + c.as_str())
                        .unwrap_or_default()
                })
                .collect()
        });
        out.push((camel, takes, params));
        (fds, renamed) = attributes(part);
    }
    out
}

/// The definition is a contract a client in another language can use:
/// no rustdoc in its comments, every method documented, the methods
/// that pass descriptors say so; and the client side of the interface
/// (`EngineProxy`) has the methods and the parameters the engine serves.
#[test]
fn the_interface_file_is_a_contract() {
    let text = definition();
    let mut wrong = Vec::new();
    for line in text.lines().filter(|l| l.contains("[`")) {
        wrong.push(format!("rustdoc: {line}"));
    }
    let served = idl_methods(&text);
    assert!(served.len() > 90, "{}", served.len());
    let source = include_str!("../service.rs");
    let service = &source[..source
        .find("\n/// The interface as the macro described it")
        .unwrap()];
    let rust = rust_methods(service);
    for (name, comment, _) in &served {
        if comment.trim().is_empty() {
            wrong.push(format!("{name} has no comment"));
        }
        let (_, takes, _) = rust.iter().find(|(n, _, _)| n == name).unwrap();
        if *takes && !comment.contains("descriptor") {
            wrong.push(format!("{name} does not say its descriptors"));
        }
    }
    let proxy = include_str!("../../../crates/proto/src/engine.rs");
    let proxy = &proxy[proxy.find("pub trait EngineProxy").unwrap()..];
    let proxied = rust_methods(proxy);
    for (name, _, _) in &served {
        if !proxied.iter().any(|(p, _, _)| p == name) {
            wrong.push(format!("the proxy has no {name}"));
        }
    }
    // (a method the proxy calls both ways, `ImagePull` with and without
    // more, is there twice under its name)
    for (name, _, params) in proxied {
        match served.iter().find(|(n, _, _)| *n == name) {
            None => wrong.push(format!(
                "the proxy has {name}, which the engine does not serve"
            )),
            Some((_, _, served_params)) if *served_params != params => wrong.push(format!(
                "the parameters of {name}: {params:?} in the proxy, {served_params:?} served"
            )),
            Some(_) => {}
        }
    }
    // every type a field names is defined (a type the macro was not
    // told of is named but not described)
    let defined: Vec<&str> = text
        .lines()
        .filter_map(|l| l.strip_prefix("type "))
        .filter_map(|l| l.split([' ', '(']).next())
        .collect();
    for named in named_types(&text) {
        if !defined.contains(&named.as_str()) {
            wrong.push(format!("the type {named} is named but not defined"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The types the fields and the parameters of a definition name (after
/// `: `, through `?`, `[]` and `[string]`).
fn named_types(text: &str) -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        let mut rest = line;
        while let Some(at) = rest.find(": ") {
            let mut t = &rest[at + 2..];
            loop {
                let shorter = t
                    .strip_prefix('?')
                    .or_else(|| t.strip_prefix("[]"))
                    .or_else(|| t.strip_prefix("[string]"));
                match shorter {
                    Some(s) => t = s,
                    None => break,
                }
            }
            let name: String = t
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric())
                .collect();
            if name.starts_with(|c: char| c.is_ascii_uppercase()) {
                out.insert(name);
            }
            rest = &rest[at + 2..];
        }
    }
    out
}

#[test]
fn the_named_types_are_found() {
    let text =
        "type A (b: ?[]B, c: [string]C, d: string, e: ?int)\n# x: Nope\nmethod M(f: F) -> (g: []G)";
    assert_eq!(
        named_types(text).into_iter().collect::<Vec<_>>(),
        ["B", "C", "F", "G"]
    );
}
