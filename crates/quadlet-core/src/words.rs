// SPDX-License-Identifier: Apache-2.0
//! The words of a value: how the lines of a unit file are split, and how
//! the words of a command are written in an `Exec*=` line.  Also the one
//! line of CSV that a mount is.

/// How a value is split into words.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Split {
    /// As a command line: quotes and C escapes, and an end inside quotes
    /// closes them.
    Args,
    /// As a list of names: quotes, a backslash is a plain character, and an
    /// end inside quotes is an error.
    List,
}

/// The words of `text`; none when all of them are empty (`KEY=""`).  A NUL
/// ends it, as it ends the line for systemd.
pub fn split(text: &str, how: Split) -> Result<Vec<String>, &'static str> {
    let text = text.split('\0').next().unwrap_or("");
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut quote = None;
    let mut rest = text.chars();
    while let Some(c) = rest.next() {
        match (quote, c) {
            // as in a command of systemd, where a `;` alone ends it
            (None, '\\') if how == Split::Args && word.is_none() && is_semicolon(rest.as_str()) => {
                rest.next();
                word = Some(";".to_owned());
            }
            (_, '\\') if how == Split::Args => {
                if rest.as_str().is_empty() {
                    break;
                }
                let c = unescape(&mut rest).ok_or("unsupported escape char")?;
                word.get_or_insert_default().push(c);
            }
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => word.get_or_insert_default().push(c),
            (None, '"' | '\'') => {
                word.get_or_insert_default();
                quote = Some(c);
            }
            (None, ' ' | '\t' | '\n' | '\r') => words.extend(word.take()),
            (None, c) => word.get_or_insert_default().push(c),
        }
    }
    if quote.is_some() && how == Split::List {
        return Err("unbalanced quotes");
    }
    words.extend(word);
    if words.iter().all(String::is_empty) {
        words.clear();
    }
    Ok(words)
}

/// `text` starts with the word `;`.
fn is_semicolon(text: &str) -> bool {
    text.strip_prefix(';')
        .is_some_and(|after| after.is_empty() || after.starts_with([' ', '\t', '\n', '\r']))
}

/// The character that an escape sequence stands for, its backslash read.
fn unescape(rest: &mut std::str::Chars) -> Option<char> {
    let c = rest.next()?;
    let (digits, radix, start) = match c {
        'a' => return Some('\x07'),
        'b' => return Some('\x08'),
        'f' => return Some('\x0c'),
        'n' => return Some('\n'),
        'r' => return Some('\r'),
        't' => return Some('\t'),
        'v' => return Some('\x0b'),
        's' => return Some(' '),
        '\\' | '"' | '\'' => return Some(c),
        'x' => (2, 16, 0),
        'u' => (4, 16, 0),
        'U' => (8, 16, 0),
        '0'..='7' => (2, 8, c.to_digit(8)?),
        _ => return None,
    };
    let mut value = start;
    for _ in 0..digits {
        value = value
            .checked_mul(radix)?
            .checked_add(rest.next()?.to_digit(radix)?)?;
    }
    match value {
        0 => None,
        v if radix == 8 && v > 255 => None,
        // half of a surrogate pair is no character
        0xd800..=0xdfff => Some(char::REPLACEMENT_CHARACTER),
        v => char::from_u32(v),
    }
}

/// The words as an `Exec*=` line has them (systemd.service(5), "Command
/// lines"), quoted when systemd would not read the same word.  Specifiers
/// (`%n`) and variables (`$X`) stay: a Quadlet file has them for systemd.
/// The prefixes of a command (`-`, `@`, `+`...) count only in the first word,
/// which is the path of velarx.
pub fn join(words: &[String]) -> String {
    let words: Vec<String> = words.iter().map(|w| escape(w)).collect();
    words.join(" ")
}

/// One word.  A `;` alone would start another command.
fn escape(word: &str) -> String {
    let special = |c: char| {
        c < '\u{80}' && (c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | '\\'))
    };
    if !word.is_empty() && word != ";" && !word.contains(special) {
        return word.to_owned();
    }
    let mut out = String::from("\"");
    for c in word.chars() {
        match c {
            '\x07' => out.push_str("\\a"),
            '\x08' => out.push_str("\\b"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x0b' => out.push_str("\\v"),
            '\x0c' => out.push_str("\\f"),
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\'' => out.push('\''),
            c if special(c) => out.push_str(&format!("\\x{:02x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A path as a key that is a list of paths has it (`RequiresMountsFor=`),
/// where a backslash only takes the next character as it is.
pub fn quote_path(path: &str) -> String {
    if !path.contains([' ', '"', '\'', '\\']) {
        return path.to_owned();
    }
    format!("\"{}\"", path.replace('\\', "\\\\").replace('"', "\\\""))
}

/// The fields of a mount, which is one line of CSV.
pub fn csv_fields(line: &str) -> Result<Vec<String>, &'static str> {
    if line.is_empty() {
        return Err("empty mount");
    }
    if line.contains(['\n', '\r']) {
        return Err("a mount is a single line");
    }
    let mut fields = Vec::new();
    let mut rest = line;
    loop {
        let (field, after) = match rest.strip_prefix('"') {
            Some(quoted) => quoted_field(quoted)?,
            None => {
                let (field, after) = rest.split_at(rest.find(',').unwrap_or(rest.len()));
                if field.contains('"') {
                    return Err("bare \" in a field that is not quoted");
                }
                (field.to_owned(), after)
            }
        };
        fields.push(field);
        match after.strip_prefix(',') {
            Some(next) => rest = next,
            None => return Ok(fields),
        }
    }
}

/// The field that ends at the closing quote of `text`, and what follows,
/// which is empty or starts with a comma.
fn quoted_field(text: &str) -> Result<(String, &str), &'static str> {
    let mut field = String::new();
    let mut rest = text;
    loop {
        let (part, after) = rest.split_once('"').ok_or("a quote is not closed")?;
        field.push_str(part);
        match after.strip_prefix('"') {
            Some(next) => {
                field.push('"');
                rest = next;
            }
            None if after.is_empty() || after.starts_with(',') => return Ok((field, after)),
            None => return Err("text after the closing quote of a field"),
        }
    }
}

/// The fields as one line of CSV.
pub fn csv_line(fields: &[String]) -> String {
    let fields: Vec<String> = fields
        .iter()
        .map(|f| {
            if f.contains([',', '"']) || f.starts_with(char::is_whitespace) || f == "\\." {
                format!("\"{}\"", f.replace('"', "\"\""))
            } else {
                f.clone()
            }
        })
        .collect();
    fields.join(",")
}
