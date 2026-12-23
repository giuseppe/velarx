// SPDX-License-Identifier: Apache-2.0
//! A unit file in memory: the groups in the order of the file, each with its
//! keys and comments, written back as they were read.  A group that comes
//! more than once is one group.

use crate::words::{split, Split};
use std::fmt;

#[derive(Clone)]
enum Line {
    /// A comment or an empty line, as it is in the file.
    Comment(String),
    Key(String, String),
}

#[derive(Clone)]
struct Group {
    /// Empty: the comments of a file that has no group.
    name: String,
    /// The comments before the name of the group.
    comments: Vec<String>,
    lines: Vec<Line>,
}

#[derive(Clone, Default)]
pub struct Unit {
    groups: Vec<Group>,
}

impl Unit {
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut unit = Self::default();
        let mut parser = Parser {
            unit: &mut unit,
            group: None,
            comments: Vec::new(),
        };
        let mut start = String::new();
        let mut last = 0;
        for (i, line) in text
            .strip_suffix('\n')
            .unwrap_or(text)
            .split('\n')
            .enumerate()
        {
            let line = line.trim();
            if is_comment(line) {
                // (one between the lines of a continued line is no part of it)
                if start.is_empty() {
                    parser.comments.push(line.to_owned());
                }
                continue;
            }
            last = i + 1;
            if let Some(part) = line.strip_suffix('\\') {
                start.push_str(part);
                continue;
            }
            start.push_str(line);
            parser.line(&std::mem::take(&mut start), last)?;
        }
        // the file ends in a continued line
        if !start.is_empty() {
            parser.line(&start, last)?;
        }
        let group = match parser.group {
            Some(group) => group,
            None => parser.unit.ensure(""),
        };
        let comments = std::mem::take(&mut parser.comments);
        unit.groups[group]
            .lines
            .extend(comments.into_iter().map(Line::Comment));
        Ok(unit)
    }

    /// Add what `other` (a drop-in) has, after what is here.
    pub fn merge(&mut self, other: &Self) {
        for group in &other.groups {
            let at = self.ensure(&group.name);
            self.groups[at]
                .comments
                .extend(group.comments.iter().cloned());
            self.groups[at].lines.extend(group.lines.iter().cloned());
        }
    }

    fn find(&self, name: &str) -> Option<&Group> {
        self.groups.iter().find(|g| g.name == name)
    }

    fn ensure(&mut self, name: &str) -> usize {
        match self.groups.iter().position(|g| g.name == name) {
            Some(at) => at,
            None => {
                self.groups.push(Group {
                    name: name.to_owned(),
                    comments: Vec::new(),
                    lines: Vec::new(),
                });
                self.groups.len() - 1
            }
        }
    }

    /// The keys of a group.
    pub fn keys(&self, group: &str) -> impl Iterator<Item = &str> {
        self.entries(group).map(|(key, _)| key)
    }

    fn entries(&self, group: &str) -> impl Iterator<Item = (&str, &str)> {
        self.find(group)
            .into_iter()
            .flat_map(|g| &g.lines)
            .filter_map(|line| match line {
                Line::Key(key, value) => Some((key.as_str(), value.as_str())),
                Line::Comment(_) => None,
            })
    }

    /// The last value of a key as it is written, spaces at its end included.
    pub fn last(&self, group: &str, key: &str) -> Option<&str> {
        self.entries(group)
            .filter(|(k, _)| *k == key)
            .last()
            .map(|(_, value)| value)
    }

    /// The last value of a key, without the quotes around it.
    pub fn get(&self, group: &str, key: &str) -> Option<&str> {
        let value = self.last(group, key)?.trim_end();
        let inside = value.strip_prefix('"').and_then(|v| v.strip_suffix('"'));
        Some(inside.unwrap_or(value))
    }

    /// As `get`, none for an empty value.
    pub fn text(&self, group: &str, key: &str) -> Option<&str> {
        self.get(group, key).filter(|v| !v.is_empty())
    }

    pub fn boolean(&self, group: &str, key: &str) -> Option<bool> {
        let value = self.get(group, key)?;
        Some(
            ["1", "yes", "true", "on"]
                .iter()
                .any(|t| value.eq_ignore_ascii_case(t)),
        )
    }

    /// Every value of a key; an empty one clears those before it.
    pub fn all(&self, group: &str, key: &str) -> Vec<&str> {
        let mut values = Vec::new();
        for (_, value) in self.entries(group).filter(|(k, _)| *k == key) {
            if value.is_empty() {
                values.clear();
            } else {
                values.push(value);
            }
        }
        values
    }

    /// The words of every value of a key that is a list of names; a value
    /// with an open quote has none.
    pub fn names(&self, group: &str, key: &str) -> Vec<String> {
        let mut names = Vec::new();
        for value in self.all(group, key) {
            names.extend(split(value, Split::List).unwrap_or_default());
        }
        names.retain(|n| !n.is_empty());
        names
    }

    pub fn add(&mut self, group: &str, key: &str, value: impl Into<String>) {
        let at = self.ensure(group);
        self.groups[at]
            .lines
            .push(Line::Key(key.to_owned(), value.into()));
    }

    /// Change the last value of a key, or add it.
    pub fn set(&mut self, group: &str, key: &str, value: &str) {
        let at = self.ensure(group);
        let line = self.groups[at]
            .lines
            .iter_mut()
            .rev()
            .find_map(|line| match line {
                Line::Key(k, value) if k == key => Some(value),
                _ => None,
            });
        match line {
            Some(old) => value.clone_into(old),
            None => self.add(group, key, value),
        }
    }

    /// Add a key before the others of the group.
    pub fn prepend(&mut self, group: &str, key: &str, value: &str) {
        let at = self.ensure(group);
        self.groups[at]
            .lines
            .insert(0, Line::Key(key.to_owned(), value.to_owned()));
    }

    pub fn unset(&mut self, group: &str, key: &str) {
        let at = self.ensure(group);
        self.groups[at]
            .lines
            .retain(|line| !matches!(line, Line::Key(k, _) if k == key));
    }

    /// Rename a group; what it has goes to the group `new` when there is
    /// one.
    pub fn rename(&mut self, old: &str, new: &str) {
        let Some(at) = self.groups.iter().position(|g| g.name == old) else {
            return;
        };
        if self.find(new).is_none() {
            new.clone_into(&mut self.groups[at].name);
            return;
        }
        let group = self.groups.remove(at);
        let to = self.ensure(new);
        self.groups[to].comments.extend(group.comments);
        self.groups[to].lines.extend(group.lines);
    }

    /// Add comments at the top of the file.
    pub fn header(&mut self, comments: &[&str]) {
        if self.groups.is_empty() {
            self.ensure("");
        }
        self.groups[0]
            .comments
            .splice(0..0, comments.iter().map(|c| format!("# {c}")));
    }
}

impl fmt::Display for Unit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, group) in self.groups.iter().enumerate() {
            if i != 0 {
                writeln!(f)?;
            }
            for comment in &group.comments {
                writeln!(f, "{comment}")?;
            }
            if !group.name.is_empty() {
                writeln!(f, "[{}]", group.name)?;
            }
            for line in &group.lines {
                match line {
                    Line::Comment(text) => writeln!(f, "{text}")?,
                    Line::Key(key, value) => {
                        // (a last backslash would take the next line: two are one
                        // in the end)
                        let backslashes = value.len() - value.trim_end_matches('\\').len();
                        let more = if backslashes % 2 == 1 { "\\" } else { "" };
                        writeln!(f, "{key}={value}{more}")?;
                    }
                }
            }
        }
        Ok(())
    }
}

struct Parser<'a> {
    unit: &'a mut Unit,
    /// The index of the group the lines go to.
    group: Option<usize>,
    /// The comments since the last line that is not one.
    comments: Vec<String>,
}

impl Parser<'_> {
    fn line(&mut self, line: &str, number: usize) -> Result<(), String> {
        if let Some(name) = group_name(line) {
            if name.is_empty() || name.contains(|c: char| c == '[' || c.is_control()) {
                return Err(format!("line {number}: invalid group name: {name}"));
            }
            let at = self.unit.ensure(name);
            self.group = Some(at);
            // (the empty line between two groups is written with the group)
            let blank = usize::from(self.comments.first().is_some_and(String::is_empty));
            self.unit.groups[at]
                .comments
                .extend(self.comments.drain(..).skip(blank));
            return Ok(());
        }
        let Some((key, value)) = line
            .split_once('=')
            .map(|(k, v)| (k.trim(), v.trim_start()))
            .filter(|(k, _)| !k.is_empty())
        else {
            return Err(format!(
                "line {number}: \"{line}\" is not a key-value pair, group, or comment"
            ));
        };
        let Some(at) = self.group else {
            return Err(format!("line {number}: a key before the first group"));
        };
        let lines = &mut self.unit.groups[at].lines;
        lines.extend(self.comments.drain(..).map(Line::Comment));
        lines.push(Line::Key(key.to_owned(), value.to_owned()));
        Ok(())
    }
}

fn is_comment(line: &str) -> bool {
    line.is_empty() || line.starts_with(['#', ';'])
}

/// The name in a line `[NAME]`, which spaces may follow.
fn group_name(line: &str) -> Option<&str> {
    let (name, after) = line.strip_prefix('[')?.split_once(']')?;
    after.chars().all(|c| c == ' ' || c == '\t').then_some(name)
}
