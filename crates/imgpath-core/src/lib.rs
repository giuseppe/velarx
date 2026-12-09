// SPDX-License-Identifier: Apache-2.0
//! The path of a file in the image of a base: the walk that follows the
//! links of the image and never leaves its root, the destination of a COPY,
//! and the source of a COPY as a path of the build context.  The links
//! come from images nobody vouched for, so what a walk may do is decided
//! here, once, on bytes, and is proved in Lean (tools/verify/imgpath-core).
//!
//! The tree is not here.  A [`Walk`] is a state machine that the shell
//! drives: [`Walk::step`] says what to look up (the name of a component in
//! the directory of a node) or that the path is done, and the shell
//! answers with [`Walk::missing`], [`Walk::found`] or [`Walk::link`].
//!
//! For every sequence of calls, whatever the shell answers:
//!
//! 1. The resolved path is `/` or `/a/b/c`: every component is not empty,
//!    is not `.` or `..` and has no `/`, so the path is absolute, clean and
//!    inside the root.  A `..` at the root stays at the root.
//! 2. At most [`MAX_LINKS`] links are followed: the next one is refused.
//! 3. Every call returns, and a walk that is driven without refusal ends:
//!    each step consumes the text of the path or counts a link.
//!
//! The code is plain loops over bytes and spans, so that Aeneas can
//! translate it: `while i < n && ok` over a flag, no return or `?` in a
//! loop, no closure, no iterator, no method of `str` or `String`.

mod copy;
#[cfg(test)]
mod tests;

pub use copy::{context_relative, dest, pivot, Dest, Last};

/// The most links a walk follows (as the kernel's 40).
pub const MAX_LINKS: usize = 40;

/// A range `start..end` of bytes of the text of a walk.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

/// A component of the path so far, with the node it is in the tree (none:
/// the directory it is in has no such entry, or is no node).
#[derive(Clone, Copy)]
struct Part {
    name: Span,
    node: Option<usize>,
}

/// What a walk asks of the shell.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub enum Step {
    /// Nothing: call `step` again.
    Again,
    /// The path is resolved: read it with `resolved` and `node`.
    Done,
    /// Look up `name` (a range of `text`) in the directory `parent` and
    /// answer with `missing`, `found` or `link`.
    Look { parent: usize, name: Span },
}

/// The resolution of one path.
pub struct Walk {
    /// The path and the target of each link followed.
    text: Vec<u8>,
    /// The pieces of `text` still to read: the first to read is the last
    /// of `todo[..pending]`.
    todo: Vec<Span>,
    pending: usize,
    /// The components so far: `names[..depth]`.
    names: Vec<Part>,
    depth: usize,
    /// The links followed.
    links: usize,
    /// The component that `step` asked about and nothing answered yet.
    cur: Option<Span>,
    /// The node of `/`.
    root: usize,
}

/// `text[s]` is `.`.
fn is_dot(text: &[u8], s: Span) -> bool {
    s.end - s.start == 1 && text[s.start] == b'.'
}

/// `text[s]` is `..` (not spelled as a literal: Aeneas has no constant
/// for a byte string of one byte repeated).
fn is_dotdot(text: &[u8], s: Span) -> bool {
    s.end - s.start == 2 && text[s.start] == b'.' && text[s.start + 1] == b'.'
}

/// The first `b` of `text[from..to]`, or `to`.
fn find(text: &[u8], from: usize, to: usize, b: u8) -> usize {
    let mut i = from;
    while i < to && text[i] != b {
        i += 1;
    }
    i
}

/// `src` at the end of `text`.
fn append(text: &mut Vec<u8>, src: &[u8]) {
    append_span(
        text,
        src,
        Span {
            start: 0,
            end: src.len(),
        },
    );
}

/// `src[s]` at the end of `text`.
fn append_span(text: &mut Vec<u8>, src: &[u8], s: Span) {
    let mut k = s.start;
    while k < s.end {
        text.push(src[k]);
        k += 1;
    }
}

impl Walk {
    /// The walk of `path` from the node `root` of `/`.  A relative path
    /// starts at the root too.
    pub fn new(path: &[u8], root: usize) -> Walk {
        let mut text = Vec::new();
        append(&mut text, path);
        let all = Span {
            start: 0,
            end: text.len(),
        };
        Walk {
            text,
            todo: vec![all],
            pending: 1,
            names: Vec::new(),
            depth: 0,
            links: 0,
            cur: None,
            root,
        }
    }

    /// The text that the spans of `step` are ranges of.
    pub fn text(&self) -> &[u8] {
        &self.text
    }

    /// The next thing to do.  It reads one component of the text, up to
    /// the next `/` (which it reads too): an empty one and `.` change
    /// nothing, `..` takes the last component off (nothing at the root),
    /// and any other is looked up, unless the directory it would be in is
    /// missing.
    pub fn step(&mut self) -> Step {
        if self.pending == 0 {
            Step::Done
        } else {
            let top = self.todo[self.pending - 1];
            if top.start >= top.end {
                self.pending -= 1;
                Step::Again
            } else {
                let end = find(&self.text, top.start, top.end, b'/');
                let next = if end < top.end { end + 1 } else { end };
                self.start_at(top, next);
                self.read(Span {
                    start: top.start,
                    end,
                })
            }
        }
    }

    /// The piece `top` that is read last, read from `start` on.
    fn start_at(&mut self, top: Span, start: usize) {
        self.todo[self.pending - 1] = Span {
            start,
            end: top.end,
        };
    }

    /// What a component `part` of the text does.
    fn read(&mut self, part: Span) -> Step {
        if part.start >= part.end || is_dot(&self.text, part) {
            Step::Again
        } else if is_dotdot(&self.text, part) {
            self.depth = self.depth.saturating_sub(1);
            Step::Again
        } else {
            match self.node() {
                None => {
                    self.push(Part {
                        name: part,
                        node: None,
                    });
                    Step::Again
                }
                Some(parent) => {
                    self.cur = Some(part);
                    Step::Look { parent, name: part }
                }
            }
        }
    }

    /// `p` after the components so far.
    fn push(&mut self, p: Part) {
        if self.depth < self.names.len() {
            self.names[self.depth] = p;
        } else {
            self.names.push(p);
        }
        self.depth += 1;
    }

    /// The answer to a `Look`: the directory has no such entry; the
    /// component is kept as it is.
    pub fn missing(&mut self) {
        self.answer(None);
    }

    /// The answer to a `Look`: the entry is the node `node`, no link.
    pub fn found(&mut self, node: usize) {
        self.answer(Some(node));
    }

    /// The component asked about, now answered, is `node` (none: missing).
    /// An answer with no question does nothing.
    fn answer(&mut self, node: Option<usize>) {
        if let Some(name) = self.cur {
            self.cur = None;
            self.push(Part { name, node });
        }
    }

    /// The answer to a `Look`: the entry is a link to `target`, which is
    /// read next, from the root if it begins with `/`, else from the
    /// directory of the link.  `false` (and nothing done) when
    /// `MAX_LINKS` links were followed already, the walk is over, or
    /// when nothing was asked.
    pub fn link(&mut self, target: &[u8]) -> bool {
        if self.cur.is_none() || self.links >= MAX_LINKS {
            false
        } else {
            self.cur = None;
            self.links += 1;
            if !target.is_empty() && target[0] == b'/' {
                self.depth = 0;
            }
            let start = self.text.len();
            append(&mut self.text, target);
            let piece = Span {
                start,
                end: self.text.len(),
            };
            if self.pending < self.todo.len() {
                self.todo[self.pending] = piece;
            } else {
                self.todo.push(piece);
            }
            self.pending += 1;
            true
        }
    }

    /// The path so far: `/` and each component after a `/`.
    pub fn resolved(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.depth == 0 {
            out.push(b'/');
        }
        let mut d = 0;
        while d < self.depth {
            out.push(b'/');
            append_span(&mut out, &self.text, self.names[d].name);
            d += 1;
        }
        out
    }

    /// The node of the path so far (`None`: a component is missing).
    pub fn node(&self) -> Option<usize> {
        if self.depth == 0 {
            Some(self.root)
        } else {
            self.names[self.depth - 1].node
        }
    }
}
