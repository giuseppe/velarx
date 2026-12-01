// SPDX-License-Identifier: Apache-2.0
//! The messages a container sends to its `NOTIFY_SOCKET` (`sd_notify`), and
//! which of their lines are forwarded to the service manager that runs the
//! engine.  A line is `NAME=value`; the main process of the unit
//! (`MAINPID`), the file descriptor store (`FDSTORE`) and every name not
//! listed here are the engine's: a container that could send them could make
//! the manager track a process of its choice.

/// The longest value of a line forwarded.
pub const MAX_VALUE: usize = 4096;

/// Whether the bytes `a` and `b` are the same.
fn same(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Whether `value` has a byte that a line of a message does not: a NUL or
/// a control byte other than a tab.
fn has_control(value: &[u8]) -> bool {
    let mut i = 0;
    while i < value.len() {
        let c = value[i];
        if c == 0 || (c < b' ' && c != b'\t') {
            return true;
        }
        i += 1;
    }
    false
}

/// The place of the first `=` of `line`; the length of `line` when it has
/// none.
fn equals(line: &[u8]) -> usize {
    let mut i = 0;
    while i < line.len() && line[i] != b'=' {
        i += 1;
    }
    i
}

/// Whether a container may send `line`: one of the names below, with a
/// value that is the one the name takes or, for a text, no longer than
/// [`MAX_VALUE`] and with no control byte.
pub fn allowed(line: &[u8]) -> bool {
    let at = equals(line);
    if at == line.len() {
        return false;
    }
    let (key, value) = (&line[..at], &line[at + 1..]);
    if value.len() > MAX_VALUE || has_control(value) {
        return false;
    }
    if same(key, b"READY") || same(key, b"STOPPING") || same(key, b"RELOADING") {
        same(value, b"1")
    } else if same(key, b"WATCHDOG") {
        same(value, b"1") || same(value, b"trigger")
    } else {
        same(key, b"STATUS")
            || same(key, b"MONOTONIC_USEC")
            || same(key, b"ERRNO")
            || same(key, b"BUSERROR")
            || same(key, b"WATCHDOG_USEC")
    }
}

/// The place of the `\n` that ends the line of `data` that begins at `from`;
/// the length of `data` for the last line when it has none.
fn line_end(data: &[u8], from: usize) -> usize {
    let mut i = from;
    while i < data.len() && data[i] != b'\n' {
        i += 1;
    }
    i
}

/// The lines of `data` that a container may send, each followed by a
/// newline, in order; nothing when there is none.  A line ends at `\n` or
/// `\r\n`; what follows the last `\n` is a line too.
pub fn filter(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut from = 0;
    while from < data.len() {
        let end = line_end(data, from);
        // (the `\r` of a line that ends at a `\n`)
        let stop = if end < data.len() && end > from && data[end - 1] == b'\r' {
            end - 1
        } else {
            end
        };
        let line = &data[from..stop];
        if allowed(line) {
            let mut i = 0;
            while i < line.len() {
                out.push(line[i]);
                i += 1;
            }
            out.push(b'\n');
        }
        from = end + 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_allowed_lines_pass() {
        assert_eq!(filter(b"READY=1"), b"READY=1\n");
        assert_eq!(
            filter(b"READY=1\nSTATUS=up and running\nMAINPID=1\nFDSTORE=1\n"),
            b"READY=1\nSTATUS=up and running\n"
        );
        for no in [
            &b"MAINPID=42"[..],
            b"READY=0",
            b"READY",
            b"=1",
            b"garbage",
            b"STATUS=a\x00b",
            b"STATUS=a\x0bb",
            b"STATUS=a\rb",
            b"WATCHDOG=2",
            b"READY=1\r",
            b"NOTIFYACCESS=all\nFDNAME=x",
        ] {
            assert!(filter(no).is_empty(), "{no:?}");
        }
    }

    #[test]
    fn lines_end_at_a_newline_or_a_carriage_return_and_newline() {
        assert_eq!(
            filter(b"WATCHDOG=trigger\r\nERRNO=2\n"),
            b"WATCHDOG=trigger\nERRNO=2\n"
        );
        assert_eq!(filter(b"\n\nREADY=1\n\n"), b"READY=1\n");
        assert_eq!(filter(b"STATUS=a\tb"), b"STATUS=a\tb\n");
    }

    #[test]
    fn a_value_is_at_most_4096_bytes() {
        let status = |n: usize| [b"STATUS=".to_vec(), vec![b'x'; n]].concat();
        assert_eq!(filter(&status(MAX_VALUE)).len(), MAX_VALUE + 8);
        assert!(filter(&status(MAX_VALUE + 1)).is_empty());
    }
}
