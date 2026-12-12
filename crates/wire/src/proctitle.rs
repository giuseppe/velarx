// SPDX-License-Identifier: Apache-2.0
//! The names of the processes of velarx, as `ps -o comm`, `top` and
//! `pgrep` show them: one binary runs the server and the workers, which
//! would all be `velarx`.  The kernel keeps 15 bytes of a name.  The
//! command line of a process that has no use for the one it was started with
//! (the monitor of a container: its run directory) is written over in place
//! (`set_cmdline`).

/// Name the calling thread; called before any other thread starts, it
/// names the process (and the threads it starts inherit it).
pub fn set(name: &str) {
    let n = name.bytes().take(15).take_while(|&b| b != 0).count();
    if let Ok(name) = std::ffi::CString::new(&name.as_bytes()[..n]) {
        let _ = rustix::thread::set_name(&name);
    }
}

/// Make `/proc/PID/cmdline`, and so `ps` and `pgrep -f`, say `title` (cut
/// when it does not fit the arguments and the environment, which is kept).
/// Called first thing, before any thread starts.
pub fn set_cmdline(title: &str) {
    velarx_sys::process::set_cmdline(title);
}

/// Say `to` where the title of the process begins with `from`, which is at
/// least as long: written over the title that is there, so it may be done with
/// threads running (unlike [`set_cmdline`]).
pub fn rename(from: &str, to: &str) {
    velarx_sys::process::rename_cmdline(from, to);
}

/// The name of the calling thread.
#[cfg(test)]
fn get() -> String {
    std::fs::read_to_string("/proc/thread-self/comm")
        .map(|s| s.trim_end().to_string())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_command_line_is_written_over_in_place() {
        velarx_base::testing::in_child(|| {
            let path = std::env::var_os("PATH");
            let cmdline = || {
                let bytes = std::fs::read("/proc/self/cmdline").unwrap();
                String::from_utf8(bytes)
                    .unwrap()
                    .trim_end_matches('\0')
                    .to_string()
            };
            set_cmdline("velarx-monitor: 0123456789ab name image");
            assert_eq!(cmdline(), "velarx-monitor: 0123456789ab name image");
            // a shorter beginning is written over it, the rest kept
            rename("velarx-monitor:", "velarx-files:");
            assert_eq!(cmdline(), "velarx-files: 0123456789ab name image");
            // another beginning is none of its own
            rename("velarx-monitor:", "x:");
            assert_eq!(cmdline(), "velarx-files: 0123456789ab name image");
            // a title longer than the arguments goes on into the environment
            let long = "x".repeat(2000);
            set_cmdline(&long);
            let now = cmdline();
            assert!(
                now.len() > 200 && now.bytes().all(|b| b == b'x'),
                "{}",
                now.len()
            );
            assert_eq!(std::env::var_os("PATH"), path, "the environment is kept");
        });
    }

    /// A process with another thread keeps its command line and its
    /// environment: the other thread may read the environment meanwhile.
    #[test]
    fn a_process_with_threads_is_left_alone() {
        velarx_base::testing::in_child(|| {
            let before = std::fs::read("/proc/self/cmdline").unwrap();
            let (stop, parked) = std::sync::mpsc::channel::<()>();
            let t = std::thread::spawn(move || {
                let _ = parked.recv();
            });
            set_cmdline("velarx-monitor: other");
            assert_eq!(std::fs::read("/proc/self/cmdline").unwrap(), before);
            drop(stop);
            t.join().unwrap();
        });
    }

    #[test]
    fn a_thread_is_named_and_the_name_is_cut_at_15_bytes() {
        std::thread::spawn(|| {
            set("velarx-test");
            assert_eq!(get(), "velarx-test");
            set("velarx-a-very-long-name");
            assert_eq!(get(), "velarx-a-very-l");
        })
        .join()
        .unwrap();
    }
}
