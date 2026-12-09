// SPDX-License-Identifier: Apache-2.0
//! How the monitor writes the log of its container: one destination or
//! several, as `--log-driver` and `--log-opt` ask.

use super::*;

/// How the log of the container is written.
pub(super) enum Logger {
    File(LogWriter),
    Journal(JournalWriter),
    Syslog(super::super::syslog::SyslogWriter),
    /// Several destinations (`k8s-file,syslog`): the output goes to all.
    Multi(Vec<Logger>),
    /// The terminal output goes to the output of the monitor.
    Passthrough,
    None,
}

/// Keep the first error of a series that is run to the end.
fn first_error(acc: io::Result<()>, next: io::Result<()>) -> io::Result<()> {
    acc.and(next)
}

impl Logger {
    pub(super) fn write(&mut self, stream: Stream, data: &[u8]) -> io::Result<()> {
        match self {
            Logger::File(w) => w.write(stream, data),
            Logger::Journal(w) => w.write(stream, data),
            Logger::Syslog(w) => w.write(stream, data),
            // every one gets the output; the first error is told
            Logger::Multi(all) => all
                .iter_mut()
                .map(|l| l.write(stream, data))
                .fold(Ok(()), first_error),
            Logger::Passthrough => match stream {
                Stream::Stdout => io::stdout()
                    .write_all(data)
                    .and_then(|_| io::stdout().flush()),
                Stream::Stderr => io::stderr().write_all(data),
            },
            Logger::None => Ok(()),
        }
    }

    /// End the lines a run of the container left unfinished: `exited`, the
    /// last run.  A file keeps the last line of the last run partial, as
    /// conmon leaves it: the kubelet reads a termination message from the
    /// log as the container wrote it (`echo -n DONE` is `DONE`), and only a
    /// run that follows in the same file needs its own line.
    pub(super) fn finish(&mut self, exited: bool) -> io::Result<()> {
        match self {
            Logger::File(_) if exited => Ok(()),
            Logger::File(w) => w.finish(),
            Logger::Journal(w) => w.finish(),
            Logger::Syslog(w) => w.finish(),
            Logger::Multi(all) => all
                .iter_mut()
                .map(|l| l.finish(exited))
                .fold(Ok(()), first_error),
            Logger::Passthrough | Logger::None => Ok(()),
        }
    }

    pub(super) fn reopen(&mut self) -> io::Result<()> {
        match self {
            Logger::File(w) => w.reopen(),
            Logger::Multi(all) => all.iter_mut().map(|l| l.reopen()).fold(Ok(()), first_error),
            Logger::Journal(_) | Logger::Syslog(_) | Logger::Passthrough | Logger::None => Ok(()),
        }
    }
}

pub(super) fn open_logger(cfg: &MonitorConfig) -> io::Result<Logger> {
    let open = |driver: LogDriver| -> io::Result<Logger> {
        Ok(match driver {
            LogDriver::K8sFile => Logger::File(LogWriter::open_in(
                &cfg.log.path,
                cfg.log.allow_dir.as_deref(),
                cfg.log.limits(),
            )?),
            LogDriver::Journald => Logger::Journal(JournalWriter::open(&cfg.id, &cfg.log)?),
            LogDriver::Syslog => {
                Logger::Syslog(super::super::syslog::SyslogWriter::open(&cfg.id, &cfg.log)?)
            }
            LogDriver::Passthrough => Logger::Passthrough,
            LogDriver::None => Logger::None,
        })
    };
    let first = open(cfg.log.driver)?;
    if cfg.log.also.is_empty() {
        return Ok(first);
    }
    let mut all = vec![first];
    for &d in &cfg.log.also {
        all.push(open(d)?);
    }
    Ok(Logger::Multi(all))
}
