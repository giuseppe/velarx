// SPDX-License-Identifier: Apache-2.0
//! The subscriber of the `tracing` events of a monitor (its image's file
//! system, its fetches): one line an event, `<time> <LEVEL> <target>:
//! <message> <field>=<value>...`, written whole to the writer of the event.
//! The monitor makes no span: the subscriber of `tracing_subscriber`, which
//! keeps a table for the spans of every thread there could be, for as long
//! as the monitor lives, is more than it needs.

use std::fmt::Write as _;
use std::io::Write as _;
use tracing::field::{Field, Visit};
use tracing::span;
use tracing_subscriber::fmt::MakeWriter;
use velarx_wire::monitor::logfmt;

/// The subscriber: events up to `max`, to the writers of `make`.
pub(super) struct TextLog<M> {
    max: tracing::Level,
    make: M,
}

impl<M> TextLog<M>
where
    M: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    /// Make it the subscriber of the process; nothing when there is one.
    pub(super) fn install(max: tracing::Level, make: M) {
        let _ = tracing::subscriber::set_global_default(Self { max, make });
    }
}

impl<M> tracing::Subscriber for TextLog<M>
where
    M: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() <= self.max
    }

    fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
        Some(tracing::level_filters::LevelFilter::from_level(self.max))
    }

    fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(1)
    }

    fn record(&self, _: &span::Id, _: &span::Record<'_>) {}

    fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut fields = Fields::default();
        event.record(&mut fields);
        let metadata = event.metadata();
        let line = format!(
            "{} {:>5} {}: {}{}\n",
            logfmt::format_rfc3339_ns(logfmt::now_ns()),
            metadata.level(),
            metadata.target(),
            fields.message,
            fields.rest
        );
        let _ = self.make.make_writer().write_all(line.as_bytes());
    }

    fn enter(&self, _: &span::Id) {}

    fn exit(&self, _: &span::Id) {}
}

/// The message of an event and its other fields, ` <name>=<value>` each.
#[derive(Default)]
struct Fields {
    message: String,
    rest: String,
}

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        let _ = match field.name() {
            "message" => write!(self.message, "{value:?}"),
            name => write!(self.rest, " {name}={value:?}"),
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct Lines(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Lines {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn an_event_is_a_line_with_its_message_first() {
        let lines = Lines::default();
        let out = lines.clone();
        let log = TextLog {
            max: tracing::Level::INFO,
            make: move || out.clone(),
        };
        tracing::subscriber::with_default(log, || {
            tracing::info!(fd = 3, "served by the monitor");
            tracing::debug!("not at this level");
        });
        let text = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
        assert_eq!(text.lines().count(), 1, "{text}");
        assert!(
            text.ends_with(
                "  INFO velarx_runtime::monitor::textlog::tests: served by the monitor fd=3\n"
            ),
            "{text}"
        );
    }
}
