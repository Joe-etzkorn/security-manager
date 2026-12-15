//! Log output (`THREAT_MODEL.md` §4.5): a `tracing` layer that writes each event as one line of
//! redacted text, so nothing Warden logs reaches a file or a console before D14 redaction.
//!
//! Every Warden process sends its diagnostics through [`RedactingLayer`]. A line reads:
//!
//! ```text
//! <time> <level> <target>:[ <span>[{<fields>}]:]...[ <message>][ <name>=<value>]...
//! ```
//!
//! `<time>` is UTC with whole seconds (`2026-12-15T09:41:07Z`), or `0000-00-00T00:00:00Z` when
//! the clock reads a time before 1970. `<level>` is `ERROR`, `WARN`, `INFO`, `DEBUG` or `TRACE`,
//! right-aligned to five characters. `<target>` is the module that logged the event. Spans run
//! from the outermost to the innermost, and values are written as text, without quotes.
//!
//! Security decisions made here:
//!
//! - **Redaction comes first.** The message and every field value, of events and of spans, go
//!   through [`TextRedactor`] one by one before any byte reaches the sink. A secret in one value
//!   therefore cannot hide the next field, and the sink never receives text as it was logged.
//!   The level, the target, span names and field names are fixed in Warden's code and are
//!   written as they are.
//! - **Secret-bearing field names hide their value unformatted.** A field whose name the D14
//!   rules treat as secret-bearing (`token`, `password`, `api_key`, `seed`, and the other
//!   names of rule 3) is written as `name=****`, and its value is never formatted. Fields that
//!   hold no secret are named accordingly: `registry_path`, not `registry_key`.
//! - **One event, one line.** Line feeds left by redaction, and the Unicode line and paragraph
//!   separators, are written as `<U+XXXX>` like the characters rule 5 escapes, so a logged
//!   value cannot forge a line of its own.
//! - **Raw text is wiped.** A message or a value is formatted into a buffer that is wiped when
//!   it grows and when it is dropped, and only its redacted form is kept. Copies made by the
//!   `Display` and `Debug` implementations of the values and by the redactor while it works are
//!   ordinary allocations.
//! - **Logging never stops the process.** Each line goes to the sink in one `write_all` call and
//!   is flushed at once, so a process that aborts keeps what it logged before. A line the sink
//!   refuses is dropped, because the log is the channel that would report the failure. A sink
//!   left poisoned by a panic is used again. An event raised on a thread that is already writing
//!   one (by the sink itself, or by a panic hook while the sink is locked) is dropped instead of
//!   deadlocking.
//!
//! [`install_panic_hook`] completes this for panics (`THREAT_MODEL.md` §4.7): a panic reports
//! where it happened, in the log and on standard error, and never what it carried.

#[cfg(test)]
mod tests;

use core::cell::Cell;
use core::fmt::{self, Write as _};
use core::panic::Location;
use std::io;
use std::panic;
use std::sync::{Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};
use tracing_subscriber::layer::{Context, Layer, SubscriberExt as _};
use tracing_subscriber::registry::LookupSpan;
use zeroize::Zeroizing;

use crate::date::{CivilDate, SECONDS_PER_DAY};
use crate::redact::MASK;
use crate::redact::text::{TextRedactor, is_secret_name};

/// What a line starts with when the clock reads a time before 1970, or one too far ahead for
/// [`CivilDate`]: the shape of a time, with a date that does not exist.
const UNKNOWN_TIME: &str = "0000-00-00T00:00:00Z";

/// Name of the field that holds an event's message.
const MESSAGE_FIELD: &str = "message";

/// Bytes reserved for a line, enough for most without growing.
const LINE_CAPACITY: usize = 256;

/// Bytes reserved for a message or a value before redaction.
const RAW_CAPACITY: usize = 256;

thread_local! {
    /// Whether this thread is writing an event (see [`Writing`]).
    static WRITING: Cell<bool> = const { Cell::new(false) };
}

/// Replaces the panic hook with one that reports where a panic happened and nothing else.
///
/// The standard hook prints the panic message, which can carry the values a failed check was
/// about: `expect` on a `Result` prints the `Debug` form of its error. This hook reports only
/// `internal error at <file>:<line>:<column>`, a source position fixed at build time: first as
/// an `ERROR` event, so the log keeps it, then on standard error. Warden's binaries are built
/// with `panic = "abort"`, so the process ends right after the report. Each binary calls this
/// at start, right after restricting the DLL search path.
pub fn install_panic_hook() {
    panic::set_hook(Box::new(|info| {
        report_panic(info.location(), &mut io::stderr());
    }));
}

/// Reports a panic at `location` as an `ERROR` event and on `stderr`.
fn report_panic(location: Option<&Location<'_>>, stderr: &mut dyn io::Write) {
    let report = panic_report(location);
    tracing::error!("{report}");
    // A failed write is ignored: the process is ending and has no other channel left.
    let _ = writeln!(stderr, "{report}");
}

/// What a panic at `location` reports: where it happened, never what it carried.
fn panic_report(location: Option<&Location<'_>>) -> String {
    location.map_or_else(
        || "internal error at an unknown location".to_owned(),
        |location| {
            format!(
                "internal error at {}:{}:{}",
                location.file(),
                location.line(),
                location.column()
            )
        },
    )
}

/// A `tracing` layer that writes each event as one redacted line to a sink.
///
/// Build it with the machine's [`TextRedactor`], so that profile paths become `%USERPROFILE%`,
/// and install it with [`Self::into_subscriber`]. Events and spans above its maximum level are
/// disabled and cost next to nothing.
pub struct RedactingLayer<W> {
    sink: Mutex<W>,
    redactor: TextRedactor,
    max_level: LevelFilter,
}

impl<W: io::Write + Send + 'static> RedactingLayer<W> {
    /// A layer that writes the events up to `max_level` to `sink`, redacted by `redactor`.
    #[must_use]
    pub fn new(sink: W, redactor: TextRedactor, max_level: LevelFilter) -> Self {
        Self {
            sink: Mutex::new(sink),
            redactor,
            max_level,
        }
    }

    /// A subscriber made of this layer alone, ready for `tracing::subscriber::set_global_default`
    /// or `tracing::subscriber::with_default`.
    #[must_use]
    pub fn into_subscriber(self) -> impl Subscriber + Send + Sync + 'static {
        tracing_subscriber::registry().with(self)
    }

    /// Writes `line` in one `write_all` call and flushes it.
    fn write_line(&self, line: &str) {
        // A panic while the sink was locked leaves it poisoned. The sink is still a writer, and
        // the alternatives are losing every later line or panicking in turn.
        let mut sink = self.sink.lock().unwrap_or_else(PoisonError::into_inner);
        if sink.write_all(line.as_bytes()).is_ok() {
            // A failed flush is dropped for the same reason as a failed write: the log is the
            // channel that would report it.
            let _ = sink.flush();
        }
    }
}

impl<S, W> Layer<S> for RedactingLayer<W>
where
    S: Subscriber + for<'lookup> LookupSpan<'lookup>,
    W: io::Write + Send + 'static,
{
    fn enabled(&self, metadata: &Metadata<'_>, _ctx: Context<'_, S>) -> bool {
        *metadata.level() <= self.max_level
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(self.max_level)
    }

    fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
        let Some(span) = ctx.span(id) else {
            return;
        };
        let mut fields = Fields::new(&self.redactor);
        attrs.record(&mut fields);
        let mut text = String::new();
        fields.push_to(&mut text);
        // A span without fields keeps no text; `on_record` adds it if values come later.
        if !text.is_empty() {
            span.extensions_mut().insert(SpanFields(text));
        }
    }

    fn on_record(&self, id: &Id, values: &Record<'_>, ctx: Context<'_, S>) {
        let Some(span) = ctx.span(id) else {
            return;
        };
        let mut fields = Fields::new(&self.redactor);
        values.record(&mut fields);
        let mut extensions = span.extensions_mut();
        if let Some(SpanFields(text)) = extensions.get_mut::<SpanFields>() {
            fields.push_to(text);
        } else {
            let mut text = String::new();
            fields.push_to(&mut text);
            extensions.insert(SpanFields(text));
        }
    }

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        let Some(_writing) = Writing::enter() else {
            return;
        };
        let metadata = event.metadata();
        let mut line = String::with_capacity(LINE_CAPACITY);
        push_time(SystemTime::now(), &mut line);
        // Writing to a `String` cannot fail.
        let _ = write!(line, " {:>5} {}:", metadata.level(), metadata.target());
        if let Some(scope) = ctx.event_scope(event) {
            for span in scope.from_root() {
                line.push(' ');
                line.push_str(span.name());
                if let Some(SpanFields(text)) = span.extensions().get::<SpanFields>()
                    && let Some(text) = text.strip_prefix(' ')
                {
                    line.push('{');
                    line.push_str(text);
                    line.push('}');
                }
                line.push(':');
            }
        }
        let mut fields = Fields::new(&self.redactor);
        event.record(&mut fields);
        fields.push_to(&mut line);
        line.push('\n');
        self.write_line(&line);
    }
}

/// The redacted fields of a span, kept in its extensions in the form [`Fields::push_to`] gives.
struct SpanFields(String);

/// Marks the current thread as writing an event, until it is dropped.
///
/// The `tracing` dispatcher guards against an event raised inside another only while a scoped
/// subscriber exists; with a global subscriber alone, such an event comes straight back to the
/// layer, which would lock the sink a second time from the same thread.
struct Writing;

impl Writing {
    /// Marks the thread, or returns `None` when it is already writing an event or its
    /// thread-local storage is gone because it is exiting.
    fn enter() -> Option<Self> {
        let already = WRITING.try_with(|writing| writing.replace(true)).ok()?;
        (!already).then_some(Self)
    }
}

impl Drop for Writing {
    fn drop(&mut self) {
        // A failed access means the thread is exiting, and nothing is left to guard.
        let _ = WRITING.try_with(|writing| writing.set(false));
    }
}

/// Collects the redacted message and fields of an event or a span.
struct Fields<'a> {
    redactor: &'a TextRedactor,
    /// The redacted message; empty when there is none.
    message: String,
    /// ` name=value` for each other field, redacted.
    pairs: String,
}

impl<'a> Fields<'a> {
    const fn new(redactor: &'a TextRedactor) -> Self {
        Self {
            redactor,
            message: String::new(),
            pairs: String::new(),
        }
    }

    /// Appends ` <message> <name>=<value>...`, each part after one blank, leaving out an empty
    /// message.
    fn push_to(&self, out: &mut String) {
        if !self.message.is_empty() {
            out.push(' ');
            out.push_str(&self.message);
        }
        out.push_str(&self.pairs);
    }

    /// Records one field, whose value `format` writes.
    fn record(&mut self, field: &Field, format: impl FnOnce(&mut RawText) -> fmt::Result) {
        let name = field.name();
        if name == MESSAGE_FIELD {
            push_redacted(self.redactor, format, &mut self.message);
            return;
        }
        self.pairs.push(' ');
        self.pairs.push_str(name);
        self.pairs.push('=');
        if is_secret_name(name) {
            // `format` is never called, so the value is never turned into text here.
            self.pairs.push_str(MASK);
        } else {
            push_redacted(self.redactor, format, &mut self.pairs);
        }
    }
}

impl Visit for Fields<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.record(field, |raw| write!(raw, "{value:?}"));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        // As it is, without the quotes and escapes of `Debug`: the redaction rules expect paths
        // and command lines in the form they have on the system.
        self.record(field, |raw| raw.write_str(value));
    }
}

/// Formats a value with `format`, redacts it and appends it to `out` on one line.
fn push_redacted(
    redactor: &TextRedactor,
    format: impl FnOnce(&mut RawText) -> fmt::Result,
    out: &mut String,
) {
    let mut raw = RawText::new();
    // A value whose formatting fails keeps what it wrote before failing, redacted like any
    // other text.
    let _ = format(&mut raw);
    for ch in redactor.redact(raw.as_str()).chars() {
        if matches!(ch, '\n' | '\u{2028}' | '\u{2029}') {
            // Writing to a `String` cannot fail.
            let _ = write!(out, "<U+{:04X}>", u32::from(ch));
        } else {
            out.push(ch);
        }
    }
}

/// Text before redaction, in a buffer that is wiped when it grows and when it is dropped.
struct RawText(Zeroizing<String>);

impl RawText {
    fn new() -> Self {
        Self(Zeroizing::new(String::with_capacity(RAW_CAPACITY)))
    }

    fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Write for RawText {
    fn write_str(&mut self, part: &str) -> fmt::Result {
        let needed = self.0.len().checked_add(part.len()).ok_or(fmt::Error)?;
        if needed > self.0.capacity() {
            // Growing the buffer in place could let the allocator move the text and free the
            // old copy unwiped. The text moves to a new buffer instead, and the old one is wiped
            // when it is dropped by the assignment below. Doubling keeps the copies linear.
            let mut grown = String::new();
            let doubled = self.0.capacity().saturating_mul(2).max(needed);
            if grown.try_reserve_exact(doubled).is_err() {
                grown.try_reserve_exact(needed).map_err(|_| fmt::Error)?;
            }
            grown.push_str(&self.0);
            self.0 = Zeroizing::new(grown);
        }
        self.0.push_str(part);
        Ok(())
    }
}

/// Appends `time` as UTC with whole seconds (`2026-12-15T09:41:07Z`), or [`UNKNOWN_TIME`].
fn push_time(time: SystemTime, out: &mut String) {
    let seconds = time
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|since| since.as_secs());
    let date = seconds
        .and_then(|seconds| i64::try_from(seconds / SECONDS_PER_DAY).ok())
        .and_then(CivilDate::from_unix_days);
    if let (Some(seconds), Some(date)) = (seconds, date) {
        let of_day = seconds % SECONDS_PER_DAY;
        // Writing to a `String` cannot fail.
        let _ = write!(
            out,
            "{date}T{:02}:{:02}:{:02}Z",
            of_day / 3_600,
            of_day % 3_600 / 60,
            of_day % 60
        );
    } else {
        out.push_str(UNKNOWN_TIME);
    }
}
