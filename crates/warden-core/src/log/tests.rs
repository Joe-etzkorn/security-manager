//! UT-CORE-log and PT-CORE-log (`THREAT_MODEL.md` §4.5): the line format, redaction of
//! messages, event fields and span fields, values of secret-bearing fields never formatted, one
//! line per event, the level filter, and a sink that fails or panics. The case of an event
//! raised while another is written needs a global subscriber and has its own test binary
//! (`tests/log_reentry.rs`). UT-CORE-panic (§4.7): the panic report; the installed hook is
//! tested in a child process (`tests/panic_hook.rs`).

use core::fmt;
use core::panic::Location;
use core::sync::atomic::{AtomicBool, Ordering};
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use proptest::prelude::*;
use tracing::field::Empty;
use tracing::level_filters::LevelFilter;
use tracing_subscriber::Registry;

use super::*;
use crate::redact::is_unsafe_to_echo;

/// Length of the time at the start of a line.
const TIME_LEN: usize = UNKNOWN_TIME.len();

/// A sink that keeps what it receives, shared with the test.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl io::Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Captured {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).expect("the layer writes UTF-8")
    }
}

/// Runs `body` under a layer with `redactor` and the maximum level `max_level`, and returns what
/// it wrote.
fn log_at(redactor: TextRedactor, max_level: LevelFilter, body: impl FnOnce()) -> String {
    let captured = Captured::default();
    let layer = RedactingLayer::new(captured.clone(), redactor, max_level);
    tracing::subscriber::with_default(layer.into_subscriber(), body);
    captured.text()
}

/// Runs `body` under a layer that knows no profiles and records every level.
fn log(body: impl FnOnce()) -> String {
    log_at(TextRedactor::default(), LevelFilter::TRACE, body)
}

/// The lines of `log` without the time and the blank after it.
fn bodies(log: &str) -> Vec<&str> {
    log.lines().map(|line| &line[TIME_LEN + 1..]).collect()
}

/// The expected body of a line from an event at `level` in this module, where `rest` follows
/// the colon after the target.
fn body(level: &str, rest: &str) -> String {
    format!("{level:>5} {}:{rest}", module_path!())
}

/// A value that records whether it was ever formatted.
#[derive(Default)]
struct Tripwire(AtomicBool);

impl Tripwire {
    fn tripped(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

impl fmt::Display for Tripwire {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.store(true, Ordering::SeqCst);
        f.write_str("formatted")
    }
}

impl fmt::Debug for Tripwire {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// `time` as the layer writes it.
fn time_text(time: SystemTime) -> String {
    let mut out = String::new();
    push_time(time, &mut out);
    out
}

#[test]
fn a_line_has_the_time_the_level_the_target_the_message_and_the_fields() {
    let before = time_text(SystemTime::now());
    let log = log(|| tracing::info!(files = 3_u32, complete = true, "scan finished"));
    let after = time_text(SystemTime::now());

    assert!(log.ends_with('\n'));
    let (time, rest) = log.split_at(TIME_LEN);
    // The text has a fixed width until the year 10000, so it sorts like the times it shows.
    assert!(
        before.as_str() <= time && time <= after.as_str(),
        "{time} is not between {before} and {after}"
    );
    assert_eq!(
        rest,
        format!(
            " {}\n",
            body("INFO", " scan finished files=3 complete=true")
        )
    );
}

#[test]
fn levels_are_right_aligned_to_five_characters() {
    let log = log(|| {
        tracing::error!("e");
        tracing::warn!("w");
        tracing::info!("i");
        tracing::debug!("d");
        tracing::trace!("t");
    });
    assert_eq!(
        bodies(&log),
        [
            body("ERROR", " e"),
            body("WARN", " w"),
            body("INFO", " i"),
            body("DEBUG", " d"),
            body("TRACE", " t"),
        ]
    );
    assert!(bodies(&log)[1].starts_with(" WARN "));
}

#[test]
fn an_event_without_a_message_or_fields_ends_after_the_target() {
    let log = log(|| {
        tracing::info!("");
        tracing::info!(files = 3_u32);
    });
    assert_eq!(bodies(&log), [body("INFO", ""), body("INFO", " files=3")]);
}

#[test]
fn the_layer_enables_the_levels_up_to_its_maximum() {
    // A span keeps its metadata only when a subscriber enabled it; the registry enables all.
    let [error, info, debug, trace] =
        tracing::subscriber::with_default(Registry::default(), || {
            [
                tracing::error_span!("probe").metadata(),
                tracing::info_span!("probe").metadata(),
                tracing::debug_span!("probe").metadata(),
                tracing::trace_span!("probe").metadata(),
            ]
        })
        .map(|metadata| metadata.expect("an enabled span keeps its metadata"));
    let layer = RedactingLayer::new(io::sink(), TextRedactor::default(), LevelFilter::INFO);
    let interest = |metadata| Layer::<Registry>::register_callsite(&layer, metadata);
    assert!(interest(error).is_always());
    assert!(interest(info).is_always());
    assert!(interest(debug).is_never());
    assert!(interest(trace).is_never());
    assert_eq!(
        Layer::<Registry>::max_level_hint(&layer),
        Some(LevelFilter::INFO)
    );
}

#[test]
fn events_above_the_maximum_level_are_not_written() {
    let log = log_at(TextRedactor::default(), LevelFilter::INFO, || {
        tracing::debug!("hidden");
        tracing::info!("shown");
        tracing::trace!("hidden");
    });
    assert_eq!(bodies(&log), [body("INFO", " shown")]);
}

#[test]
fn values_of_secret_bearing_fields_are_never_formatted() {
    let tripwire = Tripwire::default();
    let secret = log(|| {
        let span = tracing::info_span!("vault", master_password = %tripwire);
        let _entered = span.enter();
        tracing::warn!(
            api_key = %tripwire,
            token = ?tripwire,
            seed_phrase = %tripwire,
            pin = "123456",
            "stored"
        );
    });
    assert!(!tripwire.tripped());
    assert_eq!(
        bodies(&secret),
        [body(
            "WARN",
            " vault{master_password=****}: stored api_key=**** token=**** seed_phrase=**** pin=****"
        )]
    );

    // The same value under a name that is not secret-bearing is formatted.
    let plain = log(|| tracing::info!(files = %tripwire));
    assert!(tripwire.tripped());
    assert_eq!(bodies(&plain), [body("INFO", " files=formatted")]);
}

#[test]
fn token_shaped_runs_are_cut_in_messages_and_values() {
    // Generated at test time, never committed as a realistic token (CLAUDE.md §3).
    let token = format!("ghp_{}", "aB3dE6".repeat(6));
    let detail = format!("sent {token} upstream");
    let log = log(|| tracing::info!(detail = detail.as_str(), "using {token}"));
    assert!(!log.contains(&token));
    assert_eq!(
        bodies(&log),
        [body(
            "INFO",
            " using ghp_****E6 detail=sent ghp_****E6 upstream"
        )]
    );
}

#[test]
fn profile_paths_become_the_profile_marker() {
    let redactor = TextRedactor::new([r"C:\Users\alice"], [r"C:\Users"]);
    let log = log_at(redactor, LevelFilter::TRACE, || {
        let span = tracing::info_span!("scan", root = r"C:\Users\alice\Documents");
        let _entered = span.enter();
        tracing::info!(
            file = r"C:\Users\alice\Desktop\keys.txt",
            "found {}",
            r"C:\Users\alice\.ssh\id_ed25519"
        );
    });
    assert!(!log.contains("alice"));
    assert_eq!(
        bodies(&log),
        [body(
            "INFO",
            r" scan{root=%USERPROFILE%\Documents}: found %USERPROFILE%\.ssh\id_ed25519 file=%USERPROFILE%\Desktop\keys.txt"
        )]
    );
}

#[test]
fn url_query_strings_and_named_secrets_inside_values_are_masked() {
    let log = log(|| {
        tracing::info!(
            url = "https://example.com/callback?code=abc&state=xyz",
            command_line = "tool.exe --password hunter2 --verbose",
            "request"
        );
    });
    assert_eq!(
        bodies(&log),
        [body(
            "INFO",
            " request url=https://example.com/callback?**** command_line=tool.exe --password **** --verbose"
        )]
    );
}

#[test]
fn a_value_cannot_hide_the_next_field() {
    // The rest of the line after an `Authorization` scheme word is masked. Each value is
    // redacted on its own, so the field after it is still shown.
    let log = log(|| {
        tracing::info!(
            header = "Authorization: Bearer abc.def",
            status = 401_u16,
            "refused"
        );
    });
    assert_eq!(
        bodies(&log),
        [body(
            "INFO",
            " refused header=Authorization: Bearer **** status=401"
        )]
    );
}

#[test]
fn spans_run_from_the_outermost_and_values_recorded_later_are_redacted() {
    let log = log(|| {
        let outer = tracing::info_span!("unlock", attempt = 1_u32, detail = Empty);
        outer.record("detail", "--pin 123456");
        let _outer = outer.enter();
        let inner = tracing::info_span!("hello", reason = Empty);
        let _inner = inner.enter();
        tracing::warn!("refused");
        inner.record("reason", "cancelled");
        tracing::warn!("closed");
    });
    assert_eq!(
        bodies(&log),
        [
            body(
                "WARN",
                " unlock{attempt=1 detail=--pin ****}: hello: refused"
            ),
            body(
                "WARN",
                " unlock{attempt=1 detail=--pin ****}: hello{reason=cancelled}: closed"
            ),
        ]
    );
}

#[test]
fn strings_are_written_without_quotes_and_debug_values_as_debug() {
    let log = log(|| tracing::info!(text = "two words", list = ?["a", "b"]));
    assert_eq!(
        bodies(&log),
        [body("INFO", r#" text=two words list=["a", "b"]"#)]
    );
}

#[test]
fn line_breaks_and_unsafe_characters_cannot_start_a_line() {
    let log = log(|| {
        tracing::info!(
            value = "a\nb\r\nc\rd\u{2028}e\u{2029}f\u{85}g\u{b}h\u{c}i\tj",
            name = "invoice\u{202E}fdp.exe",
            "first\nsecond"
        );
    });
    assert_eq!(log.matches('\n').count(), 1);
    assert!(log.ends_with('\n'));
    assert_eq!(
        bodies(&log),
        [body(
            "INFO",
            " first<U+000A>second value=a<U+000A>b<U+000A>c<U+000D>d<U+2028>e<U+2029>f<U+0085>g<U+000B>h<U+000C>i\tj name=invoice<U+202E>fdp.exe"
        )]
    );
}

/// A sink that records its calls.
#[derive(Clone, Default)]
struct Recording {
    calls: Arc<Mutex<Vec<String>>>,
    refuse: bool,
}

impl io::Write for Recording {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("write {}", String::from_utf8_lossy(bytes)));
        if self.refuse {
            return Err(io::Error::other("refused"));
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.calls.lock().unwrap().push("flush".to_owned());
        Ok(())
    }
}

/// The calls `sink` received while `body` ran under a layer writing to it.
fn calls(sink: Recording, body: impl FnOnce()) -> Vec<String> {
    let calls = Arc::clone(&sink.calls);
    let layer = RedactingLayer::new(sink, TextRedactor::default(), LevelFilter::TRACE);
    tracing::subscriber::with_default(layer.into_subscriber(), body);
    let calls = calls.lock().unwrap().clone();
    calls
        .into_iter()
        .map(|call| match call.strip_prefix("write ") {
            Some(line) => format!("write {}", &line[TIME_LEN + 1..]),
            None => call,
        })
        .collect()
}

#[test]
fn each_line_is_written_with_one_call_and_flushed() {
    let calls = calls(Recording::default(), || {
        tracing::info!("one");
        tracing::info!("two");
    });
    assert_eq!(
        calls,
        [
            format!("write {}\n", body("INFO", " one")),
            "flush".to_owned(),
            format!("write {}\n", body("INFO", " two")),
            "flush".to_owned(),
        ]
    );
}

#[test]
fn a_line_the_sink_refuses_is_dropped() {
    let sink = Recording {
        refuse: true,
        ..Recording::default()
    };
    let calls = calls(sink, || tracing::info!("lost"));
    assert_eq!(calls, [format!("write {}\n", body("INFO", " lost"))]);
}

/// A sink that panics on its first write and works afterwards.
struct PanicsOnce {
    panicked: bool,
    inner: Captured,
}

impl io::Write for PanicsOnce {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if !self.panicked {
            self.panicked = true;
            panic!("the sink failed");
        }
        self.inner.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_sink_left_poisoned_by_a_panic_is_used_again() {
    let captured = Captured::default();
    let sink = PanicsOnce {
        panicked: false,
        inner: captured.clone(),
    };
    let layer = RedactingLayer::new(sink, TextRedactor::default(), LevelFilter::TRACE);
    tracing::subscriber::with_default(layer.into_subscriber(), || {
        let first = std::panic::catch_unwind(|| tracing::info!("first"));
        assert!(first.is_err());
        // The panic unwound through the layer: the thread is no longer marked as writing, and
        // the lock it held is poisoned.
        tracing::info!("second");
    });
    assert_eq!(bodies(&captured.text()), [body("INFO", " second")]);
}

#[test]
fn a_thread_writes_one_event_at_a_time() {
    let first = Writing::enter();
    assert!(first.is_some());
    assert!(Writing::enter().is_none());
    drop(first);
    assert!(Writing::enter().is_some());
}

#[test]
fn raw_text_doubles_its_buffer_when_it_is_full() {
    let mut raw = RawText::new();
    let piece = "0123456789abcdef";
    for _ in 0..RAW_CAPACITY / piece.len() {
        raw.write_str(piece).unwrap();
    }
    assert_eq!(raw.as_str().len(), RAW_CAPACITY);
    assert!(
        raw.0.capacity() < 2 * RAW_CAPACITY,
        "grew before it was full"
    );

    raw.write_str("x").unwrap();
    assert!(raw.0.capacity() >= 2 * RAW_CAPACITY, "did not double");

    let long = "y".repeat(10 * RAW_CAPACITY);
    raw.write_str(&long).unwrap();
    assert_eq!(
        raw.as_str(),
        format!("{}x{long}", piece.repeat(RAW_CAPACITY / piece.len()))
    );
}

#[test]
fn the_time_is_utc_with_whole_seconds() {
    let day = |days: u64| Duration::from_secs(days * SECONDS_PER_DAY);
    assert_eq!(time_text(UNIX_EPOCH), "1970-01-01T00:00:00Z");
    assert_eq!(
        time_text(UNIX_EPOCH + day(20_801) + Duration::from_secs(86_399)),
        "2026-12-14T23:59:59Z"
    );
    assert_eq!(
        time_text(UNIX_EPOCH + day(11_016) + Duration::from_millis(45_296_789)),
        "2000-02-29T12:34:56Z"
    );
}

#[test]
fn a_time_the_format_cannot_show_has_a_fixed_marker() {
    assert_eq!(time_text(UNIX_EPOCH - Duration::from_secs(1)), UNKNOWN_TIME);
    // Hundreds of billions of years ahead: past the years a `CivilDate` holds. The clock of
    // Windows cannot hold such a time at all, so there the case does not arise.
    if let Some(far) = UNIX_EPOCH.checked_add(Duration::from_secs(1 << 62)) {
        assert_eq!(time_text(far), UNKNOWN_TIME);
    }
}

#[test]
fn a_panic_report_names_the_location_and_nothing_else() {
    let location = Location::caller();
    assert_eq!(
        panic_report(Some(location)),
        format!(
            "internal error at {}:{}:{}",
            file!(),
            location.line(),
            location.column()
        )
    );
    assert_eq!(panic_report(None), "internal error at an unknown location");
}

#[test]
fn a_panic_is_reported_to_the_log_and_then_to_standard_error() {
    let location = Location::caller();
    let report = panic_report(Some(location));
    let mut stderr = Vec::new();
    let log = log(|| report_panic(Some(location), &mut stderr));
    assert_eq!(bodies(&log), [format!("ERROR warden_core::log: {report}")]);
    assert_eq!(String::from_utf8(stderr).unwrap(), format!("{report}\n"));
}

/// `text` redacted and with its line breaks escaped, written independently of the layer.
fn expected_value(text: &str) -> String {
    TextRedactor::default()
        .redact(text)
        .replace('\n', "<U+000A>")
        .replace('\u{2028}', "<U+2028>")
        .replace('\u{2029}', "<U+2029>")
}

proptest! {
    #[test]
    fn every_event_is_one_redacted_line_that_is_safe_to_echo(
        message in any::<String>(),
        value in any::<String>(),
    ) {
        let log = log(|| tracing::info!(value = value.as_str(), "{message}"));
        prop_assert!(log.ends_with('\n'));
        prop_assert_eq!(log.matches('\n').count(), 1);
        let line = &log[..log.len() - 1];
        let breaks_or_unsafe = line.chars().any(|ch| {
            (is_unsafe_to_echo(ch) && ch != '\t') || matches!(ch, '\u{2028}' | '\u{2029}')
        });
        prop_assert!(!breaks_or_unsafe, "unsafe character in {:?}", line);

        let message = expected_value(&message);
        let rest = if message.is_empty() {
            format!(" value={}", expected_value(&value))
        } else {
            format!(" {message} value={}", expected_value(&value))
        };
        prop_assert_eq!(bodies(&log), [body("INFO", &rest)]);
    }
}
