//! UT-CORE-log with a global subscriber (`THREAT_MODEL.md` §4.5): an event raised on a thread
//! that is already writing one is dropped instead of locking the sink a second time. The
//! `tracing` dispatcher guards against such an event only while a scoped subscriber exists, so
//! this case needs a global subscriber, and a process has only one: hence a test binary of its
//! own.

use std::io;
use std::sync::{Arc, Mutex};

use tracing::level_filters::LevelFilter;
use warden_core::log::RedactingLayer;
use warden_core::redact::text::TextRedactor;

/// A sink that raises an event of its own on every write, while the layer holds its lock.
struct Reentrant(Arc<Mutex<Vec<u8>>>);

impl io::Write for Reentrant {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        tracing::error!("raised by the sink");
        self.0
            .lock()
            .map_err(|_| io::Error::other("a writer panicked"))?
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn an_event_raised_while_writing_is_dropped() {
    let written = Arc::new(Mutex::new(Vec::new()));
    let sink = Reentrant(Arc::clone(&written));
    let layer = RedactingLayer::new(sink, TextRedactor::default(), LevelFilter::TRACE);
    tracing::subscriber::set_global_default(layer.into_subscriber())
        .expect("no other global subscriber in this test binary");

    tracing::info!("first");
    tracing::info!("second");

    let log = String::from_utf8(written.lock().unwrap().clone()).expect("the layer writes UTF-8");
    let lines: Vec<&str> = log.lines().collect();
    assert_eq!(lines.len(), 2, "{log}");
    assert!(lines[0].ends_with("  INFO log_reentry: first"), "{log}");
    assert!(lines[1].ends_with("  INFO log_reentry: second"), "{log}");
}
