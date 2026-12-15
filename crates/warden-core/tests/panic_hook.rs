//! UT-CORE-panic (`THREAT_MODEL.md` §4.7): with the hook installed, a panic reports where it
//! happened, in the log and on standard error, and its payload appears in neither. The hook is
//! global to a process and writes to the real standard error, so the test runs its own binary
//! again as a child process that installs the hook and panics with a marker, and reads what the
//! child printed.

use std::env;
use std::io;
use std::process::{self, Command};
use std::time::{SystemTime, UNIX_EPOCH};

use tracing::level_filters::LevelFilter;
use warden_core::log::{RedactingLayer, install_panic_hook};
use warden_core::redact::text::TextRedactor;

/// The variable that makes the child process panic, with the marker as its value.
const MARKER_VARIABLE: &str = "WARDEN_TEST_PANIC_MARKER";

/// The test below, which the child process runs alone.
const TEST_NAME: &str = "a_panic_reports_its_location_and_never_its_payload";

#[test]
fn a_panic_reports_its_location_and_never_its_payload() {
    if let Ok(marker) = env::var(MARKER_VARIABLE) {
        // The child: log to standard error, install the hook and panic with the marker.
        let layer = RedactingLayer::new(io::stderr(), TextRedactor::default(), LevelFilter::TRACE);
        tracing::subscriber::set_global_default(layer.into_subscriber())
            .expect("no other global subscriber in the child");
        install_panic_hook();
        panic!("{marker}");
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("a clock after 1970")
        .as_nanos();
    let marker = format!("payload-marker-{}-{nanos}", process::id());
    let output = Command::new(env::current_exe().expect("the path of this test binary"))
        .args(["--exact", TEST_NAME, "--nocapture", "--test-threads=1"])
        .env(MARKER_VARIABLE, &marker)
        .output()
        .expect("the test binary runs again");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(
        !output.status.success(),
        "the child did not panic:\n{stdout}\n{stderr}"
    );
    assert!(
        !stdout.contains(&marker) && !stderr.contains(&marker),
        "the payload was printed:\n{stdout}\n{stderr}"
    );
    let report = format!("internal error at {}:", file!());
    let reports: Vec<&str> = stderr
        .lines()
        .filter(|line| line.contains(&report))
        .collect();
    assert_eq!(reports.len(), 2, "{stderr}");
    assert!(
        reports[0].contains(" ERROR warden_core::log: internal error at "),
        "{stderr}"
    );
    assert!(reports[1].starts_with(&report), "{stderr}");
}
