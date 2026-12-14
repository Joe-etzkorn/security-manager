//! `warden status`: the platform profile Warden selected for this PC (`THREAT_MODEL.md` D22).

use core::fmt;
use std::io::{self, Write};
use std::time::SystemTime;

use warden_core::date::CivilDate;
use warden_core::platform::{Platform, PlatformFeature, Support, UnsupportedPlatform};
use warden_sys::SysError;

/// Why `warden status` could not produce its report.
#[derive(Debug)]
pub(crate) enum StatusError {
    /// The Windows version could not be read.
    System(SysError),
    /// The running system is outside both platform profiles.
    Unsupported(UnsupportedPlatform),
    /// The report could not be written to standard output.
    Output(io::Error),
}

impl fmt::Display for StatusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::System(SysError::NotWindows) => f.write_str(
                "Warden runs on Windows 10 and Windows 11 only; this build targets another \
                 operating system",
            ),
            Self::System(error) => write!(f, "cannot read the Windows version: {error}"),
            Self::Unsupported(reason) => reason.fmt(f),
            Self::Output(error) => write!(f, "cannot write the status report: {error}"),
        }
    }
}

/// Detects the platform and writes the status report to `out`.
pub(crate) fn run(out: &mut impl Write) -> Result<(), StatusError> {
    let version = warden_sys::os::os_version().map_err(StatusError::System)?;
    let platform = Platform::select(version).map_err(StatusError::Unsupported)?;
    let report = StatusReport {
        platform,
        today: CivilDate::from_system_time(SystemTime::now()),
    };
    write!(out, "{report}").map_err(StatusError::Output)
}

/// The status report for one platform on one day.
struct StatusReport {
    platform: Platform,
    /// Today's date in UTC; `None` when the system clock is set before 1970.
    today: Option<CivilDate>,
}

impl fmt::Display for StatusReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let profile = self.platform.profile();
        writeln!(f, "Warden {}", env!("CARGO_PKG_VERSION"))?;
        writeln!(
            f,
            "Platform profile:  {profile} (selected automatically from the running system)"
        )?;
        writeln!(f, "System:            {}", self.platform)?;
        writeln!(f, "Telemetry:         {}", profile.telemetry_policy())?;
        let support = profile.support();
        match (support, self.today) {
            (Support::Ongoing, _) => writeln!(f, "Support window:    ongoing")?,
            (Support::Until(last_day), Some(today)) if support.has_ended(today) => writeln!(
                f,
                "Support window:    ended on {last_day}; Warden still runs, but this system is \
                 no longer supported"
            )?,
            (Support::Until(last_day), _) => writeln!(f, "Support window:    until {last_day}")?,
        }
        writeln!(f, "Profile features:")?;
        for feature in PlatformFeature::ALL {
            let available = if self.platform.supports(feature) {
                "yes"
            } else {
                "no "
            };
            writeln!(f, "  {available}  {}", feature.name())?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use warden_core::platform::{OsVersion, ProductType};

    fn platform(build: u32) -> Platform {
        Platform::select(OsVersion {
            major: 10,
            minor: 0,
            build,
            product_type: ProductType::Workstation,
        })
        .expect("supported build")
    }

    fn day(year: i32, month: u8, day: u8) -> Option<CivilDate> {
        CivilDate::new(year, month, day)
    }

    fn report(build: u32, today: Option<CivilDate>) -> String {
        StatusReport {
            platform: platform(build),
            today,
        }
        .to_string()
    }

    #[test]
    fn windows_10_report_shows_profile_telemetry_and_support_window() {
        let text = report(19045, day(2026, 12, 14));
        let expected = format!(
            "Warden {}\n\
             Platform profile:  Windows 10 (selected automatically from the running system)\n\
             System:            Windows 10, version 22H2 (build 19045)\n\
             Telemetry:         native sources only\n\
             Support window:    until 2027-10-12\n\
             Profile features:\n\
             \x20 yes  Windows 10 Extended Security Updates\n\
             \x20 no   Smart App Control\n\
             \x20 no   Enhanced Phishing Protection\n\
             \x20 no   LSA protection without UEFI lock\n\
             \x20 no   Recall\n\
             \x20 no   Sysmon telemetry\n",
            env!("CARGO_PKG_VERSION")
        );
        assert_eq!(text, expected);
    }

    #[test]
    fn windows_10_report_says_when_support_has_ended() {
        let text = report(19045, day(2027, 10, 13));
        assert!(text.contains("Support window:    ended on 2027-10-12;"));
        let last_day = report(19045, day(2027, 10, 12));
        assert!(last_day.contains("Support window:    until 2027-10-12\n"));
    }

    #[test]
    fn unknown_date_falls_back_to_the_end_date() {
        assert!(report(19045, None).contains("Support window:    until 2027-10-12\n"));
    }

    #[test]
    fn windows_11_report_shows_its_profile() {
        let text = report(26100, day(2026, 12, 14));
        assert!(text.contains("Platform profile:  Windows 11 (selected automatically"));
        assert!(text.contains("System:            Windows 11, version 24H2 (build 26100)\n"));
        assert!(
            text.contains("Telemetry:         Sysmon after consent, otherwise native sources\n")
        );
        assert!(text.contains("Support window:    ongoing\n"));
        assert!(text.contains("  no   Windows 10 Extended Security Updates\n"));
        assert!(text.contains("  yes  LSA protection without UEFI lock\n"));
        assert!(text.contains("  yes  Sysmon telemetry\n"));
    }

    #[test]
    fn errors_explain_themselves() {
        let not_windows = StatusError::System(SysError::NotWindows).to_string();
        assert!(not_windows.starts_with("Warden runs on Windows 10 and Windows 11 only"));
        let unsupported =
            StatusError::Unsupported(UnsupportedPlatform::BuildTooOld { build: 18363 });
        assert!(
            unsupported
                .to_string()
                .starts_with("Windows build 18363 is older")
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn run_reports_not_windows_on_other_systems() {
        let mut out = Vec::new();
        let error = run(&mut out).expect_err("no Windows here");
        assert!(matches!(error, StatusError::System(SysError::NotWindows)));
        assert!(out.is_empty());
    }

    /// On Windows this exercises the real detection: the developer's PC selects a profile,
    /// while the CI runners run Windows Server, which Warden refuses as a server edition.
    #[cfg(windows)]
    #[test]
    fn run_selects_a_profile_or_refuses_a_server() {
        let mut out = Vec::new();
        match run(&mut out) {
            Ok(()) => {
                let text = String::from_utf8(out).expect("UTF-8 report");
                assert!(text.contains("Platform profile:  Windows 1"));
            }
            Err(StatusError::Unsupported(UnsupportedPlatform::NotClientEdition { .. })) => {}
            Err(other) => panic!("unexpected error: {other}"),
        }
    }
}
