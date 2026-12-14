//! Platform profiles: the Windows 10 and Windows 11 settings that Warden selects from the
//! running OS at every start (`THREAT_MODEL.md` D22).
//!
//! One build serves both systems. The profile follows from the version that `RtlGetVersion`
//! reports and from the product type. There is deliberately no manual override: a profile that
//! contradicts the running OS would offer Fixes that Windows ignores (W5) or a telemetry mode
//! that cannot run (W1). Everything that differs between the two profiles is decided in this
//! module, so the posture checks, the services and the CLI cannot disagree about it.

use core::fmt;

use crate::date::CivilDate;

/// Build numbers of the Windows releases the profiles depend on.
pub mod builds {
    /// Windows 10, version 2004: the oldest build Warden runs on, because it is the first that
    /// supports `WDA_EXCLUDEFROMCAPTURE` for the vault windows.
    pub const WINDOWS_10_2004: u32 = 19041;
    /// Windows 10, version 22H2: the last Windows 10 feature release.
    pub const WINDOWS_10_22H2: u32 = 19045;
    /// Windows 11, version 21H2: the first Windows 11 build.
    pub const WINDOWS_11_21H2: u32 = 22000;
    /// Windows 11, version 22H2: the first release with Enhanced Phishing Protection and with
    /// enforcement of LSA protection set without the UEFI lock (W5).
    pub const WINDOWS_11_22H2: u32 = 22621;
}

/// Last day of Warden's Windows 10 support window (D2): the end of year 2 of commercial
/// Extended Security Updates. Re-verify against Microsoft's lifecycle pages before each
/// release. After this day Warden still runs on Windows 10 but is unsupported.
pub const WINDOWS_10_SUPPORT_ENDS: CivilDate = CivilDate {
    year: 2027,
    month: 10,
    day: 12,
};

/// Product type reported with the version (`OSVERSIONINFOEXW::wProductType`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProductType {
    /// `VER_NT_WORKSTATION` (1): a client edition such as Home or Pro.
    Workstation,
    /// `VER_NT_DOMAIN_CONTROLLER` (2).
    DomainController,
    /// `VER_NT_SERVER` (3).
    Server,
    /// Any other value.
    Unknown(u8),
}

impl ProductType {
    /// Maps a raw `wProductType` value.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        match raw {
            1 => Self::Workstation,
            2 => Self::DomainController,
            3 => Self::Server,
            other => Self::Unknown(other),
        }
    }
}

impl fmt::Display for ProductType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Workstation => f.write_str("client edition"),
            Self::DomainController => f.write_str("domain controller"),
            Self::Server => f.write_str("server edition"),
            Self::Unknown(raw) => write!(f, "unknown product type {raw}"),
        }
    }
}

/// Version of the running OS as `RtlGetVersion` reports it. Unlike `GetVersionEx`, that call
/// is not subject to application compatibility shims, so it reports the real build.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OsVersion {
    /// Major version; 10 on both Windows 10 and Windows 11.
    pub major: u32,
    /// Minor version; 0 on both Windows 10 and Windows 11.
    pub minor: u32,
    /// Build number, which is what tells Windows 10 and Windows 11 apart.
    pub build: u32,
    /// Client or server product.
    pub product_type: ProductType,
}

/// The two built-in platform profiles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PlatformProfile {
    /// Windows 10, versions 2004 to 22H2 (builds 19041 to 19045).
    Windows10,
    /// Windows 11, every build from 22000 on.
    Windows11,
}

impl PlatformProfile {
    /// Name shown to the user.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Windows10 => "Windows 10",
            Self::Windows11 => "Windows 11",
        }
    }

    /// How this profile collects telemetry (`THREAT_MODEL.md` §4.4).
    #[must_use]
    pub const fn telemetry_policy(self) -> TelemetryPolicy {
        match self {
            // W1: current Sysmon releases require Windows 11, and the Sysinternals licence
            // forbids bundling an older one.
            Self::Windows10 => TelemetryPolicy::NativeOnly,
            Self::Windows11 => TelemetryPolicy::SysmonAfterConsent,
        }
    }

    /// How long Warden supports this profile (D2).
    #[must_use]
    pub const fn support(self) -> Support {
        match self {
            Self::Windows10 => Support::Until(WINDOWS_10_SUPPORT_ENDS),
            Self::Windows11 => Support::Ongoing,
        }
    }
}

impl fmt::Display for PlatformProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// How a profile collects telemetry (`THREAT_MODEL.md` §4.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TelemetryPolicy {
    /// Native sources only: Security auditing, Event Log and ETW (Windows 10, W1).
    NativeOnly,
    /// Sysmon once the user has consented and it is ready, native sources until then
    /// (Windows 11, D5).
    SysmonAfterConsent,
}

impl fmt::Display for TelemetryPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NativeOnly => "native sources only",
            Self::SysmonAfterConsent => "Sysmon after consent, otherwise native sources",
        })
    }
}

/// Whether Sysmon can serve as a telemetry source right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SysmonReadiness {
    /// The user consented (D5), and Sysmon runs with Warden's configuration.
    Ready,
    /// No consent yet, not installed, or not healthy.
    NotReady,
}

/// Telemetry mode in effect (`THREAT_MODEL.md` §4.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TelemetryMode {
    /// Mode S: Sysmon plus the sources common to both modes.
    Sysmon,
    /// Mode N: native sources only.
    Native,
}

impl fmt::Display for TelemetryMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Sysmon => "Sysmon (mode S)",
            Self::Native => "native (mode N)",
        })
    }
}

/// How long Warden supports a profile (D2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Support {
    /// No end date.
    Ongoing,
    /// Supported up to and including this date (UTC).
    Until(CivilDate),
}

impl Support {
    /// Whether the support window has ended on `today`.
    #[must_use]
    pub fn has_ended(self, today: CivilDate) -> bool {
        match self {
            Self::Ongoing => false,
            Self::Until(last_day) => today > last_day,
        }
    }
}

/// A Windows feature whose availability differs between the profiles. Posture checks ask
/// [`Platform::supports`] instead of comparing build numbers themselves.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PlatformFeature {
    /// Extended Security Updates for Windows 10 (PC-02). Windows requires version 22H2 to
    /// enrol; the check explains that on older builds.
    Windows10ExtendedSecurityUpdates,
    /// Smart App Control (PC-13). The check reports it as not applicable where the system
    /// does not expose its state.
    SmartAppControl,
    /// Enhanced Phishing Protection in Microsoft Defender SmartScreen (PC-15).
    EnhancedPhishingProtection,
    /// LSA protection set without the UEFI lock (`RunAsPPL=2`), which Windows enforces only
    /// on Windows 11 22H2 and later (W5). PC-17 offers its Fix only where this is available and
    /// a Guide elsewhere; Warden never writes the UEFI-locked value 1.
    LsaProtectionWithoutUefiLock,
    /// Recall snapshots (PC-38). The check also needs Copilot+ hardware.
    Recall,
    /// Sysmon as a telemetry source (W1).
    Sysmon,
}

impl PlatformFeature {
    /// Every feature, for reports and exhaustive tests.
    pub const ALL: [Self; 6] = [
        Self::Windows10ExtendedSecurityUpdates,
        Self::SmartAppControl,
        Self::EnhancedPhishingProtection,
        Self::LsaProtectionWithoutUefiLock,
        Self::Recall,
        Self::Sysmon,
    ];

    /// Name shown to the user.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Windows10ExtendedSecurityUpdates => "Windows 10 Extended Security Updates",
            Self::SmartAppControl => "Smart App Control",
            Self::EnhancedPhishingProtection => "Enhanced Phishing Protection",
            Self::LsaProtectionWithoutUefiLock => "LSA protection without UEFI lock",
            Self::Recall => "Recall",
            Self::Sysmon => "Sysmon telemetry",
        }
    }
}

/// The running platform: the selected profile and the build it was selected from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Platform {
    profile: PlatformProfile,
    build: u32,
}

impl Platform {
    /// Selects the profile for `version`, or explains why Warden does not run on it.
    ///
    /// # Errors
    ///
    /// Returns [`UnsupportedPlatform`] for anything other than a client edition of
    /// Windows 10 version 2004 to 22H2 or Windows 11.
    pub const fn select(version: OsVersion) -> Result<Self, UnsupportedPlatform> {
        if version.major != 10 || version.minor != 0 {
            return Err(UnsupportedPlatform::NotWindows10Or11 {
                major: version.major,
                minor: version.minor,
            });
        }
        if !matches!(version.product_type, ProductType::Workstation) {
            return Err(UnsupportedPlatform::NotClientEdition {
                product_type: version.product_type,
            });
        }
        let build = version.build;
        let profile = if build < builds::WINDOWS_10_2004 {
            return Err(UnsupportedPlatform::BuildTooOld { build });
        } else if build <= builds::WINDOWS_10_22H2 {
            PlatformProfile::Windows10
        } else if build < builds::WINDOWS_11_21H2 {
            return Err(UnsupportedPlatform::PreReleaseBuild { build });
        } else {
            PlatformProfile::Windows11
        };
        Ok(Self { profile, build })
    }

    /// The selected profile.
    #[must_use]
    pub const fn profile(self) -> PlatformProfile {
        self.profile
    }

    /// The build number the profile was selected from.
    #[must_use]
    pub const fn build(self) -> u32 {
        self.build
    }

    /// Name of the feature release, such as `22H2`, when the build is a known release.
    #[must_use]
    pub const fn release(self) -> Option<&'static str> {
        match self.build {
            19041 => Some("2004"),
            19042 => Some("20H2"),
            19043 => Some("21H1"),
            19044 => Some("21H2"),
            19045 => Some("22H2"),
            22000 => Some("21H2"),
            22621 => Some("22H2"),
            22631 => Some("23H2"),
            26100 => Some("24H2"),
            26200 => Some("25H2"),
            _ => None,
        }
    }

    /// Whether `feature` exists on this platform.
    #[must_use]
    pub const fn supports(self, feature: PlatformFeature) -> bool {
        let windows_11 = matches!(self.profile, PlatformProfile::Windows11);
        match feature {
            PlatformFeature::Windows10ExtendedSecurityUpdates => {
                matches!(self.profile, PlatformProfile::Windows10)
            }
            PlatformFeature::SmartAppControl
            | PlatformFeature::Recall
            | PlatformFeature::Sysmon => windows_11,
            PlatformFeature::EnhancedPhishingProtection
            | PlatformFeature::LsaProtectionWithoutUefiLock => {
                windows_11 && self.build >= builds::WINDOWS_11_22H2
            }
        }
    }

    /// Telemetry mode in effect, given whether Sysmon is ready.
    #[must_use]
    pub const fn telemetry_mode(self, sysmon: SysmonReadiness) -> TelemetryMode {
        match (self.profile.telemetry_policy(), sysmon) {
            (TelemetryPolicy::SysmonAfterConsent, SysmonReadiness::Ready) => TelemetryMode::Sysmon,
            (TelemetryPolicy::SysmonAfterConsent, SysmonReadiness::NotReady)
            | (TelemetryPolicy::NativeOnly, _) => TelemetryMode::Native,
        }
    }
}

impl fmt::Display for Platform {
    /// Writes, for example, `Windows 11, version 24H2 (build 26100)`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.release() {
            Some(release) => write!(
                f,
                "{}, version {release} (build {})",
                self.profile, self.build
            ),
            None => write!(f, "{} (build {})", self.profile, self.build),
        }
    }
}

/// Why Warden does not run on the current OS. The message tells the user what to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UnsupportedPlatform {
    /// The version is not 10.0, so the system is neither Windows 10 nor Windows 11.
    NotWindows10Or11 {
        /// Reported major version.
        major: u32,
        /// Reported minor version.
        minor: u32,
    },
    /// A server edition or a domain controller.
    NotClientEdition {
        /// Reported product type.
        product_type: ProductType,
    },
    /// A Windows 10 build older than version 2004.
    BuildTooOld {
        /// Reported build number.
        build: u32,
    },
    /// A build between Windows 10 22H2 and Windows 11, which only pre-release versions use.
    PreReleaseBuild {
        /// Reported build number.
        build: u32,
    },
}

impl fmt::Display for UnsupportedPlatform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotWindows10Or11 { major, minor } => write!(
                f,
                "Warden runs on Windows 10 (version 2004 or later) and Windows 11; this system \
                 reports Windows version {major}.{minor}"
            ),
            Self::NotClientEdition { product_type } => write!(
                f,
                "Warden supports the client editions of Windows 10 and Windows 11, such as Home \
                 and Pro; this system is a {product_type}"
            ),
            Self::BuildTooOld { build } => write!(
                f,
                "Windows build {build} is older than Windows 10 version 2004 (build {}), the \
                 first release that can keep Warden's windows out of screen captures; update \
                 Windows to use Warden",
                builds::WINDOWS_10_2004
            ),
            Self::PreReleaseBuild { build } => write!(
                f,
                "Windows build {build} is a pre-release build that neither the Windows 10 \
                 profile (builds {} to {}) nor the Windows 11 profile (build {} and later) \
                 covers; install a released version of Windows",
                builds::WINDOWS_10_2004,
                builds::WINDOWS_10_22H2,
                builds::WINDOWS_11_21H2
            ),
        }
    }
}

impl std::error::Error for UnsupportedPlatform {}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn client(build: u32) -> OsVersion {
        OsVersion {
            major: 10,
            minor: 0,
            build,
            product_type: ProductType::Workstation,
        }
    }

    fn platform(build: u32) -> Platform {
        Platform::select(client(build)).expect("supported build")
    }

    #[test]
    fn product_types_map_from_raw_values() {
        assert_eq!(ProductType::from_raw(1), ProductType::Workstation);
        assert_eq!(ProductType::from_raw(2), ProductType::DomainController);
        assert_eq!(ProductType::from_raw(3), ProductType::Server);
        assert_eq!(ProductType::from_raw(0), ProductType::Unknown(0));
        assert_eq!(ProductType::from_raw(9), ProductType::Unknown(9));
    }

    #[test]
    fn windows_10_releases_select_the_windows_10_profile() {
        for build in 19041..=19045 {
            assert_eq!(
                platform(build).profile(),
                PlatformProfile::Windows10,
                "build {build}"
            );
        }
    }

    #[test]
    fn windows_11_releases_select_the_windows_11_profile() {
        for build in [22000, 22621, 22631, 26100, 26200, 26300, 30000, u32::MAX] {
            assert_eq!(
                platform(build).profile(),
                PlatformProfile::Windows11,
                "build {build}"
            );
        }
    }

    #[test]
    fn builds_before_2004_are_refused() {
        for build in [0, 10240, 17763, 18363, 19040] {
            assert_eq!(
                Platform::select(client(build)),
                Err(UnsupportedPlatform::BuildTooOld { build })
            );
        }
    }

    #[test]
    fn builds_between_the_profiles_are_refused() {
        for build in [19046, 20348, 21996, 21999] {
            assert_eq!(
                Platform::select(client(build)),
                Err(UnsupportedPlatform::PreReleaseBuild { build })
            );
        }
    }

    #[test]
    fn server_editions_are_refused_whatever_the_build() {
        for product_type in [
            ProductType::Server,
            ProductType::DomainController,
            ProductType::Unknown(0),
        ] {
            for build in [17763, 20348, 26100] {
                let version = OsVersion {
                    product_type,
                    ..client(build)
                };
                assert_eq!(
                    Platform::select(version),
                    Err(UnsupportedPlatform::NotClientEdition { product_type })
                );
            }
        }
    }

    #[test]
    fn other_windows_versions_are_refused() {
        for (major, minor) in [(6, 1), (6, 3), (10, 1), (11, 0)] {
            let version = OsVersion {
                major,
                minor,
                ..client(26100)
            };
            assert_eq!(
                Platform::select(version),
                Err(UnsupportedPlatform::NotWindows10Or11 { major, minor })
            );
        }
    }

    #[test]
    fn feature_table_matches_d22() {
        use PlatformFeature as F;
        let cases: [(u32, &[PlatformFeature]); 6] = [
            (19041, &[F::Windows10ExtendedSecurityUpdates]),
            (19045, &[F::Windows10ExtendedSecurityUpdates]),
            (22000, &[F::SmartAppControl, F::Recall, F::Sysmon]),
            (22620, &[F::SmartAppControl, F::Recall, F::Sysmon]),
            (
                22621,
                &[
                    F::SmartAppControl,
                    F::EnhancedPhishingProtection,
                    F::LsaProtectionWithoutUefiLock,
                    F::Recall,
                    F::Sysmon,
                ],
            ),
            (
                26200,
                &[
                    F::SmartAppControl,
                    F::EnhancedPhishingProtection,
                    F::LsaProtectionWithoutUefiLock,
                    F::Recall,
                    F::Sysmon,
                ],
            ),
        ];
        for (build, expected) in cases {
            let platform = platform(build);
            for feature in PlatformFeature::ALL {
                assert_eq!(
                    platform.supports(feature),
                    expected.contains(&feature),
                    "build {build}, {}",
                    feature.name()
                );
            }
        }
    }

    #[test]
    fn windows_10_always_uses_native_telemetry() {
        let windows_10 = platform(19045);
        assert_eq!(
            windows_10.profile().telemetry_policy(),
            TelemetryPolicy::NativeOnly
        );
        for readiness in [SysmonReadiness::Ready, SysmonReadiness::NotReady] {
            assert_eq!(windows_10.telemetry_mode(readiness), TelemetryMode::Native);
        }
    }

    #[test]
    fn windows_11_uses_sysmon_only_when_ready() {
        let windows_11 = platform(26100);
        assert_eq!(
            windows_11.profile().telemetry_policy(),
            TelemetryPolicy::SysmonAfterConsent
        );
        assert_eq!(
            windows_11.telemetry_mode(SysmonReadiness::Ready),
            TelemetryMode::Sysmon
        );
        assert_eq!(
            windows_11.telemetry_mode(SysmonReadiness::NotReady),
            TelemetryMode::Native
        );
    }

    #[test]
    fn windows_10_support_window_ends_after_2027_10_12() {
        assert_eq!(CivilDate::new(2027, 10, 12), Some(WINDOWS_10_SUPPORT_ENDS));
        let support = PlatformProfile::Windows10.support();
        assert_eq!(support, Support::Until(WINDOWS_10_SUPPORT_ENDS));
        let day = |y, m, d| CivilDate::new(y, m, d).expect("valid date");
        assert!(!support.has_ended(day(2026, 12, 14)));
        assert!(!support.has_ended(day(2027, 10, 12)));
        assert!(support.has_ended(day(2027, 10, 13)));
    }

    #[test]
    fn windows_11_support_is_ongoing() {
        let support = PlatformProfile::Windows11.support();
        assert_eq!(support, Support::Ongoing);
        assert!(!support.has_ended(CivilDate::new(9999, 12, 31).expect("valid date")));
    }

    #[test]
    fn display_names_release_and_build() {
        assert_eq!(
            platform(19045).to_string(),
            "Windows 10, version 22H2 (build 19045)"
        );
        assert_eq!(
            platform(26100).to_string(),
            "Windows 11, version 24H2 (build 26100)"
        );
        assert_eq!(platform(26300).to_string(), "Windows 11 (build 26300)");
    }

    #[test]
    fn refusals_explain_the_reason() {
        let too_old = UnsupportedPlatform::BuildTooOld { build: 18363 }.to_string();
        assert!(too_old.contains("18363") && too_old.contains("19041"));
        let server = UnsupportedPlatform::NotClientEdition {
            product_type: ProductType::Server,
        }
        .to_string();
        assert!(server.ends_with("this system is a server edition"));
        let pre_release = UnsupportedPlatform::PreReleaseBuild { build: 21996 }.to_string();
        assert!(pre_release.contains("21996") && pre_release.contains("22000"));
        let other = UnsupportedPlatform::NotWindows10Or11 { major: 6, minor: 3 }.to_string();
        assert!(other.ends_with("version 6.3"));
    }

    proptest! {
        #[test]
        fn selection_respects_the_profile_ranges(
            major in prop_oneof![Just(10u32), any::<u32>()],
            minor in prop_oneof![Just(0u32), any::<u32>()],
            build in any::<u32>(),
            raw_product_type in prop_oneof![Just(1u8), any::<u8>()],
        ) {
            let version = OsVersion {
                major,
                minor,
                build,
                product_type: ProductType::from_raw(raw_product_type),
            };
            if let Ok(platform) = Platform::select(version) {
                prop_assert_eq!((major, minor, raw_product_type), (10, 0, 1));
                prop_assert_eq!(platform.build(), build);
                match platform.profile() {
                    PlatformProfile::Windows10 => {
                        prop_assert!((19041..=19045).contains(&build));
                    }
                    PlatformProfile::Windows11 => prop_assert!(build >= 22000),
                }
            }
        }

        #[test]
        fn a_newer_build_never_moves_back_to_windows_10(build in 19041u32..u32::MAX) {
            let current = Platform::select(client(build)).map(Platform::profile);
            let next = Platform::select(client(build + 1)).map(Platform::profile);
            if current == Ok(PlatformProfile::Windows11) {
                prop_assert_eq!(next, Ok(PlatformProfile::Windows11));
            }
        }
    }
}
