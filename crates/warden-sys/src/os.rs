//! Facts about the running operating system.

use warden_core::platform::OsVersion;

use crate::SysError;

/// Reads the version of the running OS.
///
/// Uses `RtlGetVersion`, which, unlike `GetVersionEx`, is not subject to the application
/// compatibility shims and manifest-based version lies, so the build number is the real one.
/// The result feeds `warden_core::platform::Platform::select` (`THREAT_MODEL.md` D22).
///
/// # Errors
///
/// [`SysError::NotWindows`] on other operating systems, and [`SysError::NtStatus`] if the
/// call fails, which Windows documents as not happening.
pub fn os_version() -> Result<OsVersion, SysError> {
    imp::os_version()
}

#[cfg(windows)]
mod imp {
    use warden_core::platform::{OsVersion, ProductType};
    use windows::Wdk::System::SystemServices::RtlGetVersion;
    use windows::Win32::System::SystemInformation::{OSVERSIONINFOEXW, OSVERSIONINFOW};

    use crate::SysError;

    /// Size of `OSVERSIONINFOEXW` as the `u32` the API expects. The documented layout is five
    /// `u32`, 128 `u16`, three `u16` and two `u8`: 284 bytes. The assertion checks the binding
    /// against it at compile time, so no run-time conversion is needed.
    const OSVERSIONINFOEXW_SIZE: u32 = {
        assert!(size_of::<OSVERSIONINFOEXW>() == 284);
        284
    };

    pub(super) fn os_version() -> Result<OsVersion, SysError> {
        let mut info = OSVERSIONINFOEXW {
            dwOSVersionInfoSize: OSVERSIONINFOEXW_SIZE,
            ..Default::default()
        };
        // SAFETY: `info` is a live, writable OSVERSIONINFOEXW for the whole call. Its size
        // field announces the extended structure, which RtlGetVersion documents as an accepted
        // input; OSVERSIONINFOW is the documented common prefix of that structure, so the cast
        // pointer is valid for the writes the call makes. RtlGetVersion keeps no reference to
        // the buffer after it returns.
        let status =
            unsafe { RtlGetVersion(core::ptr::from_mut(&mut info).cast::<OSVERSIONINFOW>()) };
        if status.is_err() {
            return Err(SysError::NtStatus {
                call: "RtlGetVersion",
                status: status.0,
            });
        }
        Ok(OsVersion {
            major: info.dwMajorVersion,
            minor: info.dwMinorVersion,
            build: info.dwBuildNumber,
            product_type: ProductType::from_raw(info.wProductType),
        })
    }
}

#[cfg(not(windows))]
mod imp {
    use warden_core::platform::OsVersion;

    use crate::SysError;

    pub(super) const fn os_version() -> Result<OsVersion, SysError> {
        Err(SysError::NotWindows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// On Windows this runs against the real system: the CI runners (Windows Server) and the
    /// developer's PC. Windows 10, Windows 11 and their server siblings all report 10.0.
    #[cfg(windows)]
    #[test]
    fn reads_the_running_windows_version() {
        let version = os_version().expect("RtlGetVersion succeeds");
        assert_eq!((version.major, version.minor), (10, 0));
        assert!(version.build >= 10240, "build {}", version.build);
    }

    #[cfg(not(windows))]
    #[test]
    fn reports_not_windows_elsewhere() {
        assert_eq!(os_version(), Err(SysError::NotWindows));
    }
}
