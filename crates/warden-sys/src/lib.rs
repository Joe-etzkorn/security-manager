//! The only FFI layer of Warden (CLAUDE.md §5.1).
//!
//! Every call into Win32 goes through this crate and the `windows` crate. Every `unsafe`
//! block carries a `// SAFETY:` comment that states the invariants it relies on. The other
//! crates forbid `unsafe` code and use the safe functions exported here.
//!
//! On hosts other than Windows the crate still builds, so the platform-independent crates
//! can be developed and tested there, but every function reports
//! [`SysError::NotWindows`] instead of pretending to work.

pub mod os;
pub mod process;

use core::fmt;

/// Error from a system call. It carries status codes only, never data read from the system.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SysError {
    /// The function needs Windows and this build targets another operating system.
    NotWindows,
    /// An NT native call failed with this `NTSTATUS`.
    NtStatus {
        /// Name of the failed call.
        call: &'static str,
        /// The status code.
        status: i32,
    },
    /// A Win32 call failed with this `HRESULT`.
    Win32 {
        /// Name of the failed call.
        call: &'static str,
        /// The error code as an `HRESULT`.
        hresult: i32,
    },
}

impl fmt::Display for SysError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotWindows => f.write_str("this function is only available on Windows"),
            // Status codes are conventionally shown as unsigned hexadecimal; `{:08X}` on an
            // i32 prints its two's-complement bit pattern.
            Self::NtStatus { call, status } => {
                write!(f, "{call} failed with NTSTATUS 0x{status:08X}")
            }
            Self::Win32 { call, hresult } => {
                write!(f, "{call} failed with HRESULT 0x{hresult:08X}")
            }
        }
    }
}

impl std::error::Error for SysError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_show_status_codes_in_hexadecimal() {
        let nt = SysError::NtStatus {
            call: "RtlGetVersion",
            status: i32::from_ne_bytes(0xC000_0001_u32.to_ne_bytes()),
        };
        assert_eq!(
            nt.to_string(),
            "RtlGetVersion failed with NTSTATUS 0xC0000001"
        );
        let win32 = SysError::Win32 {
            call: "SetDefaultDllDirectories",
            hresult: i32::from_ne_bytes(0x8007_0057_u32.to_ne_bytes()),
        };
        assert_eq!(
            win32.to_string(),
            "SetDefaultDllDirectories failed with HRESULT 0x80070057"
        );
    }
}
