//! Process-wide hardening applied at the start of every Warden process (CLAUDE.md §7).

use crate::SysError;

/// Restricts the DLL search path of this process to `System32`.
///
/// Calls `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`, so every later
/// `LoadLibrary` call that does not pass an absolute path, including those made by system
/// components on Warden's behalf, loads only from `System32`. A DLL planted next to
/// `warden.exe` or in the current directory is never picked up by name (T23, DLL hijacking).
/// The static imports resolved by the loader before `main` runs are not affected; installing
/// only under Program Files covers them (`THREAT_MODEL.md` §4.7).
///
/// # Errors
///
/// [`SysError::NotWindows`] on other operating systems, and [`SysError::Win32`] if Windows
/// rejects the call.
pub fn restrict_dll_search_to_system32() -> Result<(), SysError> {
    imp::restrict_dll_search_to_system32()
}

#[cfg(windows)]
mod imp {
    use windows::Win32::System::LibraryLoader::{
        LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories,
    };

    use crate::SysError;

    pub(super) fn restrict_dll_search_to_system32() -> Result<(), SysError> {
        // SAFETY: SetDefaultDllDirectories takes a flags value only, no pointers, and
        // LOAD_LIBRARY_SEARCH_SYSTEM32 is one of its documented flags. It changes a
        // process-wide loader setting, which is the intent here.
        unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) }.map_err(|error| {
            SysError::Win32 {
                call: "SetDefaultDllDirectories",
                hresult: error.code().0,
            }
        })
    }
}

#[cfg(not(windows))]
mod imp {
    use crate::SysError;

    pub(super) const fn restrict_dll_search_to_system32() -> Result<(), SysError> {
        Err(SysError::NotWindows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn restricting_the_dll_search_path_succeeds() {
        assert_eq!(restrict_dll_search_to_system32(), Ok(()));
    }

    #[cfg(not(windows))]
    #[test]
    fn reports_not_windows_elsewhere() {
        assert_eq!(restrict_dll_search_to_system32(), Err(SysError::NotWindows));
    }
}
