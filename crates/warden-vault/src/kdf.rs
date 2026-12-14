//! Argon2id key derivation for password keyslots and its calibration (`THREAT_MODEL.md` §9.5).

use std::time::{Duration, Instant};

use argon2::{Algorithm, Argon2, Block, Params, Version};
use secrecy::ExposeSecretMut;
use zeroize::Zeroizing;

use crate::VaultError;
use crate::crypto::Key;
use crate::format::KEY_LEN;

/// Argon2id cost parameters of a password keyslot, always within the bounds of §9.3.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KdfParams {
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
}

impl KdfParams {
    /// Smallest memory cost: 64 MiB.
    pub const MIN_M_COST_KIB: u32 = 65_536;
    /// Largest memory cost: 2 GiB.
    pub const MAX_M_COST_KIB: u32 = 2_097_152;
    /// Smallest number of passes.
    pub const MIN_T_COST: u32 = 3;
    /// Largest number of passes.
    pub const MAX_T_COST: u32 = 64;
    /// Smallest number of lanes.
    pub const MIN_P_COST: u32 = 1;
    /// Largest number of lanes.
    pub const MAX_P_COST: u32 = 16;
    /// Lanes used by new vaults. They run one after another on machines with fewer cores, so
    /// the cost is the same everywhere.
    pub const DEFAULT_P_COST: u32 = 4;
    /// The floor: the second recommended option of RFC 9106 (64 MiB, `t = 3`, `p = 4`).
    pub const FLOOR: Self = Self {
        m_cost_kib: Self::MIN_M_COST_KIB,
        t_cost: Self::MIN_T_COST,
        p_cost: Self::DEFAULT_P_COST,
    };

    /// Returns the parameters if they are within the bounds of §9.3.
    ///
    /// # Errors
    ///
    /// [`VaultError::Malformed`] naming the parameter that is out of bounds.
    pub const fn new(m_cost_kib: u32, t_cost: u32, p_cost: u32) -> Result<Self, VaultError> {
        if m_cost_kib < Self::MIN_M_COST_KIB || m_cost_kib > Self::MAX_M_COST_KIB {
            return Err(VaultError::Malformed {
                field: "m_cost_kib",
            });
        }
        if t_cost < Self::MIN_T_COST || t_cost > Self::MAX_T_COST {
            return Err(VaultError::Malformed { field: "t_cost" });
        }
        if p_cost < Self::MIN_P_COST || p_cost > Self::MAX_P_COST {
            return Err(VaultError::Malformed { field: "p_cost" });
        }
        Ok(Self {
            m_cost_kib,
            t_cost,
            p_cost,
        })
    }

    /// Memory cost in KiB.
    #[must_use]
    pub const fn m_cost_kib(self) -> u32 {
        self.m_cost_kib
    }

    /// Number of passes.
    #[must_use]
    pub const fn t_cost(self) -> u32 {
        self.t_cost
    }

    /// Number of lanes.
    #[must_use]
    pub const fn p_cost(self) -> u32 {
        self.p_cost
    }
}

/// Derives a key-encryption key from `password` with Argon2id, version 0x13.
///
/// The Argon2 working memory is allocated here, fallibly, and wiped before it is freed: the
/// `argon2` crate frees the memory it allocates itself without wiping it.
pub(crate) fn derive_kek(
    password: &[u8],
    salt: &[u8; 32],
    params: KdfParams,
) -> Result<Key, VaultError> {
    let argon2_params = Params::new(
        params.m_cost_kib,
        params.t_cost,
        params.p_cost,
        Some(KEY_LEN),
    )
    .map_err(|_| VaultError::KeyDerivation)?;
    let block_count = argon2_params.block_count();
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon2_params);
    let mut blocks = Zeroizing::new(Vec::<Block>::new());
    blocks
        .try_reserve_exact(block_count)
        .map_err(|_| VaultError::OutOfMemory)?;
    // Within the reserved capacity, so the vector is never reallocated.
    blocks.resize(block_count, Block::default());
    let mut kek = Key::zeroed();
    argon2
        .hash_password_into_with_memory(
            password,
            salt,
            kek.secret_mut().expose_secret_mut(),
            blocks.as_mut_slice(),
        )
        .map_err(|_| VaultError::KeyDerivation)?;
    Ok(kek)
}

/// Time one derivation must take at least on the owner's PC (§9.1).
pub const CALIBRATION_TARGET: Duration = Duration::from_millis(500);

/// Memory cost for a PC with `physical_ram_bytes` of RAM: the largest of 256, 128 or 64 MiB
/// that is at most an eighth of it, and never less than the 64 MiB floor.
#[must_use]
pub fn memory_cost_for_ram(physical_ram_bytes: u64) -> u32 {
    let eighth = physical_ram_bytes / 8;
    [256_u32, 128, 64]
        .into_iter()
        .find(|mib| u64::from(*mib) * 1024 * 1024 <= eighth)
        .map_or(KdfParams::MIN_M_COST_KIB, |mib| mib * 1024)
}

/// Calibrates Argon2id for this PC (§9.5): `p = 4`, the memory from
/// [`memory_cost_for_ram`], and the smallest `t` from 3 up whose derivation takes at least
/// [`CALIBRATION_TARGET`] according to `time_derivation`.
///
/// Derivation time grows linearly with `t`, so after each measurement the next `t` is
/// estimated from it and then measured again; `t` grows on every round and stops at
/// [`KdfParams::MAX_T_COST`].
///
/// # Errors
///
/// Any error returned by `time_derivation`.
pub fn calibrate(
    physical_ram_bytes: u64,
    mut time_derivation: impl FnMut(KdfParams) -> Result<Duration, VaultError>,
) -> Result<KdfParams, VaultError> {
    let m_cost_kib = memory_cost_for_ram(physical_ram_bytes);
    let mut params = KdfParams::new(m_cost_kib, KdfParams::MIN_T_COST, KdfParams::DEFAULT_P_COST)?;
    loop {
        let elapsed = time_derivation(params)?;
        if elapsed >= CALIBRATION_TARGET || params.t_cost >= KdfParams::MAX_T_COST {
            return Ok(params);
        }
        let next_t = estimate_t_cost(params.t_cost, elapsed)
            .max(params.t_cost.saturating_add(1))
            .min(KdfParams::MAX_T_COST);
        params = KdfParams::new(m_cost_kib, next_t, KdfParams::DEFAULT_P_COST)?;
    }
}

/// Calibrates with real derivations timed by the monotonic clock.
///
/// # Errors
///
/// [`VaultError::OutOfMemory`] if the Argon2 memory cannot be allocated.
pub fn calibrate_with_clock(physical_ram_bytes: u64) -> Result<KdfParams, VaultError> {
    calibrate(physical_ram_bytes, |params| {
        // The output is discarded; only the time matters, so a fixed input is enough.
        let started = Instant::now();
        derive_kek(b"warden-calibration", &[0; 32], params)?;
        Ok(started.elapsed())
    })
}

/// `ceil(t * target / elapsed)`, saturating.
fn estimate_t_cost(t_cost: u32, elapsed: Duration) -> u32 {
    let elapsed_nanos = elapsed.as_nanos().max(1);
    let estimate = (u128::from(t_cost) * CALIBRATION_TARGET.as_nanos()).div_ceil(elapsed_nanos);
    u32::try_from(estimate).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret;

    const GIB: u64 = 1024 * 1024 * 1024;

    #[test]
    fn bounds_are_enforced() {
        assert!(KdfParams::new(65_536, 3, 1).is_ok());
        assert!(KdfParams::new(2_097_152, 64, 16).is_ok());
        assert_eq!(
            KdfParams::new(65_535, 3, 4),
            Err(VaultError::Malformed {
                field: "m_cost_kib"
            })
        );
        assert_eq!(
            KdfParams::new(2_097_153, 3, 4),
            Err(VaultError::Malformed {
                field: "m_cost_kib"
            })
        );
        assert_eq!(
            KdfParams::new(65_536, 2, 4),
            Err(VaultError::Malformed { field: "t_cost" })
        );
        assert_eq!(
            KdfParams::new(65_536, 65, 4),
            Err(VaultError::Malformed { field: "t_cost" })
        );
        assert_eq!(
            KdfParams::new(65_536, 3, 0),
            Err(VaultError::Malformed { field: "p_cost" })
        );
        assert_eq!(
            KdfParams::new(65_536, 3, 17),
            Err(VaultError::Malformed { field: "p_cost" })
        );
    }

    #[test]
    fn memory_follows_an_eighth_of_ram() {
        assert_eq!(memory_cost_for_ram(16 * GIB), 256 * 1024);
        assert_eq!(memory_cost_for_ram(2 * GIB), 256 * 1024);
        assert_eq!(memory_cost_for_ram(2 * GIB - 1), 128 * 1024);
        assert_eq!(memory_cost_for_ram(GIB), 128 * 1024);
        assert_eq!(memory_cost_for_ram(GIB / 2), 64 * 1024);
        // Below 512 MiB of RAM the floor still applies.
        assert_eq!(memory_cost_for_ram(256 * 1024 * 1024), 64 * 1024);
        assert_eq!(memory_cost_for_ram(0), 64 * 1024);
    }

    /// UT-VLT-calibration with a mock clock: each pass costs 100 ms.
    #[test]
    fn calibration_reaches_the_target_with_a_mock_clock() {
        let mut measured = Vec::new();
        let params = calibrate(8 * GIB, |params| {
            measured.push(params.t_cost());
            Ok(Duration::from_millis(100) * params.t_cost())
        })
        .expect("calibration succeeds");
        assert_eq!(params, KdfParams::new(256 * 1024, 5, 4).expect("valid"));
        assert_eq!(measured, [3, 5]);
    }

    #[test]
    fn calibration_keeps_t_3_on_a_slow_pc() {
        let params = calibrate(GIB, |_| Ok(Duration::from_secs(2))).expect("calibration succeeds");
        assert_eq!(params, KdfParams::new(128 * 1024, 3, 4).expect("valid"));
    }

    #[test]
    fn calibration_grows_t_even_when_the_estimate_is_too_low() {
        // A clock whose measurements barely grow forces one step at a time.
        let mut measured = Vec::new();
        let params = calibrate(8 * GIB, |params| {
            measured.push(params.t_cost());
            Ok(Duration::from_millis(if params.t_cost() >= 6 {
                500
            } else {
                499
            }))
        })
        .expect("calibration succeeds");
        assert_eq!(params.t_cost(), 6);
        assert_eq!(measured, [3, 4, 5, 6]);
    }

    #[test]
    fn calibration_stops_at_the_maximum_t() {
        let params =
            calibrate(8 * GIB, |_| Ok(Duration::from_nanos(1))).expect("calibration succeeds");
        assert_eq!(params.t_cost(), KdfParams::MAX_T_COST);
    }

    #[test]
    fn calibration_passes_errors_through() {
        assert_eq!(
            calibrate(8 * GIB, |_| Err(VaultError::OutOfMemory)),
            Err(VaultError::OutOfMemory)
        );
    }

    #[test]
    fn derivation_is_deterministic_and_salted() {
        let salt = [7; 32];
        let first = derive_kek(b"correct horse", &salt, KdfParams::FLOOR).expect("derives");
        let again = derive_kek(b"correct horse", &salt, KdfParams::FLOOR).expect("derives");
        let other_salt = derive_kek(b"correct horse", &[8; 32], KdfParams::FLOOR).expect("derives");
        let other_password =
            derive_kek(b"correct horsf", &salt, KdfParams::FLOOR).expect("derives");
        let first = first.secret().expose_secret();
        assert_eq!(first, again.secret().expose_secret());
        assert_ne!(first, other_salt.secret().expose_secret());
        assert_ne!(first, other_password.secret().expose_secret());
    }
}
