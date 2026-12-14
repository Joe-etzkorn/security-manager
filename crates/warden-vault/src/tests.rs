//! Vault tests named after `THREAT_MODEL.md` §9.7: UT-VLT-roundtrip, UT-VLT-wrongpw,
//! UT-VLT-tamper, UT-VLT-rollback, UT-VLT-limits, UT-VLT-unknowntags and PT-VLT-format
//! (UT-VLT-calibration lives in `kdf.rs`). Every secret here is a fake, generated value.

use proptest::prelude::*;
use secrecy::ExposeSecret;

use crate::crypto::{self, Key};
use crate::format::{
    FIXED_HEADER_LEN, HelloMethod, HelloSlot, Keyslot, MAX_KEYSLOTS, PASSWORD_SLOT_LEN,
};
use crate::kdf::derive_kek;
use crate::payload::{MAX_FOUND_PATHS, MAX_NAME_LEN, MAX_RECORDS, MAX_SECRET_LEN};
use crate::{
    AddressBookItem, Entry, EntryKind, Freshness, KdfParams, Payload, RotationReport, Settings,
    UnlockedVault, VaultError, WithdrawalRights,
};

const PASSWORD: &[u8] = b"fake master password for tests";
const CREATED_AT: u64 = 1_765_000_000;

/// A fake token-shaped secret, generated at test time (CLAUDE.md §3).
fn fake_secret(label: &str) -> Vec<u8> {
    format!("test_{label}_{}", "x".repeat(24)).into_bytes()
}

fn sample_vault() -> UnlockedVault {
    let mut vault =
        UnlockedVault::create(PASSWORD, KdfParams::FLOOR, CREATED_AT).expect("vault created");
    let mut entry = Entry::new("CI deploy token", EntryKind::Token, &fake_secret("deploy"))
        .expect("entry created");
    entry.service = Some("example forge".to_owned());
    entry.scope = Some("repo:read".to_owned());
    entry.expires_at = Some(CREATED_AT + 86_400);
    entry.ip_restricted = Some(false);
    entry.rotation_url = Some("https://forge.example/settings/tokens".to_owned());
    entry.last_rotated = Some(CREATED_AT - 10);
    entry.present_on_pc = Some(true);
    entry.found_paths = vec!["C:\\Users\\test\\project\\.env".to_owned()];
    entry.created_at = Some(CREATED_AT);
    entry.updated_at = Some(CREATED_AT + 1);
    entry.withdrawal_rights = Some(WithdrawalRights::None);
    vault.payload.entries.push(entry);
    vault
        .payload
        .entries
        .push(Entry::new("Note", EntryKind::Note, b"fake note").expect("entry created"));
    vault.payload.address_book.push(AddressBookItem::new(
        "ethereum".to_owned(),
        "0x0000000000000000000000000000000000000000".to_owned(),
        "burn address".to_owned(),
    ));
    vault.payload.settings = Some(settings_with_idle_lock(10));
    vault
}

fn settings_with_idle_lock(minutes: u8) -> Settings {
    let mut settings = Settings::default();
    settings.idle_lock_minutes = Some(minutes);
    settings
}

/// The sealed sample vault and the key-encryption key of its password keyslot.
fn sealed_sample() -> (Vec<u8>, Key) {
    let file = sample_vault().seal().expect("sealed");
    let (header, _) = crate::format::Header::decode(&file).expect("decodes");
    let Some(Keyslot::Password(slot)) = header.keyslots.first() else {
        panic!("first keyslot is a password keyslot");
    };
    let kek = derive_kek(PASSWORD, &slot.salt, slot.kdf).expect("derives");
    (file, kek)
}

/// UT-VLT-roundtrip.
#[test]
fn round_trip_preserves_every_field() {
    let mut original = sample_vault();
    let file = original.seal().expect("sealed");
    let opened = UnlockedVault::open(&file, PASSWORD).expect("opens");

    assert_eq!(opened.vault_id(), original.vault_id());
    assert_eq!(opened.generation(), 1);
    assert_eq!(opened.created_at(), CREATED_AT);
    assert!(!opened.is_backup());
    assert_eq!(opened.payload.entries.len(), 2);
    let (before, after) = (&original.payload.entries[0], &opened.payload.entries[0]);
    assert_eq!(after.id(), before.id());
    assert_eq!(after.name, before.name);
    assert_eq!(after.kind, before.kind);
    assert_eq!(
        after.secret().expose_secret(),
        before.secret().expose_secret()
    );
    assert_eq!(after.service, before.service);
    assert_eq!(after.scope, before.scope);
    assert_eq!(after.expires_at, before.expires_at);
    assert_eq!(after.ip_restricted, before.ip_restricted);
    assert_eq!(after.rotation_url, before.rotation_url);
    assert_eq!(after.last_rotated, before.last_rotated);
    assert_eq!(after.present_on_pc, before.present_on_pc);
    assert_eq!(after.found_paths, before.found_paths);
    assert_eq!(after.created_at, before.created_at);
    assert_eq!(after.updated_at, before.updated_at);
    assert_eq!(after.withdrawal_rights, before.withdrawal_rights);
    assert_eq!(
        opened.payload.address_book[0].address,
        "0x0000000000000000000000000000000000000000"
    );
    assert_eq!(
        opened
            .payload
            .settings
            .as_ref()
            .and_then(|s| s.idle_lock_minutes),
        Some(10)
    );
}

#[test]
fn file_layout_matches_the_specification() {
    let (file, _) = sealed_sample();
    assert_eq!(&file[..8], b"WRDNVLT\0");
    assert_eq!(u16::from_le_bytes([file[8], file[9]]), 1);
    let header_len = u32::from_le_bytes(file[12..16].try_into().expect("4 bytes"));
    assert_eq!(
        usize::try_from(header_len).expect("fits"),
        FIXED_HEADER_LEN + PASSWORD_SLOT_LEN
    );
    let payload_len = u64::from_le_bytes(file[76..84].try_into().expect("8 bytes"));
    assert_eq!(
        u64::try_from(file.len()).expect("fits"),
        u64::from(header_len) + payload_len
    );
    // The padded plaintext is a multiple of 4096 bytes; the ciphertext adds the 16-byte tag.
    assert_eq!((payload_len - 16) % 4096, 0);
    // The secrets never appear in the file.
    let needle = fake_secret("deploy");
    assert!(
        !file
            .windows(needle.len())
            .any(|window| window == needle.as_slice())
    );
}

/// UT-VLT-wrongpw.
#[test]
fn wrong_password_is_rejected() {
    let (file, _) = sealed_sample();
    assert_eq!(
        UnlockedVault::open(&file, b"not the password").map(|_| ()),
        Err(VaultError::WrongPasswordOrDamagedSlot)
    );
}

/// UT-VLT-tamper: every single-byte change is rejected. Header bytes take every other value;
/// payload bytes take three different flips. The checks use the right key-encryption key,
/// which is stricter than the real unlock: a changed salt or cost would also change the key.
#[test]
fn every_single_byte_change_is_rejected() {
    let (file, kek) = sealed_sample();
    assert!(UnlockedVault::open_with_kek(&file, &kek).is_ok());
    let header_len = FIXED_HEADER_LEN + PASSWORD_SLOT_LEN;
    for index in 0..file.len() {
        let changes: Vec<u8> = if index < header_len {
            (1..=255).collect()
        } else {
            vec![0x01, 0x80, 0xFF]
        };
        for change in changes {
            let mut modified = file.clone();
            modified[index] ^= change;
            assert!(
                UnlockedVault::open_with_kek(&modified, &kek).is_err(),
                "change {change:#04x} at byte {index} was accepted"
            );
        }
    }
}

#[test]
fn payload_changes_are_reported_as_tampering() {
    let (mut file, kek) = sealed_sample();
    let last = file.len() - 1;
    file[last] ^= 0x01;
    assert_eq!(
        UnlockedVault::open_with_kek(&file, &kek).map(|_| ()),
        Err(VaultError::Tampered)
    );
}

#[test]
fn truncated_and_extended_files_are_rejected() {
    let (file, kek) = sealed_sample();
    for len in [
        0,
        7,
        83,
        FIXED_HEADER_LEN + PASSWORD_SLOT_LEN,
        file.len() - 1,
    ] {
        assert!(
            UnlockedVault::open_with_kek(&file[..len], &kek).is_err(),
            "length {len}"
        );
    }
    let mut extended = file.clone();
    extended.push(0);
    assert_eq!(
        UnlockedVault::open_with_kek(&extended, &kek).map(|_| ()),
        Err(VaultError::Malformed {
            field: "file length"
        })
    );
}

#[test]
fn other_files_are_not_vaults() {
    assert_eq!(
        UnlockedVault::open(b"PK\x03\x04 not a vault", PASSWORD).map(|_| ()),
        Err(VaultError::NotAVault)
    );
    let (mut file, _) = sealed_sample();
    file[8] = 2;
    assert_eq!(
        UnlockedVault::open(&file, PASSWORD).map(|_| ()),
        Err(VaultError::UnsupportedVersion { version: 2 })
    );
}

/// The cost parameters are checked before Argon2id runs: a slot asking for 4 GiB is refused
/// without allocating it.
#[test]
fn out_of_bounds_kdf_parameters_are_refused_before_derivation() {
    let (mut file, _) = sealed_sample();
    let m_cost_offset = FIXED_HEADER_LEN + 4;
    file[m_cost_offset..m_cost_offset + 4].copy_from_slice(&4_194_304_u32.to_le_bytes());
    assert_eq!(
        UnlockedVault::open(&file, PASSWORD).map(|_| ()),
        Err(VaultError::Malformed {
            field: "m_cost_kib"
        })
    );
}

/// UT-VLT-rollback.
#[test]
fn generation_grows_with_each_write_and_detects_rollback() {
    let mut vault = sample_vault();
    let first = vault.seal().expect("sealed");
    let second = vault.seal().expect("sealed");
    assert_eq!(vault.generation(), 2);
    let old = UnlockedVault::open(&first, PASSWORD).expect("opens");
    let new = UnlockedVault::open(&second, PASSWORD).expect("opens");
    assert_eq!(old.generation(), 1);
    assert_eq!(new.generation(), 2);
    assert_eq!(old.freshness(Some(2)), Freshness::Older { last_seen: 2 });
    assert_eq!(new.freshness(Some(2)), Freshness::Current);
    assert_eq!(new.freshness(Some(1)), Freshness::Current);
    assert_eq!(old.freshness(None), Freshness::Current);
    // Each write uses a fresh payload nonce.
    assert_ne!(first[52..76], second[52..76]);
}

#[test]
fn change_password_rewraps_the_master_key() {
    let mut vault = sample_vault();
    vault.seal().expect("sealed");
    vault
        .change_password(b"new fake password", KdfParams::FLOOR)
        .expect("changed");
    let file = vault.seal().expect("sealed");
    assert!(UnlockedVault::open(&file, b"new fake password").is_ok());
    assert_eq!(
        UnlockedVault::open(&file, PASSWORD).map(|_| ()),
        Err(VaultError::WrongPasswordOrDamagedSlot)
    );
}

fn fake_hello_slot() -> Keyslot {
    Keyslot::Hello(HelloSlot {
        method: HelloMethod::Signature,
        tpm_backed: true,
        credential_id: [3; 16],
        hkdf_salt: [4; 32],
        wrap_nonce: [5; 24],
        wrapped_vmk: [6; 48],
        method_blob: vec![7; 32],
    })
}

#[test]
fn hello_keyslots_round_trip_and_are_skipped_by_password_unlock() {
    let mut vault = sample_vault();
    vault.header.keyslots.push(fake_hello_slot());
    let file = vault.seal().expect("sealed");
    let (header, header_len) = crate::format::Header::decode(&file).expect("decodes");
    assert_eq!(header.keyslots.len(), 2);
    assert_eq!(header.keyslots[1], fake_hello_slot());
    assert_eq!(header_len, FIXED_HEADER_LEN + PASSWORD_SLOT_LEN + 128 + 32);
    assert!(UnlockedVault::open(&file, PASSWORD).is_ok());
}

#[test]
fn password_keyslots_must_precede_hello_keyslots() {
    let mut vault = sample_vault();
    vault.header.keyslots.insert(0, fake_hello_slot());
    assert_eq!(
        vault.seal().map(|_| ()),
        Err(VaultError::Malformed {
            field: "keyslot order"
        })
    );
}

#[test]
fn backups_drop_hello_keyslots_and_can_add_a_backup_password() {
    let mut vault = sample_vault();
    vault.header.keyslots.push(fake_hello_slot());
    vault.seal().expect("sealed");

    let plain_backup = vault.seal_backup(None).expect("backup");
    let opened = UnlockedVault::open(&plain_backup, PASSWORD).expect("opens");
    assert!(opened.is_backup());
    assert_eq!(opened.generation(), vault.generation());
    assert_eq!(opened.header.keyslots.len(), 1);

    let with_password = vault
        .seal_backup(Some((b"fake backup password", KdfParams::FLOOR)))
        .expect("backup");
    assert!(UnlockedVault::open(&with_password, PASSWORD).is_ok());
    assert!(UnlockedVault::open(&with_password, b"fake backup password").is_ok());
    assert!(!vault.is_backup());
}

/// UT-VLT-limits.
#[test]
fn limits_are_enforced() {
    assert_eq!(
        Entry::new(&"n".repeat(MAX_NAME_LEN + 1), EntryKind::Other, b"s").map(|_| ()),
        Err(VaultError::LimitExceeded { what: "entry name" })
    );
    assert_eq!(
        Entry::new("big", EntryKind::Other, &vec![0; MAX_SECRET_LEN + 1]).map(|_| ()),
        Err(VaultError::LimitExceeded {
            what: "entry secret"
        })
    );
    let mut vault = sample_vault();
    vault.payload.entries[0].found_paths = vec!["p".to_owned(); MAX_FOUND_PATHS + 1];
    assert_eq!(
        vault.seal().map(|_| ()),
        Err(VaultError::LimitExceeded {
            what: "found_path count"
        })
    );
    vault.payload.entries[0].found_paths.clear();
    vault.payload.entries[0].rotation_url = Some("http://forge.example/rotate".to_owned());
    assert_eq!(
        vault.seal().map(|_| ()),
        Err(VaultError::MalformedPayload {
            reason: "rotation_url must use https"
        })
    );
    vault.payload.entries[0].rotation_url = None;
    vault.payload.settings = Some(settings_with_idle_lock(61));
    assert_eq!(
        vault.seal().map(|_| ()),
        Err(VaultError::MalformedPayload {
            reason: "idle_lock_minutes"
        })
    );
    vault.payload.settings = None;
    for _ in 0..MAX_KEYSLOTS {
        vault.header.keyslots.push(fake_hello_slot());
    }
    assert!(vault.seal().is_err());
}

#[test]
fn too_many_records_are_rejected() {
    let mut payload = Payload::default();
    for index in 0..=MAX_RECORDS {
        payload.address_book.push(AddressBookItem::new(
            "chain".to_owned(),
            index.to_string(),
            String::new(),
        ));
    }
    assert_eq!(
        payload.encode().map(|_| ()),
        Err(VaultError::LimitExceeded {
            what: "record count"
        })
    );
}

/// Builds a TLV field: `tag (u16) || len (u32) || value`.
fn tlv(tag: u16, value: &[u8]) -> Vec<u8> {
    let mut out = tag.to_le_bytes().to_vec();
    out.extend_from_slice(&u32::try_from(value.len()).expect("small").to_le_bytes());
    out.extend_from_slice(value);
    out
}

fn padded_payload(records: &[Vec<u8>]) -> Vec<u8> {
    let mut plaintext = b"WPL1".to_vec();
    plaintext.extend_from_slice(&u32::try_from(records.len()).expect("small").to_le_bytes());
    for record in records {
        plaintext.extend_from_slice(record);
    }
    plaintext.resize(plaintext.len().div_ceil(4096) * 4096, 0);
    plaintext
}

fn minimal_entry_fields(id: u8) -> Vec<u8> {
    [
        tlv(0x01, &[id; 16]),
        tlv(0x02, b"name"),
        tlv(0x03, &[8]),
        tlv(0x04, b"fake secret"),
    ]
    .concat()
}

/// UT-VLT-unknowntags.
#[test]
fn unknown_tags_survive_a_rewrite_byte_for_byte() {
    let unknown_entry_field = tlv(0x7F01, b"future entry field");
    let unknown_address_field = tlv(0x7F02, b"future address field");
    let unknown_settings_field = tlv(0x7F03, b"future setting");
    let unknown_record = tlv(0x7FFF, b"future record");
    let records = vec![
        tlv(
            0x0001,
            &[minimal_entry_fields(1), unknown_entry_field.clone()].concat(),
        ),
        tlv(
            0x0002,
            &[
                tlv(0x01, b"bitcoin"),
                tlv(0x02, b"addr"),
                unknown_address_field.clone(),
            ]
            .concat(),
        ),
        tlv(
            0x0003,
            &[tlv(0x01, &[5]), unknown_settings_field.clone()].concat(),
        ),
        unknown_record.clone(),
        unknown_record.clone(),
    ];
    let payload = Payload::decode(&padded_payload(&records)).expect("decodes");
    let rewritten = payload.encode().expect("encodes");
    for needle in [
        &unknown_entry_field,
        &unknown_address_field,
        &unknown_settings_field,
        &unknown_record,
    ] {
        assert!(
            rewritten
                .windows(needle.len())
                .any(|window| window == needle.as_slice()),
            "unknown TLV lost"
        );
    }
    let again = Payload::decode(&rewritten).expect("decodes");
    assert_eq!(
        again.encode().expect("encodes").as_slice(),
        rewritten.as_slice()
    );
}

#[test]
fn malformed_payloads_are_rejected() {
    let cases: Vec<(Vec<Vec<u8>>, &str)> = vec![
        (
            vec![tlv(
                0x0001,
                &[minimal_entry_fields(1), tlv(0x02, b"again")].concat(),
            )],
            "duplicate field",
        ),
        (
            vec![
                tlv(0x0001, &minimal_entry_fields(1)),
                tlv(0x0001, &minimal_entry_fields(1)),
            ],
            "duplicate entry_id",
        ),
        (
            vec![tlv(0x0001, &minimal_entry_fields(1)[..30])],
            "record longer than the payload",
        ),
        (
            vec![tlv(0x0001, &tlv(0x01, &[1; 16]))],
            "entry without name",
        ),
        (
            vec![tlv(
                0x0001,
                &[minimal_entry_fields(1), tlv(0x08, &[2])].concat(),
            )],
            "boolean field",
        ),
        (vec![tlv(0x0003, &tlv(0x01, &[0]))], "idle_lock_minutes"),
    ];
    for (records, reason) in cases {
        assert_eq!(
            Payload::decode(&padded_payload(&records)).map(|_| ()),
            Err(VaultError::MalformedPayload { reason }),
            "{reason}"
        );
    }
    let mut garbage_padding = padded_payload(&[tlv(0x0001, &minimal_entry_fields(1))]);
    let last = garbage_padding.len() - 1;
    garbage_padding[last] = 1;
    assert_eq!(
        Payload::decode(&garbage_padding).map(|_| ()),
        Err(VaultError::MalformedPayload {
            reason: "non-zero padding"
        })
    );
    assert!(Payload::decode(&padded_payload(&[])[..4095]).is_err());
}

#[test]
fn debug_output_never_contains_secrets() {
    let vault = sample_vault();
    let debug = format!("{vault:?}");
    assert!(debug.contains("REDACTED"));
    let secret = String::from_utf8(fake_secret("deploy")).expect("UTF-8");
    assert!(!debug.contains(&secret));
    let error = VaultError::WrongPasswordOrDamagedSlot.to_string();
    assert!(!error.contains("fake"));
}

fn arbitrary_entry() -> impl Strategy<Value = Entry> {
    (
        "[a-zA-Z0-9 ]{0,40}",
        proptest::collection::vec(any::<u8>(), 0..300),
        proptest::option::of(any::<u64>()),
        proptest::option::of(any::<bool>()),
        proptest::collection::vec("[a-z:\\\\]{1,30}", 0..4),
    )
        .prop_map(|(name, secret, expires_at, present_on_pc, found_paths)| {
            let mut entry = Entry::new(&name, EntryKind::ApiKey, &secret).expect("valid entry");
            entry.expires_at = expires_at;
            entry.present_on_pc = present_on_pc;
            entry.found_paths = found_paths;
            entry
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// PT-VLT-format: random payloads round-trip through encode and decode.
    #[test]
    fn random_payloads_round_trip(entries in proptest::collection::vec(arbitrary_entry(), 0..20)) {
        let mut payload = Payload::default();
        payload.entries = entries;
        let encoded = payload.encode().expect("encodes");
        prop_assert_eq!(encoded.len() % 4096, 0);
        let decoded = Payload::decode(&encoded).expect("decodes");
        prop_assert_eq!(decoded.entries.len(), payload.entries.len());
        for (before, after) in payload.entries.iter().zip(&decoded.entries) {
            prop_assert_eq!(after.id(), before.id());
            prop_assert_eq!(&after.name, &before.name);
            prop_assert_eq!(after.secret().expose_secret(), before.secret().expose_secret());
            prop_assert_eq!(after.expires_at, before.expires_at);
            prop_assert_eq!(after.present_on_pc, before.present_on_pc);
            prop_assert_eq!(&after.found_paths, &before.found_paths);
        }
        let reencoded = decoded.encode().expect("encodes");
        prop_assert_eq!(reencoded.as_slice(), encoded.as_slice());
    }

    /// PT-VLT-format: random mutations of a payload plaintext never panic.
    #[test]
    fn mutated_payloads_never_panic(
        changes in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..8)
    ) {
        let records = vec![tlv(0x0001, &minimal_entry_fields(1)), tlv(0x0002, &[tlv(0x01, b"c"), tlv(0x02, b"a")].concat())];
        let mut plaintext = padded_payload(&records);
        for (index, value) in changes {
            let position = index.index(plaintext.len());
            plaintext[position] = value;
        }
        let _ = Payload::decode(&plaintext);
    }

    /// PT-VLT-format: random mutations and truncations of a vault file never panic and are
    /// never accepted.
    #[test]
    fn mutated_files_never_panic_or_open(
        changes in proptest::collection::vec((any::<prop::sample::Index>(), 1..=255_u8), 1..8),
        cut in any::<prop::sample::Index>(),
        truncate in any::<bool>(),
    ) {
        let (file, kek) = SEALED.with(|sealed| sealed.clone());
        let mut modified = file.clone();
        for (index, change) in changes {
            let position = index.index(modified.len());
            modified[position] ^= change;
        }
        if truncate {
            modified.truncate(cut.index(modified.len()));
        }
        // Two changes at the same byte can cancel out; such a case is no modification at all.
        prop_assume!(modified != file);
        let kek = Key::from_bytes(&kek);
        prop_assert!(UnlockedVault::open_with_kek(&modified, &kek).is_err());
    }
}

thread_local! {
    /// One sealed vault per test thread, so the property test derives its key only once.
    static SEALED: (Vec<u8>, [u8; 32]) = {
        let (file, kek) = sealed_sample();
        (file, *kek.secret().expose_secret())
    };
}

#[test]
fn random_bytes_come_from_the_system_generator() {
    let first = crypto::random_bytes::<32>().expect("random");
    let second = crypto::random_bytes::<32>().expect("random");
    assert_ne!(first, second);
}

/// Keyslots are bound to their position: swapping two password keyslots makes both fail to
/// unwrap (a wrong-key error) instead of unwrapping and failing later on the payload.
#[test]
fn keyslots_are_bound_to_their_position() {
    let mut vault = sample_vault();
    vault.seal().expect("sealed");
    let file = vault
        .seal_backup(Some((PASSWORD, KdfParams::FLOOR)))
        .expect("backup with a second password keyslot");
    let slots = FIXED_HEADER_LEN..FIXED_HEADER_LEN + 2 * PASSWORD_SLOT_LEN;
    let mut swapped = file.clone();
    swapped[slots.clone()].rotate_left(PASSWORD_SLOT_LEN);
    assert_ne!(swapped, file);
    assert_eq!(
        UnlockedVault::open(&swapped, PASSWORD).map(|_| ()),
        Err(VaultError::WrongPasswordOrDamagedSlot)
    );
}

/// Keyslots are bound to their vault: a keyslot copied from another vault with the same
/// password does not unwrap.
#[test]
fn keyslots_are_bound_to_their_vault() {
    let first = sample_vault().seal().expect("sealed");
    let second = sample_vault().seal().expect("sealed");
    let slot = FIXED_HEADER_LEN..FIXED_HEADER_LEN + PASSWORD_SLOT_LEN;
    let mut transplanted = first.clone();
    transplanted[slot.clone()].copy_from_slice(&second[slot]);
    assert_eq!(
        UnlockedVault::open(&transplanted, PASSWORD).map(|_| ()),
        Err(VaultError::WrongPasswordOrDamagedSlot)
    );
}

/// Key rotation, option 1: the master key changes and the password keeps working.
#[test]
fn rotation_replaces_the_master_key_and_keeps_the_password() {
    let mut vault = sample_vault();
    let before = vault.seal().expect("sealed");
    let old_vmk = *vault.vmk().secret().expose_secret();
    let report = vault.rotate_key(&[PASSWORD]).expect("rotated");
    assert_eq!(
        report,
        RotationReport {
            kept_password_slots: 1,
            removed_password_slots: 0,
            removed_hello_slots: 0,
        }
    );
    assert_ne!(*vault.vmk().secret().expose_secret(), old_vmk);
    let after = vault.seal().expect("sealed");
    let reopened = UnlockedVault::open(&after, PASSWORD).expect("opens with the same password");
    assert_eq!(reopened.payload.entries.len(), 2);
    assert_eq!(reopened.vault_id(), vault.vault_id());
    // The old key no longer decrypts the vault.
    let (header, header_len) = crate::format::Header::decode(&after).expect("decodes");
    let (header_bytes, ciphertext) = after.split_at(header_len);
    let old_key = Key::from_bytes(&old_vmk);
    assert!(crypto::open(&old_key, &header.payload_nonce, header_bytes, ciphertext).is_err());
    // A copy written before the rotation still opens with the old key, which is why the agent
    // asks for a new backup afterwards.
    assert!(UnlockedVault::open(&before, PASSWORD).is_ok());
}

#[test]
fn rotation_with_a_mistyped_password_changes_nothing() {
    let mut vault = sample_vault();
    vault.seal().expect("sealed");
    let old_vmk = *vault.vmk().secret().expose_secret();
    let slots_before = vault.header.keyslots.clone();
    assert_eq!(
        vault.rotate_key(&[b"mistyped password"]),
        Err(VaultError::WrongPasswordOrDamagedSlot)
    );
    assert_eq!(*vault.vmk().secret().expose_secret(), old_vmk);
    assert_eq!(vault.header.keyslots, slots_before);
}

const SECOND_PASSWORD: &[u8] = b"fake second password";

/// The second password keyslot uses its own Argon2id cost, so the tests can see that a
/// rotation keeps each keyslot's cost.
fn second_kdf() -> KdfParams {
    KdfParams::new(65_536, 4, 1).expect("within bounds")
}

/// A vault with two password keyslots (master and second password) and a Windows Hello
/// keyslot, unlocked with `unlock_with`.
fn vault_with_three_unlock_methods(unlock_with: &[u8]) -> UnlockedVault {
    let mut vault = sample_vault();
    vault.seal().expect("sealed");
    let file = vault
        .seal_backup(Some((SECOND_PASSWORD, second_kdf())))
        .expect("copy with a second password");
    let mut vault = UnlockedVault::open(&file, unlock_with).expect("opens");
    vault.header.keyslots.push(fake_hello_slot());
    vault
}

/// The Argon2id cost and salt of each password keyslot, in order.
fn password_slot_params(vault: &UnlockedVault) -> Vec<(KdfParams, [u8; 32])> {
    vault
        .header
        .keyslots
        .iter()
        .filter_map(|slot| match slot {
            Keyslot::Password(slot) => Some((slot.kdf, slot.salt)),
            Keyslot::Hello(_) => None,
        })
        .collect()
}

#[test]
fn rotation_keeps_every_method_whose_secret_is_given() {
    let mut vault = vault_with_three_unlock_methods(PASSWORD);
    assert_eq!(
        (vault.password_slot_count(), vault.hello_slot_count()),
        (2, 1)
    );
    let before = password_slot_params(&vault);
    assert_eq!(
        before.iter().map(|(kdf, _)| *kdf).collect::<Vec<_>>(),
        [KdfParams::FLOOR, second_kdf()]
    );
    let report = vault
        .rotate_key(&[PASSWORD, SECOND_PASSWORD])
        .expect("rotated");
    assert_eq!(
        report,
        RotationReport {
            kept_password_slots: 2,
            removed_password_slots: 0,
            removed_hello_slots: 1,
        }
    );
    assert_eq!(
        (vault.password_slot_count(), vault.hello_slot_count()),
        (2, 0)
    );
    let after = password_slot_params(&vault);
    assert_eq!(after.len(), before.len());
    for ((kdf_before, salt_before), (kdf_after, salt_after)) in before.iter().zip(&after) {
        assert_eq!(
            kdf_after, kdf_before,
            "each keyslot keeps its Argon2id cost"
        );
        assert_ne!(salt_after, salt_before, "each keyslot gets a fresh salt");
    }
    let file = vault.seal().expect("sealed");
    assert!(UnlockedVault::open(&file, PASSWORD).is_ok());
    assert!(UnlockedVault::open(&file, SECOND_PASSWORD).is_ok());
}

#[test]
fn rotation_removes_only_the_methods_that_were_not_given() {
    let mut vault = vault_with_three_unlock_methods(PASSWORD);
    let report = vault.rotate_key(&[SECOND_PASSWORD]).expect("rotated");
    assert_eq!(
        report,
        RotationReport {
            kept_password_slots: 1,
            removed_password_slots: 1,
            removed_hello_slots: 1,
        }
    );
    let file = vault.seal().expect("sealed");
    assert!(UnlockedVault::open(&file, SECOND_PASSWORD).is_ok());
    assert_eq!(
        UnlockedVault::open(&file, PASSWORD).map(|_| ()),
        Err(VaultError::WrongPasswordOrDamagedSlot)
    );
    // The keyslot that unlocked the vault is gone, so a password change applies to the
    // remaining keyslot, whose password was just verified.
    vault
        .change_password(b"fake new password", KdfParams::FLOOR)
        .expect("changed");
    let file = vault.seal().expect("sealed");
    assert!(UnlockedVault::open(&file, b"fake new password").is_ok());
    assert_eq!(
        UnlockedVault::open(&file, SECOND_PASSWORD).map(|_| ()),
        Err(VaultError::WrongPasswordOrDamagedSlot)
    );
}

#[test]
fn rotation_follows_the_unlocking_keyslot_to_its_new_position() {
    // Unlocked through keyslot 1; keyslot 0 is dropped, so keyslot 1 moves to index 0.
    let mut vault = vault_with_three_unlock_methods(SECOND_PASSWORD);
    vault.rotate_key(&[SECOND_PASSWORD]).expect("rotated");
    vault
        .change_password(b"fake new password", KdfParams::FLOOR)
        .expect("the password change finds the moved keyslot");
    let file = vault.seal().expect("sealed");
    assert!(UnlockedVault::open(&file, b"fake new password").is_ok());
    assert_eq!(vault.password_slot_count(), 1);
}
