//! UT-JRN and PT-JRN (`THREAT_MODEL.md` §11.1): the catalog against the specification, the
//! undo rules (UT-JRN-defender among them), every status transition, the `RevertAll` order and
//! the sealed form.

use core::cmp::Reverse;

use proptest::prelude::*;
use sha2::{Digest as _, Sha256};

use super::entry::MAX_SID_LEN;
use super::*;
use crate::integrity::{IntegrityKey, KEY_LEN};
use crate::ipc::{IpcError, ObjectId};
use crate::redact::text::TextRedactor;

const THREAT_MODEL: &str = include_str!("../../../../THREAT_MODEL.md");

/// The lines under `heading`, up to the next heading of level 2 or 3.
fn section(heading: &str) -> Vec<&'static str> {
    let mut lines = THREAT_MODEL.lines().skip_while(|line| *line != heading);
    assert_eq!(
        lines.next(),
        Some(heading),
        "THREAT_MODEL.md has no `{heading}`"
    );
    lines
        .take_while(|line| !line.starts_with("## ") && !line.starts_with("### "))
        .collect()
}

/// The cells of a Markdown table row.
fn cells(line: &str) -> Vec<&str> {
    line.trim()
        .trim_start_matches('|')
        .trim_end_matches('|')
        .split('|')
        .map(str::trim)
        .collect()
}

/// The integrity key the tests seal with.
fn key(byte: u8) -> IntegrityKey {
    IntegrityKey::from_bytes(&[byte; KEY_LEN])
}

const BEFORE: &[u8] = b"REG_DWORD 0";
const AFTER: &[u8] = b"REG_DWORD 1";
const OTHER: &[u8] = b"REG_DWORD 2";

fn redactor() -> TextRedactor {
    TextRedactor::new([r"C:\Users\alice"], [r"C:\Users"])
}

fn id(n: u8) -> ChangeId {
    ChangeId::new(ObjectId([n; 16]))
}

fn digest(state: &[u8]) -> StateDigest {
    StateDigest::of(state)
}

/// Change `n` of `sc`, journaled as change number `n`, from [`BEFORE`] to [`AFTER`].
fn change(n: u8, sc: ScId, undo: UndoMethod) -> Change {
    let redactor = redactor();
    Change {
        id: id(n),
        sequence: u64::from(n),
        time_ms: 1_781_000_000_000 + u64::from(n),
        actor: Actor {
            sid: "S-1-5-21-3623811015-3361044348-30300820-1013"
                .parse()
                .unwrap(),
            elevated: true,
        },
        source: Source::PostureFix,
        sc,
        target: Target::new(
            &redactor,
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows\System\EnableSmartScreen",
        ),
        before: StateRecord::new(&redactor, "0 (off)", BEFORE),
        after: StateRecord::new(&redactor, "1 (on)", AFTER),
        undo,
    }
}

/// Change `n` of `sc` with status `status`.
fn entry(n: u8, sc: ScId, undo: UndoMethod, status: Status) -> Entry {
    Entry::from_stored(change(n, sc, undo), status).unwrap()
}

// ---- Catalog --------------------------------------------------------------------------------

#[test]
fn the_catalog_matches_the_specification() {
    let specified: Vec<(String, UndoRule)> = [
        "### 11.2 Install and infrastructure",
        "### 11.3 Telemetry",
        "### 11.4 Hardening (posture Fixes)",
        "### 11.5 Response actions",
    ]
    .into_iter()
    .flat_map(section)
    .filter(|line| line.starts_with("| SC-"))
    .map(|line| {
        let cells = cells(line);
        let code = cells[0].to_owned();
        let undo = cells[cells.len() - 1].to_ascii_lowercase();
        let rule = if code.starts_with("SC-I") {
            UndoRule::Uninstall
        } else if undo.contains("guide (d13)") {
            UndoRule::Guide
        } else if undo.contains("not reversible") {
            UndoRule::Irreversible
        } else if undo.contains("nothing to undo") {
            UndoRule::Nothing
        } else {
            UndoRule::Restore
        };
        (code, rule)
    })
    .collect();
    let implemented: Vec<(String, UndoRule)> = ScId::ALL
        .iter()
        .map(|id| (id.code().to_owned(), id.undo_rule()))
        .collect();
    assert_eq!(implemented, specified);
}

#[test]
fn sc_numbers_follow_the_codes_and_round_trip() {
    for &sc in ScId::ALL {
        let code = sc.code();
        let class: u16 = match &code[3..4] {
            "I" => 1,
            "T" => 2,
            "H" => 3,
            "R" => 4,
            "S" => 5,
            other => panic!("unknown class {other}"),
        };
        let number: u16 = code[4..].parse().unwrap();
        assert_eq!(sc.number(), class << 8 | number, "{code}");
        assert_eq!(ScId::from_number(sc.number()), Some(sc));
        assert_eq!(sc.to_string(), code);
    }
    assert_eq!(ScId::H08.number(), 0x0308);
    for number in [0x0000, 0x0100, 0x010A, 0x0223, 0x0600, 0xFFFF] {
        assert_eq!(ScId::from_number(number), None, "{number:#06x}");
    }
}

#[test]
fn each_undo_rule_allows_its_methods_only() {
    let methods = [UndoMethod::Automatic, UndoMethod::Guide, UndoMethod::None];
    let cases = [
        (UndoRule::Restore, [true, true, false]),
        (UndoRule::Uninstall, [true, false, false]),
        (UndoRule::Guide, [false, true, false]),
        (UndoRule::Irreversible, [false, false, true]),
        (UndoRule::Nothing, [false, false, true]),
    ];
    for (rule, allowed) in cases {
        for (method, allowed) in methods.into_iter().zip(allowed) {
            assert_eq!(rule.allows(method), allowed, "{rule:?} {method:?}");
        }
    }
}

// ---- IDs, SIDs, targets and states ----------------------------------------------------------

#[test]
fn change_ids_are_written_and_read_as_hex() {
    let id = ChangeId::new(ObjectId([
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ]));
    let text = "00112233445566778899aabbccddeeff";
    assert_eq!(id.to_string(), text);
    assert_eq!(text.parse(), Ok(id));
    assert_eq!(text.to_uppercase().parse(), Ok(id));
    assert_eq!(ChangeId::new(id.object_id()), id);
    let (longer, not_hex, signed) = (
        format!("{text}0"),
        format!("{}g", &text[1..]),
        format!("+{}", &text[1..]),
    );
    for bad in [
        "",
        &text[1..],
        longer.as_str(),
        not_hex.as_str(),
        signed.as_str(),
        r"..\..\..\..\Windows\System32\x",
    ] {
        assert_eq!(
            bad.parse::<ChangeId>(),
            Err(JournalError::InvalidChangeId),
            "{bad}"
        );
    }
}

#[test]
fn sids_are_read_in_canonical_form_only() {
    let fifteen = format!("S-1-5{}", "-21".repeat(15));
    for good in [
        "S-1-5-18",
        "S-1-0-0",
        "S-1-16-12288",
        "S-1-5-21-3623811015-3361044348-30300820-1013",
        "S-1-5-4294967295",
        fifteen.as_str(),
    ] {
        let sid: Sid = good.parse().unwrap();
        assert_eq!(sid.as_str(), good);
        assert_eq!(sid.to_string(), good);
    }
    assert_eq!(Sid::local_system().as_str(), "S-1-5-18");
    let sixteen = format!("{fifteen}-21");
    for bad in [
        "",
        "S-1-",
        "S-1-5",
        "s-1-5-18",
        "S-2-5-18",
        "S-1-05-18",
        "S-1-5-018",
        "S-1-5-18-",
        "S-1-5--18",
        "S-1-+5-18",
        "S-1-5-4294967296",
        "S-1-4294967296-18",
        "S-1-0x5-18",
        sixteen.as_str(),
    ] {
        assert_eq!(bad.parse::<Sid>(), Err(JournalError::InvalidSid), "{bad}");
    }
}

/// The stored form bounds the actor SID by the longest canonical SID, and still holds it.
#[test]
fn the_longest_canonical_sid_is_the_stored_bound() {
    let longest = format!("S-1-4294967295{}", "-4294967295".repeat(15));
    assert_eq!(longest.len(), MAX_SID_LEN);
    let mut change = change(1, ScId::H08, UndoMethod::Automatic);
    change.actor.sid = longest.parse().unwrap();
    let entry = Entry::begin(change).unwrap();
    assert_eq!(Entry::decode(&entry.encode().unwrap()).unwrap(), entry);
}

#[test]
fn targets_and_descriptions_are_redacted_and_bounded() {
    let redactor = redactor();
    let target = Target::new(
        &redactor,
        r"C:\Users\alice\AppData\Roaming\tool.exe --password hunter2",
    );
    assert_eq!(
        target.as_str(),
        r"%USERPROFILE%\AppData\Roaming\tool.exe --password ****"
    );
    let state = StateRecord::new(&redactor, "proxy http://bob:hunter2@proxy:8080", b"x");
    assert_eq!(state.display(), "proxy http://****@proxy:8080");
    for (long, max) in [
        ("x".repeat(5000), MAX_TARGET_LEN),
        ("é".repeat(3000), MAX_TARGET_LEN),
    ] {
        let target = Target::new(&redactor, &long);
        assert!(target.as_str().len() <= max);
        assert!(target.as_str().len() > max - 4);
        assert!(target.as_str().ends_with("..."));
    }
    let display = StateRecord::new(&redactor, &"y".repeat(MAX_DISPLAY_LEN + 1), b"y");
    assert_eq!(display.display().len(), MAX_DISPLAY_LEN);
    let exact = StateRecord::new(&redactor, &"y".repeat(MAX_DISPLAY_LEN), b"y");
    assert_eq!(exact.display(), "y".repeat(MAX_DISPLAY_LEN));
}

#[test]
fn state_digests_are_separated_from_plain_hashes() {
    let plain: [u8; 32] = Sha256::digest(BEFORE).into();
    assert_ne!(digest(BEFORE).to_bytes(), plain);
    assert_eq!(digest(BEFORE), digest(BEFORE));
    assert_ne!(digest(BEFORE), digest(AFTER));
    assert_eq!(
        StateDigest::from_bytes(digest(AFTER).to_bytes()),
        digest(AFTER)
    );
}

// ---- Journaling a change --------------------------------------------------------------------

#[test]
fn a_change_is_journaled_as_pending() {
    let entry = Entry::begin(change(1, ScId::H08, UndoMethod::Automatic)).unwrap();
    assert_eq!(entry.status(), Status::Pending(Intent::Apply));
    assert_eq!(entry.id(), id(1));
    assert_eq!(entry.change().sc, ScId::H08);
}

#[test]
fn the_catalog_decides_the_undo_method() {
    for &sc in ScId::ALL {
        for method in [UndoMethod::Automatic, UndoMethod::Guide, UndoMethod::None] {
            let result = Entry::begin(change(1, sc, method));
            if sc.undo_rule().allows(method) {
                assert!(result.is_ok(), "{sc} {method}");
            } else {
                assert_eq!(
                    result,
                    Err(JournalError::UndoMethodNotAllowed { sc, method }),
                    "{sc} {method}"
                );
            }
        }
    }
}

/// UT-JRN-defender: a Defender change (D13) is only ever journaled with a Guide, so Warden
/// never turns a Defender protection back off by itself.
#[test]
fn defender_changes_are_undone_by_guide_only() {
    let defender = [
        ScId::H01,
        ScId::H02,
        ScId::H03,
        ScId::H04,
        ScId::H05,
        ScId::H06,
        ScId::H07,
    ];
    for sc in defender {
        assert_eq!(
            Entry::begin(change(1, sc, UndoMethod::Automatic)),
            Err(JournalError::UndoMethodNotAllowed {
                sc,
                method: UndoMethod::Automatic
            })
        );
        let mut entry = Entry::begin(change(1, sc, UndoMethod::Guide)).unwrap();
        assert_eq!(entry.settle(digest(AFTER)), Ok(Status::Applied));
        for scope in [UndoScope::Single, UndoScope::Uninstall] {
            assert_eq!(
                entry.begin_undo(digest(AFTER), scope, OnDrift::Restore),
                Err(JournalError::UndoIsGuide)
            );
        }
        assert_eq!(entry.status(), Status::Applied);
    }
}

#[test]
fn a_change_that_changes_nothing_is_refused() {
    let mut same = change(1, ScId::H08, UndoMethod::Automatic);
    same.after = StateRecord::new(&redactor(), "0 (off)", BEFORE);
    assert_eq!(Entry::begin(same), Err(JournalError::NoChange));
}

// ---- Settling, observing and undoing --------------------------------------------------------

#[test]
fn settling_follows_the_observed_state() {
    let cases = [
        (Intent::Apply, AFTER, Status::Applied),
        (Intent::Apply, BEFORE, Status::Failed),
        (Intent::Apply, OTHER, Status::Drifted),
        (Intent::Undo, BEFORE, Status::Undone),
        (Intent::Undo, AFTER, Status::Applied),
        (Intent::Undo, OTHER, Status::Drifted),
    ];
    for (intent, observed, expected) in cases {
        let mut entry = entry(1, ScId::H08, UndoMethod::Automatic, Status::Pending(intent));
        assert_eq!(entry.settle(digest(observed)), Ok(expected), "{intent:?}");
        assert_eq!(entry.status(), expected);
    }
}

#[test]
fn only_a_pending_entry_is_settled() {
    for status in [
        Status::Applied,
        Status::Undone,
        Status::Failed,
        Status::Drifted,
    ] {
        let mut entry = entry(1, ScId::H08, UndoMethod::Automatic, status);
        let unchanged = entry.clone();
        assert_eq!(
            entry.settle(digest(AFTER)),
            Err(JournalError::WrongStatus { status })
        );
        assert_eq!(entry, unchanged);
    }
}

/// AC1.11 at the model's level: an entry written ahead and never settled is read back pending
/// at the next start and settled from the state found then.
#[test]
fn an_entry_left_pending_by_a_crash_is_settled_at_the_next_start() {
    let mac = key(7);
    let entry = Entry::begin(change(1, ScId::H08, UndoMethod::Automatic)).unwrap();
    let stored = SealedEntry::seal(&entry, &mac).unwrap();
    for (observed, expected) in [
        (AFTER, Status::Applied),
        (BEFORE, Status::Failed),
        (OTHER, Status::Drifted),
    ] {
        let mut recovered = stored.open(id(1), &mac).unwrap();
        assert_eq!(recovered.status(), Status::Pending(Intent::Apply));
        assert_eq!(recovered.settle(digest(observed)), Ok(expected));
    }
}

#[test]
fn observing_tracks_drift() {
    let cases = [
        (Status::Applied, AFTER, Status::Applied),
        (Status::Applied, BEFORE, Status::Drifted),
        (Status::Applied, OTHER, Status::Drifted),
        (Status::Drifted, AFTER, Status::Applied),
        (Status::Drifted, OTHER, Status::Drifted),
    ];
    for (status, current, expected) in cases {
        let mut entry = entry(1, ScId::H08, UndoMethod::Automatic, status);
        assert_eq!(entry.observe(digest(current)), Ok(expected));
        assert_eq!(entry.status(), expected);
    }
    for status in [
        Status::Pending(Intent::Apply),
        Status::Pending(Intent::Undo),
        Status::Undone,
        Status::Failed,
    ] {
        let mut entry = entry(1, ScId::H08, UndoMethod::Automatic, status);
        assert_eq!(
            entry.observe(digest(AFTER)),
            Err(JournalError::WrongStatus { status })
        );
        assert_eq!(entry.status(), status);
    }
}

#[test]
fn undo_restores_only_an_unchanged_after_state_unless_the_user_chooses() {
    for status in [Status::Applied, Status::Drifted] {
        let mut entry = entry(1, ScId::H08, UndoMethod::Automatic, status);
        assert_eq!(
            entry.begin_undo(digest(AFTER), UndoScope::Single, OnDrift::Stop),
            Ok(())
        );
        assert_eq!(entry.status(), Status::Pending(Intent::Undo));
        assert_eq!(entry.settle(digest(BEFORE)), Ok(Status::Undone));
    }
    for current in [BEFORE, OTHER] {
        let mut entry = entry(1, ScId::H08, UndoMethod::Automatic, Status::Applied);
        assert_eq!(
            entry.begin_undo(digest(current), UndoScope::Single, OnDrift::Stop),
            Err(JournalError::Drifted)
        );
        assert_eq!(entry.status(), Status::Applied);
        assert_eq!(
            entry.begin_undo(digest(current), UndoScope::Single, OnDrift::Restore),
            Ok(())
        );
        assert_eq!(entry.status(), Status::Pending(Intent::Undo));
    }
}

#[test]
fn undo_checks_the_method_the_scope_and_the_status() {
    let cases = [
        (
            ScId::H08,
            UndoMethod::Guide,
            Status::Applied,
            UndoScope::Single,
            JournalError::UndoIsGuide,
        ),
        (
            ScId::R06,
            UndoMethod::None,
            Status::Applied,
            UndoScope::Uninstall,
            JournalError::NotReversible,
        ),
        (
            ScId::R07,
            UndoMethod::None,
            Status::Applied,
            UndoScope::Single,
            JournalError::NotReversible,
        ),
        (
            ScId::I08,
            UndoMethod::Automatic,
            Status::Applied,
            UndoScope::Single,
            JournalError::UninstallOnly,
        ),
        (
            ScId::H08,
            UndoMethod::Automatic,
            Status::Undone,
            UndoScope::Single,
            JournalError::WrongStatus {
                status: Status::Undone,
            },
        ),
        (
            ScId::H08,
            UndoMethod::Automatic,
            Status::Failed,
            UndoScope::Single,
            JournalError::WrongStatus {
                status: Status::Failed,
            },
        ),
        (
            ScId::H08,
            UndoMethod::Automatic,
            Status::Pending(Intent::Apply),
            UndoScope::Single,
            JournalError::WrongStatus {
                status: Status::Pending(Intent::Apply),
            },
        ),
        (
            ScId::H08,
            UndoMethod::Automatic,
            Status::Pending(Intent::Undo),
            UndoScope::Single,
            JournalError::WrongStatus {
                status: Status::Pending(Intent::Undo),
            },
        ),
    ];
    for (sc, method, status, scope, error) in cases {
        let mut entry = entry(1, sc, method, status);
        let unchanged = entry.clone();
        assert_eq!(
            entry.begin_undo(digest(AFTER), scope, OnDrift::Restore),
            Err(error),
            "{sc} {method} {status}"
        );
        assert_eq!(entry, unchanged);
    }
    // Uninstall reverts Warden's infrastructure.
    let mut key = entry(1, ScId::I08, UndoMethod::Automatic, Status::Applied);
    assert_eq!(
        key.begin_undo(digest(AFTER), UndoScope::Uninstall, OnDrift::Stop),
        Ok(())
    );
}

#[test]
fn only_the_recorded_backup_is_restored() {
    let entry = entry(1, ScId::H08, UndoMethod::Automatic, Status::Applied);
    assert_eq!(entry.check_backup(BEFORE), Ok(()));
    let mut edited = BEFORE.to_vec();
    edited.push(b'0');
    let backups: [&[u8]; 4] = [AFTER, OTHER, &edited, b""];
    for backup in backups {
        assert_eq!(
            entry.check_backup(backup),
            Err(JournalError::BackupMismatch)
        );
    }
}

// ---- RevertAll ------------------------------------------------------------------------------

#[test]
fn revert_all_goes_newest_first_with_the_infrastructure_last() {
    let entries = [
        entry(1, ScId::I03, UndoMethod::Automatic, Status::Applied),
        entry(2, ScId::I08, UndoMethod::Automatic, Status::Applied),
        entry(3, ScId::T01, UndoMethod::Automatic, Status::Applied),
        entry(4, ScId::H08, UndoMethod::Automatic, Status::Applied),
        entry(5, ScId::H01, UndoMethod::Guide, Status::Applied),
        entry(6, ScId::R06, UndoMethod::None, Status::Applied),
        entry(7, ScId::H09, UndoMethod::Automatic, Status::Undone),
        entry(8, ScId::H11, UndoMethod::Automatic, Status::Failed),
        entry(9, ScId::H12, UndoMethod::Automatic, Status::Drifted),
        // Installed by a later upgrade: newer than everything else, still reverted with the
        // infrastructure.
        entry(10, ScId::I07, UndoMethod::Automatic, Status::Applied),
        entry(11, ScId::H08, UndoMethod::Guide, Status::Drifted),
        entry(12, ScId::H13, UndoMethod::Guide, Status::Undone),
    ];
    let plan = RevertPlan::new(&entries).unwrap();
    assert_eq!(plan.restore, [id(9), id(4), id(3), id(10), id(2), id(1)]);
    assert_eq!(plan.guides, [id(11), id(5)]);
    assert_eq!(RevertPlan::new([]), Ok(RevertPlan::default()));
}

#[test]
fn revert_all_waits_for_pending_entries_and_refuses_duplicates() {
    for intent in [Intent::Apply, Intent::Undo] {
        let status = Status::Pending(intent);
        let entries = [
            entry(1, ScId::H08, UndoMethod::Automatic, Status::Applied),
            entry(2, ScId::H09, UndoMethod::Automatic, status),
        ];
        assert_eq!(
            RevertPlan::new(&entries),
            Err(JournalError::WrongStatus { status })
        );
    }
    let entries = [
        entry(1, ScId::H08, UndoMethod::Automatic, Status::Applied),
        entry(1, ScId::H08, UndoMethod::Automatic, Status::Undone),
    ];
    assert_eq!(
        RevertPlan::new(&entries),
        Err(JournalError::DuplicateChange { id: id(1) })
    );
}

// ---- Sealed form ----------------------------------------------------------------------------

#[test]
fn an_entry_round_trips_through_its_sealed_form() {
    let mac = key(7);
    for status in [
        Status::Pending(Intent::Apply),
        Status::Pending(Intent::Undo),
        Status::Applied,
        Status::Undone,
        Status::Failed,
        Status::Drifted,
    ] {
        let entry = entry(1, ScId::H08, UndoMethod::Automatic, status);
        let sealed = SealedEntry::seal(&entry, &mac).unwrap();
        assert_eq!(sealed.encoded(), entry.encode().unwrap());
        assert_eq!(sealed.open(id(1), &mac), Ok(entry.clone()));
        let stored = SealedEntry::from_parts(sealed.encoded().to_vec(), *sealed.tag());
        assert_eq!(stored.open(id(1), &mac), Ok(entry));
    }
}

#[test]
fn every_changed_byte_of_a_sealed_entry_is_refused() {
    let mac = key(7);
    let entry = entry(1, ScId::H08, UndoMethod::Automatic, Status::Applied);
    let sealed = SealedEntry::seal(&entry, &mac).unwrap();
    let encoded = sealed.encoded().to_vec();
    for index in 0..encoded.len() {
        let mut changed = encoded.clone();
        changed[index] ^= 0x01;
        let stored = SealedEntry::from_parts(changed, *sealed.tag());
        assert_eq!(
            stored.open(id(1), &mac),
            Err(JournalError::BadMac),
            "byte {index}"
        );
    }
    for index in 0..MAC_LEN {
        let mut tag = *sealed.tag();
        tag[index] ^= 0x80;
        let stored = SealedEntry::from_parts(encoded.clone(), tag);
        assert_eq!(
            stored.open(id(1), &mac),
            Err(JournalError::BadMac),
            "tag {index}"
        );
    }
    let mut shorter = encoded.clone();
    shorter.pop();
    let stored = SealedEntry::from_parts(shorter, *sealed.tag());
    assert_eq!(stored.open(id(1), &mac), Err(JournalError::BadMac));
}

#[test]
fn a_sealed_entry_opens_only_with_its_key_and_under_its_id() {
    let entry = entry(1, ScId::H08, UndoMethod::Automatic, Status::Applied);
    let sealed = SealedEntry::seal(&entry, &key(7)).unwrap();
    assert_eq!(sealed.open(id(1), &key(8)), Err(JournalError::BadMac));
    assert_eq!(sealed.open(id(2), &key(7)), Err(JournalError::BadMac));
}

#[test]
fn the_mac_covers_a_domain_prefix() {
    let mac = key(7);
    let entry = entry(1, ScId::H08, UndoMethod::Automatic, Status::Applied);
    let encoded = entry.encode().unwrap();
    // A tag made over the bare encoding, as a sealed configuration file would carry it, does
    // not open as a journal entry.
    let bare = SealedEntry::from_parts(encoded.clone(), mac.tag(&encoded));
    assert_eq!(bare.open(id(1), &mac), Err(JournalError::BadMac));
}

/// The stored format (§11.1): the MAC is HMAC-SHA256 with the config key over
/// `warden.journal.entry.v1`, a NUL byte and the encoding.
#[test]
fn the_mac_is_hmac_sha256_over_the_prefix_and_the_encoding() {
    let mac = key(7);
    let entry = entry(1, ScId::H08, UndoMethod::Automatic, Status::Applied);
    let sealed = SealedEntry::seal(&entry, &mac).unwrap();
    let message = [b"warden.journal.entry.v1\0".as_slice(), sealed.encoded()].concat();
    assert_eq!(*sealed.tag(), mac.tag(&message));
}

/// The records of a TLV payload.
fn records(payload: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut records = Vec::new();
    let mut rest = payload;
    while !rest.is_empty() {
        let tag = u16::from_le_bytes([rest[0], rest[1]]);
        let len = usize::from(u16::from_le_bytes([rest[2], rest[3]]));
        records.push((tag, rest[4..4 + len].to_vec()));
        rest = &rest[4 + len..];
    }
    records
}

/// The TLV payload of `records`, in the order given.
fn payload(records: &[(u16, Vec<u8>)]) -> Vec<u8> {
    records
        .iter()
        .flat_map(|(tag, value)| {
            let len = u16::try_from(value.len()).unwrap();
            tag.to_le_bytes()
                .into_iter()
                .chain(len.to_le_bytes())
                .chain(value.iter().copied())
        })
        .collect()
}

/// A valid encoding with the record `tag` replaced by `value`, or removed.
fn with_record(tag: u16, value: Option<Vec<u8>>) -> Vec<u8> {
    let entry = entry(1, ScId::H08, UndoMethod::Automatic, Status::Applied);
    let mut records = records(&entry.encode().unwrap());
    let index = records.iter().position(|(t, _)| *t == tag).unwrap();
    match value {
        Some(value) => records[index].1 = value,
        None => {
            records.remove(index);
        }
    }
    payload(&records)
}

#[test]
fn decoding_is_strict() {
    let digest_31 = vec![0x5a; 31];
    let digest_33 = vec![0x5a; 33];
    let after = digest(AFTER).to_bytes().to_vec();
    let cases = [
        (
            with_record(0x0001, Some(2_u16.to_le_bytes().to_vec())),
            JournalError::UnsupportedVersion { version: 2 },
        ),
        (
            with_record(0x000F, None),
            JournalError::Malformed(IpcError::MissingField { tag: 0x000F }),
        ),
        (
            with_record(0x0002, Some(vec![1; 15])),
            JournalError::Malformed(IpcError::BadLength { tag: 0x0002 }),
        ),
        (
            with_record(0x0005, Some(b"S-1-5-018".to_vec())),
            JournalError::InvalidSid,
        ),
        (
            with_record(0x0006, Some(vec![2])),
            JournalError::Malformed(IpcError::BadBool { tag: 0x0006 }),
        ),
        (
            with_record(0x0007, Some(vec![0])),
            JournalError::BadField { tag: 0x0007 },
        ),
        (
            with_record(0x0007, Some(vec![6])),
            JournalError::BadField { tag: 0x0007 },
        ),
        (
            with_record(0x0008, Some(0x0199_u16.to_le_bytes().to_vec())),
            JournalError::BadField { tag: 0x0008 },
        ),
        (
            with_record(0x0009, Some(b"a\0b".to_vec())),
            JournalError::Malformed(IpcError::ContainsNul { tag: 0x0009 }),
        ),
        (
            with_record(0x0009, Some(vec![b'x'; MAX_TARGET_LEN + 1])),
            JournalError::Malformed(IpcError::TooLong { tag: 0x0009 }),
        ),
        (
            with_record(0x000A, Some(vec![0xff])),
            JournalError::Malformed(IpcError::InvalidUtf8 { tag: 0x000A }),
        ),
        (
            with_record(0x000B, Some(digest_31)),
            JournalError::BadField { tag: 0x000B },
        ),
        (
            with_record(0x000B, Some(digest_33)),
            JournalError::Malformed(IpcError::TooLong { tag: 0x000B }),
        ),
        (with_record(0x000B, Some(after)), JournalError::NoChange),
        (
            with_record(0x000E, Some(vec![3])),
            JournalError::UndoMethodNotAllowed {
                sc: ScId::H08,
                method: UndoMethod::None,
            },
        ),
        (
            with_record(0x000E, Some(vec![4])),
            JournalError::BadField { tag: 0x000E },
        ),
        (
            with_record(0x000F, Some(vec![0])),
            JournalError::BadField { tag: 0x000F },
        ),
        (
            with_record(0x000F, Some(vec![7])),
            JournalError::BadField { tag: 0x000F },
        ),
    ];
    for (encoded, error) in cases {
        assert_eq!(Entry::decode(&encoded), Err(error));
    }
    let entry = entry(1, ScId::H08, UndoMethod::Automatic, Status::Applied);
    let mut records = records(&entry.encode().unwrap());
    let valid = payload(&records);
    assert_eq!(Entry::decode(&valid), Ok(entry));
    let mut extra = records.clone();
    extra.push((0x0010, vec![0]));
    assert_eq!(
        Entry::decode(&payload(&extra)),
        Err(JournalError::Malformed(IpcError::UnknownTag {
            tag: 0x0010
        }))
    );
    records.swap(2, 3);
    assert!(matches!(
        Entry::decode(&payload(&records)),
        Err(JournalError::Malformed(_))
    ));
    assert_eq!(
        Entry::decode(&valid[..valid.len() - 1]),
        Err(JournalError::Malformed(IpcError::Truncated))
    );
}

// ---- Messages -------------------------------------------------------------------------------

/// Each refusal has its own message, which names change IDs, SC IDs, statuses, versions and
/// tags only: never a target, a state or a key.
#[test]
fn errors_explain_themselves() {
    let cases = [
        (
            JournalError::InvalidChangeId,
            "a change ID is 32 hexadecimal digits".to_owned(),
        ),
        (
            JournalError::InvalidSid,
            "not a SID in canonical string form".to_owned(),
        ),
        (
            JournalError::UndoMethodNotAllowed {
                sc: ScId::H01,
                method: UndoMethod::Automatic,
            },
            "SC-H01 does not allow the undo method automatic".to_owned(),
        ),
        (
            JournalError::NoChange,
            "the before-state and the after-state are the same".to_owned(),
        ),
        (
            JournalError::WrongStatus {
                status: Status::Pending(Intent::Undo),
            },
            "not possible for a change that is pending undo".to_owned(),
        ),
        (
            JournalError::UndoIsGuide,
            "this change is undone by following its guide".to_owned(),
        ),
        (
            JournalError::NotReversible,
            "this change cannot be undone".to_owned(),
        ),
        (
            JournalError::UninstallOnly,
            "this change is reverted only by uninstalling".to_owned(),
        ),
        (
            JournalError::Drifted,
            "the setting changed since Warden applied this change".to_owned(),
        ),
        (
            JournalError::BackupMismatch,
            "the backup does not match the journal".to_owned(),
        ),
        (
            JournalError::BadMac,
            "a journal entry failed its integrity check".to_owned(),
        ),
        (
            JournalError::Malformed(IpcError::Truncated),
            format!("a journal entry is malformed: {}", IpcError::Truncated),
        ),
        (
            JournalError::UnsupportedVersion { version: 2 },
            "journal entry format version 2 is not supported".to_owned(),
        ),
        (
            JournalError::BadField { tag: 0x000B },
            "journal entry field 0x000b is invalid".to_owned(),
        ),
        (
            JournalError::DuplicateChange { id: id(7) },
            "change 07070707070707070707070707070707 appears twice".to_owned(),
        ),
    ];
    let mut seen = std::collections::BTreeSet::new();
    for (error, message) in &cases {
        assert_eq!(&error.to_string(), message);
        assert!(seen.insert(message.clone()), "{message:?} is not distinct");
    }
    assert_eq!(
        JournalError::from(IpcError::Truncated),
        JournalError::Malformed(IpcError::Truncated)
    );
}

#[test]
fn statuses_and_undo_methods_have_names() {
    let statuses = [
        (Status::Pending(Intent::Apply), "pending"),
        (Status::Pending(Intent::Undo), "pending undo"),
        (Status::Applied, "applied"),
        (Status::Undone, "undone"),
        (Status::Failed, "failed"),
        (Status::Drifted, "drifted"),
    ];
    for (status, name) in statuses {
        assert_eq!(status.to_string(), name);
    }
    let methods = [
        (UndoMethod::Automatic, "automatic"),
        (UndoMethod::Guide, "guide"),
        (UndoMethod::None, "none"),
    ];
    for (method, name) in methods {
        assert_eq!(method.to_string(), name);
    }
}

// ---- Properties -----------------------------------------------------------------------------

fn statuses() -> impl Strategy<Value = Status> {
    prop::sample::select(vec![
        Status::Pending(Intent::Apply),
        Status::Pending(Intent::Undo),
        Status::Applied,
        Status::Undone,
        Status::Failed,
        Status::Drifted,
    ])
}

/// Any change the model accepts: an undo method its SC ID allows, and states that differ.
fn changes() -> impl Strategy<Value = Change> {
    let actor = (
        any::<u32>(),
        prop::collection::vec(any::<u32>(), 1..=15),
        any::<bool>(),
    )
        .prop_map(|(authority, subs, elevated)| {
            let subs: String = subs.iter().map(|sub| format!("-{sub}")).collect();
            Actor {
                sid: format!("S-1-{authority}{subs}").parse().unwrap(),
                elevated,
            }
        });
    let sc_and_undo = prop::sample::select(ScId::ALL).prop_flat_map(|sc| {
        let methods: Vec<UndoMethod> = [UndoMethod::Automatic, UndoMethod::Guide, UndoMethod::None]
            .into_iter()
            .filter(|method| sc.undo_rule().allows(*method))
            .collect();
        (Just(sc), prop::sample::select(methods))
    });
    let source = prop::sample::select(vec![
        Source::Install,
        Source::Telemetry,
        Source::PostureFix,
        Source::Response,
        Source::Selftest,
    ]);
    (
        (any::<[u8; 16]>(), any::<u64>(), any::<u64>(), actor, source),
        sc_and_undo,
        (any::<String>(), any::<String>(), any::<String>()),
        prop::collection::vec(any::<u8>(), 0..64),
    )
        .prop_map(
            |(
                (id, sequence, time_ms, actor, source),
                (sc, undo),
                (target, before, after),
                state,
            )| {
                let redactor = redactor();
                let mut changed = state.clone();
                changed.push(1);
                Change {
                    id: ChangeId::new(ObjectId(id)),
                    sequence,
                    time_ms,
                    actor,
                    source,
                    sc,
                    target: Target::new(&redactor, &target),
                    before: StateRecord::new(&redactor, &before, &state),
                    after: StateRecord::new(&redactor, &after, &changed),
                    undo,
                }
            },
        )
}

fn entries() -> impl Strategy<Value = Entry> {
    (changes(), statuses()).prop_map(|(change, status)| Entry::from_stored(change, status).unwrap())
}

proptest! {
    #[test]
    fn encoding_round_trips_and_is_canonical(entry in entries()) {
        let encoded = entry.encode().unwrap();
        let decoded = Entry::decode(&encoded).unwrap();
        prop_assert_eq!(decoded.encode().unwrap(), encoded);
        prop_assert_eq!(decoded, entry);
    }

    #[test]
    fn decoding_arbitrary_bytes_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..600)) {
        if let Ok(entry) = Entry::decode(&bytes) {
            prop_assert_eq!(entry.encode().unwrap(), bytes);
        }
    }

    #[test]
    fn a_changed_byte_is_refused_or_read_canonically(
        entry in entries(),
        position in any::<prop::sample::Index>(),
        flip in 1_u8..,
    ) {
        let mut encoded = entry.encode().unwrap();
        let index = position.index(encoded.len());
        encoded[index] ^= flip;
        if let Ok(decoded) = Entry::decode(&encoded) {
            prop_assert_eq!(decoded.encode().unwrap(), encoded);
        }
    }

    #[test]
    fn a_changed_byte_never_opens(
        entry in entries(),
        position in any::<prop::sample::Index>(),
        flip in 1_u8..,
    ) {
        let mac = key(7);
        let sealed = SealedEntry::seal(&entry, &mac).unwrap();
        let mut encoded = sealed.encoded().to_vec();
        let mut tag = *sealed.tag();
        let index = position.index(encoded.len() + MAC_LEN);
        match index.checked_sub(encoded.len()) {
            Some(in_tag) => tag[in_tag] ^= flip,
            None => encoded[index] ^= flip,
        }
        let stored = SealedEntry::from_parts(encoded, tag);
        prop_assert_eq!(stored.open(entry.id(), &mac), Err(JournalError::BadMac));
    }

    #[test]
    fn the_revert_order_does_not_depend_on_the_journal_order(
        journal in prop::collection::vec(entries(), 0..24),
        rotation in any::<prop::sample::Index>(),
    ) {
        // Settled entries with distinct IDs, as a journal holds them.
        let journal: Vec<Entry> = journal
            .into_iter()
            .zip(0_u8..)
            .map(|(entry, n)| {
                let mut change = entry.change().clone();
                change.id = id(n);
                let status = match entry.status() {
                    Status::Pending(_) => Status::Applied,
                    status => status,
                };
                Entry::from_stored(change, status).unwrap()
            })
            .collect();
        let plan = RevertPlan::new(&journal).unwrap();
        let mut reordered = journal.clone();
        reordered.reverse();
        if !reordered.is_empty() {
            let mid = rotation.index(reordered.len());
            reordered.rotate_left(mid);
        }
        prop_assert_eq!(RevertPlan::new(&reordered).unwrap(), plan.clone());

        let find = |id: &ChangeId| journal.iter().find(|entry| entry.id() == *id).unwrap();
        let expected_restore = journal
            .iter()
            .filter(|entry| {
                matches!(entry.status(), Status::Applied | Status::Drifted)
                    && entry.change().undo == UndoMethod::Automatic
            })
            .count();
        prop_assert_eq!(plan.restore.len(), expected_restore);
        // The infrastructure comes last, and each group goes from the newest to the oldest.
        let keys: Vec<(bool, Reverse<u64>)> = plan
            .restore
            .iter()
            .map(|id| {
                let change = find(id).change();
                (change.sc.undo_rule() == UndoRule::Uninstall, Reverse(change.sequence))
            })
            .collect();
        prop_assert!(keys.is_sorted(), "out of order: {:?}", keys);
        let guides_only = plan.guides.iter().all(|id| find(id).change().undo == UndoMethod::Guide);
        prop_assert!(guides_only, "a guide entry with another undo method");
    }
}
