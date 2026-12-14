//! UT-IPC-frame, UT-IPC-policy and PT-IPC-codec (`THREAT_MODEL.md` §10.7).

use std::collections::BTreeMap;

use proptest::prelude::*;

use super::*;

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

/// The trimmed cells of a Markdown table row.
fn cells(row: &str) -> Vec<&str> {
    row.trim()
        .trim_start_matches('|')
        .trim_end_matches('|')
        .split('|')
        .map(str::trim)
        .collect()
}

fn request(opcode: Opcode) -> FrameHeader {
    FrameHeader::request(opcode, 0x1234_5678)
}

/// Builds a payload from raw records, without the writer's checks.
fn raw_records(records: &[(u16, &[u8])]) -> Vec<u8> {
    let mut payload = Vec::new();
    for (tag, value) in records {
        payload.extend_from_slice(&tag.to_le_bytes());
        payload.extend_from_slice(&u16::try_from(value.len()).unwrap().to_le_bytes());
        payload.extend_from_slice(value);
    }
    payload
}

const ALL_KINDS: [FrameKind; 4] = [
    FrameKind::Request,
    FrameKind::Response,
    FrameKind::Error,
    FrameKind::Push,
];

// ---- The specification tables -------------------------------------------------------------

#[test]
fn the_operation_table_matches_the_specification() {
    let specified: Vec<(u16, String, OperationClass)> = section("### 10.5 Operation classes")
        .into_iter()
        .filter(|line| line.starts_with("| 0x"))
        .map(|line| {
            let cells = cells(line);
            let code = u16::from_str_radix(cells[0].trim_start_matches("0x"), 16).unwrap();
            let class = match cells[2] {
                "All" => OperationClass::Handshake,
                "R" => OperationClass::Read,
                "P" => OperationClass::Protective,
                "E" => OperationClass::Elevated,
                "Internal" => OperationClass::Internal,
                "Vault" => OperationClass::Vault,
                other => panic!("unknown class `{other}` in §10.5"),
            };
            (code, cells[1].trim_matches('`').to_owned(), class)
        })
        .collect();
    let implemented: Vec<(u16, String, OperationClass)> = Opcode::ALL
        .iter()
        .map(|op| (op.code(), op.name().to_owned(), op.class()))
        .collect();
    assert_eq!(implemented, specified);
}

#[test]
fn the_error_codes_match_the_specification() {
    let specified: Vec<(u16, String)> = section("### 10.3 Frame")
        .into_iter()
        .skip_while(|line| !line.starts_with("| Code | Key |"))
        .skip(2)
        .take_while(|line| line.starts_with('|'))
        .map(|line| {
            let cells = cells(line);
            (
                cells[0].parse().unwrap(),
                cells[1].trim_matches('`').to_owned(),
            )
        })
        .collect();
    let implemented: Vec<(u16, String)> = ErrorCode::ALL
        .iter()
        .map(|code| (code.code(), code.key().to_owned()))
        .collect();
    assert_eq!(implemented, specified);
}

#[test]
fn only_the_listed_opcodes_and_error_codes_exist() {
    for raw in 0..=u16::MAX {
        assert_eq!(
            Opcode::from_code(raw).is_some(),
            Opcode::ALL.iter().any(|op| op.code() == raw),
            "opcode {raw:#06x}"
        );
        assert_eq!(
            ErrorCode::from_code(raw).is_some(),
            ErrorCode::ALL.iter().any(|code| code.code() == raw),
            "error code {raw}"
        );
    }
    for op in Opcode::ALL {
        assert_eq!(Opcode::from_code(op.code()), Some(*op));
    }
    for code in ErrorCode::ALL {
        assert_eq!(ErrorCode::from_code(code.code()), Some(code));
    }
}

// ---- Frames ---------------------------------------------------------------------------------

#[test]
fn frames_round_trip_for_every_operation_and_kind() {
    for &opcode in Opcode::ALL {
        for kind in ALL_KINDS {
            let header = FrameHeader {
                opcode,
                request_id: 7,
                kind,
            };
            let encoded = header.encode(b"payload").unwrap();
            let frame = Frame::decode(&encoded).unwrap();
            assert_eq!(frame.header, header);
            assert_eq!(frame.payload, b"payload");
        }
    }
}

#[test]
fn the_header_layout_matches_the_specification() {
    let header = FrameHeader {
        opcode: Opcode::ListChanges,
        request_id: 0x0102_0304,
        kind: FrameKind::Error,
    };
    assert_eq!(
        header.encode(&[0xAA, 0xBB]).unwrap(),
        [
            b'W', b'D', b'N', b'1', // magic
            1, 0, // version
            0x15, 0x00, // opcode
            0x04, 0x03, 0x02, 0x01, // request_id
            0x03, 0x00, // flags: response and error
            0, 0, // reserved
            2, 0, 0, 0, // payload_len
            0xAA, 0xBB, // payload
        ]
    );
}

#[test]
fn frame_sizes_are_bounded() {
    let header = request(Opcode::GetStatus);
    assert_eq!(header.encode(&[]).unwrap().len(), HEADER_LEN);

    let largest = header.encode(&vec![0; MAX_PAYLOAD_LEN]).unwrap();
    assert_eq!(largest.len(), 65_536);
    assert_eq!(MAX_FRAME_LEN, 65_536);
    assert_eq!(
        Frame::decode(&largest).unwrap().payload.len(),
        MAX_PAYLOAD_LEN
    );
    assert_eq!(
        header.encode(&vec![0; MAX_PAYLOAD_LEN + 1]),
        Err(IpcError::PayloadTooLarge)
    );

    let mut too_long = largest.clone();
    too_long.push(0);
    assert_eq!(Frame::decode(&too_long), Err(IpcError::FrameTooLong));

    for len in 0..HEADER_LEN {
        assert_eq!(Frame::decode(&largest[..len]), Err(IpcError::FrameTooShort));
    }
}

#[test]
fn a_size_that_differs_from_the_payload_length_is_rejected() {
    let frame = request(Opcode::GetStatus).encode(b"abc").unwrap();
    assert_eq!(
        Frame::decode(&frame[..frame.len() - 1]),
        Err(IpcError::LengthMismatch)
    );
    let mut extended = frame.clone();
    extended.push(0);
    assert_eq!(Frame::decode(&extended), Err(IpcError::LengthMismatch));
    for payload_len in [0_u32, 2, 4, 65_516, u32::MAX] {
        let mut changed = frame.clone();
        changed[16..20].copy_from_slice(&payload_len.to_le_bytes());
        assert_eq!(Frame::decode(&changed), Err(IpcError::LengthMismatch));
    }
}

#[test]
fn the_size_is_checked_before_any_other_field() {
    let mut frame = request(Opcode::GetStatus).encode(b"abc").unwrap();
    frame[..4].copy_from_slice(b"XXXX");
    frame[12] = 0xFF;
    frame.push(0);
    assert_eq!(Frame::decode(&frame), Err(IpcError::LengthMismatch));
}

#[test]
fn every_header_field_is_checked() {
    let frame = request(Opcode::GetStatus).encode(&[]).unwrap();
    let with = |offset: usize, bytes: &[u8]| {
        let mut changed = frame.clone();
        changed[offset..offset + bytes.len()].copy_from_slice(bytes);
        Frame::decode(&changed).map(|frame| frame.header)
    };
    assert_eq!(with(0, b"WDN2"), Err(IpcError::BadMagic));
    assert_eq!(with(0, b"wdn1"), Err(IpcError::BadMagic));
    assert_eq!(
        with(4, &[0, 0]),
        Err(IpcError::UnsupportedVersion { version: 0 })
    );
    assert_eq!(
        with(4, &[2, 0]),
        Err(IpcError::UnsupportedVersion { version: 2 })
    );
    assert_eq!(
        with(4, &[1, 1]),
        Err(IpcError::UnsupportedVersion { version: 0x0101 })
    );
    assert_eq!(with(14, &[1, 0]), Err(IpcError::ReservedNotZero));
    assert_eq!(with(14, &[0, 0x80]), Err(IpcError::ReservedNotZero));
    assert_eq!(with(6, &[0, 0]), Err(IpcError::UnknownOpcode { code: 0 }));
    assert_eq!(
        with(6, &[0x18, 0]),
        Err(IpcError::UnknownOpcode { code: 0x0018 })
    );
    assert_eq!(
        with(6, &[0x06, 0x04]),
        Err(IpcError::UnknownOpcode { code: 0x0406 })
    );
}

#[test]
fn only_the_four_flag_values_are_accepted() {
    let frame = request(Opcode::GetStatus).encode(&[]).unwrap();
    for flags in 0..=u16::MAX {
        let mut changed = frame.clone();
        changed[12..14].copy_from_slice(&flags.to_le_bytes());
        let expected = match flags {
            0x0000 => Ok(FrameKind::Request),
            0x0001 => Ok(FrameKind::Response),
            0x0003 => Ok(FrameKind::Error),
            0x0004 => Ok(FrameKind::Push),
            _ => Err(IpcError::BadFlags { flags }),
        };
        assert_eq!(
            Frame::decode(&changed).map(|frame| frame.header.kind),
            expected
        );
    }
}

#[test]
fn a_client_accepts_only_the_reply_to_its_request() {
    let sent = request(Opcode::ListChanges);
    assert!(sent.reply(true).answers(&sent));
    assert!(sent.reply(false).answers(&sent));
    assert_eq!(sent.reply(true).kind, FrameKind::Response);
    assert_eq!(sent.reply(false).kind, FrameKind::Error);

    let other_id = FrameHeader::request(Opcode::ListChanges, 1).reply(true);
    assert!(!other_id.answers(&sent));
    let other_operation = request(Opcode::ListAlerts).reply(true);
    assert!(!other_operation.answers(&sent));
    let push = FrameHeader {
        kind: FrameKind::Push,
        ..sent
    };
    assert!(!push.answers(&sent));
    assert!(!sent.answers(&sent));
}

// ---- TLV ------------------------------------------------------------------------------------

#[test]
fn every_value_type_round_trips() {
    let id = ObjectId([0x5A; 16]);
    let mut writer = TlvWriter::new();
    writer
        .put(1, 0xAB_u8)
        .unwrap()
        .put(2, 0xBEEF_u16)
        .unwrap()
        .put(3, 0xDEAD_BEEF_u32)
        .unwrap()
        .put(4, u64::MAX - 1)
        .unwrap()
        .put(5, true)
        .unwrap()
        .put(6, false)
        .unwrap()
        .put(7, id)
        .unwrap()
        .put_str(8, "héllo", 16)
        .unwrap()
        .put_bytes(9, &[0, 1, 2], 8)
        .unwrap()
        .put_str(10, "", 0)
        .unwrap();
    let payload = writer.finish();

    let mut reader = TlvReader::new(&payload, UnknownTags::Reject);
    assert_eq!(reader.required::<u8>(1), Ok(0xAB));
    assert_eq!(reader.required::<u16>(2), Ok(0xBEEF));
    assert_eq!(reader.required::<u32>(3), Ok(0xDEAD_BEEF));
    assert_eq!(reader.required::<u64>(4), Ok(u64::MAX - 1));
    assert_eq!(reader.required::<bool>(5), Ok(true));
    assert_eq!(reader.required::<bool>(6), Ok(false));
    assert_eq!(reader.required::<ObjectId>(7), Ok(id));
    assert_eq!(reader.required_str(8, 16), Ok("héllo"));
    assert_eq!(reader.required_bytes(9, 8), Ok(&[0_u8, 1, 2][..]));
    assert_eq!(reader.required_str(10, 0), Ok(""));
    assert_eq!(reader.finish(), Ok(()));
}

#[test]
fn the_record_layout_matches_the_specification() {
    let mut writer = TlvWriter::new();
    writer.put(0x0102, 0x0304_u16).unwrap();
    assert_eq!(writer.finish(), [0x02, 0x01, 0x02, 0x00, 0x04, 0x03]);
}

#[test]
fn tags_must_be_strictly_ascending() {
    let duplicate = raw_records(&[(1, &[1]), (1, &[2])]);
    let mut reader = TlvReader::new(&duplicate, UnknownTags::Skip);
    assert_eq!(reader.optional::<u8>(1), Ok(Some(1)));
    assert_eq!(reader.finish(), Err(IpcError::TagsNotAscending { tag: 1 }));

    let descending = raw_records(&[(2, &[1]), (1, &[2])]);
    assert_eq!(
        TlvReader::new(&descending, UnknownTags::Skip).finish(),
        Err(IpcError::TagsNotAscending { tag: 1 })
    );
    let mut reader = TlvReader::new(&descending, UnknownTags::Skip);
    assert_eq!(
        reader.optional::<u8>(3),
        Err(IpcError::TagsNotAscending { tag: 1 })
    );

    let mut writer = TlvWriter::new();
    writer.put(2, 1_u8).unwrap();
    assert_eq!(
        writer.put(2, 1_u8).map(|_| ()),
        Err(IpcError::TagsNotAscending { tag: 2 })
    );
    assert_eq!(
        writer.put(1, 1_u8).map(|_| ()),
        Err(IpcError::TagsNotAscending { tag: 1 })
    );
}

#[test]
fn unknown_tags_are_refused_in_requests_and_skipped_in_replies() {
    // Unknown tags before, between and after the known tags 2 and 4.
    for unknown in [1_u16, 3, 5] {
        let mut records: Vec<(u16, &[u8])> = vec![(2, &[7]), (4, &[9])];
        records.push((unknown, &[0xEE]));
        records.sort_by_key(|record| record.0);
        let payload = raw_records(&records);

        let read = |mode| {
            let mut reader = TlvReader::new(&payload, mode);
            let two = reader.required::<u8>(2)?;
            let four = reader.required::<u8>(4)?;
            reader.finish()?;
            Ok::<_, IpcError>((two, four))
        };
        assert_eq!(
            read(UnknownTags::Reject),
            Err(IpcError::UnknownTag { tag: unknown })
        );
        assert_eq!(read(UnknownTags::Skip), Ok((7, 9)));
    }
}

#[test]
fn skipped_records_are_still_checked() {
    // Record 9 is well formed; record 10 claims 5 bytes and has 1.
    let truncated = [
        raw_records(&[(9, &[1, 2])]),
        vec![0x0A, 0x00, 0x05, 0x00, 1],
    ]
    .concat();
    let mut reader = TlvReader::new(&truncated, UnknownTags::Skip);
    assert_eq!(reader.optional::<u8>(1), Ok(None));
    assert_eq!(reader.optional::<u8>(11), Err(IpcError::Truncated));
    assert_eq!(
        TlvReader::new(&truncated, UnknownTags::Skip).finish(),
        Err(IpcError::Truncated)
    );
    // Out-of-order records that nobody reads are refused as well.
    let unordered = raw_records(&[(1, &[1]), (8, &[2]), (5, &[3])]);
    let mut reader = TlvReader::new(&unordered, UnknownTags::Skip);
    assert_eq!(reader.required::<u8>(1), Ok(1));
    assert_eq!(reader.finish(), Err(IpcError::TagsNotAscending { tag: 5 }));
}

#[test]
fn absent_fields_are_none_or_missing() {
    let payload = raw_records(&[(5, &[1])]);
    let mut reader = TlvReader::new(&payload, UnknownTags::Reject);
    assert_eq!(reader.optional::<u8>(2), Ok(None));
    assert_eq!(
        reader.required::<u8>(3),
        Err(IpcError::MissingField { tag: 3 })
    );
    assert_eq!(reader.optional::<u8>(5), Ok(Some(1)));
    assert_eq!(reader.optional::<u8>(6), Ok(None));
    assert_eq!(reader.finish(), Ok(()));

    let mut reader = TlvReader::new(&[], UnknownTags::Reject);
    assert_eq!(
        reader.required_str(1, 8),
        Err(IpcError::MissingField { tag: 1 })
    );
    assert_eq!(
        reader.required_bytes(2, 8),
        Err(IpcError::MissingField { tag: 2 })
    );
}

#[test]
fn fixed_size_values_have_exactly_one_encoding() {
    let decode = |bytes: &[u8]| {
        let payload = raw_records(&[(1, bytes)]);
        let reader = TlvReader::new(&payload, UnknownTags::Reject);
        (
            reader.clone().required::<u8>(1).map(|_| ()),
            reader.clone().required::<u16>(1).map(|_| ()),
            reader.clone().required::<u32>(1).map(|_| ()),
            reader.clone().required::<u64>(1).map(|_| ()),
            reader.clone().required::<bool>(1).map(|_| ()),
            reader.clone().required::<ObjectId>(1).map(|_| ()),
        )
    };
    let bad = Err(IpcError::BadLength { tag: 1 });
    assert_eq!(decode(&[1]), (Ok(()), bad, bad, bad, Ok(()), bad));
    assert_eq!(decode(&[1, 0]), (bad, Ok(()), bad, bad, bad, bad));
    assert_eq!(decode(&[1; 4]), (bad, bad, Ok(()), bad, bad, bad));
    assert_eq!(decode(&[1; 8]), (bad, bad, bad, Ok(()), bad, bad));
    assert_eq!(decode(&[1; 16]), (bad, bad, bad, bad, bad, Ok(())));
    assert_eq!(decode(&[]), (bad, bad, bad, bad, bad, bad));
    assert_eq!(decode(&[1; 3]), (bad, bad, bad, bad, bad, bad));
    assert_eq!(decode(&[1; 15]), (bad, bad, bad, bad, bad, bad));
    assert_eq!(decode(&[1; 17]), (bad, bad, bad, bad, bad, bad));
    for byte in 2..=u8::MAX {
        let payload = raw_records(&[(1, &[byte])]);
        assert_eq!(
            TlvReader::new(&payload, UnknownTags::Reject).required::<bool>(1),
            Err(IpcError::BadBool { tag: 1 })
        );
    }
}

#[test]
fn strings_are_utf8_without_nul_and_within_their_limit() {
    let read = |bytes: &[u8], max_len: usize| {
        let payload = raw_records(&[(1, bytes)]);
        TlvReader::new(&payload, UnknownTags::Reject)
            .required_str(1, max_len)
            .map(str::to_owned)
    };
    assert_eq!(read(b"abcd", 4), Ok("abcd".to_owned()));
    assert_eq!(read(b"abcde", 4), Err(IpcError::TooLong { tag: 1 }));
    // Two bytes in UTF-8: the limit counts bytes, not characters.
    assert_eq!(read("é".as_bytes(), 1), Err(IpcError::TooLong { tag: 1 }));
    assert_eq!(read(b"a\0b", 8), Err(IpcError::ContainsNul { tag: 1 }));
    for invalid in [
        &[0xFF][..],
        &[0xC0, 0x80],
        &[0xED, 0xA0, 0x80],
        &[0xE2, 0x82],
        &[0xF4, 0x90, 0x80, 0x80],
    ] {
        assert_eq!(read(invalid, 8), Err(IpcError::InvalidUtf8 { tag: 1 }));
    }

    let payload = raw_records(&[(1, &[0; 9])]);
    assert_eq!(
        TlvReader::new(&payload, UnknownTags::Reject).required_bytes(1, 8),
        Err(IpcError::TooLong { tag: 1 })
    );
    assert_eq!(
        TlvReader::new(&payload, UnknownTags::Reject).required_bytes(1, 9),
        Ok(&[0_u8; 9][..])
    );
}

#[test]
fn the_writer_refuses_what_the_reader_would_refuse() {
    let mut writer = TlvWriter::new();
    assert_eq!(
        writer.put_str(1, "a\0b", 8).map(|_| ()),
        Err(IpcError::ContainsNul { tag: 1 })
    );
    assert_eq!(
        writer.put_str(1, "abcde", 4).map(|_| ()),
        Err(IpcError::TooLong { tag: 1 })
    );
    assert_eq!(
        writer.put_bytes(1, &[0; 5], 4).map(|_| ()),
        Err(IpcError::TooLong { tag: 1 })
    );
    // A refused field leaves the payload unchanged and its tag still usable.
    writer.put_str(1, "abcd", 4).unwrap();
    assert_eq!(writer.finish(), raw_records(&[(1, b"abcd")]));
}

#[test]
fn a_payload_cannot_outgrow_a_frame() {
    let largest_value = MAX_PAYLOAD_LEN - 4;
    let mut writer = TlvWriter::new();
    writer
        .put_bytes(1, &vec![0; largest_value], MAX_PAYLOAD_LEN)
        .unwrap();
    assert_eq!(
        writer.put(2, 0_u8).map(|_| ()),
        Err(IpcError::PayloadTooLarge)
    );
    assert_eq!(writer.finish().len(), MAX_PAYLOAD_LEN);

    let mut writer = TlvWriter::new();
    assert_eq!(
        writer
            .put_bytes(1, &vec![0; largest_value + 1], MAX_PAYLOAD_LEN)
            .map(|_| ()),
        Err(IpcError::PayloadTooLarge)
    );
}

#[test]
fn truncated_records_are_rejected() {
    let full = raw_records(&[(1, &[1, 2, 3])]);
    for len in 1..full.len() {
        assert_eq!(
            TlvReader::new(&full[..len], UnknownTags::Skip).finish(),
            Err(IpcError::Truncated),
            "{len} bytes"
        );
    }
    assert_eq!(TlvReader::new(&full, UnknownTags::Skip).finish(), Ok(()));
}

#[test]
fn fields_are_read_in_ascending_order() {
    let payload = raw_records(&[(1, &[1]), (2, &[2])]);
    let mut reader = TlvReader::new(&payload, UnknownTags::Reject);
    assert_eq!(
        reader.required::<u8>(2),
        Err(IpcError::UnknownTag { tag: 1 })
    );

    let mut reader = TlvReader::new(&payload, UnknownTags::Skip);
    assert_eq!(reader.required::<u8>(2), Ok(2));
    assert_eq!(
        reader.optional::<u8>(1),
        Err(IpcError::FieldOrder { tag: 1 })
    );
    assert_eq!(
        reader.optional::<u8>(2),
        Err(IpcError::FieldOrder { tag: 2 })
    );
}

// ---- Hello and error replies ---------------------------------------------------------------

#[test]
fn hello_negotiates_the_highest_common_version() {
    let payload = HelloRequest::CURRENT.encode().unwrap();
    let request = HelloRequest::decode(&payload).unwrap();
    assert_eq!(request, HelloRequest::CURRENT);
    assert_eq!(
        request.negotiate(),
        Ok(HelloReply {
            version: PROTOCOL_VERSION
        })
    );
    let newer_client = HelloRequest {
        min_version: 1,
        max_version: 9,
    };
    assert_eq!(newer_client.negotiate().map(|reply| reply.version), Ok(1));
    let future_only = HelloRequest {
        min_version: 2,
        max_version: 3,
    };
    assert_eq!(future_only.negotiate(), Err(ErrorCode::UnsupportedVersion));

    let reply = HelloReply { version: 1 }.encode().unwrap();
    assert_eq!(HelloReply::decode(&reply), Ok(HelloReply { version: 1 }));
}

#[test]
fn hello_ranges_are_validated() {
    let encode_raw =
        |min: u16, max: u16| raw_records(&[(1, &min.to_le_bytes()), (2, &max.to_le_bytes())]);
    assert_eq!(
        HelloRequest::decode(&encode_raw(0, 1)),
        Err(IpcError::InvalidValue { tag: 1 })
    );
    assert_eq!(
        HelloRequest::decode(&encode_raw(3, 2)),
        Err(IpcError::InvalidValue { tag: 2 })
    );
    assert_eq!(
        HelloRequest {
            min_version: 3,
            max_version: 2
        }
        .encode(),
        Err(IpcError::InvalidValue { tag: 2 })
    );
    let with_extra = raw_records(&[(1, &[1, 0]), (2, &[1, 0]), (3, &[0])]);
    assert_eq!(
        HelloRequest::decode(&with_extra),
        Err(IpcError::UnknownTag { tag: 3 })
    );
    let missing_max = raw_records(&[(1, &[1, 0])]);
    assert_eq!(
        HelloRequest::decode(&missing_max),
        Err(IpcError::MissingField { tag: 2 })
    );
}

#[test]
fn a_hello_reply_may_grow_but_must_name_a_known_version() {
    let with_extra = raw_records(&[(1, &[1, 0]), (9, b"later field")]);
    assert_eq!(
        HelloReply::decode(&with_extra),
        Ok(HelloReply { version: 1 })
    );
    let unknown_version = raw_records(&[(1, &[2, 0])]);
    assert_eq!(
        HelloReply::decode(&unknown_version),
        Err(IpcError::InvalidValue { tag: 1 })
    );
}

#[test]
fn error_replies_carry_a_code_and_a_key() {
    for code in ErrorCode::ALL {
        let payload = code.encode_payload().unwrap();
        let reply = ErrorReply::decode(&payload).unwrap();
        assert_eq!(reply.known(), Some(code));
        assert_eq!(reply.key, code.key());
        assert_eq!(code.to_string(), code.key());
    }
}

#[test]
fn an_error_code_from_a_newer_server_is_kept() {
    let payload = raw_records(&[
        (1, &999_u16.to_le_bytes()),
        (2, b"vault.new_rule_2"),
        (7, &[1]),
    ]);
    let reply = ErrorReply::decode(&payload).unwrap();
    assert_eq!(reply.known(), None);
    assert_eq!((reply.code, reply.key), (999, "vault.new_rule_2"));
}

#[test]
fn an_error_key_cannot_carry_free_text() {
    let longest = "a".repeat(MAX_MESSAGE_KEY_LEN);
    let too_long = "a".repeat(MAX_MESSAGE_KEY_LEN + 1);
    let decode = |key: &str| {
        let payload = raw_records(&[(1, &[1, 0]), (2, key.as_bytes())]);
        ErrorReply::decode(&payload).map(|reply| reply.key.to_owned())
    };
    assert_eq!(decode(&longest), Ok(longest.clone()));
    assert_eq!(decode(&too_long), Err(IpcError::TooLong { tag: 2 }));
    for key in [
        "",
        "Request.malformed",
        "request malformed",
        "path=C:/Users/x",
        "request-malformed",
        "ключ",
    ] {
        assert_eq!(
            decode(key),
            Err(IpcError::InvalidValue { tag: 2 }),
            "{key:?}"
        );
    }
}

// ---- Connection rules (UT-IPC-policy) ------------------------------------------------------

const USER: ClientPrivilege = ClientPrivilege { elevated: false };
const ADMIN: ClientPrivilege = ClientPrivilege { elevated: true };

fn negotiated(endpoint: Endpoint) -> ServerConnection {
    let mut connection = ServerConnection::new(endpoint);
    connection
        .hello(&HelloRequest::CURRENT.encode().unwrap())
        .unwrap();
    connection
}

#[test]
fn each_pipe_serves_only_its_classes() {
    for &op in Opcode::ALL {
        let expected = |endpoint| match op.class() {
            OperationClass::Handshake => true,
            OperationClass::Read | OperationClass::Protective | OperationClass::Elevated => {
                endpoint == Endpoint::Control
            }
            OperationClass::Internal => endpoint == Endpoint::Internal,
            OperationClass::Vault => endpoint == Endpoint::Vault,
        };
        for endpoint in [Endpoint::Control, Endpoint::Internal, Endpoint::Vault] {
            assert_eq!(
                endpoint.serves(op),
                expected(endpoint),
                "{op:?} on {endpoint:?}"
            );
            if op == Opcode::Hello {
                continue;
            }
            let admitted = negotiated(endpoint).admit(&request(op), ADMIN);
            if expected(endpoint) {
                assert_eq!(admitted, Ok(Admitted::Operation(op)));
            } else {
                assert_eq!(
                    admitted,
                    Err(Refusal::Reply(ErrorCode::WrongEndpoint)),
                    "{op:?} on {endpoint:?}"
                );
            }
        }
    }
}

#[test]
fn elevated_operations_need_an_elevated_client() {
    let connection = negotiated(Endpoint::Control);
    for &op in Opcode::ALL {
        let header = request(op);
        match op.class() {
            OperationClass::Elevated => {
                assert_eq!(
                    connection.admit(&header, USER),
                    Err(Refusal::Reply(ErrorCode::ElevationRequired)),
                    "{op:?}"
                );
                assert_eq!(
                    connection.admit(&header, ADMIN),
                    Ok(Admitted::Operation(op))
                );
            }
            OperationClass::Read | OperationClass::Protective => {
                assert_eq!(connection.admit(&header, USER), Ok(Admitted::Operation(op)));
            }
            OperationClass::Handshake | OperationClass::Internal | OperationClass::Vault => {}
        }
    }
}

#[test]
fn hello_comes_first_and_only_once() {
    let mut connection = ServerConnection::new(Endpoint::Control);
    assert!(!connection.is_negotiated());
    assert_eq!(connection.endpoint(), Endpoint::Control);
    assert_eq!(
        connection.admit(&request(Opcode::GetStatus), ADMIN),
        Err(Refusal::Reply(ErrorCode::OutOfSequence))
    );
    assert_eq!(
        connection.admit(&request(Opcode::Hello), USER),
        Ok(Admitted::Hello)
    );

    // A failed Hello leaves the connection waiting for another one.
    let future_only = raw_records(&[(1, &[2, 0]), (2, &[3, 0])]);
    assert_eq!(
        connection.hello(&future_only),
        Err(ErrorCode::UnsupportedVersion)
    );
    assert_eq!(connection.hello(b"\x01"), Err(ErrorCode::MalformedRequest));
    assert!(!connection.is_negotiated());

    let reply = connection
        .hello(&HelloRequest::CURRENT.encode().unwrap())
        .unwrap();
    assert_eq!(reply.version, PROTOCOL_VERSION);
    assert!(connection.is_negotiated());
    assert_eq!(
        connection.admit(&request(Opcode::Hello), USER),
        Err(Refusal::Reply(ErrorCode::OutOfSequence))
    );
    assert_eq!(
        connection.hello(&HelloRequest::CURRENT.encode().unwrap()),
        Err(ErrorCode::OutOfSequence)
    );
    assert_eq!(
        connection.admit(&request(Opcode::GetStatus), USER),
        Ok(Admitted::Operation(Opcode::GetStatus))
    );
}

#[test]
fn a_client_frame_that_is_not_a_request_closes_the_connection() {
    for endpoint in [Endpoint::Control, Endpoint::Internal, Endpoint::Vault] {
        for connection in [ServerConnection::new(endpoint), negotiated(endpoint)] {
            for kind in [FrameKind::Response, FrameKind::Error, FrameKind::Push] {
                let header = FrameHeader {
                    kind,
                    ..request(Opcode::Hello)
                };
                assert_eq!(connection.admit(&header, ADMIN), Err(Refusal::Close));
            }
        }
    }
}

// ---- Properties (PT-IPC-codec) -------------------------------------------------------------

fn arbitrary_header() -> impl Strategy<Value = FrameHeader> {
    (
        prop::sample::select(Opcode::ALL),
        any::<u32>(),
        prop::sample::select(ALL_KINDS.to_vec()),
    )
        .prop_map(|(opcode, request_id, kind)| FrameHeader {
            opcode,
            request_id,
            kind,
        })
}

proptest! {
    #[test]
    fn random_messages_never_panic_and_accepted_ones_are_canonical(
        message in prop::collection::vec(any::<u8>(), 0..64)
    ) {
        if let Ok(frame) = Frame::decode(&message) {
            prop_assert_eq!(frame.header.encode(frame.payload).unwrap(), message);
        }
    }

    #[test]
    fn mutated_frames_never_panic_and_accepted_ones_are_canonical(
        header in arbitrary_header(),
        payload in prop::collection::vec(any::<u8>(), 0..32),
        edits in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..4),
    ) {
        let mut message = header.encode(&payload).unwrap();
        for (index, byte) in edits {
            let position = index.index(message.len());
            message[position] = byte;
        }
        if let Ok(frame) = Frame::decode(&message) {
            prop_assert_eq!(frame.header.encode(frame.payload).unwrap(), message);
        }
    }

    #[test]
    fn random_payloads_never_panic(
        payload in prop::collection::vec(any::<u8>(), 0..64),
        tags in prop::collection::btree_set(any::<u16>(), 0..6),
    ) {
        for mode in [UnknownTags::Reject, UnknownTags::Skip] {
            let mut reader = TlvReader::new(&payload, mode);
            let mut failed = false;
            for &tag in &tags {
                if reader.optional_bytes(tag, 64).is_err() {
                    failed = true;
                    break;
                }
            }
            if !failed {
                let _ = reader.finish();
            }
        }
        let _ = HelloRequest::decode(&payload);
        let _ = HelloReply::decode(&payload);
        let _ = ErrorReply::decode(&payload);
    }

    #[test]
    fn written_records_read_back_exactly(
        records in prop::collection::btree_map(
            any::<u16>(),
            prop::collection::vec(any::<u8>(), 0..48),
            0..12,
        ),
        asked in prop::collection::vec(any::<bool>(), 12),
    ) {
        let mut writer = TlvWriter::new();
        for (tag, value) in &records {
            writer.put_bytes(*tag, value, 48).unwrap();
        }
        let payload = writer.finish();
        let as_records: Vec<(u16, &[u8])> =
            records.iter().map(|(tag, value)| (*tag, value.as_slice())).collect();
        prop_assert_eq!(&payload, &raw_records(&as_records));

        // Read a subset; the rest are unknown to this reader.
        let subset: BTreeMap<u16, &Vec<u8>> = records
            .iter()
            .zip(&asked)
            .filter(|(_, ask)| **ask)
            .map(|((tag, value), _)| (*tag, value))
            .collect();
        let mut reader = TlvReader::new(&payload, UnknownTags::Skip);
        for (tag, value) in &subset {
            prop_assert_eq!(reader.optional_bytes(*tag, 48).unwrap(), Some(value.as_slice()));
        }
        prop_assert_eq!(reader.finish(), Ok(()));

        let mut strict = TlvReader::new(&payload, UnknownTags::Reject);
        let mut outcome = Ok(());
        for tag in subset.keys() {
            if let Err(error) = strict.optional_bytes(*tag, 48) {
                outcome = Err(error);
                break;
            }
        }
        if outcome.is_ok() {
            outcome = strict.finish();
        }
        prop_assert_eq!(outcome.is_ok(), subset.len() == records.len());
    }
}
