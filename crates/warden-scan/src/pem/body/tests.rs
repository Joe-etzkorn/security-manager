//! The base64 body of a PEM block: where it ends, the bytes it counts, and the bytes it gives.

use super::*;

/// The number of bytes of the body at the start of `text`, if it is one.
fn len(text: &str) -> Option<usize> {
    Body::read(text, 0).map(|body| body.len())
}

#[test]
fn a_body_counts_the_bytes_of_its_base64() {
    assert_eq!(len("-"), Some(0));
    assert_eq!(len("QUJD-"), Some(3));
    assert_eq!(len("QUI=-"), Some(2));
    assert_eq!(len("QQ==-"), Some(1));
    assert_eq!(len("QUI-"), Some(2));
    assert_eq!(len("QQ-"), Some(1));
    assert_eq!(len("QUJDREVG-"), Some(6));
    assert_eq!(len("QU JD\n\tRE\r\nVG -"), Some(6));
    assert_eq!(len("QUJD\\nREVG\\r\\n-"), Some(6));
    assert_eq!(len("QU\\u002BD\\/EVG-"), Some(6));
    assert_eq!(len("QQ= =\n-"), Some(1));
}

#[test]
fn a_body_ends_at_a_dash_and_its_end_is_there() {
    let text = "QUJD\n-----END";
    assert_eq!(Body::read(text, 0).map(|body| body.end), Some(5));
    let escaped = "QUJD\\n-----END";
    assert_eq!(Body::read(escaped, 0).map(|body| body.end), Some(6));
}

#[test]
fn a_body_that_is_no_whole_number_of_bytes_is_not_one() {
    for text in [
        "Q-", "QUJDR-", "QQ=-", "QUI==-", "QQ===-", "QUJD=-", "QUJD==-", "=-", "==-",
    ] {
        assert_eq!(len(text), None, "{text}");
    }
}

#[test]
fn a_body_holds_nothing_but_base64_padding_and_spaces() {
    for text in [
        "QUJD",
        "",
        "QU@D-",
        "QU.D-",
        "QUJD:-",
        "QQ==QQ==-",
        "QQ==Q-",
        "QU\\x41D-",
        "QUJ\u{e9}-",
        // At most two `=`, even when more would fill a group of four.
        "QUJD====-",
        "QQ======-",
    ] {
        assert_eq!(len(text), None, "{text}");
    }
}

#[test]
fn an_escaped_dash_ends_a_body_at_its_escape() {
    let text = "QUJD\\u002D----END";
    assert_eq!(Body::read(text, 0).map(|body| body.end), Some(4));
}

#[test]
fn a_body_gives_the_bytes_it_counts() {
    let body = Body::read("QUJD\nREVG\\nR0g=-", 0).unwrap();
    assert_eq!(body.len(), 8);
    let mut bytes = body.bytes();
    assert_eq!(bytes.byte(7), Some(b'H'));
    assert_eq!(bytes.byte(8), None);
}
