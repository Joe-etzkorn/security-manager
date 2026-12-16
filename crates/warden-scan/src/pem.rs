//! Private keys in PEM blocks, as OpenSSL, OpenSSH and most libraries write them (UT-DET-pem and
//! UT-DET-ssh, `THREAT_MODEL.md` T13).
//!
//! A PEM block is a key's bytes in base64 between two boundary lines that name what they hold, as
//! in `-----BEGIN PRIVATE KEY-----`. Key files hold one (`id_ed25519`, `server.key`), and so do the
//! strings of configuration and credential files, with their line breaks escaped: the
//! `private_key` of a Google Cloud service account key, a key in a `.env` file or in Terraform
//! state. [`find`] reports the blocks that hold a private key, and whether a passphrase encrypts
//! it: anyone who copies a key that is not encrypted can use it at once, while an encrypted key
//! holds until its passphrase is guessed, offline and as fast as the copier's hardware allows.
//!
//! A finding holds the format of the key, whether it is encrypted and the place of its block,
//! never a character of the key.
//!
//! # Reading
//!
//! A block starts at `-----BEGIN `, one of these labels and `-----`:
//!
//! - `PRIVATE KEY`: PKCS #8, not encrypted.
//! - `ENCRYPTED PRIVATE KEY`: PKCS #8, encrypted.
//! - `RSA PRIVATE KEY`, `EC PRIVATE KEY` and `DSA PRIVATE KEY`: OpenSSL's traditional format,
//!   encrypted when its headers say so.
//! - `OPENSSH PRIVATE KEY`: OpenSSH's own format, encrypted when its cipher is not `none`.
//!
//! The base64 text of the key follows, with spaces, tabs and line breaks anywhere in it and at most
//! two `=` at its end, and the block ends at `-----END `, the same label and `-----`. A line break
//! or a tab may be escaped (`\n`, `\r\n`, `\t`), as in a JSON, YAML or C string or a `.env` value,
//! and so may `/` and `+` (`\/`, `\u002B`), as some JSON writers escape them; a block quoted twice
//! (`\\n`) reads as one quoted once. A block of the traditional format may open with headers, lines
//! of `Name: value` up to an empty line, and its key is encrypted when they hold
//! `Proc-Type: 4,ENCRYPTED`.
//!
//! The bytes must then have the layout of their format, which a truncated block, a placeholder or
//! other text does not have:
//!
//! - **PKCS #8 and the traditional format**: one DER sequence that fills the bytes and opens with
//!   the version, an integer 0 or 1, or with a sequence, the encryption algorithm, for an encrypted
//!   PKCS #8 key. The bytes of an encrypted key of the traditional format are ciphertext: their
//!   length must be a multiple of 8, the block of its ciphers.
//! - **OpenSSH's format**: `openssh-key-v1` and a zero byte, the name of the cipher, the name and
//!   options of the key derivation, a count of one key, the public key and the private part, a
//!   multiple of 8 bytes long, filling the bytes. An encrypted key may end with the 16-byte tag of
//!   an authenticated cipher (`chacha20-poly1305@openssh.com`, `aes256-gcm@openssh.com`).
//!
//! # Limits
//!
//! Not found (`THREAT_MODEL.md` §15.1, G25): blocks whose lines carry a prefix, such as a comment's
//! `#`, `//` or `*` or a quote's `>`; blocks cut into the pieces of a string concatenation in code
//! (`"…\n" +`) or with line breaks written another way, such as `&#10;` in XML or a `\` at the end
//! of a line; blocks base64-encoded as a whole, as the `client-key-data` of a kubeconfig file holds
//! a key; encrypted keys of the traditional format whose lines were joined, which loses the empty
//! line that ends their headers; and keys in other formats: PGP private key blocks, the SSH2 format
//! of ssh.com and binary files such as PKCS #12 (`.pfx`, `.p12`). PuTTY's key files have their own
//! detector, [`crate::ppk`]. Truncated blocks are not keys, and are not reported. Test keys that
//! projects publish in their sources are reported like any key, since anyone can use them
//! (`THREAT_MODEL.md` §15.2).
//!
//! # Memory
//!
//! The text belongs to the caller. The detector reads the base64 text in place and decodes only
//! the groups of three bytes that hold the fields it checks: the DER tag, length and version, or
//! OpenSSH's magic, the name of the cipher, the key count and the lengths of the parts. It passes
//! over every other byte without decoding it, the private part above all, and wipes the bytes it
//! decodes.

mod body;

#[cfg(test)]
mod testing;
#[cfg(test)]
mod tests;

use core::iter::Peekable;

use crate::base64::Bytes;
use crate::location::{Location, Positions};
use crate::units::{Units, is_space, units};
use body::Body;

/// The start of a block's begin boundary.
const BEGIN: &str = "-----BEGIN ";

/// The start of a block's end boundary.
const END: &str = "-----END ";

/// The end of a boundary, after its label.
const DASHES: &str = "-----";

/// The labels of the blocks that hold a private key: the format of each, and the layout of its
/// bytes.
const LABELS: [(&str, Format, Layout); 6] = [
    ("PRIVATE KEY", Format::Pkcs8, Layout::Der),
    ("ENCRYPTED PRIVATE KEY", Format::Pkcs8, Layout::EncryptedDer),
    ("RSA PRIVATE KEY", Format::Rsa, Layout::Traditional),
    ("EC PRIVATE KEY", Format::Ec, Layout::Traditional),
    ("DSA PRIVATE KEY", Format::Dsa, Layout::Traditional),
    ("OPENSSH PRIVATE KEY", Format::OpenSsh, Layout::OpenSsh),
];

/// The header that marks an encrypted key of the traditional format, spaces and tabs aside.
const ENCRYPTED: &str = "Proc-Type:4,ENCRYPTED";

/// Most lines of headers a block may have, the empty line that ends them included: OpenSSL writes
/// two headers.
const HEADER_LINES: usize = 8;

/// Most units a line of headers may have, its line break included. OpenSSL's are far shorter: a
/// `DEK-Info` that names `CAMELLIA-256-CBC` and its 32-digit IV has 59.
const HEADER_UNITS: usize = 256;

/// The block of the ciphers of the traditional format, and of OpenSSH's padding: the bytes they
/// encrypt and pad are a multiple of it.
const CIPHER_BLOCK: usize = 8;

/// The DER tag of a sequence.
const SEQUENCE: u8 = 0x30;

/// The DER tag of an integer.
const INTEGER: u8 = 0x02;

/// What OpenSSH's format opens with.
const MAGIC: &[u8] = b"openssh-key-v1\0";

/// The name of OpenSSH's cipher for a key that is not encrypted.
const NONE: &[u8] = b"none";

/// The bytes of the tag that OpenSSH's authenticated ciphers append to the private part.
const TAG: usize = 16;

/// A private key found in a text. It holds the key's format, whether it is encrypted and the place
/// of its block, never a character of the key, so it can be logged and reported as it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Key {
    /// How the key is written.
    pub format: Format,
    /// Whether a passphrase encrypts the key.
    pub encrypted: bool,
    /// From the first `-` of the block's begin boundary to the last `-` of its end boundary.
    pub location: Location,
}

/// How a key is written: the label of its block and the format of the bytes in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Format {
    /// `PRIVATE KEY` or `ENCRYPTED PRIVATE KEY`: PKCS #8 (RFC 5958), the format in which OpenSSL
    /// 1.0 and later, Java, .NET and most libraries write a key of any algorithm.
    Pkcs8,
    /// `RSA PRIVATE KEY`: an RSA key in PKCS #1 (RFC 8017), OpenSSL's traditional format.
    Rsa,
    /// `EC PRIVATE KEY`: an elliptic-curve key in SEC 1 (RFC 5915), OpenSSL's traditional format.
    Ec,
    /// `DSA PRIVATE KEY`: a DSA key in OpenSSL's traditional format.
    Dsa,
    /// `OPENSSH PRIVATE KEY`: OpenSSH's own format, in which `ssh-keygen` writes keys by default
    /// since OpenSSH 7.8.
    OpenSsh,
}

/// How the bytes of a block are laid out.
#[derive(Clone, Copy)]
enum Layout {
    /// A DER sequence that opens with the version: a PKCS #8 key, or a key of the traditional
    /// format.
    Der,
    /// A DER sequence that opens with the encryption algorithm: an encrypted PKCS #8 key.
    EncryptedDer,
    /// The traditional format: headers may say the key is encrypted; otherwise [`Layout::Der`].
    Traditional,
    /// OpenSSH's format.
    OpenSsh,
}

/// What the DER sequence of a key opens with.
#[derive(Clone, Copy)]
enum Opening {
    /// An integer 0 or 1: the version of PKCS #8, PKCS #1, SEC 1 or OpenSSL's DSA format.
    Version,
    /// A sequence: the encryption algorithm of an encrypted PKCS #8 key.
    Sequence,
}

/// Every private key in `text`, in text order. The keys do not overlap.
#[must_use]
pub fn find(text: &str) -> Vec<Key> {
    let mut keys = Vec::new();
    let mut positions = Positions::new(text);
    let mut from = 0;
    while let Some(start) = text
        .get(from..)
        .and_then(|rest| rest.find(BEGIN))
        .map(|found| from + found)
    {
        if let Some((format, encrypted, end)) = block(text, start) {
            keys.push(Key {
                format,
                encrypted,
                location: Location {
                    start,
                    end,
                    first: positions.of(start),
                    // The block ends with an ASCII `-`.
                    last: positions.of(end - 1),
                },
            });
            from = end;
        } else {
            from = start + BEGIN.len();
        }
    }
    keys
}

/// The block that starts at byte `start` of `text`, at a [`BEGIN`], when it holds a private key:
/// the key's format, whether it is encrypted, and the byte offset just past the block.
fn block(text: &str, start: usize) -> Option<(Format, bool, usize)> {
    let boundary = text.get(start + BEGIN.len()..)?;
    let &(label, format, layout) = LABELS.iter().find(|(label, ..)| {
        boundary
            .strip_prefix(label)
            .is_some_and(|rest| rest.starts_with(DASHES))
    })?;
    let inside = start + BEGIN.len() + label.len() + DASHES.len();
    let (encrypted, data) = match layout {
        Layout::Traditional => headers(text, inside)?,
        Layout::EncryptedDer => (true, inside),
        Layout::Der | Layout::OpenSsh => (false, inside),
    };
    let body = Body::read(text, data)?;
    let after = text
        .get(body.end..)?
        .strip_prefix(END)?
        .strip_prefix(label)?
        .strip_prefix(DASHES)?;
    let end = text.len() - after.len();
    let len = body.len();
    let mut bytes = body.bytes();
    let encrypted = match layout {
        Layout::Traditional if encrypted => {
            (len > 0 && len.is_multiple_of(CIPHER_BLOCK)).then_some(true)
        }
        Layout::Der | Layout::Traditional => sequence(&mut bytes, len, Opening::Version),
        Layout::EncryptedDer => sequence(&mut bytes, len, Opening::Sequence),
        Layout::OpenSsh => openssh(&mut bytes, len),
    }?;
    Some((format, encrypted, end))
}

/// The headers that may open a block of the traditional format at byte `inside` of `text`, after
/// its begin boundary and any spaces and line breaks: whether they say the key is encrypted, and
/// the byte offset of the base64 text after them. A first line without `:` is base64, and the
/// block has no headers; otherwise they end at an empty line, within [`HEADER_LINES`] lines.
fn headers(text: &str, inside: usize) -> Option<(bool, usize)> {
    let mut reading = units(text, inside).peekable();
    while reading.next_if(|unit| is_space(unit.char)).is_some() {}
    let first = reading.peek()?.at;
    let mut encrypted = match header_line(&mut reading) {
        Some(line) if line.colon => line.encrypted,
        _ => return Some((false, first)),
    };
    for _ in 1..HEADER_LINES {
        let line = header_line(&mut reading)?;
        if line.empty {
            return Some((encrypted, reading.peek().map_or(text.len(), |unit| unit.at)));
        }
        encrypted |= line.encrypted;
    }
    None
}

/// What a line of headers holds.
struct HeaderLine {
    /// Whether it holds a `:`, as a header does.
    colon: bool,
    /// Whether it holds nothing but spaces and tabs: the end of the headers.
    empty: bool,
    /// Whether it is [`ENCRYPTED`].
    encrypted: bool,
}

/// Reads a line of headers, with its line break, from `reading`. `None` when the text ends first
/// or the line runs past [`HEADER_UNITS`] units.
fn header_line(reading: &mut Peekable<Units<'_>>) -> Option<HeaderLine> {
    let mut colon = false;
    let mut empty = true;
    let mut expected = ENCRYPTED.chars();
    let mut matches = true;
    for _ in 0..HEADER_UNITS {
        let c = reading.next()?.char;
        if c == '\r' || c == '\n' {
            if c == '\r' {
                // A carriage return and a line feed end one line.
                reading.next_if(|unit| unit.char == '\n');
            }
            return Some(HeaderLine {
                colon,
                empty,
                encrypted: matches && expected.next().is_none(),
            });
        }
        if c != ' ' && c != '\t' {
            empty = false;
            colon |= c == ':';
            matches &= expected.next() == Some(c);
        }
    }
    None
}

/// Whether `bytes`, `len` of them, are one DER sequence that opens with `opening`: `Some(false)`
/// when they are, since a DER key is not encrypted unless its label says so.
fn sequence(bytes: &mut Bytes<'_>, len: usize, opening: Opening) -> Option<bool> {
    if bytes.byte(0)? != SEQUENCE {
        return None;
    }
    let first = bytes.byte(1)?;
    let (content, header) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        // The long form: the low bits count the bytes of the length. Keys need one to three; zero
        // is BER's indefinite length, which DER does not use.
        let count = usize::from(first & 0x7f);
        if !(1..=3).contains(&count) {
            return None;
        }
        let mut content = 0_usize;
        for index in 2..2 + count {
            content = (content << 8) | usize::from(bytes.byte(index)?);
        }
        (content, 2 + count)
    };
    if header + content != len {
        return None;
    }
    let opens = match opening {
        Opening::Version => {
            bytes.byte(header)? == INTEGER
                && bytes.byte(header + 1)? == 1
                && bytes.byte(header + 2)? <= 1
        }
        Opening::Sequence => bytes.byte(header)? == SEQUENCE,
    };
    opens.then_some(matches!(opening, Opening::Sequence))
}

/// Whether `bytes`, `len` of them, have the layout of OpenSSH's format, and if so whether the key
/// is encrypted.
fn openssh(bytes: &mut Bytes<'_>, len: usize) -> Option<bool> {
    for (index, &expected) in MAGIC.iter().enumerate() {
        if bytes.byte(index)? != expected {
            return None;
        }
    }
    let cipher = string(bytes, MAGIC.len(), len)?;
    let name = MAGIC.len() + 4;
    let encrypted = cipher != NONE.len()
        || NONE
            .iter()
            .enumerate()
            .any(|(index, &expected)| bytes.byte(name + index) != Some(expected));
    // The names of the cipher and the key derivation, the options of the key derivation, the
    // count of keys, the public key and the private part follow one another.
    let kdf = name + cipher;
    let options = past(bytes, kdf, len)?;
    let count = past(bytes, options, len)?;
    if bytes.u32(count)? != 1 {
        return None;
    }
    let public = count + 4;
    let private = past(bytes, public, len)?;
    let size = string(bytes, private, len)?;
    if size == 0 || !size.is_multiple_of(CIPHER_BLOCK) {
        return None;
    }
    // `string` keeps the private part within the bytes.
    let tail = len - (private + 4 + size);
    (tail == 0 || (encrypted && tail == TAG)).then_some(encrypted)
}

/// The length of the string at byte `offset` of `bytes`, `len` of them: a big-endian 32-bit length,
/// then that many bytes, which must end within them.
fn string(bytes: &mut Bytes<'_>, offset: usize, len: usize) -> Option<usize> {
    let size = usize::try_from(bytes.u32(offset)?).ok()?;
    (offset.checked_add(4)?.checked_add(size)? <= len).then_some(size)
}

/// The byte offset just past the string at byte `offset` of `bytes`, `len` of them.
fn past(bytes: &mut Bytes<'_>, offset: usize, len: usize) -> Option<usize> {
    Some(offset + 4 + string(bytes, offset, len)?)
}
