//! Keys made at test time for the tests of the PEM detector: the layouts of PKCS #8, PKCS #1,
//! SEC 1, OpenSSL's DSA format and OpenSSH's format, as their tools write them, filled with bytes
//! made from a label, in blocks wrapped as files and strings hold them. No such key is anyone's.

use sha2::{Digest as _, Sha256};

use super::Format;

/// The base64 alphabet.
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// `bytes` in base64, with padding.
pub(super) fn base64(bytes: &[u8]) -> String {
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let mut group = [0_u8; 3];
        group[..chunk.len()].copy_from_slice(chunk);
        let bits = (u32::from(group[0]) << 16) | (u32::from(group[1]) << 8) | u32::from(group[2]);
        for index in 0..4 {
            if index <= chunk.len() {
                let sextet = (bits >> (18 - 6 * index)) & 63;
                text.push(char::from(ALPHABET[sextet as usize]));
            } else {
                text.push('=');
            }
        }
    }
    text
}

/// `len` bytes made from `label`: SHA-256 digests of the label and a counter, end to end.
pub(super) fn filler(label: &str, len: usize) -> Vec<u8> {
    (0_u32..)
        .flat_map(|counter| Sha256::digest(format!("warden-scan test pem {label} {counter}")))
        .take(len)
        .collect()
}

/// A DER element: `tag`, the length of `content` in its shortest form, and `content`.
pub(super) fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let mut element = vec![tag];
    if len < 0x80 {
        element.push(u8::try_from(len).unwrap());
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|&byte| byte == 0)
            .collect();
        element.push(0x80 | u8::try_from(bytes.len()).unwrap());
        element.extend(bytes);
    }
    element.extend_from_slice(content);
    element
}

/// The DER elements `elements`, end to end.
fn concat(elements: &[Vec<u8>]) -> Vec<u8> {
    elements.concat()
}

/// A DER integer of `len` bytes made from `label`, positive as DER keys hold them.
fn integer(label: &str, len: usize) -> Vec<u8> {
    let mut value = filler(label, len);
    value[0] &= 0x7f;
    value[0] |= 0x40;
    tlv(0x02, &value)
}

/// The DER of a small integer.
fn small(value: u8) -> Vec<u8> {
    tlv(0x02, &[value])
}

/// The object identifiers the layouts name, as DER contents.
const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const SECP384R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
const PBKDF2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c];
const AES256_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];

/// The kinds of key the tests make, each laid out as its tool writes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    /// An Ed25519 key in PKCS #8, as `openssl genpkey -algorithm ed25519` writes it.
    Pkcs8Ed25519,
    /// A 2048-bit RSA key in PKCS #8, as `openssl genpkey` writes it.
    Pkcs8Rsa,
    /// A PKCS #8 key encrypted with PBES2 and AES-256-CBC, as `openssl pkcs8 -topk8` writes it.
    EncryptedPkcs8,
    /// A 2048-bit RSA key in PKCS #1.
    Rsa,
    /// The same, encrypted with AES-256-CBC under `Proc-Type` and `DEK-Info` headers.
    EncryptedRsa,
    /// A P-256 key in SEC 1, with its curve and public key.
    Ec,
    /// A P-384 key in SEC 1, whose sequence has a length in the long form of one byte.
    Ec384,
    /// A DSA key in OpenSSL's format.
    Dsa,
    /// An Ed25519 key in OpenSSH's format, not encrypted, as `ssh-keygen -t ed25519 -N ''` writes
    /// it.
    OpenSshEd25519,
    /// A 3072-bit RSA key in OpenSSH's format, not encrypted.
    OpenSshRsa,
    /// An Ed25519 key in OpenSSH's format, encrypted with `aes256-ctr` and `bcrypt`.
    EncryptedOpenSsh,
    /// An Ed25519 key in OpenSSH's format, encrypted with `chacha20-poly1305@openssh.com`, which
    /// appends a 16-byte tag.
    AeadOpenSsh,
}

/// Every kind.
pub(super) const KINDS: [Kind; 12] = [
    Kind::Pkcs8Ed25519,
    Kind::Pkcs8Rsa,
    Kind::EncryptedPkcs8,
    Kind::Rsa,
    Kind::EncryptedRsa,
    Kind::Ec,
    Kind::Ec384,
    Kind::Dsa,
    Kind::OpenSshEd25519,
    Kind::OpenSshRsa,
    Kind::EncryptedOpenSsh,
    Kind::AeadOpenSsh,
];

/// A key made at test time.
pub(super) struct Made {
    /// The label of its block.
    pub(super) label: &'static str,
    /// The headers of its block, if any.
    pub(super) headers: Vec<String>,
    /// Its bytes.
    pub(super) bytes: Vec<u8>,
    /// The format the detector must report.
    pub(super) format: Format,
    /// Whether the detector must report it encrypted.
    pub(super) encrypted: bool,
    /// The width of its base64 lines as its tool writes them.
    pub(super) width: usize,
    /// The bytes the detector decodes from the start: the bytes after them are never decoded.
    pub(super) fields: usize,
}

impl Kind {
    /// A key of this kind made from `label`.
    pub(super) fn make(self, label: &str) -> Made {
        let label = &format!("{self:?} {label}");
        let der = |name: &'static str, format, bytes: Vec<u8>, fields| Made {
            label: name,
            headers: Vec::new(),
            bytes,
            format,
            encrypted: false,
            width: 64,
            fields,
        };
        match self {
            Self::Pkcs8Ed25519 => der(
                "PRIVATE KEY",
                Format::Pkcs8,
                tlv(
                    0x30,
                    &concat(&[
                        small(0),
                        tlv(0x30, &tlv(0x06, ED25519)),
                        tlv(0x04, &tlv(0x04, &filler(label, 32))),
                    ]),
                ),
                5,
            ),
            Self::Pkcs8Rsa => der(
                "PRIVATE KEY",
                Format::Pkcs8,
                tlv(
                    0x30,
                    &concat(&[
                        small(0),
                        tlv(0x30, &concat(&[tlv(0x06, RSA_ENCRYPTION), tlv(0x05, &[])])),
                        tlv(0x04, &pkcs1(label)),
                    ]),
                ),
                7,
            ),
            Self::EncryptedPkcs8 => Made {
                encrypted: true,
                ..der(
                    "ENCRYPTED PRIVATE KEY",
                    Format::Pkcs8,
                    encrypted_pkcs8(label),
                    5,
                )
            },
            Self::Rsa => der("RSA PRIVATE KEY", Format::Rsa, pkcs1(label), 7),
            Self::EncryptedRsa => Made {
                headers: vec![
                    "Proc-Type: 4,ENCRYPTED".to_owned(),
                    format!(
                        "DEK-Info: AES-256-CBC,{}",
                        filler(&format!("{label} iv"), 16)
                            .iter()
                            .map(|byte| format!("{byte:02X}"))
                            .collect::<String>()
                    ),
                ],
                encrypted: true,
                fields: 0,
                ..der("RSA PRIVATE KEY", Format::Rsa, filler(label, 1200), 0)
            },
            Self::Ec => der(
                "EC PRIVATE KEY",
                Format::Ec,
                tlv(
                    0x30,
                    &concat(&[
                        small(1),
                        tlv(0x04, &filler(label, 32)),
                        tlv(0xa0, &tlv(0x06, PRIME256V1)),
                        tlv(
                            0xa1,
                            &tlv(0x03, &[&[0x00, 0x04][..], &filler(label, 64)].concat()),
                        ),
                    ]),
                ),
                5,
            ),
            Self::Ec384 => der(
                "EC PRIVATE KEY",
                Format::Ec,
                tlv(
                    0x30,
                    &concat(&[
                        small(1),
                        tlv(0x04, &filler(label, 48)),
                        tlv(0xa0, &tlv(0x06, SECP384R1)),
                        tlv(
                            0xa1,
                            &tlv(0x03, &[&[0x00, 0x04][..], &filler(label, 96)].concat()),
                        ),
                    ]),
                ),
                6,
            ),
            Self::Dsa => der(
                "DSA PRIVATE KEY",
                Format::Dsa,
                tlv(
                    0x30,
                    &concat(&[
                        small(0),
                        integer(&format!("{label} p"), 129),
                        integer(&format!("{label} q"), 21),
                        integer(&format!("{label} g"), 128),
                        integer(&format!("{label} y"), 128),
                        integer(&format!("{label} x"), 20),
                    ]),
                ),
                7,
            ),
            Self::OpenSshEd25519 => openssh_ed25519(label, "none", "none", &[], 8, &[]),
            Self::OpenSshRsa => {
                let public = concat(&[
                    ssh_string(b"ssh-rsa"),
                    ssh_string(&[0x01, 0x00, 0x01]),
                    ssh_string(&filler(&format!("{label} n"), 385)),
                ]);
                let private = padded(
                    &concat(&[
                        filler(&format!("{label} check"), 4).repeat(2),
                        ssh_string(b"ssh-rsa"),
                        ssh_string(&filler(&format!("{label} n"), 385)),
                        ssh_string(&[0x01, 0x00, 0x01]),
                        ssh_string(&filler(&format!("{label} d"), 384)),
                        ssh_string(&filler(&format!("{label} iqmp"), 193)),
                        ssh_string(&filler(&format!("{label} p"), 193)),
                        ssh_string(&filler(&format!("{label} q"), 193)),
                        ssh_string(b"user@host"),
                    ]),
                    8,
                );
                openssh("none", "none", &[], &public, &private, &[])
            }
            Self::EncryptedOpenSsh => {
                let options = concat(&[
                    ssh_string(&filler(label, 16)),
                    16_u32.to_be_bytes().to_vec(),
                ]);
                openssh_ed25519(label, "aes256-ctr", "bcrypt", &options, 16, &[])
            }
            Self::AeadOpenSsh => {
                let options = concat(&[
                    ssh_string(&filler(label, 16)),
                    16_u32.to_be_bytes().to_vec(),
                ]);
                let tag = filler(&format!("{label} tag"), 16);
                openssh_ed25519(
                    label,
                    "chacha20-poly1305@openssh.com",
                    "bcrypt",
                    &options,
                    8,
                    &tag,
                )
            }
        }
    }
}

/// The DER of a PKCS #8 key encrypted with PBES2, PBKDF2 and AES-256-CBC, made from `label`.
fn encrypted_pkcs8(label: &str) -> Vec<u8> {
    let kdf = tlv(
        0x30,
        &concat(&[
            tlv(0x06, PBKDF2),
            tlv(
                0x30,
                &concat(&[tlv(0x04, &filler(label, 8)), tlv(0x02, &[0x08, 0x00])]),
            ),
        ]),
    );
    let cipher = tlv(
        0x30,
        &concat(&[
            tlv(0x06, AES256_CBC),
            tlv(0x04, &filler(&format!("{label} iv"), 16)),
        ]),
    );
    let algorithm = tlv(
        0x30,
        &concat(&[tlv(0x06, PBES2), tlv(0x30, &concat(&[kdf, cipher]))]),
    );
    tlv(
        0x30,
        &concat(&[
            algorithm,
            tlv(0x04, &filler(&format!("{label} data"), 1232)),
        ]),
    )
}

/// The DER of an RSA key in PKCS #1, made from `label`.
fn pkcs1(label: &str) -> Vec<u8> {
    tlv(
        0x30,
        &concat(&[
            small(0),
            integer(&format!("{label} n"), 257),
            tlv(0x02, &[0x01, 0x00, 0x01]),
            integer(&format!("{label} d"), 256),
            integer(&format!("{label} p"), 129),
            integer(&format!("{label} q"), 129),
            integer(&format!("{label} dp"), 128),
            integer(&format!("{label} dq"), 128),
            integer(&format!("{label} qi"), 128),
        ]),
    )
}

/// An SSH string: a big-endian 32-bit length, then `bytes`.
pub(super) fn ssh_string(bytes: &[u8]) -> Vec<u8> {
    let mut string = u32::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
    string.extend_from_slice(bytes);
    string
}

/// `bytes` padded as OpenSSH pads a private part, with 1, 2, 3 and so on, to a multiple of `block`.
fn padded(bytes: &[u8], block: usize) -> Vec<u8> {
    let mut padded = bytes.to_vec();
    let mut next = 1_u8;
    while !padded.len().is_multiple_of(block) {
        padded.push(next);
        next += 1;
    }
    padded
}

/// An Ed25519 key in OpenSSH's format, made from `label`, with `cipher`, `kdf` and `options`, its
/// private part a multiple of `block` bytes long, and `tag` after it.
fn openssh_ed25519(
    label: &str,
    cipher: &str,
    kdf: &str,
    options: &[u8],
    block: usize,
    tag: &[u8],
) -> Made {
    let public = concat(&[
        ssh_string(b"ssh-ed25519"),
        ssh_string(&filler(&format!("{label} public"), 32)),
    ]);
    let encrypted = cipher != "none";
    let private = if encrypted {
        filler(&format!("{label} private"), 160)
    } else {
        padded(
            &concat(&[
                filler(&format!("{label} check"), 4).repeat(2),
                ssh_string(b"ssh-ed25519"),
                ssh_string(&filler(&format!("{label} public"), 32)),
                ssh_string(&filler(&format!("{label} private"), 64)),
                ssh_string(b"user@host"),
            ]),
            block,
        )
    };
    assert!(private.len().is_multiple_of(block));
    openssh(cipher, kdf, options, &public, &private, tag)
}

/// A key in OpenSSH's format with these parts: it is encrypted when `cipher` is not `none`.
fn openssh(
    cipher: &str,
    kdf: &str,
    options: &[u8],
    public: &[u8],
    private: &[u8],
    tag: &[u8],
) -> Made {
    let head = concat(&[
        super::MAGIC.to_vec(),
        ssh_string(cipher.as_bytes()),
        ssh_string(kdf.as_bytes()),
        ssh_string(options),
        1_u32.to_be_bytes().to_vec(),
        ssh_string(public),
    ]);
    // The last field the detector decodes is the length of the private part.
    let fields = head.len() + 4;
    Made {
        label: "OPENSSH PRIVATE KEY",
        headers: Vec::new(),
        bytes: concat(&[head, ssh_string(private), tag.to_vec()]),
        format: Format::OpenSsh,
        encrypted: cipher != "none",
        width: 70,
        fields,
    }
}

impl Made {
    /// The base64 of the key's bytes.
    pub(super) fn base64(&self) -> String {
        base64(&self.bytes)
    }

    /// The key's block as its tool writes it: lines of [`Made::width`] base64 characters ended by
    /// `newline`, after the headers and an empty line if it has headers, with no line break after
    /// the end boundary.
    pub(super) fn block(&self, newline: &str) -> String {
        self.block_with(&self.base64(), self.width, newline)
    }

    /// The key's block with `base64` for its base64 text, in lines of `width` characters ended by
    /// `newline`.
    pub(super) fn block_with(&self, base64: &str, width: usize, newline: &str) -> String {
        let mut block = format!("-----BEGIN {}-----{newline}", self.label);
        if !self.headers.is_empty() {
            for header in &self.headers {
                block.push_str(header);
                block.push_str(newline);
            }
            block.push_str(newline);
        }
        let characters: Vec<char> = base64.chars().collect();
        for line in characters.chunks(width.max(1)) {
            block.extend(line);
            block.push_str(newline);
        }
        block.push_str(&format!("-----END {}-----", self.label));
        block
    }

    /// The number of base64 characters, from the start, that encode the bytes the detector
    /// decodes: the characters after them may change without changing what it decodes.
    pub(super) fn decoded_characters(&self) -> usize {
        self.fields.div_ceil(3) * 4
    }
}
