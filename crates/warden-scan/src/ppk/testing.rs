//! Key files made at test time for the tests of the PuTTY detector, laid out as PuTTYgen 0.81
//! writes them, their keys made of bytes from a label. No such key is anyone's.

use super::Version;
use crate::testing::{base64, filler, ssh_string};

/// The algorithms of the keys the tests make, as the first line and the public key name them, with
/// the bytes of the public key and of the private part before encryption, as PuTTYgen 0.81 wrote
/// keys of each algorithm.
pub(super) const ALGORITHMS: [(&str, usize, usize); 7] = [
    ("ssh-ed25519", 51, 36),
    ("ssh-ed448", 74, 61),
    ("ssh-rsa", 279, 660),
    ("ssh-dss", 818, 24),
    ("ecdsa-sha2-nistp256", 104, 37),
    ("ecdsa-sha2-nistp384", 136, 53),
    ("ecdsa-sha2-nistp521", 172, 69),
];

/// A key file made at test time.
#[derive(Clone, Debug)]
pub(super) struct Made {
    /// Its version.
    pub(super) version: Version,
    /// Whether it says its key is encrypted.
    pub(super) encrypted: bool,
    /// Its lines, without their line breaks.
    pub(super) lines: Vec<String>,
}

impl Made {
    /// A key file of `version` for a key of `algorithm`, encrypted or not, whose public key and
    /// private part have the sizes `ALGORITHMS` gives, made from `label`.
    pub(super) fn new(
        version: Version,
        encrypted: bool,
        (algorithm, public, private): (&str, usize, usize),
        label: &str,
    ) -> Self {
        let name = ssh_string(algorithm.as_bytes());
        let public = [
            name.clone(),
            filler(&format!("{label} public"), public - name.len()),
        ]
        .concat();
        let private = if encrypted {
            private.next_multiple_of(16)
        } else {
            private
        };
        let private = filler(&format!("{label} private"), private);
        Self::with(version, encrypted, algorithm, &public, &private, label)
    }

    /// A key file of `version` naming `algorithm`, encrypted or not, with `public` for its public
    /// key and `private` for its private part as the file holds it, and `label` for its comment.
    pub(super) fn with(
        version: Version,
        encrypted: bool,
        algorithm: &str,
        public: &[u8],
        private: &[u8],
        label: &str,
    ) -> Self {
        let number = match version {
            Version::Two => 2,
            Version::Three => 3,
        };
        let encryption = if encrypted { "aes256-cbc" } else { "none" };
        let mut lines = vec![
            format!("PuTTY-User-Key-File-{number}: {algorithm}"),
            format!("Encryption: {encryption}"),
            format!("Comment: {label}"),
        ];
        push_blob(&mut lines, "Public-Lines", public);
        if version == Version::Three && encrypted {
            lines.extend([
                "Key-Derivation: Argon2id".to_owned(),
                "Argon2-Memory: 8192".to_owned(),
                "Argon2-Passes: 21".to_owned(),
                "Argon2-Parallelism: 1".to_owned(),
                format!(
                    "Argon2-Salt: {}",
                    hex(&filler(&format!("{label} salt"), 16))
                ),
            ]);
        }
        push_blob(&mut lines, "Private-Lines", private);
        let mac = match version {
            Version::Two => 20,
            Version::Three => 32,
        };
        lines.push(format!(
            "Private-MAC: {}",
            hex(&filler(&format!("{label} mac"), mac))
        ));
        Self {
            version,
            encrypted,
            lines,
        }
    }

    /// The file's text: its lines, each but the last ended by `newline`.
    pub(super) fn text(&self, newline: &str) -> String {
        self.lines.join(newline)
    }

    /// The index of the first line that starts with `start`.
    pub(super) fn line(&self, start: &str) -> usize {
        self.lines
            .iter()
            .position(|line| line.starts_with(start))
            .unwrap()
    }

    /// The file with line `index` replaced by `line`.
    pub(super) fn replaced(&self, index: usize, line: &str) -> Self {
        let mut made = self.clone();
        made.lines[index] = line.to_owned();
        made
    }
}

/// Pushes the header `name` of `blob`, with its count of lines, and its lines of base64, of 64
/// characters but the last.
fn push_blob(lines: &mut Vec<String>, name: &str, blob: &[u8]) {
    let text = base64(blob);
    let chunks: Vec<String> = text
        .as_bytes()
        .chunks(64)
        .map(|chunk| String::from_utf8(chunk.to_vec()).unwrap())
        .collect();
    lines.push(format!("{name}: {}", chunks.len()));
    lines.extend(chunks);
}

/// `bytes` in lowercase hexadecimal, as PuTTYgen writes a salt and a MAC.
pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
