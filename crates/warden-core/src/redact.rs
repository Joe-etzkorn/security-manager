//! Redaction of secret-bearing values for logs, errors, reports and the console.
//!
//! CLAUDE.md §3 principle 4: a value that may be a secret is shown, at most, as its first
//! [`KEEP_PREFIX`] and last [`KEEP_SUFFIX`] characters around a fixed [`MASK`]. That is
//! enough to recognise which token or key a finding is about (`ghp_****Xy`) and too little to
//! use it.
//!
//! Security decisions made here:
//!
//! - **Short values are masked completely.** Below [`MIN_PARTIAL_LEN`] characters, six kept
//!   characters would reveal too large a share of the value (most of a PIN or a short
//!   password), so the output is [`MASK`] alone.
//! - **The mask has a fixed width.** The output never encodes the length of the hidden part.
//! - **Characters, not bytes.** Lengths and kept parts count Unicode scalar values, so a
//!   multi-byte character is never split and the output is always valid UTF-8.
//! - **Kept characters are neutralised.** Control characters and Unicode bidirectional
//!   formatting characters among the kept ones are replaced by [`REPLACEMENT`]. A crafted
//!   value can therefore neither inject terminal escape sequences into the console nor
//!   reorder the surrounding text of a log line or report ("Trojan Source").
//! - **Some values have no partial form.** Seed phrases, passwords and PINs never use this
//!   type: their first four letters can identify a whole word (a BIP-39 word is fixed by its
//!   first four letters). Callers print [`MASK`] for them instead.
//!
//! Free text such as command lines, URLs and paths goes through [`text::TextRedactor`], which
//! finds the secret-bearing parts and applies these rules to them (D14).

use core::fmt;

pub mod text;

/// Number of characters kept from the start of a value of at least [`MIN_PARTIAL_LEN`]
/// characters.
pub const KEEP_PREFIX: usize = 4;

/// Number of characters kept from the end of a value of at least [`MIN_PARTIAL_LEN`]
/// characters.
pub const KEEP_SUFFIX: usize = 2;

/// Shortest value, in characters, that keeps a prefix and a suffix. Shorter values are shown
/// as [`MASK`] alone.
pub const MIN_PARTIAL_LEN: usize = 16;

/// Fixed text that replaces every hidden part of a value.
pub const MASK: &str = "****";

/// Character that replaces a kept control or bidirectional formatting character.
pub const REPLACEMENT: char = '?';

/// Display adapter that writes the redacted form of a value and never the value itself.
///
/// Both [`fmt::Display`] and [`fmt::Debug`] produce the redacted form, so the adapter can be
/// embedded in error types and `tracing` fields without leaking the value through `{:?}`.
/// Width, fill and alignment flags apply to the redacted form, which keeps table output
/// aligned.
///
/// ```
/// use warden_core::redact::Redacted;
///
/// let shown = format!("{}", Redacted::new("abcdefghijklmnopqrst"));
/// assert_eq!(shown, "abcd****st");
/// assert_eq!(format!("{}", Redacted::new("short value")), "****");
/// ```
#[derive(Clone, Copy)]
pub struct Redacted<'a> {
    value: &'a str,
}

impl<'a> Redacted<'a> {
    /// Wraps `value` so that formatting it shows only its redacted form.
    #[must_use]
    pub const fn new(value: &'a str) -> Self {
        Self { value }
    }

    /// Builds the redacted form.
    fn render(&self) -> String {
        // At most KEEP_PREFIX + KEEP_SUFFIX characters of up to 4 bytes each, plus the mask.
        let mut out = String::with_capacity(MASK.len() + 4 * (KEEP_PREFIX + KEEP_SUFFIX));
        let len = self.value.chars().count();
        if len < MIN_PARTIAL_LEN {
            out.push_str(MASK);
            return out;
        }
        out.extend(self.value.chars().take(KEEP_PREFIX).map(neutralise));
        out.push_str(MASK);
        // `len >= MIN_PARTIAL_LEN > KEEP_SUFFIX`, so the subtraction cannot saturate; the
        // saturating form only keeps the expression total.
        let suffix_start = len.saturating_sub(KEEP_SUFFIX);
        out.extend(self.value.chars().skip(suffix_start).map(neutralise));
        out
    }
}

impl fmt::Display for Redacted<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(&self.render())
    }
}

impl fmt::Debug for Redacted<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Redacted").field(&self.render()).finish()
    }
}

/// Returns the redacted form of `value`: its first [`KEEP_PREFIX`] and last [`KEEP_SUFFIX`]
/// characters around [`MASK`], or [`MASK`] alone when `value` has fewer than
/// [`MIN_PARTIAL_LEN`] characters.
///
/// ```
/// use warden_core::redact::{redact, MASK};
///
/// assert_eq!(redact("0123456789abcdefXY"), "0123****XY");
/// assert_eq!(redact("hunter2"), MASK);
/// ```
#[must_use]
pub fn redact(value: &str) -> String {
    Redacted::new(value).render()
}

/// Returns `true` for characters that must not be echoed: control characters (Unicode
/// category Cc, which includes ESC and the C1 controls) and the characters with the Unicode
/// `Bidi_Control` property.
#[must_use]
pub const fn is_unsafe_to_echo(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}

/// Replaces a character that is unsafe to echo with [`REPLACEMENT`].
const fn neutralise(c: char) -> char {
    if is_unsafe_to_echo(c) { REPLACEMENT } else { c }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn empty_value_is_fully_masked() {
        assert_eq!(redact(""), MASK);
    }

    #[test]
    fn value_below_threshold_is_fully_masked() {
        let value = "a".repeat(MIN_PARTIAL_LEN - 1);
        assert_eq!(redact(&value), MASK);
    }

    #[test]
    fn value_at_threshold_keeps_prefix_and_suffix() {
        assert_eq!(redact("abcdefghijklmnop"), "abcd****op");
    }

    #[test]
    fn long_value_keeps_only_prefix_and_suffix() {
        let value = format!("tok_{}_end", "x".repeat(200));
        assert_eq!(redact(&value), "tok_****nd");
    }

    #[test]
    fn length_is_counted_in_characters_not_bytes() {
        // 15 two-byte characters are 30 bytes but still below the threshold.
        let short = "\u{e9}".repeat(MIN_PARTIAL_LEN - 1);
        assert_eq!(redact(&short), MASK);

        let long = format!("\u{e9}\u{e8}\u{ea}\u{eb}{}\u{f6}\u{fc}", "a".repeat(10));
        assert_eq!(redact(&long), "\u{e9}\u{e8}\u{ea}\u{eb}****\u{f6}\u{fc}");
    }

    #[test]
    fn terminal_escape_in_kept_prefix_is_neutralised() {
        let value = format!("\u{1b}[2J{}", "a".repeat(20));
        assert_eq!(redact(&value), "?[2J****aa");
    }

    #[test]
    fn bidi_override_in_kept_suffix_is_neutralised() {
        let value = format!("{}\u{202E}x", "a".repeat(20));
        assert_eq!(redact(&value), "aaaa****?x");
    }

    #[test]
    fn every_bidi_control_character_is_unsafe() {
        let bidi = [
            '\u{061C}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}',
            '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
        ];
        for c in bidi {
            assert!(
                is_unsafe_to_echo(c),
                "U+{:04X} must be neutralised",
                u32::from(c)
            );
        }
    }

    #[test]
    fn ordinary_characters_are_safe() {
        for c in [
            'a',
            'Z',
            '0',
            '_',
            '-',
            '.',
            ' ',
            '\u{e9}',
            '\u{4e2d}',
            '\u{1F511}',
        ] {
            assert!(!is_unsafe_to_echo(c), "U+{:04X} is printable", u32::from(c));
        }
    }

    #[test]
    fn debug_never_shows_the_value() {
        let value = "abcdefghijklmnopqrstuvwxyz";
        let debug = format!("{:?}", Redacted::new(value));
        assert_eq!(debug, "Redacted(\"abcd****yz\")");
        assert!(!debug.contains("efgh"));
    }

    #[test]
    fn display_honours_width_and_alignment() {
        let value = "abcdefghijklmnopqrstuvwxyz";
        assert_eq!(format!("[{:>12}]", Redacted::new(value)), "[  abcd****yz]");
        assert_eq!(format!("[{:<6}]", Redacted::new("pin")), "[****  ]");
    }

    /// Strategy for values long enough to keep a prefix and a suffix.
    fn long_value() -> impl Strategy<Value = String> {
        proptest::collection::vec(any::<char>(), MIN_PARTIAL_LEN..256)
            .prop_map(|chars| chars.into_iter().collect())
    }

    proptest! {
        #[test]
        fn output_is_bounded_and_echo_safe(value in any::<String>()) {
            let out = redact(&value);
            let max = KEEP_PREFIX + MASK.chars().count() + KEEP_SUFFIX;
            prop_assert!(out.chars().count() <= max);
            prop_assert!(!out.chars().any(is_unsafe_to_echo));
        }

        #[test]
        fn short_values_are_always_fully_masked(
            chars in proptest::collection::vec(any::<char>(), 0..MIN_PARTIAL_LEN)
        ) {
            let value: String = chars.into_iter().collect();
            prop_assert_eq!(redact(&value), MASK);
        }

        #[test]
        fn long_values_show_neutralised_prefix_and_suffix(value in long_value()) {
            let chars: Vec<char> = value.chars().collect();
            let expected: String = chars[..KEEP_PREFIX]
                .iter()
                .copied()
                .map(neutralise)
                .chain(MASK.chars())
                .chain(chars[chars.len() - KEEP_SUFFIX..].iter().copied().map(neutralise))
                .collect();
            prop_assert_eq!(redact(&value), expected);
        }

        /// The hidden middle and the length never influence the output.
        #[test]
        fn hidden_part_does_not_influence_output(
            prefix in proptest::collection::vec(any::<char>(), KEEP_PREFIX),
            suffix in proptest::collection::vec(any::<char>(), KEEP_SUFFIX),
            first_middle in proptest::collection::vec(any::<char>(), 10..200),
            second_middle in proptest::collection::vec(any::<char>(), 10..200),
        ) {
            let build = |middle: &[char]| -> String {
                prefix.iter().chain(middle).chain(&suffix).collect()
            };
            prop_assert_eq!(redact(&build(&first_middle)), redact(&build(&second_middle)));
        }
    }
}
