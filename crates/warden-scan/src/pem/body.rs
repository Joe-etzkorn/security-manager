//! The base64 text of a PEM block: where it ends, how many bytes it encodes, and a reader of them.

#[cfg(test)]
mod tests;

use crate::base64::{Bytes, is_data};
use crate::units::{is_space, units};

/// The base64 text of a block, from its first unit to the `-` that ends it.
pub(super) struct Body<'t> {
    /// The text the block is in.
    text: &'t str,
    /// Byte offset of the body's first unit.
    start: usize,
    /// Byte offset of the `-` after the body: the start of the block's end boundary when the block
    /// is whole.
    pub(super) end: usize,
    /// Base64 characters in the body, padding aside.
    sextets: usize,
}

impl<'t> Body<'t> {
    /// The body that starts at byte `start` of `text`: base64 characters and then at most two `=`,
    /// with spaces, tabs and line breaks anywhere, up to a `-`. `None` when another unit comes
    /// first or the text ends, and when the characters are not a whole number of bytes: one past a
    /// multiple of four, or padding that does not complete a group of four.
    pub(super) fn read(text: &'t str, start: usize) -> Option<Self> {
        let mut sextets = 0_usize;
        let mut padding = 0_usize;
        for unit in units(text, start) {
            match unit.char {
                c if padding == 0 && is_data(c) => sextets += 1,
                '=' if padding < 2 => padding += 1,
                '-' => {
                    let whole =
                        sextets % 4 != 1 && (padding == 0 || (sextets + padding).is_multiple_of(4));
                    return whole.then_some(Self {
                        text,
                        start,
                        end: unit.at,
                        sextets,
                    });
                }
                c if is_space(c) => {}
                _ => return None,
            }
        }
        None
    }

    /// The number of bytes the body encodes.
    pub(super) const fn len(&self) -> usize {
        self.sextets / 4 * 3 + (self.sextets % 4).saturating_sub(1)
    }

    /// A reader of the bytes the body encodes.
    pub(super) fn bytes(&self) -> Bytes<'t> {
        Bytes::new(units(self.text, self.start), self.len())
    }
}
