//! Address normalization and EIP-55 mixed-case casing.

use crate::keccak::keccak256;
use std::fmt;

/// Problems found while normalizing an address.
#[derive(Debug, PartialEq, Eq)]
pub enum AddressError {
    /// Nothing but whitespace was supplied.
    Empty,
    /// The body was not exactly 40 hex digits long.
    BadLength(usize),
    /// A character outside `0-9a-fA-F` appeared in the body.
    BadCharacter(char),
}

impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AddressError::Empty => write!(f, "address is empty"),
            AddressError::BadLength(found) => write!(f, "expected 40 hex digits, found {found}"),
            AddressError::BadCharacter(found) => write!(f, "not a hex digit: {found:?}"),
        }
    }
}

impl std::error::Error for AddressError {}

/// Drops an optional `0x` prefix, validates the body, and returns lowercase hex.
pub fn normalize(input: &str) -> Result<String, AddressError> {
    let trimmed = input.trim();
    let body = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    if body.is_empty() {
        return Err(AddressError::Empty);
    }
    if body.len() != 40 {
        return Err(AddressError::BadLength(body.len()));
    }
    for character in body.chars() {
        if !character.is_ascii_hexdigit() {
            return Err(AddressError::BadCharacter(character));
        }
    }
    Ok(body.to_ascii_lowercase())
}

/// Returns the EIP-55 form of `input`, always prefixed with `0x`.
pub fn checksum(input: &str) -> Result<String, AddressError> {
    let lower = normalize(input)?;
    let digest = keccak256(lower.as_bytes());
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (index, character) in lower.chars().enumerate() {
        let byte = digest[index / 2];
        let nibble = if index % 2 == 0 { byte >> 4 } else { byte & 0x0f };
        if nibble >= 8 {
            out.push(character.to_ascii_uppercase());
        } else {
            out.push(character);
        }
    }
    Ok(out)
}

/// Reports whether `input` already carries the correct casing.
///
/// Input without the `0x` prefix always reports `false`, since the prefix is
/// part of what gets compared.
pub fn is_checksummed(input: &str) -> Result<bool, AddressError> {
    let trimmed = input.trim();
    Ok(trimmed == checksum(trimmed)?)
}

#[cfg(test)]
mod tests {
    use super::{checksum, is_checksummed, normalize, AddressError};

    const VECTORS: [(&str, &str); 4] = [
        (
            "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed",
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
        ),
        (
            "0xfb6916095ca1df60bb79ce92ce3ea74c37c5d359",
            "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
        ),
        (
            "0xdbf03b407c01e7cd3cbea99509d93f8dddc8c6fb",
            "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
        ),
        (
            "0xd1220a0cf47c7b9be7a2e6ba89f429762e7b9adb",
            "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
        ),
    ];

    #[test]
    fn matches_published_vectors() {
        for (lower, mixed) in VECTORS {
            assert_eq!(checksum(lower).unwrap(), mixed);
        }
    }

    #[test]
    fn accepts_missing_prefix() {
        let out = checksum("fb6916095ca1df60bb79ce92ce3ea74c37c5d359").unwrap();
        assert_eq!(out, "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359");
    }

    #[test]
    fn normalizes_mixed_case_input() {
        let mixed = "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359";
        assert_eq!(
            normalize(mixed).unwrap(),
            "fb6916095ca1df60bb79ce92ce3ea74c37c5d359"
        );
        assert!(is_checksummed(mixed).unwrap());
    }

    #[test]
    fn all_lowercase_is_not_checksummed() {
        let flat = "0xfb6916095ca1df60bb79ce92ce3ea74c37c5d359";
        assert!(!is_checksummed(flat).unwrap());
    }

    #[test]
    fn rejects_short_bodies() {
        assert_eq!(normalize("0xabc"), Err(AddressError::BadLength(3)));
    }

    #[test]
    fn rejects_non_hex_characters() {
        let bad = "0xfb6916095ca1df60bb79ce92ce3ea74c37c5d35z";
        assert_eq!(normalize(bad), Err(AddressError::BadCharacter('z')));
    }

    #[test]
    fn error_messages_stay_readable() {
        assert_eq!(AddressError::Empty.to_string(), "address is empty");
        assert_eq!(
            AddressError::BadLength(7).to_string(),
            "expected 40 hex digits, found 7"
        );
        assert_eq!(
            AddressError::BadCharacter('q').to_string(),
            "not a hex digit: 'q'"
        );
    }

    #[test]
    fn prefixless_input_never_verifies() {
        let bare = "fB6916095ca1df60bB79Ce92cE3Ea74c37c5d359";
        assert!(!is_checksummed(bare).unwrap());
    }
}
