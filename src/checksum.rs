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
