use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};

use crate::{PasskeyError, encode_base64url};

/// Length, in bytes, of challenges created by [`Challenge::generate`].
pub const CHALLENGE_LENGTH: usize = 32;

const MIN_CHALLENGE_LENGTH: usize = 16;
const MAX_CHALLENGE_LENGTH: usize = 1024;

/// A validated `WebAuthn` challenge retained in server-side ceremony state.
///
/// Challenges contain between 16 and 1024 bytes. [`Challenge::generate`]
/// creates 32 random bytes. Cloning or serializing this value does not provide
/// expiration or replay protection; the caller must expire and consume each
/// challenge exactly once.
///
/// `Debug` output redacts the challenge bytes. Serde serialization uses the raw
/// byte sequence rather than its base64url representation.
#[derive(Clone, Eq, PartialEq, Hash, Serialize)]
pub struct Challenge(Vec<u8>);

impl fmt::Debug for Challenge {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Challenge")
            .field("value", &"[REDACTED]")
            .field("byte_length", &self.0.len())
            .finish()
    }
}

impl Challenge {
    /// Generates a new cryptographically random 32-byte challenge.
    ///
    /// # Errors
    ///
    /// Returns [`PasskeyError::Random`] if the operating system random source
    /// fails.
    pub fn generate() -> Result<Self, PasskeyError> {
        let mut bytes = vec![0; CHALLENGE_LENGTH];
        getrandom::fill(&mut bytes).map_err(|_| PasskeyError::Random)?;
        Self::from_bytes(bytes)
    }

    /// Builds a challenge from caller-provided bytes.
    ///
    /// This is intended for reconstructing trusted server-side ceremony state,
    /// not for accepting a challenge chosen by the browser.
    ///
    /// # Errors
    ///
    /// Returns [`PasskeyError::InvalidChallengeLength`] unless the input length
    /// is between 16 and 1024 bytes, inclusive.
    pub fn from_bytes(bytes: impl Into<Vec<u8>>) -> Result<Self, PasskeyError> {
        let bytes = bytes.into();
        if !(MIN_CHALLENGE_LENGTH..=MAX_CHALLENGE_LENGTH).contains(&bytes.len()) {
            return Err(PasskeyError::InvalidChallengeLength);
        }
        Ok(Self(bytes))
    }

    /// Borrows the raw challenge bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Encodes the challenge as unpadded base64url for `WebAuthn` JSON options.
    #[must_use]
    pub fn to_base64url(&self) -> String {
        encode_base64url(&self.0)
    }

    /// Consumes the challenge and returns its raw bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

impl AsRef<[u8]> for Challenge {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl TryFrom<Vec<u8>> for Challenge {
    type Error = PasskeyError;

    fn try_from(value: Vec<u8>) -> Result<Self, Self::Error> {
        Self::from_bytes(value)
    }
}

impl<'de> Deserialize<'de> for Challenge {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        Self::from_bytes(bytes).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::Challenge;

    #[test]
    fn challenge_generation_and_validation_are_bounded() {
        let challenge = Challenge::generate().expect("challenge should generate");
        assert_eq!(challenge.as_bytes().len(), 32);
        assert!(Challenge::from_bytes([0; 15]).is_err());
        assert!(Challenge::from_bytes([0; 16]).is_ok());
        assert!(Challenge::from_bytes(vec![0; 1024]).is_ok());
        assert!(matches!(
            Challenge::from_bytes(vec![0; 1025]),
            Err(crate::PasskeyError::InvalidChallengeLength)
        ));
    }

    #[test]
    fn challenge_deserialization_cannot_bypass_length_validation() {
        assert!(serde_json::from_str::<Challenge>("[]").is_err());
        assert!(serde_json::from_str::<Challenge>(&format!("{:?}", vec![0; 16])).is_ok());
    }

    #[test]
    fn challenge_debug_output_never_exposes_the_challenge() {
        let challenge = Challenge::from_bytes([211; 32]).expect("challenge should be valid");
        let debug = format!("{challenge:?}");

        assert!(debug.contains("[REDACTED]"));
        assert!(debug.contains("byte_length: 32"));
        assert!(!debug.contains("211"));
        assert!(!debug.contains(&challenge.to_base64url()));
    }
}
