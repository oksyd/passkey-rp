use std::fmt;

use serde::Deserialize as _;
use serde_cbor_2::{de::Deserializer as CborDeserializer, value::Value};

use crate::{PasskeyError, PublicKey};

const RP_ID_HASH_LENGTH: usize = 32;
const FLAGS_LENGTH: usize = 1;
const SIGN_COUNT_LENGTH: usize = 4;
const AAGUID_LENGTH: usize = 16;
const CREDENTIAL_ID_LENGTH_FIELD: usize = 2;
const MAX_AUTHENTICATOR_DATA_BYTES: usize = 128 * 1024;
pub(crate) const MAX_CREDENTIAL_ID_BYTES: usize = 1023;

const FLAG_USER_PRESENT: u8 = 0x01;
const FLAG_USER_VERIFIED: u8 = 0x04;
const FLAG_BACKUP_ELIGIBLE: u8 = 0x08;
const FLAG_BACKUP_STATE: u8 = 0x10;
const FLAG_ATTESTED_CREDENTIAL_DATA: u8 = 0x40;
const FLAG_EXTENSION_DATA: u8 = 0x80;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) struct AuthenticatorFlags {
    raw: u8,
}

impl AuthenticatorFlags {
    pub(crate) fn try_from_raw(raw: u8) -> Result<Self, PasskeyError> {
        let flags = Self { raw };
        // Reserved flag bits are intentionally ignored for forward compatibility.
        if flags.backup_state() && !flags.backup_eligible() {
            return Err(PasskeyError::InvalidAuthenticatorData);
        }
        Ok(flags)
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn raw(self) -> u8 {
        self.raw
    }

    #[must_use]
    pub(crate) fn user_present(self) -> bool {
        self.raw & FLAG_USER_PRESENT != 0
    }

    #[must_use]
    pub(crate) fn user_verified(self) -> bool {
        self.raw & FLAG_USER_VERIFIED != 0
    }

    #[must_use]
    pub(crate) fn backup_eligible(self) -> bool {
        self.raw & FLAG_BACKUP_ELIGIBLE != 0
    }

    #[must_use]
    pub(crate) fn backup_state(self) -> bool {
        self.raw & FLAG_BACKUP_STATE != 0
    }

    #[must_use]
    pub(crate) fn has_attested_credential_data(self) -> bool {
        self.raw & FLAG_ATTESTED_CREDENTIAL_DATA != 0
    }

    #[must_use]
    pub(crate) fn has_extension_data(self) -> bool {
        self.raw & FLAG_EXTENSION_DATA != 0
    }
}

#[derive(Clone, Eq, PartialEq)]
pub(crate) struct AttestedCredentialData {
    pub aaguid: [u8; AAGUID_LENGTH],
    pub credential_id: Vec<u8>,
    pub public_key: PublicKey,
}

impl fmt::Debug for AttestedCredentialData {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AttestedCredentialData")
            .field("aaguid", &"[REDACTED]")
            .field("credential_id", &"[REDACTED]")
            .field("credential_id_length", &self.credential_id.len())
            .field("public_key", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Eq, PartialEq)]
pub(crate) struct AuthenticatorData {
    pub rp_id_hash: [u8; RP_ID_HASH_LENGTH],
    pub flags: AuthenticatorFlags,
    pub sign_count: u32,
    pub attested_credential_data: Option<AttestedCredentialData>,
    pub extension_data: Vec<u8>,
}

impl fmt::Debug for AuthenticatorData {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthenticatorData")
            .field("rp_id_hash", &"[REDACTED]")
            .field("flags", &self.flags)
            .field("sign_count", &self.sign_count)
            .field("attested_credential_data", &self.attested_credential_data)
            .field("extension_data", &"[REDACTED]")
            .field("extension_data_length", &self.extension_data.len())
            .finish()
    }
}

impl AuthenticatorData {
    pub(crate) fn parse(raw: &[u8]) -> Result<Self, PasskeyError> {
        if raw.len() > MAX_AUTHENTICATOR_DATA_BYTES {
            return Err(PasskeyError::PayloadTooLarge);
        }
        let mut input = raw;
        let rp_id_hash = take_array::<RP_ID_HASH_LENGTH>(&mut input)?;
        let flags = AuthenticatorFlags::try_from_raw(take_array::<FLAGS_LENGTH>(&mut input)?[0])?;
        let sign_count = u32::from_be_bytes(take_array::<SIGN_COUNT_LENGTH>(&mut input)?);

        let attested_credential_data = if flags.has_attested_credential_data() {
            Some(parse_attested_credential_data(&mut input, flags)?)
        } else {
            None
        };

        let extension_data = if flags.has_extension_data() {
            validate_extension_data(input)?;
            input.to_vec()
        } else {
            if !input.is_empty() {
                return Err(PasskeyError::InvalidAuthenticatorData);
            }
            Vec::new()
        };

        Ok(Self {
            rp_id_hash,
            flags,
            sign_count,
            attested_credential_data,
            extension_data,
        })
    }

    pub(crate) fn require_user_presence(&self) -> Result<(), PasskeyError> {
        if self.flags.user_present() {
            Ok(())
        } else {
            Err(PasskeyError::UserPresenceRequired)
        }
    }

    pub(crate) fn require_user_verification(&self) -> Result<(), PasskeyError> {
        if self.flags.user_verified() {
            Ok(())
        } else {
            Err(PasskeyError::UserVerificationRequired)
        }
    }
}

fn validate_extension_data(input: &[u8]) -> Result<(), PasskeyError> {
    if input.is_empty() {
        return Err(PasskeyError::InvalidAuthenticatorData);
    }
    let mut deserializer = CborDeserializer::from_slice(input);
    let value = Value::deserialize(&mut deserializer)
        .map_err(|_| PasskeyError::InvalidAuthenticatorData)?;
    if deserializer.byte_offset() != input.len() || !matches!(value, Value::Map(_)) {
        return Err(PasskeyError::InvalidAuthenticatorData);
    }
    Ok(())
}

fn parse_attested_credential_data(
    input: &mut &[u8],
    flags: AuthenticatorFlags,
) -> Result<AttestedCredentialData, PasskeyError> {
    let aaguid = take_array::<AAGUID_LENGTH>(input)?;
    let credential_id_length = u16::from_be_bytes(take_array::<CREDENTIAL_ID_LENGTH_FIELD>(input)?);
    let credential_id = take(input, usize::from(credential_id_length))?.to_vec();
    if credential_id.is_empty() {
        return Err(PasskeyError::EmptyCredentialId);
    }
    if credential_id.len() > MAX_CREDENTIAL_ID_BYTES {
        return Err(PasskeyError::CredentialIdTooLarge);
    }

    let (public_key, consumed) = PublicKey::parse_cose_key_prefix(input)?;
    let _ = take(input, consumed)?;

    if !flags.has_extension_data() && !input.is_empty() {
        return Err(PasskeyError::InvalidAuthenticatorData);
    }

    Ok(AttestedCredentialData {
        aaguid,
        credential_id,
        public_key,
    })
}

fn take<'a>(input: &mut &'a [u8], length: usize) -> Result<&'a [u8], PasskeyError> {
    if input.len() < length {
        return Err(PasskeyError::InvalidAuthenticatorData);
    }
    let (head, tail) = input.split_at(length);
    *input = tail;
    Ok(head)
}

fn take_array<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], PasskeyError> {
    let bytes = take(input, N)?;
    let mut out = [0; N];
    out.copy_from_slice(bytes);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_cbor_2::value::Value;

    use super::{AuthenticatorData, FLAG_ATTESTED_CREDENTIAL_DATA, FLAG_USER_PRESENT};

    #[test]
    fn authenticator_data_rejects_truncated_fixed_fields() {
        assert!(matches!(
            AuthenticatorData::parse(&[0; 36]),
            Err(crate::PasskeyError::InvalidAuthenticatorData)
        ));
    }

    #[test]
    fn authenticator_data_requires_attested_payload_when_flag_is_set() {
        let mut raw = Vec::new();
        raw.extend_from_slice(&[0; 32]);
        raw.push(FLAG_USER_PRESENT | FLAG_ATTESTED_CREDENTIAL_DATA);
        raw.extend_from_slice(&0u32.to_be_bytes());

        assert!(matches!(
            AuthenticatorData::parse(&raw),
            Err(crate::PasskeyError::InvalidAuthenticatorData)
        ));
    }

    #[test]
    fn authenticator_data_rejects_invalid_backup_flag_combination() {
        let mut raw = Vec::new();
        raw.extend_from_slice(&[0; 32]);
        raw.push(FLAG_USER_PRESENT | super::FLAG_BACKUP_STATE);
        raw.extend_from_slice(&0u32.to_be_bytes());

        assert!(matches!(
            AuthenticatorData::parse(&raw),
            Err(crate::PasskeyError::InvalidAuthenticatorData)
        ));
    }

    #[test]
    fn authenticator_data_ignores_reserved_flag_bits() {
        let mut raw = Vec::new();
        raw.extend_from_slice(&[0; 32]);
        raw.push(FLAG_USER_PRESENT | 0x02);
        raw.extend_from_slice(&0u32.to_be_bytes());

        assert!(AuthenticatorData::parse(&raw).is_ok());
    }

    #[test]
    fn authenticator_data_validates_extension_cbor_shape() {
        let mut raw = Vec::new();
        raw.extend_from_slice(&[0; 32]);
        raw.push(FLAG_USER_PRESENT | super::FLAG_EXTENSION_DATA);
        raw.extend_from_slice(&0u32.to_be_bytes());
        raw.push(0xf6);
        assert!(matches!(
            AuthenticatorData::parse(&raw),
            Err(crate::PasskeyError::InvalidAuthenticatorData)
        ));

        raw.pop();
        raw.push(0xa0);
        assert!(AuthenticatorData::parse(&raw).is_ok());

        raw[32] = FLAG_USER_PRESENT;
        assert!(matches!(
            AuthenticatorData::parse(&raw),
            Err(crate::PasskeyError::InvalidAuthenticatorData)
        ));
    }

    #[test]
    fn authenticator_data_enforces_payload_limit_at_the_boundary() {
        const FIXED_LENGTH: usize = 37;
        const MAP_AND_BYTE_STRING_OVERHEAD: usize = 7;
        let filler_length =
            super::MAX_AUTHENTICATOR_DATA_BYTES - FIXED_LENGTH - MAP_AND_BYTE_STRING_OVERHEAD;
        let extension = serde_cbor_2::to_vec(&Value::Map(BTreeMap::from([(
            Value::Integer(0),
            Value::Bytes(vec![0; filler_length]),
        )])))
        .expect("extension should encode");
        assert_eq!(
            extension.len(),
            filler_length + MAP_AND_BYTE_STRING_OVERHEAD
        );

        let mut raw = vec![0; 32];
        raw.push(FLAG_USER_PRESENT | super::FLAG_EXTENSION_DATA);
        raw.extend_from_slice(&0_u32.to_be_bytes());
        raw.extend_from_slice(&extension);
        assert_eq!(raw.len(), super::MAX_AUTHENTICATOR_DATA_BYTES);
        AuthenticatorData::parse(&raw).expect("maximum-sized authenticator data should parse");

        raw.push(0);
        assert!(matches!(
            AuthenticatorData::parse(&raw),
            Err(crate::PasskeyError::PayloadTooLarge)
        ));
    }
}
