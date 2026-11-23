use std::fmt;

use serde::de::IgnoredAny;
use serde::{Deserialize, Deserializer};

use crate::{PasskeyError, decode_base64url};

pub(crate) const CLIENT_DATA_CREATE: &str = "webauthn.create";
pub(crate) const CLIENT_DATA_GET: &str = "webauthn.get";
const MAX_CLIENT_DATA_JSON_BYTES: usize = 16 * 1024;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CollectedClientData {
    #[serde(rename = "type")]
    type_: String,
    challenge: String,
    origin: String,
    #[serde(default)]
    cross_origin: Option<bool>,
    #[serde(
        default,
        rename = "topOrigin",
        deserialize_with = "deserialize_presence"
    )]
    top_origin_present: bool,
}

fn deserialize_presence<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    IgnoredAny::deserialize(deserializer).map(|_| true)
}

impl fmt::Debug for CollectedClientData {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CollectedClientData")
            .field("type", &self.type_)
            .field("challenge", &"[REDACTED]")
            .field("origin", &self.origin)
            .field("cross_origin", &self.cross_origin)
            .field("top_origin_present", &self.top_origin_present)
            .finish()
    }
}

#[derive(Clone, Eq, PartialEq)]
pub(crate) struct VerifiedClientData {
    raw: Vec<u8>,
}

impl fmt::Debug for VerifiedClientData {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VerifiedClientData")
            .field("raw", &"[REDACTED]")
            .field("byte_length", &self.raw.len())
            .finish()
    }
}

impl VerifiedClientData {
    pub(crate) fn verify(
        raw: &[u8],
        expected_type: &'static str,
        expected_challenge: &[u8],
        expected_origin: &str,
    ) -> Result<Self, PasskeyError> {
        if raw.len() > MAX_CLIENT_DATA_JSON_BYTES {
            return Err(PasskeyError::PayloadTooLarge);
        }
        let data: CollectedClientData =
            serde_json::from_slice(raw).map_err(|_| PasskeyError::InvalidJson)?;

        if data.type_ != expected_type {
            return Err(PasskeyError::InvalidClientDataType);
        }

        let challenge = decode_base64url(&data.challenge)?;
        if challenge.as_slice() != expected_challenge {
            return Err(PasskeyError::ChallengeMismatch);
        }

        if data.origin != expected_origin {
            return Err(PasskeyError::OriginMismatch);
        }

        if data.cross_origin.unwrap_or(false) || data.top_origin_present {
            return Err(PasskeyError::CrossOriginNotAllowed);
        }

        Ok(Self { raw: raw.to_vec() })
    }

    pub(crate) fn hash(&self) -> [u8; 32] {
        crate::crypto::sha256(&self.raw)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{CLIENT_DATA_CREATE, VerifiedClientData};
    use crate::encode_base64url;

    #[test]
    fn client_data_validates_challenge_origin_type_and_cross_origin() {
        let challenge = vec![7; 32];
        let raw = serde_json::to_vec(&json!({
            "type": "webauthn.create",
            "challenge": encode_base64url(&challenge),
            "origin": "https://example.com",
        }))
        .expect("json should encode");

        assert!(
            VerifiedClientData::verify(
                &raw,
                CLIENT_DATA_CREATE,
                &challenge,
                "https://example.com",
            )
            .is_ok()
        );

        let invalid_type = serde_json::to_vec(&json!({
            "type": "webauthn.get",
            "challenge": encode_base64url(&challenge),
            "origin": "https://example.com",
        }))
        .expect("json should encode");
        assert!(matches!(
            VerifiedClientData::verify(
                &invalid_type,
                CLIENT_DATA_CREATE,
                &challenge,
                "https://example.com",
            ),
            Err(crate::PasskeyError::InvalidClientDataType)
        ));

        let invalid_challenge = serde_json::to_vec(&json!({
            "type": "webauthn.create",
            "challenge": encode_base64url([8; 32]),
            "origin": "https://example.com",
        }))
        .expect("json should encode");
        assert!(matches!(
            VerifiedClientData::verify(
                &invalid_challenge,
                CLIENT_DATA_CREATE,
                &challenge,
                "https://example.com",
            ),
            Err(crate::PasskeyError::ChallengeMismatch)
        ));

        let invalid_origin = serde_json::to_vec(&json!({
            "type": "webauthn.create",
            "challenge": encode_base64url(&challenge),
            "origin": "https://evil.example",
        }))
        .expect("json should encode");
        assert!(matches!(
            VerifiedClientData::verify(
                &invalid_origin,
                CLIENT_DATA_CREATE,
                &challenge,
                "https://example.com",
            ),
            Err(crate::PasskeyError::OriginMismatch)
        ));

        let invalid_base64url = serde_json::to_vec(&json!({
            "type": "webauthn.create",
            "challenge": "***",
            "origin": "https://example.com",
        }))
        .expect("json should encode");
        assert!(matches!(
            VerifiedClientData::verify(
                &invalid_base64url,
                CLIENT_DATA_CREATE,
                &challenge,
                "https://example.com",
            ),
            Err(crate::PasskeyError::InvalidBase64Url)
        ));

        let cross_origin = serde_json::to_vec(&json!({
            "type": "webauthn.create",
            "challenge": encode_base64url(&challenge),
            "origin": "https://example.com",
            "crossOrigin": true,
        }))
        .expect("json should encode");
        assert!(matches!(
            VerifiedClientData::verify(
                &cross_origin,
                CLIENT_DATA_CREATE,
                &challenge,
                "https://example.com",
            ),
            Err(crate::PasskeyError::CrossOriginNotAllowed)
        ));

        for top_origin in [json!("https://top.example"), serde_json::Value::Null] {
            let top_origin = serde_json::to_vec(&json!({
                "type": "webauthn.create",
                "challenge": encode_base64url(&challenge),
                "origin": "https://example.com",
                "crossOrigin": false,
                "topOrigin": top_origin,
            }))
            .expect("json should encode");
            assert!(matches!(
                VerifiedClientData::verify(
                    &top_origin,
                    CLIENT_DATA_CREATE,
                    &challenge,
                    "https://example.com",
                ),
                Err(crate::PasskeyError::CrossOriginNotAllowed)
            ));
        }
    }

    #[test]
    fn client_data_rejects_oversized_json_before_parsing() {
        let oversized = vec![b' '; super::MAX_CLIENT_DATA_JSON_BYTES + 1];
        assert!(matches!(
            VerifiedClientData::verify(
                &oversized,
                CLIENT_DATA_CREATE,
                &[7; 32],
                "https://example.com",
            ),
            Err(crate::PasskeyError::PayloadTooLarge)
        ));

        assert!(matches!(
            VerifiedClientData::verify(
                b"{not-json}",
                CLIENT_DATA_CREATE,
                &[7; 32],
                "https://example.com",
            ),
            Err(crate::PasskeyError::InvalidJson)
        ));
    }

    #[test]
    fn parsed_and_verified_client_data_debug_output_redacts_challenge_material() {
        let sentinel = encode_base64url([193; 32]);
        let raw = serde_json::to_vec(&json!({
            "type": CLIENT_DATA_CREATE,
            "challenge": sentinel,
            "origin": "https://example.com",
        }))
        .expect("json should encode");
        let parsed: super::CollectedClientData =
            serde_json::from_slice(&raw).expect("client data should parse");
        let verified =
            VerifiedClientData::verify(&raw, CLIENT_DATA_CREATE, &[193; 32], "https://example.com")
                .expect("client data should verify");

        let debug = format!("{parsed:?} {verified:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains(&sentinel));
    }
}
