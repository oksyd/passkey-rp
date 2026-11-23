use std::{collections::BTreeMap, fmt};

use p256::Sec1Point;
use p256::ecdsa::VerifyingKey;
use serde::{Deserialize, Serialize};
use serde_cbor_2::de::Deserializer as CborDeserializer;
use serde_cbor_2::value::Value;

use crate::PasskeyError;

const MAX_COSE_KEY_BYTES: usize = 16 * 1024;

/// COSE algorithms accepted for credential public keys.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum CoseAlgorithm {
    /// ECDSA over P-256 with SHA-256.
    Es256,
}

impl CoseAlgorithm {
    /// Returns the algorithm identifier registered by COSE.
    #[must_use]
    pub fn id(self) -> i64 {
        match self {
            Self::Es256 => -7,
        }
    }
}

/// A validated `WebAuthn` credential public key.
///
/// Key material is intentionally opaque so callers cannot construct a value
/// that bypasses algorithm, curve, coordinate-length, or curve-point
/// validation. `Debug` output never includes key coordinates.
///
/// Serde deserialization repeats curve-point validation. For application
/// persistence, prefer serializing the containing [`crate::StoredCredential`],
/// whose wire representation is versioned.
#[derive(Clone, Eq, PartialEq)]
pub struct PublicKey {
    material: PublicKeyMaterial,
}

#[derive(Clone, Eq, PartialEq)]
enum PublicKeyMaterial {
    Es256 { x: [u8; 32], y: [u8; 32] },
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PublicKey")
            .field("algorithm", &self.algorithm())
            .field("material", &"[REDACTED]")
            .finish()
    }
}

impl PublicKey {
    /// Parses and validates a complete CBOR-encoded COSE key.
    ///
    /// Only EC2 keys using P-256 and ES256 are accepted. The input must contain
    /// exactly one key with no trailing CBOR value and may not exceed 16 KiB.
    ///
    /// # Errors
    ///
    /// Returns a [`PasskeyError`] when the CBOR is malformed, the key shape or
    /// curve point is invalid, the key type or algorithm is unsupported, the
    /// input has trailing data, or the size limit is exceeded.
    pub fn from_cose_key(input: &[u8]) -> Result<Self, PasskeyError> {
        if input.len() > MAX_COSE_KEY_BYTES {
            return Err(PasskeyError::PayloadTooLarge);
        }
        let (key, consumed) = Self::parse_cose_key_prefix(input)?;
        if consumed != input.len() {
            return Err(PasskeyError::InvalidPublicKey);
        }
        Ok(key)
    }

    /// Returns the validated credential key algorithm.
    #[must_use]
    pub fn algorithm(&self) -> CoseAlgorithm {
        match self.material {
            PublicKeyMaterial::Es256 { .. } => CoseAlgorithm::Es256,
        }
    }

    /// Encodes the validated key as a CBOR COSE key.
    ///
    /// # Errors
    ///
    /// Returns [`PasskeyError::InvalidCbor`] if serialization fails.
    pub fn to_cose_key(&self) -> Result<Vec<u8>, PasskeyError> {
        let mut map = BTreeMap::new();
        match &self.material {
            PublicKeyMaterial::Es256 { x, y } => {
                map.insert(Value::Integer(1), Value::Integer(2));
                map.insert(
                    Value::Integer(3),
                    Value::Integer(i128::from(CoseAlgorithm::Es256.id())),
                );
                map.insert(Value::Integer(-1), Value::Integer(1));
                map.insert(Value::Integer(-2), Value::Bytes(x.to_vec()));
                map.insert(Value::Integer(-3), Value::Bytes(y.to_vec()));
            }
        }
        serde_cbor_2::to_vec(&Value::Map(map)).map_err(|_| PasskeyError::InvalidCbor)
    }

    pub(crate) fn parse_cose_key_prefix(input: &[u8]) -> Result<(Self, usize), PasskeyError> {
        let mut deserializer = CborDeserializer::from_slice(input);
        let value = Value::deserialize(&mut deserializer).map_err(|_| PasskeyError::InvalidCbor)?;
        let consumed = deserializer.byte_offset();
        if consumed > MAX_COSE_KEY_BYTES {
            return Err(PasskeyError::PayloadTooLarge);
        }
        let map = as_map(&value)?;

        let kty = expect_i64(map, 1)?;
        if kty != 2 {
            return Err(PasskeyError::UnsupportedCoseKey);
        }

        let alg = expect_i64(map, 3)?;
        if alg != CoseAlgorithm::Es256.id() {
            return Err(PasskeyError::UnsupportedCoseAlgorithm);
        }

        let crv = expect_i64(map, -1)?;
        if crv != 1 {
            return Err(PasskeyError::UnsupportedCoseKey);
        }

        let x = expect_bytes(map, -2)?;
        let y = expect_bytes(map, -3)?;
        Ok((Self::es256(x, y)?, consumed))
    }

    fn es256(x: &[u8], y: &[u8]) -> Result<Self, PasskeyError> {
        let x = <[u8; 32]>::try_from(x).map_err(|_| PasskeyError::InvalidPublicKey)?;
        let y = <[u8; 32]>::try_from(y).map_err(|_| PasskeyError::InvalidPublicKey)?;
        VerifyingKey::from_sec1_point(&es256_point(&x, &y))
            .map_err(|_| PasskeyError::InvalidPublicKey)?;
        Ok(Self {
            material: PublicKeyMaterial::Es256 { x, y },
        })
    }

    pub(crate) fn verify(
        &self,
        message: &[&[u8]],
        der_signature: &[u8],
    ) -> Result<(), PasskeyError> {
        match &self.material {
            PublicKeyMaterial::Es256 { x, y } => {
                crate::crypto::verify_es256(&es256_point(x, y), message, der_signature)
            }
        }
    }
}

fn es256_point(x: &[u8; 32], y: &[u8; 32]) -> Sec1Point {
    Sec1Point::from_affine_coordinates(x.into(), y.into(), false)
}

impl<'de> Deserialize<'de> for PublicKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        enum Wire {
            Es256 { x: Vec<u8>, y: Vec<u8> },
        }

        match Wire::deserialize(deserializer)? {
            Wire::Es256 { x, y } => Self::es256(&x, &y).map_err(serde::de::Error::custom),
        }
    }
}

impl Serialize for PublicKey {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        #[derive(Serialize)]
        enum Wire<'a> {
            Es256 { x: &'a [u8; 32], y: &'a [u8; 32] },
        }

        match &self.material {
            PublicKeyMaterial::Es256 { x, y } => Wire::Es256 { x, y }.serialize(serializer),
        }
    }
}

fn as_map(value: &Value) -> Result<&BTreeMap<Value, Value>, PasskeyError> {
    match value {
        Value::Map(map) => Ok(map),
        _ => Err(PasskeyError::InvalidPublicKey),
    }
}

fn expect_i64(map: &BTreeMap<Value, Value>, key: i64) -> Result<i64, PasskeyError> {
    let value = map
        .get(&Value::Integer(i128::from(key)))
        .ok_or(PasskeyError::InvalidPublicKey)?;
    match value {
        Value::Integer(value) => i64::try_from(*value).map_err(|_| PasskeyError::InvalidPublicKey),
        _ => Err(PasskeyError::InvalidPublicKey),
    }
}

fn expect_bytes(map: &BTreeMap<Value, Value>, key: i64) -> Result<&[u8], PasskeyError> {
    let value = map
        .get(&Value::Integer(i128::from(key)))
        .ok_or(PasskeyError::InvalidPublicKey)?;
    match value {
        Value::Bytes(bytes) => Ok(bytes),
        _ => Err(PasskeyError::InvalidPublicKey),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::{Signature, SigningKey};
    use serde_cbor_2::value::Value;

    use super::PublicKey;

    pub(crate) fn test_signing_key() -> SigningKey {
        SigningKey::from_slice(&[3; 32]).expect("test key should be valid")
    }

    pub(crate) fn cose_key_for(signing_key: &SigningKey) -> Vec<u8> {
        serde_cbor_2::to_vec(&Value::Map(cose_key_map(signing_key)))
            .expect("COSE key should encode")
    }

    fn cose_key_map(signing_key: &SigningKey) -> BTreeMap<Value, Value> {
        let public = signing_key.verifying_key().to_sec1_point(false);
        let x = public.x().expect("x should exist").to_vec();
        let y = public.y().expect("y should exist").to_vec();
        let mut map = BTreeMap::new();
        map.insert(Value::Integer(1), Value::Integer(2));
        map.insert(Value::Integer(3), Value::Integer(-7));
        map.insert(Value::Integer(-1), Value::Integer(1));
        map.insert(Value::Integer(-2), Value::Bytes(x));
        map.insert(Value::Integer(-3), Value::Bytes(y));
        map
    }

    #[test]
    fn verifies_rfc6979_p256_sha256_signature() {
        // RFC 6979 A.2.5, message "sample", with the public key in COSE and signature in DER.
        let cose = crate::decode_base64url(concat!(
            "pQECAyYgASFYIGD-1LolWp0xyWHrdMY1bWjASbiSO2H6bOZpYi5g8p-2",
            "IlggeQP-EAi4vJmkGunpVii8ZPLxsgwtfp9Rd6PClNRGIpk",
        ))
        .expect("valid COSE key fixture");
        let signature = crate::decode_base64url(concat!(
            "MEYCIQDv1IsqrLao_RFA3ZzUXoHWnSyHe1aq-ZHDTQ6oTq83FgIh",
            "APfLHJQtZXxB1DbHobbin2Xz6QDbua_0Bk3Eqy-EOs2o",
        ))
        .expect("valid DER signature fixture");
        PublicKey::from_cose_key(&cose)
            .expect("valid P-256 key")
            .verify(&[b"sam", b"ple"], &signature)
            .expect("RFC signature should verify");
    }

    #[test]
    fn es256_cose_key_parses_and_verifies_der_signatures() {
        let signing_key = test_signing_key();
        let cose = cose_key_for(&signing_key);
        let public_key = PublicKey::from_cose_key(&cose).expect("COSE should parse");
        assert_eq!(public_key.to_cose_key().expect("COSE should encode"), cose);

        let data = b"authenticator-data-and-client-data-hash";
        let signature: Signature = signing_key.sign(data);
        public_key
            .verify(&[data], signature.to_der().as_bytes())
            .expect("signature should verify");

        assert!(matches!(
            public_key.verify(&[data], &signature.to_bytes()),
            Err(crate::PasskeyError::InvalidSignature)
        ));
        assert!(matches!(
            public_key.verify(&[b"tampered"], signature.to_der().as_bytes()),
            Err(crate::PasskeyError::InvalidSignature)
        ));
    }

    #[test]
    fn public_key_deserialization_rejects_invalid_curve_points() {
        let value = serde_json::json!({
            "Es256": { "x": vec![0; 32], "y": vec![0; 32] }
        });
        assert!(serde_json::from_value::<PublicKey>(value).is_err());
    }

    #[test]
    fn public_key_persistence_shape_remains_tagged_and_validated() {
        let public_key = PublicKey::from_cose_key(&cose_key_for(&test_signing_key()))
            .expect("COSE should parse");
        let value = serde_json::to_value(&public_key).expect("key should serialize");
        assert!(value["Es256"]["x"].is_array());
        assert!(value["Es256"]["y"].is_array());
        assert_eq!(
            serde_json::from_value::<PublicKey>(value).expect("key should deserialize"),
            public_key
        );
    }

    #[test]
    fn public_key_parser_rejects_trailing_cbor_data() {
        let mut cose = cose_key_for(&test_signing_key());
        cose.push(0xf6);
        assert!(matches!(
            PublicKey::from_cose_key(&cose),
            Err(crate::PasskeyError::InvalidPublicKey)
        ));
    }

    #[test]
    fn public_key_parser_rejects_oversized_input_before_decoding() {
        let oversized = vec![0; super::MAX_COSE_KEY_BYTES + 1];
        assert!(matches!(
            PublicKey::from_cose_key(&oversized),
            Err(crate::PasskeyError::PayloadTooLarge)
        ));
    }

    #[test]
    fn public_key_parser_rejects_invalid_cose_parameters() {
        let signing_key = test_signing_key();

        let mut map = cose_key_map(&signing_key);
        map.insert(Value::Integer(1), Value::Integer(1));
        assert!(matches!(
            PublicKey::from_cose_key(
                &serde_cbor_2::to_vec(&Value::Map(map)).expect("COSE should encode")
            ),
            Err(crate::PasskeyError::UnsupportedCoseKey)
        ));

        let mut map = cose_key_map(&signing_key);
        map.insert(Value::Integer(3), Value::Integer(-257));
        assert!(matches!(
            PublicKey::from_cose_key(
                &serde_cbor_2::to_vec(&Value::Map(map)).expect("COSE should encode")
            ),
            Err(crate::PasskeyError::UnsupportedCoseAlgorithm)
        ));

        let mut map = cose_key_map(&signing_key);
        map.insert(Value::Integer(-1), Value::Integer(2));
        assert!(matches!(
            PublicKey::from_cose_key(
                &serde_cbor_2::to_vec(&Value::Map(map)).expect("COSE should encode")
            ),
            Err(crate::PasskeyError::UnsupportedCoseKey)
        ));
    }

    #[test]
    fn public_key_parser_rejects_missing_or_invalid_coordinates() {
        let signing_key = test_signing_key();

        let mut missing = cose_key_map(&signing_key);
        missing.remove(&Value::Integer(-3));
        assert!(matches!(
            PublicKey::from_cose_key(
                &serde_cbor_2::to_vec(&Value::Map(missing)).expect("COSE should encode")
            ),
            Err(crate::PasskeyError::InvalidPublicKey)
        ));

        let mut short = cose_key_map(&signing_key);
        short.insert(Value::Integer(-2), Value::Bytes(vec![0; 31]));
        assert!(matches!(
            PublicKey::from_cose_key(
                &serde_cbor_2::to_vec(&Value::Map(short)).expect("COSE should encode")
            ),
            Err(crate::PasskeyError::InvalidPublicKey)
        ));

        let mut invalid_point = cose_key_map(&signing_key);
        invalid_point.insert(Value::Integer(-2), Value::Bytes(vec![0; 32]));
        invalid_point.insert(Value::Integer(-3), Value::Bytes(vec![0; 32]));
        assert!(matches!(
            PublicKey::from_cose_key(
                &serde_cbor_2::to_vec(&Value::Map(invalid_point)).expect("COSE should encode")
            ),
            Err(crate::PasskeyError::InvalidPublicKey)
        ));
    }

    #[test]
    fn public_key_parser_distinguishes_malformed_cbor_and_wrong_shape() {
        assert!(matches!(
            PublicKey::from_cose_key(&[0xff]),
            Err(crate::PasskeyError::InvalidCbor)
        ));
        assert!(matches!(
            PublicKey::from_cose_key(&[0x80]),
            Err(crate::PasskeyError::InvalidPublicKey)
        ));
    }
}
