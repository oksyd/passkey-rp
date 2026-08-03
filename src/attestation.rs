use std::collections::BTreeMap;

use serde_cbor_2::value::Value;

use crate::PasskeyError;
use crate::authenticator::AuthenticatorData;

const MAX_ATTESTATION_OBJECT_BYTES: usize = 1024 * 1024;

pub(crate) struct AttestationObject {
    pub(crate) auth_data: AuthenticatorData,
}

impl AttestationObject {
    pub(crate) fn parse_none(raw: &[u8]) -> Result<Self, PasskeyError> {
        if raw.len() > MAX_ATTESTATION_OBJECT_BYTES {
            return Err(PasskeyError::PayloadTooLarge);
        }
        let value: Value = serde_cbor_2::from_slice(raw).map_err(|_| PasskeyError::InvalidCbor)?;
        let map = match value {
            Value::Map(map) => map,
            _ => return Err(PasskeyError::InvalidCbor),
        };

        let format = expect_text(&map, "fmt")?;
        if format != "none" {
            return Err(PasskeyError::UnsupportedAttestationFormat);
        }
        let auth_data = AuthenticatorData::parse(expect_bytes(&map, "authData")?)?;

        match map.get(&Value::Text("attStmt".to_owned())) {
            Some(Value::Map(statement)) if statement.is_empty() => {}
            Some(Value::Map(_)) => return Err(PasskeyError::InvalidAttestationStatement),
            _ => return Err(PasskeyError::InvalidAttestationStatement),
        }

        Ok(Self { auth_data })
    }
}

fn expect_text<'a>(map: &'a BTreeMap<Value, Value>, key: &str) -> Result<&'a str, PasskeyError> {
    match map.get(&Value::Text(key.to_owned())) {
        Some(Value::Text(value)) => Ok(value),
        _ => Err(PasskeyError::InvalidCbor),
    }
}

fn expect_bytes<'a>(map: &'a BTreeMap<Value, Value>, key: &str) -> Result<&'a [u8], PasskeyError> {
    match map.get(&Value::Text(key.to_owned())) {
        Some(Value::Bytes(value)) => Ok(value),
        _ => Err(PasskeyError::InvalidCbor),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_cbor_2::value::Value;

    use super::AttestationObject;

    #[test]
    fn attestation_object_requires_map_shape() {
        assert!(matches!(
            AttestationObject::parse_none(&[0xf6]),
            Err(crate::PasskeyError::InvalidCbor)
        ));

        let mut map = BTreeMap::new();
        map.insert(
            Value::Text("fmt".to_owned()),
            Value::Text("none".to_owned()),
        );
        map.insert(
            Value::Text("attStmt".to_owned()),
            Value::Map(BTreeMap::new()),
        );
        let bytes = serde_cbor_2::to_vec(&Value::Map(map)).expect("map should encode");

        assert!(matches!(
            AttestationObject::parse_none(&bytes),
            Err(crate::PasskeyError::InvalidCbor)
        ));
    }

    #[test]
    fn none_attestation_requires_exact_format_and_empty_statement() {
        let mut map = BTreeMap::new();
        map.insert(
            Value::Text("fmt".to_owned()),
            Value::Text("packed".to_owned()),
        );
        map.insert(
            Value::Text("authData".to_owned()),
            Value::Bytes(vec![0; 37]),
        );
        map.insert(
            Value::Text("attStmt".to_owned()),
            Value::Map(BTreeMap::new()),
        );
        let packed = serde_cbor_2::to_vec(&Value::Map(map.clone())).expect("map should encode");
        assert!(matches!(
            AttestationObject::parse_none(&packed),
            Err(crate::PasskeyError::UnsupportedAttestationFormat)
        ));

        map.insert(
            Value::Text("fmt".to_owned()),
            Value::Text("none".to_owned()),
        );
        map.insert(
            Value::Text("attStmt".to_owned()),
            Value::Map(BTreeMap::from([(
                Value::Text("sig".to_owned()),
                Value::Bytes(vec![1]),
            )])),
        );
        let non_empty = serde_cbor_2::to_vec(&Value::Map(map)).expect("map should encode");
        assert!(matches!(
            AttestationObject::parse_none(&non_empty),
            Err(crate::PasskeyError::InvalidAttestationStatement)
        ));
    }

    #[test]
    fn attestation_object_enforces_payload_limit_at_the_boundary() {
        let exact = padded_none_attestation(super::MAX_ATTESTATION_OBJECT_BYTES);
        assert_eq!(exact.len(), super::MAX_ATTESTATION_OBJECT_BYTES);
        AttestationObject::parse_none(&exact).expect("maximum-sized attestation should parse");

        let oversized = vec![0; super::MAX_ATTESTATION_OBJECT_BYTES + 1];
        assert!(matches!(
            AttestationObject::parse_none(&oversized),
            Err(crate::PasskeyError::PayloadTooLarge)
        ));
    }

    #[test]
    fn none_attestation_rejects_non_map_statement() {
        let mut map = BTreeMap::new();
        map.insert(
            Value::Text("fmt".to_owned()),
            Value::Text("none".to_owned()),
        );
        map.insert(
            Value::Text("authData".to_owned()),
            Value::Bytes(valid_authenticator_data()),
        );
        map.insert(Value::Text("attStmt".to_owned()), Value::Null);
        let bytes = serde_cbor_2::to_vec(&Value::Map(map)).expect("map should encode");

        assert!(matches!(
            AttestationObject::parse_none(&bytes),
            Err(crate::PasskeyError::InvalidAttestationStatement)
        ));
    }

    fn padded_none_attestation(target: usize) -> Vec<u8> {
        let mut padding_length = target.saturating_sub(64);
        for _ in 0..8 {
            let mut map = BTreeMap::new();
            map.insert(
                Value::Text("fmt".to_owned()),
                Value::Text("none".to_owned()),
            );
            map.insert(
                Value::Text("authData".to_owned()),
                Value::Bytes(valid_authenticator_data()),
            );
            map.insert(
                Value::Text("attStmt".to_owned()),
                Value::Map(BTreeMap::new()),
            );
            map.insert(
                Value::Text("padding".to_owned()),
                Value::Bytes(vec![0; padding_length]),
            );
            let bytes = serde_cbor_2::to_vec(&Value::Map(map)).expect("map should encode");
            match bytes.len().cmp(&target) {
                std::cmp::Ordering::Equal => return bytes,
                std::cmp::Ordering::Less => padding_length += target - bytes.len(),
                std::cmp::Ordering::Greater => padding_length -= bytes.len() - target,
            }
        }
        panic!("padding should converge to the requested CBOR length");
    }

    fn valid_authenticator_data() -> Vec<u8> {
        let mut data = vec![0; 32];
        data.push(0x01);
        data.extend_from_slice(&0_u32.to_be_bytes());
        data
    }
}
