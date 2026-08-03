#![allow(dead_code)] // Each fuzz binary uses a different subset of shared fixtures.

use std::collections::BTreeMap;

use p256::ecdsa::SigningKey;
use passkey_rp::{
    Challenge, CredentialBackupState, PasskeyRp, PublicKey, RelyingParty, StoredCredential,
};
use serde_cbor_2::value::Value;
use serde_json::json;
use sha2::{Digest, Sha256};

pub(crate) const CREDENTIAL_ID: &[u8] = b"fuzz-credential";

pub(crate) fn verifier() -> Option<PasskeyRp> {
    RelyingParty::new("example.com", "https://example.com")
        .ok()
        .map(PasskeyRp::new)
}

pub(crate) fn challenge() -> Option<Challenge> {
    Challenge::from_bytes([7; 32]).ok()
}

pub(crate) fn client_data(kind: &str, challenge: &Challenge) -> Option<Vec<u8>> {
    serde_json::to_vec(&json!({
        "type": kind,
        "challenge": challenge.to_base64url(),
        "origin": "https://example.com",
    }))
    .ok()
}

pub(crate) fn credential() -> Option<StoredCredential> {
    let signing_key = SigningKey::from_slice(&[3; 32]).ok()?;
    let encoded = signing_key.verifying_key().to_encoded_point(false);
    let x = encoded.x()?.to_vec();
    let y = encoded.y()?.to_vec();
    let mut map = BTreeMap::new();
    map.insert(Value::Integer(1), Value::Integer(2));
    map.insert(Value::Integer(3), Value::Integer(-7));
    map.insert(Value::Integer(-1), Value::Integer(1));
    map.insert(Value::Integer(-2), Value::Bytes(x));
    map.insert(Value::Integer(-3), Value::Bytes(y));
    let cose = serde_cbor_2::to_vec(&Value::Map(map)).ok()?;
    let public_key = PublicKey::from_cose_key(&cose).ok()?;
    StoredCredential::new(
        CREDENTIAL_ID,
        public_key,
        0,
        CredentialBackupState::NotEligible,
    )
    .ok()
}

pub(crate) fn valid_authenticator_data() -> Vec<u8> {
    let mut data = Vec::with_capacity(37);
    data.extend_from_slice(&Sha256::digest(b"example.com"));
    data.push(0x01 | 0x04);
    data.extend_from_slice(&1_u32.to_be_bytes());
    data
}
