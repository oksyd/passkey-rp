use std::collections::BTreeMap;

use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use passkey_rp::{
    AuthenticationVerification, Challenge, CredentialBackupState, PasskeyError, PasskeyRp,
    PublicKey, RegistrationVerification, RelyingParty, StoredCredential, UserHandleVerification,
};
use serde_cbor_2::value::Value;
use serde_json::json;
use sha2::{Digest, Sha256};

#[test]
fn stored_credential_round_trips_through_serde() {
    let public_key = public_key();
    let cose = public_key.to_cose_key().expect("COSE should encode");
    assert_eq!(
        PublicKey::from_cose_key(&cose).expect("COSE should parse"),
        public_key
    );

    let credential_id = Vec::from_fn(256, |i| i as u8);
    let credential = StoredCredential::new(
        credential_id.as_slice(),
        public_key,
        3,
        CredentialBackupState::Eligible,
    )
    .expect("credential should be valid");
    let json = serde_json::to_value(&credential).expect("credential should serialize");
    assert_eq!(json["version"], 1);

    let decoded: StoredCredential =
        serde_json::from_value(json).expect("credential should deserialize");
    assert_eq!(decoded.credential_id(), credential_id);
    assert_eq!(decoded.sign_count(), 3);
    assert!(decoded.backup_eligible());
    assert!(!decoded.backup_state());
}

#[test]
fn registration_rejects_unsupported_attestation_format() {
    let relying_party =
        RelyingParty::new("example.com", "https://example.com").expect("RP should be valid");
    let verifier = PasskeyRp::new(relying_party);
    let challenge = Challenge::from_bytes([7; 32]).expect("challenge should be valid");
    let client_data = serde_json::to_vec(&json!({
        "type": "webauthn.create",
        "challenge": challenge.to_base64url(),
        "origin": "https://example.com",
    }))
    .expect("client data should encode");
    let attestation = attestation_object("packed");

    assert!(matches!(
        verifier.verify_registration(RegistrationVerification::new(
            &challenge,
            b"credential-id",
            &client_data,
            &attestation,
        )),
        Err(PasskeyError::UnsupportedAttestationFormat)
    ));
}

#[test]
fn registration_and_authentication_support_user_handle_modes() {
    let relying_party =
        RelyingParty::new("example.com", "https://example.com").expect("RP should be valid");
    let verifier = PasskeyRp::new(relying_party);
    let signing_key = SigningKey::from_slice(&[3; 32]).expect("test key should be valid");
    let credential_id = b"credential-id";

    let registration_challenge = Challenge::from_bytes([8; 32]).expect("challenge should be valid");
    let registration_client_data = client_data("webauthn.create", &registration_challenge);
    let attestation = none_attestation(&signing_key, credential_id);
    let registration = verifier
        .verify_registration(RegistrationVerification::new(
            &registration_challenge,
            credential_id,
            &registration_client_data,
            &attestation,
        ))
        .expect("registration should verify");

    let identified_challenge = Challenge::from_bytes([9; 32]).expect("challenge should be valid");
    let identified_client_data = client_data("webauthn.get", &identified_challenge);
    let identified_authenticator_data = authenticator_data(1);
    let identified_signature = sign_assertion(
        &signing_key,
        &identified_authenticator_data,
        &identified_client_data,
    );
    let identified = verifier
        .verify_authentication(AuthenticationVerification::new(
            &identified_challenge,
            credential_id,
            &identified_client_data,
            &identified_authenticator_data,
            &identified_signature,
            registration.credential(),
            UserHandleVerification::for_identified_user(b"user-handle", None),
        ))
        .expect("identified-user authentication should verify");
    assert_eq!(identified.credential().sign_count(), 1);

    let discoverable_challenge =
        Challenge::from_bytes([10; 32]).expect("challenge should be valid");
    let discoverable_client_data = client_data("webauthn.get", &discoverable_challenge);
    let discoverable_authenticator_data = authenticator_data(2);
    let discoverable_signature = sign_assertion(
        &signing_key,
        &discoverable_authenticator_data,
        &discoverable_client_data,
    );
    assert!(matches!(
        verifier.verify_authentication(AuthenticationVerification::new(
            &discoverable_challenge,
            credential_id,
            &discoverable_client_data,
            &discoverable_authenticator_data,
            &discoverable_signature,
            identified.credential(),
            UserHandleVerification::for_discoverable_credential(b"user-handle", None),
        )),
        Err(PasskeyError::UserHandleRequired)
    ));

    let discoverable = verifier
        .verify_authentication(AuthenticationVerification::new(
            &discoverable_challenge,
            credential_id,
            &discoverable_client_data,
            &discoverable_authenticator_data,
            &discoverable_signature,
            identified.credential(),
            UserHandleVerification::for_discoverable_credential(
                b"user-handle",
                Some(b"user-handle"),
            ),
        ))
        .expect("discoverable authentication should verify");
    assert_eq!(discoverable.credential().sign_count(), 2);
}

fn public_key() -> PublicKey {
    let signing_key = SigningKey::from_slice(&[3; 32]).expect("test key should be valid");
    public_key_for(&signing_key)
}

fn public_key_for(signing_key: &SigningKey) -> PublicKey {
    let point = signing_key.verifying_key().to_sec1_point(false);
    let mut map = BTreeMap::new();
    map.insert(Value::Integer(1), Value::Integer(2));
    map.insert(Value::Integer(3), Value::Integer(-7));
    map.insert(Value::Integer(-1), Value::Integer(1));
    map.insert(
        Value::Integer(-2),
        Value::Bytes(point.x().expect("x should exist").to_vec()),
    );
    map.insert(
        Value::Integer(-3),
        Value::Bytes(point.y().expect("y should exist").to_vec()),
    );
    let cose = serde_cbor_2::to_vec(&Value::Map(map)).expect("COSE should encode");
    PublicKey::from_cose_key(&cose).expect("COSE should parse")
}

fn attestation_object(format: &str) -> Vec<u8> {
    let mut map = BTreeMap::new();
    map.insert(
        Value::Text("fmt".to_owned()),
        Value::Text(format.to_owned()),
    );
    map.insert(Value::Text("authData".to_owned()), Value::Bytes(Vec::new()));
    map.insert(
        Value::Text("attStmt".to_owned()),
        Value::Map(BTreeMap::new()),
    );
    serde_cbor_2::to_vec(&Value::Map(map)).expect("attestation should encode")
}

fn none_attestation(signing_key: &SigningKey, credential_id: &[u8]) -> Vec<u8> {
    let mut auth_data = authenticator_data(0);
    auth_data[32] |= 0x40;
    auth_data.extend_from_slice(&[1; 16]);
    auth_data.extend_from_slice(
        &u16::try_from(credential_id.len())
            .expect("credential ID should fit")
            .to_be_bytes(),
    );
    auth_data.extend_from_slice(credential_id);
    auth_data.extend_from_slice(
        &public_key_for(signing_key)
            .to_cose_key()
            .expect("COSE should encode"),
    );

    let mut map = BTreeMap::new();
    map.insert(
        Value::Text("fmt".to_owned()),
        Value::Text("none".to_owned()),
    );
    map.insert(Value::Text("authData".to_owned()), Value::Bytes(auth_data));
    map.insert(
        Value::Text("attStmt".to_owned()),
        Value::Map(BTreeMap::new()),
    );
    serde_cbor_2::to_vec(&Value::Map(map)).expect("attestation should encode")
}

fn client_data(kind: &str, challenge: &Challenge) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "type": kind,
        "challenge": challenge.to_base64url(),
        "origin": "https://example.com",
    }))
    .expect("client data should encode")
}

fn authenticator_data(sign_count: u32) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&Sha256::digest(b"example.com"));
    data.push(0x01 | 0x04);
    data.extend_from_slice(&sign_count.to_be_bytes());
    data
}

fn sign_assertion(
    signing_key: &SigningKey,
    authenticator_data: &[u8],
    client_data_json: &[u8],
) -> Vec<u8> {
    let mut signed_data = authenticator_data.to_vec();
    signed_data.extend_from_slice(&Sha256::digest(client_data_json));
    let signature: Signature = signing_key.sign(&signed_data);
    signature.to_der().as_bytes().to_vec()
}
