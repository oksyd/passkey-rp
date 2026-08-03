#![no_main]

use libfuzzer_sys::fuzz_target;
use passkey_rp::RegistrationVerification;

mod support;

fuzz_target!(|attestation_object: &[u8]| {
    let (Some(verifier), Some(challenge)) = (support::verifier(), support::challenge()) else {
        return;
    };
    let Some(client_data) = support::client_data("webauthn.create", &challenge) else {
        return;
    };

    let request = RegistrationVerification::new(
        &challenge,
        support::CREDENTIAL_ID,
        &client_data,
        attestation_object,
    );
    let _ = verifier.verify_registration(request);
});
