#![no_main]

use libfuzzer_sys::fuzz_target;
use passkey_rp::{AuthenticationVerification, UserHandleVerification};

mod support;

fuzz_target!(|signature: &[u8]| {
    let (Some(verifier), Some(challenge), Some(credential)) = (
        support::verifier(),
        support::challenge(),
        support::credential(),
    ) else {
        return;
    };
    let Some(client_data) = support::client_data("webauthn.get", &challenge) else {
        return;
    };
    let authenticator_data = support::valid_authenticator_data();

    let request = AuthenticationVerification::new(
        &challenge,
        support::CREDENTIAL_ID,
        &client_data,
        &authenticator_data,
        signature,
        &credential,
        UserHandleVerification::for_identified_user(b"fuzz-user", None),
    );
    let _ = verifier.verify_authentication(request);
});
