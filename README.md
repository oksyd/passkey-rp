# passkey-rp

`passkey-rp` is a small, pure Rust WebAuthn relying-party verification core
without OpenSSL. It is intended for applications that own their HTTP,
database, and ceremony-state layers.

## Scope

- ES256 credential keys on P-256;
- secure challenge generation;
- exact RP ID, origin, `clientDataJSON`, and `authenticatorData` validation;
- registration with `none` attestation;
- authentication signature, counter, credential ID, user verification,
  user handle, and backup-state checks.

Unsupported algorithms and attestation formats fail closed. Device attestation,
HTTP handlers, persistence, account recovery, browser JavaScript, and extension
policy enforcement are intentionally out of scope.

## Usage

```rust
use passkey_rp::{Challenge, PasskeyRp, RelyingParty};

let rp = PasskeyRp::new(RelyingParty::new(
    "example.com",
    "https://login.example.com",
)?);
let challenge = Challenge::generate()?;

assert_eq!(rp.relying_party().id(), "example.com");
assert_eq!(challenge.as_bytes().len(), 32);

# Ok::<(), passkey_rp::PasskeyError>(())
```

Keep each challenge in short-lived, single-use server-side state. Decode the
browser's binary response fields from base64url and pass them to
`RegistrationVerification` or `AuthenticationVerification`.

Authentication requires `UserHandleVerification`:

- use `for_identified_user` when the account was selected before the ceremony;
- use `for_discoverable_credential` for discoverable credentials.

The expected user handle must come from trusted server-side account state.

User verification is required by default. After authentication, atomically
persist the updated `StoredCredential` returned by
`VerifiedAuthentication::into_credential`.
