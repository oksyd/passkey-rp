# passkey-rp

[![Crates.io][crates-badge]][crates-url]
[![Documentation][docs-badge]][docs-url]
[![MSRV][msrv-badge]][msrv-url]
[![License][license-badge]][license-url]

`passkey-rp` is a focused Rust WebAuthn relying-party verification core
with no OpenSSL dependency. It verifies decoded registration and authentication
responses while leaving HTTP, persistence, and ceremony state to the
application.

## Supported profile

- ES256 credential keys on P-256
- cryptographically secure challenge generation
- strict RP ID, origin, `clientDataJSON`, and `authenticatorData` validation
- registration with `none` attestation
- authentication signature, counter, credential ID, user verification, user
  handle, and backup-state checks

Unsupported algorithms and attestation formats fail closed. Device attestation,
HTTP handlers, persistence, account recovery, browser JavaScript, and extension
policy enforcement are intentionally out of scope.

## Usage

RustCrypto is the default backend. Enable `features = ["graviola"]` on the
`passkey-rp` dependency to use Graviola for ES256 verification and SHA-256 on
supported x86-64 and AArch64 CPUs. Other CPUs use RustCrypto automatically.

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

[crates-badge]: https://img.shields.io/crates/v/passkey-rp.svg
[crates-url]: https://crates.io/crates/passkey-rp
[docs-badge]: https://docs.rs/passkey-rp/badge.svg
[docs-url]: https://docs.rs/passkey-rp
[license-badge]: https://img.shields.io/badge/license-Apache--2.0-blue.svg
[license-url]: LICENSE
[msrv-badge]: https://img.shields.io/badge/MSRV-1.100.0-blue.svg
[msrv-url]: Cargo.toml
