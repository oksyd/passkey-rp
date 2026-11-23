//! A small Rust Passkey and `WebAuthn` relying-party verification core.
//!
//! `passkey-rp` verifies decoded server-side ceremony responses without
//! depending on OpenSSL. Its deliberately narrow profile supports ES256
//! credentials on P-256 and registration with the `none` attestation format.
//! Unsupported algorithms and attestation formats fail closed.
//! The default backend is `RustCrypto`. The optional `graviola` feature uses
//! Graviola for ES256 verification and SHA-256 on supported `x86_64` and `aarch64`
//! CPUs, falling back to `RustCrypto` elsewhere.
//!
//! The crate does not create browser options, provide HTTP handlers, store
//! ceremony state, authorize accounts, or implement account recovery. Device
//! provenance and attestation trust are also out of scope.
//!
//! # Ceremony workflow
//!
//! 1. Construct a [`RelyingParty`] and reuse its [`PasskeyRp`] verifier.
//! 2. Generate a [`Challenge`] and store it with the expected ceremony type,
//!    account, user-verification policy, and a short expiration.
//! 3. Decode the browser response's base64url fields into bytes.
//! 4. Build [`RegistrationVerification`] or [`AuthenticationVerification`] and
//!    call the matching verifier method.
//! 5. Consume the challenge exactly once. Persist the returned
//!    [`StoredCredential`] only after successful verification.
//!
//! Authentication requires an explicit [`UserHandleVerification`] so the
//! response is bound to trusted server-side account state. User verification is
//! required by default; use [`UserVerificationPolicy::Preferred`] only when the
//! same policy was selected when the ceremony began.
//!
//! # Security responsibilities
//!
//! The caller must authorize registration, enforce credential-ID uniqueness
//! within the relying party, rate-limit attempts, and protect ceremony state
//! against tampering and replay. Authentication success and the updated
//! credential returned by [`VerifiedAuthentication::into_credential`] must be
//! committed atomically; concurrent updates must not move the stored signature
//! counter backwards.
//!
//! Client extension results are not accepted by this API. Authenticator
//! extension CBOR is checked for structural validity but not interpreted. If an
//! application relies on an extension, it must validate both the signed
//! authenticator output and corresponding client output separately.
//!
//! # Creating a verifier
//!
//! ```rust
//! use passkey_rp::{Challenge, PasskeyRp, RelyingParty};
//!
//! let rp = PasskeyRp::new(RelyingParty::new(
//!     "example.com",
//!     "https://example.com",
//! )?);
//! let challenge = Challenge::generate()?;
//!
//! assert_eq!(rp.relying_party().id(), "example.com");
//! assert_eq!(challenge.as_bytes().len(), 32);
//! # Ok::<(), passkey_rp::PasskeyError>(())
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs, rustdoc::all)]
#![warn(
    clippy::doc_markdown,
    clippy::missing_errors_doc,
    clippy::missing_panics_doc
)]
#![cfg_attr(
    not(test),
    deny(
        clippy::dbg_macro,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used
    )
)]
mod attestation;
mod authenticator;
mod base64url;
mod challenge;
mod client_data;
mod cose;
mod crypto;
mod error;
mod rp;

pub use base64url::{decode_base64url, encode_base64url};
pub use challenge::{CHALLENGE_LENGTH, Challenge};
pub use cose::{CoseAlgorithm, PublicKey};
pub use error::PasskeyError;
pub use rp::{
    AuthenticationVerification, CredentialBackupState, PasskeyRp, RegistrationVerification,
    RelyingParty, StoredCredential, UserHandleVerification, UserVerificationPolicy,
    VerifiedAuthentication, VerifiedRegistration,
};
