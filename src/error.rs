use thiserror::Error;

/// Errors returned while constructing or verifying `WebAuthn` values.
///
/// The enum is non-exhaustive so callers should retain a fallback error path.
/// Treat every variant as a failed ceremony. In particular, never persist a
/// credential update after an error. Applications should generally expose a
/// uniform authentication failure to remote clients and reserve detailed
/// variants for server-side logging and policy decisions.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum PasskeyError {
    /// The relying party id is empty or not a valid `WebAuthn` RP ID.
    #[error("relying party id is invalid")]
    InvalidRelyingPartyId,
    /// The relying party origin is empty, malformed, or not a secure origin.
    #[error("relying party origin is invalid")]
    InvalidOrigin,
    /// The challenge length is outside the supported security bounds.
    #[error("challenge length must be between 16 and 1024 bytes")]
    InvalidChallengeLength,
    /// Random challenge generation failed.
    #[error("secure random generation failed")]
    Random,
    /// Base64url data could not be decoded.
    #[error("base64url data is invalid")]
    InvalidBase64Url,
    /// JSON data could not be decoded.
    #[error("client JSON data is invalid")]
    InvalidJson,
    /// CBOR data could not be decoded.
    #[error("CBOR data is invalid")]
    InvalidCbor,
    /// The `WebAuthn` client data type is not the expected ceremony type.
    #[error("client data type is invalid")]
    InvalidClientDataType,
    /// The client challenge does not match the expected server challenge.
    #[error("challenge does not match")]
    ChallengeMismatch,
    /// The client origin does not match the relying party origin.
    #[error("origin does not match relying party")]
    OriginMismatch,
    /// Cross-origin ceremonies are not accepted by this relying party policy.
    #[error("cross-origin ceremony is not allowed")]
    CrossOriginNotAllowed,
    /// A caller-controlled `WebAuthn` payload exceeded its supported size.
    #[error("WebAuthn payload is too large")]
    PayloadTooLarge,
    /// The authenticator data is malformed or truncated.
    #[error("authenticator data is invalid")]
    InvalidAuthenticatorData,
    /// The authenticator data RP ID hash does not match the expected RP ID.
    #[error("RP ID hash does not match")]
    RpIdHashMismatch,
    /// User presence was required but not asserted by the authenticator.
    #[error("user presence is required")]
    UserPresenceRequired,
    /// User verification was required but not asserted by the authenticator.
    #[error("user verification is required")]
    UserVerificationRequired,
    /// Registration did not include attested credential data.
    #[error("attested credential data is missing")]
    AttestedCredentialDataMissing,
    /// The attestation statement does not conform to the declared format.
    #[error("attestation statement is invalid")]
    InvalidAttestationStatement,
    /// Authentication assertions must not contain registration credential data.
    #[error("attested credential data is not allowed in an authentication assertion")]
    UnexpectedAttestedCredentialData,
    /// The attestation format is not supported by the current policy.
    #[error("attestation format is not supported")]
    UnsupportedAttestationFormat,
    /// The credential public key is malformed or unsupported.
    #[error("credential public key is invalid")]
    InvalidPublicKey,
    /// The credential public key uses an unsupported COSE algorithm.
    #[error("COSE algorithm is not supported")]
    UnsupportedCoseAlgorithm,
    /// The credential public key uses an unsupported COSE key type.
    #[error("COSE key type is not supported")]
    UnsupportedCoseKey,
    /// The authenticator signature is malformed or does not verify.
    #[error("signature is invalid")]
    InvalidSignature,
    /// A validly signed authenticator counter did not advance from a nonzero
    /// stored or received value.
    #[error("signature counter did not advance")]
    SignCountRollback,
    /// The stored credential id is empty.
    #[error("credential id must not be empty")]
    EmptyCredentialId,
    /// Credential ids larger than the `WebAuthn` limit are not accepted.
    #[error("credential id is too large")]
    CredentialIdTooLarge,
    /// The response credential id does not match the credential being verified.
    #[error("credential id does not match")]
    CredentialIdMismatch,
    /// A discoverable-credential authentication response omitted its user handle.
    #[error("user handle is required for discoverable authentication")]
    UserHandleRequired,
    /// The response user handle does not identify the expected account.
    #[error("user handle does not match the expected account")]
    UserHandleMismatch,
    /// The backup-eligibility flag changed after registration.
    #[error("credential backup eligibility changed")]
    BackupEligibilityChanged,
    /// A backed-up credential must also be backup eligible.
    #[error("credential backup state is invalid")]
    InvalidBackupState,
    /// The persisted credential uses an unsupported wire-format version.
    #[error("stored credential version is not supported")]
    UnsupportedStoredCredentialVersion,
}
