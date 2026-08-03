use std::{fmt, net::IpAddr};

use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use url::{Host, Url};

use crate::attestation::AttestationObject;
use crate::authenticator::AuthenticatorData;
use crate::client_data::{CLIENT_DATA_CREATE, CLIENT_DATA_GET, VerifiedClientData};
use crate::{Challenge, PasskeyError, PublicKey};

const MAX_SIGNATURE_BYTES: usize = 1024;
const STORED_CREDENTIAL_VERSION: u8 = 1;

/// User-verification policy enforced while verifying a ceremony.
///
/// The policy must come from trusted ceremony state and must match the value
/// used to create the browser request. [`Required`](Self::Required) is the
/// default.
#[derive(Debug, Clone, Copy, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum UserVerificationPolicy {
    /// Require the authenticator's UV flag to be set.
    #[default]
    Required,
    /// Require user presence but accept an assertion without the UV flag.
    ///
    /// A successful result still reports the actual UV flag through
    /// [`VerifiedRegistration::user_verified`] or
    /// [`VerifiedAuthentication::user_verified`].
    Preferred,
}

impl UserVerificationPolicy {
    fn is_required(self) -> bool {
        matches!(self, Self::Required)
    }
}

/// Valid combinations of `WebAuthn` backup eligibility (BE) and backup state
/// (BS).
///
/// Backup eligibility is fixed when a credential is created. Backup state may
/// change during later authentications and is carried forward in the updated
/// [`StoredCredential`].
#[derive(Debug, Clone, Copy, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum CredentialBackupState {
    /// BE and BS are both clear; the credential is not backup eligible.
    #[default]
    NotEligible,
    /// BE is set and BS is clear.
    Eligible,
    /// BE and BS are both set.
    BackedUp,
}

impl CredentialBackupState {
    /// Converts `WebAuthn` BE and BS flag values into a validated state.
    ///
    /// # Errors
    ///
    /// Returns [`PasskeyError::InvalidBackupState`] when BS is set while BE is
    /// clear, a combination forbidden by `WebAuthn`.
    pub fn from_flags(backup_eligible: bool, backup_state: bool) -> Result<Self, PasskeyError> {
        match (backup_eligible, backup_state) {
            (false, false) => Ok(Self::NotEligible),
            (true, false) => Ok(Self::Eligible),
            (true, true) => Ok(Self::BackedUp),
            (false, true) => Err(PasskeyError::InvalidBackupState),
        }
    }

    /// Returns whether the credential is eligible for backup.
    #[must_use]
    pub fn is_eligible(self) -> bool {
        matches!(self, Self::Eligible | Self::BackedUp)
    }

    /// Returns whether the credential is currently backed up.
    #[must_use]
    pub fn is_backed_up(self) -> bool {
        matches!(self, Self::BackedUp)
    }
}

/// A validated `WebAuthn` relying-party ID and accepted browser origin.
///
/// Deserialization applies the same validation as [`RelyingParty::new`].
#[derive(Debug, Clone, Eq, PartialEq, Serialize)]
pub struct RelyingParty {
    id: String,
    origin: String,
}

impl RelyingParty {
    /// Creates a relying party from an RP ID and browser origin.
    ///
    /// `id` must be a domain name without a scheme, port, or path. IP addresses,
    /// single-label names other than `localhost`, and known public suffixes are
    /// rejected. It must equal the origin host or be a registrable-domain suffix
    /// of it.
    ///
    /// `origin` must be an origin-only HTTPS URL. HTTP is accepted for
    /// `localhost` development. User information, non-root paths, queries, and
    /// fragments are rejected. Domains are converted to their ASCII form and
    /// default ports are normalized.
    ///
    /// # Errors
    ///
    /// Returns [`PasskeyError::InvalidRelyingPartyId`] for an invalid or
    /// origin-incompatible RP ID, or [`PasskeyError::InvalidOrigin`] for a
    /// malformed or insecure origin.
    pub fn new(id: impl Into<String>, origin: impl AsRef<str>) -> Result<Self, PasskeyError> {
        let id = normalize_rp_id(id.into())?;
        let origin = normalize_origin(origin.as_ref())?;
        validate_rp_id_for_origin(&id, &origin)?;
        Ok(Self { id, origin })
    }

    /// Returns the normalized RP ID used to compute the authenticator RP ID
    /// hash.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Returns the normalized browser origin accepted in `clientDataJSON`.
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub(crate) fn rp_id_hash(&self) -> [u8; 32] {
        sha256(self.id.as_bytes())
    }
}

/// A reusable verifier bound to one [`RelyingParty`].
///
/// This value contains no mutable ceremony or credential state and can be
/// cloned for concurrent use. The caller supplies trusted ceremony state and a
/// stored credential to each verification operation.
#[derive(Debug, Clone)]
pub struct PasskeyRp {
    relying_party: RelyingParty,
}

impl PasskeyRp {
    /// Creates a verifier bound to `relying_party`.
    #[must_use]
    pub fn new(relying_party: RelyingParty) -> Self {
        Self { relying_party }
    }

    /// Returns the relying party identity enforced by this verifier.
    #[must_use]
    pub fn relying_party(&self) -> &RelyingParty {
        &self.relying_party
    }

    /// Verifies a registration ceremony using the `none` attestation format.
    ///
    /// This method deliberately accepts no device attestation or provenance
    /// claims. Any other attestation format is rejected. Extension outputs are
    /// not interpreted by this crate.
    ///
    /// Verification binds `clientDataJSON` to the expected creation ceremony,
    /// challenge, and origin; validates the RP ID hash and authenticator flags;
    /// requires attested credential data; validates an ES256 credential key;
    /// and checks that the decoded browser `rawId` equals the attested
    /// credential ID.
    ///
    /// Success does not authorize registration, consume the challenge, or
    /// guarantee that the credential ID is unique. The caller must perform those
    /// operations and persist [`VerifiedRegistration::into_credential`]. With
    /// `none` attestation, the returned AAGUID is informational and is not proof
    /// of authenticator model or provenance.
    ///
    /// # Errors
    ///
    /// Returns [`PasskeyError`] if any client-data, attestation, authenticator,
    /// RP, credential-ID, algorithm, backup-state, or user-verification check
    /// fails, or if a payload exceeds its configured limit.
    pub fn verify_registration(
        &self,
        request: RegistrationVerification<'_>,
    ) -> Result<VerifiedRegistration, PasskeyError> {
        let challenge = request.expected_challenge.as_ref();
        let _client_data = VerifiedClientData::verify(
            request.client_data_json,
            CLIENT_DATA_CREATE,
            challenge,
            self.relying_party.origin(),
        )?;

        let attestation = AttestationObject::parse_none(request.attestation_object)?;
        self.verify_authenticator_policy(&attestation.auth_data, request.user_verification)?;

        let credential = attestation
            .auth_data
            .attested_credential_data
            .clone()
            .ok_or(PasskeyError::AttestedCredentialDataMissing)?;
        if request.credential_id != credential.credential_id {
            return Err(PasskeyError::CredentialIdMismatch);
        }
        let backup = CredentialBackupState::from_flags(
            attestation.auth_data.flags.backup_eligible(),
            attestation.auth_data.flags.backup_state(),
        )?;
        let stored = StoredCredential::new(
            credential.credential_id.clone(),
            credential.public_key.clone(),
            attestation.auth_data.sign_count,
            backup,
        )?;

        Ok(VerifiedRegistration {
            credential: stored,
            aaguid: credential.aaguid,
            user_verified: attestation.auth_data.flags.user_verified(),
        })
    }

    /// Verifies an authentication ceremony against a stored credential.
    ///
    /// Authenticator extension outputs are structurally validated but are not
    /// interpreted by this crate.
    ///
    /// Verification binds the response to the stored credential and account,
    /// validates `clientDataJSON`, the RP ID hash, authenticator flags, backup
    /// eligibility, and the ES256 signature, then applies the signature-counter
    /// policy. The counter is accepted when both stored and current values are
    /// zero or when the current value strictly increases.
    ///
    /// On success, the returned credential contains the newly verified counter
    /// and backup state. Persist it atomically with the authentication result;
    /// do not update stored state after an error.
    ///
    /// # Errors
    ///
    /// Returns [`PasskeyError`] if account or credential binding, client data,
    /// authenticator data, policy flags, signature, backup eligibility, or the
    /// signature counter fails validation, or if a payload exceeds its limit.
    pub fn verify_authentication(
        &self,
        request: AuthenticationVerification<'_>,
    ) -> Result<VerifiedAuthentication, PasskeyError> {
        if request.signature.is_empty() || request.signature.len() > MAX_SIGNATURE_BYTES {
            return Err(PasskeyError::InvalidSignature);
        }
        if request.credential_id != request.credential.credential_id {
            return Err(PasskeyError::CredentialIdMismatch);
        }
        request.user_handle.verify()?;
        let challenge = request.expected_challenge.as_ref();
        let client_data = VerifiedClientData::verify(
            request.client_data_json,
            CLIENT_DATA_GET,
            challenge,
            self.relying_party.origin(),
        )?;
        let authenticator_data = AuthenticatorData::parse(request.authenticator_data)?;
        if authenticator_data.attested_credential_data.is_some() {
            return Err(PasskeyError::UnexpectedAttestedCredentialData);
        }
        self.verify_authenticator_policy(&authenticator_data, request.user_verification)?;
        if authenticator_data.flags.backup_eligible() != request.credential.backup.is_eligible() {
            return Err(PasskeyError::BackupEligibilityChanged);
        }
        let mut signed_data = Vec::with_capacity(request.authenticator_data.len() + 32);
        signed_data.extend_from_slice(request.authenticator_data);
        signed_data.extend_from_slice(&client_data.hash());
        request
            .credential
            .public_key
            .verify(&signed_data, request.signature)?;
        verify_sign_count(request.credential.sign_count, authenticator_data.sign_count)?;

        Ok(VerifiedAuthentication {
            credential: StoredCredential {
                credential_id: request.credential.credential_id.clone(),
                public_key: request.credential.public_key.clone(),
                sign_count: authenticator_data.sign_count,
                backup: CredentialBackupState::from_flags(
                    authenticator_data.flags.backup_eligible(),
                    authenticator_data.flags.backup_state(),
                )?,
            },
            sign_count_advanced: authenticator_data.sign_count > request.credential.sign_count,
            user_verified: authenticator_data.flags.user_verified(),
        })
    }

    fn verify_authenticator_policy(
        &self,
        authenticator_data: &AuthenticatorData,
        user_verification: UserVerificationPolicy,
    ) -> Result<(), PasskeyError> {
        if authenticator_data.rp_id_hash != self.relying_party.rp_id_hash() {
            return Err(PasskeyError::RpIdHashMismatch);
        }

        authenticator_data.require_user_presence()?;
        if user_verification.is_required() {
            authenticator_data.require_user_verification()?;
        }

        Ok(())
    }
}

/// Borrowed inputs for verifying one registration ceremony.
///
/// Constructing this value performs no parsing or validation. All byte slices
/// must remain valid for the verification call. `client_data_json` and
/// `attestation_object` are the decoded response fields, not their base64url
/// transport encodings.
#[derive(Clone, Copy)]
pub struct RegistrationVerification<'a> {
    expected_challenge: &'a Challenge,
    credential_id: &'a [u8],
    client_data_json: &'a [u8],
    attestation_object: &'a [u8],
    user_verification: UserVerificationPolicy,
}

impl<'a> RegistrationVerification<'a> {
    /// Creates registration verification input with user verification required.
    ///
    /// - `expected_challenge` must come from trusted, unexpired server-side
    ///   ceremony state.
    /// - `credential_id` is the decoded `PublicKeyCredential.rawId`.
    /// - `client_data_json` is the decoded `response.clientDataJSON`.
    /// - `attestation_object` is the decoded `response.attestationObject`.
    #[must_use]
    pub fn new(
        expected_challenge: &'a Challenge,
        credential_id: &'a [u8],
        client_data_json: &'a [u8],
        attestation_object: &'a [u8],
    ) -> Self {
        Self {
            expected_challenge,
            credential_id,
            client_data_json,
            attestation_object,
            user_verification: UserVerificationPolicy::Required,
        }
    }

    /// Sets the user-verification policy expected for this ceremony.
    ///
    /// The value must come from trusted ceremony state and match the policy used
    /// to create the browser options. Do not derive it from the response.
    #[must_use]
    pub fn with_user_verification(mut self, policy: UserVerificationPolicy) -> Self {
        self.user_verification = policy;
        self
    }
}

impl fmt::Debug for RegistrationVerification<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RegistrationVerification")
            .field("expected_challenge", self.expected_challenge)
            .field("credential_id", &"[REDACTED]")
            .field("credential_id_length", &self.credential_id.len())
            .field("client_data_json", &"[REDACTED]")
            .field("client_data_json_length", &self.client_data_json.len())
            .field("attestation_object", &"[REDACTED]")
            .field("attestation_object_length", &self.attestation_object.len())
            .field("user_verification", &self.user_verification)
            .finish()
    }
}

/// Borrowed inputs for verifying one authentication ceremony.
///
/// Constructing this value performs no parsing or validation. All response
/// fields must be decoded from their base64url transport form before being
/// supplied here.
#[derive(Clone, Copy)]
pub struct AuthenticationVerification<'a> {
    expected_challenge: &'a Challenge,
    credential_id: &'a [u8],
    client_data_json: &'a [u8],
    authenticator_data: &'a [u8],
    signature: &'a [u8],
    credential: &'a StoredCredential,
    user_handle: UserHandleVerification<'a>,
    user_verification: UserVerificationPolicy,
}

impl<'a> AuthenticationVerification<'a> {
    /// Creates authentication verification input with user verification
    /// required.
    ///
    /// - `expected_challenge` must come from trusted, unexpired server-side
    ///   ceremony state.
    /// - `credential_id` is the decoded `PublicKeyCredential.rawId`.
    /// - `client_data_json`, `authenticator_data`, and `signature` are the
    ///   corresponding decoded assertion response fields.
    /// - `credential` must be loaded from trusted storage using the account and
    ///   credential ID selected for this ceremony.
    /// - `user_handle` binds the response to that account.
    #[must_use]
    pub fn new(
        expected_challenge: &'a Challenge,
        credential_id: &'a [u8],
        client_data_json: &'a [u8],
        authenticator_data: &'a [u8],
        signature: &'a [u8],
        credential: &'a StoredCredential,
        user_handle: UserHandleVerification<'a>,
    ) -> Self {
        Self {
            expected_challenge,
            credential_id,
            client_data_json,
            authenticator_data,
            signature,
            credential,
            user_handle,
            user_verification: UserVerificationPolicy::Required,
        }
    }

    /// Sets the user-verification policy expected for this ceremony.
    ///
    /// The value must come from trusted ceremony state and match the policy used
    /// to create the browser options. Do not derive it from the response.
    #[must_use]
    pub fn with_user_verification(mut self, policy: UserVerificationPolicy) -> Self {
        self.user_verification = policy;
        self
    }
}

impl fmt::Debug for AuthenticationVerification<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthenticationVerification")
            .field("expected_challenge", self.expected_challenge)
            .field("credential_id", &"[REDACTED]")
            .field("credential_id_length", &self.credential_id.len())
            .field("client_data_json", &"[REDACTED]")
            .field("client_data_json_length", &self.client_data_json.len())
            .field("authenticator_data", &"[REDACTED]")
            .field("authenticator_data_length", &self.authenticator_data.len())
            .field("signature", &"[REDACTED]")
            .field("signature_length", &self.signature.len())
            .field("credential", self.credential)
            .field("user_handle", &self.user_handle)
            .field("user_verification", &self.user_verification)
            .finish()
    }
}

/// Account-binding policy for an authentication response user handle.
///
/// The expected handle must come from trusted server-side account state. The
/// response handle is the decoded `response.userHandle` supplied by the
/// browser, when present. Never construct this value by using the response
/// handle as both `expected` and `response`; that would remove the account
/// binding this type is intended to enforce.
#[derive(Clone, Copy)]
pub struct UserHandleVerification<'a> {
    expected: &'a [u8],
    response: Option<&'a [u8]>,
    response_required: bool,
}

impl<'a> UserHandleVerification<'a> {
    /// Binds an authentication for a user identified before the ceremony.
    ///
    /// `expected` is the identified account's user handle from trusted storage.
    /// `response` is the decoded assertion `userHandle` and may be absent. When
    /// present, verification requires the two values to be equal.
    #[must_use]
    pub fn for_identified_user(expected: &'a [u8], response: Option<&'a [u8]>) -> Self {
        Self {
            expected,
            response,
            response_required: false,
        }
    }

    /// Binds a discoverable-credential authentication to its account.
    ///
    /// `expected` is the selected account's handle from trusted storage.
    /// `response` is the decoded assertion `userHandle`. Passing `None` is
    /// allowed at construction so callers can forward an optional browser
    /// field, but verification then returns
    /// [`PasskeyError::UserHandleRequired`]. A present value must equal
    /// `expected`.
    #[must_use]
    pub fn for_discoverable_credential(expected: &'a [u8], response: Option<&'a [u8]>) -> Self {
        Self {
            expected,
            response,
            response_required: true,
        }
    }

    fn verify(self) -> Result<(), PasskeyError> {
        match self.response {
            Some(response) if response == self.expected => Ok(()),
            Some(_) => Err(PasskeyError::UserHandleMismatch),
            None if self.response_required => Err(PasskeyError::UserHandleRequired),
            None => Ok(()),
        }
    }
}

impl fmt::Debug for UserHandleVerification<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UserHandleVerification")
            .field("expected", &"[REDACTED]")
            .field("expected_length", &self.expected.len())
            .field("response", &self.response.map(|_| "[REDACTED]"))
            .field("response_length", &self.response.map(<[u8]>::len))
            .field("response_required", &self.response_required)
            .finish()
    }
}

/// Validated credential state persisted by the relying party.
///
/// The value contains the credential ID, public key, last verified signature
/// counter, and backup flags. It does not contain an RP ID, account ID, or user
/// handle; the caller must bind it to the correct relying party and account in
/// trusted storage and enforce credential-ID uniqueness.
///
/// Serde serialization uses a versioned representation and deserialization
/// revalidates credential-ID, public-key, version, and backup-state invariants.
/// `Debug` output redacts the credential ID and public key.
#[derive(Clone, Eq, PartialEq)]
pub struct StoredCredential {
    credential_id: Vec<u8>,
    public_key: PublicKey,
    sign_count: u32,
    backup: CredentialBackupState,
}

impl fmt::Debug for StoredCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StoredCredential")
            .field("credential_id", &"[REDACTED]")
            .field("credential_id_length", &self.credential_id.len())
            .field("public_key", &"[REDACTED]")
            .field("sign_count", &self.sign_count)
            .field("backup", &self.backup)
            .finish()
    }
}

impl<'de> Deserialize<'de> for StoredCredential {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            version: u8,
            credential_id: Vec<u8>,
            public_key: PublicKey,
            sign_count: u32,
            backup_eligible: bool,
            backup_state: bool,
        }

        let wire = Wire::deserialize(deserializer)?;
        if wire.version != STORED_CREDENTIAL_VERSION {
            return Err(serde::de::Error::custom(
                PasskeyError::UnsupportedStoredCredentialVersion,
            ));
        }
        Self::new(
            wire.credential_id,
            wire.public_key,
            wire.sign_count,
            CredentialBackupState::from_flags(wire.backup_eligible, wire.backup_state)
                .map_err(serde::de::Error::custom)?,
        )
        .map_err(serde::de::Error::custom)
    }
}

impl Serialize for StoredCredential {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        #[derive(Serialize)]
        struct Wire<'a> {
            version: u8,
            credential_id: &'a [u8],
            public_key: &'a PublicKey,
            sign_count: u32,
            backup_eligible: bool,
            backup_state: bool,
        }

        Wire {
            version: STORED_CREDENTIAL_VERSION,
            credential_id: &self.credential_id,
            public_key: &self.public_key,
            sign_count: self.sign_count,
            backup_eligible: self.backup.is_eligible(),
            backup_state: self.backup.is_backed_up(),
        }
        .serialize(serializer)
    }
}

impl StoredCredential {
    /// Creates stored credential state from previously validated components.
    ///
    /// Normal registration code should use
    /// [`VerifiedRegistration::into_credential`] instead. This constructor is
    /// useful when importing an existing verified credential.
    ///
    /// # Errors
    ///
    /// Returns [`PasskeyError::EmptyCredentialId`] for an empty ID or
    /// [`PasskeyError::CredentialIdTooLarge`] when the ID exceeds 1023 bytes.
    pub fn new(
        credential_id: impl Into<Vec<u8>>,
        public_key: PublicKey,
        sign_count: u32,
        backup: CredentialBackupState,
    ) -> Result<Self, PasskeyError> {
        let credential_id = credential_id.into();
        if credential_id.is_empty() {
            return Err(PasskeyError::EmptyCredentialId);
        }
        if credential_id.len() > crate::authenticator::MAX_CREDENTIAL_ID_BYTES {
            return Err(PasskeyError::CredentialIdTooLarge);
        }
        Ok(Self {
            credential_id,
            public_key,
            sign_count,
            backup,
        })
    }

    /// Returns the authenticator-assigned credential ID.
    #[must_use]
    pub fn credential_id(&self) -> &[u8] {
        &self.credential_id
    }

    /// Returns the validated credential public key.
    #[must_use]
    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    /// Returns the last verified authenticator signature counter.
    ///
    /// Zero may indicate that the authenticator does not implement a counter.
    #[must_use]
    pub fn sign_count(&self) -> u32 {
        self.sign_count
    }

    /// Returns the credential's immutable backup-eligibility flag.
    #[must_use]
    pub fn backup_eligible(&self) -> bool {
        self.backup.is_eligible()
    }

    /// Returns the backup-state flag from the last successful verification.
    #[must_use]
    pub fn backup_state(&self) -> bool {
        self.backup.is_backed_up()
    }

    /// Returns the combined validated backup state.
    #[must_use]
    pub fn backup(&self) -> CredentialBackupState {
        self.backup
    }
}

impl<'de> Deserialize<'de> for RelyingParty {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            id: String,
            origin: String,
        }

        let wire = Wire::deserialize(deserializer)?;
        Self::new(wire.id, wire.origin).map_err(serde::de::Error::custom)
    }
}

/// Result of a successfully verified registration response.
///
/// The result does not mean that the caller authorized registration or consumed
/// the challenge. Perform those application-level checks and persist the
/// credential under the authorized account while enforcing credential-ID
/// uniqueness.
#[derive(Clone, Eq, PartialEq)]
pub struct VerifiedRegistration {
    credential: StoredCredential,
    aaguid: [u8; 16],
    user_verified: bool,
}

impl fmt::Debug for VerifiedRegistration {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VerifiedRegistration")
            .field("credential", &self.credential)
            .field("aaguid", &"[REDACTED]")
            .field("user_verified", &self.user_verified)
            .finish()
    }
}

impl VerifiedRegistration {
    /// Borrows the verified credential state to persist.
    #[must_use]
    pub fn credential(&self) -> &StoredCredential {
        &self.credential
    }

    /// Consumes the result and returns the credential state to persist.
    #[must_use]
    pub fn into_credential(self) -> StoredCredential {
        self.credential
    }

    /// Returns the AAGUID carried in the authenticator data.
    ///
    /// This crate accepts only `none` attestation, so the AAGUID has no verified
    /// provenance. Treat it as informational, not as evidence of authenticator
    /// model, certification, or trust.
    #[must_use]
    pub fn aaguid(&self) -> [u8; 16] {
        self.aaguid
    }

    /// Returns the signed UV flag from the registration authenticator data.
    ///
    /// This is always `true` under [`UserVerificationPolicy::Required`]. Under
    /// [`UserVerificationPolicy::Preferred`], callers may use it as additional
    /// context but must not reinterpret the ceremony as having required UV.
    #[must_use]
    pub fn user_verified(&self) -> bool {
        self.user_verified
    }
}

/// Result of a successfully verified authentication assertion.
///
/// The contained [`StoredCredential`] carries the newly verified counter and
/// backup state. Persist it atomically with the login or other authenticated
/// operation.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct VerifiedAuthentication {
    credential: StoredCredential,
    sign_count_advanced: bool,
    user_verified: bool,
}

impl VerifiedAuthentication {
    /// Borrows the updated credential that should replace the stored value.
    #[must_use]
    pub fn credential(&self) -> &StoredCredential {
        &self.credential
    }

    /// Consumes the result and returns the updated credential to persist.
    #[must_use]
    pub fn into_credential(self) -> StoredCredential {
        self.credential
    }

    /// Returns whether the authenticator signature counter advanced.
    ///
    /// `false` is a valid result only when both the stored and received counters
    /// are zero. Any nonzero counter that fails to advance is rejected.
    #[must_use]
    pub fn sign_count_advanced(&self) -> bool {
        self.sign_count_advanced
    }

    /// Returns the signed UV flag from the authentication authenticator data.
    #[must_use]
    pub fn user_verified(&self) -> bool {
        self.user_verified
    }
}

pub(crate) fn sha256(input: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(input);
    let mut out = [0; 32];
    out.copy_from_slice(&digest);
    out
}

fn verify_sign_count(stored: u32, current: u32) -> Result<(), PasskeyError> {
    if (stored == 0 && current == 0) || current > stored {
        Ok(())
    } else {
        Err(PasskeyError::SignCountRollback)
    }
}

fn normalize_rp_id(value: String) -> Result<String, PasskeyError> {
    let value = value.trim().trim_end_matches('.');
    if value.is_empty() || value.len() > 1024 || value.chars().any(char::is_whitespace) {
        return Err(PasskeyError::InvalidRelyingPartyId);
    }
    let id = match Host::parse(value).map_err(|_| PasskeyError::InvalidRelyingPartyId)? {
        Host::Domain(domain) => domain,
        Host::Ipv4(_) | Host::Ipv6(_) => return Err(PasskeyError::InvalidRelyingPartyId),
    };
    if id.len() > 253 {
        return Err(PasskeyError::InvalidRelyingPartyId);
    }
    if id == "localhost" {
        return Ok(id);
    }
    let labels = id.split('.').collect::<Vec<_>>();
    if labels.len() < 2 || !labels.iter().copied().all(is_valid_domain_label) {
        return Err(PasskeyError::InvalidRelyingPartyId);
    }
    if psl::suffix(id.as_bytes()).is_some_and(|suffix| {
        suffix.is_known() && suffix.trim().as_bytes().eq_ignore_ascii_case(id.as_bytes())
    }) {
        return Err(PasskeyError::InvalidRelyingPartyId);
    }
    Ok(id)
}

fn is_valid_domain_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        && label
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && label
            .as_bytes()
            .last()
            .is_some_and(u8::is_ascii_alphanumeric)
}

fn validate_rp_id_for_origin(id: &str, origin: &str) -> Result<(), PasskeyError> {
    let origin = Url::parse(origin).map_err(|_| PasskeyError::InvalidOrigin)?;
    let host = origin.host_str().ok_or(PasskeyError::InvalidOrigin)?;

    if host.eq_ignore_ascii_case(id)
        || host
            .strip_suffix(id)
            .is_some_and(|prefix| prefix.ends_with('.'))
    {
        Ok(())
    } else {
        Err(PasskeyError::InvalidRelyingPartyId)
    }
}

fn normalize_origin(value: &str) -> Result<String, PasskeyError> {
    let url = Url::parse(value.trim()).map_err(|_| PasskeyError::InvalidOrigin)?;
    if url.username() != "" || url.password().is_some() {
        return Err(PasskeyError::InvalidOrigin);
    }
    if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
        return Err(PasskeyError::InvalidOrigin);
    }

    match url.scheme() {
        "https" => {}
        "http" if is_loopback_or_localhost(&url) => {}
        _ => return Err(PasskeyError::InvalidOrigin),
    }

    Ok(url.origin().ascii_serialization())
}

fn is_loopback_or_localhost(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::{Signature, SigningKey};
    use serde_cbor_2::value::Value;
    use serde_json::json;

    use super::{
        AuthenticationVerification, CredentialBackupState, PasskeyRp, RegistrationVerification,
        RelyingParty, StoredCredential, UserHandleVerification, sha256,
    };
    use crate::authenticator::{AttestedCredentialData, AuthenticatorData, AuthenticatorFlags};
    use crate::{Challenge, encode_base64url};

    #[test]
    fn relying_party_normalizes_origin_and_rejects_unsafe_values() {
        let rp = RelyingParty::new("Example.COM.", "https://example.com/")
            .expect("origin should normalize");
        assert_eq!(rp.id(), "example.com");
        assert_eq!(rp.origin(), "https://example.com");

        assert!(RelyingParty::new("example.com", "http://example.com").is_err());
        assert!(RelyingParty::new("localhost", "http://localhost:8080").is_ok());
        assert!(RelyingParty::new("https://example.com", "https://example.com").is_err());
        assert!(RelyingParty::new("example.com", "https://login.example.com").is_ok());
        assert!(RelyingParty::new("evil.example", "https://example.com").is_err());
        assert!(RelyingParty::new("ample.com", "https://example.com").is_err());
        assert!(RelyingParty::new("com", "https://example.com").is_err());
        assert!(RelyingParty::new("co.uk", "https://tenant.co.uk").is_err());
        assert!(RelyingParty::new("127.0.0.1", "https://127.0.0.1").is_err());
        assert!(RelyingParty::new("internal", "https://internal").is_err());
        assert!(RelyingParty::new("corp.internal", "https://corp.internal").is_ok());

        let international = RelyingParty::new("例子.测试", "https://例子.测试")
            .expect("internationalized domain should normalize");
        assert_eq!(international.id(), "xn--fsqu00a.xn--0zwm56d");
    }

    #[test]
    fn relying_party_deserialization_preserves_constructor_invariants() {
        assert!(
            serde_json::from_value::<RelyingParty>(json!({
                "id": "evil.example",
                "origin": "https://example.com"
            }))
            .is_err()
        );
    }

    #[test]
    fn registration_and_authentication_verify_end_to_end() {
        let rp = PasskeyRp::new(
            RelyingParty::new("example.com", "https://example.com").expect("rp should be valid"),
        );
        let challenge = Challenge::from_bytes([9; 32]).expect("challenge should be valid");
        let signing_key = test_signing_key();
        let credential_id = b"credential-id-1".to_vec();
        let attestation_object =
            build_none_attestation_object("example.com", &signing_key, &credential_id, 7, true);
        let create_client_data = client_data("webauthn.create", &challenge, "https://example.com");

        let registration = rp
            .verify_registration(RegistrationVerification::new(
                &challenge,
                &credential_id,
                &create_client_data,
                &attestation_object,
            ))
            .expect("registration should verify");
        assert_eq!(registration.credential().credential_id(), credential_id);
        assert_eq!(registration.credential().sign_count(), 7);
        assert!(registration.user_verified());

        let get_client_data = client_data("webauthn.get", &challenge, "https://example.com");
        let authenticator_data = build_authenticator_data("example.com", 8, true);
        let signature = sign_assertion(&signing_key, &authenticator_data, &get_client_data);
        let authentication = rp
            .verify_authentication(AuthenticationVerification::new(
                &challenge,
                &credential_id,
                &get_client_data,
                &authenticator_data,
                &signature,
                registration.credential(),
                UserHandleVerification::for_identified_user(b"user-handle", None),
            ))
            .expect("authentication should verify");

        assert_eq!(authentication.credential().sign_count(), 8);
        assert!(authentication.sign_count_advanced());
    }

    #[test]
    fn registration_rejects_non_none_attestation_formats() {
        let rp = PasskeyRp::new(
            RelyingParty::new("example.com", "https://example.com").expect("rp should be valid"),
        );
        let challenge = Challenge::from_bytes([6; 32]).expect("challenge should be valid");
        let signing_key = test_signing_key();
        let credential_id = b"credential-id-packed".to_vec();
        let attestation_object = build_attestation_object(
            "packed",
            "example.com",
            &signing_key,
            &credential_id,
            1,
            true,
        );
        let create_client_data = client_data("webauthn.create", &challenge, "https://example.com");

        assert!(matches!(
            rp.verify_registration(RegistrationVerification::new(
                &challenge,
                &credential_id,
                &create_client_data,
                &attestation_object,
            )),
            Err(crate::PasskeyError::UnsupportedAttestationFormat)
        ));
    }

    #[test]
    fn registration_binds_browser_raw_id_to_attested_credential() {
        let rp = PasskeyRp::new(
            RelyingParty::new("example.com", "https://example.com").expect("rp should be valid"),
        );
        let challenge = Challenge::from_bytes([5; 32]).expect("challenge should be valid");
        let signing_key = test_signing_key();
        let credential_id = b"credential-id".to_vec();
        let attestation =
            build_none_attestation_object("example.com", &signing_key, &credential_id, 0, true);
        let client_data = client_data("webauthn.create", &challenge, "https://example.com");

        assert!(matches!(
            rp.verify_registration(RegistrationVerification::new(
                &challenge,
                b"different-credential",
                &client_data,
                &attestation,
            )),
            Err(crate::PasskeyError::CredentialIdMismatch)
        ));
    }

    #[test]
    fn registration_enforces_rp_presence_verification_and_attested_data() {
        let rp = PasskeyRp::new(
            RelyingParty::new("example.com", "https://example.com").expect("rp should be valid"),
        );
        let challenge = Challenge::from_bytes([13; 32]).expect("challenge should be valid");
        let signing_key = test_signing_key();
        let credential_id = b"credential-id";
        let client_data = client_data("webauthn.create", &challenge, "https://example.com");

        let wrong_rp =
            build_none_attestation_object("evil.example", &signing_key, credential_id, 0, true);
        assert!(matches!(
            rp.verify_registration(RegistrationVerification::new(
                &challenge,
                credential_id,
                &client_data,
                &wrong_rp,
            )),
            Err(crate::PasskeyError::RpIdHashMismatch)
        ));

        let mut no_presence =
            build_none_attestation_object("example.com", &signing_key, credential_id, 0, true);
        set_attestation_flag(&mut no_presence, 0x01, false);
        assert!(matches!(
            rp.verify_registration(RegistrationVerification::new(
                &challenge,
                credential_id,
                &client_data,
                &no_presence,
            )),
            Err(crate::PasskeyError::UserPresenceRequired)
        ));

        let no_verification =
            build_none_attestation_object("example.com", &signing_key, credential_id, 0, false);
        let request = RegistrationVerification::new(
            &challenge,
            credential_id,
            &client_data,
            &no_verification,
        );
        assert!(matches!(
            rp.verify_registration(request),
            Err(crate::PasskeyError::UserVerificationRequired)
        ));
        assert!(
            rp.verify_registration(
                request.with_user_verification(super::UserVerificationPolicy::Preferred)
            )
            .is_ok()
        );

        let no_attested_data =
            wrap_attestation_object("none", build_authenticator_data("example.com", 0, true));
        assert!(matches!(
            rp.verify_registration(RegistrationVerification::new(
                &challenge,
                credential_id,
                &client_data,
                &no_attested_data,
            )),
            Err(crate::PasskeyError::AttestedCredentialDataMissing)
        ));
    }

    #[test]
    fn authentication_rejects_replayed_nonzero_sign_counter() {
        let rp = PasskeyRp::new(
            RelyingParty::new("example.com", "https://example.com").expect("rp should be valid"),
        );
        let signing_key = test_signing_key();
        let public = public_key_from_signing_key(&signing_key);
        let stored = StoredCredential::new(
            b"credential".to_vec(),
            public,
            8,
            CredentialBackupState::NotEligible,
        )
        .expect("stored credential should be valid");
        let challenge = Challenge::from_bytes([2; 32]).expect("challenge should be valid");
        let client_data = client_data("webauthn.get", &challenge, "https://example.com");
        let authenticator_data = build_authenticator_data("example.com", 8, true);
        let signature = sign_assertion(&signing_key, &authenticator_data, &client_data);

        assert!(matches!(
            rp.verify_authentication(AuthenticationVerification::new(
                &challenge,
                b"credential",
                &client_data,
                &authenticator_data,
                &signature,
                &stored,
                UserHandleVerification::for_identified_user(b"user-handle", None),
            )),
            Err(crate::PasskeyError::SignCountRollback)
        ));
    }

    #[test]
    fn authentication_verifies_signature_before_evaluating_counter() {
        let rp = PasskeyRp::new(
            RelyingParty::new("example.com", "https://example.com").expect("rp should be valid"),
        );
        let stored = StoredCredential::new(
            b"credential".to_vec(),
            public_key_from_signing_key(&test_signing_key()),
            8,
            CredentialBackupState::NotEligible,
        )
        .expect("stored credential should be valid");
        let challenge = Challenge::from_bytes([12; 32]).expect("challenge should be valid");
        let client_data = client_data("webauthn.get", &challenge, "https://example.com");
        let authenticator_data = build_authenticator_data("example.com", 8, true);

        assert!(matches!(
            rp.verify_authentication(AuthenticationVerification::new(
                &challenge,
                b"credential",
                &client_data,
                &authenticator_data,
                &[0x30, 0x00],
                &stored,
                UserHandleVerification::for_identified_user(b"user-handle", None),
            )),
            Err(crate::PasskeyError::InvalidSignature)
        ));
    }

    #[test]
    fn authentication_rejects_untrusted_authenticator_claims() {
        let rp = PasskeyRp::new(
            RelyingParty::new("example.com", "https://example.com").expect("rp should be valid"),
        );
        let signing_key = test_signing_key();
        let stored = StoredCredential::new(
            b"credential".to_vec(),
            public_key_from_signing_key(&signing_key),
            0,
            CredentialBackupState::NotEligible,
        )
        .expect("stored credential should be valid");
        let challenge = Challenge::from_bytes([14; 32]).expect("challenge should be valid");
        let client_data = client_data("webauthn.get", &challenge, "https://example.com");
        let user_handle = UserHandleVerification::for_identified_user(b"user-handle", None);

        let wrong_rp = build_authenticator_data("evil.example", 1, true);
        assert!(matches!(
            rp.verify_authentication(AuthenticationVerification::new(
                &challenge,
                b"credential",
                &client_data,
                &wrong_rp,
                &[0x30, 0x00],
                &stored,
                user_handle,
            )),
            Err(crate::PasskeyError::RpIdHashMismatch)
        ));

        let mut no_presence = build_authenticator_data("example.com", 1, true);
        no_presence[32] &= !0x01;
        assert!(matches!(
            rp.verify_authentication(AuthenticationVerification::new(
                &challenge,
                b"credential",
                &client_data,
                &no_presence,
                &[0x30, 0x00],
                &stored,
                user_handle,
            )),
            Err(crate::PasskeyError::UserPresenceRequired)
        ));

        let attestation =
            build_none_attestation_object("example.com", &signing_key, b"credential", 1, true);
        let attested_data = attestation_authenticator_data(&attestation);
        assert!(matches!(
            rp.verify_authentication(AuthenticationVerification::new(
                &challenge,
                b"credential",
                &client_data,
                &attested_data,
                &[0x30, 0x00],
                &stored,
                user_handle,
            )),
            Err(crate::PasskeyError::UnexpectedAttestedCredentialData)
        ));

        let valid_data = build_authenticator_data("example.com", 1, true);
        assert!(matches!(
            rp.verify_authentication(AuthenticationVerification::new(
                &challenge,
                b"credential",
                &client_data,
                &valid_data,
                &[],
                &stored,
                user_handle,
            )),
            Err(crate::PasskeyError::InvalidSignature)
        ));
        let oversized_signature = vec![0; super::MAX_SIGNATURE_BYTES + 1];
        assert!(matches!(
            rp.verify_authentication(AuthenticationVerification::new(
                &challenge,
                b"credential",
                &client_data,
                &valid_data,
                &oversized_signature,
                &stored,
                user_handle,
            )),
            Err(crate::PasskeyError::InvalidSignature)
        ));
        assert!(matches!(
            rp.verify_authentication(AuthenticationVerification::new(
                &challenge,
                b"credential",
                &client_data,
                &valid_data,
                &[0x30, 0x00],
                &stored,
                UserHandleVerification::for_identified_user(b"expected-user", Some(b"other-user"),),
            )),
            Err(crate::PasskeyError::UserHandleMismatch)
        ));
    }

    #[test]
    fn authentication_rejects_tampered_signed_data_and_updates_backup_state() {
        let rp = PasskeyRp::new(
            RelyingParty::new("example.com", "https://example.com").expect("rp should be valid"),
        );
        let signing_key = test_signing_key();
        let stored = StoredCredential::new(
            b"credential".to_vec(),
            public_key_from_signing_key(&signing_key),
            0,
            CredentialBackupState::Eligible,
        )
        .expect("stored credential should be valid");
        let challenge = Challenge::from_bytes([15; 32]).expect("challenge should be valid");
        let client_data = client_data("webauthn.get", &challenge, "https://example.com");
        let authenticator_data =
            build_authenticator_data_with_backup("example.com", 1, true, true, false);
        let signature = sign_assertion(&signing_key, &authenticator_data, &client_data);
        let user_handle = UserHandleVerification::for_identified_user(b"user-handle", None);

        let mut tampered = authenticator_data.clone();
        tampered[36] = 2;
        assert!(matches!(
            rp.verify_authentication(AuthenticationVerification::new(
                &challenge,
                b"credential",
                &client_data,
                &tampered,
                &signature,
                &stored,
                user_handle,
            )),
            Err(crate::PasskeyError::InvalidSignature)
        ));

        let backed_up = build_authenticator_data_with_backup("example.com", 1, true, true, true);
        let backed_up_signature = sign_assertion(&signing_key, &backed_up, &client_data);
        let verified = rp
            .verify_authentication(AuthenticationVerification::new(
                &challenge,
                b"credential",
                &client_data,
                &backed_up,
                &backed_up_signature,
                &stored,
                user_handle,
            ))
            .expect("backup-state transition should verify");
        assert!(verified.credential().backup_state());
    }

    #[test]
    fn authentication_rejects_nonzero_counter_reset_to_zero() {
        assert!(matches!(
            super::verify_sign_count(8, 0),
            Err(crate::PasskeyError::SignCountRollback)
        ));
        assert!(super::verify_sign_count(0, 0).is_ok());
        assert!(super::verify_sign_count(0, 1).is_ok());
        assert!(super::verify_sign_count(8, 9).is_ok());
    }

    #[test]
    fn authentication_binds_raw_id_and_backup_eligibility() {
        let rp = PasskeyRp::new(
            RelyingParty::new("example.com", "https://example.com").expect("rp should be valid"),
        );
        let signing_key = test_signing_key();
        let stored = StoredCredential::new(
            b"credential".to_vec(),
            public_key_from_signing_key(&signing_key),
            0,
            CredentialBackupState::NotEligible,
        )
        .expect("stored credential should be valid");
        let challenge = Challenge::from_bytes([8; 32]).expect("challenge should be valid");
        let client_data = client_data("webauthn.get", &challenge, "https://example.com");
        let authenticator_data =
            build_authenticator_data_with_backup("example.com", 1, true, true, false);
        let signature = sign_assertion(&signing_key, &authenticator_data, &client_data);

        assert!(matches!(
            rp.verify_authentication(AuthenticationVerification::new(
                &challenge,
                b"different",
                &client_data,
                &authenticator_data,
                &signature,
                &stored,
                UserHandleVerification::for_identified_user(b"user-handle", None),
            )),
            Err(crate::PasskeyError::CredentialIdMismatch)
        ));
        assert!(matches!(
            rp.verify_authentication(AuthenticationVerification::new(
                &challenge,
                b"credential",
                &client_data,
                &authenticator_data,
                &signature,
                &stored,
                UserHandleVerification::for_identified_user(b"user-handle", None),
            )),
            Err(crate::PasskeyError::BackupEligibilityChanged)
        ));
    }

    #[test]
    fn user_verification_is_required_by_default_and_can_be_explicitly_relaxed() {
        let rp = PasskeyRp::new(
            RelyingParty::new("example.com", "https://example.com").expect("rp should be valid"),
        );
        let signing_key = test_signing_key();
        let stored = StoredCredential::new(
            b"credential".to_vec(),
            public_key_from_signing_key(&signing_key),
            0,
            CredentialBackupState::NotEligible,
        )
        .expect("stored credential should be valid");
        let challenge = Challenge::from_bytes([10; 32]).expect("challenge should be valid");
        let client_data = client_data("webauthn.get", &challenge, "https://example.com");
        let authenticator_data = build_authenticator_data("example.com", 1, false);
        let signature = sign_assertion(&signing_key, &authenticator_data, &client_data);
        let verification = AuthenticationVerification::new(
            &challenge,
            b"credential",
            &client_data,
            &authenticator_data,
            &signature,
            &stored,
            UserHandleVerification::for_identified_user(b"user-handle", None),
        );

        assert!(matches!(
            rp.verify_authentication(verification),
            Err(crate::PasskeyError::UserVerificationRequired)
        ));
        assert!(
            rp.verify_authentication(
                verification.with_user_verification(super::UserVerificationPolicy::Preferred)
            )
            .is_ok()
        );
    }

    #[test]
    fn user_handle_policy_binds_identified_and_discoverable_users() {
        assert!(
            UserHandleVerification::for_identified_user(b"user-a", None)
                .verify()
                .is_ok()
        );
        assert!(
            UserHandleVerification::for_identified_user(b"user-a", Some(b"user-a"))
                .verify()
                .is_ok()
        );
        assert!(matches!(
            UserHandleVerification::for_identified_user(b"user-a", Some(b"user-b")).verify(),
            Err(crate::PasskeyError::UserHandleMismatch)
        ));
        assert!(matches!(
            UserHandleVerification::for_discoverable_credential(b"user-a", None).verify(),
            Err(crate::PasskeyError::UserHandleRequired)
        ));
        assert!(
            UserHandleVerification::for_discoverable_credential(b"user-a", Some(b"user-a"))
                .verify()
                .is_ok()
        );
    }

    #[test]
    fn stored_credential_deserialization_preserves_id_invariants() {
        let signing_key = test_signing_key();
        let public_key = public_key_from_signing_key(&signing_key);
        let empty = json!({
            "version": 1,
            "credential_id": [],
            "public_key": public_key,
            "sign_count": 0,
            "backup_eligible": false,
            "backup_state": false
        });
        assert!(serde_json::from_value::<StoredCredential>(empty).is_err());

        let oversized = json!({
            "version": 1,
            "credential_id": vec![0; crate::authenticator::MAX_CREDENTIAL_ID_BYTES + 1],
            "public_key": public_key_from_signing_key(&signing_key),
            "sign_count": 0,
            "backup_eligible": false,
            "backup_state": false
        });
        assert!(serde_json::from_value::<StoredCredential>(oversized).is_err());

        assert!(
            StoredCredential::new(
                vec![1; crate::authenticator::MAX_CREDENTIAL_ID_BYTES],
                public_key_from_signing_key(&signing_key),
                0,
                CredentialBackupState::NotEligible,
            )
            .is_ok()
        );
        assert!(matches!(
            StoredCredential::new(
                vec![1; crate::authenticator::MAX_CREDENTIAL_ID_BYTES + 1],
                public_key_from_signing_key(&signing_key),
                0,
                CredentialBackupState::NotEligible,
            ),
            Err(crate::PasskeyError::CredentialIdTooLarge)
        ));
        assert!(matches!(
            StoredCredential::new(
                Vec::new(),
                public_key_from_signing_key(&signing_key),
                0,
                CredentialBackupState::NotEligible,
            ),
            Err(crate::PasskeyError::EmptyCredentialId)
        ));
    }

    #[test]
    fn stored_credential_rejects_impossible_backup_state() {
        assert!(matches!(
            CredentialBackupState::from_flags(false, true),
            Err(crate::PasskeyError::InvalidBackupState)
        ));
    }

    #[test]
    fn stored_credential_wire_format_is_versioned_and_round_trips() {
        let credential = StoredCredential::new(
            b"credential".to_vec(),
            public_key_from_signing_key(&test_signing_key()),
            7,
            CredentialBackupState::BackedUp,
        )
        .expect("stored credential should be valid");
        let value = serde_json::to_value(&credential).expect("credential should serialize");
        assert_eq!(value["version"], 1);
        assert_eq!(
            serde_json::from_value::<StoredCredential>(value)
                .expect("credential should deserialize"),
            credential
        );

        let unsupported = json!({
            "version": 2,
            "credential_id": [1],
            "public_key": public_key_from_signing_key(&test_signing_key()),
            "sign_count": 0,
            "backup_eligible": false,
            "backup_state": false
        });
        assert!(serde_json::from_value::<StoredCredential>(unsupported).is_err());
    }

    fn client_data(type_: &str, challenge: &Challenge, origin: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "type": type_,
            "challenge": challenge.to_base64url(),
            "origin": origin,
        }))
        .expect("client data should encode")
    }

    fn test_signing_key() -> SigningKey {
        SigningKey::from_slice(&[3; 32]).expect("test key should be valid")
    }

    fn cose_key_for(signing_key: &SigningKey) -> Vec<u8> {
        let public = signing_key.verifying_key().to_encoded_point(false);
        let x = public.x().expect("x should exist").to_vec();
        let y = public.y().expect("y should exist").to_vec();
        let mut map = BTreeMap::new();
        map.insert(Value::Integer(1), Value::Integer(2));
        map.insert(Value::Integer(3), Value::Integer(-7));
        map.insert(Value::Integer(-1), Value::Integer(1));
        map.insert(Value::Integer(-2), Value::Bytes(x));
        map.insert(Value::Integer(-3), Value::Bytes(y));
        serde_cbor_2::to_vec(&Value::Map(map)).expect("COSE key should encode")
    }

    fn build_authenticator_data(rp_id: &str, sign_count: u32, user_verified: bool) -> Vec<u8> {
        build_authenticator_data_with_backup(rp_id, sign_count, user_verified, false, false)
    }

    fn build_authenticator_data_with_backup(
        rp_id: &str,
        sign_count: u32,
        user_verified: bool,
        backup_eligible: bool,
        backup_state: bool,
    ) -> Vec<u8> {
        let mut raw = Vec::new();
        raw.extend_from_slice(&sha256(rp_id.as_bytes()));
        let mut flags = 0x01;
        if user_verified {
            flags |= 0x04;
        }
        if backup_eligible {
            flags |= 0x08;
        }
        if backup_state {
            flags |= 0x10;
        }
        raw.push(flags);
        raw.extend_from_slice(&sign_count.to_be_bytes());
        raw
    }

    fn build_none_attestation_object(
        rp_id: &str,
        signing_key: &SigningKey,
        credential_id: &[u8],
        sign_count: u32,
        user_verified: bool,
    ) -> Vec<u8> {
        build_attestation_object(
            "none",
            rp_id,
            signing_key,
            credential_id,
            sign_count,
            user_verified,
        )
    }

    fn build_attestation_object(
        fmt: &str,
        rp_id: &str,
        signing_key: &SigningKey,
        credential_id: &[u8],
        sign_count: u32,
        user_verified: bool,
    ) -> Vec<u8> {
        let mut auth_data = build_authenticator_data(rp_id, sign_count, user_verified);
        let flags = auth_data[32] | 0x40;
        auth_data[32] = flags;
        auth_data.extend_from_slice(&[1; 16]);
        auth_data.extend_from_slice(
            &u16::try_from(credential_id.len())
                .expect("credential id should fit")
                .to_be_bytes(),
        );
        auth_data.extend_from_slice(credential_id);
        auth_data.extend_from_slice(&cose_key_for(signing_key));

        wrap_attestation_object(fmt, auth_data)
    }

    fn wrap_attestation_object(fmt: &str, auth_data: Vec<u8>) -> Vec<u8> {
        let mut map = BTreeMap::new();
        map.insert(Value::Text("fmt".to_owned()), Value::Text(fmt.to_owned()));
        map.insert(Value::Text("authData".to_owned()), Value::Bytes(auth_data));
        map.insert(
            Value::Text("attStmt".to_owned()),
            Value::Map(BTreeMap::new()),
        );
        serde_cbor_2::to_vec(&Value::Map(map)).expect("attestation should encode")
    }

    fn attestation_authenticator_data(attestation: &[u8]) -> Vec<u8> {
        let Value::Map(map) =
            serde_cbor_2::from_slice(attestation).expect("attestation should decode")
        else {
            panic!("attestation should be a map");
        };
        let Some(Value::Bytes(auth_data)) = map.get(&Value::Text("authData".to_owned())) else {
            panic!("authData should exist");
        };
        auth_data.clone()
    }

    fn set_attestation_flag(attestation: &mut Vec<u8>, flag: u8, enabled: bool) {
        let Value::Map(mut map) =
            serde_cbor_2::from_slice(attestation).expect("attestation should decode")
        else {
            panic!("attestation should be a map");
        };
        let Some(Value::Bytes(auth_data)) = map.get_mut(&Value::Text("authData".to_owned())) else {
            panic!("authData should exist");
        };
        if enabled {
            auth_data[32] |= flag;
        } else {
            auth_data[32] &= !flag;
        }
        *attestation = serde_cbor_2::to_vec(&Value::Map(map)).expect("attestation should encode");
    }

    fn sign_assertion(
        signing_key: &SigningKey,
        authenticator_data: &[u8],
        client_data_json: &[u8],
    ) -> Vec<u8> {
        let mut signed_data = Vec::new();
        signed_data.extend_from_slice(authenticator_data);
        signed_data.extend_from_slice(&sha256(client_data_json));
        let signature: Signature = signing_key.sign(&signed_data);
        signature.to_der().as_bytes().to_vec()
    }

    fn public_key_from_signing_key(signing_key: &SigningKey) -> crate::PublicKey {
        let cose = cose_key_for(signing_key);
        crate::PublicKey::from_cose_key(&cose).expect("COSE key should parse")
    }

    #[test]
    fn authenticator_flags_accessors_cover_backup_bits() {
        let flags = AuthenticatorFlags::try_from_raw(0x01 | 0x04 | 0x08 | 0x10)
            .expect("flags should be valid");
        assert!(flags.user_present());
        assert!(flags.user_verified());
        assert!(flags.backup_eligible());
        assert!(flags.backup_state());
        assert_eq!(flags.raw(), 0x1d);
    }

    #[test]
    fn parsed_authenticator_data_keeps_attested_credential_data() {
        let signing_key = test_signing_key();
        let attestation =
            build_none_attestation_object("example.com", &signing_key, b"credential-id", 1, true);
        let value: Value = serde_cbor_2::from_slice(&attestation).expect("CBOR should parse");
        let Value::Map(map) = value else {
            panic!("attestation should be a map");
        };
        let Some(Value::Bytes(auth_data)) = map.get(&Value::Text("authData".to_owned())) else {
            panic!("authData should exist");
        };

        let parsed = AuthenticatorData::parse(auth_data).expect("auth data should parse");
        let AttestedCredentialData { credential_id, .. } = parsed
            .attested_credential_data
            .expect("attested data should exist");
        assert_eq!(credential_id, b"credential-id");
    }

    #[test]
    fn base64url_encoder_is_used_by_test_client_data() {
        let challenge = Challenge::from_bytes([4; 32]).expect("challenge should be valid");
        let json = client_data("webauthn.get", &challenge, "https://example.com");
        let text = String::from_utf8(json).expect("json should be utf8");
        assert!(text.contains(&encode_base64url([4; 32])));
    }
}
