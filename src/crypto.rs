use p256::Sec1Point;
use p256::ecdsa::signature::MultipartVerifier;
use p256::ecdsa::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::PasskeyError;

#[cfg(all(
    feature = "graviola",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
static USE_GRAVIOLA: std::sync::LazyLock<bool> = std::sync::LazyLock::new(|| {
    // Graviola 0.4.5's x86 probe assumes these features accompany AVX2.
    // Check them explicitly for VMs with individually masked CPU features.
    #[cfg(target_arch = "x86_64")]
    if !(is_x86_feature_detected!("bmi2")
        && is_x86_feature_detected!("ssse3")
        && is_x86_feature_detected!("sse4.1"))
    {
        return false;
    }
    graviola::util::is_cpu_supported()
});

pub(crate) fn sha256(input: &[u8]) -> [u8; 32] {
    #[cfg(all(
        feature = "graviola",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    if *USE_GRAVIOLA {
        let mut hash = graviola::hashing::sha2::Sha256Context::new();
        hash.update(input);
        return hash.finish();
    }
    Sha256::digest(input).into()
}

pub(crate) fn verify_es256(
    point: &Sec1Point,
    message: &[&[u8]],
    der_signature: &[u8],
) -> Result<(), PasskeyError> {
    // Enforce the same DER and scalar rules before either backend verifies.
    let signature =
        Signature::from_der(der_signature).map_err(|_| PasskeyError::InvalidSignature)?;

    #[cfg(all(
        feature = "graviola",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    if *USE_GRAVIOLA {
        use graviola::signing::ecdsa::{P256, VerifyingKey as GraviolaKey};
        let key = GraviolaKey::<P256>::from_x962_uncompressed(point.as_bytes())
            .map_err(|_| PasskeyError::InvalidPublicKey)?;
        return key
            .verify::<graviola::hashing::Sha256>(message, &signature.to_bytes())
            .map_err(|_| PasskeyError::InvalidSignature);
    }
    let key = VerifyingKey::from_sec1_point(point).map_err(|_| PasskeyError::InvalidPublicKey)?;
    key.multipart_verify(message, &signature)
        .map_err(|_| PasskeyError::InvalidSignature)
}
