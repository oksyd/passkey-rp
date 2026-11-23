use base64::Engine as _;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};

use crate::PasskeyError;

/// Encodes bytes using unpadded base64url.
///
/// The output uses the URL-safe alphabet and never contains `=` padding. It is
/// suitable for `WebAuthn` JSON fields such as challenges and credential IDs.
#[must_use]
pub fn encode_base64url(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodes padded or unpadded base64url data into bytes.
///
/// The standard base64 `+` and `/` characters are rejected.
///
/// # Errors
///
/// Returns [`PasskeyError::InvalidBase64Url`] when `value` is not valid
/// base64url or has invalid padding.
pub fn decode_base64url(value: &str) -> Result<Vec<u8>, PasskeyError> {
    let engine = if value.ends_with('=') {
        &URL_SAFE
    } else {
        &URL_SAFE_NO_PAD
    };
    engine
        .decode(value)
        .map_err(|_| PasskeyError::InvalidBase64Url)
}

#[cfg(test)]
mod tests {
    use super::{decode_base64url, encode_base64url};

    #[test]
    fn base64url_accepts_padded_and_unpadded_values() {
        assert_eq!(encode_base64url([1, 2, 3]), "AQID");
        assert_eq!(decode_base64url("AQID").expect("valid data"), [1, 2, 3]);
        assert_eq!(decode_base64url("AQI=").expect("valid data"), [1, 2]);
        assert_eq!(decode_base64url("AQI").expect("valid data"), [1, 2]);
    }

    #[test]
    fn base64url_rejects_invalid_alphabet_and_padding() {
        for value in ["AQI+", "AQI/", "AQ=", "AQI===", "***"] {
            assert!(matches!(
                decode_base64url(value),
                Err(crate::PasskeyError::InvalidBase64Url)
            ));
        }
    }
}
