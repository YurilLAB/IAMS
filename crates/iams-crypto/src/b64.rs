//! Base64url without padding (RFC 4648 §5), the encoding used by JOSE.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// Encode bytes as unpadded base64url.
pub fn encode(data: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// Decode unpadded base64url. Padded or non-canonical input is rejected.
pub fn decode(data: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(data).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let data = b"\x00\xffhello world";
        assert_eq!(decode(&encode(data)).unwrap(), data);
    }

    #[test]
    fn rejects_padding_and_standard_alphabet() {
        assert!(decode("aGk=").is_none());
        assert!(decode("a+b/").is_none());
    }

    #[test]
    fn rejects_non_canonical_trailing_bits() {
        // "aGk" is canonical for "hi"; "aGl" decodes to the same bytes with
        // stray trailing bits and must be refused to stop token malleability.
        assert_eq!(decode("aGk").unwrap(), b"hi");
        assert!(decode("aGl").is_none());
    }
}
