//! Base64url without padding (RFC 4648 §5), the encoding used by JOSE, and the usual
//! one with padding (§4) for formats that others have made.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

/// Encode bytes as unpadded base64url.
pub fn encode(data: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// Decode unpadded base64url. Padded or non-canonical input is rejected.
pub fn decode(data: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(data).ok()
}

/// Encode bytes as padded base64, with `+` and `/`.
pub fn encode_padded(data: impl AsRef<[u8]>) -> String {
    STANDARD.encode(data)
}

/// Decode padded base64. Non-canonical input is rejected.
pub fn decode_padded(data: &str) -> Option<Vec<u8>> {
    STANDARD.decode(data).ok()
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
    fn the_usual_one_has_padding() {
        let data = b"\xfb\xff\x00\x01";
        assert_eq!(encode_padded(data), "+/8AAQ==");
        assert_eq!(decode_padded("+/8AAQ==").unwrap(), data);
        for wrong in ["+/8AAQ", "-_8AAQ==", "+/8AAR==", "+/8AAQ=="[1..].into()] {
            assert!(decode_padded(wrong).is_none(), "{wrong}");
        }
    }

    #[test]
    fn rejects_non_canonical_trailing_bits() {
        // "aGk" is canonical for "hi"; "aGl" decodes to the same bytes with
        // stray trailing bits and must be refused to stop token malleability.
        assert_eq!(decode("aGk").unwrap(), b"hi");
        assert!(decode("aGl").is_none());
    }
}
