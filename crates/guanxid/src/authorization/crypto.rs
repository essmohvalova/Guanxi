//! RustCrypto-backed cryptographic primitives for policy bundle integrity and origin
//! authentication (`sha2 0.10`, `hmac 0.12`, `subtle 2`, `zeroize 1.8`).
//!
//! No custom cryptographic primitives or `unsafe` memory wiping are implemented here.

use std::fmt;

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const REDACTED: &str = "<redacted>";

type HmacSha256 = Hmac<Sha256>;

/// Symmetric key bytes erased on drop via `zeroize::Zeroizing` with a redacted `Debug` formatter.
#[derive(Clone)]
pub struct SecretKey {
    bytes: Zeroizing<Vec<u8>>,
}

impl SecretKey {
    /// Wraps raw key bytes. Returns `None` if `bytes` is empty.
    pub fn new(bytes: Vec<u8>) -> Option<Self> {
        if bytes.is_empty() {
            return None;
        }
        Some(Self {
            bytes: Zeroizing::new(bytes),
        })
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SecretKey").field(&REDACTED).finish()
    }
}

/// Constant-time equality comparison via `subtle::ConstantTimeEq`.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    bool::from(a.ct_eq(b))
}

/// Encodes bytes as lowercase ASCII hexadecimal.
pub fn to_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodes an exact 64-character lowercase ASCII hexadecimal string into 32 bytes.
pub fn decode_lower_hex_32(hex: &str) -> Option<[u8; 32]> {
    let raw = hex.as_bytes();
    if raw.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (idx, chunk) in raw.as_chunks::<2>().0.iter().enumerate() {
        let hi = decode_lower_nibble(chunk[0])?;
        let lo = decode_lower_nibble(chunk[1])?;
        out[idx] = (hi << 4) | lo;
    }
    Some(out)
}

fn decode_lower_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// Computes SHA-256 over `data` using RustCrypto `sha2`.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Computes HMAC-SHA256 using RustCrypto `hmac`.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC-SHA256 accepts keys of any length");
    mac.update(message);
    mac.finalize().into_bytes().into()
}

/// Verifies an HMAC-SHA256 tag in constant time via `hmac::Mac::verify_slice`.
pub fn verify_hmac_sha256(key: &[u8], message: &[u8], expected_tag: &[u8]) -> bool {
    let Ok(mut mac) = <HmacSha256 as Mac>::new_from_slice(key) else {
        return false;
    };
    mac.update(message);
    mac.verify_slice(expected_tag).is_ok()
}

/// Streaming, length-prefixed canonical SHA-256 writer preventing field-boundary ambiguity.
pub(crate) struct CanonicalWriter {
    hasher: Sha256,
}

impl CanonicalWriter {
    pub(crate) fn new(domain_tag: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(domain_tag);
        Self { hasher }
    }

    pub(crate) fn write_bytes(&mut self, bytes: &[u8]) {
        self.hasher.update((bytes.len() as u64).to_be_bytes());
        self.hasher.update(bytes);
    }

    pub(crate) fn write_str(&mut self, s: &str) {
        self.write_bytes(s.as_bytes());
    }

    pub(crate) fn write_u64(&mut self, v: u64) {
        self.hasher.update(v.to_be_bytes());
    }

    pub(crate) fn write_bool(&mut self, v: bool) {
        self.hasher.update([u8::from(v)]);
    }

    pub(crate) fn finish_sha256(self) -> [u8; 32] {
        self.hasher.finalize().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_single_and_multi_block_fips_vectors() {
        assert_eq!(
            to_lower_hex(&sha256_bytes(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            to_lower_hex(&sha256_bytes(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // FIPS 180-4 multi-block 448-bit (56-byte) message spanning two 64-byte blocks.
        assert_eq!(
            to_lower_hex(&sha256_bytes(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn hmac_sha256_matches_rfc4231_short_and_multi_block_vectors() {
        // RFC 4231 Test Case 2
        let tc2_key = b"Jefe";
        let tc2_msg = b"what do ya want for nothing?";
        let tc2_tag = hmac_sha256(tc2_key, tc2_msg);
        assert_eq!(
            to_lower_hex(&tc2_tag),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert!(verify_hmac_sha256(tc2_key, tc2_msg, &tc2_tag));
        let mut flipped = tc2_tag;
        flipped[0] ^= 0x01;
        assert!(!verify_hmac_sha256(tc2_key, tc2_msg, &flipped));
        assert!(!verify_hmac_sha256(tc2_key, tc2_msg, &tc2_tag[..31]));

        // RFC 4231 Test Case 6 (key > 64 bytes)
        let long_key = [0xaau8; 131];
        let tc6_msg = b"Test Using Larger Than Block-Size Key - Hash Key First";
        let tc6_tag = hmac_sha256(&long_key, tc6_msg);
        assert_eq!(
            to_lower_hex(&tc6_tag),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
        assert!(verify_hmac_sha256(&long_key, tc6_msg, &tc6_tag));

        // RFC 4231 Test Case 7 (key > 64 bytes and multi-block message)
        let tc7_msg = b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.";
        let tc7_tag = hmac_sha256(&long_key, tc7_msg);
        assert_eq!(
            to_lower_hex(&tc7_tag),
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"
        );
        assert!(verify_hmac_sha256(&long_key, tc7_msg, &tc7_tag));
    }

    #[test]
    fn constant_time_eq_and_hex_decoder_behave_strictly() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));

        let good = "0123456789abcdef".repeat(4);
        assert!(decode_lower_hex_32(&good).is_some());
        assert!(decode_lower_hex_32(&good.to_ascii_uppercase()).is_none());
        assert!(decode_lower_hex_32(&good[..62]).is_none());
        assert!(decode_lower_hex_32(&format!("{}z", &good[..63])).is_none());
    }

    #[test]
    fn secret_key_debug_is_redacted() {
        let key = SecretKey::new(b"SECRET_CANARY_KEY_BYTES".to_vec()).expect("non-empty key");
        let dbg = format!("{key:?}");
        assert!(!dbg.contains("SECRET_CANARY_KEY_BYTES"));
        assert!(dbg.contains("<redacted>"));
        assert!(SecretKey::new(Vec::new()).is_none());
    }
}
