use crate::error::{Result, SessvaultError};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use keyring::Entry;
use rand::RngCore;

const SERVICE: &str = "sessvault";
const USERNAME: &str = "master-key";

pub fn master_key() -> Result<[u8; 32]> {
    if let Ok(hex) = std::env::var("SESSVAULT_MASTER_KEY_HEX") {
        let bytes = hex_decode(hex.trim())?;
        if bytes.len() != 32 {
            return Err(SessvaultError::Crypto(
                "SESSVAULT_MASTER_KEY_HEX must be 32 bytes hex".into(),
            ));
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes);
        return Ok(key);
    }
    let entry =
        Entry::new(SERVICE, USERNAME).map_err(|e| SessvaultError::Keyring(e.to_string()))?;
    match entry.get_password() {
        Ok(hex) => {
            let bytes = hex_decode(&hex)?;
            if bytes.len() != 32 {
                return Err(SessvaultError::Crypto("master key has wrong length".into()));
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes);
            Ok(key)
        }
        Err(_) => {
            let mut key = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut key);
            let hex = hex_encode(&key);
            entry
                .set_password(&hex)
                .map_err(|e| SessvaultError::Keyring(e.to_string()))?;
            Ok(key)
        }
    }
}

pub fn encrypt_with_key(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key).expect("valid key length");
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    #[allow(deprecated)]
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(nonce, plaintext)
        .map_err(|e| SessvaultError::Crypto(e.to_string()))?;
    let mut out = Vec::with_capacity(12 + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn decrypt_with_key(key: &[u8; 32], blob: &[u8]) -> Result<Vec<u8>> {
    if blob.len() < 12 + 16 {
        return Err(SessvaultError::Crypto("ciphertext too short".into()));
    }
    let cipher = Aes256Gcm::new_from_slice(key).expect("valid key length");
    #[allow(deprecated)]
    let nonce = Nonce::from_slice(&blob[..12]);
    let ct = &blob[12..];
    cipher
        .decrypt(nonce, ct)
        .map_err(|e| SessvaultError::Crypto(e.to_string()))
}

pub fn encrypt(plaintext: &[u8]) -> Result<Vec<u8>> {
    let key = master_key()?;
    encrypt_with_key(&key, plaintext)
}

pub fn decrypt(blob: &[u8]) -> Result<Vec<u8>> {
    let key = master_key()?;
    decrypt_with_key(&key, blob)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn hex_decode(s: &str) -> Result<Vec<u8>> {
    if s.len() % 2 != 0 {
        return Err(SessvaultError::Crypto("odd hex length".into()));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        let byte = u8::from_str_radix(&s[i..i + 2], 16)
            .map_err(|_| SessvaultError::Crypto("invalid hex".into()))?;
        out.push(byte);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let key = [7u8; 32];
        let pt = b"hello secret";
        let blob = encrypt_with_key(&key, pt).unwrap();
        let dec = decrypt_with_key(&key, &blob).unwrap();
        assert_eq!(dec, pt);
        let mut bad = blob.clone();
        bad[12] ^= 1;
        assert!(decrypt_with_key(&key, &bad).is_err());
    }

    #[test]
    fn decrypt_too_short() {
        let key = [7u8; 32];
        assert!(decrypt_with_key(&key, &[]).is_err());
        assert!(decrypt_with_key(&key, &[0u8; 12]).is_err()); // missing tag
        assert!(decrypt_with_key(&key, &[0u8; 27]).is_err()); // 12+15, tag incomplete
    }

    #[test]
    fn decrypt_wrong_key_fails() {
        let k1 = [7u8; 32];
        let k2 = [9u8; 32];
        let pt = b"secret payload";
        let blob = encrypt_with_key(&k1, pt).unwrap();
        assert!(decrypt_with_key(&k2, &blob).is_err());
    }

    #[test]
    fn hex_decode_errors() {
        // odd length
        assert!(hex_decode("abc").is_err());
        // invalid char
        assert!(hex_decode("zz").is_err());
        // empty is ok
        assert_eq!(hex_decode("").unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn master_key_from_env() {
        // valid 32-byte key
        let hex = "00".repeat(32);
        unsafe {
            std::env::set_var("SESSVAULT_MASTER_KEY_HEX", &hex);
        }
        let k = master_key().unwrap();
        assert_eq!(k, [0u8; 32]);
        // wrong length
        unsafe {
            std::env::set_var("SESSVAULT_MASTER_KEY_HEX", "abcd");
        }
        assert!(master_key().is_err());
        unsafe {
            std::env::remove_var("SESSVAULT_MASTER_KEY_HEX");
        }
    }
}
