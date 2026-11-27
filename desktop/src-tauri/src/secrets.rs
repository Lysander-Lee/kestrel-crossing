use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

const KEK_ENVELOPE_MAGIC: &[u8; 5] = b"PVMK1";
const KEK_NONCE_LEN: usize = 12;

/// Seals plaintext using a 256-bit key-encryption key (AES-256-GCM with random nonce).
pub fn seal_with_kek(kek: &[u8; 32], plain: &[u8]) -> Result<Vec<u8>, String> {
    if plain.is_empty() {
        return Ok(Vec::new());
    }
    let cipher = Aes256Gcm::new_from_slice(kek).map_err(|_| "Invalid KEK length.".to_string())?;
    let mut nonce_bytes = [0u8; KEK_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plain)
        .map_err(|_| "AES-256-GCM envelope encryption failed.".to_string())?;
    let mut out = Vec::with_capacity(KEK_ENVELOPE_MAGIC.len() + KEK_NONCE_LEN + ciphertext.len());
    out.extend_from_slice(KEK_ENVELOPE_MAGIC);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Opens and authenticates a KEK-sealed AES-256-GCM payload into zeroized memory.
pub fn open_with_kek(kek: &[u8; 32], blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    let min_len = KEK_ENVELOPE_MAGIC.len() + KEK_NONCE_LEN + 16;
    if blob.len() < min_len {
        return Err("KEK envelope ciphertext is truncated.".to_string());
    }
    if &blob[..KEK_ENVELOPE_MAGIC.len()] != KEK_ENVELOPE_MAGIC {
        return Err("KEK envelope magic mismatch.".to_string());
    }
    let nonce_start = KEK_ENVELOPE_MAGIC.len();
    let ct_start = nonce_start + KEK_NONCE_LEN;
    let cipher = Aes256Gcm::new_from_slice(kek).map_err(|_| "Invalid KEK length.".to_string())?;
    let nonce = Nonce::from_slice(&blob[nonce_start..ct_start]);
    let plain = cipher
        .decrypt(nonce, &blob[ct_start..])
        .map_err(|_| "KEK envelope decryption or authentication failed.".to_string())?;
    Ok(Zeroizing::new(plain))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretRef {
    pub logical_key_id: String,
    pub version: u64,
    pub kind: String,
    pub fingerprint: Option<String>,
    pub custody: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SecretMetadata {
    format: u8,
    #[serde(rename = "ref")]
    secret_ref: SecretRef,
    status: String,
}

pub fn default_secrets_dir() -> Result<PathBuf, String> {
    #[cfg(windows)]
    {
        let local_app = std::env::var("LOCALAPPDATA")
            .map_err(|_| "Windows LOCALAPPDATA environment variable is missing.".to_string())?;
        return Ok(PathBuf::from(local_app).join("PersonalVPNManager-secrets"));
    }
    #[cfg(not(windows))]
    {
        let home = std::env::var("HOME")
            .map_err(|_| "HOME environment variable is missing.".to_string())?;
        Ok(PathBuf::from(home).join(".pvm-secrets"))
    }
}

pub fn generate_reality_keypair() -> (Zeroizing<[u8; 32]>, String) {
    let secret = StaticSecret::random_from_rng(OsRng);
    let public = PublicKey::from(&secret);
    let priv_bytes = Zeroizing::new(secret.to_bytes());
    let pub_b64u = URL_SAFE_NO_PAD.encode(public.as_bytes());
    (priv_bytes, pub_b64u)
}

pub fn address_for_ref(secret_ref: &SecretRef) -> String {
    let identity = serde_json::json!([secret_ref.logical_key_id, secret_ref.version]);
    let encoded = serde_json::to_string(&identity).expect("valid array json");
    let digest = Sha256::digest(encoded.as_bytes());
    hex::encode(digest)
}

#[cfg(windows)]
mod dpapi {
    use std::ptr;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    use zeroize::Zeroizing;

    pub fn protect(plain: &[u8]) -> Result<Vec<u8>, String> {
        if plain.is_empty() {
            return Ok(Vec::new());
        }
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(plain.len()).map_err(|_| "DPAPI buffer too large".to_string())?,
            pbData: plain.as_ptr() as *mut u8,
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };
        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                ptr::null(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 || out_blob.pbData.is_null() {
            return Err("Windows DPAPI CryptProtectData failed.".to_string());
        }
        let slice = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
        let cipher = slice.to_vec();
        unsafe {
            ptr::write_bytes(out_blob.pbData, 0, out_blob.cbData as usize);
            LocalFree(out_blob.pbData as _);
        }
        Ok(cipher)
    }

    pub fn unprotect(cipher: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        if cipher.is_empty() {
            return Err("DPAPI ciphertext is empty.".to_string());
        }
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(cipher.len()).map_err(|_| "DPAPI buffer too large".to_string())?,
            pbData: cipher.as_ptr() as *mut u8,
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };
        let ok = unsafe {
            CryptUnprotectData(
                &in_blob,
                ptr::null_mut(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 || out_blob.pbData.is_null() {
            return Err("Windows DPAPI CryptUnprotectData failed.".to_string());
        }
        let slice = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
        let plain = Zeroizing::new(slice.to_vec());
        unsafe {
            ptr::write_bytes(out_blob.pbData, 0, out_blob.cbData as usize);
            LocalFree(out_blob.pbData as _);
        }
        Ok(plain)
    }
}

#[cfg(target_os = "macos")]
mod dpapi {
    use super::{open_with_kek, seal_with_kek};
    use rand::rngs::OsRng;
    use rand::RngCore;
    use security_framework::passwords::{get_generic_password, set_generic_password};
    use std::sync::{Mutex, OnceLock};
    use zeroize::Zeroizing;

    const KEYCHAIN_SERVICE: &str = "com.kestrelcrossing.pvm";
    const KEYCHAIN_ACCOUNT: &str = "master-kek";
    static CACHED_KEK: OnceLock<Mutex<Option<Zeroizing<[u8; 32]>>>> = OnceLock::new();

    fn load_or_create_kek() -> Result<Zeroizing<[u8; 32]>, String> {
        let cache = CACHED_KEK.get_or_init(|| Mutex::new(None));
        if let Ok(guard) = cache.lock() {
            if let Some(existing) = guard.as_ref() {
                return Ok(existing.clone());
            }
        }

        let kek = match get_generic_password(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT) {
            Ok(bytes) => {
                if bytes.len() != 32 {
                    return Err("macOS Keychain master KEK length is invalid.".to_string());
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                Zeroizing::new(arr)
            }
            Err(_) => {
                let mut arr = [0u8; 32];
                OsRng.fill_bytes(&mut arr);
                let fresh = Zeroizing::new(arr);
                set_generic_password(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT, fresh.as_slice())
                    .map_err(|e| format!("Failed to store master KEK in macOS Keychain: {e}"))?;
                fresh
            }
        };

        if let Ok(mut guard) = cache.lock() {
            *guard = Some(kek.clone());
        }
        Ok(kek)
    }

    pub fn protect(plain: &[u8]) -> Result<Vec<u8>, String> {
        let kek = load_or_create_kek()?;
        seal_with_kek(&kek, plain)
    }

    pub fn unprotect(cipher: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        let kek = load_or_create_kek()?;
        open_with_kek(&kek, cipher)
    }
}

#[cfg(all(not(windows), not(target_os = "macos")))]
mod dpapi {
    use zeroize::Zeroizing;

    pub fn protect(_plain: &[u8]) -> Result<Vec<u8>, String> {
        Err("Linux SecretService adapter is not yet enabled.".to_string())
    }

    pub fn unprotect(_cipher: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        Err("Linux SecretService adapter is not yet enabled.".to_string())
    }
}

pub struct LocalSecretStore {
    dir: PathBuf,
}

impl LocalSecretStore {
    pub fn new(dir: impl AsRef<Path>) -> Self {
        Self {
            dir: dir.as_ref().to_path_buf(),
        }
    }

    pub fn open_default() -> Result<Self, String> {
        Ok(Self::new(default_secrets_dir()?))
    }

    fn record_path(&self, secret_ref: &SecretRef) -> PathBuf {
        self.dir.join(format!("{}.dpapi", address_for_ref(secret_ref)))
    }

    pub fn put_active(&self, secret_ref: &SecretRef, plaintext: &[u8]) -> Result<(), String> {
        if secret_ref.custody != "local" {
            return Err("External custody secret cannot be stored locally.".to_string());
        }
        if plaintext.is_empty() {
            return Err("Secret payload cannot be empty.".to_string());
        }
        std::fs::create_dir_all(&self.dir).map_err(|e| format!("create secrets dir failed: {e}"))?;
        let ciphertext = dpapi::protect(plaintext)?;
        let cipher_digest = Sha256::digest(&ciphertext);
        let meta = SecretMetadata {
            format: 1,
            secret_ref: secret_ref.clone(),
            status: "active".to_string(),
        };
        let meta_map: BTreeMap<String, Value> = match serde_json::to_value(&meta).map_err(|e| e.to_string())? {
            Value::Object(map) => map.into_iter().collect(),
            _ => unreachable!(),
        };
        let meta_bytes = serde_json::to_vec(&meta_map).map_err(|e| e.to_string())?;
        let mut header_plain = Zeroizing::new(Vec::with_capacity(32 + meta_bytes.len()));
        header_plain.extend_from_slice(&cipher_digest);
        header_plain.extend_from_slice(&meta_bytes);
        let header_cipher = dpapi::protect(&header_plain)?;

        let header_len = u32::try_from(header_cipher.len()).map_err(|_| "header too large".to_string())?;
        let mut blob = Vec::with_capacity(4 + header_cipher.len() + ciphertext.len());
        blob.extend_from_slice(&header_len.to_le_bytes());
        blob.extend_from_slice(&header_cipher);
        blob.extend_from_slice(&ciphertext);
        std::fs::write(self.record_path(secret_ref), blob).map_err(|e| format!("write dpapi blob failed: {e}"))
    }

    pub fn get(&self, secret_ref: &SecretRef) -> Result<Zeroizing<Vec<u8>>, String> {
        if secret_ref.custody != "local" {
            return Err("Secret is in external custody.".to_string());
        }
        let path = self.record_path(secret_ref);
        let blob = std::fs::read(&path).map_err(|_| "Secret reference could not be resolved.".to_string())?;
        if blob.len() < 4 {
            return Err("DPAPI record could not be verified.".to_string());
        }
        let header_len = u32::from_le_bytes([blob[0], blob[1], blob[2], blob[3]]) as usize;
        let header_end = 4usize.checked_add(header_len).ok_or_else(|| "Invalid DPAPI header length.".to_string())?;
        if header_end > blob.len() {
            return Err("DPAPI record truncated.".to_string());
        }
        let header_plain = dpapi::unprotect(&blob[4..header_end])?;
        if header_plain.len() <= 32 {
            return Err("DPAPI metadata malformed.".to_string());
        }
        let ciphertext = &blob[header_end..];
        let actual_digest = Sha256::digest(ciphertext);
        if actual_digest.as_slice() != &header_plain[..32] {
            return Err("DPAPI ciphertext digest mismatch.".to_string());
        }
        let meta: SecretMetadata =
            serde_json::from_slice(&header_plain[32..]).map_err(|_| "DPAPI metadata JSON invalid.".to_string())?;
        if meta.format != 1 || &meta.secret_ref != secret_ref || meta.status != "active" {
            return Err("Secret version is not active for use.".to_string());
        }
        dpapi::unprotect(ciphertext)
    }

    pub fn revoke(&self, secret_ref: &SecretRef) -> Result<(), String> {
        let path = self.record_path(secret_ref);
        if !path.exists() {
            return Ok(());
        }
        std::fs::create_dir_all(&self.dir).map_err(|e| format!("create secrets dir failed: {e}"))?;
        let meta = SecretMetadata {
            format: 1,
            secret_ref: secret_ref.clone(),
            status: "revoked".to_string(),
        };
        let meta_bytes = serde_json::to_vec(&meta).map_err(|e| e.to_string())?;
        let empty_digest = Sha256::digest(&[]);
        let mut header_plain = Zeroizing::new(Vec::with_capacity(32 + meta_bytes.len()));
        header_plain.extend_from_slice(&empty_digest);
        header_plain.extend_from_slice(&meta_bytes);
        let header_cipher = dpapi::protect(&header_plain)?;
        let header_len = u32::try_from(header_cipher.len()).map_err(|_| "header too large".to_string())?;
        let mut blob = Vec::with_capacity(4 + header_cipher.len());
        blob.extend_from_slice(&header_len.to_le_bytes());
        blob.extend_from_slice(&header_cipher);
        std::fs::write(path, blob).map_err(|e| format!("revoke dpapi blob failed: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_kek_aes_gcm_roundtrip_and_tamper_rejection() {
        let kek = [0x42u8; 32];
        let other_kek = [0x24u8; 32];
        let secret = b"vless-client-secret-payload";

        let sealed = seal_with_kek(&kek, secret).expect("seal with kek");
        assert!(sealed.starts_with(KEK_ENVELOPE_MAGIC));

        let opened = open_with_kek(&kek, &sealed).expect("open with matching kek");
        assert_eq!(opened.as_slice(), secret);

        // Wrong KEK must fail authentication
        assert!(open_with_kek(&other_kek, &sealed).is_err());

        // Tampered ciphertext must fail authentication
        let mut tampered_ct = sealed.clone();
        let last = tampered_ct.len() - 1;
        tampered_ct[last] ^= 0x01;
        assert!(open_with_kek(&kek, &tampered_ct).is_err());

        // Tampered nonce must fail authentication
        let mut tampered_nonce = sealed.clone();
        tampered_nonce[KEK_ENVELOPE_MAGIC.len()] ^= 0x80;
        assert!(open_with_kek(&kek, &tampered_nonce).is_err());

        // Wrong magic must be rejected
        let mut bad_magic = sealed;
        bad_magic[0] = b'X';
        assert!(open_with_kek(&kek, &bad_magic).is_err());
    }
}
