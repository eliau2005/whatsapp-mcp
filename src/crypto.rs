//! Key derivation, at-rest file encryption, signing and token helpers.
//!
//! One externally supplied master secret is expanded with HKDF-SHA256 into
//! independent purpose-bound keys (SQLCipher databases, media files, URL
//! signing, ...), so compromising one derived key never reveals another.
//!
//! Files (media, staged uploads, backups) use a chunked XChaCha20-Poly1305
//! construction in the style of STREAM: each chunk's nonce is a random
//! per-file prefix plus a chunk counter and a final-chunk flag, so chunks
//! cannot be reordered, dropped, or the file truncated without detection.

use std::io::{Read, Write};

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

const FILE_MAGIC: &[u8; 8] = b"WAMCPE1\0";
const NONCE_PREFIX_LEN: usize = 19;
const CHUNK_LEN: usize = 1024 * 1024;
const TAG_LEN: usize = 16;

/// Purpose-bound keys derived from the master secret.
///
/// `messages_db`, `session_db` and `media` are the keys of the original
/// single-account layout; accounts created later get their own keys from
/// [`Keys::account`], derived from `account_root` and the account id.
#[derive(Clone)]
pub struct Keys {
    pub server_db: Key32,
    pub messages_db: Key32,
    pub session_db: Key32,
    pub media: Key32,
    pub url_signing: Key32,
    pub form_signing: Key32,
    pub backup: Key32,
    account_root: Key32,
}

/// Keys of one WhatsApp account's isolated storage.
#[derive(Clone)]
pub struct AccountKeys {
    pub messages_db: Key32,
    pub session_db: Key32,
    pub media: Key32,
}

/// How an account's storage keys are derived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyScheme {
    /// The pre-multi-account keys (the account migrated from the old layout).
    Legacy = 0,
    /// Keys bound to the account id.
    PerAccount = 1,
}

impl KeyScheme {
    pub fn from_i64(v: i64) -> Self {
        if v == 0 { Self::Legacy } else { Self::PerAccount }
    }
}

#[derive(Clone)]
pub struct Key32(pub [u8; 32]);

impl Drop for Key32 {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for Key32 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key32(<redacted>)")
    }
}

impl Keys {
    pub fn derive(master: &str) -> Self {
        let hk = hkdf::Hkdf::<Sha256>::new(Some(b"whatsapp-mcp/v1"), master.as_bytes());
        let expand = |info: &str| {
            let mut out = [0u8; 32];
            hk.expand(info.as_bytes(), &mut out)
                .expect("32 bytes is a valid HKDF-SHA256 output length");
            Key32(out)
        };
        Self {
            server_db: expand("sqlcipher/server"),
            messages_db: expand("sqlcipher/messages"),
            session_db: expand("sqlcipher/session"),
            media: expand("files/media"),
            url_signing: expand("hmac/signed-url"),
            form_signing: expand("hmac/forms"),
            backup: expand("files/backup"),
            account_root: expand("accounts"),
        }
    }

    /// Storage keys of account `id`. Accounts on [`KeyScheme::PerAccount`]
    /// get keys bound to their id, so no account's keys open another's data.
    pub fn account(&self, id: &str, scheme: KeyScheme) -> AccountKeys {
        if scheme == KeyScheme::Legacy {
            return AccountKeys {
                messages_db: self.messages_db.clone(),
                session_db: self.session_db.clone(),
                media: self.media.clone(),
            };
        }
        let hk = hkdf::Hkdf::<Sha256>::from_prk(&self.account_root.0).expect("32-byte PRK");
        let expand = |purpose: &str| {
            let mut out = [0u8; 32];
            hk.expand(format!("{purpose}/{id}").as_bytes(), &mut out)
                .expect("32 bytes is a valid HKDF-SHA256 output length");
            Key32(out)
        };
        AccountKeys {
            messages_db: expand("sqlcipher/messages"),
            session_db: expand("sqlcipher/session"),
            media: expand("files/media"),
        }
    }
}

/// SQLCipher raw-key pragma (no PBKDF2 per connection: the key is already uniform).
pub fn sqlcipher_key_pragma(key: &Key32) -> Zeroizing<String> {
    let hex = Zeroizing::new(hex::encode(key.0));
    Zeroizing::new(format!("PRAGMA key = \"x'{}'\";", hex.as_str()))
}

fn cipher(key: &Key32) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new_from_slice(&key.0).expect("32-byte key")
}

fn chunk_nonce(prefix: &[u8; NONCE_PREFIX_LEN], counter: u32, last: bool) -> XNonce {
    let mut n = [0u8; 24];
    n[..NONCE_PREFIX_LEN].copy_from_slice(prefix);
    n[NONCE_PREFIX_LEN..NONCE_PREFIX_LEN + 4].copy_from_slice(&counter.to_be_bytes());
    n[23] = u8::from(last);
    n.into()
}

/// Encrypt `reader` into `writer` using the chunked file format.
pub fn encrypt_stream(key: &Key32, mut reader: impl Read, mut writer: impl Write) -> Result<u64> {
    let cipher = cipher(key);
    let prefix: [u8; NONCE_PREFIX_LEN] = rand::random();
    writer.write_all(FILE_MAGIC)?;
    writer.write_all(&prefix)?;
    let mut total = 0u64;
    let mut counter: u32 = 0;
    let mut current = Zeroizing::new(read_full(&mut reader, CHUNK_LEN)?);
    loop {
        // Look ahead one chunk so the final chunk can be flagged.
        let next = Zeroizing::new(if current.len() == CHUNK_LEN {
            read_full(&mut reader, CHUNK_LEN)?
        } else {
            Vec::new()
        });
        let last = next.is_empty();
        let aad = [FILE_MAGIC.as_slice(), prefix.as_slice()].concat();
        let ct = cipher
            .encrypt(
                &chunk_nonce(&prefix, counter, last),
                Payload { msg: &current, aad: &aad },
            )
            .map_err(|_| anyhow!("encryption failed"))?;
        writer.write_all(&(ct.len() as u32).to_be_bytes())?;
        writer.write_all(&ct)?;
        total += current.len() as u64;
        if last {
            break;
        }
        counter = counter.checked_add(1).context("file too large")?;
        current = next;
    }
    writer.flush()?;
    Ok(total)
}

/// Decrypt the chunked file format, failing on any tampering or truncation.
pub fn decrypt_stream(key: &Key32, mut reader: impl Read, mut writer: impl Write) -> Result<u64> {
    let cipher = cipher(key);
    let mut magic = [0u8; 8];
    reader.read_exact(&mut magic).context("file too short")?;
    if &magic != FILE_MAGIC {
        bail!("not an encrypted whatsapp-mcp file");
    }
    let mut prefix = [0u8; NONCE_PREFIX_LEN];
    reader.read_exact(&mut prefix).context("file too short")?;
    let aad = [FILE_MAGIC.as_slice(), prefix.as_slice()].concat();
    let mut counter: u32 = 0;
    let mut total = 0u64;
    loop {
        let mut len_buf = [0u8; 4];
        reader
            .read_exact(&mut len_buf)
            .context("encrypted file is truncated")?;
        let len = u32::from_be_bytes(len_buf) as usize;
        if !(TAG_LEN..=CHUNK_LEN + TAG_LEN).contains(&len) {
            bail!("corrupt encrypted chunk length");
        }
        let mut ct = vec![0u8; len];
        reader
            .read_exact(&mut ct)
            .context("encrypted file is truncated")?;
        // Try as a middle chunk first, then as the final chunk.
        let (pt, last) = match cipher.decrypt(
            &chunk_nonce(&prefix, counter, false),
            Payload { msg: &ct, aad: &aad },
        ) {
            Ok(pt) => (pt, false),
            Err(_) => (
                cipher
                    .decrypt(
                        &chunk_nonce(&prefix, counter, true),
                        Payload { msg: &ct, aad: &aad },
                    )
                    .map_err(|_| anyhow!("decryption failed: wrong key or corrupted data"))?,
                true,
            ),
        };
        let pt = Zeroizing::new(pt);
        writer.write_all(&pt)?;
        total += pt.len() as u64;
        if last {
            let mut probe = [0u8; 1];
            if reader.read(&mut probe)? != 0 {
                bail!("trailing data after final chunk");
            }
            break;
        }
        counter = counter.checked_add(1).context("file too large")?;
    }
    writer.flush()?;
    Ok(total)
}

pub fn encrypt_bytes(key: &Key32, plaintext: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(plaintext.len() + 64);
    encrypt_stream(key, plaintext, &mut out)?;
    Ok(out)
}

pub fn decrypt_bytes(key: &Key32, data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len());
    decrypt_stream(key, data, &mut out)?;
    Ok(out)
}

fn read_full(reader: &mut impl Read, len: usize) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(len);
    reader.take(len as u64).read_to_end(&mut buf)?;
    Ok(buf)
}

/// Derive a file key from a backup passphrase (Argon2id).
pub fn passphrase_key(passphrase: &str, salt: &[u8; 16]) -> Result<Key32> {
    let params = argon2::Params::new(64 * 1024, 3, 1, Some(32))
        .map_err(|e| anyhow!("argon2 params: {e}"))?;
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut out = [0u8; 32];
    argon
        .hash_password_into(passphrase.as_bytes(), salt, &mut out)
        .map_err(|e| anyhow!("argon2: {e}"))?;
    Ok(Key32(out))
}

type HmacSha256 = Hmac<Sha256>;

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as hmac::KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

/// URL-safe signature over `msg`.
pub fn sign(key: &Key32, msg: &str) -> String {
    b64url(&hmac_sha256(&key.0, msg.as_bytes()))
}

pub fn verify(key: &Key32, msg: &str, signature: &str) -> bool {
    let expected = sign(key, msg);
    ct_eq(expected.as_bytes(), signature.as_bytes())
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

pub fn b64url(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

/// Random URL-safe token with `bytes` bytes of entropy.
pub fn random_token(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::fill(buf.as_mut_slice());
    b64url(&buf)
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Tokens are stored only as hashes so a database leak does not leak credentials.
pub fn token_hash(token: &str) -> String {
    sha256_hex(token.as_bytes())
}

/// PKCE S256: BASE64URL(SHA256(verifier)) == challenge.
pub fn pkce_s256_matches(verifier: &str, challenge: &str) -> bool {
    let computed = b64url(&Sha256::digest(verifier.as_bytes()));
    ct_eq(computed.as_bytes(), challenge.as_bytes())
}

/// Generate a fresh 256-bit master key, hex encoded.
pub fn generate_master_key() -> String {
    let key: [u8; 32] = rand::random();
    hex::encode(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> Key32 {
        Keys::derive("an example master secret that is long enough").media
    }

    #[test]
    fn derived_keys_are_distinct_and_deterministic() {
        let a = Keys::derive("x".repeat(40).as_str());
        let b = Keys::derive("x".repeat(40).as_str());
        assert_eq!(a.media.0, b.media.0);
        assert_ne!(a.media.0, a.messages_db.0);
        assert_ne!(a.messages_db.0, a.session_db.0);
        assert_ne!(Keys::derive("y".repeat(40).as_str()).media.0, a.media.0);
    }

    #[test]
    fn account_keys_are_isolated() {
        let k = Keys::derive("x".repeat(40).as_str());
        let a = k.account("acc1", KeyScheme::PerAccount);
        let b = k.account("acc2", KeyScheme::PerAccount);
        let a2 = Keys::derive("x".repeat(40).as_str()).account("acc1", KeyScheme::PerAccount);
        assert_eq!(a.messages_db.0, a2.messages_db.0);
        assert_ne!(a.messages_db.0, b.messages_db.0);
        assert_ne!(a.media.0, b.media.0);
        assert_ne!(a.messages_db.0, a.session_db.0);
        assert_ne!(a.messages_db.0, k.messages_db.0);
        assert_ne!(k.server_db.0, k.messages_db.0);
        let legacy = k.account("whatever", KeyScheme::Legacy);
        assert_eq!(legacy.messages_db.0, k.messages_db.0);
    }

    #[test]
    fn roundtrip_sizes() {
        let k = key();
        for len in [0usize, 1, 100, CHUNK_LEN - 1, CHUNK_LEN, CHUNK_LEN + 1, 2 * CHUNK_LEN + 7] {
            let data: Vec<u8> = (0..len).map(|i| (i * 31 % 251) as u8).collect();
            let enc = encrypt_bytes(&k, &data).unwrap();
            assert_ne!(&enc[..], &data[..]);
            assert_eq!(decrypt_bytes(&k, &enc).unwrap(), data, "len {len}");
        }
    }

    #[test]
    fn detects_tampering_truncation_and_wrong_key() {
        let k = key();
        let data = vec![7u8; CHUNK_LEN + 10];
        let enc = encrypt_bytes(&k, &data).unwrap();

        let mut flipped = enc.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 1;
        assert!(decrypt_bytes(&k, &flipped).is_err());

        // Drop the final chunk entirely: the first chunk is not flagged final.
        let first_len = u32::from_be_bytes(enc[27..31].try_into().unwrap()) as usize;
        let truncated = &enc[..31 + first_len];
        assert!(decrypt_bytes(&k, truncated).is_err());

        let other = Keys::derive("another master secret, also long enough!").media;
        assert!(decrypt_bytes(&other, &enc).is_err());

        let mut trailing = enc.clone();
        trailing.push(0);
        assert!(decrypt_bytes(&k, &trailing).is_err());
    }

    #[test]
    fn signatures() {
        let k = key();
        let s = sign(&k, "media/1|123");
        assert!(verify(&k, "media/1|123", &s));
        assert!(!verify(&k, "media/1|124", &s));
        assert!(!verify(&k, "media/1|123", "AAAA"));
    }

    #[test]
    fn pkce() {
        // RFC 7636 appendix B test vector.
        assert!(pkce_s256_matches(
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        ));
        assert!(!pkce_s256_matches("wrong", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"));
    }

    #[test]
    fn passphrase_kdf() {
        let salt = [1u8; 16];
        let a = passphrase_key("correct horse", &salt).unwrap();
        let b = passphrase_key("correct horse", &salt).unwrap();
        let c = passphrase_key("battery staple", &salt).unwrap();
        assert_eq!(a.0, b.0);
        assert_ne!(a.0, c.0);
    }
}
