use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use fips203::ml_kem_768;
use fips203::traits::{Decaps as _, Encaps as _, KeyGen as _, SerDes as _};
use fips204::ml_dsa_65;
use fips204::traits::{
    KeyGen as _, SerDes as _, Signer as _, Verifier as _,
};
use hkdf::Hkdf;
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const ENVELOPE_CONTENT_TYPE: &str = "application/vnd.adamant-envelope+json";
pub const PROBLEM_CONTENT_TYPE: &str = "application/problem+json";

pub const HDR_KEY_ID: &str = "x-adamant-key-id";
pub const HDR_TIMESTAMP: &str = "x-adamant-timestamp";
pub const HDR_NONCE: &str = "x-adamant-nonce";
pub const HDR_CONTENT_SHA256: &str = "x-adamant-content-sha256";
pub const HDR_SIGNATURE: &str = "x-adamant-signature";
pub const HDR_PQ_SIGNATURE: &str = "x-adamant-pq-signature";
pub const HDR_CLIENT_CERT: &str = "x-adamant-client-cert";

pub const HDR_SERVER_KEY_ID: &str = "x-adamant-server-key-id";
pub const HDR_SERVER_TIMESTAMP: &str = "x-adamant-server-timestamp";
pub const HDR_SERVER_CONTENT_SHA256: &str = "x-adamant-server-content-sha256";
pub const HDR_SERVER_SIGNATURE: &str = "x-adamant-server-signature";
pub const HDR_SERVER_PQ_SIGNATURE: &str = "x-adamant-server-pq-signature";

pub const HDR_IDEMPOTENCY_KEY: &str = "idempotency-key";

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid hex key encoding: {0}")]
    InvalidHex(#[from] hex::FromHexError),
    #[error("invalid base64 encoding: {0}")]
    InvalidBase64(#[from] base64::DecodeError),
    #[error("invalid key length (expected 32 bytes, got {0})")]
    InvalidKeyLength(usize),
    #[error("invalid ed25519 signature or public key")]
    SignatureFailure,
    #[error("content sha256 digest mismatch")]
    DigestMismatch,
    #[error("timestamp skew exceeded allowed window")]
    ClockSkewExceeded,
    #[error("unsupported envelope version: {0}")]
    UnsupportedVersion(u8),
    #[error("aead encryption/decryption failed")]
    AeadFailure,
    #[error("post-quantum KEM or signature failure: {0}")]
    PostQuantumFailure(&'static str),
    #[error("client PKI certificate invalid or expired: {0}")]
    CertificateInvalid(&'static str),
    #[error("envelope sender kid does not match authenticated caller key_id")]
    IdentityMisbinding,
    #[error("json serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedEnvelope {
    pub v: u8,
    /// Sender key ID (client key_id for requests, server_key_id for responses)
    pub kid: String,
    /// Ephemeral X25519 public key (base64, 32 bytes) for per-message forward secrecy
    pub epk: String,
    /// Optional NIST FIPS 203 ML-KEM-768 encapsulated ciphertext (base64, 1088 bytes) when `v == 2`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_ct: Option<String>,
    /// 96-bit AEAD nonce (base64, 12 bytes)
    pub nonce: String,
    /// ChaCha20-Poly1305 ciphertext + 128-bit Poly1305 tag (base64)
    pub ct: String,
}

#[derive(Debug, Clone)]
pub struct SignedRequestHeaders {
    pub key_id: String,
    pub timestamp: i64,
    pub nonce: String,
    pub content_sha256: String,
    pub signature_b64: String,
}

#[derive(Debug, Clone)]
pub struct SignedResponseHeaders {
    pub server_key_id: String,
    pub timestamp: i64,
    pub content_sha256: String,
    pub signature_b64: String,
}

#[derive(Debug, Clone)]
pub struct GeneratedIdentityKeys {
    pub ed25519_signing_hex: String,
    pub ed25519_public_hex: String,
    pub x25519_secret_hex: String,
    pub x25519_public_hex: String,
}

pub fn generate_identity_keys() -> GeneratedIdentityKeys {
    let signing = SigningKey::generate(&mut OsRng);
    let verifying = signing.verifying_key();

    let mut x_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut x_bytes);
    let x_secret = X25519StaticSecret::from(x_bytes);
    let x_public = X25519PublicKey::from(&x_secret);

    GeneratedIdentityKeys {
        ed25519_signing_hex: hex::encode(signing.to_bytes()),
        ed25519_public_hex: hex::encode(verifying.to_bytes()),
        x25519_secret_hex: hex::encode(x_secret.to_bytes()),
        x25519_public_hex: hex::encode(x_public.as_bytes()),
    }
}

pub fn generate_nonce_hex() -> String {
    let mut buf = [0u8; 16];
    OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

pub fn canonical_request_string(
    method: &str,
    path_and_query: &str,
    content_sha256: &str,
    timestamp: i64,
    nonce: &str,
    key_id: &str,
) -> String {
    format!(
        "ADAMANT-SIG-V1\n{}\n{}\n{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        path_and_query,
        content_sha256,
        timestamp,
        nonce,
        key_id
    )
}

pub fn canonical_response_string(
    status_code: u16,
    request_nonce: &str,
    content_sha256: &str,
    timestamp: i64,
    server_key_id: &str,
) -> String {
    format!(
        "ADAMANT-RESP-SIG-V1\n{}\n{}\n{}\n{}\n{}",
        status_code, request_nonce, content_sha256, timestamp, server_key_id
    )
}

pub fn sign_http_request(
    signing_key_hex: &str,
    key_id: &str,
    method: &str,
    path_and_query: &str,
    body: &[u8],
    timestamp: i64,
    nonce: String,
) -> Result<SignedRequestHeaders, CryptoError> {
    let key_bytes = decode_32_hex(signing_key_hex)?;
    let signing_key = SigningKey::from_bytes(&key_bytes);
    let content_sha256 = sha256_hex(body);
    let canonical = canonical_request_string(
        method,
        path_and_query,
        &content_sha256,
        timestamp,
        &nonce,
        key_id,
    );
    let sig: Signature = signing_key.sign(canonical.as_bytes());
    Ok(SignedRequestHeaders {
        key_id: key_id.to_string(),
        timestamp,
        nonce,
        content_sha256,
        signature_b64: B64.encode(sig.to_bytes()),
    })
}

pub fn verify_http_request_signature(
    public_key_hex: &str,
    headers: &SignedRequestHeaders,
    method: &str,
    path_and_query: &str,
    body: &[u8],
    now_unix: i64,
    max_skew_secs: u64,
) -> Result<(), CryptoError> {
    let diff = (now_unix - headers.timestamp).unsigned_abs();
    if diff > max_skew_secs {
        return Err(CryptoError::ClockSkewExceeded);
    }

    let actual_digest = sha256_hex(body);
    if actual_digest != headers.content_sha256 {
        return Err(CryptoError::DigestMismatch);
    }

    let pub_bytes = decode_32_hex(public_key_hex)?;
    let verifying_key =
        VerifyingKey::from_bytes(&pub_bytes).map_err(|_| CryptoError::SignatureFailure)?;
    let sig_raw = B64.decode(&headers.signature_b64)?;
    let sig_arr: [u8; 64] = sig_raw
        .try_into()
        .map_err(|_| CryptoError::SignatureFailure)?;
    let signature = Signature::from_bytes(&sig_arr);

    let canonical = canonical_request_string(
        method,
        path_and_query,
        &headers.content_sha256,
        headers.timestamp,
        &headers.nonce,
        &headers.key_id,
    );
    verifying_key
        .verify(canonical.as_bytes(), &signature)
        .map_err(|_| CryptoError::SignatureFailure)
}

pub fn sign_http_response(
    server_signing_key_hex: &str,
    server_key_id: &str,
    status_code: u16,
    request_nonce: &str,
    body: &[u8],
    timestamp: i64,
) -> Result<SignedResponseHeaders, CryptoError> {
    let key_bytes = decode_32_hex(server_signing_key_hex)?;
    let signing_key = SigningKey::from_bytes(&key_bytes);
    let content_sha256 = sha256_hex(body);
    let canonical = canonical_response_string(
        status_code,
        request_nonce,
        &content_sha256,
        timestamp,
        server_key_id,
    );
    let sig: Signature = signing_key.sign(canonical.as_bytes());
    Ok(SignedResponseHeaders {
        server_key_id: server_key_id.to_string(),
        timestamp,
        content_sha256,
        signature_b64: B64.encode(sig.to_bytes()),
    })
}

pub fn verify_http_response_signature(
    server_public_key_hex: &str,
    headers: &SignedResponseHeaders,
    status_code: u16,
    expected_request_nonce: &str,
    body: &[u8],
) -> Result<(), CryptoError> {
    let actual_digest = sha256_hex(body);
    if actual_digest != headers.content_sha256 {
        return Err(CryptoError::DigestMismatch);
    }

    let pub_bytes = decode_32_hex(server_public_key_hex)?;
    let verifying_key =
        VerifyingKey::from_bytes(&pub_bytes).map_err(|_| CryptoError::SignatureFailure)?;
    let sig_raw = B64.decode(&headers.signature_b64)?;
    let sig_arr: [u8; 64] = sig_raw
        .try_into()
        .map_err(|_| CryptoError::SignatureFailure)?;
    let signature = Signature::from_bytes(&sig_arr);

    let canonical = canonical_response_string(
        status_code,
        expected_request_nonce,
        &headers.content_sha256,
        headers.timestamp,
        &headers.server_key_id,
    );
    verifying_key
        .verify(canonical.as_bytes(), &signature)
        .map_err(|_| CryptoError::SignatureFailure)
}

/// Encrypts a payload using ephemeral X25519 ECDH + HKDF-SHA256 + ChaCha20-Poly1305 (HPKE-style envelope).
pub fn encrypt_envelope(
    sender_kid: &str,
    recipient_x25519_pub_hex: &str,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<EncryptedEnvelope, CryptoError> {
    let recipient_pub_bytes = decode_32_hex(recipient_x25519_pub_hex)?;
    let recipient_pub = X25519PublicKey::from(recipient_pub_bytes);

    let mut eph_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut eph_bytes);
    let eph_secret = X25519StaticSecret::from(eph_bytes);
    let eph_pub = X25519PublicKey::from(&eph_secret);

    let shared = eph_secret.diffie_hellman(&recipient_pub);
    let aead_key = derive_aead_key(
        shared.as_bytes(),
        eph_pub.as_bytes(),
        recipient_pub.as_bytes(),
        sender_kid,
    )?;

    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&aead_key));
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::AeadFailure)?;

    Ok(EncryptedEnvelope {
        v: 1,
        kid: sender_kid.to_string(),
        epk: B64.encode(eph_pub.as_bytes()),
        pq_ct: None,
        nonce: B64.encode(nonce_bytes),
        ct: B64.encode(ciphertext),
    })
}

/// Decrypts an `EncryptedEnvelope` using the recipient's X25519 static secret key.
pub fn decrypt_envelope(
    recipient_x25519_secret_hex: &str,
    envelope: &EncryptedEnvelope,
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if envelope.v != 1 {
        return Err(CryptoError::UnsupportedVersion(envelope.v));
    }
    let secret_bytes = decode_32_hex(recipient_x25519_secret_hex)?;
    let recipient_secret = X25519StaticSecret::from(secret_bytes);
    let recipient_pub = X25519PublicKey::from(&recipient_secret);

    let epk_raw = B64.decode(&envelope.epk)?;
    let epk_arr: [u8; 32] = epk_raw
        .try_into()
        .map_err(|v: Vec<u8>| CryptoError::InvalidKeyLength(v.len()))?;
    let eph_pub = X25519PublicKey::from(epk_arr);

    let nonce_raw = B64.decode(&envelope.nonce)?;
    if nonce_raw.len() != 12 {
        return Err(CryptoError::AeadFailure);
    }

    let ct_raw = B64.decode(&envelope.ct)?;

    let shared = recipient_secret.diffie_hellman(&eph_pub);
    let aead_key = derive_aead_key(
        shared.as_bytes(),
        eph_pub.as_bytes(),
        recipient_pub.as_bytes(),
        &envelope.kid,
    )?;

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&aead_key));
    cipher
        .decrypt(
            Nonce::from_slice(&nonce_raw),
            Payload {
                msg: &ct_raw,
                aad,
            },
        )
        .map_err(|_| CryptoError::AeadFailure)
}

fn derive_aead_key(
    shared_secret: &[u8; 32],
    eph_pub: &[u8; 32],
    recipient_pub: &[u8; 32],
    sender_kid: &str,
) -> Result<[u8; 32], CryptoError> {
    let mut salt = Vec::with_capacity(64);
    salt.extend_from_slice(eph_pub);
    salt.extend_from_slice(recipient_pub);

    let hk = Hkdf::<Sha256>::new(Some(&salt), shared_secret);
    let mut info = b"adamant-envelope-v1:".to_vec();
    info.extend_from_slice(sender_kid.as_bytes());

    let mut okm = [0u8; 32];
    hk.expand(&info, &mut okm)
        .map_err(|_| CryptoError::AeadFailure)?;
    Ok(okm)
}

pub fn decode_32_hex(s: &str) -> Result<[u8; 32], CryptoError> {
    let raw = hex::decode(s.trim())?;
    let len = raw.len();
    raw.try_into()
        .map_err(|_| CryptoError::InvalidKeyLength(len))
}

/// Pure RFC 2104 HMAC-SHA256 over `sha2::Sha256`.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let mut h = Sha256::new();
        h.update(key);
        key_block[..32].copy_from_slice(&h.finalize());
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let out = outer.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

pub fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    hex::encode(hmac_sha256(key, data))
}

/// Constant-time byte slice equality check resistant to timing side-channels.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

const MAX_STATELESS_BOLA_ID: u64 = 0x0000_FFFF_FFFF_FFFF;

fn derive_bola_subkeys(cluster_secret: &[u8; 32], subject: &str) -> ([u8; 32], [u8; 32]) {
    let mut mac_in = b"adamant-bola-uuid-mac-v1|".to_vec();
    mac_in.extend_from_slice(subject.as_bytes());
    let mac_key = hmac_sha256(cluster_secret, &mac_in);

    let mut enc_in = b"adamant-bola-uuid-enc-v1|".to_vec();
    enc_in.extend_from_slice(subject.as_bytes());
    let enc_key = hmac_sha256(cluster_secret, &enc_in);
    (mac_key, enc_key)
}

fn mask_74bit_siv_tag(raw_mac: &[u8; 32]) -> [u8; 10] {
    let mut tag = [0u8; 10];
    tag[0] = raw_mac[0] & 0x0F; // 4 bits
    tag[1] = raw_mac[1]; // 8 bits
    tag[2] = raw_mac[2] & 0x3F; // 6 bits
    tag[3..10].copy_from_slice(&raw_mac[3..10]); // 56 bits (total = 74 bits)
    tag
}

/// Deterministically seals a 48-bit integer backend ID and tenant `owner_subject` into a valid
/// RFC 4122 `UUIDv4` using a Rogaway-Shrimpton SIV construction (48-bit ciphertext + 74-bit HMAC tag).
/// Allows multi-replica horizontal clusters sharing `cluster_secret` to verify and unseal legacy integer
/// primary keys in `O(1)` without shared memory or cross-replica `404` misses.
pub fn seal_stateless_bola_uuid(
    cluster_secret: &[u8; 32],
    owner_subject: &str,
    backend_int_id: u64,
) -> Option<uuid::Uuid> {
    if backend_int_id > MAX_STATELESS_BOLA_ID {
        return None;
    }
    let (mac_key, enc_key) = derive_bola_subkeys(cluster_secret, owner_subject);
    let raw_mac = hmac_sha256(&mac_key, &backend_int_id.to_be_bytes());
    let tag74 = mask_74bit_siv_tag(&raw_mac);

    let mask_stream = hmac_sha256(&enc_key, &tag74);
    let id_be = backend_int_id.to_be_bytes(); // bytes 2..8 hold the 48-bit integer
    let mut uuid_bytes = [0u8; 16];
    for i in 0..6 {
        uuid_bytes[i] = id_be[2 + i] ^ mask_stream[i];
    }
    uuid_bytes[6] = 0x40 | tag74[0]; // RFC 4122 Version 4
    uuid_bytes[7] = tag74[1];
    uuid_bytes[8] = 0x80 | tag74[2]; // RFC 4122 Variant 10xx
    uuid_bytes[9..16].copy_from_slice(&tag74[3..10]);

    Some(uuid::Uuid::from_bytes(uuid_bytes))
}

/// Constant-time verification and unsealing of an RFC 4122 `UUIDv4` minted by `seal_stateless_bola_uuid`.
/// Returns `None` if the UUID belongs to a different tenant, was tampered with, or is not a sealed token.
pub fn unseal_stateless_bola_uuid(
    cluster_secret: &[u8; 32],
    caller_subject: &str,
    external_uuid: &uuid::Uuid,
) -> Option<u64> {
    let b = external_uuid.as_bytes();
    if (b[6] & 0xF0) != 0x40 || (b[8] & 0xC0) != 0x80 {
        return None;
    }
    let mut tag74 = [0u8; 10];
    tag74[0] = b[6] & 0x0F;
    tag74[1] = b[7];
    tag74[2] = b[8] & 0x3F;
    tag74[3..10].copy_from_slice(&b[9..16]);

    let (mac_key, enc_key) = derive_bola_subkeys(cluster_secret, caller_subject);
    let mask_stream = hmac_sha256(&enc_key, &tag74);
    let mut id_be = [0u8; 8];
    for i in 0..6 {
        id_be[2 + i] = b[i] ^ mask_stream[i];
    }
    let candidate_id = u64::from_be_bytes(id_be);
    let expected_mac = hmac_sha256(&mac_key, &candidate_id.to_be_bytes());
    let expected_tag74 = mask_74bit_siv_tag(&expected_mac);
    if constant_time_eq(&tag74, &expected_tag74) {
        Some(candidate_id)
    } else {
        None
    }
}

/// Hardware-fence zeroized 32-byte key container preventing residual key bytes in freed heap/stack memory.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ZeroizedSecretKey32([u8; 32]);

impl ZeroizedSecretKey32 {
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn from_hex(hex_str: &str) -> Result<Self, CryptoError> {
        Ok(Self(decode_32_hex(hex_str)?))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct GeneratedPqHybridKeys {
    #[zeroize(skip)]
    pub mlkem768_public_b64: String,
    pub mlkem768_secret_b64: String,
    #[zeroize(skip)]
    pub mldsa65_public_b64: String,
    pub mldsa65_signing_b64: String,
}

const MLDSA65_DOMAIN_CTX: &[u8] = b"adamant-mldsa65-sig-v2";

pub fn generate_pq_hybrid_keys() -> Result<GeneratedPqHybridKeys, CryptoError> {
    let (ek, dk) = ml_kem_768::KG::try_keygen().map_err(CryptoError::PostQuantumFailure)?;
    let (pk, sk) = ml_dsa_65::KG::try_keygen().map_err(CryptoError::PostQuantumFailure)?;
    Ok(GeneratedPqHybridKeys {
        mlkem768_public_b64: B64.encode(ek.into_bytes()),
        mlkem768_secret_b64: B64.encode(dk.into_bytes()),
        mldsa65_public_b64: B64.encode(pk.into_bytes()),
        mldsa65_signing_b64: B64.encode(sk.into_bytes()),
    })
}

pub fn sign_mldsa65_b64(signing_key_b64: &str, canonical_msg: &[u8]) -> Result<String, CryptoError> {
    let sk_raw = B64.decode(signing_key_b64.trim())?;
    let sk_arr: [u8; ml_dsa_65::SK_LEN] = sk_raw
        .try_into()
        .map_err(|_| CryptoError::PostQuantumFailure("invalid ML-DSA-65 private key length"))?;
    let sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr).map_err(CryptoError::PostQuantumFailure)?;
    let sig = sk
        .try_sign(canonical_msg, MLDSA65_DOMAIN_CTX)
        .map_err(CryptoError::PostQuantumFailure)?;
    Ok(B64.encode(sig))
}

pub fn verify_mldsa65_b64(
    public_key_b64: &str,
    canonical_msg: &[u8],
    signature_b64: &str,
) -> Result<(), CryptoError> {
    let pk_raw = B64.decode(public_key_b64.trim())?;
    let pk_arr: [u8; ml_dsa_65::PK_LEN] = pk_raw
        .try_into()
        .map_err(|_| CryptoError::PostQuantumFailure("invalid ML-DSA-65 public key length"))?;
    let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr).map_err(CryptoError::PostQuantumFailure)?;

    let sig_raw = B64.decode(signature_b64.trim())?;
    let sig_arr: [u8; ml_dsa_65::SIG_LEN] = sig_raw
        .try_into()
        .map_err(|_| CryptoError::PostQuantumFailure("invalid ML-DSA-65 signature length"))?;

    if pk.verify(canonical_msg, &sig_arr, MLDSA65_DOMAIN_CTX) {
        Ok(())
    } else {
        Err(CryptoError::SignatureFailure)
    }
}

/// Seals a `v = 2` Hybrid Post-Quantum `Auth`-HPKE envelope combining:
/// 1. Ephemeral X25519 ECDH (`dh_eph = eph_secret * recipient_x25519_pub`),
/// 2. Sender-Authenticated Static X25519 ECDH (`dh_auth = sender_static_x25519_secret * recipient_x25519_pub`, RFC 9180 `Auth` mode),
/// 3. NIST FIPS 203 `ML-KEM-768` post-quantum encapsulation (`pq_shared_secret`, `1088-byte pq_ct`),
///    combined via `HKDF-SHA256` into `ChaCha20-Poly1305` with identity-bound AAD.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_hybrid_pq_envelope(
    sender_kid: &str,
    sender_static_x25519_secret_hex: &str,
    recipient_kid: &str,
    recipient_x25519_pub_hex: &str,
    recipient_mlkem768_pub_b64: &str,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<EncryptedEnvelope, CryptoError> {
    let sender_static_bytes = ZeroizedSecretKey32::from_hex(sender_static_x25519_secret_hex)?;
    let sender_static = X25519StaticSecret::from(*sender_static_bytes.as_bytes());
    let sender_static_pub = X25519PublicKey::from(&sender_static);

    let recipient_pub_bytes = decode_32_hex(recipient_x25519_pub_hex)?;
    let recipient_x_pub = X25519PublicKey::from(recipient_pub_bytes);

    let ek_raw = B64.decode(recipient_mlkem768_pub_b64.trim())?;
    let ek_arr: [u8; ml_kem_768::EK_LEN] = ek_raw
        .try_into()
        .map_err(|_| CryptoError::PostQuantumFailure("invalid ML-KEM-768 encapsulation key length"))?;
    let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_arr).map_err(CryptoError::PostQuantumFailure)?;
    let (pq_ssk, pq_ct) = ek.try_encaps().map_err(CryptoError::PostQuantumFailure)?;

    let mut eph_bytes = ZeroizedSecretKey32::new([0u8; 32]);
    OsRng.fill_bytes(&mut eph_bytes.0);
    let eph_secret = X25519StaticSecret::from(*eph_bytes.as_bytes());
    let eph_pub = X25519PublicKey::from(&eph_secret);

    let dh_eph = eph_secret.diffie_hellman(&recipient_x_pub);
    let dh_auth = sender_static.diffie_hellman(&recipient_x_pub);

    let aead_key = derive_hybrid_auth_hpke_key(
        dh_eph.as_bytes(),
        dh_auth.as_bytes(),
        &pq_ssk.into_bytes(),
        eph_pub.as_bytes(),
        sender_static_pub.as_bytes(),
        recipient_x_pub.as_bytes(),
        sender_kid,
        recipient_kid,
    )?;

    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(aead_key.as_bytes()));
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::AeadFailure)?;

    Ok(EncryptedEnvelope {
        v: 2,
        kid: sender_kid.to_string(),
        epk: B64.encode(eph_pub.as_bytes()),
        pq_ct: Some(B64.encode(pq_ct.into_bytes())),
        nonce: B64.encode(nonce_bytes),
        ct: B64.encode(ciphertext),
    })
}

/// Decrypts and authenticates a `v = 2` Hybrid Post-Quantum `Auth`-HPKE envelope, verifying
/// `envelope.kid == expected_sender_kid`, sender static X25519 authenticity, and `ML-KEM-768` decapsulation.
#[allow(clippy::too_many_arguments)]
pub fn decrypt_hybrid_pq_envelope(
    expected_sender_kid: &str,
    sender_static_x25519_pub_hex: &str,
    recipient_kid: &str,
    recipient_x25519_secret_hex: &str,
    recipient_mlkem768_secret_b64: &str,
    envelope: &EncryptedEnvelope,
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if envelope.v != 2 {
        return Err(CryptoError::UnsupportedVersion(envelope.v));
    }
    if envelope.kid != expected_sender_kid {
        return Err(CryptoError::IdentityMisbinding);
    }
    let Some(ref pq_ct_b64) = envelope.pq_ct else {
        return Err(CryptoError::PostQuantumFailure("missing ML-KEM-768 pq_ct in v2 envelope"));
    };

    let sender_pub_bytes = decode_32_hex(sender_static_x25519_pub_hex)?;
    let sender_static_pub = X25519PublicKey::from(sender_pub_bytes);

    let rec_secret_z = ZeroizedSecretKey32::from_hex(recipient_x25519_secret_hex)?;
    let recipient_secret = X25519StaticSecret::from(*rec_secret_z.as_bytes());
    let recipient_pub = X25519PublicKey::from(&recipient_secret);

    let epk_raw = B64.decode(&envelope.epk)?;
    let epk_arr: [u8; 32] = epk_raw
        .try_into()
        .map_err(|v: Vec<u8>| CryptoError::InvalidKeyLength(v.len()))?;
    let eph_pub = X25519PublicKey::from(epk_arr);

    let dk_raw = B64.decode(recipient_mlkem768_secret_b64.trim())?;
    let dk_arr: [u8; ml_kem_768::DK_LEN] = dk_raw
        .try_into()
        .map_err(|_| CryptoError::PostQuantumFailure("invalid ML-KEM-768 decapsulation key length"))?;
    let dk = ml_kem_768::DecapsKey::try_from_bytes(dk_arr).map_err(CryptoError::PostQuantumFailure)?;

    let pq_ct_raw = B64.decode(pq_ct_b64.trim())?;
    let pq_ct_arr: [u8; ml_kem_768::CT_LEN] = pq_ct_raw
        .try_into()
        .map_err(|_| CryptoError::PostQuantumFailure("invalid ML-KEM-768 ciphertext length"))?;
    let pq_ct = ml_kem_768::CipherText::try_from_bytes(pq_ct_arr)
        .map_err(CryptoError::PostQuantumFailure)?;
    let pq_ssk = dk.try_decaps(&pq_ct).map_err(CryptoError::PostQuantumFailure)?;

    let nonce_raw = B64.decode(&envelope.nonce)?;
    if nonce_raw.len() != 12 {
        return Err(CryptoError::AeadFailure);
    }
    let ct_raw = B64.decode(&envelope.ct)?;

    let dh_eph = recipient_secret.diffie_hellman(&eph_pub);
    let dh_auth = recipient_secret.diffie_hellman(&sender_static_pub);

    let aead_key = derive_hybrid_auth_hpke_key(
        dh_eph.as_bytes(),
        dh_auth.as_bytes(),
        &pq_ssk.into_bytes(),
        eph_pub.as_bytes(),
        sender_static_pub.as_bytes(),
        recipient_pub.as_bytes(),
        expected_sender_kid,
        recipient_kid,
    )?;

    let cipher = ChaCha20Poly1305::new(Key::from_slice(aead_key.as_bytes()));
    cipher
        .decrypt(
            Nonce::from_slice(&nonce_raw),
            Payload {
                msg: &ct_raw,
                aad,
            },
        )
        .map_err(|_| CryptoError::AeadFailure)
}

#[allow(clippy::too_many_arguments)]
fn derive_hybrid_auth_hpke_key(
    dh_eph: &[u8; 32],
    dh_auth: &[u8; 32],
    pq_ssk: &[u8; 32],
    eph_pub: &[u8; 32],
    sender_static_pub: &[u8; 32],
    recipient_pub: &[u8; 32],
    sender_kid: &str,
    recipient_kid: &str,
) -> Result<ZeroizedSecretKey32, CryptoError> {
    let mut ikm = zeroize::Zeroizing::new([0u8; 96]);
    ikm[0..32].copy_from_slice(dh_eph);
    ikm[32..64].copy_from_slice(dh_auth);
    ikm[64..96].copy_from_slice(pq_ssk);

    let mut salt = Vec::with_capacity(96);
    salt.extend_from_slice(eph_pub);
    salt.extend_from_slice(sender_static_pub);
    salt.extend_from_slice(recipient_pub);

    let hk = Hkdf::<Sha256>::new(Some(&salt), &*ikm);
    let info = format!("adamant-hybrid-pq-auth-hpke-v2:{sender_kid}->{recipient_kid}");
    let mut okm = [0u8; 32];
    hk.expand(info.as_bytes(), &mut okm)
        .map_err(|_| CryptoError::AeadFailure)?;
    Ok(ZeroizedSecretKey32::new(okm))
}

/// Short-lived CA-signed client PKI certificate binding caller identity, RBAC scopes, classical
/// Ed25519/X25519 keys, and post-quantum ML-DSA-65/ML-KEM-768 keys to a strict validity window.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientPkiCertificate {
    pub serial_uuid: String,
    pub issuer_ca_id: String,
    pub key_id: String,
    pub subject: String,
    pub role: String,
    pub scopes: Vec<String>,
    pub ed25519_public_key_hex: String,
    pub x25519_public_key_hex: String,
    pub mldsa65_public_key_b64: Option<String>,
    pub mlkem768_public_key_b64: Option<String>,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub ca_ed25519_sig_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_mldsa65_sig_b64: Option<String>,
}

impl ClientPkiCertificate {
    pub fn tbs_canonical_bytes(&self) -> Vec<u8> {
        format!(
            "ADAMANT-CERT-V2\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            self.serial_uuid,
            self.issuer_ca_id,
            self.key_id,
            self.subject,
            self.role,
            self.scopes.join(","),
            self.ed25519_public_key_hex,
            self.x25519_public_key_hex,
            self.mldsa65_public_key_b64.as_deref().unwrap_or("-"),
            self.mlkem768_public_key_b64.as_deref().unwrap_or("-"),
            self.not_before_unix,
            self.not_after_unix,
        )
        .into_bytes()
    }

    pub fn encode_header_b64(&self) -> Result<String, CryptoError> {
        let raw = serde_json::to_vec(self)?;
        Ok(B64.encode(raw))
    }

    pub fn decode_header_b64(hdr_b64: &str) -> Result<Self, CryptoError> {
        let raw = B64.decode(hdr_b64.trim())?;
        Ok(serde_json::from_slice(&raw)?)
    }
}

#[allow(clippy::too_many_arguments)]
pub fn issue_client_pki_certificate(
    issuer_ca_id: &str,
    ca_ed25519_signing_hex: &str,
    ca_mldsa65_signing_b64: Option<&str>,
    key_id: &str,
    subject: &str,
    role: &str,
    scopes: Vec<String>,
    ed25519_public_key_hex: &str,
    x25519_public_key_hex: &str,
    mldsa65_public_key_b64: Option<String>,
    mlkem768_public_key_b64: Option<String>,
    not_before_unix: i64,
    not_after_unix: i64,
) -> Result<ClientPkiCertificate, CryptoError> {
    if not_after_unix <= not_before_unix {
        return Err(CryptoError::CertificateInvalid("not_after must exceed not_before"));
    }
    let mut cert = ClientPkiCertificate {
        serial_uuid: uuid::Uuid::new_v4().to_string(),
        issuer_ca_id: issuer_ca_id.to_string(),
        key_id: key_id.to_string(),
        subject: subject.to_string(),
        role: role.to_string(),
        scopes,
        ed25519_public_key_hex: ed25519_public_key_hex.to_string(),
        x25519_public_key_hex: x25519_public_key_hex.to_string(),
        mldsa65_public_key_b64,
        mlkem768_public_key_b64,
        not_before_unix,
        not_after_unix,
        ca_ed25519_sig_b64: String::new(),
        ca_mldsa65_sig_b64: None,
    };
    let tbs = cert.tbs_canonical_bytes();
    let ca_key_bytes = ZeroizedSecretKey32::from_hex(ca_ed25519_signing_hex)?;
    let signing_key = SigningKey::from_bytes(ca_key_bytes.as_bytes());
    let ed_sig: Signature = signing_key.sign(&tbs);
    cert.ca_ed25519_sig_b64 = B64.encode(ed_sig.to_bytes());
    if let Some(pq_sk) = ca_mldsa65_signing_b64 {
        cert.ca_mldsa65_sig_b64 = Some(sign_mldsa65_b64(pq_sk, &tbs)?);
    }
    Ok(cert)
}

pub fn verify_client_pki_certificate(
    cert: &ClientPkiCertificate,
    ca_ed25519_public_hex: &str,
    ca_mldsa65_public_b64: Option<&str>,
    now_unix: i64,
) -> Result<(), CryptoError> {
    if now_unix < cert.not_before_unix || now_unix > cert.not_after_unix {
        return Err(CryptoError::CertificateInvalid(
            "client PKI certificate is expired or not yet valid",
        ));
    }
    let tbs = cert.tbs_canonical_bytes();
    let ca_pub_bytes = decode_32_hex(ca_ed25519_public_hex)?;
    let vk = VerifyingKey::from_bytes(&ca_pub_bytes).map_err(|_| CryptoError::SignatureFailure)?;
    let sig_raw = B64.decode(&cert.ca_ed25519_sig_b64)?;
    let sig_arr: [u8; 64] = sig_raw
        .try_into()
        .map_err(|_| CryptoError::CertificateInvalid("invalid CA Ed25519 signature length"))?;
    vk.verify(&tbs, &Signature::from_bytes(&sig_arr))
        .map_err(|_| CryptoError::CertificateInvalid("CA Ed25519 signature verification failed"))?;

    if let Some(ca_pq_pub) = ca_mldsa65_public_b64 {
        let pq_sig = cert
            .ca_mldsa65_sig_b64
            .as_deref()
            .ok_or(CryptoError::CertificateInvalid("missing CA ML-DSA-65 post-quantum signature"))?;
        verify_mldsa65_b64(ca_pq_pub, &tbs, pq_sig)
            .map_err(|_| CryptoError::CertificateInvalid("CA ML-DSA-65 signature verification failed"))?;
    }
    Ok(())
}

pub const DBMS_AEAD_PREFIX: &str = "adm_aead_v1:";
pub const DBMS_SIV_PREFIX: &str = "adm_siv_v1:";

pub fn derive_dbms_column_key(master_seed: &[u8; 32], app_name: &str) -> Result<ZeroizedSecretKey32, CryptoError> {
    let hk = Hkdf::<Sha256>::new(Some(b"adamant-dbms-column-vault-v1"), master_seed);
    let mut okm = [0u8; 32];
    let info = format!("adamant-dbms-col-key-v1:{app_name}");
    hk.expand(info.as_bytes(), &mut okm)
        .map_err(|_| CryptoError::AeadFailure)?;
    Ok(ZeroizedSecretKey32::new(okm))
}

/// Seals a single DBMS column/field string with tenant-and-column-bound AEAD (`randomized = true`)
/// or deterministic HMAC-SIV-ChaCha20-Poly1305 (`randomized = false`, supporting SQL equality queries).
pub fn seal_dbms_field_str(
    col_key: &[u8; 32],
    tenant_subject: &str,
    field_name: &str,
    plaintext: &str,
    randomized: bool,
) -> Result<String, CryptoError> {
    let aad = format!("adamant-db-col-v1|{tenant_subject}|{field_name}");
    let mut nonce = [0u8; 12];
    if randomized {
        OsRng.fill_bytes(&mut nonce);
    } else {
        let mut siv_input = aad.as_bytes().to_vec();
        siv_input.push(0xFF);
        siv_input.extend_from_slice(plaintext.as_bytes());
        let mac = hmac_sha256(col_key, &siv_input);
        nonce.copy_from_slice(&mac[..12]);
    }
    let cipher = ChaCha20Poly1305::new(Key::from_slice(col_key));
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext.as_bytes(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| CryptoError::AeadFailure)?;
    let mut blob = Vec::with_capacity(12 + ct.len());
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ct);
    let prefix = if randomized { DBMS_AEAD_PREFIX } else { DBMS_SIV_PREFIX };
    Ok(format!("{prefix}{}", B64.encode(blob)))
}

pub fn unseal_dbms_field_str(
    col_key: &[u8; 32],
    tenant_subject: &str,
    field_name: &str,
    stored: &str,
) -> Result<String, CryptoError> {
    let b64_part = stored
        .strip_prefix(DBMS_AEAD_PREFIX)
        .or_else(|| stored.strip_prefix(DBMS_SIV_PREFIX))
        .ok_or(CryptoError::AeadFailure)?;
    let blob = B64.decode(b64_part)?;
    if blob.len() < 28 {
        return Err(CryptoError::AeadFailure);
    }
    let aad = format!("adamant-db-col-v1|{tenant_subject}|{field_name}");
    let cipher = ChaCha20Poly1305::new(Key::from_slice(col_key));
    let plain = cipher
        .decrypt(
            Nonce::from_slice(&blob[..12]),
            Payload {
                msg: &blob[12..],
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| CryptoError::AeadFailure)?;
    String::from_utf8(plain).map_err(|_| CryptoError::AeadFailure)
}

/// Recursively seals configured JSON fields prior to DBMS persistence so tables/backups hold zero plaintext.
pub fn seal_json_fields_for_dbms(
    val: &mut serde_json::Value,
    tenant_subject: &str,
    policy: &crate::manifest::StorageEncryptionPolicy,
    col_key: &[u8; 32],
) -> Result<(), CryptoError> {
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if let Some(s) = v.as_str() {
                    if policy.confidential_fields.iter().any(|f| f == k) {
                        let sealed = seal_dbms_field_str(col_key, tenant_subject, k, s, true)?;
                        *v = serde_json::Value::String(sealed);
                        continue;
                    } else if policy.searchable_siv_fields.iter().any(|f| f == k) {
                        let sealed = seal_dbms_field_str(col_key, tenant_subject, k, s, false)?;
                        *v = serde_json::Value::String(sealed);
                        continue;
                    }
                }
                seal_json_fields_for_dbms(v, tenant_subject, policy, col_key)?;
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr.iter_mut() {
                seal_json_fields_for_dbms(item, tenant_subject, policy, col_key)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Recursively unseals & verifies tenant-AAD-bound DBMS column ciphertexts before returning DTOs.
pub fn unseal_json_fields_from_dbms(
    val: &mut serde_json::Value,
    tenant_subject: &str,
    policy: &crate::manifest::StorageEncryptionPolicy,
    col_key: &[u8; 32],
) -> Result<(), CryptoError> {
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                let is_configured = policy.confidential_fields.iter().any(|f| f == k)
                    || policy.searchable_siv_fields.iter().any(|f| f == k);
                if let Some(s) = v.as_str()
                    && (is_configured
                        || s.starts_with(DBMS_AEAD_PREFIX)
                        || s.starts_with(DBMS_SIV_PREFIX))
                {
                    let plain = unseal_dbms_field_str(col_key, tenant_subject, k, s)?;
                    *v = serde_json::Value::String(plain);
                    continue;
                }
                unseal_json_fields_from_dbms(v, tenant_subject, policy, col_key)?;
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr.iter_mut() {
                unseal_json_fields_from_dbms(item, tenant_subject, policy, col_key)?;
            }
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4231_hmac_sha256_and_stateless_bola_siv_roundtrip() {
        // RFC 4231 Test Case 2
        let digest = hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            digest,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        let secret = [0x42u8; 32];
        let u1 = seal_stateless_bola_uuid(&secret, "tenant-alpha", 1001).expect("seal 1001");
        let u2 = seal_stateless_bola_uuid(&secret, "tenant-alpha", 1002).expect("seal 1002");
        assert_ne!(u1, u2);
        assert_eq!(u1.get_version_num(), 4);
        assert_eq!(
            unseal_stateless_bola_uuid(&secret, "tenant-alpha", &u1),
            Some(1001)
        );
        // Cross-tenant BOLA probe fails closed
        assert_eq!(
            unseal_stateless_bola_uuid(&secret, "tenant-beta", &u1),
            None
        );
        // 1-bit ciphertext tamper fails closed
        let mut raw = *u1.as_bytes();
        raw[2] ^= 0x01;
        let tampered = uuid::Uuid::from_bytes(raw);
        assert_eq!(
            unseal_stateless_bola_uuid(&secret, "tenant-alpha", &tampered),
            None
        );
    }

    #[test]
    fn hybrid_pq_fips203_fips204_ca_certs_and_dbms_column_aead_roundtrip() {
        let sender_cl = generate_identity_keys();
        let sender_pq = generate_pq_hybrid_keys().expect("sender pq keygen");
        let server_cl = generate_identity_keys();
        let server_pq = generate_pq_hybrid_keys().expect("server pq keygen");
        let ca_cl = generate_identity_keys();
        let ca_pq = generate_pq_hybrid_keys().expect("ca pq keygen");

        // 1. Hybrid ML-DSA-65 + Ed25519 CA-signed short-lived client certificate
        let cert = issue_client_pki_certificate(
            "adamant-root-ca",
            &ca_cl.ed25519_signing_hex,
            Some(&ca_pq.mldsa65_signing_b64),
            "client-pq-01",
            "tenant-alpha",
            "member",
            vec!["records:read".into(), "records:write".into()],
            &sender_cl.ed25519_public_hex,
            &sender_cl.x25519_public_hex,
            Some(sender_pq.mldsa65_public_b64.clone()),
            Some(sender_pq.mlkem768_public_b64.clone()),
            1_700_000_000,
            1_700_003_600,
        )
        .expect("issue pq client cert");

        verify_client_pki_certificate(
            &cert,
            &ca_cl.ed25519_public_hex,
            Some(&ca_pq.mldsa65_public_b64),
            1_700_001_800,
        )
        .expect("valid cert within window");
        assert!(
            verify_client_pki_certificate(
                &cert,
                &ca_cl.ed25519_public_hex,
                Some(&ca_pq.mldsa65_public_b64),
                1_700_003_601,
            )
            .is_err(),
            "expired cert must fail closed"
        );

        // 2. Hybrid Auth-HPKE Dual-X25519 + ML-KEM-768 v2 envelope
        let env = encrypt_hybrid_pq_envelope(
            "client-pq-01",
            &sender_cl.x25519_secret_hex,
            "srv-pq-01",
            &server_cl.x25519_public_hex,
            &server_pq.mlkem768_public_b64,
            b"POST:/v1/records",
            b"{\"title\":\"Quantum-Safe Record\"}",
        )
        .expect("seal hybrid pq v2 envelope");
        assert_eq!(env.v, 2);
        assert!(env.pq_ct.is_some());

        let opened = decrypt_hybrid_pq_envelope(
            "client-pq-01",
            &sender_cl.x25519_public_hex,
            "srv-pq-01",
            &server_cl.x25519_secret_hex,
            &server_pq.mlkem768_secret_b64,
            &env,
            b"POST:/v1/records",
        )
        .expect("unseal hybrid pq v2 envelope");
        assert_eq!(opened, b"{\"title\":\"Quantum-Safe Record\"}");

        // Surreptitious forwarding (wrong expected_sender_kid or wrong static X25519 pubkey) fails closed
        let attacker_cl = generate_identity_keys();
        assert!(
            decrypt_hybrid_pq_envelope(
                "client-pq-01",
                &attacker_cl.x25519_public_hex,
                "srv-pq-01",
                &server_cl.x25519_secret_hex,
                &server_pq.mlkem768_secret_b64,
                &env,
                b"POST:/v1/records",
            )
            .is_err()
        );

        // 3. DBMS Column AEAD + deterministic SIV encryption with tenant-bound AAD
        let col_key = derive_dbms_column_key(&[0x7Cu8; 32], "orders-api").expect("col key");
        let pol = crate::manifest::StorageEncryptionPolicy {
            confidential_fields: vec!["title".into()],
            searchable_siv_fields: vec!["classification".into()],
        };
        let mut row = serde_json::json!({
            "title": "Top Secret M&A Ledger",
            "classification": "RESTRICTED"
        });
        seal_json_fields_for_dbms(&mut row, "tenant-alpha", &pol, col_key.as_bytes()).unwrap();
        assert!(row["title"].as_str().unwrap().starts_with(DBMS_AEAD_PREFIX));
        assert!(row["classification"].as_str().unwrap().starts_with(DBMS_SIV_PREFIX));

        // Wrong tenant cannot decrypt stolen DBMS column ciphertext
        let mut stolen = row.clone();
        assert!(
            unseal_json_fields_from_dbms(&mut stolen, "tenant-beta", &pol, col_key.as_bytes())
                .is_err()
        );

        unseal_json_fields_from_dbms(&mut row, "tenant-alpha", &pol, col_key.as_bytes()).unwrap();
        assert_eq!(row["title"], "Top Secret M&A Ledger");
        assert_eq!(row["classification"], "RESTRICTED");
    }
}
