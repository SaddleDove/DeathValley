use crate::encoding::{b58btc_encode, canonical_json, digest_str, sha256_bytes, sha256_hex};
use crate::types::{DerivedIdentity, KeyPair};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::Sha256;

fn keypair_from_bytes(bytes: [u8; 32]) -> KeyPair {
    let signing = SigningKey::from_bytes(&bytes);
    KeyPair {
        private_key: hex::encode(bytes),
        public_key: hex::encode(signing.verifying_key().to_bytes()),
    }
}

pub fn generate_keypair() -> KeyPair {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    keypair_from_bytes(bytes)
}

pub fn multibase_key(public_hex: &str) -> String {
    let bytes = hex::decode(public_hex).unwrap_or_default();
    if bytes.len() != 32 {
        return String::new();
    }
    let mut prefixed = Vec::with_capacity(34);
    prefixed.extend_from_slice(&[0xed, 0x01]);
    prefixed.extend_from_slice(&bytes);
    format!("z{}", b58btc_encode(&prefixed))
}

pub fn to_did_key(public_hex: &str) -> String {
    let key = multibase_key(public_hex);
    if key.is_empty() {
        String::new()
    } else {
        format!("did:key:{}", key)
    }
}

pub fn did_dv(public_hex: &str) -> String {
    let key = multibase_key(public_hex);
    if key.is_empty() {
        String::new()
    } else {
        format!("did:dv:{}", key)
    }
}

pub fn derive(root_hex: &str, salt: &[u8], info: &[u8]) -> KeyPair {
    // A malformed root must not silently expand from an empty IKM, which would
    // make every derived key predictable. Fall back to hashing the input.
    let ikm = hex::decode(root_hex).unwrap_or_else(|_| sha256_bytes(root_hex.as_bytes()).to_vec());
    let hk = Hkdf::<Sha256>::new(Some(salt), &ikm);
    let mut out = [0u8; 32];
    hk.expand(info, &mut out).expect("hkdf expansion failed");
    keypair_from_bytes(out)
}

pub fn derive_pairwise(root_hex: &str, verifier_hint: &str, counter: usize) -> DerivedIdentity {
    let info = format!("{}|{}", verifier_hint, counter);
    let pair = derive(root_hex, b"deathvalley/pairwise-v1", info.as_bytes());
    DerivedIdentity {
        private_key: pair.private_key,
        public_key: pair.public_key.clone(),
        did: did_dv(&pair.public_key),
        method: "did:dv".to_string(),
        verifier_hint: verifier_hint.to_string(),
        counter,
        created: crate::encoding::now_iso(),
    }
}

pub fn derive_duress_root(root_hex: &str) -> KeyPair {
    derive(root_hex, b"deathvalley/duress-v1", b"decoy-vault")
}

pub fn derive_rate_token_key(root_hex: &str, week_index: u64) -> KeyPair {
    derive(root_hex, b"deathvalley/ratetoken-v1", format!("week:{}", week_index).as_bytes())
}

pub fn public_from_private(private_hex: &str) -> Option<String> {
    let bytes = hex::decode(private_hex).ok()?;
    if bytes.len() != 32 {
        return None;
    }
    let mut raw = [0u8; 32];
    raw.copy_from_slice(&bytes);
    Some(hex::encode(SigningKey::from_bytes(&raw).verifying_key().to_bytes()))
}

pub fn sign(message: &str, private_hex: &str) -> String {
    let bytes = match hex::decode(private_hex) {
        Ok(bytes) if bytes.len() == 32 => bytes,
        _ => return String::new(),
    };
    let mut raw = [0u8; 32];
    raw.copy_from_slice(&bytes);
    let signing = SigningKey::from_bytes(&raw);
    hex::encode(signing.sign(message.as_bytes()).to_bytes())
}

pub fn verify(signature_hex: &str, message: &str, public_hex: &str) -> bool {
    let sig_bytes = match hex::decode(signature_hex) {
        Ok(bytes) => bytes,
        Err(_) => return false,
    };
    let pub_bytes = match hex::decode(public_hex) {
        Ok(bytes) => bytes,
        Err(_) => return false,
    };
    if sig_bytes.len() != 64 || pub_bytes.len() != 32 {
        return false;
    }
    let mut sig_raw = [0u8; 64];
    let mut pub_raw = [0u8; 32];
    sig_raw.copy_from_slice(&sig_bytes);
    pub_raw.copy_from_slice(&pub_bytes);
    let verifying = match VerifyingKey::from_bytes(&pub_raw) {
        Ok(key) => key,
        Err(_) => return false,
    };
    // verify_strict rejects small-order and non-canonical public keys, where the
    // permissive check degenerates to R == s*B and accepts any message.
    if verifying.is_weak() {
        return false;
    }
    verifying
        .verify_strict(message.as_bytes(), &Signature::from_bytes(&sig_raw))
        .is_ok()
}

pub fn did_document_hash(did: &str, public_key: &str, key_version: u32) -> String {
    let doc = serde_json::json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": did,
        "verificationMethod": [{
            "id": format!("{}#key-{}", did, key_version),
            "type": "Ed25519VerificationKey2020",
            "controller": did,
            "publicKeyMultibase": multibase_key(public_key),
        }],
        "authentication": [format!("{}#key-{}", did, key_version)],
        "keyVersion": key_version,
    });
    digest_str(&canonical_json(&doc))
}

pub fn public_key_from_did(did: &str) -> String {
    let mut parts = did.split(':');
    if parts.next() != Some("did") {
        return String::new();
    }
    match parts.next() {
        Some("key") | Some("dv") => {}
        _ => return String::new(),
    }
    let encoded = match parts.next() {
        Some(value) => value,
        None => return String::new(),
    };
    if parts.next().is_some() {
        return String::new();
    }
    let bytes = match encoded.strip_prefix('z') {
        Some(rest) => crate::encoding::b58btc_decode(rest).unwrap_or_default(),
        None => return String::new(),
    };
    if bytes.len() == 34 && bytes[0] == 0xed && bytes[1] == 0x01 {
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes[2..]);
        match VerifyingKey::from_bytes(&key) {
            Ok(verifying) if !verifying.is_weak() => hex::encode(&bytes[2..]),
            _ => String::new(),
        }
    } else {
        String::new()
    }
}

pub fn sha256_tag(tag: &str) -> String {
    sha256_hex(tag.as_bytes())
}
