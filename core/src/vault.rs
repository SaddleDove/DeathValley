use crate::types::GuardianShare;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use pbkdf2::pbkdf2_hmac;
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::json;
use sha2::Sha256;
use std::collections::HashSet;
use std::sync::OnceLock;
use zeroize::{Zeroize, Zeroizing};

const PBKDF2_ITERATIONS: u32 = 600_000;
/// Ceiling for an iteration count read from a file. Four times the current cost
/// leaves room for future increases without letting a file pin a thread for days.
const MAX_ITERATIONS: u32 = 4 * PBKDF2_ITERATIONS;

fn recovery_key(secret: &[u8], salt: &[u8]) -> Result<[u8; 32], String> {
    let hk = Hkdf::<Sha256>::new(Some(salt), secret);
    let mut key = [0u8; 32];
    hk.expand(b"deathvalley/recovery-wrap-v1", &mut key)
        .map_err(|_| "key expansion failed".to_string())?;
    Ok(key)
}

/// Wrap the root private key under the Shamir recovery secret. Only the wrapped
/// blob is stored, so the plaintext recovery secret never sits in the vault.
pub fn wrap_secret(recovery_secret: &[u8], plaintext: &str) -> Result<String, String> {
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_bytes);
    let mut key = recovery_key(recovery_secret, &salt)?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| e.to_string())?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_bytes())
        .map_err(|e| e.to_string())?;
    key.zeroize();
    let mut iv = Vec::with_capacity(28);
    iv.extend_from_slice(&salt);
    iv.extend_from_slice(&nonce_bytes);
    Ok(serde_json::to_string(&json!({
        "ciphertext": hex::encode(ciphertext),
        "iv": hex::encode(iv),
    }))
    .unwrap_or_default())
}

pub fn unwrap_secret(recovery_secret: &[u8], blob_json: &str) -> Result<String, String> {
    let blob: serde_json::Value = serde_json::from_str(blob_json).map_err(|e| e.to_string())?;
    let iv = hex::decode(blob.get("iv").and_then(|v| v.as_str()).unwrap_or(""))
        .map_err(|e| e.to_string())?;
    let ciphertext = hex::decode(
        blob.get("ciphertext")
            .and_then(|v| v.as_str())
            .unwrap_or(""),
    )
    .map_err(|e| e.to_string())?;
    if iv.len() != 28 {
        return Err("invalid recovery blob".to_string());
    }
    let mut key = recovery_key(recovery_secret, &iv[..16])?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| e.to_string())?;
    let plaintext = cipher
        .decrypt(Nonce::from_slice(&iv[16..28]), ciphertext.as_ref())
        .map_err(|_| "recovery unwrap failed".to_string());
    key.zeroize();
    String::from_utf8(plaintext?).map_err(|e| e.to_string())
}

fn derive_key(passphrase: &str, salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(passphrase.as_bytes(), salt, iterations, &mut key);
    key
}

fn header_aad(kind: &str, created: &str, iterations: u32) -> String {
    format!("{}|{}|{}", kind, created, iterations)
}

/// The header shape used before the iteration count was written into it.
fn legacy_header_aad(kind: &str, created: &str) -> String {
    format!("{}|{}", kind, created)
}

pub fn encrypt_vault(payload_json: &str, passphrase: &str, kind: &str) -> Result<String, String> {
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_bytes);
    let created = crate::encoding::now_iso();
    let aad = header_aad(kind, &created, PBKDF2_ITERATIONS);
    let mut key = derive_key(passphrase, &salt, PBKDF2_ITERATIONS);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| e.to_string())?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: payload_json.as_bytes(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|e| e.to_string())?;
    key.zeroize();
    let mut iv = Vec::with_capacity(28);
    iv.extend_from_slice(&salt);
    iv.extend_from_slice(&nonce_bytes);
    Ok(serde_json::to_string(&json!({
        "ciphertext": hex::encode(ciphertext),
        "iv": hex::encode(iv),
        "created": created,
        "kind": kind,
        "iterations": PBKDF2_ITERATIONS,
    }))
    .unwrap_or_default())
}

pub fn decrypt_vault(blob_json: &str, passphrase: &str) -> Result<String, String> {
    let blob: serde_json::Value = serde_json::from_str(blob_json).map_err(|e| e.to_string())?;
    let iv = hex::decode(blob.get("iv").and_then(|v| v.as_str()).unwrap_or("")).map_err(|e| e.to_string())?;
    let ciphertext = hex::decode(blob.get("ciphertext").and_then(|v| v.as_str()).unwrap_or(""))
        .map_err(|e| e.to_string())?;
    if iv.len() != 28 {
        return Err("invalid iv".to_string());
    }
    let created = blob
        .get("created")
        .and_then(|value| value.as_str())
        .unwrap_or("")
        .to_string();
    let kind = blob
        .get("kind")
        .and_then(|value| value.as_str())
        .unwrap_or("")
        .to_string();
    // The count comes from the file, so a hostile file could ask for days of
    // hashing. Anything beyond a generous ceiling is refused before it starts, and
    // the range is checked before the cast so a huge value cannot wrap into range.
    let declared = blob.get("iterations").and_then(|value| value.as_u64());
    if let Some(raw) = declared {
        if !(100_000..=MAX_ITERATIONS as u64).contains(&raw) {
            return Err("vault file declares an unusable iteration count".to_string());
        }
    }
    let iterations = declared.map(|value| value as u32).unwrap_or(210_000);
    let aad = header_aad(&kind, &created, iterations);
    let mut key = derive_key(passphrase, &iv[..16], iterations);
    let attempt = |aad: &str, key: &[u8]| {
        Aes256Gcm::new_from_slice(key)
            .map_err(|e| e.to_string())
            .and_then(|cipher| {
                cipher
                    .decrypt(
                        Nonce::from_slice(&iv[16..28]),
                        Payload {
                            msg: &ciphertext,
                            aad: aad.as_bytes(),
                        },
                    )
                    .map_err(|_| "decryption failed".to_string())
            })
    };
    let mut plaintext = attempt(&aad, &key);
    // A blob written before the iteration count was stored used a shorter header,
    // so its AAD has no count field. Try that shape once before giving up.
    if plaintext.is_err() && declared.is_none() {
        plaintext = attempt(&legacy_header_aad(&kind, &created), &key);
    }
    key.zeroize();
    let plaintext = Zeroizing::new(plaintext?);
    std::str::from_utf8(&plaintext)
        .map(|value| value.to_string())
        .map_err(|e| e.to_string())
}

fn tables() -> &'static ([u8; 512], [u8; 256]) {
    static TABLES: OnceLock<([u8; 512], [u8; 256])> = OnceLock::new();
    TABLES.get_or_init(|| {
        let mut exp = [0u8; 512];
        let mut log = [0u8; 256];
        let mut x: u8 = 1;
        for (i, slot) in exp.iter_mut().enumerate().take(255) {
            *slot = x;
            log[x as usize] = i as u8;
            let doubled = (x << 1) ^ (if x & 0x80 != 0 { 0x1b } else { 0 });
            x ^= doubled;
        }
        for i in 255..512 {
            let value = exp[i - 255];
            exp[i] = value;
        }
        (exp, log)
    })
}

fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    let (exp, log) = tables();
    exp[log[a as usize] as usize + log[b as usize] as usize]
}

fn gf_div(a: u8, b: u8) -> Result<u8, String> {
    if a == 0 {
        return Ok(0);
    }
    if b == 0 {
        return Err("division by zero".to_string());
    }
    let (exp, log) = tables();
    Ok(exp[((log[a as usize] as u16 + 255 - log[b as usize] as u16) % 255) as usize])
}

fn evaluate(coefficients: &[u8], x: u8) -> u8 {
    let mut result = coefficients[0];
    let mut power = 1u8;
    for coefficient in coefficients.iter().skip(1) {
        power = gf_mul(power, x);
        result ^= gf_mul(*coefficient, power);
    }
    result
}

pub fn split_secret(secret: &[u8], threshold: usize, total: usize) -> Result<Vec<GuardianShare>, String> {
    if threshold < 2 || total < threshold || total > 255 {
        return Err("invalid Shamir parameters".to_string());
    }
    let mut ys = vec![vec![0u8; secret.len()]; total];
    for (byte_index, value) in secret.iter().enumerate() {
        let mut coefficients = vec![0u8; threshold];
        coefficients[0] = *value;
        for coefficient in coefficients.iter_mut().skip(1) {
            *coefficient = (OsRng.next_u32() & 0xff) as u8;
        }
        for x in 1..=total {
            ys[x - 1][byte_index] = evaluate(&coefficients, x as u8);
        }
    }
    Ok(ys
        .into_iter()
        .enumerate()
        .map(|(index, y)| GuardianShare {
            id: format!("guardian-{}", index + 1),
            label: format!("Guardian {}", index + 1),
            x: (index + 1) as u8,
            y: hex::encode(y),
        })
        .collect())
}

pub fn combine_shares(shares: &[GuardianShare], length: usize) -> Result<Vec<u8>, String> {
    if shares.len() < 2 {
        return Err("at least two shares required".to_string());
    }
    let mut seen = HashSet::new();
    let parsed: Vec<(u8, Vec<u8>)> = shares
        .iter()
        .map(|share| {
            if share.x == 0 {
                return Err("share x-value must not be zero".to_string());
            }
            if !seen.insert(share.x) {
                return Err("duplicate share x-value".to_string());
            }
            let bytes = hex::decode(&share.y).map_err(|e| e.to_string())?;
            if bytes.len() != length {
                return Err("share length does not match secret length".to_string());
            }
            Ok((share.x, bytes))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let mut result = vec![0u8; length];
    for (byte_index, slot) in result.iter_mut().enumerate() {
        let mut value = 0u8;
        for (i, (x_i, bytes_i)) in parsed.iter().enumerate() {
            let mut basis = 1u8;
            for (j, (x_j, _)) in parsed.iter().enumerate() {
                if i == j {
                    continue;
                }
                let denominator = *x_i ^ *x_j;
                basis = gf_mul(basis, gf_div(*x_j, denominator)?);
            }
            value ^= gf_mul(bytes_i[byte_index], basis);
        }
        *slot = value;
    }
    Ok(result)
}
