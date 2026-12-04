use crate::encoding::{canonical_json, digest_str, now_iso, random_hex};
use crate::identity::{sign, verify};
use crate::types::StatusList;
use serde_json::json;

fn list_payload(list: &StatusList) -> String {
    canonical_json(&json!({
        "id": list.id,
        "issuer": list.issuer,
        "version": list.version,
        "bits": hex::encode(&list.bits),
        "created": list.created,
    }))
}

fn list_uri(bits: &[u8]) -> String {
    format!("urn:deathvalley:status:{}", &digest_str(&hex::encode(bits))[..32])
}

pub fn create_status_list(issuer: &str, issuer_private: &str, capacity: usize) -> StatusList {
    let bits = vec![0u8; capacity.div_ceil(8)];
    let mut list = StatusList {
        id: format!("status:{}", random_hex(8)),
        issuer: issuer.to_string(),
        version: 1,
        uri: list_uri(&bits),
        bits,
        created: now_iso(),
        proof: String::new(),
    };
    list.proof = sign(&list_payload(&list), issuer_private);
    list
}

pub fn set_status(
    list: &StatusList,
    index: usize,
    status: u8,
    issuer_private: &str,
) -> Result<StatusList, String> {
    if index >= list.bits.len() * 8 {
        return Err("status index out of range".to_string());
    }
    let mut bits = list.bits.clone();
    let byte = index / 8;
    let bit = index % 8;
    if status == 1 {
        bits[byte] |= 1 << bit;
    } else {
        bits[byte] &= !(1 << bit);
    }
    let mut updated = StatusList {
        id: list.id.clone(),
        issuer: list.issuer.clone(),
        version: list.version + 1,
        uri: list_uri(&bits),
        bits,
        created: now_iso(),
        proof: String::new(),
    };
    updated.proof = sign(&list_payload(&updated), issuer_private);
    Ok(updated)
}

/// A status list is trusted only when the issuer that owns it signed this exact
/// version, and the uri still matches the bits.
pub fn verify_status_list(list: &StatusList, issuer_public: &str) -> bool {
    if list.proof.is_empty() || list.uri != list_uri(&list.bits) {
        return false;
    }
    verify(&list.proof, &list_payload(list), issuer_public)
}

pub fn check_status(list: &StatusList, index: usize) -> (bool, u8) {
    if index >= list.bits.len() * 8 {
        return (false, 1);
    }
    let bit = (list.bits[index / 8] >> (index % 8)) & 1;
    (bit == 0, bit)
}

pub fn status_stats(list: &StatusList) -> (usize, usize, u64) {
    let total = list.bits.len() * 8;
    let revoked = list.bits.iter().map(|byte| byte.count_ones() as usize).sum();
    (total, revoked, list.version)
}
