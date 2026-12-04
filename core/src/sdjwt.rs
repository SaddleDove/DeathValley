use crate::encoding::{b64url_decode, b64url_encode, canonical_json, digest_str, random_hex};
use crate::identity::{sign, verify};
use crate::types::{ClaimMap, SdJwtBundle, UnlinkableProof, VerifiableCredential};
use serde_json::json;

fn encode_json<T: serde::Serialize>(value: &T) -> String {
    b64url_encode(canonical_json(value).as_bytes())
}

fn decode_json<T: serde::de::DeserializeOwned>(segment: &str) -> Result<T, String> {
    let bytes = b64url_decode(segment)?;
    serde_json::from_slice(&bytes).map_err(|e| e.to_string())
}

pub fn issue_sd_jwt(credential: &VerifiableCredential, issuer_private: &str) -> SdJwtBundle {
    let mut disclosures = Vec::new();
    let mut sd_hashes = Vec::new();
    let mut claim_values = ClaimMap::new();

    for (key, value) in &credential.claims {
        let disclosure = json!({
            "salt": random_hex(12),
            "key": key,
            "value": value,
        });
        let encoded = encode_json(&disclosure);
        sd_hashes.push(b64url_encode(&crate::encoding::sha256_bytes(encoded.as_bytes())));
        disclosures.push(encoded);
        claim_values.insert(key.clone(), value.clone());
    }

    let payload = json!({
        "iss": credential.issuer,
        "sub": credential.subject,
        "jti": credential.id,
        "type": credential.cred_type,
        "iat": credential.issuance_date,
        "exp": credential.expiration_date,
        "status": credential.status,
        "_sd": sd_hashes,
    });
    let signing_input = format!("{}.{}", encode_json(&json!({"alg":"EdDSA","typ":"vc+sd-jwt"})), encode_json(&payload));
    let signature = b64url_encode(&hex::decode(sign(&signing_input, issuer_private)).unwrap_or_default());

    SdJwtBundle {
        token: format!("{}.{}", signing_input, signature),
        disclosures,
        digest: digest_str(&signing_input),
        claim_values,
    }
}

pub fn verify_sd_jwt(bundle: &SdJwtBundle, issuer_public: &str) -> (bool, ClaimMap, Vec<String>) {
    let all_keys: Vec<String> = bundle.claim_values.keys().cloned().collect();
    verify_sd_jwt_selected(bundle, issuer_public, &all_keys)
}

pub fn verify_sd_jwt_selected(
    bundle: &SdJwtBundle,
    issuer_public: &str,
    selected_keys: &[String],
) -> (bool, ClaimMap, Vec<String>) {
    let mut reasons = Vec::new();
    let parts: Vec<&str> = bundle.token.split('.').collect();
    if parts.len() != 3 {
        return (false, ClaimMap::new(), vec!["malformed token".to_string()]);
    }
    let signature_hex = hex::encode(b64url_decode(parts[2]).unwrap_or_default());
    if !verify(&signature_hex, &format!("{}.{}", parts[0], parts[1]), issuer_public) {
        reasons.push("issuer signature invalid".to_string());
    }

    let payload: serde_json::Value = match decode_json(parts[1]) {
        Ok(value) => value,
        Err(_) => return (false, ClaimMap::new(), vec!["invalid payload".to_string()]),
    };
    let allowed: Vec<String> = payload
        .get("_sd")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
        .unwrap_or_default();

    let mut disclosed = ClaimMap::new();
    for disclosure in &bundle.disclosures {
        let hash = b64url_encode(&crate::encoding::sha256_bytes(disclosure.as_bytes()));
        if !allowed.contains(&hash) {
            reasons.push("disclosure hash mismatch".to_string());
            continue;
        }
        if let Ok(claim) = decode_json::<serde_json::Value>(disclosure) {
            if let (Some(key), Some(value)) = (claim.get("key").and_then(|v| v.as_str()), claim.get("value")) {
                if selected_keys.iter().any(|selected| selected == key) {
                    disclosed.insert(key.to_string(), value.clone());
                }
            }
        }
    }

    (reasons.is_empty(), disclosed, reasons)
}

fn unlinkable_message(
    claim_digest: &str,
    credential_id: &str,
    issuer_did: &str,
    verifier_did: &str,
    request_nonce: &str,
) -> String {
    canonical_json(&json!({
        "claimDigest": claim_digest,
        "credentialId": credential_id,
        "issuerDid": issuer_did,
        "verifierDid": verifier_did,
        "requestNonce": request_nonce,
    }))
}

/// Pseudonymous attestation: the holder signs, with the pairwise key that the
/// presentation advertises, a transcript binding the credential's claim set to
/// this verifier and this request nonce. It is not a BBS signature and offers no
/// unlinkability beyond the pairwise key.
pub fn create_unlinkable_proof(
    credential: &VerifiableCredential,
    holder_private: &str,
    holder_public: &str,
    verifier_did: &str,
    request_nonce: &str,
) -> UnlinkableProof {
    let claim_digest = digest_str(&canonical_json(&credential.claims));
    let message = unlinkable_message(
        &claim_digest,
        &credential.id,
        &credential.issuer,
        verifier_did,
        request_nonce,
    );
    UnlinkableProof {
        commitment: digest_str(&format!(
            "{}|{}|{}",
            credential.id, verifier_did, request_nonce
        )),
        claim_digest,
        nonce: request_nonce.to_string(),
        issuer_did: credential.issuer.clone(),
        credential_id: credential.id.clone(),
        public_key: holder_public.to_string(),
        signature: sign(&message, holder_private),
    }
}

pub fn verify_unlinkable_proof(
    proof: &UnlinkableProof,
    credential: &VerifiableCredential,
    holder_public: &str,
    verifier_did: &str,
    request_nonce: &str,
) -> bool {
    if holder_public.is_empty() || proof.public_key != holder_public {
        return false;
    }
    if proof.credential_id != credential.id || proof.issuer_did != credential.issuer {
        return false;
    }
    if proof.nonce != request_nonce {
        return false;
    }
    let expected = digest_str(&canonical_json(&credential.claims));
    if proof.claim_digest != expected {
        return false;
    }
    let message = unlinkable_message(
        &expected,
        &credential.id,
        &credential.issuer,
        verifier_did,
        request_nonce,
    );
    verify(&proof.signature, &message, holder_public)
}
