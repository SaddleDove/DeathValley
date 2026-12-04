use crate::encoding::{
    canonical_json, digest_str, genesis_hash, hmac_sha256_hex, now_iso, random_hex, sha256_hex,
};
use crate::identity::{derive, sign, verify};
use crate::types::{
    BlindZone, ConsentReceipt, FoggedLocation, LocationSample, MinimalityFinding, Presentation,
    PresentationRequest, RateLimitLedger, RateToken, RateTokenProof,
};
use serde_json::json;

const BASE32: &[u8] = b"0123456789bcdefghjkmnpqrstuvwxyz";

pub fn encode_geohash(lat: f64, lon: f64, precision: usize) -> String {
    let (mut lat_min, mut lat_max) = (-90.0, 90.0);
    let (mut lon_min, mut lon_max) = (-180.0, 180.0);
    let mut hash = String::new();
    let mut bit = 0u8;
    let mut bits = 0u8;
    let mut even = true;
    while hash.len() < precision {
        if even {
            let mid = (lon_min + lon_max) / 2.0;
            if lon >= mid {
                bits |= 1 << (4 - bit);
                lon_min = mid;
            } else {
                lon_max = mid;
            }
        } else {
            let mid = (lat_min + lat_max) / 2.0;
            if lat >= mid {
                bits |= 1 << (4 - bit);
                lat_min = mid;
            } else {
                lat_max = mid;
            }
        }
        even = !even;
        bit += 1;
        if bit == 5 {
            hash.push(BASE32[bits as usize] as char);
            bit = 0;
            bits = 0;
        }
    }
    hash
}

pub fn haversine_meters(a_lat: f64, a_lon: f64, b_lat: f64, b_lon: f64) -> f64 {
    let to_rad = std::f64::consts::PI / 180.0;
    let d_lat = (b_lat - a_lat) * to_rad;
    let d_lon = (b_lon - a_lon) * to_rad;
    let h = (d_lat / 2.0).sin().powi(2)
        + (a_lat * to_rad).cos() * (b_lat * to_rad).cos() * (d_lon / 2.0).sin().powi(2);
    2.0 * 6_371_000.0 * h.sqrt().min(1.0).asin()
}

fn geohash_center(hash: &str) -> (f64, f64) {
    let (mut lat_min, mut lat_max) = (-90.0, 90.0);
    let (mut lon_min, mut lon_max) = (-180.0, 180.0);
    let mut even = true;
    for char in hash.chars() {
        let index = BASE32.iter().position(|b| *b == char as u8).unwrap_or(0) as u8;
        for bit in (0..=4).rev() {
            let value = (index >> bit) & 1;
            if even {
                let mid = (lon_min + lon_max) / 2.0;
                if value == 1 {
                    lon_min = mid;
                } else {
                    lon_max = mid;
                }
            } else {
                let mid = (lat_min + lat_max) / 2.0;
                if value == 1 {
                    lat_min = mid;
                } else {
                    lat_max = mid;
                }
            }
            even = !even;
        }
    }
    ((lat_min + lat_max) / 2.0, (lon_min + lon_max) / 2.0)
}

fn exponential_mechanism(lat: f64, lon: f64, precision: usize, epsilon: f64) -> String {
    let mut candidates: Vec<(String, f64)> = Vec::new();
    for d_lat in -2..=2 {
        for d_lon in -2..=2 {
            let hash = encode_geohash(lat + d_lat as f64 * 0.01, lon + d_lon as f64 * 0.01, precision);
            let (center_lat, center_lon) = geohash_center(&hash);
            let distance = haversine_meters(lat, lon, center_lat, center_lon);
            candidates.push((hash, distance));
        }
    }
    let weights: Vec<f64> = candidates
        .iter()
        .map(|(_, distance)| (-epsilon * distance / (2.0 * 1000.0)).exp())
        .collect();
    let total: f64 = weights.iter().sum();
    let mut pick = rand::random::<f64>() * total;
    for ((hash, _), weight) in candidates.iter().zip(weights) {
        pick -= weight;
        if pick <= 0.0 {
            return hash.clone();
        }
    }
    candidates.last().map(|(hash, _)| hash.clone()).unwrap_or_default()
}

pub fn fog_location(
    sample: &LocationSample,
    root_private: &str,
    verifier_hint: &str,
    epsilon: f64,
    precision: usize,
    blind_zones: &[BlindZone],
    reference: Option<(f64, f64)>,
) -> FoggedLocation {
    let inside = blind_zones.iter().any(|zone| {
        haversine_meters(sample.lat, sample.lon, zone.lat, zone.lon) <= zone.radius_meters
    });
    let coarse = encode_geohash(sample.lat, sample.lon, 3.min(precision));
    let geohash = if inside {
        // A blind zone reports only the region prefix. Padding the prefix with
        // zeros would fabricate a cell that does not exist.
        coarse.chars().take(2).collect()
    } else {
        exponential_mechanism(sample.lat, sample.lon, precision, epsilon)
    };
    let bucket = if inside {
        "offline".to_string()
    } else {
        let distance = reference
            .map(|(lat, lon)| haversine_meters(lat, lon, sample.lat, sample.lon))
            .unwrap_or(0.0);
        if distance < 1000.0 {
            "same-city".to_string()
        } else if distance < 5000.0 {
            "1-5km".to_string()
        } else if distance < 20000.0 {
            "5-20km".to_string()
        } else {
            "20km+".to_string()
        }
    };
    let window = sample.timestamp / 3_600_000;
    let derived = derive(
        root_private,
        b"deathvalley/location-fog-v1",
        format!("{}|{}", verifier_hint, window).as_bytes(),
    );
    let pseudonym = digest_str(&derived.private_key);
    FoggedLocation {
        geohash,
        // Inside a blind zone the coarse field must not be finer than the
        // reported geohash, otherwise it leaks the area the zone was hiding.
        coarse_geohash: if inside {
            coarse.chars().take(2).collect()
        } else {
            coarse
        },
        bucket,
        pseudonym: crate::encoding::truncate_chars(&pseudonym, 32),
        epsilon,
        inside_blind_zone: inside,
        timestamp: sample.timestamp,
    }
}

fn receipt_hash(receipt: &ConsentReceipt, key: &str) -> String {
    hmac_sha256_hex(
        key.as_bytes(),
        canonical_json(&json!({
            "previousHash": receipt.previous_hash,
            "seq": receipt.seq,
            "verifierDid": receipt.verifier_did,
            "verifierName": receipt.verifier_name,
            "propositions": receipt.propositions,
            "mode": receipt.mode,
            "created": receipt.created,
            "credentialDigests": receipt.credential_digests,
            "statusVersion": receipt.status_version,
            "scenario": receipt.scenario,
            "revoked": receipt.revoked,
        }))
        .as_bytes(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn create_receipt(
    presentation: &Presentation,
    previous_hash: &str,
    credential_digests: Vec<String>,
    status_version: u64,
    verifier_name: &str,
    scenario: &str,
    seq: usize,
    key: &str,
) -> ConsentReceipt {
    let propositions = presentation
        .proofs
        .iter()
        .map(|proof| proof.predicate.clone())
        .collect();
    let mut receipt = ConsentReceipt {
        id: String::new(),
        seq,
        previous_hash: previous_hash.to_string(),
        hash: String::new(),
        verifier_did: presentation.verifier_did.clone(),
        verifier_name: verifier_name.to_string(),
        propositions,
        mode: presentation.mode.clone(),
        created: presentation.created.clone(),
        credential_digests,
        status_version,
        scenario: scenario.to_string(),
        revoked: false,
    };
    receipt.hash = receipt_hash(&receipt, key);
    receipt.id = crate::encoding::truncate_chars(&receipt.hash, 16);
    receipt
}

pub fn verify_chain(chain: &[ConsentReceipt], key: &str) -> bool {
    let mut previous = genesis_hash();
    for receipt in chain {
        if receipt.previous_hash != previous || receipt.hash != receipt_hash(receipt, key) {
            return false;
        }
        previous = receipt.hash.clone();
    }
    true
}

pub fn export_audit(chain: &[ConsentReceipt], key: &str) -> String {
    let mut lines = vec![
        "DeathValley Consent Audit Report".to_string(),
        format!("Generated: {}", now_iso()),
        format!("Entries: {}", chain.len()),
        format!(
            "Chain valid: {}",
            if verify_chain(chain, key) { "yes" } else { "NO" }
        ),
        String::new(),
    ];
    for receipt in chain {
        lines.push(format!(
            "#{} {} | {} | {} | {} | status v{}{}",
            receipt.seq,
            receipt.created,
            if receipt.verifier_name.is_empty() { &receipt.verifier_did } else { &receipt.verifier_name },
            receipt.mode.to_uppercase(),
            receipt.propositions.join("; "),
            receipt.status_version,
            if receipt.revoked { " | REVOKED" } else { "" }
        ));
    }
    lines.join("\n")
}

const SENSITIVE_TERMS: &[&str] = &[
    "birth",
    "diagnosis",
    "diagnos",
    "address",
    "addressbook",
    "contacts",
    "photos",
    "precise",
    "location",
    "identity",
    "real name",
    "legal name",
    "realname",
    "legalname",
    "home",
];

fn normalize_predicate(value: &str) -> String {
    value
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn allowed_disclosures(credential_type: &str) -> &'static [&'static str] {
    match credential_type {
        "PrEPStatus" => &["prepCurrent"],
        "TransStatusVerified" => &["verified"],
        "CommunityStanding" => &["activeMonths"],
        "GenderIdentitySelfAssert" => &["pronouns"],
        _ => &[],
    }
}

fn requested_disclosures(predicate: &str) -> Vec<String> {
    let lower = predicate.to_ascii_lowercase();
    let index = match lower.find("disclose:") {
        Some(index) => index,
        None => return Vec::new(),
    };
    predicate[index + "disclose:".len()..]
        .split([',', ' ', ';'])
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .collect()
}

/// The caller decides which credential types a scenario may request. There is no
/// permissive fallback here on purpose.
pub fn evaluate_request(
    request: &PresentationRequest,
    allowed: &[&str],
    max_fields: usize,
) -> Vec<MinimalityFinding> {
    let mut findings: Vec<MinimalityFinding> = request
        .propositions
        .iter()
        .map(|proposition| {
            let predicate = normalize_predicate(&proposition.predicate);
            let suspicious: Vec<&str> = SENSITIVE_TERMS
                .iter()
                .copied()
                .filter(|term| predicate.contains(term))
                .collect();
            let requested = requested_disclosures(&proposition.predicate);
            let has_disclosure = !requested.is_empty();
            let permitted = allowed_disclosures(&proposition.credential_type);
            let rejected: Vec<String> = requested
                .into_iter()
                .filter(|key| !permitted.iter().any(|allowed| allowed == key))
                .collect();
            if !allowed.contains(&proposition.credential_type.as_str()) {
                MinimalityFinding {
                    proposition_id: proposition.id.clone(),
                    level: "blocked".to_string(),
                    message: format!(
                        "{} is not allowed for a {} request",
                        proposition.credential_type, request.scenario
                    ),
                }
            } else if !suspicious.is_empty() {
                MinimalityFinding {
                    proposition_id: proposition.id.clone(),
                    level: "blocked".to_string(),
                    message: format!("Out-of-scope fields: {}. Use a boolean ZKP instead.", suspicious.join(", ")),
                }
            } else if !rejected.is_empty() {
                MinimalityFinding {
                    proposition_id: proposition.id.clone(),
                    level: "blocked".to_string(),
                    message: format!(
                        "{} may not disclose {}. Allowed claims: {}.",
                        proposition.credential_type,
                        rejected.join(", "),
                        if permitted.is_empty() {
                            "none".to_string()
                        } else {
                            permitted.join(", ")
                        }
                    ),
                }
            } else if proposition.mode == "sdjwt" && !has_disclosure {
                MinimalityFinding {
                    proposition_id: proposition.id.clone(),
                    level: "blocked".to_string(),
                    message: "An SD-JWT presentation must name the claims it discloses with \
                              disclose:<claim>."
                        .to_string(),
                }
            } else if proposition.mode == "sdjwt" && proposition.credential_type == "TransStatusVerified" {
                MinimalityFinding {
                    proposition_id: proposition.id.clone(),
                    level: "warning".to_string(),
                    message: "SD-JWT is linkable across presentations; switch to the \
                              pseudonymous mode, which signs with a per-verifier key"
                        .to_string(),
                }
            } else {
                MinimalityFinding {
                    proposition_id: proposition.id.clone(),
                    level: "ok".to_string(),
                    message: "Minimal and within scenario scope".to_string(),
                }
            }
        })
        .collect();
    if request.propositions.len() > max_fields {
        findings.push(MinimalityFinding {
            proposition_id: "request".to_string(),
            level: "blocked".to_string(),
            message: format!("Verifier requested {} fields; limit is {}", request.propositions.len(), max_fields),
        });
    }
    findings
}

pub fn current_week_index() -> u64 {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    secs / (7 * 24 * 3600)
}

pub fn issue_rate_token(root_did: &str, issuer_did: &str, issuer_private: &str, week_index: u64) -> RateToken {
    // Hash the whole key instead of slicing it. Slicing can panic on multi-byte
    // input and leaks key length assumptions into the token id.
    let key_digest = sha256_hex(issuer_private.as_bytes());
    let id = digest_str(&format!("{}|week:{}|{}", root_did, week_index, key_digest));
    let short_id = crate::encoding::truncate_chars(&id, 24);
    RateToken {
        id: short_id.clone(),
        week_index,
        issuer_did: issuer_did.to_string(),
        issued_at: now_iso(),
        signature: sign(
            &canonical_json(&json!({"id": short_id, "weekIndex": week_index, "issuerDid": issuer_did})),
            issuer_private,
        ),
    }
}

pub fn create_rate_token_proof(
    token: &RateToken,
    holder_private: &str,
    nonce: &str,
    verifier_hint: &str,
) -> RateTokenProof {
    let token_id = token.id.clone();
    let key_digest = sha256_hex(holder_private.as_bytes());
    // The nonce belongs in the digest. Without it every proof from the same
    // holder and verifier in one week produced the same nullifier, so the second
    // spend was treated as a replay and the quota could only be spent once.
    let token_digest = digest_str(&format!(
        "{}|{}|{}|{}",
        token_id, key_digest, verifier_hint, nonce
    ));
    RateTokenProof {
        token_id: token_id.clone(),
        token_digest: token_digest.clone(),
        week_index: token.week_index,
        nonce: nonce.to_string(),
        signature: sign(
            &canonical_json(&json!({
                "tokenId": token_id,
                "tokenDigest": token_digest,
                "weekIndex": token.week_index,
                "nonce": nonce,
            })),
            holder_private,
        ),
    }
}

pub fn verify_rate_token_proof(
    proof: &RateTokenProof,
    token: &RateToken,
    valid_token_ids: &[String],
    holder_public: &str,
    issuer_public: &str,
) -> bool {
    if proof.token_id != token.id || !valid_token_ids.contains(&token.id) {
        return false;
    }
    if proof.week_index != token.week_index || token.week_index != current_week_index() {
        return false;
    }
    let token_message = canonical_json(&json!({
        "id": token.id,
        "weekIndex": token.week_index,
        "issuerDid": token.issuer_did,
    }));
    if !verify(&token.signature, &token_message, issuer_public) {
        return false;
    }
    let proof_message = canonical_json(&json!({
        "tokenId": proof.token_id,
        "tokenDigest": proof.token_digest,
        "weekIndex": proof.week_index,
        "nonce": proof.nonce,
    }));
    verify(&proof.signature, &proof_message, holder_public)
}

pub fn spend_token(ledger: &RateLimitLedger, proof: &RateTokenProof) -> (RateLimitLedger, bool) {
    let current = if ledger.week_index != proof.week_index {
        RateLimitLedger {
            week_index: proof.week_index,
            spent: 0,
            limit: ledger.limit,
        }
    } else {
        ledger.clone()
    };
    if current.spent >= current.limit {
        return (current, false);
    }
    (
        RateLimitLedger {
            spent: current.spent + 1,
            ..current
        },
        true,
    )
}

pub fn random_nonce() -> String {
    random_hex(12)
}
