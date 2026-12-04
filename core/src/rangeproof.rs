use crate::encoding::{canonical_json, sha256_bytes};
use crate::identity::{sign, verify};
use crate::types::{RangeProofPayload, RangeProofResponse, ZkpBinding};
use k256::elliptic_curve::ff::Field;
use k256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use k256::elliptic_curve::PrimeField;
use k256::{FieldBytes, ProjectivePoint, Scalar};
use rand::rngs::OsRng;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

const G: ProjectivePoint = ProjectivePoint::GENERATOR;

fn scalar_from(data: &[u8]) -> Scalar {
    // Rejection sampling. Falling back to a fixed scalar on the rare invalid
    // encoding would make the challenge predictable.
    for counter in 0u32..=64 {
        let mut hasher = Sha256::new();
        hasher.update(data);
        hasher.update(counter.to_le_bytes());
        let hash = hasher.finalize();
        let mut bytes = FieldBytes::default();
        bytes.copy_from_slice(&hash);
        if let Some(scalar) = Option::<Scalar>::from(Scalar::from_repr(bytes)) {
            if scalar != Scalar::ZERO {
                return scalar;
            }
        }
    }
    unreachable!("could not derive a nonzero challenge scalar")
}

/// Second Pedersen generator, produced by try-and-increment hashing so that its
/// discrete logarithm with respect to `G` is unknown. Deriving it as `G * hash`
/// would make commitments forgeable by anyone who can recompute the hash.
fn second_generator() -> ProjectivePoint {
    static POINT: OnceLock<ProjectivePoint> = OnceLock::new();
    *POINT.get_or_init(|| {
        for counter in 0u32..=65_535 {
            let digest = sha256_bytes(format!("deathvalley/h2c-v1|{}", counter).as_bytes());
            for prefix in [0x02u8, 0x03u8] {
                let mut encoded = [0u8; 33];
                encoded[0] = prefix;
                encoded[1..].copy_from_slice(&digest);
                if let Ok(point) = k256::EncodedPoint::from_bytes(encoded) {
                    if let Some(point) =
                        Option::<ProjectivePoint>::from(ProjectivePoint::from_encoded_point(&point))
                    {
                        return point;
                    }
                }
            }
        }
        unreachable!("hash_to_curve failed for every counter")
    })
}

fn random_scalar() -> Scalar {
    loop {
        let value = Scalar::random(&mut OsRng);
        if value != Scalar::ZERO {
            return value;
        }
    }
}

fn point_hex(point: &ProjectivePoint) -> String {
    hex::encode(point.to_encoded_point(true).as_bytes())
}

fn point_from(value: &str) -> Result<ProjectivePoint, String> {
    let bytes = hex::decode(value).map_err(|e| e.to_string())?;
    let encoded = k256::EncodedPoint::from_bytes(&bytes).map_err(|e| e.to_string())?;
    Option::<ProjectivePoint>::from(ProjectivePoint::from_encoded_point(&encoded))
        .ok_or_else(|| "invalid point".to_string())
}

fn scalar_hex(value: &Scalar) -> String {
    hex::encode(value.to_bytes())
}

fn scalar_from_hex(value: &str) -> Result<Scalar, String> {
    let bytes = hex::decode(value).map_err(|e| e.to_string())?;
    if bytes.len() != 32 {
        return Err("invalid scalar length".to_string());
    }
    let mut raw = FieldBytes::default();
    raw.copy_from_slice(&bytes);
    Ok(Option::<Scalar>::from(Scalar::from_repr(raw)).ok_or("invalid scalar")?)
}

fn commit(value: Scalar, blinding: Scalar) -> ProjectivePoint {
    (G * value) + (second_generator() * blinding)
}

fn challenge(parts: &[String]) -> Scalar {
    scalar_from(canonical_json(parts).as_bytes())
}

fn bit_width(value: u32) -> usize {
    let mut width = 1;
    while width < 32 && (1u64 << width) <= value as u64 {
        width += 1;
    }
    width
}

fn transcript(
    commitment: &str,
    threshold: u32,
    upper_bound: u32,
    holder_did: &str,
    session_nonce: &str,
) -> String {
    format!(
        "{}|{}|{}|{}|{}",
        commitment, threshold, upper_bound, holder_did, session_nonce
    )
}

/// The issuer signs only the range it examined. The subject is deliberately not
/// part of the attestation: the artifact leaves the wallet, and naming the root
/// DID there would let two verifiers join their presentations.
pub fn create_age_binding(
    age: u32,
    threshold: u32,
    upper_bound: u32,
    issuer_private: &str,
    nonce: &str,
) -> Result<(ZkpBinding, String), String> {
    if age < threshold || age >= upper_bound {
        return Err("age outside attested range".to_string());
    }
    let blinding = random_scalar();
    let commitment = point_hex(&commit(Scalar::from(age as u64), blinding));
    let attestation = canonical_json(&json!({
        "commitment": commitment,
        "threshold": threshold,
        "upperBound": upper_bound,
        "nonce": nonce,
    }));
    Ok((
        ZkpBinding {
            commitment,
            issuer_signature: sign(&attestation, issuer_private),
            nonce: nonce.to_string(),
            threshold,
            upper_bound,
        },
        scalar_hex(&blinding),
    ))
}

fn prove_bit(
    bit: u8,
    blinding: Scalar,
    h_point: ProjectivePoint,
    context: &str,
) -> (String, RangeProofResponse) {
    let b = commit(Scalar::from(bit as u64), blinding);
    let (a0, a1, c0, c1, s0, s1);

    if bit == 0 {
        let t0 = random_scalar();
        a0 = h_point * t0;
        c1 = random_scalar();
        s1 = random_scalar();
        a1 = (h_point * s1) + (b - G) * (Scalar::ZERO - c1);
        let c = challenge(&[
            context.to_string(),
            point_hex(&b),
            point_hex(&a0),
            point_hex(&a1),
        ]);
        c0 = c - c1;
        s0 = t0 + (c0 * blinding);
    } else {
        let t1 = random_scalar();
        a1 = h_point * t1;
        c0 = random_scalar();
        s0 = random_scalar();
        a0 = (h_point * s0) + b * (Scalar::ZERO - c0);
        let c = challenge(&[
            context.to_string(),
            point_hex(&b),
            point_hex(&a0),
            point_hex(&a1),
        ]);
        c1 = c - c0;
        s1 = t1 + (c1 * blinding);
    }

    (
        point_hex(&b),
        RangeProofResponse {
            a0: point_hex(&a0),
            a1: point_hex(&a1),
            c0: scalar_hex(&c0),
            c1: scalar_hex(&c1),
            s0: scalar_hex(&s0),
            s1: scalar_hex(&s1),
        },
    )
}

fn verify_bit(
    commitment: &str,
    response: &RangeProofResponse,
    h_point: ProjectivePoint,
    context: &str,
) -> bool {
    let b = match point_from(commitment) {
        Ok(point) => point,
        Err(_) => return false,
    };
    let a0 = match point_from(&response.a0) {
        Ok(point) => point,
        Err(_) => return false,
    };
    let a1 = match point_from(&response.a1) {
        Ok(point) => point,
        Err(_) => return false,
    };
    let (c0, c1, s0, s1) = match (
        scalar_from_hex(&response.c0),
        scalar_from_hex(&response.c1),
        scalar_from_hex(&response.s0),
        scalar_from_hex(&response.s1),
    ) {
        (Ok(c0), Ok(c1), Ok(s0), Ok(s1)) => (c0, c1, s0, s1),
        _ => return false,
    };

    let c = challenge(&[
        context.to_string(),
        commitment.to_string(),
        response.a0.clone(),
        response.a1.clone(),
    ]);
    if c0 + c1 != c {
        return false;
    }
    let left0 = a0 + b * c0;
    let right0 = h_point * s0;
    let left1 = a1 + (b - G) * c1;
    let right1 = h_point * s1;
    left0 == right0 && left1 == right1
}

pub fn generate_range_proof(
    binding: &ZkpBinding,
    age: u32,
    blinding_hex: &str,
    holder_did: &str,
    session_nonce: &str,
) -> Result<RangeProofPayload, String> {
    if session_nonce.is_empty() {
        return Err("missing verifier nonce".to_string());
    }
    let delta = age.checked_sub(binding.threshold).ok_or("age below threshold")?;
    let span = binding
        .upper_bound
        .checked_sub(binding.threshold)
        .ok_or("invalid binding range")?;
    if span < 2 || delta >= span {
        return Err("age outside attested range".to_string());
    }
    let width = bit_width(span - 1);
    if (delta as u64) >= (1u64 << width) {
        return Err("age outside attested range".to_string());
    }
    let blinding = scalar_from_hex(blinding_hex)?;
    let h_point = second_generator();
    // The transcript names the pairwise DID the holder will sign with, so a
    // proof cannot be lifted out of one presentation into another.
    let context = transcript(
        &binding.commitment,
        binding.threshold,
        binding.upper_bound,
        holder_did,
        session_nonce,
    );

    let denominator = Scalar::from(2u64.pow((width - 1) as u32));
    let inverse = Option::<Scalar>::from(denominator.invert()).ok_or("invert failed")?;
    let mut bit_blindings = Vec::with_capacity(width);
    loop {
        bit_blindings.clear();
        let mut used = Scalar::ZERO;
        for i in 0..width.saturating_sub(1) {
            let r = random_scalar();
            used += r * Scalar::from(2u64.pow(i as u32));
            bit_blindings.push(r);
        }
        let last = (blinding - used) * inverse;
        if last != Scalar::ZERO {
            bit_blindings.push(last);
            break;
        }
    }

    let mut commitments = Vec::with_capacity(width);
    let mut responses = Vec::with_capacity(width);
    for (i, bit_blinding) in bit_blindings.iter().enumerate() {
        let bit = ((delta >> i) & 1) as u8;
        let (commitment, response) = prove_bit(bit, *bit_blinding, h_point, &context);
        commitments.push(commitment);
        responses.push(response);
    }

    Ok(RangeProofPayload {
        commitment: binding.commitment.clone(),
        bit_commitments: commitments,
        responses,
        issuer_signature: binding.issuer_signature.clone(),
        threshold: binding.threshold,
        upper_bound: binding.upper_bound,
        nonce: binding.nonce.clone(),
        verified: None,
        session_nonce: session_nonce.to_string(),
    })
}

pub fn verify_range_proof(
    payload: &RangeProofPayload,
    issuer_public: &str,
    holder_did: &str,
) -> bool {
    if payload.session_nonce.is_empty() {
        return false;
    }
    let commitment = match point_from(&payload.commitment) {
        Ok(point) => point,
        Err(_) => return false,
    };
    if payload.bit_commitments.is_empty() || payload.bit_commitments.len() != payload.responses.len() {
        return false;
    }

    let attestation = canonical_json(&json!({
        "commitment": payload.commitment,
        "threshold": payload.threshold,
        "upperBound": payload.upper_bound,
        "nonce": payload.nonce,
    }));
    if !verify(&payload.issuer_signature, &attestation, issuer_public) {
        return false;
    }

    let span = match payload.upper_bound.checked_sub(payload.threshold) {
        Some(span) if span >= 2 => span,
        _ => return false,
    };
    let width = bit_width(span - 1);
    if payload.bit_commitments.len() != width {
        return false;
    }
    let h_point = second_generator();
    let context = transcript(
        &payload.commitment,
        payload.threshold,
        payload.upper_bound,
        holder_did,
        &payload.session_nonce,
    );
    for (commitment_hex, response) in payload.bit_commitments.iter().zip(&payload.responses) {
        if !verify_bit(commitment_hex, response, h_point, &context) {
            return false;
        }
    }

    let mut rebuilt = G * Scalar::from(payload.threshold as u64);
    for (i, commitment_hex) in payload.bit_commitments.iter().enumerate() {
        let bit_point = match point_from(commitment_hex) {
            Ok(point) => point,
            Err(_) => return false,
        };
        rebuilt += bit_point * Scalar::from(2u64.pow(i as u32));
    }
    rebuilt == commitment
}
