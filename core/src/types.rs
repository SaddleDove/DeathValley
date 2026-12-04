use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub type Claims = BTreeMap<String, serde_json::Value>;
pub type ClaimMap = BTreeMap<String, serde_json::Value>;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyPair {
    pub private_key: String,
    pub public_key: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DerivedIdentity {
    pub private_key: String,
    pub public_key: String,
    pub did: String,
    pub method: String,
    pub verifier_hint: String,
    pub counter: usize,
    pub created: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialProof {
    pub proof_type: String,
    pub created: String,
    pub verification_method: String,
    pub signature: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ZkpBinding {
    pub commitment: String,
    pub issuer_signature: String,
    pub nonce: String,
    pub threshold: u32,
    pub upper_bound: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusRef {
    pub list_id: String,
    pub index: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiableCredential {
    pub id: String,
    pub cred_type: String,
    pub issuer: String,
    pub subject: String,
    pub issuance_date: String,
    pub expiration_date: Option<String>,
    pub claims: Claims,
    pub status: Option<StatusRef>,
    pub proof: CredentialProof,
    pub zkp_binding: Option<ZkpBinding>,
    pub private_material: Option<PrivateMaterial>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrivateMaterial {
    pub age: Option<u32>,
    pub blinding: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SdJwtBundle {
    pub token: String,
    pub disclosures: Vec<String>,
    pub digest: String,
    pub claim_values: ClaimMap,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnlinkableProof {
    pub commitment: String,
    pub claim_digest: String,
    pub nonce: String,
    pub issuer_did: String,
    pub credential_id: String,
    pub public_key: String,
    pub signature: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Proposition {
    pub id: String,
    pub credential_type: String,
    pub predicate: String,
    pub required: bool,
    pub mode: String,
    pub scenario: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PresentationRequest {
    pub id: String,
    pub verifier_did: String,
    pub verifier_name: String,
    pub scenario: String,
    pub propositions: Vec<Proposition>,
    pub nonce: String,
    pub requested_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RangeProofResponse {
    pub a0: String,
    pub a1: String,
    pub c0: String,
    pub c1: String,
    pub s0: String,
    pub s1: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RangeProofPayload {
    pub commitment: String,
    pub bit_commitments: Vec<String>,
    pub responses: Vec<RangeProofResponse>,
    pub issuer_signature: String,
    pub threshold: u32,
    pub upper_bound: u32,
    pub nonce: String,
    pub verified: Option<bool>,
    /// Verifier challenge this proof was built for. Empty means the proof is
    /// legacy and must be rejected.
    #[serde(default)]
    pub session_nonce: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RateTokenProof {
    pub token_id: String,
    pub token_digest: String,
    pub week_index: u64,
    pub nonce: String,
    pub signature: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusReference {
    pub list_id: String,
    pub index: usize,
    pub bit: u8,
    pub version: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PresentedProof {
    pub proposition_id: String,
    pub credential_id: String,
    pub credential_type: String,
    pub mode: String,
    pub predicate: String,
    pub disclosed_claims: Option<ClaimMap>,
    pub range_proof: Option<RangeProofPayload>,
    pub pseudonymous_proof: Option<String>,
    pub status_reference: Option<StatusReference>,
    pub verified: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Presentation {
    pub id: String,
    pub request_id: String,
    pub holder_pairwise_did: String,
    pub mode: String,
    pub proofs: Vec<PresentedProof>,
    pub created: String,
    pub verifier_did: String,
    pub nonce: String,
    /// Signature by the pairwise key over the presentation transcript. This is
    /// what makes the pairwise DID mean something to a verifier.
    #[serde(default)]
    pub holder_signature: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsentReceipt {
    pub id: String,
    pub seq: usize,
    pub previous_hash: String,
    pub hash: String,
    pub verifier_did: String,
    pub verifier_name: String,
    pub propositions: Vec<String>,
    pub mode: String,
    pub created: String,
    pub credential_digests: Vec<String>,
    pub status_version: u64,
    pub scenario: String,
    pub revoked: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlindZone {
    pub id: String,
    pub name: String,
    pub lat: f64,
    pub lon: f64,
    pub radius_meters: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocationSample {
    pub lat: f64,
    pub lon: f64,
    pub accuracy: f64,
    pub timestamp: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FoggedLocation {
    pub geohash: String,
    pub coarse_geohash: String,
    pub bucket: String,
    pub pseudonym: String,
    pub epsilon: f64,
    pub inside_blind_zone: bool,
    pub timestamp: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusList {
    pub id: String,
    pub issuer: String,
    pub version: u64,
    pub bits: Vec<u8>,
    pub uri: String,
    pub created: String,
    #[serde(default)]
    pub proof: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardianShare {
    pub id: String,
    pub label: String,
    pub x: u8,
    pub y: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryConfig {
    pub threshold: usize,
    pub total: usize,
    pub secret_digest: String,
    pub created: String,
    pub last_check_in: String,
    pub interval_hours: u64,
    pub trigger_delta: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RateToken {
    pub id: String,
    pub week_index: u64,
    pub issuer_did: String,
    pub issued_at: String,
    pub signature: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RateLimitLedger {
    pub week_index: u64,
    pub spent: usize,
    pub limit: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MinimalityFinding {
    pub proposition_id: String,
    pub level: String,
    pub message: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineEvent {
    pub id: String,
    pub time: String,
    pub event_type: String,
    pub message: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuerProfile {
    pub id: String,
    pub did: String,
    pub name: String,
    pub kind: String,
    pub private_key: String,
    pub public_key: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentityContext {
    pub id: String,
    pub name: String,
    pub description: String,
    pub allowed_credentials: Vec<String>,
    pub max_fields: usize,
    pub default_mode: String,
    pub threat_labels: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustEndorsement {
    pub issuer_did: String,
    pub issuer_name: String,
    pub credential_type: String,
    pub weight: u32,
    pub created: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SafetyContact {
    pub id: String,
    pub label: String,
    pub pairwise_did: String,
    pub channel: String,
    pub verified: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DigitalWill {
    pub id: String,
    pub enabled: bool,
    pub beneficiary_dids: Vec<String>,
    pub credential_ids: Vec<String>,
    pub message: String,
    pub exclude_blood_family: bool,
    pub created: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DistressPacket {
    pub recipient_did: String,
    pub recipient_label: String,
    pub fogged_geohash: String,
    pub bucket: String,
    pub channel: String,
    pub created: String,
}

/// Public view of a credential. It deliberately omits `private_material` and the
/// ZKP binding so that rendering a snapshot can never leak an attested age or a
/// blinding factor.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialSummary {
    pub id: String,
    pub cred_type: String,
    pub issuer: String,
    pub subject: String,
    pub issuance_date: String,
    pub expiration_date: Option<String>,
    pub claims: Claims,
    pub status: Option<StatusRef>,
    pub revoked: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PresentationSummary {
    pub id: String,
    pub request_id: String,
    pub holder_pairwise_did: String,
    pub mode: String,
    pub verifier_did: String,
    pub created: String,
    pub proof_count: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusListSummary {
    pub id: String,
    pub issuer: String,
    pub version: u64,
    pub total: usize,
    pub revoked: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineSnapshot {
    pub schema_version: u32,
    pub root_did: String,
    pub root_public_key: String,
    pub key_version: u32,
    pub did_hash: String,
    pub mode: String,
    pub credentials: Vec<CredentialSummary>,
    pub pairwise_count: usize,
    pub consensus_version: u64,
    pub status_versions: BTreeMap<String, u64>,
    pub consent_count: usize,
    pub consent_chain_valid: bool,
    pub guardian_count: usize,
    pub rate_spent: usize,
    pub rate_limit: usize,
    pub event_count: usize,
    pub context_count: usize,
    pub safety_contact_count: usize,
    pub endorsement_count: usize,
    pub will_enabled: bool,
    pub will_credential_count: usize,
    pub events: Vec<EngineEvent>,
}
