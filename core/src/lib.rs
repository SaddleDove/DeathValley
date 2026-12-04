pub mod encoding;
pub mod engine;
pub mod features;
pub mod identity;
pub mod rangeproof;
pub mod sdjwt;
pub mod status;
pub mod types;
pub mod vault;

#[cfg(not(target_arch = "wasm32"))]
pub mod webui;

use engine::Engine;
use serde::Serialize;

#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::*;

#[derive(Serialize)]
struct DemoResult {
    title: String,
    lines: Vec<String>,
    ok: bool,
}

impl DemoResult {
    fn new(title: &str) -> Self {
        DemoResult {
            title: title.to_string(),
            lines: Vec::new(),
            ok: true,
        }
    }

    fn line(&mut self, label: &str, value: impl std::fmt::Display) {
        self.lines.push(format!("{:<32} {}", label, value));
    }

    fn text(&mut self, value: &str) {
        self.lines.push(value.to_string());
    }

    fn encode(self) -> String {
        serde_json::to_string(&self).unwrap_or_default()
    }
}

fn format_checks(checks: &[String]) -> String {
    checks.join(" | ")
}

fn clinic_presentation(engine: &mut Engine) -> DemoResult {
    let mut result = DemoResult::new("2. Scenario A — Gender-affirming clinic visit (ZKP + pseudonymous)");
    let request = engine.create_request(
        "healthcare",
        "Community Health Collective",
        "did:web:clinic.example.org:issuer",
        vec![
            ("AgeAttestation".into(), "age >= 18".into(), "zkp".into()),
            (
                "PrEPStatus".into(),
                "recent testing confirmed".into(),
                "pseudonymous".into(),
            ),
        ],
    );
    let findings = engine.evaluate_request(&request.id).unwrap_or_default();
    result.line(
        "Minimality guard",
        findings
            .iter()
            .map(|finding| finding.level.as_str())
            .collect::<Vec<_>>()
            .join(", "),
    );
    match engine.present(&request.id) {
        Ok(presentation) => {
            result.line("Pairwise DID", &presentation.holder_pairwise_did);
            result.line(
                "Proof modes",
                presentation
                    .proofs
                    .iter()
                    .map(|proof| proof.mode.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
            );
            result.line(
                "ZKP bit commitments",
                presentation
                    .proofs
                    .first()
                    .and_then(|proof| proof.range_proof.as_ref())
                    .map(|payload| payload.bit_commitments.len())
                    .unwrap_or(0),
            );
            if let Ok((valid, checks)) = engine.verify_presentation(&presentation.id) {
                result.line("Verifier result", if valid { "PASS" } else { "FAIL" });
                result.text(&format_checks(&checks));
                result.ok = valid;
            }
        }
        Err(error) => {
            result.line("Presentation failed", &error);
            result.ok = false;
        }
    }
    result
}

fn block_hostile(engine: &mut Engine) -> DemoResult {
    let mut result = DemoResult::new("3. Scenario C — Dating safety layer / over-request blocked");
    let request = engine.create_request(
        "dating",
        "Untrusted verifier",
        "did:web:stranger.example:issuer",
        vec![
            (
                "TransStatusVerified".into(),
                "diagnosis history and legal name".into(),
                "sdjwt".into(),
            ),
            ("AgeAttestation".into(), "exact birth date".into(), "sdjwt".into()),
        ],
    );
    for finding in engine.evaluate_request(&request.id).unwrap_or_default() {
        result.text(&format!(
            "{}: {} — {}",
            finding.proposition_id, finding.level, finding.message
        ));
    }
    match engine.present(&request.id) {
        Ok(_) => {
            result.line("Result", "ERROR: request should have been blocked");
            result.ok = false;
        }
        Err(error) => {
            result.line("Blocked as expected", error);
        }
    }
    result
}

fn pairwise_unlinkable(engine: &mut Engine) -> DemoResult {
    let mut result = DemoResult::new("4. Pairwise DID unlinkability");
    let first = engine.derive_pairwise("did:web:clinic.example.org:issuer");
    let second = engine.derive_pairwise("did:web:community.example.org:issuer");
    result.line("First pairwise DID", &first.did);
    result.line("Second pairwise DID", &second.did);
    result.line("Correlatable", first.did == second.did);
    result.ok = first.did != second.did;
    result
}

fn location_fog(engine: &mut Engine) -> DemoResult {
    let mut result = DemoResult::new("5. Location Fog — anti-triangulation + blind zones");
    let outside = engine.fog_location(31.25, 121.62, "did:web:clinic.example.org:issuer");
    let inside = engine.fog_location(31.2304, 121.4737, "did:web:clinic.example.org:issuer");
    result.line(
        "Outside blind zone",
        serde_json::to_string(&outside).unwrap_or_default(),
    );
    result.line(
        "Inside blind zone",
        serde_json::to_string(&inside).unwrap_or_default(),
    );
    result.ok = !outside.inside_blind_zone && inside.inside_blind_zone;
    result
}

fn revocation(engine: &mut Engine) -> DemoResult {
    let mut result = DemoResult::new("6. Bitstring Status List — community gate revocation");
    let (total, before, version) = engine.status_stats("age");
    result.line(
        "Status before",
        format!("{} of {} revoked, v{}", before, total, version),
    );

    // The presentation is made first, because a revoked credential can no longer
    // be presented at all. The verifier then re-checks the stored presentation
    // against the newer status list.
    let request = engine.create_request(
        "community",
        "Community gate",
        "did:web:community.example.org:issuer",
        vec![("AgeAttestation".into(), "age >= 18".into(), "zkp".into())],
    );
    let presentation = match engine.present(&request.id) {
        Ok(presentation) => presentation,
        Err(error) => {
            result.line("Presentation", error);
            result.ok = false;
            return result;
        }
    };
    if engine
        .revoke_credential(&presentation.proofs[0].credential_id)
        .is_err()
    {
        result.line("Revocation", "failed");
        result.ok = false;
        return result;
    }
    let (_, after, version) = engine.status_stats("age");
    result.line("Status after", format!("{} revoked, v{}", after, version));
    match engine.verify_presentation(&presentation.id) {
        Ok((valid, checks)) => {
            result.line(
                "Verifier result after revoke",
                if valid { "PASS" } else { "REVOKED" },
            );
            result.text(&format_checks(&checks));
            // The status bit itself must be what changed, not a broken proof.
            result.ok = !valid && checks.iter().any(|check| check.contains("REVOKED"));
        }
        Err(error) => {
            result.line("Verifier result after revoke", error);
            result.ok = false;
        }
    }
    result.line(
        "Presenting it again",
        match engine.present(&request.id) {
            Ok(_) => "accepted",
            Err(_) => "refused",
        },
    );
    // Later sections need a live age credential, so replace the revoked one.
    if engine
        .issue_credential("AgeAttestation", "age", "{\"ageBand\":\"adult\"}", Some(25))
        .is_err()
    {
        result.ok = false;
    }
    result
}

fn consent_ledger(engine: &Engine) -> DemoResult {
    let mut result = DemoResult::new("7. Consent Ledger");
    let snapshot = engine.snapshot();
    result.line("Receipt count", snapshot.consent_count);
    result.line("Chain valid", snapshot.consent_chain_valid);
    for line in engine.export_audit().lines() {
        result.text(line);
    }
    result.ok = snapshot.consent_chain_valid;
    result
}

fn rate_limit(engine: &mut Engine) -> DemoResult {
    let mut result = DemoResult::new("8. Weekly quota token");
    engine.issue_rate_token();
    for index in 1..=4 {
        let label = format!("Spend {}", index);
        result.line(
            &label,
            engine.spend_rate_token("did:web:community.example.org:issuer"),
        );
    }
    let snapshot = engine.snapshot();
    result.ok = snapshot.rate_spent == snapshot.rate_limit;
    result
}

fn duress(engine: &mut Engine) -> DemoResult {
    let mut result = DemoResult::new("9. Scenario E — Panic mode / decoy vault");
    result.line("Duress before", engine.is_duress());
    engine.activate_duress();
    result.line("Duress active", engine.is_duress());
    result.line("Decoy root DID", engine.snapshot().root_did);
    result.line("Decoy credentials", engine.snapshot().credentials.len());
    engine.deactivate_duress();
    result.line("Duress after", engine.is_duress());
    result.ok = !engine.is_duress();
    result
}

fn recovery(engine: &mut Engine) -> DemoResult {
    let mut result = DemoResult::new("10. Chosen-family recovery + dead-man switch");
    engine.check_in();
    result.line("Overdue", engine.is_overdue());
    result.line(
        "Two shards",
        engine
            .recover_with_guardians(&["guardian-1".into(), "guardian-2".into()])
            .is_err(),
    );
    result.line(
        "Three shards",
        engine
            .recover_with_guardians(&[
                "guardian-1".into(),
                "guardian-2".into(),
                "guardian-3".into(),
            ])
            .is_ok(),
    );
    result.ok = !engine.is_overdue();
    result
}

fn rotate_key(engine: &mut Engine) -> DemoResult {
    let mut result = DemoResult::new("11. Key rotation");
    if let Err(error) = engine.rotate_key() {
        result.line("Rotation failed", error);
        result.ok = false;
        return result;
    }
    let snapshot = engine.snapshot();
    result.line("Key version", snapshot.key_version);
    result.line("New DID hash", snapshot.did_hash);
    result.ok = snapshot.key_version > 1;
    result
}

fn backup_roundtrip(engine: &mut Engine) -> DemoResult {
    let mut result = DemoResult::new("12. Encrypted vault backup");
    match engine.export_vault("demo-passphrase") {
        Ok(blob) => {
            result.line("Backup accepted", engine.import_vault(&blob, "demo-passphrase"));
            result.line("Wrong passphrase", engine.import_vault(&blob, "wrong"));
            result.ok = true;
        }
        Err(error) => {
            result.line("Export failed", error);
            result.ok = false;
        }
    }
    result
}

fn identity_section(engine: &Engine) -> DemoResult {
    let mut result = DemoResult::new("1. Root identity");
    let snapshot = engine.snapshot();
    result.line("Root DID", &snapshot.root_did);
    result.line("DID document hash", &snapshot.did_hash);
    result.line("Credentials in vault", snapshot.credentials.len());
    result.line("Guardian shards", snapshot.guardian_count);
    result
}

fn identity_wardrobe(engine: &mut Engine) -> DemoResult {
    let mut result = DemoResult::new("Identity Wardrobe — context-specific coming out");
    for context in engine.identity_contexts() {
        if context.id == "emergency" {
            result.text(&format!(
                "{} | sealed by default | threat: {}",
                context.name,
                context.threat_labels.join(", ")
            ));
            continue;
        }
        match engine.context_presentation(&context.id) {
            Ok((_, valid, checks)) => {
                if !valid {
                    result.ok = false;
                }
                result.text(&format!(
                    "{} | {} | threats: {} | {}",
                    context.name,
                    if valid { "PASS" } else { "FAIL" },
                    context.threat_labels.join(", "),
                    checks.first().cloned().unwrap_or_default()
                ));
            }
            Err(error) => {
                result.text(&format!("{} | ERROR | {}", context.name, error));
                result.ok = false;
            }
        }
    }
    result
}

fn weak_trust_circle(engine: &Engine) -> DemoResult {
    let mut result = DemoResult::new("Weak Trust Circle — self-assertion + community endorsement");
    for threshold in [2u32, 4u32] {
        let (accepted, endorsements) = engine.weak_trust_circle("GenderIdentitySelfAssert", threshold);
        let weight: u32 = endorsements.iter().map(|endorsement| endorsement.weight).sum();
        result.text(&format!(
            "Verifier threshold {} | endorsement weight {} | {}",
            threshold,
            weight,
            if accepted { "ACCEPT" } else { "REJECT" }
        ));
    }
    for endorsement in engine.weak_trust_circle("GenderIdentitySelfAssert", 2).1 {
        result.text(&format!(
            "  - {} ({}) weight {}",
            endorsement.issuer_name, endorsement.issuer_did, endorsement.weight
        ));
    }
    result.ok = true;
    result
}

fn safety_routing(engine: &mut Engine) -> DemoResult {
    let mut result = DemoResult::new("Chosen-family safety routing — panic mode");
    for contact in engine.safety_contacts() {
        result.text(&format!(
            "{} | {} | {}",
            contact.label, contact.pairwise_did, contact.channel
        ));
    }
    for packet in engine.distress_packet(31.2304, 121.4737) {
        result.text(&format!(
            "Distress -> {} | geohash {} | bucket {} | {}",
            packet.recipient_label, packet.fogged_geohash, packet.bucket, packet.channel
        ));
    }
    result.text("Boundary: content already screenshotted cannot be recalled.");
    result.ok = true;
    result
}

fn digital_will(engine: &mut Engine) -> DemoResult {
    let mut result = DemoResult::new("Digital Will — selective release to chosen family");
    let selected: Vec<String> = engine
        .snapshot()
        .credentials
        .iter()
        .take(2)
        .map(|credential| credential.id.clone())
        .collect();
    let configured = engine.configure_will(
        "Release only what I explicitly selected.",
        true,
        &selected,
    );
    let will = engine.trigger_will();
    result.line("Will configured", configured.is_ok());
    result.line("Will sealed while check-in current", will.is_err());
    result.line("Beneficiaries", engine.safety_contacts().len());
    result.line("Exclude biological family", true);
    result.line("Selected credentials", selected.len());
    result.ok = configured.is_ok() && will.is_err();
    result
}

fn event_section(engine: &Engine) -> DemoResult {
    let mut result = DemoResult::new("Event log (last 8)");
    for event in engine.events(8) {
        result.text(&format!(
            "{} [{}] {}",
            event.time,
            event.event_type.to_uppercase(),
            event.message
        ));
    }
    result
}

fn all_sections(engine: &mut Engine) -> Vec<DemoResult> {
    vec![
        identity_section(engine),
        clinic_presentation(engine),
        block_hostile(engine),
        pairwise_unlinkable(engine),
        location_fog(engine),
        revocation(engine),
        consent_ledger(engine),
        rate_limit(engine),
        duress(engine),
        recovery(engine),
        rotate_key(engine),
        backup_roundtrip(engine),
        identity_wardrobe(engine),
        weak_trust_circle(engine),
        safety_routing(engine),
        digital_will(engine),
        event_section(engine),
    ]
}

/// Native entry point: the same report the demo binary prints.
pub fn run_demo_json() -> String {
    let mut engine = Engine::new();
    let sections: Vec<String> = all_sections(&mut engine)
        .into_iter()
        .map(|section| section.encode())
        .collect();
    format!("[{}]", sections.join(","))
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub struct Wallet {
    engine: Engine,
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
impl Wallet {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Wallet {
        Wallet {
            engine: Engine::new(),
        }
    }

    pub fn snapshot(&self) -> String {
        serde_json::to_string(&self.engine.snapshot()).unwrap_or_default()
    }

    pub fn run_all(&mut self) -> String {
        let sections: Vec<String> = all_sections(&mut self.engine)
            .into_iter()
            .map(|section| section.encode())
            .collect();
        format!("[{}]", sections.join(","))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rangeproof::verify_range_proof;

    fn presented(
        engine: &mut Engine,
        scenario: &str,
        cred_type: &str,
        predicate: &str,
        mode: &str,
    ) -> crate::types::Presentation {
        let request = engine.create_request(
            scenario,
            "Test verifier",
            "did:web:test.example:issuer",
            vec![(cred_type.into(), predicate.into(), mode.into())],
        );
        engine.present(&request.id).expect("presentation should build")
    }

    #[test]
    fn pairwise_dids_are_unlinkable() {
        let mut engine = Engine::new();
        let first = engine.derive_pairwise("did:web:a.example");
        let second = engine.derive_pairwise("did:web:b.example");
        assert_ne!(first.did, second.did);
        assert!(first.did.starts_with("did:dv:z"));
    }

    #[test]
    fn clinic_presentation_passes() {
        let mut engine = Engine::new();
        let section = clinic_presentation(&mut engine);
        assert!(section.ok, "{}", section.lines.join(" | "));
    }

    #[test]
    fn shamir_threshold_works() {
        let secret = vec![1u8, 2, 3, 4, 5, 6, 7, 8];
        let shares = vault::split_secret(&secret, 3, 5).unwrap();
        let rebuilt = vault::combine_shares(&shares[0..3], secret.len()).unwrap();
        assert_eq!(secret, rebuilt);
        let rebuilt = vault::combine_shares(&shares[1..4], secret.len()).unwrap();
        assert_eq!(secret, rebuilt);
    }

    #[test]
    fn consent_chain_is_valid() {
        let engine = Engine::new();
        assert!(engine.consent_chain_valid());
    }

    #[test]
    fn identity_wardrobe_respects_contexts() {
        let mut engine = Engine::new();
        let section = identity_wardrobe(&mut engine);
        assert!(section.ok, "{}", section.lines.join(" | "));
        assert!(section
            .lines
            .iter()
            .any(|line| line.contains("Gender-affirming care")));
        assert!(section
            .lines
            .iter()
            .any(|line| line.contains("forced outing")));
    }

    #[test]
    fn weak_trust_circle_uses_verifier_threshold() {
        let engine = Engine::new();
        assert!(engine.weak_trust_circle("GenderIdentitySelfAssert", 2).0);
        assert!(!engine.weak_trust_circle("GenderIdentitySelfAssert", 4).0);
    }

    #[test]
    fn chosen_family_safety_routing() {
        let mut engine = Engine::new();
        let section = safety_routing(&mut engine);
        assert!(section.ok, "{}", section.lines.join(" | "));
        assert!(section
            .lines
            .iter()
            .any(|line| line.contains("Chosen family")));
    }

    #[test]
    fn digital_will_stays_sealed_until_overdue() {
        let mut engine = Engine::new();
        let section = digital_will(&mut engine);
        assert!(section.ok, "{}", section.lines.join(" | "));
        assert!(engine.trigger_will().is_err());
    }

    #[test]
    fn issued_credential_roundtrip_survives_revocation() {
        let mut engine = Engine::new();
        let id = engine
            .issue_credential(
                "PrEPStatus",
                "clinic",
                r#"{"prepCurrent":true,"lastTestedDaysAgo":1}"#,
                None,
            )
            .expect("new credential should issue");
        let request = engine.create_request(
            "healthcare",
            "Test verifier",
            "did:web:test.example:issuer",
            vec![(
                "PrEPStatus".into(),
                "recent testing confirmed disclose:prepCurrent".into(),
                "sdjwt".into(),
            )],
        );
        let presentation = engine.present(&request.id).expect("presentation should build");
        let (valid, _) = engine
            .verify_presentation(&presentation.id)
            .expect("verify should run");
        assert!(valid, "newly issued credential should verify");
        engine
            .revoke_credential(&id)
            .expect("new credential should be revocable");
        let (valid, _) = engine
            .verify_presentation(&presentation.id)
            .expect("verify should run");
        assert!(!valid, "revoked credential must fail verification");
    }

    #[test]
    fn rotate_key_rebuilds_pairwise_and_safety_contacts() {
        let mut engine = Engine::new();
        let pairwise_before = engine.derive_pairwise("did:web:a.example").did;
        let contact_before = engine.safety_contacts()[0].pairwise_did.clone();
        engine.rotate_key().expect("rotation should succeed");
        let pairwise_after = engine.derive_pairwise("did:web:a.example").did;
        assert_ne!(pairwise_before, pairwise_after);
        assert_ne!(contact_before, engine.safety_contacts()[0].pairwise_did);
        assert_eq!(engine.snapshot().key_version, 2);
    }

    #[test]
    fn combine_shares_rejects_malformed_shares() {
        let secret = vec![1u8, 2, 3, 4, 5, 6, 7, 8];
        let shares = vault::split_secret(&secret, 3, 5).expect("shares should split");

        let mut short = shares[0].clone();
        short.y = "00".to_string();
        assert!(
            vault::combine_shares(&[short, shares[1].clone(), shares[2].clone()], secret.len())
                .is_err()
        );

        let mut zero_x = shares[0].clone();
        zero_x.x = 0;
        assert!(
            vault::combine_shares(&[zero_x, shares[1].clone(), shares[2].clone()], secret.len())
                .is_err()
        );

        let mut duplicate = shares.clone();
        duplicate[1].x = duplicate[0].x;
        assert!(vault::combine_shares(
            &[duplicate[0].clone(), duplicate[1].clone(), duplicate[2].clone()],
            secret.len(),
        )
        .is_err());
    }

    #[test]
    fn wardrobe_contexts_enforce_field_limits() {
        let mut engine = Engine::new();
        let (_, valid, checks) = engine
            .context_presentation("dating-safety")
            .expect("dating context should present");
        assert!(valid);
        assert!(!checks.iter().any(|check| check.contains("limit is")));
        assert!(engine.context_presentation("emergency").is_err());
    }

    #[test]
    fn sdjwt_discloses_only_selected_claims() {
        let mut engine = Engine::new();
        let request = engine.create_request(
            "healthcare",
            "Minimal verifier",
            "did:web:verifier.example.org",
            vec![(
                "PrEPStatus".into(),
                "recent-testing-confirmed-disclose:prepCurrent".into(),
                "sdjwt".into(),
            )],
        );
        let presentation = engine.present(&request.id).expect("presentation should build");
        let claims = presentation.proofs[0]
            .disclosed_claims
            .as_ref()
            .expect("disclosed claims should exist");
        assert!(claims.contains_key("prepCurrent"));
        assert!(!claims.contains_key("lastTestedDaysAgo"));
    }

    #[test]
    fn sign_rejects_invalid_private_keys_without_panicking() {
        assert!(identity::sign("message", "00").is_empty());
        assert!(identity::sign("message", "not-hex").is_empty());
    }

    #[test]
    fn consent_chain_detects_tampering() {
        let mut engine = Engine::new();
        let _ = engine
            .context_presentation("dating-safety")
            .expect("presentation should build");
        assert!(engine.consent_chain_valid());

        let json = engine.export_engine_json().expect("engine should export");
        let mut value: serde_json::Value = serde_json::from_str(&json).expect("json should parse");
        if let Some(first) = value["state"]["consent_chain"]
            .as_array_mut()
            .and_then(|entries| entries.first_mut())
        {
            first["verifierName"] = serde_json::json!("tampered");
        }
        let mut restored = Engine::new();
        assert!(
            restored.import_engine_json(&value.to_string()).is_err(),
            "a re-hashed or tampered ledger must be rejected on import"
        );
    }

    #[test]
    fn import_rejects_a_truncated_consent_ledger() {
        let mut engine = Engine::new();
        let _ = engine
            .context_presentation("dating-safety")
            .expect("presentation should build");
        let json = engine.export_engine_json().expect("engine should export");
        let mut value: serde_json::Value = serde_json::from_str(&json).expect("json should parse");
        value["state"]["consent_chain"] = serde_json::json!([]);
        let mut restored = Engine::new();
        let error = restored
            .import_engine_json(&value.to_string())
            .expect_err("a truncated ledger must be rejected");
        assert!(error.contains("ledger"), "{}", error);

        let mut value: serde_json::Value = serde_json::from_str(&json).expect("json should parse");
        value["state"]["ledger_head_count"] = serde_json::json!(0);
        let mut restored = Engine::new();
        assert!(restored.import_engine_json(&value.to_string()).is_err());
    }

    #[test]
    fn engine_json_roundtrip_restores_usable_keys() {
        let engine = Engine::new();
        let root_did = engine.snapshot().root_did.clone();
        let json = engine.export_engine_json().expect("engine should export");
        let mut restored = Engine::new();
        restored.import_engine_json(&json).expect("engine should import");
        assert_eq!(root_did, restored.snapshot().root_did);
        let id = restored
            .issue_credential("PrEPStatus", "clinic", r#"{"prepCurrent":true}"#, None)
            .expect("restored issuer keys should still sign");
        assert!(!id.is_empty());
    }

    #[test]
    fn digital_will_uses_only_explicitly_selected_credentials() {
        let mut engine = Engine::new();
        let credentials = engine.snapshot().credentials;
        let selected = vec![credentials[0].id.clone()];
        engine
            .configure_will("Minimal release", true, &selected)
            .expect("will should configure");
        let payload = engine.will_payload().expect("payload should build");
        assert!(payload.contains(&credentials[0].id));
        assert!(!payload.contains(&credentials[1].id));
        assert!(!payload.contains("privateMaterial"));
    }

    #[test]
    fn verifier_rejects_dropped_proofs() {
        let mut engine = Engine::new();
        let presentation = presented(&mut engine, "healthcare", "PrEPStatus", "recent testing confirmed disclose:prepCurrent", "sdjwt");
        let json = engine.export_engine_json().expect("export");
        let mut value: serde_json::Value = serde_json::from_str(&json).expect("parse");
        if let Some(presentations) = value["state"]["presentations"].as_array_mut() {
            if let Some(first) = presentations.first_mut() {
                first["proofs"] = serde_json::json!([]);
            }
        }
        engine
            .import_engine_json(&value.to_string())
            .expect("state should still import");
        let (valid, _) = engine
            .verify_presentation(&presentation.id)
            .expect("verify should run");
        assert!(!valid, "a presentation with no proofs must fail");
    }

    #[test]
    fn revocation_blocks_presentation_and_verification() {
        let mut engine = Engine::new();
        let request = engine.create_request(
            "healthcare",
            "Clinic intake",
            "did:web:clinic.example.org",
            vec![(
                "PrEPStatus".into(),
                "recent testing confirmed disclose:prepCurrent".into(),
                "sdjwt".into(),
            )],
        );
        let presentation = engine.present(&request.id).expect("presentation should build");
        let credential_id = presentation.proofs[0].credential_id.clone();
        engine
            .revoke_credential(&credential_id)
            .expect("revocation should work");
        let (valid, checks) = engine
            .verify_presentation(&presentation.id)
            .expect("verify should run");
        assert!(!valid, "{:?}", checks);
        // The status bit itself must be the reason. If only the outer holder
        // signature failed, this test would also pass with the status logic gone.
        assert!(
            checks.iter().any(|check| check.contains("REVOKED")),
            "the revocation bit must be checked: {:?}",
            checks
        );
        assert!(
            engine.present(&request.id).is_err(),
            "a revoked credential must not be presented again"
        );
    }

    #[test]
    fn verifier_rejects_unmet_age_threshold() {
        let mut engine = Engine::new();
        let presentation = presented(
            &mut engine,
            "healthcare",
            "AgeAttestation",
            "age >= 18",
            "zkp",
        );
        // Raise the requirement after the fact, the way an older vault or a
        // hand-edited record could. Present refuses this up front now, so the
        // verification-side comparison is what this test exercises.
        let mut value: serde_json::Value =
            serde_json::from_str(&engine.export_engine_json().expect("export")).expect("parse");
        if let Some(proposition) = value["state"]["requests"]
            .as_array_mut()
            .and_then(|list| list.first_mut())
            .and_then(|request| request["propositions"].as_array_mut())
            .and_then(|list| list.first_mut())
        {
            proposition["predicate"] = serde_json::json!("age >= 65");
        }
        engine
            .import_engine_json(&value.to_string())
            .expect("import");
        let (valid, checks) = engine
            .verify_presentation(&presentation.id)
            .expect("verify should run");
        assert!(!valid, "{:?}", checks);
        assert!(
            checks
                .iter()
                .any(|check| check.contains("requested age ≥ 65")),
            "the threshold itself must be compared: {:?}",
            checks
        );
    }

    #[test]
    fn verifier_rejects_tampered_pseudonymous_proof() {
        let mut engine = Engine::new();
        let presentation = presented(
            &mut engine,
            "dating",
            "PrEPStatus",
            "recent testing confirmed",
            "pseudonymous",
        );
        let json = engine.export_engine_json().expect("export");
        let mut value: serde_json::Value = serde_json::from_str(&json).expect("parse");
        if let Some(presentations) = value["state"]["presentations"].as_array_mut() {
            if let Some(first) = presentations.first_mut() {
                if let Some(proofs) = first["proofs"].as_array_mut() {
                    if let Some(proof) = proofs.first_mut() {
                        if let Some(encoded) = proof["pseudonymousProof"].as_str() {
                            let mut parsed: serde_json::Value =
                                serde_json::from_str(encoded).expect("proof json");
                            parsed["signature"] = serde_json::json!("00");
                            proof["pseudonymousProof"] = serde_json::json!(parsed.to_string());
                        }
                    }
                }
            }
        }
        engine.import_engine_json(&value.to_string()).expect("import");
        let (valid, checks) = engine
            .verify_presentation(&presentation.id)
            .expect("verify should run");
        assert!(!valid, "a forged holder signature must fail");
        assert!(
            checks
                .iter()
                .any(|check| check.contains("pseudonymous holder proof — FAIL")),
            "the inner holder proof must be rejected on its own: {:?}",
            checks
        );
    }

    #[test]
    fn verifier_rejects_forged_presentation_signature() {
        let mut engine = Engine::new();
        let presentation = presented(
            &mut engine,
            "healthcare",
            "PrEPStatus",
            "recent testing confirmed disclose:prepCurrent",
            "sdjwt",
        );
        let json = engine.export_engine_json().expect("export");
        let mut value: serde_json::Value = serde_json::from_str(&json).expect("parse");
        if let Some(presentations) = value["state"]["presentations"].as_array_mut() {
            if let Some(first) = presentations.first_mut() {
                first["holderSignature"] = serde_json::json!("00");
            }
        }
        engine.import_engine_json(&value.to_string()).expect("import");
        let (valid, checks) = engine
            .verify_presentation(&presentation.id)
            .expect("verify should run");
        assert!(!valid, "{:?}", checks);
    }

    #[test]
    fn import_rejects_missing_status_lists() {
        let engine = Engine::new();
        let json = engine.export_engine_json().expect("export");
        let mut value: serde_json::Value = serde_json::from_str(&json).expect("parse");
        value["state"]["status_lists"] = serde_json::json!({});
        let mut restored = Engine::new();
        assert!(restored.import_engine_json(&value.to_string()).is_err());
    }

    #[test]
    fn import_rejects_unsupported_schema() {
        let engine = Engine::new();
        let json = engine.export_engine_json().expect("export");
        let mut value: serde_json::Value = serde_json::from_str(&json).expect("parse");
        value["state"]["schema_version"] = serde_json::json!(99);
        let mut restored = Engine::new();
        assert!(restored.import_engine_json(&value.to_string()).is_err());
    }

    #[test]
    fn recovery_requires_threshold_and_restores_root() {
        let mut engine = Engine::new();
        let root_did = engine.snapshot().root_did.clone();
        assert!(engine
            .recover_with_guardians(&["guardian-1".into(), "guardian-2".into()])
            .is_err());
        assert!(engine
            .recover_with_guardians(&[
                "guardian-1".into(),
                "guardian-2".into(),
                "guardian-3".into(),
            ])
            .is_ok());
        assert_eq!(root_did, engine.snapshot().root_did);
    }

    #[test]
    fn duress_swaps_to_decoy_and_back() {
        let mut engine = Engine::new();
        let real_root = engine.snapshot().root_did;
        assert!(engine
            .snapshot()
            .credentials
            .iter()
            .any(|credential| credential.cred_type == "PrEPStatus"));
        engine.activate_duress();
        assert!(engine.is_duress());
        assert_ne!(real_root, engine.snapshot().root_did);
        assert!(!engine
            .snapshot()
            .credentials
            .iter()
            .any(|credential| credential.cred_type == "PrEPStatus"));
        engine.deactivate_duress();
        assert!(!engine.is_duress());
        assert_eq!(real_root, engine.snapshot().root_did);
    }

    #[test]
    fn duress_export_excludes_real_credentials() {
        let mut engine = Engine::new();
        let real_id = engine.snapshot().credentials[0].id.clone();
        engine.activate_duress();
        let exported = engine.export_engine_json().expect("export in duress");
        assert!(!exported.contains(&real_id));
        assert!(!exported.contains("prepCurrent"));
        engine.deactivate_duress();
        let exported = engine.export_engine_json().expect("export");
        assert!(exported.contains(&real_id));
    }

    #[test]
    fn duress_export_does_not_carry_the_real_root_key() {
        let mut engine = Engine::new();
        let real_public = engine.snapshot().root_public_key.clone();
        engine.activate_duress();
        let exported = engine.export_engine_json().expect("export in duress");
        let value: serde_json::Value = serde_json::from_str(&exported).expect("parse");
        let decoy_public = value["root"]["publicKey"].as_str().unwrap_or("").to_string();
        assert!(!decoy_public.is_empty());
        assert_ne!(decoy_public, real_public);
        assert_ne!(
            value["duress"]["publicKey"].as_str().unwrap_or(""),
            real_public
        );
        assert_eq!(
            value["state"]["root_public_key"].as_str().unwrap_or(""),
            decoy_public
        );
    }

    #[test]
    fn minimality_guard_blocks_undisclosed_claims() {
        let mut engine = Engine::new();
        let request = engine.create_request(
            "dating",
            "Date",
            "did:web:date.example",
            vec![(
                "PrEPStatus".to_string(),
                "recent testing confirmed disclose:lastTestedDaysAgo".to_string(),
                "sdjwt".to_string(),
            )],
        );
        let findings = engine.evaluate_request(&request.id).expect("findings");
        assert!(
            findings.iter().any(|finding| finding.level == "blocked"),
            "{:?}",
            findings
        );
    }

    #[test]
    fn import_rejects_a_status_list_edited_without_the_issuer_key() {
        let engine = Engine::new();
        let json = engine.export_engine_json().expect("export");
        let mut value: serde_json::Value = serde_json::from_str(&json).expect("parse");
        value["state"]["status_lists"]["clinic"]["version"] = serde_json::json!(99);
        let mut restored = Engine::new();
        assert!(restored.import_engine_json(&value.to_string()).is_err());
    }

    #[test]
    fn weak_ed25519_keys_are_not_valid_dids() {
        let mut identity_point = [0u8; 32];
        identity_point[0] = 1;
        let did = identity::did_dv(&hex::encode(identity_point));
        assert!(did.starts_with("did:dv:"));
        assert!(identity::public_key_from_did(&did).is_empty());
    }

    #[test]
    fn minimality_guard_blocks_sdjwt_without_disclosure() {
        let mut engine = Engine::new();
        let request = engine.create_request(
            "community",
            "Gate",
            "did:web:gate.example",
            vec![(
                "AgeAttestation".to_string(),
                "age band meets requirement".to_string(),
                "sdjwt".to_string(),
            )],
        );
        let findings = engine.evaluate_request(&request.id).expect("findings");
        assert!(
            findings.iter().any(|finding| finding.level == "blocked"),
            "{:?}",
            findings
        );
    }

    #[test]
    fn snapshot_redacts_private_material() {
        let engine = Engine::new();
        let snapshot = serde_json::to_string(&engine.snapshot()).expect("snapshot");
        assert!(!snapshot.contains("privateMaterial"));
        assert!(!snapshot.contains("blinding"));
        assert!(!snapshot.contains("\"age\":27"));
    }

    #[test]
    fn did_key_is_multibase_base58() {
        let pair = identity::generate_keypair();
        let did = identity::to_did_key(&pair.public_key);
        assert!(did.starts_with("did:key:z"));
        assert_eq!(pair.public_key, identity::public_key_from_did(&did));
    }

    #[test]
    fn range_proof_is_bound_to_request_nonce() {
        let mut engine = Engine::new();
        let presentation = presented(
            &mut engine,
            "healthcare",
            "AgeAttestation",
            "age >= 18",
            "zkp",
        );
        let payload = presentation.proofs[0]
            .range_proof
            .clone()
            .expect("range proof should exist");
        let issuer_public = engine
            .issuer_public_key("age")
            .expect("age issuer should exist");
        assert!(verify_range_proof(
            &payload,
            &issuer_public,
            &presentation.holder_pairwise_did
        ));
        // The proof names the pairwise DID in its transcript, so another wallet
        // cannot lift it into its own presentation.
        let other = identity::to_did_key(&identity::generate_keypair().public_key);
        assert_ne!(other, presentation.holder_pairwise_did);
        assert!(!verify_range_proof(&payload, &issuer_public, &other));
        let mut shifted = payload;
        shifted.session_nonce = "deadbeef".to_string();
        assert!(!verify_range_proof(
            &shifted,
            &issuer_public,
            &presentation.holder_pairwise_did
        ));
    }

    #[test]
    fn tampered_share_is_rejected() {
        let mut engine = Engine::new();
        let json = engine.export_engine_json().expect("export");
        let mut value: serde_json::Value = serde_json::from_str(&json).expect("parse");
        if let Some(share) = value["state"]["guardians"]
            .as_array_mut()
            .and_then(|guardians| guardians.first_mut())
        {
            // Corrupt one byte of a full-length share. A short value would be
            // rejected on length alone and prove nothing about the math.
            if let Some(y) = share["y"].as_str() {
                let mut corrupted = String::from(if y.starts_with("00") { "01" } else { "00" });
                corrupted.push_str(&y[2..]);
                share["y"] = serde_json::json!(corrupted);
            }
        }
        engine.import_engine_json(&value.to_string()).expect("import");
        assert!(engine
            .recover_with_guardians(&[
                "guardian-1".into(),
                "guardian-2".into(),
                "guardian-3".into(),
            ])
            .is_err());
    }

    #[test]
    fn range_proof_carries_no_root_did() {
        let mut engine = Engine::new();
        let presentation = presented(&mut engine, "healthcare", "AgeAttestation", "age >= 18", "zkp");
        let payload = presentation.proofs[0]
            .range_proof
            .clone()
            .expect("range proof should exist");
        let encoded = serde_json::to_string(&payload).expect("serialize");
        let root_did = engine.snapshot().root_did;
        // A verifier holding this artifact must not learn the wallet-wide DID, or
        // two unrelated verifiers could join their presentations.
        assert!(
            !encoded.contains(&root_did),
            "the range proof must not name the root DID"
        );
    }

    #[test]
    fn stale_backup_is_refused() {
        let mut engine = Engine::new();
        let request = engine.create_request(
            "healthcare",
            "Clinic intake",
            "did:web:clinic.example.org",
            vec![(
                "PrEPStatus".into(),
                "recent testing confirmed disclose:prepCurrent".into(),
                "sdjwt".into(),
            )],
        );
        engine.present(&request.id).expect("first presentation");
        let older = engine.export_engine_json().expect("export");
        let before = engine.snapshot().consent_count;
        engine.present(&request.id).expect("second presentation");
        let error = engine
            .restore_engine_json(&older)
            .expect_err("an older backup must not replace a newer vault");
        assert!(error.contains("stale"), "{}", error);
        assert_eq!(engine.snapshot().consent_count, before + 1);
    }

    #[test]
    fn quota_rollback_is_refused() {
        let mut engine = Engine::new();
        assert!(engine.spend_rate_token("did:web:verifier.example"));
        let json = engine.export_engine_json().expect("export");
        let original: serde_json::Value = serde_json::from_str(&json).expect("parse");
        let mut value = original.clone();
        value["state"]["rate_ledger"]["spent"] = serde_json::json!(0);
        let error = engine
            .restore_engine_json(&value.to_string())
            .expect_err("a backup that resets the weekly quota must be refused");
        assert!(error.contains("quota"), "{}", error);

        let current_week = original["state"]["rate_ledger"]["weekIndex"]
            .as_u64()
            .expect("week index");
        let mut future = original;
        future["state"]["rate_ledger"]["weekIndex"] = serde_json::json!(current_week + 1);
        future["state"]["rate_ledger"]["spent"] = serde_json::json!(0);
        let error = engine
            .restore_engine_json(&future.to_string())
            .expect_err("a future-week backup must not reset the quota either");
        assert!(error.contains("quota"), "{}", error);
    }

    #[test]
    fn safety_events_never_claim_delivery() {
        let mut engine = Engine::new();
        engine.distress_packet(31.2304, 121.4737);
        let selected = vec![engine.snapshot().credentials[0].id.clone()];
        engine.configure_will("Minimal release", true, &selected).expect("configure will");
        let json = engine.export_engine_json().expect("export");
        let mut value: serde_json::Value = serde_json::from_str(&json).expect("parse");
        value["state"]["recovery"]["lastCheckIn"] = serde_json::json!("2000-01-01T00:00:00.000Z");
        engine.import_engine_json(&value.to_string()).expect("import overdue vault");
        engine.trigger_will().expect("trigger overdue will");

        let events = engine.events(20);
        assert!(
            events.iter().any(|event| event.message.contains("nothing was sent")),
            "distress log must say nothing was sent: {:?}",
            events.iter().map(|event| &event.message).collect::<Vec<_>>()
        );
        assert!(
            events.iter().any(|event| {
                event.message.contains("Dead-man switch") && event.message.contains("nothing was sent")
            }),
            "will log must say nothing was sent"
        );
    }

    #[test]
    fn key_rotation_is_refused_while_the_decoy_is_active() {
        let mut engine = Engine::new();
        engine.activate_duress();
        assert!(
            engine.rotate_key().is_err(),
            "rotation under the decoy would re-derive the decoy key from itself"
        );
        engine.deactivate_duress();
        assert!(engine.rotate_key().is_ok(), "rotation must work outside duress");
    }

    #[test]
    fn decoy_contexts_can_present() {
        let mut engine = Engine::new_decoy();
        let contexts = engine.identity_contexts();
        assert!(contexts.len() >= 2, "the decoy needs plausible contexts");
        for context in contexts {
            let (_, valid, checks) = engine
                .context_presentation(&context.id)
                .unwrap_or_else(|error| panic!("{}: {}", context.id, error));
            assert!(valid, "{}: {:?}", context.id, checks);
        }
    }

    #[test]
    fn unreadable_age_predicate_is_refused() {
        let mut engine = Engine::new();
        for mode in ["zkp", "pseudonymous"] {
            let request = engine.create_request(
                "healthcare",
                "Strict verifier",
                "did:web:strict.example.org",
                vec![(
                    "AgeAttestation".into(),
                    "born in 1960".into(),
                    mode.into(),
                )],
            );
            assert!(
                engine.present(&request.id).is_err(),
                "{} must not pass an age sentence the wallet cannot read",
                mode
            );
        }
    }

    #[test]
    fn age_over_sixty_five_fails_for_a_twenty_seven_year_old() {
        let mut engine = Engine::new();
        let presentation = presented(
            &mut engine,
            "healthcare",
            "AgeAttestation",
            "age >= 18",
            "zkp",
        );
        let mut value: serde_json::Value =
            serde_json::from_str(&engine.export_engine_json().expect("export")).expect("parse");
        if let Some(proposition) = value["state"]["requests"]
            .as_array_mut()
            .and_then(|list| list.first_mut())
            .and_then(|request| request["propositions"].as_array_mut())
            .and_then(|list| list.first_mut())
        {
            proposition["predicate"] = serde_json::json!("age over 65");
        }
        engine
            .import_engine_json(&value.to_string())
            .expect("import");
        let (valid, checks) = engine
            .verify_presentation(&presentation.id)
            .expect("verify should run");
        assert!(!valid, "{:?}", checks);
        assert!(
            checks.iter().any(|check| check.contains("requested age")),
            "the threshold itself must be compared: {:?}",
            checks
        );
    }

    #[test]
    fn restore_refuses_a_backup_with_a_missing_status_list() {
        let mut engine = Engine::new();
        let mut value: serde_json::Value =
            serde_json::from_str(&engine.export_engine_json().expect("export")).expect("parse");
        // Drop the list and the credentials that point at it, so validation passes
        // and only the restore guard can refuse the file.
        if let Some(lists) = value["state"]["status_lists"].as_object_mut() {
            lists.remove("community");
        }
        if let Some(credentials) = value["state"]["credentials"].as_array_mut() {
            credentials.retain(|credential| {
                credential["status"]["listId"].as_str() != Some("community")
            });
        }
        let error = engine
            .restore_engine_json(&value.to_string())
            .expect_err("a backup missing a status list must be refused");
        assert!(
            error.contains("refusing to restore a stale backup"),
            "the guard itself must be the reason, not validation: {}",
            error
        );
    }

    #[test]
    fn age_under_eighteen_is_refused_not_read_as_a_floor() {
        let mut engine = Engine::new();
        for predicate in [
            "age under 18",
            "age between 18 and 25",
            "age 18 to 25",
            "age 18-25",
            "age 18 - 25",
            "age 18 – 25",
            "age 18  to  25",
            "age 18 through 25",
            "age 18 or younger",
            "no older than 25",
            "age 18 up to 25",
            "age 18 till 25",
            "18 + 5",
            "at least twenty-one",
            "age not over 25",
            "２１",
            "legal drinking age",
            "must not be over 17",
            "never over 17",
            "no one over 17",
            "maximum age 18",
            "max age 18",
            "age 18 or younger",
        ] {
            let request = engine.create_request(
                "healthcare",
                "Young adults only",
                "did:web:young.example.org",
                vec![("AgeAttestation".into(), predicate.into(), "zkp".into())],
            );
            assert!(
                engine.present(&request.id).is_err(),
                "\"{}\" asks for something the range proof cannot show",
                predicate
            );
        }
    }

    #[test]
    fn disclosure_cannot_prove_an_age_requirement() {
        assert!(crate::engine::age_cannot_be_disclosed("AgeAttestation", "age >= 18"));
        assert!(crate::engine::age_cannot_be_disclosed("AgeAttestation", "must be 18"));
        assert!(!crate::engine::age_cannot_be_disclosed("PrEPStatus", "tested within 90 days"));
        assert!(!crate::engine::age_cannot_be_disclosed(
            "PrEPStatus",
            "tested under 90 days ago"
        ));
        assert!(!crate::engine::age_cannot_be_disclosed(
            "PrEPStatus",
            "birth control prescribed within 180 days"
        ));
        assert!(crate::engine::age_cannot_be_disclosed(
            "PrEPStatus",
            "at least 18"
        ));
        let mut engine = Engine::new();
        let request = engine.create_request(
            "healthcare",
            "Disclosure verifier",
            "did:web:disclosure.example.org",
            vec![("AgeAttestation".into(), "age >= 18".into(), "sdjwt".into())],
        );
        assert!(
            engine.present(&request.id).is_err(),
            "disclosure must not be accepted for an age question"
        );
    }

    #[test]
    fn an_unsatisfiable_age_floor_is_refused_before_anything_is_recorded() {
        let mut engine = Engine::new();
        let before = engine.snapshot().consent_count;
        let request = engine.create_request(
            "dating",
            "Twenty-one only",
            "did:web:twentyone.example.org",
            vec![("AgeAttestation".into(), "21+".into(), "zkp".into())],
        );
        let error = engine
            .present(&request.id)
            .expect_err("the seeded proof cannot show 21");
        assert!(
            error.contains("attests age ≥ 18"),
            "the reason must name what the credential can show: {}",
            error
        );
        assert_eq!(
            engine.snapshot().consent_count,
            before,
            "a refusal must not leave a receipt behind"
        );
    }

    #[test]
    fn a_retired_pairwise_key_only_signs_presentations_older_than_the_rotation() {
        let mut engine = Engine::new();
        let presentation = presented(
            &mut engine,
            "healthcare",
            "PrEPStatus",
            "recent testing confirmed disclose:prepCurrent",
            "sdjwt",
        );
        engine.rotate_key().expect("rotation");
        let (valid, checks) = engine
            .verify_presentation(&presentation.id)
            .expect("verify");
        assert!(valid, "a presentation made before the rotation stays valid: {:?}", checks);

        let mut value: serde_json::Value =
            serde_json::from_str(&engine.export_engine_json().expect("export")).expect("parse");
        if let Some(first) = value["state"]["presentations"]
            .as_array_mut()
            .and_then(|list| list.first_mut())
        {
            first["created"] = serde_json::json!("2099-01-01T00:00:00.000Z");
        }
        engine
            .import_engine_json(&value.to_string())
            .expect("import");
        let (valid, checks) = engine
            .verify_presentation(&presentation.id)
            .expect("verify");
        assert!(!valid, "a retired key must not sign anything newer than the rotation");
        assert!(
            checks
                .iter()
                .any(|check| check.contains("newer than the rotation")),
            "{:?}",
            checks
        );
    }

    #[test]
    fn a_disclosure_that_answers_nothing_is_not_presented() {
        let mut engine = Engine::new();
        engine
            .issue_credential("PrEPStatus", "clinic", "{\"other\":true}", None)
            .expect("issue");
        let request = engine.create_request(
            "healthcare",
            "Clinic",
            "did:web:clinic.example.org:issuer",
            vec![(
                "PrEPStatus".into(),
                "recent testing disclose:prepCurrent".into(),
                "sdjwt".into(),
            )],
        );
        let error = engine
            .present(&request.id)
            .expect_err("the requested claim was never disclosed");
        assert!(
            error.contains("no usable") || error.contains("does not verify locally"),
            "{}",
            error
        );
    }

    #[test]
    fn an_age_requirement_on_another_credential_is_refused_too() {
        let mut engine = Engine::new();
        let request = engine.create_request(
            "community",
            "Membership gate",
            "did:web:gate.example.org",
            vec![(
                "CommunityStanding".into(),
                "must be under 18".into(),
                "pseudonymous".into(),
            )],
        );
        let error = engine
            .present(&request.id)
            .expect_err("a community credential cannot prove an age bound");
        assert!(
            error.contains("cap on age") || error.contains("age"),
            "the reason must name the age problem: {}",
            error
        );
    }

    #[test]
    fn present_refuses_a_proof_that_does_not_verify_locally() {
        let mut engine = Engine::new();
        let mut value: serde_json::Value =
            serde_json::from_str(&engine.export_engine_json().expect("export")).expect("parse");
        let mut tampered = false;
        if let Some(credentials) = value["state"]["credentials"].as_array_mut() {
            for credential in credentials.iter_mut() {
                if let Some(commitment) = credential["zkpBinding"]["commitment"].as_str() {
                    let mut characters: Vec<char> = commitment.chars().collect();
                    if let Some(first) = characters.first_mut() {
                        *first = if *first == '0' { '1' } else { '0' };
                    }
                    credential["zkpBinding"]["commitment"] =
                        serde_json::json!(characters.into_iter().collect::<String>());
                    tampered = true;
                    break;
                }
            }
        }
        assert!(tampered, "the seeded wallet should hold a zkp credential");
        engine
            .import_engine_json(&value.to_string())
            .expect("import");
        let before = engine.snapshot().consent_count;
        let request = engine.create_request(
            "healthcare",
            "Clinic",
            "did:web:clinic.example.org:issuer",
            vec![("AgeAttestation".into(), "age >= 18".into(), "zkp".into())],
        );
        let error = engine
            .present(&request.id)
            .expect_err("a broken binding cannot produce a valid proof");
        assert!(
            error.contains("no usable") || error.contains("does not verify locally"),
            "the reason must say why no credential could answer: {}",
            error
        );
        assert_eq!(
            engine.snapshot().consent_count,
            before,
            "a failed proof must not reach the consent ledger"
        );
    }

    #[test]
    fn a_backup_taken_before_a_rotation_is_refused() {
        let mut engine = Engine::new();
        let backup = engine.export_engine_json().expect("export");
        engine.rotate_key().expect("rotation");
        let error = engine
            .restore_engine_json(&backup)
            .expect_err("a pre-rotation backup would restore the replaced key");
        assert!(
            error.contains("refusing to restore a stale backup")
                && error.contains("rotated"),
            "the rotation must be the reason: {}",
            error
        );
    }

    #[test]
    fn a_claim_larger_than_the_limit_is_refused() {
        let mut engine = Engine::new();
        let claims = serde_json::json!({ "note": "x".repeat(5000) }).to_string();
        let error = engine
            .issue_credential("PrEPStatus", "clinic", &claims, None)
            .expect_err("an unbounded claim makes a vault the console cannot restore");
        assert!(error.contains("limit is 4096"), "{}", error);
    }

    #[test]
    fn verification_refuses_a_disclosure_proof_for_an_age_question() {
        let mut engine = Engine::new();
        let presentation = presented(
            &mut engine,
            "healthcare",
            "AgeAttestation",
            "age >= 18",
            "zkp",
        );
        let mut value: serde_json::Value =
            serde_json::from_str(&engine.export_engine_json().expect("export")).expect("parse");
        // Rewrite request and proof as disclosure, the shape an older build would
        // have accepted. The holder signature breaks too, but the age guard is the
        // check under test and it must fire on its own.
        if let Some(proposition) = value["state"]["requests"]
            .as_array_mut()
            .and_then(|list| list.first_mut())
            .and_then(|request| request["propositions"].as_array_mut())
            .and_then(|list| list.first_mut())
        {
            proposition["mode"] = serde_json::json!("sdjwt");
        }
        if let Some(proof) = value["state"]["presentations"]
            .as_array_mut()
            .and_then(|list| list.first_mut())
            .and_then(|presentation| presentation["proofs"].as_array_mut())
            .and_then(|list| list.first_mut())
        {
            proof["mode"] = serde_json::json!("sdjwt");
        }
        engine
            .import_engine_json(&value.to_string())
            .expect("import");
        let (valid, checks) = engine
            .verify_presentation(&presentation.id)
            .expect("verify");
        assert!(!valid, "an age question is never answered by disclosure");
        assert!(
            checks
                .iter()
                .any(|check| check.contains("cannot be proven by disclosure")),
            "{:?}",
            checks
        );
    }

    #[test]
    fn import_rejects_a_credential_edited_without_the_issuer_key() {
        let mut engine = Engine::new();
        let mut value: serde_json::Value =
            serde_json::from_str(&engine.export_engine_json().expect("export")).expect("parse");
        let mut tampered = false;
        if let Some(credentials) = value["state"]["credentials"].as_array_mut() {
            for credential in credentials.iter_mut() {
                if credential["credType"] == "PrEPStatus" {
                    credential["claims"]["prepCurrent"] = serde_json::json!(false);
                    tampered = true;
                    break;
                }
            }
        }
        assert!(tampered, "the seeded wallet should hold a PrEPStatus credential");
        let error = engine
            .import_engine_json(&value.to_string())
            .expect_err("an edited claim is no longer the issuer's statement");
        assert!(
            error.contains("invalid signature"),
            "the issuer proof must be the reason: {}",
            error
        );
    }

    #[test]
    fn ordinary_age_phrasings_still_parse() {
        let cases = [
            ("age >= 18", 18u32),
            ("age > 18", 19),
            ("at least 18", 18),
            ("older than 18", 19),
            ("over 18", 19),
            ("18+", 18),
            ("+18", 18),
            ("18 or older", 18),
            ("18 and over", 18),
            ("18 years or older", 18),
            ("must be 18 or over", 18),
            ("18 and up", 18),
            ("18 years old or older", 18),
            ("18 years of age", 18),
            ("at least 18 and still a resident", 18),
            ("age >= 18, sign up today", 18),
            ("age >= 18, valid until 2027", 18),
            ("not under 18", 18),
            ("18-and-up", 18),
            ("age 18 and 2 doses", 18),
            ("Age: 18", 18),
        ];
        for (predicate, expected) in cases {
            match crate::engine::parse_age_requirement(predicate) {
                Some(crate::engine::AgeRequirement::Floor(value)) => {
                    assert_eq!(value, expected, "{}", predicate)
                }
                _ => panic!("{} should be readable as a floor", predicate),
            }
        }
        for predicate in ["age 18:30", "mail a18+@example.org", "18 days or older"] {
            assert!(
                !matches!(
                    crate::engine::parse_age_requirement(predicate),
                    Some(crate::engine::AgeRequirement::Floor(_))
                ),
                "{} is not an age floor",
                predicate
            );
        }
        assert!(
            crate::engine::parse_age_requirement("mail a18+@example.org").is_none(),
            "an address is not an age at all"
        );
    }

    #[test]
    fn verifier_rejects_a_pairwise_did_it_did_not_derive() {
        let mut engine = Engine::new();
        let presentation = presented(
            &mut engine,
            "healthcare",
            "PrEPStatus",
            "recent testing confirmed disclose:prepCurrent",
            "sdjwt",
        );
        let mut value: serde_json::Value =
            serde_json::from_str(&engine.export_engine_json().expect("export")).expect("parse");
        let stranger = identity::to_did_key(&identity::generate_keypair().public_key);
        if let Some(first) = value["state"]["presentations"]
            .as_array_mut()
            .and_then(|list| list.first_mut())
        {
            first["holderPairwiseDid"] = serde_json::json!(stranger);
        }
        engine.import_engine_json(&value.to_string()).expect("import");
        let (valid, checks) = engine
            .verify_presentation(&presentation.id)
            .expect("verify should run");
        assert!(!valid, "{:?}", checks);
        assert!(
            checks
                .iter()
                .any(|check| check.contains("not derived for this verifier")),
            "the wallet must not accept a DID it never derived: {:?}",
            checks
        );
    }

    #[test]
    fn verifier_flags_a_forged_status_reference() {
        let mut engine = Engine::new();
        let presentation = presented(
            &mut engine,
            "healthcare",
            "PrEPStatus",
            "recent testing confirmed disclose:prepCurrent",
            "sdjwt",
        );
        let json = engine.export_engine_json().expect("export");
        let mut value: serde_json::Value = serde_json::from_str(&json).expect("parse");
        if let Some(proofs) = value["state"]["presentations"][0]["proofs"].as_array_mut() {
            if let Some(proof) = proofs.first_mut() {
                proof["statusReference"]["index"] = serde_json::json!(999);
            }
        }
        engine.import_engine_json(&value.to_string()).expect("import");
        let (valid, checks) = engine
            .verify_presentation(&presentation.id)
            .expect("verify should run");
        assert!(!valid, "{:?}", checks);
        assert!(
            checks
                .iter()
                .any(|check| check.contains("status reference was altered")),
            "the reference itself must be compared: {:?}",
            checks
        );
    }
}
