use crate::encoding::{
    canonical_json, digest_str, genesis_hash, now_iso, random_hex, sha256_hex, truncate_chars,
};
use crate::features::{
    create_rate_token_proof, create_receipt, current_week_index, evaluate_request, export_audit,
    fog_location, issue_rate_token, random_nonce, spend_token, verify_chain,
    verify_rate_token_proof,
};
use crate::identity::{
    derive_duress_root, derive_pairwise, did_document_hash, generate_keypair, public_from_private,
    public_key_from_did, sign, to_did_key, verify,
};
use crate::rangeproof::{create_age_binding, generate_range_proof, verify_range_proof};
use crate::sdjwt::{
    create_unlinkable_proof, issue_sd_jwt, verify_sd_jwt_selected, verify_unlinkable_proof,
};
use crate::status::{
    check_status, create_status_list, set_status, status_stats, verify_status_list,
};
use crate::types::*;
use crate::vault::{
    combine_shares, decrypt_vault, encrypt_vault, split_secret, unwrap_secret, wrap_secret,
};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use zeroize::Zeroize;

const SCHEMA_VERSION: u32 = 2;

/// How many retired pairwise DIDs a vault keeps. Enough for a long history, small
/// enough that validate() can always pass.
const RETIRED_PAIRWISE_LIMIT: usize = 1024;

/// Epsilon used by the location fog. Chosen as a product default, not the
/// output of a sensitivity analysis.
const FOG_EPSILON: f64 = 1.2;

#[derive(Clone, Serialize, Deserialize)]
pub struct Engine {
    root: KeyPair,
    duress: KeyPair,
    state: EngineState,
    /// Real state and root key while a decoy vault is active. Never serialized,
    /// so exporting the wallet in duress mode cannot leak the real one.
    #[serde(skip)]
    stashed: Option<Box<(EngineState, KeyPair)>>,
}

#[derive(Clone, Serialize, Deserialize)]
struct EngineState {
    schema_version: u32,
    root_did: String,
    root_public_key: String,
    key_version: u32,
    did_hash: String,
    mode: String,
    credentials: Vec<VerifiableCredential>,
    status_lists: BTreeMap<String, StatusList>,
    issuers: BTreeMap<String, IssuerProfile>,
    sd_jwt_bundles: BTreeMap<String, SdJwtBundle>,
    pairwise: BTreeMap<String, DerivedIdentity>,
    #[serde(default)]
    retired_pairwise: Vec<String>,
    /// When the root key last rotated. Presentations older than this may still be
    /// signed by a retired pairwise key; newer ones may not.
    #[serde(default)]
    last_rotated_at: String,
    requests: Vec<PresentationRequest>,
    presentations: Vec<Presentation>,
    consent_chain: Vec<ConsentReceipt>,
    consent_key: String,
    ledger_head_hash: String,
    ledger_head_count: usize,
    blind_zones: Vec<BlindZone>,
    recovery_wrapped_key: String,
    recovery_seed_sealed: String,
    recovery: RecoveryConfig,
    guardians: Vec<GuardianShare>,
    rate_token: RateToken,
    valid_token_ids: Vec<String>,
    spent_token_digests: Vec<String>,
    rate_ledger: RateLimitLedger,
    contexts: Vec<IdentityContext>,
    safety_contacts: Vec<SafetyContact>,
    endorsements: Vec<TrustEndorsement>,
    will: DigitalWill,
    events: Vec<EngineEvent>,
}

fn make_issuer(id: &str, name: &str, kind: &str, domain: &str) -> IssuerProfile {
    let pair = generate_keypair();
    IssuerProfile {
        id: id.to_string(),
        did: format!("did:web:{}:issuer", domain),
        name: name.to_string(),
        kind: kind.to_string(),
        private_key: pair.private_key,
        public_key: pair.public_key,
    }
}

fn selected_disclosure_keys(credential_type: &str, predicate: &str) -> Vec<String> {
    if let Some(position) = predicate.find("disclose:") {
        return predicate[position + 9..]
            .split(|c: char| c == ',' || c == '|' || c.is_whitespace())
            .filter(|key| !key.is_empty())
            .map(str::to_string)
            .collect();
    }
    let defaults: &[&str] = match credential_type {
        "PrEPStatus" => &["prepCurrent"],
        "TransStatusVerified" => &["verified"],
        "CommunityStanding" => &["activeMonths"],
        "GenderIdentitySelfAssert" => &["pronouns"],
        _ => &[],
    };
    defaults.iter().map(|key| key.to_string()).collect()
}

fn scenario_allowed(scenario: &str) -> Vec<String> {
    let list: &[&str] = match scenario {
        "healthcare" | "gender-affirming-care" => {
            &["AgeAttestation", "PrEPStatus", "TransStatusVerified"]
        }
        "community" | "queer-community-gate" => {
            &["CommunityStanding", "AgeAttestation", "GenderIdentitySelfAssert"]
        }
        "dating" | "dating-safety" => {
            &["AgeAttestation", "PrEPStatus", "GenderIdentitySelfAssert"]
        }
        "trusted-partner" => &["GenderIdentitySelfAssert", "CommunityStanding"],
        _ => &[],
    };
    list.iter().map(|value| value.to_string()).collect()
}

fn next_status_index(state: &EngineState, list_key: &str) -> Result<usize, String> {
    let list = state
        .status_lists
        .get(list_key)
        .ok_or_else(|| format!("unknown status list: {}", list_key))?;
    let capacity = list.bits.len() * 8;
    let mut next = 0usize;
    for credential in &state.credentials {
        if let Some(status) = credential.status.as_ref() {
            if status.list_id == list_key {
                next = next.max(
                    status
                        .index
                        .checked_add(1)
                        .ok_or("status index overflow")?,
                );
            }
        }
    }
    if next >= capacity {
        Err("status list is full".to_string())
    } else {
        Ok(next)
    }
}

fn make_safety_contacts(root_private: &str) -> Vec<SafetyContact> {
    let chosen = derive_pairwise(root_private, "safety:chosen-family-a", 90);
    let buddy = derive_pairwise(root_private, "safety:community-buddy", 91);
    vec![
        SafetyContact {
            id: "chosen-family".into(),
            label: "Chosen family".into(),
            pairwise_did: chosen.did,
            channel: "encrypted-p2p".into(),
            verified: true,
        },
        SafetyContact {
            id: "community-buddy".into(),
            label: "Community buddy".into(),
            pairwise_did: buddy.did,
            channel: "encrypted-p2p".into(),
            verified: true,
        },
    ]
}

/// Contexts for the decoy vault. They describe an ordinary life so the decoy
/// reads as a real, plausible wallet rather than a stripped copy of the real one.
fn decoy_contexts() -> Vec<IdentityContext> {
    vec![
        IdentityContext {
            id: "library".into(),
            name: "Library".into(),
            description: "Prove membership at the desk without showing what you borrow.".into(),
            allowed_credentials: vec!["LibraryCard".into()],
            max_fields: 1,
            default_mode: "pseudonymous".into(),
            threat_labels: vec!["reading history leakage".into()],
        },
        IdentityContext {
            id: "events".into(),
            name: "Events".into(),
            description: "Prove an event pass at the door without giving a name.".into(),
            allowed_credentials: vec!["EventPass".into()],
            max_fields: 1,
            default_mode: "pseudonymous".into(),
            threat_labels: vec!["attendee list harvesting".into()],
        },
    ]
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum AgeRequirement {
    /// A lower bound, the only kind this wallet can prove.
    Floor(u32),
    /// An upper bound such as "under 18". There is no proof for it here, and
    /// reading it as a floor would invert the requirement.
    Ceiling,
}

fn normalize_comparisons(predicate: &str) -> String {
    let lowered = predicate
        .to_lowercase()
        .replace(">=", "≥")
        .replace("<=", "≤")
        .replace("not under", "at least")
        .replace("not below", "at least");
    // "18-and-up" means "18 and up"; a hyphen between digits is left alone so
    // ranges keep their shape.
    let characters: Vec<char> = lowered.chars().collect();
    let mut out = String::with_capacity(lowered.len());
    for (index, character) in characters.iter().enumerate() {
        if *character == '-' {
            let before = index.checked_sub(1).and_then(|i| characters.get(i)).copied();
            let after = characters.get(index + 1).copied();
            let spaced = before.is_some_and(char::is_whitespace)
                || after.is_some_and(char::is_whitespace);
            let touches_a_word =
                before.is_some_and(char::is_alphabetic) || after.is_some_and(char::is_alphabetic);
            if !spaced && touches_a_word {
                out.push(' ');
                continue;
            }
        }
        out.push(*character);
    }
    out
}

pub(crate) fn parse_age_requirement(predicate: &str) -> Option<AgeRequirement> {
    let text = normalize_comparisons(predicate);
    // A number this parser cannot read, such as full-width or Arabic-Indic
    // digits, must not turn into "no age requirement". Refuse instead.
    if text
        .chars()
        .any(|character| character.is_numeric() && !character.is_ascii_digit())
    {
        return Some(AgeRequirement::Ceiling);
    }
    // A decimal is not a whole-number age.
    if has_decimal_number(&text) {
        return Some(AgeRequirement::Ceiling);
    }
    // Arithmetic between two numbers is not a requirement at all.
    if has_number_arithmetic(&text) {
        return Some(AgeRequirement::Ceiling);
    }
    // Direction next: anything that caps or excludes the young must never be read
    // as a floor.
    if states_a_ceiling(&text) {
        return Some(AgeRequirement::Ceiling);
    }
    // A floor is only read from explicit grammar. Anything else that mentions an
    // age falls through to the caller's fail-closed rule.
    let after_marker: [(&str, bool); 9] = [
        ("≥", false),
        (">", true),
        ("at least", false),
        ("older than", true),
        ("over", true),
        ("minimum age", false),
        ("aged", false),
        ("age of", false),
        ("age", false),
    ];
    let mut best: Option<u32> = None;
    for (marker, strict) in after_marker {
        for (index, _) in text.match_indices(marker) {
            if !word_at(&text, index, marker) {
                continue;
            }
            if let Some(value) = digits_after_marker(&text[index + marker.len()..]) {
                let value = if strict { value.saturating_add(1) } else { value };
                best = Some(best.map_or(value, |current| current.max(value)));
            }
        }
    }
    for marker in [
        "or older",
        "or over",
        "old",
        "of age",
        "and over",
        "or above",
        "and above",
        "and older",
        "or more",
        "or greater",
        "and up",
    ] {
        for (index, _) in text.match_indices(marker) {
            if !word_at(&text, index, marker) {
                continue;
            }
            if let Some(value) = digits_before_word(&text[..index]) {
                best = Some(best.map_or(value, |current| current.max(value)));
            }
        }
    }
    // "18+" and "+18" are floors; a plus in the middle of arithmetic is not.
    for (index, _) in text.match_indices('+') {
        let after = text[index + 1..].chars().next();
        let before = text[..index].chars().last();
        if after.is_some_and(|c| c.is_ascii_digit())
            && !before.is_some_and(|c| c.is_ascii_digit())
        {
            if let Some(value) = digits_after_marker(&text[index + 1..]) {
                best = Some(best.map_or(value, |current| current.max(value)));
            }
            continue;
        }
        if after.is_some_and(|c| c == ':') {
            continue;
        }
        if let Some(value) = digits_before_bounded(&text[..index]) {
            best = Some(best.map_or(value, |current| current.max(value)));
        }
    }
    best.map(AgeRequirement::Floor)
}

/// A decimal such as "18.5" or "18,5" is not an age this wallet can prove.
fn has_decimal_number(text: &str) -> bool {
    let characters: Vec<char> = text.chars().collect();
    characters.iter().enumerate().any(|(index, character)| {
        matches!(character, '.' | ',')
            && index > 0
            && characters[index - 1].is_ascii_digit()
            && characters.get(index + 1).is_some_and(|next| next.is_ascii_digit())
    })
}

/// True when `needle` starts at `index` as a whole word, so "still" is not
/// "till" and "sign up today" is not "up to".
fn word_at(haystack: &str, index: usize, needle: &str) -> bool {
    let before = haystack[..index].chars().last();
    let after = haystack[index + needle.len()..].chars().next();
    let left_ok = needle.starts_with(|c: char| !c.is_alphanumeric())
        || !before.is_some_and(|c| c.is_alphanumeric());
    let right_ok = needle.ends_with(|c: char| !c.is_alphanumeric())
        || !after.is_some_and(|c| c.is_alphanumeric());
    left_ok && right_ok
}

/// The first whole-word occurrence of `needle`.
fn find_word(haystack: &str, needle: &str) -> Option<usize> {
    let mut start = 0;
    while let Some(offset) = haystack[start..].find(needle) {
        let index = start + offset;
        if word_at(haystack, index, needle) {
            return Some(index);
        }
        start = index + 1;
    }
    None
}

fn states_a_ceiling(text: &str) -> bool {
    // Prefix markers need a plausible age right after them, so "under 90 days"
    // stays a duration.
    const PREFIX: [&str; 13] = [
        "≤",
        "<",
        "under",
        "below",
        "at most",
        "no more than",
        "max",
        "maximum",
        "up to",
        "no greater than",
        "no older than",
        "not older than",
        "between",
    ];
    for marker in PREFIX {
        let mut start = 0;
        while let Some(offset) = text[start..].find(marker) {
            let index = start + offset;
            if word_at(text, index, marker)
                && plausible_age_after(&text[index + marker.len()..]).is_some()
            {
                return true;
            }
            start = index + 1;
        }
    }
    // Suffix markers read the number before them: "18 or less", "18 or younger".
    for marker in ["or less", "and under", "or under", "or younger", "and younger"] {
        let mut start = 0;
        while let Some(offset) = text[start..].find(marker) {
            let index = start + offset;
            if word_at(text, index, marker)
                && digits_before(&text[..index]).is_some_and(|value| (13..=120).contains(&value))
            {
                return true;
            }
            start = index + 1;
        }
    }
    // "not over 17", "never over 17", "no one over 17", "must not be over 17".
    // The negation is often not glued to the marker, so look for both in order,
    // and only when the number that follows is an age rather than a duration.
    const NEGATIONS: [&str; 8] = [
        "not", "never", "no", "none", "nobody", "nothing", "excluding", "without",
    ];
    const OVER: [&str; 4] = ["over", "above", "more than", "greater than"];
    for negation in NEGATIONS {
        let Some(index) = find_word(text, negation) else {
            continue;
        };
        let rest = &text[index + negation.len()..];
        for marker in OVER {
            let mut start = 0;
            while let Some(offset) = rest[start..].find(marker) {
                let position = start + offset;
                if word_at(rest, position, marker)
                    && plausible_age_after(&rest[position + marker.len()..]).is_some()
                {
                    return true;
                }
                start = position + 1;
            }
        }
    }
    // "valid until 2027" is a date, "valid until 21" is a cap.
    for marker in ["till", "until"] {
        let mut start = 0;
        while let Some(offset) = text[start..].find(marker) {
            let index = start + offset;
            if word_at(text, index, marker) {
                let rest = text[index + marker.len()..].trim_start();
                if digits_at_start(rest).is_some_and(|value| (13..=120).contains(&value)) {
                    return true;
                }
            }
            start = index + 1;
        }
    }
    // A number on both sides of a dash or a join word, at any spacing:
    // "18-25", "18 - 25", "18–25", "18 to 25", "18  to  25", "18 through 25",
    // "18 or 21". Both numbers have to look like ages.
    for (index, character) in text.char_indices() {
        if !matches!(character, '-' | '–' | '—') {
            continue;
        }
        let left = digits_before(&text[..index]);
        let rest = text[index + character.len_utf8()..].trim_start();
        let right = digits_at_start(rest);
        if matches!((left, right), (Some(left), Some(right))
            if (13..=120).contains(&left) && (13..=120).contains(&right))
        {
            return true;
        }
    }
    let normalized = text.replace(" up to ", " to ");
    let tokens: Vec<&str> = normalized.split_whitespace().collect();
    for window in tokens.windows(3) {
        if !matches!(
            window[1],
            "to" | "through" | "thru" | "until" | "or" | "and" | "+" | "/" | "up"
        ) {
            continue;
        }
        if matches!(
            (digits_before(window[0]), digits_at_start(window[2])),
            (Some(left), Some(right)) if (13..=120).contains(&left) && (13..=120).contains(&right)
        ) {
            return true;
        }
    }
    false
}

/// The age right after a marker, if there is one. A number followed by a time
/// unit is a duration ("under 90 days"), not an age.
fn plausible_age_after(text: &str) -> Option<u32> {
    let mut rest = text.trim_start();
    for prefix in ["age", "of"] {
        if let Some(tail) = rest.strip_prefix(prefix) {
            rest = tail.trim_start();
        }
    }
    let value = digits_at_start(rest)?;
    if !(13..=120).contains(&value) {
        return None;
    }
    let unit_start = rest
        .find(|character: char| !character.is_ascii_digit())
        .unwrap_or(rest.len());
    let unit: String = rest[unit_start..]
        .trim_start()
        .chars()
        .take_while(|character| character.is_alphabetic())
        .collect();
    const UNITS: [&str; 8] = [
        "day", "days", "week", "weeks", "month", "months", "hour", "hours",
    ];
    if UNITS.contains(&unit.as_str()) {
        return None;
    }
    Some(value)
}

/// "18 + 5" is arithmetic, not a minimum.
fn has_number_arithmetic(text: &str) -> bool {
    let characters: Vec<char> = text.chars().collect();
    characters.iter().enumerate().any(|(index, character)| {
        if *character != '+' {
            return false;
        }
        let left_gap = characters[..index]
            .iter()
            .rev()
            .take_while(|c| c.is_whitespace())
            .count();
        let right_gap = characters[index + 1..]
            .iter()
            .take_while(|c| c.is_whitespace())
            .count();
        index > left_gap
            && characters[index - 1 - left_gap].is_ascii_digit()
            && characters
                .get(index + 1 + right_gap)
                .is_some_and(|c| c.is_ascii_digit())
    })
}

/// Every run of ASCII digits, in order.
fn digit_runs(text: &str) -> Vec<&str> {
    text.split(|c: char| !c.is_ascii_digit())
        .filter(|run| !run.is_empty())
        .collect()
}

fn digits_at_start(text: &str) -> Option<u32> {
    let digits: String = text.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u32>().ok()
    }
}

fn digits_after_marker(text: &str) -> Option<u32> {
    let rest = text.trim_start();
    let rest = rest.strip_prefix(':').unwrap_or(rest).trim_start();
    let value = digits_at_start(rest)?;
    let after = rest.trim_start_matches(|c: char| c.is_ascii_digit());
    if after.starts_with(':') && after[1..].chars().next().is_some_and(|c| c.is_ascii_digit()) {
        // "18:30" is a time, not an age.
        return None;
    }
    Some(value)
}

fn digits_before(text: &str) -> Option<u32> {
    let digits: String = text
        .trim_end()
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .chars()
        .rev()
        .collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u32>().ok()
    }
}

/// "18 years or older" keeps a unit between the number and the marker. Only year
/// units are stripped, because "18 days or older" is not an age at all and must
/// fall through to the caller's refusal.
fn digits_before_word(text: &str) -> Option<u32> {
    const UNITS: [&str; 6] = ["year", "years", "yrs", "yr", "yo", "old"];
    let mut rest = text.trim_end();
    loop {
        let trimmed = rest.trim_end();
        let word_start = trimmed
            .char_indices()
            .rev()
            .take_while(|(_, character)| character.is_alphabetic())
            .last()
            .map(|(index, _)| index)
            .unwrap_or(trimmed.len());
        let word = &trimmed[word_start..];
        if word.is_empty() || !UNITS.contains(&word) {
            break;
        }
        rest = &trimmed[..word_start];
    }
    digits_before(rest)
}

/// A number whose left edge is a word boundary, so "a18+" is not an age.
fn digits_before_bounded(text: &str) -> Option<u32> {
    let trimmed = text.trim_end();
    let head = trimmed.trim_end_matches(|c: char| c.is_ascii_digit());
    if head.len() == trimmed.len() {
        return None;
    }
    if head.chars().last().is_some_and(|c| c.is_alphanumeric()) {
        return None;
    }
    digits_before(trimmed)
}

/// True when the sentence names an age in words. `broad` adds birth vocabulary,
/// which belongs to an age credential but would misfire on "birth control" in a
/// health predicate.
fn mentions_an_age_in_words(text: &str, broad: bool) -> bool {
    // "at least twenty-one" names an age without a digit anywhere, and "legal
    // drinking age" names one without a number at all.
    const WORDS: [&str; 16] = [
        "thirteen", "fourteen", "fifteen", "sixteen", "seventeen", "eighteen",
        "nineteen", "twenty", "thirty", "forty", "fifty", "sixty", "seventy",
        "eighty", "ninety", "hundred",
    ];
    const CONCEPTS: [&str; 11] = [
        "age", "aged", "ages", "old", "older", "oldest", "majority", "minor",
        "adult", "adulthood", "teenage",
    ];
    const BIRTH: [&str; 4] = ["born", "dob", "birth", "birthday"];
    text.split(|character: char| !character.is_alphabetic())
        .any(|word| WORDS.contains(&word) || CONCEPTS.contains(&word) || (broad && BIRTH.contains(&word)))
}

/// True when a predicate talks about an age in a way this wallet cannot read:
/// an upper bound, an age spelled in words, or a number that reads as an age with
/// no floor grammar. Used to fail closed instead of treating the sentence as "no
/// requirement".
fn predicate_states_an_age(predicate: &str) -> bool {
    if parse_age_requirement(predicate).is_some() {
        return true;
    }
    let text = predicate.to_lowercase();
    let numeric = digit_runs(&text).into_iter().any(|run| {
        let value = run.parse::<u32>().unwrap_or(0);
        run.len() >= 2 && value >= 13
    });
    numeric || mentions_an_age_in_words(&text, true)
}

/// The age rule, for any credential, without mistaking "tested within 90 days"
/// for an age sentence. A bare number is only suspicious on an age credential,
/// and a floor only counts when it looks like an age rather than a count.
fn proposition_asks_an_age(credential_type: &str, predicate: &str) -> bool {
    if credential_type == "AgeAttestation" {
        return predicate_states_an_age(predicate);
    }
    if mentions_an_age_in_words(&predicate.to_lowercase(), false) {
        return true;
    }
    match parse_age_requirement(predicate) {
        Some(AgeRequirement::Ceiling) => true,
        Some(AgeRequirement::Floor(value)) => (13..=120).contains(&value),
        None => false,
    }
}

/// Disclosure can never answer an age question, whatever the sentence says.
pub(crate) fn age_cannot_be_disclosed(credential_type: &str, predicate: &str) -> bool {
    proposition_asks_an_age(credential_type, predicate)
}

fn presentation_transcript(presentation: &Presentation) -> String {
    let proof_digests: Vec<String> = presentation
        .proofs
        .iter()
        .map(|proof| digest_str(&canonical_json(proof)))
        .collect();
    canonical_json(&json!({
        "id": presentation.id,
        "requestId": presentation.request_id,
        "holderPairwiseDid": presentation.holder_pairwise_did,
        "verifierDid": presentation.verifier_did,
        "nonce": presentation.nonce,
        "mode": presentation.mode,
        "created": presentation.created,
        "proofDigests": proof_digests,
    }))
}

impl Default for Engine {
    fn default() -> Self {
        Self::new()
    }
}

impl Engine {
    pub fn new() -> Self {
        let root = generate_keypair();
        let duress = derive_duress_root(&root.private_key);
        let root_did = to_did_key(&root.public_key);

        let mut issuers = BTreeMap::new();
        issuers.insert(
            "age".into(),
            make_issuer("age", "Age Assurance Service", "age", "age.example.org"),
        );
        issuers.insert(
            "clinic".into(),
            make_issuer(
                "clinic",
                "Community Health Collective",
                "clinic",
                "clinic.example.org",
            ),
        );
        issuers.insert(
            "community".into(),
            make_issuer(
                "community",
                "Queer Community DAO",
                "community",
                "community.example.org",
            ),
        );
        issuers.insert(
            "self".into(),
            IssuerProfile {
                id: "self".into(),
                did: root_did.clone(),
                name: "Self".into(),
                kind: "self".into(),
                private_key: root.private_key.clone(),
                public_key: root.public_key.clone(),
            },
        );

        let mut status_lists = BTreeMap::new();
        for (key, issuer_id) in [("age", "age"), ("clinic", "clinic"), ("community", "community")] {
            let (issuer_did, issuer_key) = issuers
                .get(issuer_id)
                .map(|issuer| (issuer.did.clone(), issuer.private_key.clone()))
                .unwrap_or_default();
            status_lists.insert(
                key.to_string(),
                create_status_list(&issuer_did, &issuer_key, 1024),
            );
        }

        let week = current_week_index();
        let community_did = issuers
            .get("community")
            .map(|issuer| issuer.did.clone())
            .unwrap_or_default();
        let community_key = issuers
            .get("community")
            .map(|issuer| issuer.private_key.clone())
            .unwrap_or_default();

        let mut recovery_secret = [0u8; 32];
        OsRng.fill_bytes(&mut recovery_secret);
        let guardians = split_secret(&recovery_secret, 3, 5).unwrap_or_default();
        let recovery_wrapped_key =
            wrap_secret(&recovery_secret, &root.private_key).unwrap_or_default();
        let recovery_seed_sealed = encrypt_vault(
            &hex::encode(recovery_secret),
            &root.private_key,
            "recovery-seed",
        )
        .unwrap_or_default();
        let recovery = RecoveryConfig {
            threshold: 3,
            total: 5,
            secret_digest: sha256_hex(&recovery_secret),
            created: now_iso(),
            last_check_in: now_iso(),
            interval_hours: 168,
            trigger_delta: random_hex(16),
        };
        recovery_secret.zeroize();

        let safety_contacts = make_safety_contacts(&root.private_key);
        let safety_dids: Vec<String> = safety_contacts
            .iter()
            .map(|contact| contact.pairwise_did.clone())
            .collect();
        let contexts = vec![
            IdentityContext {
                id: "gender-affirming-care".into(),
                name: "Gender-affirming care".into(),
                description:
                    "Prove care eligibility without revealing diagnosis or birth sex.".into(),
                allowed_credentials: vec![
                    "AgeAttestation".into(),
                    "PrEPStatus".into(),
                    "TransStatusVerified".into(),
                ],
                max_fields: 3,
                default_mode: "zkp".into(),
                threat_labels: vec!["medical discrimination".into(), "diagnosis leakage".into()],
            },
            IdentityContext {
                id: "queer-community-gate".into(),
                name: "Queer community gate".into(),
                description:
                    "Prove community standing without handing over an attendee list.".into(),
                allowed_credentials: vec![
                    "CommunityStanding".into(),
                    "AgeAttestation".into(),
                    "GenderIdentitySelfAssert".into(),
                ],
                max_fields: 2,
                default_mode: "pseudonymous".into(),
                threat_labels: vec!["attendee list harvesting".into(), "outing".into()],
            },
            IdentityContext {
                id: "dating-safety".into(),
                name: "Dating safety layer".into(),
                description:
                    "Prove STI testing and age band without exposing legal identity or exact location."
                        .into(),
                allowed_credentials: vec![
                    "AgeAttestation".into(),
                    "PrEPStatus".into(),
                    "GenderIdentitySelfAssert".into(),
                ],
                max_fields: 2,
                default_mode: "pseudonymous".into(),
                threat_labels: vec![
                    "location triangulation".into(),
                    "screenshot forwarding".into(),
                ],
            },
            IdentityContext {
                id: "trusted-partner".into(),
                name: "Trusted partner".into(),
                description:
                    "Selective self-assertion inside an intimate relationship, revocable at any time."
                        .into(),
                allowed_credentials: vec![
                    "GenderIdentitySelfAssert".into(),
                    "CommunityStanding".into(),
                ],
                max_fields: 1,
                default_mode: "sdjwt".into(),
                threat_labels: vec!["intimate partner coercion".into()],
            },
            IdentityContext {
                id: "emergency".into(),
                name: "Emergency / chosen family".into(),
                description:
                    "Dead-man switch reveals only what you choose, never to blood family by default."
                        .into(),
                allowed_credentials: Vec::new(),
                max_fields: 0,
                default_mode: "zkp".into(),
                threat_labels: vec!["forced outing by biological family".into()],
            },
        ];
        let endorsements = vec![
            TrustEndorsement {
                issuer_did: root_did.clone(),
                issuer_name: "Self".into(),
                credential_type: "GenderIdentitySelfAssert".into(),
                weight: 1,
                created: now_iso(),
            },
            TrustEndorsement {
                issuer_did: community_did.clone(),
                issuer_name: "Queer Community DAO".into(),
                credential_type: "GenderIdentitySelfAssert".into(),
                weight: 2,
                created: now_iso(),
            },
        ];
        let will = DigitalWill {
            id: format!("will:{}", random_hex(6)),
            enabled: false,
            beneficiary_dids: safety_dids,
            credential_ids: Vec::new(),
            message: "Release only what I have explicitly selected.".into(),
            exclude_blood_family: true,
            created: now_iso(),
        };

        let initial_token = issue_rate_token(&root_did, &community_did, &community_key, week);
        let mut engine = Engine {
            root,
            duress,
            stashed: None,
            state: EngineState {
                schema_version: SCHEMA_VERSION,
                root_did: root_did.clone(),
                root_public_key: String::new(),
                key_version: 1,
                did_hash: String::new(),
                mode: "normal".into(),
                credentials: Vec::new(),
                status_lists,
                issuers,
                sd_jwt_bundles: BTreeMap::new(),
                pairwise: BTreeMap::new(),
                retired_pairwise: Vec::new(),
                last_rotated_at: String::new(),
                requests: Vec::new(),
                presentations: Vec::new(),
                consent_chain: Vec::new(),
                consent_key: random_hex(32),
                ledger_head_hash: genesis_hash(),
                ledger_head_count: 0,
                blind_zones: vec![
                    BlindZone {
                        id: "home".into(),
                        name: "Home".into(),
                        lat: 31.2304,
                        lon: 121.4737,
                        radius_meters: 800.0,
                    },
                    BlindZone {
                        id: "clinic".into(),
                        name: "Regular clinic".into(),
                        lat: 31.239,
                        lon: 121.49,
                        radius_meters: 400.0,
                    },
                ],
                recovery_wrapped_key,
                recovery_seed_sealed,
                recovery,
                guardians,
                rate_token: initial_token.clone(),
                valid_token_ids: vec![initial_token.id],
                spent_token_digests: Vec::new(),
                rate_ledger: RateLimitLedger {
                    week_index: week,
                    spent: 0,
                    limit: 3,
                },
                contexts,
                safety_contacts,
                endorsements,
                will,
                events: Vec::new(),
            },
        };
        engine.state.root_public_key = engine.root.public_key.clone();
        engine.state.did_hash =
            did_document_hash(&root_did, &engine.root.public_key, 1);
        engine.log(
            "Vault initialized. Root identity generated locally.",
            "success",
        );
        engine.seed_credentials();
        engine.log(
            "Recovery secret split into 5 guardian shards (threshold 3).",
            "info",
        );
        engine
    }

    fn log(&mut self, message: &str, level: &str) {
        self.state.events.insert(
            0,
            EngineEvent {
                id: random_hex(6),
                time: now_iso(),
                event_type: level.to_string(),
                message: message.to_string(),
            },
        );
        self.state.events.truncate(80);
    }

    fn issuer_by_did(&self, did: &str) -> Option<&IssuerProfile> {
        self.state.issuers.values().find(|issuer| issuer.did == did)
    }

    /// A credential may only be presented while it is neither revoked nor
    /// expired. Building a proof first and failing the self-check afterwards
    /// would still write a receipt into the consent ledger.
    fn credential_is_usable(&self, credential: &VerifiableCredential) -> bool {
        if let Some(status) = credential.status.as_ref() {
            match self.state.status_lists.get(&status.list_id) {
                Some(list) => {
                    if !check_status(list, status.index).0 {
                        return false;
                    }
                }
                None => return false,
            }
        }
        match credential.expiration_date.as_ref() {
            Some(expiration) => expiration
                .parse::<i64>()
                .map(|expires| chrono::Utc::now().timestamp_millis() <= expires)
                .unwrap_or(false),
            None => true,
        }
    }

    fn register_credential(&mut self, credential: VerifiableCredential) {
        if let Some(issuer) = self.issuer_by_did(&credential.issuer).cloned() {
            self.state
                .sd_jwt_bundles
                .insert(credential.id.clone(), issue_sd_jwt(&credential, &issuer.private_key));
        }
        self.state.credentials.push(credential);
    }

    fn make_credential(
        &self,
        issuer_id: &str,
        cred_type: &str,
        claims: BTreeMap<String, Value>,
        status: Option<(&str, usize)>,
        age: Option<u32>,
        expires_in_days: u64,
    ) -> Result<VerifiableCredential, String> {
        let issuer = self
            .state
            .issuers
            .get(issuer_id)
            .ok_or("unknown issuer")?;
        let id = format!("urn:uuid:{}", random_hex(8));
        let created = now_iso();
        let expiration = if expires_in_days > 0 {
            Some(format!(
                "{}",
                chrono::Utc::now().timestamp_millis() + expires_in_days as i64 * 86_400_000
            ))
        } else {
            None
        };
        let status_ref = status.map(|(list_id, index)| StatusRef {
            list_id: list_id.to_string(),
            index,
        });
        let mut proof = CredentialProof {
            proof_type: "Ed25519Signature2020".into(),
            created: created.clone(),
            verification_method: format!("{}#key-1", issuer.did),
            signature: String::new(),
        };
        let signing_payload = json!({
            "id": id,
            "type": cred_type,
            "issuer": issuer.did,
            "subject": self.state.root_did,
            "claims": claims,
            "issuanceDate": created,
            "expirationDate": expiration,
            "status": status_ref,
        });
        proof.signature = sign(&canonical_json(&signing_payload), &issuer.private_key);

        let mut zkp_binding = None;
        let mut private_material = None;
        if let Some(age_value) = age {
            let (binding, blinding) = create_age_binding(
                age_value,
                18,
                120,
                &issuer.private_key,
                &random_hex(8),
            )?;
            zkp_binding = Some(binding);
            private_material = Some(PrivateMaterial {
                age: Some(age_value),
                blinding: Some(blinding),
            });
        }

        Ok(VerifiableCredential {
            id,
            cred_type: cred_type.to_string(),
            issuer: issuer.did.clone(),
            subject: self.state.root_did.clone(),
            issuance_date: created,
            expiration_date: expiration,
            claims,
            status: status_ref,
            proof,
            zkp_binding,
            private_material,
        })
    }

    fn seed_credentials(&mut self) {
        let definitions = [
            (
                "age",
                "AgeAttestation",
                json!({"ageBracket":"25-34","verified":true}),
                Some(("age", 0usize)),
                Some(27u32),
                365u64,
            ),
            (
                "self",
                "GenderIdentitySelfAssert",
                json!({"pronouns":"they/them","selfAsserted":true}),
                None,
                None,
                730,
            ),
            (
                "clinic",
                "PrEPStatus",
                json!({"prepCurrent":true,"lastTestedDaysAgo":2}),
                Some(("clinic", 1)),
                None,
                90,
            ),
            (
                "clinic",
                "TransStatusVerified",
                json!({"carePathway":"hormone-therapy","verified":true}),
                Some(("clinic", 2)),
                None,
                180,
            ),
            (
                "community",
                "CommunityStanding",
                json!({"activeMonths":9,"safetyContact":true}),
                Some(("community", 3)),
                None,
                120,
            ),
        ];
        for (issuer_id, cred_type, claims, status, age, days) in definitions {
            let claims: BTreeMap<String, Value> =
                serde_json::from_value(claims).unwrap_or_default();
            if let Ok(credential) =
                self.make_credential(issuer_id, cred_type, claims, status, age, days)
            {
                self.register_credential(credential);
            }
        }
        self.log(
            "Five starter credentials issued into the local vault.",
            "success",
        );
    }

    fn credential_summary(&self, credential: &VerifiableCredential) -> CredentialSummary {
        let revoked = credential
            .status
            .as_ref()
            .and_then(|status| {
                self.state
                    .status_lists
                    .get(&status.list_id)
                    .map(|list| !check_status(list, status.index).0)
            })
            .unwrap_or(false);
        CredentialSummary {
            id: credential.id.clone(),
            cred_type: credential.cred_type.clone(),
            issuer: credential.issuer.clone(),
            subject: credential.subject.clone(),
            issuance_date: credential.issuance_date.clone(),
            expiration_date: credential.expiration_date.clone(),
            claims: credential.claims.clone(),
            status: credential.status.clone(),
            revoked,
        }
    }

    pub fn snapshot(&self) -> EngineSnapshot {
        let mut status_versions = BTreeMap::new();
        for (key, list) in &self.state.status_lists {
            status_versions.insert(key.clone(), list.version);
        }
        EngineSnapshot {
            schema_version: self.state.schema_version,
            root_did: self.state.root_did.clone(),
            root_public_key: self.state.root_public_key.clone(),
            key_version: self.state.key_version,
            did_hash: self.state.did_hash.clone(),
            mode: self.state.mode.clone(),
            credentials: self
                .state
                .credentials
                .iter()
                .map(|credential| self.credential_summary(credential))
                .collect(),
            pairwise_count: self.state.pairwise.len(),
            consensus_version: self
                .state
                .consent_chain
                .last()
                .map(|receipt| receipt.status_version)
                .unwrap_or(0),
            status_versions,
            consent_count: self.state.consent_chain.len(),
            consent_chain_valid: self.consent_chain_valid(),
            guardian_count: self.state.guardians.len(),
            rate_spent: self.state.rate_ledger.spent,
            rate_limit: self.state.rate_ledger.limit,
            event_count: self.state.events.len(),
            context_count: self.state.contexts.len(),
            safety_contact_count: self.state.safety_contacts.len(),
            endorsement_count: self.state.endorsements.len(),
            will_enabled: self.state.will.enabled,
            will_credential_count: self.state.will.credential_ids.len(),
            events: self.state.events.clone(),
        }
    }

    pub fn issue_credential(
        &mut self,
        cred_type: &str,
        issuer_id: &str,
        claims_json: &str,
        age: Option<u32>,
    ) -> Result<String, String> {
        let claims: BTreeMap<String, Value> =
            serde_json::from_str(claims_json).map_err(|error| format!("claims are not valid JSON: {}", error))?;
        if claims.is_empty() {
            return Err("claims must be a non-empty JSON object".to_string());
        }
        // Each claim is stored three times (the credential, its disclosure bundle,
        // and the hex backup), so an unbounded claim makes a vault the console
        // cannot paste back into its own restore form.
        let size = canonical_json(&claims).len();
        if size > 4096 {
            return Err(format!(
                "claims are {} bytes of JSON; the limit is 4096",
                size
            ));
        }
        let status = if issuer_id == "self" {
            None
        } else {
            let list_key = match issuer_id {
                "age" => "age",
                "community" => "community",
                _ => "clinic",
            };
            let index = next_status_index(&self.state, list_key)?;
            Some((list_key, index))
        };
        let credential = self.make_credential(issuer_id, cred_type, claims, status, age, 180)?;
        self.register_credential(credential.clone());
        self.log(
            &format!("Issued {} from {}.", cred_type, issuer_id),
            "success",
        );
        Ok(credential.id)
    }

    pub fn revoke_credential(&mut self, id: &str) -> Result<(), String> {
        let credential = self
            .state
            .credentials
            .iter()
            .find(|credential| credential.id == id)
            .cloned()
            .ok_or("credential not found")?;
        let status = credential
            .status
            .ok_or("credential has no status entry and cannot be revoked")?;
        let list = self
            .state
            .status_lists
            .get(&status.list_id)
            .cloned()
            .ok_or("status list not found")?;
        let issuer = self
            .issuer_by_did(&list.issuer)
            .cloned()
            .ok_or("status list issuer is not in the trust registry")?;
        let updated = set_status(&list, status.index, 1, &issuer.private_key)?;
        self.state.status_lists.insert(status.list_id, updated);
        self.log(
            &format!(
                "Credential {} revoked. Issuer was not contacted.",
                truncate_chars(id, 18)
            ),
            "warning",
        );
        Ok(())
    }

    pub fn rotate_key(&mut self) -> Result<(), String> {
        if self.stashed.is_some() {
            // `root` is the decoy key here, so deriving a new duress key from it
            // would replace the real session's decoy identity with a stranger's.
            return Err("key rotation is unavailable while the decoy vault is active".to_string());
        }
        let old_version = self.state.key_version;
        let old_root_private = self.root.private_key.clone();
        let secret_hex = decrypt_vault(&self.state.recovery_seed_sealed, &old_root_private)
            .map_err(|_| "recovery seed is sealed to a different key; rotation aborted")?;
        let secret = hex::decode(&secret_hex)
            .map_err(|_| "recovery seed is malformed; rotation aborted")?;
        if let Some(old_self) = self.state.issuers.get("self").cloned() {
            self.state
                .issuers
                .insert(format!("self-v{}", old_version), old_self);
        }
        self.root = generate_keypair();
        self.duress = derive_duress_root(&self.root.private_key);
        self.state.key_version = old_version.saturating_add(1);
        self.state.root_public_key = self.root.public_key.clone();
        self.state.root_did = to_did_key(&self.root.public_key);
        self.state.did_hash = did_document_hash(
            &self.state.root_did,
            &self.root.public_key,
            self.state.key_version,
        );
        self.state.issuers.insert(
            "self".into(),
            IssuerProfile {
                id: "self".into(),
                did: self.state.root_did.clone(),
                name: "Self".into(),
                kind: "self".into(),
                private_key: self.root.private_key.clone(),
                public_key: self.root.public_key.clone(),
            },
        );

        self.state.recovery_wrapped_key =
            wrap_secret(&secret, &self.root.private_key)?;
        self.state.recovery_seed_sealed =
            encrypt_vault(&secret_hex, &self.root.private_key, "recovery-seed")?;

        self.state
            .retired_pairwise
            .extend(self.state.pairwise.values().map(|identity| identity.did.clone()));
        // validate() rejects a list longer than this, and a vault that fails
        // validate() cannot be opened again, so trim the oldest here instead of
        // letting rotations accumulate into an unopenable file.
        if self.state.retired_pairwise.len() > RETIRED_PAIRWISE_LIMIT {
            let excess = self.state.retired_pairwise.len() - RETIRED_PAIRWISE_LIMIT;
            self.state.retired_pairwise.drain(0..excess);
        }
        self.state.last_rotated_at = now_iso();
        self.state.pairwise.clear();
        let contacts = make_safety_contacts(&self.root.private_key);
        self.state.will.beneficiary_dids = contacts
            .iter()
            .map(|contact| contact.pairwise_did.clone())
            .collect();
        self.state.safety_contacts = contacts;
        self.log(
            "Root key rotated. Pairwise DIDs and safety contacts rebuilt.",
            "warning",
        );
        Ok(())
    }

    pub fn derive_pairwise(&mut self, verifier_hint: &str) -> DerivedIdentity {
        if let Some(existing) = self.state.pairwise.get(verifier_hint) {
            return existing.clone();
        }
        let counter = self.state.pairwise.len();
        let derived = derive_pairwise(&self.root.private_key, verifier_hint, counter);
        self.state
            .pairwise
            .insert(verifier_hint.to_string(), derived.clone());
        self.log(
            &format!("Derived pairwise DID for {}.", verifier_hint),
            "info",
        );
        derived
    }

    pub fn create_request(
        &mut self,
        scenario: &str,
        verifier_name: &str,
        verifier_did: &str,
        propositions: Vec<(String, String, String)>,
    ) -> PresentationRequest {
        let request = PresentationRequest {
            id: format!("req:{}", random_hex(8)),
            verifier_did: verifier_did.to_string(),
            verifier_name: verifier_name.to_string(),
            scenario: scenario.to_string(),
            propositions: propositions
                .into_iter()
                .enumerate()
                .map(|(index, (credential_type, predicate, mode))| Proposition {
                    id: format!("prop-{}", index + 1),
                    credential_type,
                    predicate,
                    required: true,
                    mode,
                    scenario: scenario.to_string(),
                })
                .collect(),
            nonce: random_hex(12),
            requested_at: now_iso(),
        };
        self.state.requests.push(request.clone());
        self.log(
            &format!("{} sent a {} verification request.", verifier_name, scenario),
            "info",
        );
        request
    }

    fn allowed_for(&self, scenario: &str) -> Vec<String> {
        if let Some(context) = self
            .state
            .contexts
            .iter()
            .find(|context| context.id == scenario)
        {
            return context.allowed_credentials.clone();
        }
        scenario_allowed(scenario)
    }

    fn field_limit(&self, scenario: &str) -> usize {
        self.state
            .contexts
            .iter()
            .find(|context| context.id == scenario)
            .map(|context| context.max_fields)
            .unwrap_or(3)
    }

    pub fn evaluate_request(&self, request_id: &str) -> Result<Vec<MinimalityFinding>, String> {
        let request = self
            .state
            .requests
            .iter()
            .find(|request| request.id == request_id)
            .ok_or("request not found")?;
        let allowed = self.allowed_for(&request.scenario);
        let allowed_refs: Vec<&str> = allowed.iter().map(|value| value.as_str()).collect();
        let mut findings = evaluate_request(
            request,
            &allowed_refs,
            self.field_limit(&request.scenario),
        );
        for proposition in &request.propositions {
            // A sentence about age fails closed on any credential. "Tested within
            // 90 days" is not one, because a bare number only counts on an age
            // credential.
            if !proposition_asks_an_age(&proposition.credential_type, &proposition.predicate) {
                continue;
            }
            match parse_age_requirement(&proposition.predicate) {
                Some(AgeRequirement::Floor(_)) if proposition.mode != "zkp" => {
                    findings.push(MinimalityFinding {
                        proposition_id: proposition.id.clone(),
                        level: "blocked".to_string(),
                        message: format!(
                            "numeric age predicate in mode {} would disclose the raw claim; use zkp",
                            proposition.mode
                        ),
                    });
                }
                Some(AgeRequirement::Ceiling) => {
                    findings.push(MinimalityFinding {
                        proposition_id: proposition.id.clone(),
                        level: "blocked".to_string(),
                        message: format!(
                            "the predicate \"{}\" is a range, a decimal, or a cap on age; this \
                             wallet can only prove a minimum, so ask for age >= 18",
                            proposition.predicate
                        ),
                    });
                }
                None if proposition_asks_an_age(
                    &proposition.credential_type,
                    &proposition.predicate,
                ) =>
                {
                    // Fail closed: an age request that cannot be read must not
                    // become "no requirement" and pass on a weaker proof.
                    findings.push(MinimalityFinding {
                        proposition_id: proposition.id.clone(),
                        level: "blocked".to_string(),
                        message: format!(
                            "the predicate \"{}\" states an age this wallet cannot read; \
                             write it as age >= 18",
                            proposition.predicate
                        ),
                    });
                }
                _ => {}
            }
        }
        Ok(findings)
    }

    /// Whether the credential's signed material still holds up for the mode the
    /// proposition asks for. Cheap enough to run during selection.
    fn credential_can_prove(
        &self,
        credential: &VerifiableCredential,
        proposition: &Proposition,
    ) -> bool {
        match proposition.mode.as_str() {
            "zkp" => {
                let (Some(binding), Some(issuer)) = (
                    credential.zkp_binding.as_ref(),
                    self.issuer_by_did(&credential.issuer),
                ) else {
                    return false;
                };
                let attestation = canonical_json(&json!({
                    "commitment": binding.commitment,
                    "threshold": binding.threshold,
                    "upperBound": binding.upper_bound,
                    "nonce": binding.nonce,
                }));
                verify(&binding.issuer_signature, &attestation, &issuer.public_key)
            }
            "sdjwt" => {
                let (Some(bundle), Some(issuer)) = (
                    self.state.sd_jwt_bundles.get(&credential.id),
                    self.issuer_by_did(&credential.issuer),
                ) else {
                    return false;
                };
                let keys =
                    selected_disclosure_keys(&credential.cred_type, &proposition.predicate);
                verify_sd_jwt_selected(bundle, &issuer.public_key, &keys).0
            }
            _ => true,
        }
    }

    pub fn present(&mut self, request_id: &str) -> Result<Presentation, String> {
        let request = self
            .state
            .requests
            .iter()
            .find(|request| request.id == request_id)
            .cloned()
            .ok_or("request not found")?;
        let findings = self.evaluate_request(&request.id)?;
        if findings.iter().any(|finding| finding.level == "blocked") {
            let reasons: Vec<String> = findings
                .into_iter()
                .filter(|finding| finding.level == "blocked")
                .map(|finding| finding.message)
                .collect();
            return Err(format!(
                "Minimality Guard blocked this request: {}",
                reasons.join(" ")
            ));
        }

        let pairwise = match self.state.pairwise.get(&request.verifier_did) {
            Some(existing) => existing.clone(),
            // Computed here, recorded only after every proof verifies, so a
            // refused request leaves no key and no log line for a presentation
            // that never existed.
            None => derive_pairwise(
                &self.root.private_key,
                &request.verifier_did,
                self.state.pairwise.len(),
            ),
        };
        if pairwise.private_key.len() != 64 || pairwise.public_key.len() != 64 {
            return Err("could not derive a pairwise key for this verifier".to_string());
        }
        let mut proofs = Vec::new();

        for proposition in &request.propositions {
            let credential = self
                .state
                .credentials
                .iter()
                .rev()
                .find(|credential| {
                    credential.cred_type == proposition.credential_type
                        && self.credential_is_usable(credential)
                        // A credential whose signed material no longer holds is
                        // skipped rather than allowed to block an older healthy one
                        // of the same type.
                        && self.credential_can_prove(credential, proposition)
                })
                .cloned()
                .ok_or_else(|| {
                    format!(
                        "vault has no usable {} credential to satisfy this request",
                        proposition.credential_type
                    )
                })?;

            let issuer = self
                .issuer_by_did(&credential.issuer)
                .cloned()
                .ok_or("credential issuer is not in the trust registry")?;
            let status_valid = match credential.status.as_ref() {
                Some(status) => self
                    .state
                    .status_lists
                    .get(&status.list_id)
                    .map(|list| check_status(list, status.index).0)
                    .unwrap_or(false),
                None => true,
            };
            let status_reference = credential.status.as_ref().map(|status| {
                let (_, bit) = self
                    .state
                    .status_lists
                    .get(&status.list_id)
                    .map(|list| check_status(list, status.index))
                    .unwrap_or((false, 1));
                StatusReference {
                    list_id: status.list_id.clone(),
                    index: status.index,
                    bit,
                    version: self
                        .state
                        .status_lists
                        .get(&status.list_id)
                        .map(|list| list.version)
                        .unwrap_or(0),
                }
            });

            let mut proof = PresentedProof {
                proposition_id: proposition.id.clone(),
                credential_id: credential.id.clone(),
                credential_type: credential.cred_type.clone(),
                mode: proposition.mode.clone(),
                predicate: proposition.predicate.clone(),
                disclosed_claims: None,
                range_proof: None,
                pseudonymous_proof: None,
                status_reference,
                verified: false,
            };

            match proposition.mode.as_str() {
                "zkp" => {
                    let binding = credential
                        .zkp_binding
                        .as_ref()
                        .ok_or("credential has no zero-knowledge binding")?;
                    // Refuse before anything is recorded. A proof cannot show more
                    // than the issuer attested, so presenting would put a failed
                    // disclosure in the consent ledger and call it a success.
                    if credential.cred_type == "AgeAttestation"
                        && matches!(
                            parse_age_requirement(&proposition.predicate),
                            Some(AgeRequirement::Floor(required)) if required > binding.threshold
                        )
                    {
                        return Err(format!(
                            "this credential attests age ≥ {}, and the request asks for more \
                             than that, so no proof can satisfy it. Nothing was sent.",
                            binding.threshold
                        ));
                    }
                    let private = credential
                        .private_material
                        .as_ref()
                        .ok_or("credential is missing private material")?;
                    let age = private.age.ok_or("credential has no attested age")?;
                    let blinding = private
                        .blinding
                        .as_ref()
                        .ok_or("credential has no blinding factor")?;
                    let payload =
                        generate_range_proof(binding, age, blinding, &pairwise.did, &request.nonce)?;
                    proof.verified =
                        verify_range_proof(&payload, &issuer.public_key, &pairwise.did) && status_valid;
                    proof.range_proof = Some(RangeProofPayload {
                        verified: Some(proof.verified),
                        ..payload
                    });
                }
                "pseudonymous" => {
                    let unlinkable = create_unlinkable_proof(
                        &credential,
                        &pairwise.private_key,
                        &pairwise.public_key,
                        &request.verifier_did,
                        &request.nonce,
                    );
                    proof.verified = verify_unlinkable_proof(
                        &unlinkable,
                        &credential,
                        &pairwise.public_key,
                        &request.verifier_did,
                        &request.nonce,
                    ) && status_valid;
                    proof.pseudonymous_proof = Some(canonical_json(&unlinkable));
                }
                "sdjwt" => {
                    let bundle = self
                        .state
                        .sd_jwt_bundles
                        .get(&credential.id)
                        .ok_or("credential has no selective-disclosure bundle")?;
                    let keys =
                        selected_disclosure_keys(&credential.cred_type, &proposition.predicate);
                    let (valid, claims, _) =
                        verify_sd_jwt_selected(bundle, &issuer.public_key, &keys);
                    // The issuer signature can be fine while the requested claims
                    // were never disclosed. That answers nothing, so it cannot count
                    // as a verified proof.
                    let answered = keys.iter().all(|key| claims.contains_key(key));
                    proof.verified = valid && status_valid && answered;
                    proof.disclosed_claims = Some(claims);
                }
                other => return Err(format!("unsupported presentation mode: {}", other)),
            }
            proofs.push(proof);
        }

        // A proof that fails its own local check will fail at the verifier too.
        // Refuse here, while nothing has been written, instead of recording a
        // receipt for a disclosure that never happened.
        if let Some(failed) = proofs.iter().find(|proof| !proof.verified) {
            return Err(format!(
                "the proof for {} does not verify locally, so nothing was sent.",
                failed.credential_type
            ));
        }

        // Nothing else was written until every proof verified, so this is the
        // first point where keeping a new pairwise key is safe.
        self.derive_pairwise(&request.verifier_did);

        let mut presentation = Presentation {
            id: format!("pres:{}", random_hex(8)),
            request_id: request.id.clone(),
            holder_pairwise_did: pairwise.did.clone(),
            mode: request
                .propositions
                .first()
                .map(|proposition| proposition.mode.clone())
                .unwrap_or_default(),
            proofs,
            created: now_iso(),
            verifier_did: request.verifier_did.clone(),
            nonce: request.nonce.clone(),
            holder_signature: String::new(),
        };
        presentation.holder_signature = sign(
            &presentation_transcript(&presentation),
            &pairwise.private_key,
        );

        let digests: Vec<String> = presentation
            .proofs
            .iter()
            .filter_map(|proof| {
                self.state
                    .credentials
                    .iter()
                    .find(|credential| credential.id == proof.credential_id)
            })
            .map(|credential| digest_str(&canonical_json(credential)))
            .collect();
        let max_version = self
            .state
            .status_lists
            .values()
            .map(|list| list.version)
            .max()
            .unwrap_or(0);
        let receipt = create_receipt(
            &presentation,
            &self
                .state
                .consent_chain
                .last()
                .map(|receipt| receipt.hash.clone())
                .unwrap_or_else(genesis_hash),
            digests,
            max_version,
            &request.verifier_name,
            &request.scenario,
            self.state.consent_chain.len() + 1,
            &self.state.consent_key,
        );
        self.state.ledger_head_hash = receipt.hash.clone();
        self.state.ledger_head_count = self.state.consent_chain.len() + 1;
        self.state.consent_chain.push(receipt);
        self.state.presentations.push(presentation.clone());
        self.log(
            &format!(
                "Presentation sent to {} using {}…",
                request.verifier_name,
                truncate_chars(&pairwise.did, 28)
            ),
            "success",
        );
        Ok(presentation)
    }

    pub fn verify_presentation(
        &mut self,
        presentation_id: &str,
    ) -> Result<(bool, Vec<String>), String> {
        let presentation = self
            .state
            .presentations
            .iter()
            .find(|presentation| presentation.id == presentation_id)
            .cloned()
            .ok_or("presentation not found")?;
        let mut checks = Vec::new();
        let mut valid = true;

        let request = match self
            .state
            .requests
            .iter()
            .find(|request| request.id == presentation.request_id)
        {
            Some(request) => request.clone(),
            None => {
                checks.push("Presentation request not found — FAIL".to_string());
                return Ok((false, checks));
            }
        };
        if request.verifier_did != presentation.verifier_did {
            checks.push("Request/verifier binding mismatch — FAIL".to_string());
            valid = false;
        }
        if request.nonce != presentation.nonce {
            checks.push("Request nonce mismatch — FAIL".to_string());
            valid = false;
        }

        if request.propositions.is_empty() {
            checks.push("Request has no propositions — FAIL".to_string());
            valid = false;
        }
        let holder_public = public_key_from_did(&presentation.holder_pairwise_did);
        let mut holder_signature_ok = false;
        let mut retired_but_valid = false;
        // The pairwise DID must be one this vault derived for this verifier, or a
        // key retired by a rotation for a presentation made before that rotation.
        // Otherwise a presentation can advertise any key it likes and the
        // "pairwise key signed this presentation" line means nothing.
        let expected = self
            .state
            .pairwise
            .get(&request.verifier_did)
            .map(|identity| identity.did.clone());
        if expected.as_deref() != Some(presentation.holder_pairwise_did.as_str()) {
            let retired = self
                .state
                .retired_pairwise
                .iter()
                .any(|did| did == &presentation.holder_pairwise_did);
            if !retired {
                checks.push(
                    "Holder pairwise DID was not derived for this verifier — FAIL".to_string(),
                );
                valid = false;
            } else if presentation.created > self.state.last_rotated_at {
                // A retired key that keeps verifying new presentations would make
                // rotation pointless.
                checks.push(
                    "Holder pairwise key was retired by the last rotation, and this \
                     presentation is newer than the rotation — FAIL"
                        .to_string(),
                );
                valid = false;
            } else {
                retired_but_valid = true;
            }
        }
        if holder_public.is_empty() {
            checks.push("Holder pairwise DID is not a valid multibase key — FAIL".to_string());
            valid = false;
        } else if !verify(
            &presentation.holder_signature,
            &presentation_transcript(&presentation),
            &holder_public,
        ) {
            checks.push("Holder presentation signature invalid — FAIL".to_string());
            valid = false;
        } else {
            holder_signature_ok = true;
        }

        if presentation.proofs.len() != request.propositions.len() {
            checks.push(format!(
                "Proof count {} does not match {} requested propositions — FAIL",
                presentation.proofs.len(),
                request.propositions.len()
            ));
            valid = false;
        }

        for (proposition, proof) in request.propositions.iter().zip(&presentation.proofs) {
            if proof.proposition_id != proposition.id
                || proof.credential_type != proposition.credential_type
                || proof.mode != proposition.mode
            {
                checks.push(format!(
                    "{}: proof does not match the requested proposition — FAIL",
                    proposition.id
                ));
                valid = false;
                continue;
            }

            let credential = match self
                .state
                .credentials
                .iter()
                .find(|credential| credential.id == proof.credential_id)
                .cloned()
            {
                Some(credential) => credential,
                None => {
                    checks.push(format!(
                        "{}: no matching credential — FAIL",
                        proposition.id
                    ));
                    valid = false;
                    continue;
                }
            };
            if credential.cred_type != proposition.credential_type {
                checks.push(format!(
                    "{}: credential type does not match the request — FAIL",
                    proposition.id
                ));
                valid = false;
            }

            let issuer_key = match self.issuer_by_did(&credential.issuer) {
                Some(issuer) => issuer.public_key.clone(),
                None => {
                    checks.push(format!("{}: unknown issuer — FAIL", proposition.id));
                    valid = false;
                    continue;
                }
            };
            if !verify_credential_signature(&credential, &issuer_key) {
                checks.push(format!(
                    "{}: issuer signature invalid — FAIL",
                    proposition.id
                ));
                valid = false;
            }

            match credential.issuance_date.parse::<chrono::DateTime<chrono::Utc>>() {
                Ok(issuance) => {
                    if issuance.timestamp_millis() > chrono::Utc::now().timestamp_millis() + 300_000 {
                        checks.push(format!("{}: issuance date is in the future — FAIL", proposition.id));
                        valid = false;
                    }
                }
                Err(_) => {
                    checks.push(format!("{}: issuance date is malformed — FAIL", proposition.id));
                    valid = false;
                }
            }

            if let Some(expiration) = credential.expiration_date.as_ref() {
                let expired = expiration
                    .parse::<i64>()
                    .map(|expires| chrono::Utc::now().timestamp_millis() > expires)
                    .unwrap_or(true);
                if expired {
                    checks.push(format!("{}: credential expired — FAIL", proposition.id));
                    valid = false;
                }
            }

            match credential.status.as_ref() {
                Some(status) => {
                    let list = match self.state.status_lists.get(&status.list_id) {
                        Some(list) => list,
                        None => {
                            checks.push(format!(
                                "{}: status list missing — FAIL",
                                proposition.id
                            ));
                            valid = false;
                            continue;
                        }
                    };
                    if list.issuer != credential.issuer {
                        checks.push(format!(
                            "{}: status list is not bound to the credential issuer — FAIL",
                            proposition.id
                        ));
                        valid = false;
                    }
                    let signed = self
                        .issuer_by_did(&credential.issuer)
                        .map(|issuer| verify_status_list(list, &issuer.public_key))
                        .unwrap_or(false);
                    if !signed {
                        checks.push(format!(
                            "{}: status list has no valid issuer signature — FAIL",
                            proposition.id
                        ));
                        valid = false;
                    }
                    let (active, bit) = check_status(list, status.index);
                    checks.push(format!(
                        "{}: status list v{} bit={} — {}",
                        proposition.id,
                        list.version,
                        bit,
                        if active { "ACTIVE" } else { "REVOKED" }
                    ));
                    if !active {
                        valid = false;
                    }
                    if let Some(reference) = proof.status_reference.as_ref() {
                        if reference.list_id != status.list_id
                            || reference.index != status.index
                        {
                            checks.push(format!(
                                "{}: status reference was altered — FAIL",
                                proposition.id
                            ));
                            valid = false;
                        } else if reference.bit != bit {
                            // Not tampering: the bit simply moved since the receipt.
                            checks.push(format!(
                                "{}: status bit changed since presentation ({} → {}) — FAIL",
                                proposition.id, reference.bit, bit
                            ));
                            valid = false;
                        }
                        if reference.version > list.version {
                            checks.push(format!(
                                "{}: status reference claims a newer list than this vault holds — FAIL",
                                proposition.id
                            ));
                            valid = false;
                        }
                    }
                }
                None => {
                    if proof.status_reference.is_some() {
                        checks.push(format!(
                            "{}: unexpected status reference — FAIL",
                            proposition.id
                        ));
                        valid = false;
                    }
                }
            }

            match proposition.mode.as_str() {
                "zkp" => {
                    let binding = match credential.zkp_binding.as_ref() {
                        Some(binding) => binding,
                        None => {
                            checks.push(format!(
                                "{}: credential has no zero-knowledge binding — FAIL",
                                proposition.id
                            ));
                            valid = false;
                            continue;
                        }
                    };
                    let payload = match proof.range_proof.as_ref() {
                        Some(payload) => payload,
                        None => {
                            checks.push(format!(
                                "{}: range proof missing — FAIL",
                                proposition.id
                            ));
                            valid = false;
                            continue;
                        }
                    };
                    if payload.commitment != binding.commitment
                        || payload.threshold != binding.threshold
                        || payload.upper_bound != binding.upper_bound
                        || payload.nonce != binding.nonce
                    {
                        checks.push(format!(
                            "{}: range proof does not match the issued binding — FAIL",
                            proposition.id
                        ));
                        valid = false;
                    }
                    if payload.session_nonce != request.nonce {
                        checks.push(format!(
                            "{}: range proof is bound to a different request — FAIL",
                            proposition.id
                        ));
                        valid = false;
                    }
                    let ok = verify_range_proof(payload, &issuer_key, &presentation.holder_pairwise_did);
                    checks.push(format!(
                        "{}: ZKP age ≥ {} — {}",
                        proposition.id,
                        payload.threshold,
                        if ok { "PASS" } else { "FAIL" }
                    ));
                    if !ok {
                        valid = false;
                    }
                    if proposition_asks_an_age(
                        &proposition.credential_type,
                        &proposition.predicate,
                    ) {
                        match parse_age_requirement(&proposition.predicate) {
                            Some(AgeRequirement::Floor(required))
                                if payload.threshold < required =>
                            {
                                checks.push(format!(
                                    "{}: requested age ≥ {} but the proof only shows ≥ {} — FAIL",
                                    proposition.id, required, payload.threshold
                                ));
                                valid = false;
                            }
                            Some(AgeRequirement::Ceiling) => {
                                checks.push(format!(
                                    "{}: the predicate is a range, a decimal, or a cap on age, \
                                     which a range proof cannot show — FAIL",
                                    proposition.id
                                ));
                                valid = false;
                            }
                            None if proposition_asks_an_age(
                                &proposition.credential_type,
                                &proposition.predicate,
                            ) =>
                            {
                                checks.push(format!(
                                    "{}: the predicate states an age this wallet cannot read, so \
                                     it cannot be checked — FAIL",
                                    proposition.id
                                ));
                                valid = false;
                            }
                            _ => {}
                        }
                    }
                }
                "pseudonymous" => {
                    if proposition_asks_an_age(
                        &proposition.credential_type,
                        &proposition.predicate,
                    ) {
                        checks.push(format!(
                            "{}: this predicate asks for an age, which pseudonymous mode cannot \
                             prove — FAIL",
                            proposition.id
                        ));
                        valid = false;
                    }
                    let parsed = proof
                        .pseudonymous_proof
                        .as_ref()
                        .and_then(|value| serde_json::from_str::<UnlinkableProof>(value).ok());
                    let unlinkable = match parsed {
                        Some(unlinkable) => unlinkable,
                        None => {
                            checks.push(format!(
                                "{}: pseudonymous proof missing or malformed — FAIL",
                                proposition.id
                            ));
                            valid = false;
                            continue;
                        }
                    };
                    let ok = verify_unlinkable_proof(
                        &unlinkable,
                        &credential,
                        &holder_public,
                        &request.verifier_did,
                        &request.nonce,
                    );
                    checks.push(format!(
                        "{}: pseudonymous holder proof — {}",
                        proposition.id,
                        if ok { "PASS" } else { "FAIL" }
                    ));
                    if !ok {
                        valid = false;
                    }
                }
                "sdjwt" => {
                    // Also covers a presentation imported from an older build, where
                    // the guard did not run at presentation time.
                    if age_cannot_be_disclosed(
                        &proposition.credential_type,
                        &proposition.predicate,
                    ) {
                        checks.push(format!(
                            "{}: an age requirement cannot be proven by disclosure — FAIL",
                            proposition.id
                        ));
                        valid = false;
                    }
                    let bundle = match self.state.sd_jwt_bundles.get(&credential.id) {
                        Some(bundle) => bundle,
                        None => {
                            checks.push(format!(
                                "{}: selective-disclosure bundle missing — FAIL",
                                proposition.id
                            ));
                            valid = false;
                            continue;
                        }
                    };
                    let keys =
                        selected_disclosure_keys(&credential.cred_type, &proposition.predicate);
                    let (ok, claims, reasons) =
                        verify_sd_jwt_selected(bundle, &issuer_key, &keys);
                    checks.push(format!(
                        "{}: SD-JWT disclosure ({}) — {}",
                        proposition.id,
                        keys.join(", "),
                        if ok { "PASS" } else { "FAIL" }
                    ));
                    if !ok {
                        valid = false;
                        for reason in reasons {
                            checks.push(format!("{}: {}", proposition.id, reason));
                        }
                    }
                    if keys.is_empty() {
                        checks.push(format!(
                            "{}: SD-JWT presentation discloses no claims — FAIL",
                            proposition.id
                        ));
                        valid = false;
                    } else if !keys.iter().all(|key| claims.contains_key(key)) {
                        checks.push(format!(
                            "{}: requested claims were not disclosed — FAIL",
                            proposition.id
                        ));
                        valid = false;
                    }
                    if let Some(disclosed) = proof.disclosed_claims.as_ref() {
                        if disclosed != &claims {
                            checks.push(format!(
                                "{}: disclosed claims were altered after issuance — FAIL",
                                proposition.id
                            ));
                            valid = false;
                        }
                    }
                }
                other => {
                    checks.push(format!(
                        "{}: unsupported presentation mode {} — FAIL",
                        proposition.id, other
                    ));
                    valid = false;
                }
            }
        }

        if retired_but_valid && holder_signature_ok && valid {
            checks.push(format!(
                "Pairwise DID {}… — retired by the last rotation, and this presentation \
                 predates it; its signature is valid — PASS",
                truncate_chars(&presentation.holder_pairwise_did, 30)
            ));
        } else if holder_signature_ok {
            checks.push(format!(
                "Pairwise DID {}… — pairwise key signed this presentation",
                truncate_chars(&presentation.holder_pairwise_did, 30)
            ));
        }
        self.log(
            &format!(
                "Verifier result for {}: {}",
                presentation.id,
                if valid { "PASS" } else { "FAIL" }
            ),
            if valid { "success" } else { "danger" },
        );
        Ok((valid, checks))
    }

    pub fn fog_location(&mut self, lat: f64, lon: f64, verifier_hint: &str) -> FoggedLocation {
        let sample = LocationSample {
            lat,
            lon,
            accuracy: 5.0,
            timestamp: chrono::Utc::now().timestamp_millis(),
        };
        let reference = self
            .state
            .blind_zones
            .first()
            .map(|zone| (zone.lat, zone.lon));
        let result = fog_location(
            &sample,
            &self.root.private_key,
            verifier_hint,
            FOG_EPSILON,
            5,
            &self.state.blind_zones.clone(),
            reference,
        );
        self.log(
            if result.inside_blind_zone {
                "Location request inside a blind zone — emitted coarse region only."
            } else {
                "Location fogged with epsilon 1.2; no formal sensitivity analysis."
            },
            if result.inside_blind_zone {
                "warning"
            } else {
                "info"
            },
        );
        result
    }

    pub fn add_blind_zone(
        &mut self,
        name: &str,
        lat: f64,
        lon: f64,
        radius: f64,
    ) -> Result<(), String> {
        if !lat.is_finite() || !lon.is_finite() || !radius.is_finite() {
            return Err("latitude, longitude, and radius must be finite numbers".to_string());
        }
        if !(-90.0..=90.0).contains(&lat) || !(-180.0..=180.0).contains(&lon) {
            return Err("coordinates are out of range".to_string());
        }
        if radius <= 0.0 || radius > 100_000.0 {
            return Err("radius must be between 0 and 100000 meters".to_string());
        }
        self.state.blind_zones.push(BlindZone {
            id: random_hex(6),
            name: name.to_string(),
            lat,
            lon,
            radius_meters: radius,
        });
        self.log(&format!("Blind zone \"{}\" added.", name), "success");
        Ok(())
    }

    fn decoy_state(&self) -> EngineState {
        let library = make_issuer(
            "library",
            "City Library",
            "library",
            "library.example.org",
        );
        let library_did = library.did.clone();
        let library_key = library.private_key.clone();
        let mut issuers = BTreeMap::new();
        issuers.insert("library".into(), library);
        issuers.insert(
            "self".into(),
            IssuerProfile {
                id: "self".into(),
                did: to_did_key(&self.duress.public_key),
                name: "Self".into(),
                kind: "self".into(),
                private_key: self.duress.private_key.clone(),
                public_key: self.duress.public_key.clone(),
            },
        );

        let mut status_lists = BTreeMap::new();
        status_lists.insert(
            "library".into(),
            create_status_list(&library_did, &library_key, 256),
        );

        let subject = to_did_key(&self.duress.public_key);
        let mut credentials = Vec::new();
        let mut sd_jwt_bundles = BTreeMap::new();
        for (index, (cred_type, claims)) in [
            (
                "LibraryCard",
                json!({"memberSince":"2019","branch":"Central"}),
            ),
            (
                "EventPass",
                json!({"event":"Community reading room","year":2025}),
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let id = format!("urn:uuid:{}", random_hex(8));
            let created = now_iso();
            let status = StatusRef {
                list_id: "library".into(),
                index,
            };
            let payload = json!({
                "id": id,
                "type": cred_type,
                "issuer": library_did,
                "subject": subject,
                "claims": claims,
                "issuanceDate": created,
                "expirationDate": Value::Null,
                "status": status,
            });
            let credential = VerifiableCredential {
                id: id.clone(),
                cred_type: cred_type.to_string(),
                issuer: library_did.clone(),
                subject: subject.clone(),
                issuance_date: created.clone(),
                expiration_date: None,
                claims: serde_json::from_value(claims).unwrap_or_default(),
                status: Some(status),
                proof: CredentialProof {
                    proof_type: "Ed25519Signature2020".into(),
                    created,
                    verification_method: format!("{}#key-1", library_did),
                    signature: sign(&canonical_json(&payload), &library_key),
                },
                zkp_binding: None,
                private_material: None,
            };
            sd_jwt_bundles.insert(id, issue_sd_jwt(&credential, &library_key));
            credentials.push(credential);
        }

        let mut decoy_secret = [0u8; 32];
        OsRng.fill_bytes(&mut decoy_secret);
        let guardians = split_secret(&decoy_secret, 3, 5).unwrap_or_default();
        let recovery_wrapped_key =
            wrap_secret(&decoy_secret, &self.duress.private_key).unwrap_or_default();
        let recovery_seed_sealed = encrypt_vault(
            &hex::encode(decoy_secret),
            &self.duress.private_key,
            "recovery-seed",
        )
        .unwrap_or_default();
        let recovery = RecoveryConfig {
            threshold: 3,
            total: 5,
            secret_digest: sha256_hex(&decoy_secret),
            created: now_iso(),
            last_check_in: now_iso(),
            interval_hours: 168,
            trigger_delta: random_hex(16),
        };
        decoy_secret.zeroize();

        let friend = derive_pairwise(&self.duress.private_key, "safety:friend", 0);
        let week = current_week_index();
        let duress_did = subject.clone();
        let token = issue_rate_token(&duress_did, &duress_did, &self.duress.private_key, week);

        EngineState {
            schema_version: SCHEMA_VERSION,
            root_did: duress_did.clone(),
            root_public_key: self.duress.public_key.clone(),
            key_version: 1,
            did_hash: did_document_hash(&duress_did, &self.duress.public_key, 1),
            mode: "normal".into(),
            credentials,
            status_lists,
            issuers,
            sd_jwt_bundles,
            pairwise: BTreeMap::new(),
            retired_pairwise: Vec::new(),
            last_rotated_at: String::new(),
            requests: Vec::new(),
            presentations: Vec::new(),
            consent_chain: Vec::new(),
            consent_key: random_hex(32),
            ledger_head_hash: genesis_hash(),
            ledger_head_count: 0,
            blind_zones: Vec::new(),
            recovery_wrapped_key,
            recovery_seed_sealed,
            recovery,
            guardians,
            rate_token: token.clone(),
            valid_token_ids: vec![token.id],
            spent_token_digests: Vec::new(),
            rate_ledger: RateLimitLedger {
                week_index: week,
                spent: 0,
                limit: 3,
            },
            contexts: decoy_contexts(),
            safety_contacts: vec![SafetyContact {
                id: "friend".into(),
                label: "Alex".into(),
                pairwise_did: friend.did,
                channel: "encrypted-p2p".into(),
                verified: true,
            }],
            endorsements: Vec::new(),
            will: DigitalWill {
                id: format!("will:{}", random_hex(6)),
                enabled: false,
                beneficiary_dids: Vec::new(),
                credential_ids: Vec::new(),
                message: String::new(),
                exclude_blood_family: true,
                created: now_iso(),
            },
            events: vec![EngineEvent {
                id: random_hex(6),
                time: now_iso(),
                event_type: "info".into(),
                message: "Vault initialized.".into(),
            }],
        }
    }

    pub fn activate_duress(&mut self) {
        if self.stashed.is_some() {
            return;
        }
        let decoy = self.decoy_state();
        let real_state = std::mem::replace(&mut self.state, decoy);
        // Swap the root key, but keep `duress` as the decoy key. It is part of
        // the serialized engine, so putting the real root there would leak it.
        let real_root = std::mem::replace(&mut self.root, self.duress.clone());
        self.stashed = Some(Box::new((real_state, real_root)));
    }

    pub fn deactivate_duress(&mut self) {
        if let Some(real) = self.stashed.take() {
            let (state, root) = *real;
            self.state = state;
            self.root = root;
            self.log("Vault unlocked.", "info");
        }
    }

    /// A standalone decoy vault with its own root key and harmless credentials.
    /// The web console encrypts this as a second file under an independent
    /// passphrase, so neither vault can be opened from the other.
    pub fn new_decoy() -> Self {
        let mut engine = Engine::new();
        let decoy = engine.decoy_state();
        engine.state = decoy;
        engine.root = engine.duress.clone();
        engine
    }

    pub fn is_duress(&self) -> bool {
        self.stashed.is_some()
    }

    pub fn duress_public_key(&self) -> String {
        self.duress.public_key.clone()
    }

    pub fn export_engine_json(&self) -> Result<String, String> {
        serde_json::to_string(self).map_err(|error| error.to_string())
    }

    /// Load a vault file into a fresh engine. Used when unlocking, where the
    /// engine holds no history yet, so there is nothing to roll back.
    pub fn import_engine_json(&mut self, json: &str) -> Result<(), String> {
        if self.stashed.is_some() {
            return Err("cannot import a vault while the decoy vault is active".to_string());
        }
        let restored: Engine = serde_json::from_str(json.trim_start_matches('\u{feff}'))
            .map_err(|error| format!("vault file is not valid JSON: {}", error))?;
        restored.validate()?;
        *self = restored;
        self.stashed = None;
        Ok(())
    }

    /// Replace an open vault with a backup file. A restored file must not be
    /// older than the vault it replaces, or an old backup would silently
    /// un-revoke credentials and erase the tail of the consent ledger.
    pub fn restore_engine_json(&mut self, json: &str) -> Result<(), String> {
        if self.stashed.is_some() {
            return Err("cannot import a vault while the decoy vault is active".to_string());
        }
        let restored: Engine = serde_json::from_str(json.trim_start_matches('\u{feff}'))
            .map_err(|error| format!("vault file is not valid JSON: {}", error))?;
        restored.validate()?;
        let mut regressions: Vec<String> = Vec::new();
        if restored.state.consent_chain.len() < self.state.consent_chain.len() {
            regressions.push(format!(
                "the consent ledger ends at {} receipts while this vault has {}",
                restored.state.consent_chain.len(),
                self.state.consent_chain.len()
            ));
        }
        if restored.state.spent_token_digests.len() < self.state.spent_token_digests.len() {
            regressions.push(
                "spent quota tokens are missing, so the weekly limit would reset".to_string(),
            );
        }
        let current_quota = &self.state.rate_ledger;
        let older_quota = &restored.state.rate_ledger;
        if older_quota.week_index != current_quota.week_index
            || older_quota.spent < current_quota.spent
            || older_quota.limit > current_quota.limit
        {
            regressions.push(format!(
                "the weekly quota would roll back from {}/{} in week {} to {}/{} in week {}",
                current_quota.spent,
                current_quota.limit,
                current_quota.week_index,
                older_quota.spent,
                older_quota.limit,
                older_quota.week_index
            ));
        }
        if restored.state.key_version < self.state.key_version
            || restored.state.last_rotated_at < self.state.last_rotated_at
        {
            regressions.push(format!(
                "the key was rotated to version {} after that backup was written",
                self.state.key_version
            ));
        }
        for (key, current) in &self.state.status_lists {
            match restored.state.status_lists.get(key) {
                // A missing list is not a rollback the verifier can exploit
                // (credentials on it become unusable), but it still means the
                // file predates this vault, so it is refused.
                None => regressions.push(format!("status list {} is missing", key)),
                Some(older) if older.version < current.version => regressions.push(format!(
                    "status list {} would roll back from version {} to {}",
                    key, current.version, older.version
                )),
                Some(_) => {}
            }
        }
        if !regressions.is_empty() {
            return Err(format!(
                "refusing to restore a stale backup: {}",
                regressions.join("; ")
            ));
        }
        *self = restored;
        self.stashed = None;
        Ok(())
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.state.schema_version != SCHEMA_VERSION {
            return Err(format!(
                "unsupported vault schema {}; this build expects {}",
                self.state.schema_version, SCHEMA_VERSION
            ));
        }
        if public_from_private(&self.root.private_key).as_deref()
            != Some(self.root.public_key.as_str())
        {
            return Err("root key pair does not match".to_string());
        }
        if self.state.consent_key.is_empty() || self.state.recovery_wrapped_key.is_empty() {
            return Err("vault is missing required key material".to_string());
        }
        if self.root.public_key != self.state.root_public_key {
            return Err("root key does not match the vault identity".to_string());
        }
        for (verifier, identity) in &self.state.pairwise {
            let derived = (0..=self.state.pairwise.len()).any(|counter| {
                crate::identity::derive_pairwise(&self.root.private_key, verifier, counter).did
                    == identity.did
            });
            if !derived {
                return Err(format!(
                    "pairwise DID for {} was not derived from the root key",
                    verifier
                ));
            }
        }
        if self.state.retired_pairwise.len() > RETIRED_PAIRWISE_LIMIT
            || self
                .state
                .retired_pairwise
                .iter()
                .any(|did| public_key_from_did(did).is_empty())
        {
            return Err("retired pairwise list is malformed".to_string());
        }
        if self.state.root_did != to_did_key(&self.state.root_public_key) {
            return Err("root DID does not match the root public key".to_string());
        }
        match self.state.issuers.get("self") {
            Some(issuer)
                if issuer.public_key == self.state.root_public_key
                    && issuer.did == self.state.root_did => {}
            _ => return Err("the self issuer does not match the root identity".to_string()),
        }
        if self.state.issuers.is_empty() {
            return Err("vault has no issuers".to_string());
        }
        let mut seen_credentials = std::collections::BTreeSet::new();
        for credential in &self.state.credentials {
            if !seen_credentials.insert(credential.id.clone()) {
                return Err(format!("duplicate credential id: {}", credential.id));
            }
        }
        for issuer in self.state.issuers.values() {
            if issuer.private_key.len() != 64 || issuer.public_key.len() != 64 {
                return Err(format!("issuer {} has malformed keys", issuer.id));
            }
            if public_from_private(&issuer.private_key).as_deref()
                != Some(issuer.public_key.as_str())
            {
                return Err(format!("issuer {} key pair does not match", issuer.id));
            }
        }
        if self.state.status_lists.is_empty() {
            return Err("vault has no status lists".to_string());
        }
        for list in self.state.status_lists.values() {
            if list.issuer.is_empty() || list.bits.is_empty() {
                return Err("status list is malformed".to_string());
            }
            let issuer = self
                .issuer_by_did(&list.issuer)
                .ok_or_else(|| format!("status list {} has an unknown issuer", list.id))?;
            if !verify_status_list(list, &issuer.public_key) {
                return Err(format!(
                    "status list {} does not carry a valid issuer proof",
                    list.id
                ));
            }
        }
        for credential in &self.state.credentials {
            let issuer = self
                .issuer_by_did(&credential.issuer)
                .ok_or_else(|| format!("credential {} has an unknown issuer", credential.id))?;
            if !verify_credential_signature(credential, &issuer.public_key) {
                return Err(format!("credential {} has an invalid signature", credential.id));
            }
            if let Some(status) = credential.status.as_ref() {
                let list = self
                    .state
                    .status_lists
                    .get(&status.list_id)
                    .ok_or_else(|| format!("credential {} references a missing status list", credential.id))?;
                if list.issuer != credential.issuer {
                    return Err(format!(
                        "credential {} references a status list owned by another issuer",
                        credential.id
                    ));
                }
                if status.index >= list.bits.len() * 8 {
                    return Err(format!(
                        "credential {} status index is out of range",
                        credential.id
                    ));
                }
            }
        }
        if !self.consent_chain_valid() {
            return Err("consent ledger failed its integrity check".to_string());
        }
        if !self.state.guardians.is_empty()
            && self.state.guardians.len() != self.state.recovery.total
        {
            return Err("guardian share count does not match the recovery configuration".to_string());
        }
        Ok(())
    }

    pub fn export_vault(&mut self, passphrase: &str) -> Result<String, String> {
        if passphrase.is_empty() {
            return Err("passphrase must not be empty".to_string());
        }
        let result = self.export_vault_quiet(passphrase)?;
        self.log("Encrypted vault backup exported.", "success");
        Ok(result)
    }

    /// Same encryption without touching the event log. Used by the download
    /// endpoint, which must not mutate state.
    pub fn export_vault_quiet(&self, passphrase: &str) -> Result<String, String> {
        if passphrase.is_empty() {
            return Err("passphrase must not be empty".to_string());
        }
        let payload = self.export_engine_json()?;
        encrypt_vault(&payload, passphrase, "real")
    }

    pub fn import_vault(&mut self, blob: &str, passphrase: &str) -> bool {
        let ok = self.import_vault_quiet(blob, passphrase);
        self.log(
            if ok {
                "Encrypted backup restored successfully."
            } else {
                "Backup restore failed."
            },
            if ok { "success" } else { "danger" },
        );
        ok
    }

    /// Same import without touching the event log. Used when unlocking, where a
    /// "backup restored" line would be noise about a routine open.
    pub fn import_vault_quiet(&mut self, blob: &str, passphrase: &str) -> bool {
        decrypt_vault(blob.trim(), passphrase)
            .map_err(|error| error.to_string())
            .and_then(|payload| self.import_engine_json(&payload))
            .is_ok()
    }

    /// Decrypt a backup and restore it over an open vault, refusing a stale file.
    /// The error is returned so the page can say why the restore was refused.
    pub fn restore_vault(&mut self, blob: &str, passphrase: &str) -> Result<(), String> {
        let payload = decrypt_vault(blob.trim(), passphrase)?;
        self.restore_engine_json(&payload)
    }

    pub fn check_in(&mut self) {
        self.state.recovery.last_check_in = now_iso();
        self.log("Dead-man switch check-in recorded.", "success");
    }

    pub fn is_overdue(&self) -> bool {
        let last = match chrono::DateTime::parse_from_rfc3339(&self.state.recovery.last_check_in) {
            Ok(value) => value.timestamp_millis(),
            Err(_) => return false,
        };
        let interval = (self.state.recovery.interval_hours as i64).saturating_mul(3_600_000);
        chrono::Utc::now().timestamp_millis().saturating_sub(last) > interval
    }

    pub fn recover_with_guardians(&mut self, ids: &[String]) -> Result<String, String> {
        let shares: Vec<GuardianShare> = self
            .state
            .guardians
            .iter()
            .filter(|share| ids.contains(&share.id))
            .cloned()
            .collect();
        if shares.len() < self.state.recovery.threshold {
            return Err(format!(
                "need {} guardian shares, got {}",
                self.state.recovery.threshold,
                shares.len()
            ));
        }
        let mut secret = combine_shares(&shares, 32)?;
        if sha256_hex(&secret) != self.state.recovery.secret_digest {
            secret.zeroize();
            return Err("recovery secret mismatch".to_string());
        }
        let root_private = unwrap_secret(&secret, &self.state.recovery_wrapped_key);
        secret.zeroize();
        let root_private = root_private?;
        let public = public_from_private(&root_private)
            .ok_or("recovery produced an invalid root key")?;
        if public != self.state.root_public_key {
            return Err("recovered key does not match the current vault".to_string());
        }
        self.root = KeyPair {
            private_key: root_private,
            public_key: public,
        };
        self.duress = derive_duress_root(&self.root.private_key);
        self.log(
            "Guardian threshold reached. Root key restored.",
            "success",
        );
        Ok(self.state.root_did.clone())
    }

    pub fn issue_rate_token(&mut self) -> RateToken {
        let week = current_week_index();
        let issuer = match self.state.issuers.get("community").cloned() {
            Some(issuer) => issuer,
            None => return self.state.rate_token.clone(),
        };
        let token = issue_rate_token(&self.state.root_did, &issuer.did, &issuer.private_key, week);
        let spent = if self.state.rate_ledger.week_index == week {
            self.state.rate_ledger.spent
        } else {
            0
        };
        self.state.rate_token = token.clone();
        self.state.valid_token_ids = vec![token.id.clone()];
        self.state.spent_token_digests.clear();
        self.state.rate_ledger = RateLimitLedger {
            week_index: week,
            spent,
            limit: 3,
        };
        token
    }

    pub fn spend_rate_token(&mut self, verifier_hint: &str) -> bool {
        // A token only counts for the week it was issued in. Reissue instead of
        // refusing forever, so an imported vault does not lose its quota.
        if self.state.rate_token.week_index != current_week_index() {
            self.issue_rate_token();
        }
        let derived = self.derive_pairwise(verifier_hint);
        let nonce = random_nonce();
        let proof = create_rate_token_proof(
            &self.state.rate_token,
            &derived.private_key,
            &nonce,
            verifier_hint,
        );
        // Rejects a captured proof replayed byte for byte. A fresh proof for the
        // same week is limited by the ledger, not by this set.
        if self.state.spent_token_digests.contains(&proof.token_digest) {
            self.log("Rate token replay rejected.", "danger");
            return false;
        }
        let issuer_public = self
            .issuer_by_did(&self.state.rate_token.issuer_did)
            .map(|issuer| issuer.public_key.clone())
            .unwrap_or_default();
        let ok = verify_rate_token_proof(
            &proof,
            &self.state.rate_token,
            &self.state.valid_token_ids,
            &derived.public_key,
            &issuer_public,
        );
        if !ok {
            self.log("Rate token proof rejected.", "danger");
            return false;
        }
        self.state
            .spent_token_digests
            .push(proof.token_digest.clone());
        let (ledger, accepted) = spend_token(&self.state.rate_ledger, &proof);
        let message = if accepted {
            format!(
                "Weekly quota token spent ({}/{} this week).",
                ledger.spent, ledger.limit
            )
        } else {
            "Weekly quota reached.".to_string()
        };
        self.state.rate_ledger = ledger;
        self.log(&message, if accepted { "success" } else { "warning" });
        accepted
    }

    pub fn identity_contexts(&self) -> Vec<IdentityContext> {
        self.state.contexts.clone()
    }

    /// Weak trust circle: self-assertion plus community endorsement. The verifier
    /// chooses its own threshold instead of consulting a global identity truth.
    pub fn weak_trust_circle(
        &self,
        credential_type: &str,
        threshold: u32,
    ) -> (bool, Vec<TrustEndorsement>) {
        let endorsements: Vec<TrustEndorsement> = self
            .state
            .endorsements
            .iter()
            .filter(|endorsement| endorsement.credential_type == credential_type)
            .cloned()
            .collect();
        let total: u32 = endorsements
            .iter()
            .map(|endorsement| endorsement.weight)
            .sum();
        (total >= threshold, endorsements)
    }

    pub fn safety_contacts(&self) -> Vec<SafetyContact> {
        self.state.safety_contacts.clone()
    }

    pub fn distress_packet(&mut self, lat: f64, lon: f64) -> Vec<DistressPacket> {
        let fogged = self.fog_location(lat, lon, "safety:distress");
        let created = now_iso();
        let packets: Vec<DistressPacket> = self
            .state
            .safety_contacts
            .iter()
            .map(|contact| DistressPacket {
                recipient_did: contact.pairwise_did.clone(),
                recipient_label: contact.label.clone(),
                fogged_geohash: fogged.geohash.clone(),
                bucket: fogged.bucket.clone(),
                channel: contact.channel.clone(),
                created: created.clone(),
            })
            .collect();
        self.log(
            "Distress packet held locally for chosen contacts; nothing was sent; call your contact yourself.",
            "danger",
        );
        packets
    }

    pub fn configure_will(
        &mut self,
        message: &str,
        exclude_blood_family: bool,
        credential_ids: &[String],
    ) -> Result<(), String> {
        let selected: Vec<String> = credential_ids
            .iter()
            .filter(|id| {
                self.state
                    .credentials
                    .iter()
                    .any(|credential| &credential.id == *id)
            })
            .cloned()
            .collect();
        if selected.is_empty() {
            return Err("no valid credentials selected for the will".to_string());
        }
        self.state.will.enabled = true;
        self.state.will.beneficiary_dids = self
            .state
            .safety_contacts
            .iter()
            .map(|contact| contact.pairwise_did.clone())
            .collect();
        self.state.will.credential_ids = selected;
        self.state.will.message = message.to_string();
        self.state.will.exclude_blood_family = exclude_blood_family;
        self.log("Digital will configured for chosen contacts only.", "success");
        Ok(())
    }

    pub fn will_payload(&self) -> Result<String, String> {
        if !self.state.will.enabled {
            return Err("digital will is not enabled".to_string());
        }
        let selected: Vec<CredentialSummary> = self
            .state
            .credentials
            .iter()
            .filter(|credential| self.state.will.credential_ids.contains(&credential.id))
            .map(|credential| self.credential_summary(credential))
            .collect();
        serde_json::to_string(&json!({
            "willId": self.state.will.id,
            "message": self.state.will.message,
            "excludeBloodFamily": self.state.will.exclude_blood_family,
            "beneficiaries": self.state.will.beneficiary_dids,
            "credentials": selected,
        }))
        .map_err(|error| error.to_string())
    }

    pub fn trigger_will(&mut self) -> Result<DigitalWill, String> {
        if !self.state.will.enabled {
            return Err("digital will is not enabled".to_string());
        }
        if !self.is_overdue() {
            return Err("check-in is not overdue; will stays sealed".to_string());
        }
        self.log(
            "Dead-man switch conditions met locally; no payload was built and nothing was sent.",
            "warning",
        );
        Ok(self.state.will.clone())
    }

    pub fn context_presentation(
        &mut self,
        context_id: &str,
    ) -> Result<(Presentation, bool, Vec<String>), String> {
        let context = self
            .state
            .contexts
            .iter()
            .find(|context| context.id == context_id)
            .cloned()
            .ok_or("unknown context")?;
        if context.allowed_credentials.is_empty() {
            return Err("emergency context has no outbound credentials".to_string());
        }
        let propositions: Vec<(String, String, String)> = context
            .allowed_credentials
            .iter()
            .take(context.max_fields)
            .map(|credential_type| {
                let predicate = match credential_type.as_str() {
                    "AgeAttestation" => "age >= 18",
                    "PrEPStatus" => "recent testing confirmed disclose:prepCurrent",
                    "TransStatusVerified" => "care pathway confirmed disclose:verified",
                    "CommunityStanding" => "community participation meets threshold disclose:activeMonths",
                    "GenderIdentitySelfAssert" => "pronoun set includes selected option disclose:pronouns",
                    _ => "required attribute confirmed",
                };
                let mode = if credential_type == "AgeAttestation" {
                    "zkp".to_string()
                } else if context.default_mode == "zkp" {
                    "pseudonymous".to_string()
                } else {
                    context.default_mode.clone()
                };
                (credential_type.clone(), predicate.to_string(), mode)
            })
            .collect();
        let verifier_did = format!("did:dv:context:{}", context.id);
        let request = self.create_request(&context.id, &context.name, &verifier_did, propositions);
        let presentation = self.present(&request.id)?;
        let (valid, checks) = self.verify_presentation(&presentation.id)?;
        self.log(
            &format!(
                "Context \"{}\" presented under threats: {}",
                context.name,
                context.threat_labels.join(", ")
            ),
            "info",
        );
        Ok((presentation, valid, checks))
    }

    pub fn export_audit(&self) -> String {
        export_audit(&self.state.consent_chain, &self.state.consent_key)
    }

    pub fn consent_chain_valid(&self) -> bool {
        if self.state.consent_chain.len() != self.state.ledger_head_count {
            return false;
        }
        match self.state.consent_chain.last() {
            Some(last) => {
                last.hash == self.state.ledger_head_hash
                    && verify_chain(&self.state.consent_chain, &self.state.consent_key)
            }
            None => {
                self.state.ledger_head_count == 0
                    && self.state.ledger_head_hash == genesis_hash()
            }
        }
    }

    pub fn status_stats(&self, list_id: &str) -> (usize, usize, u64) {
        self.state
            .status_lists
            .get(list_id)
            .map(status_stats)
            .unwrap_or((0, 0, 0))
    }

    pub fn events(&self, limit: usize) -> Vec<EngineEvent> {
        self.state.events.iter().take(limit).cloned().collect()
    }

    pub fn requests(&self) -> Vec<PresentationRequest> {
        self.state.requests.clone()
    }

    pub fn request_detail(&self, id: &str) -> Option<PresentationRequest> {
        self.state
            .requests
            .iter()
            .find(|request| request.id == id)
            .cloned()
    }

    pub fn presentation_summaries(&self) -> Vec<PresentationSummary> {
        self.state
            .presentations
            .iter()
            .map(|presentation| PresentationSummary {
                id: presentation.id.clone(),
                request_id: presentation.request_id.clone(),
                holder_pairwise_did: presentation.holder_pairwise_did.clone(),
                mode: presentation.mode.clone(),
                verifier_did: presentation.verifier_did.clone(),
                created: presentation.created.clone(),
                proof_count: presentation.proofs.len(),
            })
            .collect()
    }

    pub fn presentation_detail(&self, id: &str) -> Option<Presentation> {
        self.state
            .presentations
            .iter()
            .find(|presentation| presentation.id == id)
            .cloned()
    }

    pub fn status_summaries(&self) -> Vec<StatusListSummary> {
        self.state
            .status_lists
            .iter()
            .map(|(key, list)| {
                let (total, revoked, _) = status_stats(list);
                StatusListSummary {
                    id: key.clone(),
                    issuer: list.issuer.clone(),
                    version: list.version,
                    total,
                    revoked,
                }
            })
            .collect()
    }

    pub fn blind_zones(&self) -> Vec<BlindZone> {
        self.state.blind_zones.clone()
    }

    pub fn guardian_labels(&self) -> Vec<(String, String)> {
        self.state
            .guardians
            .iter()
            .map(|share| (share.id.clone(), share.label.clone()))
            .collect()
    }

    pub fn recovery_summary(&self) -> RecoveryConfig {
        self.state.recovery.clone()
    }

    pub fn will_detail(&self) -> DigitalWill {
        self.state.will.clone()
    }

    pub fn rate_summary(&self) -> (usize, usize, u64) {
        (
            self.state.rate_ledger.spent,
            self.state.rate_ledger.limit,
            self.state.rate_ledger.week_index,
        )
    }

    pub fn issuer_public_key(&self, issuer_id: &str) -> Option<String> {
        self.state
            .issuers
            .get(issuer_id)
            .map(|issuer| issuer.public_key.clone())
    }

    pub fn holder_public_key(&self) -> String {
        self.root.public_key.clone()
    }

    pub fn sign_as_holder(&self, message: &str) -> String {
        sign(message, &self.root.private_key)
    }

    pub fn verify_with_key(&self, message: &str, signature: &str, public_key: &str) -> bool {
        verify(signature, message, public_key)
    }
}

fn verify_credential_signature(credential: &VerifiableCredential, issuer_public: &str) -> bool {
    let payload = json!({
        "id": credential.id,
        "type": credential.cred_type,
        "issuer": credential.issuer,
        "subject": credential.subject,
        "claims": credential.claims,
        "issuanceDate": credential.issuance_date,
        "expirationDate": credential.expiration_date,
        "status": credential.status,
    });
    verify(
        &credential.proof.signature,
        &canonical_json(&payload),
        issuer_public,
    )
}
