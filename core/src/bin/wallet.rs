use deathvalley_core::engine::Engine;
use serde::Serialize;
use std::io::{self, BufRead, Write};

fn pretty<T: Serialize>(value: &T) -> Result<String, String> {
    serde_json::to_string_pretty(value).map_err(|error| error.to_string())
}

fn main() {
    let mut engine = Engine::new();
    println!("DeathValley wallet - in-memory session.");
    println!("Type 'help' for commands, 'exit' to leave.");

    let stdin = io::stdin();
    loop {
        print!("dv> ");
        if io::stdout().flush().is_err() {
            break;
        }
        let mut line = String::new();
        match stdin.lock().read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(error) => {
                eprintln!("input error: {error}");
                break;
            }
        }
        let line = line.trim().trim_start_matches('\u{feff}').trim();
        if line.is_empty() {
            continue;
        }
        if line == "exit" || line == "quit" {
            break;
        }
        if let Err(error) = dispatch(&mut engine, line) {
            eprintln!("error: {error}");
        }
    }
}

fn dispatch(engine: &mut Engine, line: &str) -> Result<(), String> {
    let mut split = line.splitn(2, char::is_whitespace);
    let command = split.next().unwrap_or("");
    let rest = split.next().unwrap_or("").trim();

    match command {
        "help" => print_help(),
        "snapshot" => println!("{}", pretty(&engine.snapshot())?),
        "contexts" => println!("{}", pretty(&engine.identity_contexts())?),
        "credentials" => println!("{}", pretty(&engine.snapshot().credentials)?),
        "context" => {
            let id = rest
                .split_whitespace()
                .next()
                .ok_or("usage: context <context-id>")?;
            let (presentation, valid, checks) = engine.context_presentation(id)?;
            println!("presentation: {}", presentation.id);
            println!("pairwise DID: {}", presentation.holder_pairwise_did);
            println!("verifier result: {}", if valid { "PASS" } else { "FAIL" });
            for check in checks {
                println!("  - {check}");
            }
        }
        "request" => {
            let mut args = rest.splitn(4, ' ');
            let scenario = args.next().ok_or("usage: request <scenario> <verifier> <did> <Type|predicate|mode>...")?;
            let verifier = args.next().ok_or("missing verifier name")?;
            let verifier_did = args.next().ok_or("missing verifier DID")?;
            let specs = args.next().unwrap_or("");
            // Predicates contain spaces, so propositions are separated by ';' when
            // it is present. Whitespace remains the fallback for one-word predicates.
            let separator = if specs.contains(';') { ';' } else { ' ' };
            let propositions = specs
                .split(separator)
                .map(str::trim)
                .filter(|spec| !spec.is_empty())
                .map(|spec| {
                    let mut parts = spec.splitn(3, '|');
                    let credential_type = parts.next().unwrap_or("").trim().to_string();
                    let predicate = parts.next().unwrap_or("").trim().to_string();
                    let mode = parts.next().unwrap_or("").trim().to_string();
                    if credential_type.is_empty() || predicate.is_empty() || mode.is_empty() {
                        return Err("invalid proposition; use Type|predicate|mode".to_string());
                    }
                    Ok((credential_type, predicate, mode))
                })
                .collect::<Result<Vec<_>, String>>()?;
            if propositions.is_empty() {
                return Err("at least one proposition is required".to_string());
            }
            let request = engine.create_request(scenario, verifier, verifier_did, propositions);
            println!("request: {}", request.id);
            println!("{}", pretty(&request)?);
            for finding in engine.evaluate_request(&request.id)? {
                println!("[{}] {}", finding.level, finding.message);
            }
        }
        "present" => {
            let id = rest
                .split_whitespace()
                .next()
                .ok_or("usage: present <request-id>")?;
            let presentation = engine.present(id)?;
            println!("{}", pretty(&presentation)?);
            let (valid, checks) = engine.verify_presentation(&presentation.id)?;
            println!("verifier result: {}", if valid { "PASS" } else { "FAIL" });
            for check in checks {
                println!("  - {check}");
            }
        }
        "verify" => {
            let id = rest
                .split_whitespace()
                .next()
                .ok_or("usage: verify <presentation-id>")?;
            let (valid, checks) = engine.verify_presentation(id)?;
            println!("verifier result: {}", if valid { "PASS" } else { "FAIL" });
            for check in checks {
                println!("  - {check}");
            }
        }
        "issue" => {
            let mut args = rest.splitn(3, ' ');
            let cred_type = args.next().ok_or("usage: issue <type> <issuer> <claims-json> [age]")?;
            let issuer = args.next().ok_or("missing issuer")?;
            let tail = args.next().ok_or("missing claims JSON")?.trim();
            let mut reversed = tail.rsplitn(2, ' ');
            let last = reversed.next().unwrap_or("");
            let (claims_json, age) = match last.parse::<u32>() {
                Ok(age) => (reversed.next().unwrap_or("").trim(), Some(age)),
                Err(_) => (tail, None),
            };
            let id = engine.issue_credential(cred_type, issuer, claims_json, age)?;
            println!("issued: {id}");
        }
        "revoke" => {
            let id = rest
                .split_whitespace()
                .next()
                .ok_or("usage: revoke <credential-id>")?;
            engine.revoke_credential(id)?;
            println!("revoked: {id}");
        }
        "status" => {
            let list = rest
                .split_whitespace()
                .next()
                .ok_or("usage: status <age|clinic|community>")?;
            let (total, revoked, version) = engine.status_stats(list);
            println!("list={list} total={total} revoked={revoked} version={version}");
        }
        "fog" => {
            let mut args = rest.split_whitespace();
            let lat = args.next().ok_or("usage: fog <lat> <lon> <verifier-hint>")?.parse::<f64>().map_err(|e| e.to_string())?;
            let lon = args.next().ok_or("missing longitude")?.parse::<f64>().map_err(|e| e.to_string())?;
            let hint = args.next().ok_or("missing verifier hint")?;
            println!("{}", pretty(&engine.fog_location(lat, lon, hint))?);
        }
        "guardians" => {
            let ids = rest.split_whitespace().map(str::to_string).collect::<Vec<_>>();
            if ids.is_empty() {
                return Err("usage: guardians <share-id>...".to_string());
            }
            match engine.recover_with_guardians(&ids) {
                Ok(did) => println!("recovered root identity: {did}"),
                Err(error) => println!("recovery failed: {error}"),
            }
        }
        "checkin" => {
            engine.check_in();
            println!("check-in recorded; overdue = {}", engine.is_overdue());
        }
        "duress" => match rest.trim() {
            "on" => {
                engine.activate_duress();
                println!("decoy vault active: {}", engine.is_duress());
            }
            "off" => {
                engine.deactivate_duress();
                println!("decoy vault inactive: {}", !engine.is_duress());
            }
            _ => return Err("usage: duress on|off".to_string()),
        },
        "rate" => match rest.split_whitespace().next() {
            Some("issue") => println!("{}", pretty(&engine.issue_rate_token())?),
            Some("spend") => {
                let hint = rest.split_whitespace().nth(1).ok_or("usage: rate spend <verifier-hint>")?;
                println!("accepted: {}", engine.spend_rate_token(hint));
            }
            _ => return Err("usage: rate issue | rate spend <verifier-hint>".to_string()),
        },
        "will" => {
            let mut args = rest.splitn(2, ' ');
            match args.next() {
                Some("set") => {
                    let tail = args.next().ok_or("usage: will set <id1,id2,...> <message>")?.trim();
                    let mut parts = tail.splitn(2, ' ');
                    let ids = parts.next().unwrap_or("").split(',').map(str::to_string).collect::<Vec<_>>();
                    let message = parts.next().unwrap_or("Release only what I explicitly selected.").trim();
                    engine.configure_will(message, true, &ids)?;
                    println!("digital will configured for {} credentials", ids.len());
                }
                Some("payload") => println!("{}", engine.will_payload()?),
                Some("trigger") => match engine.trigger_will() {
                    Ok(will) => println!("{}", pretty(&will)?),
                    Err(error) => println!("sealed: {error}"),
                },
                _ => return Err("usage: will set <ids> <message> | will payload | will trigger".to_string()),
            }
        }
        "audit" => println!("{}", engine.export_audit()),
        "rotate" => match engine.rotate_key() {
            Ok(()) => println!("rotated: {}", engine.snapshot().root_did),
            Err(error) => println!("rotation failed: {error}"),
        },
        "backup" => {
            let mut args = rest.splitn(2, ' ');
            match args.next() {
                Some("export") => {
                    let passphrase = args.next().unwrap_or("").trim();
                    if passphrase.is_empty() {
                        return Err("usage: backup export <passphrase>".to_string());
                    }
                    let blob = engine.export_vault(passphrase)?;
                    println!("{blob}");
                }
                Some("import") => {
                    let tail = args.next().ok_or("usage: backup import <blob-json> <passphrase>")?.trim();
                    let mut parts = tail.rsplitn(2, ' ');
                    let passphrase = parts.next().unwrap_or("");
                    let blob = parts.next().ok_or("missing backup blob")?.trim();
                    match engine.restore_vault(blob, passphrase) {
                        Ok(()) => println!("restored: true"),
                        Err(error) => println!("restored: false ({error})"),
                    }
                }
                _ => return Err("usage: backup export <passphrase> | backup import <blob> <passphrase>".to_string()),
            }
        }
        "run-all" => println!("{}", deathvalley_core::run_demo_json()),
        _ => return Err(format!("unknown command: {command}; type 'help'")),
    }
    Ok(())
}

fn print_help() {
    println!(
        "commands:\n\
         \x20 snapshot | contexts | credentials | context <id>\n\
         \x20 request <scenario> <verifier> <did> <Type|predicate|mode>[; ...]\n\
         \x20 present <request-id> | verify <presentation-id>\n\
         \x20 issue <type> <issuer> <claims-json> [age] | revoke <credential-id> | status <list>\n\
         \x20 fog <lat> <lon> <verifier> | guardians <share-id>... | checkin | duress on|off\n\
         \x20 rate issue | rate spend <verifier> | will set|payload|trigger\n\
         \x20 audit | rotate | backup export|import | run-all | exit\n\
         \x20 plaintext save and load were removed; use backup export|import"
    );
}
