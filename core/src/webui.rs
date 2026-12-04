//! Plain HTML console for the local wallet.
//!
//! Conventions: no CSS, no JavaScript, no images. Every page is a semantic HTML
//! document rendered from strings. User-controlled text is escaped exactly once.

use crate::encoding::{random_hex, sha256_hex};
use crate::engine::Engine;
use std::collections::HashMap;
use std::path::PathBuf;

pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl HttpRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn cookie(&self, name: &str) -> Option<String> {
        let header = self.header("cookie")?;
        for part in header.split(';') {
            let trimmed = part.trim();
            if let Some((key, value)) = trimmed.split_once('=') {
                if key.trim() == name {
                    return Some(value.trim().to_string());
                }
            }
        }
        None
    }

    fn form(&self) -> Form {
        parse_form(&self.body)
    }
}

pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl HttpResponse {
    fn base_headers(content_type: &str) -> Vec<(String, String)> {
        vec![
            ("Content-Type".to_string(), content_type.to_string()),
            ("Cache-Control".to_string(), "no-store".to_string()),
            ("X-Frame-Options".to_string(), "DENY".to_string()),
            (
                "Content-Security-Policy".to_string(),
                "default-src 'none'; form-action 'self'; base-uri 'none'".to_string(),
            ),
            ("Referrer-Policy".to_string(), "no-referrer".to_string()),
            ("X-Content-Type-Options".to_string(), "nosniff".to_string()),
        ]
    }

    pub fn html(body: String) -> Self {
        HttpResponse {
            status: 200,
            headers: Self::base_headers("text/html; charset=utf-8"),
            body,
        }
    }

    pub fn with_status(status: u16, body: String) -> Self {
        HttpResponse {
            status,
            headers: Self::base_headers("text/html; charset=utf-8"),
            body,
        }
    }

    pub fn text(body: String, content_type: &str) -> Self {
        HttpResponse {
            status: 200,
            headers: Self::base_headers(content_type),
            body,
        }
    }

    pub fn redirect(location: &str) -> Self {
        HttpResponse {
            status: 303,
            headers: vec![
                ("Location".to_string(), location.to_string()),
                ("Cache-Control".to_string(), "no-store".to_string()),
                ("X-Content-Type-Options".to_string(), "nosniff".to_string()),
            ],
            body: String::new(),
        }
    }

    pub fn error(status: u16, message: &str) -> Self {
        let body = shell(
            "Error",
            "",
            "",
            &format!("<p>{}</p><p><a href=\"/wallet\">Return to the wallet</a></p>", esc(message)),
        );
        HttpResponse {
            status,
            headers: Self::base_headers("text/html; charset=utf-8"),
            body,
        }
    }

    pub fn with_cookie(mut self, cookie: String) -> Self {
        self.headers.push(("Set-Cookie".to_string(), cookie));
        self
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

#[derive(Default)]
struct Form {
    fields: Vec<(String, String)>,
}

impl Form {
    fn get(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(key, _)| key.as_str() == name)
            .map(|(_, value)| value.as_str())
    }

    fn value(&self, name: &str) -> String {
        self.get(name).unwrap_or("").trim().to_string()
    }

    fn all(&self, name: &str) -> Vec<String> {
        self.fields
            .iter()
            .filter(|(key, _)| key.as_str() == name)
            .map(|(_, value)| value.clone())
            .collect()
    }

    fn has(&self, name: &str) -> bool {
        self.get(name).is_some()
    }
}

pub struct App {
    engine: Option<Engine>,
    passphrase: String,
    vault_path: PathBuf,
    decoy_path: PathBuf,
    session: Option<String>,
    duress_session: bool,
    csrf: String,
    login_token: String,
    flash: Vec<String>,
    port: Option<u16>,
    verdicts: HashMap<String, (bool, Vec<String>)>,
}

impl App {
    pub fn new(vault_path: PathBuf) -> Self {
        let decoy_path = decoy_path_for(&vault_path);
        App {
            engine: None,
            passphrase: String::new(),
            vault_path,
            decoy_path,
            session: None,
            duress_session: false,
            csrf: String::new(),
            login_token: random_hex(16),
            flash: Vec::new(),
            port: None,
            verdicts: HashMap::new(),
        }
    }

    /// Bind the checker to the port the server actually listens on, so a
    /// request addressed to `127.0.0.1:9999` cannot reach a server on 8787.
    pub fn with_port(mut self, port: u16) -> Self {
        self.port = Some(port);
        self
    }

    pub fn login_token(&self) -> &str {
        &self.login_token
    }

    pub fn handle(&mut self, request: &HttpRequest) -> HttpResponse {
        if !host_is_loopback(request.header("host"), self.port) {
            return HttpResponse::error(400, "This wallet only answers requests addressed to loopback.");
        }
        if request.method == "POST" && !origin_is_loopback(request.header("origin"), self.port) {
            return HttpResponse::error(403, "Cross-origin form submissions are refused.");
        }

        let (path, query) = match request.path.split_once('?') {
            Some((path, query)) => (path, query),
            None => (request.path.as_str(), ""),
        };
        let method = request.method.as_str();

        if method == "GET" && path == "/" {
            return HttpResponse::redirect(if self.authed(request) { "/wallet" } else { "/unlock" });
        }
        if path == "/unlock" {
            return match method {
                "GET" => {
                    if self.authed(request) {
                        HttpResponse::redirect("/wallet")
                    } else {
                        self.page_unlock(None)
                    }
                }
                "POST" => self.post_unlock(request),
                _ => HttpResponse::error(405, "Method not allowed."),
            };
        }
        if !self.authed(request) {
            return HttpResponse::redirect("/unlock");
        }
        if method == "POST" && !self.csrf_ok(request) {
            return HttpResponse::error(400, "Missing or stale form token. Reload the page and try again.");
        }
        if method == "POST" && self.read_only() && path != "/lock" {
            // The decoy session must not write. Word the refusal as a property of
            // the file, not of a mode, because a mode with a name is a tell.
            let target = match path {
                value if value.starts_with("/credentials") => "/credentials",
                value if value.starts_with("/contexts") => "/contexts",
                value if value.starts_with("/request") => "/request",
                value if value.starts_with("/presentations") => "/presentations",
                value if value.starts_with("/location") => "/location",
                value if value.starts_with("/safety") => "/safety",
                value if value.starts_with("/backup") => "/backup",
                _ => "/wallet",
            };
            self.flash.push(
                "The vault file is open without write access. Nothing was changed.".to_string(),
            );
            return HttpResponse::redirect(target);
        }

        match (method, path) {
            ("GET", "/wallet") => self.page_wallet(),
            ("GET", "/credentials") => self.page_credentials(),
            ("GET", "/credentials/new") => self.page_new_credential(),
            ("POST", "/credentials/issue") => self.post_issue(request),
            ("GET", "/credentials/claims") => self.page_claims_confirm(query),
            ("POST", "/credentials/reveal") => self.post_reveal_claims(request),
            ("GET", "/credentials/revoke") => self.page_revoke_confirm(query),
            ("POST", "/credentials/revoke") => self.post_revoke(request),
            ("GET", "/contexts") => self.page_contexts(),
            ("POST", "/contexts/present") => self.post_context_present(request),
            ("GET", "/request") => self.page_request_form(),
            ("POST", "/request") => self.post_request(request),
            ("GET", "/request/view") => self.page_request_view(query),
            ("POST", "/request/present") => self.post_request_present(request),
            ("GET", "/presentations") => self.page_presentations(),
            ("GET", "/presentations/view") => self.page_presentation_view(query),
            ("POST", "/presentations/verify") => self.post_presentation_verify(request),
            ("GET", "/audit") => self.page_audit(),
            ("GET", "/status") => self.page_status(),
            ("GET", "/location") => self.page_location(),
            ("POST", "/location/fog") => self.post_fog(request),
            ("POST", "/location/blindzone") => self.post_blind_zone(request),
            ("GET", "/safety") => self.page_safety(),
            ("POST", "/safety/checkin") => self.post_checkin(),
            ("POST", "/safety/distress") => self.post_distress(request),
            ("POST", "/safety/will") => self.post_will(request),
            ("GET", "/safety/will/trigger") => self.page_will_trigger(),
            ("POST", "/safety/will/trigger") => self.post_will_trigger(),
            ("POST", "/safety/recover") => self.post_recover(request),
            ("GET", "/events") => self.page_events(),
            ("GET", "/backup") => self.page_backup(),
            ("GET", "/backup/download") => self.get_backup_download(),
            ("POST", "/backup/import") => self.post_backup_import(request),
            ("POST", "/backup/passphrase") => self.post_change_passphrase(request),
            ("GET", "/docs") => self.page_docs(),
            ("POST", "/lock") => self.post_lock(),
            _ => HttpResponse::error(404, "No such page."),
        }
    }

    fn authed(&self, request: &HttpRequest) -> bool {
        match (self.session.as_deref(), request.cookie("dv_session")) {
            (Some(expected), Some(actual)) => {
                ct_eq(expected, &actual) && self.engine.is_some() && !self.passphrase.is_empty()
            }
            _ => false,
        }
    }

    fn csrf_ok(&self, request: &HttpRequest) -> bool {
        let form = request.form();
        matches!(
            form.get("csrf"),
            Some(value) if !self.csrf.is_empty() && ct_eq(self.csrf.as_str(), value)
        )
    }

    fn engine(&self) -> &Engine {
        self.engine
            .as_ref()
            .expect("engine is present whenever a page is rendered")
    }

    fn engine_mut(&mut self) -> &mut Engine {
        self.engine
            .as_mut()
            .expect("engine is present whenever a mutation runs")
    }

    fn read_only(&self) -> bool {
        self.duress_session
    }

    fn persist(&mut self) -> Result<(), String> {
        if self.duress_session {
            // The decoy is a separate vault file. Leave both files untouched.
            return Ok(());
        }
        let passphrase = self.passphrase.clone();
        let path = self.vault_path.clone();
        // Quiet export: a save is not a backup the user asked for, and the log is
        // stored inside the file, so a log line here would arrive one write late.
        let engine = self.engine.as_ref().ok_or("no vault is open")?;
        let blob = engine.export_vault_quiet(&passphrase)?;
        write_atomic(&path, &blob)
    }

    fn take_flash(&mut self) -> String {
        if self.flash.is_empty() {
            return String::new();
        }
        let mut html = String::from("<ul>\n");
        for message in self.flash.drain(..) {
            html.push_str(&format!("<li>{}</li>\n", esc(&message)));
        }
        html.push_str("</ul>\n");
        html
    }

    fn page_unlock(&mut self, error: Option<String>) -> HttpResponse {
        let creating = !self.vault_path.exists();
        let flash = self.take_flash();
        HttpResponse::with_status(
            200,
            shell(
                if creating { "Create wallet" } else { "Unlock" },
                "",
                &flash,
                &render_unlock(&self.login_token, creating, error.as_deref()),
            ),
        )
    }

    fn post_unlock(&mut self, request: &HttpRequest) -> HttpResponse {
        let form = request.form();
        if !matches!(form.get("login"), Some(value) if ct_eq(&self.login_token, value)) {
            return HttpResponse::error(400, "Stale unlock form. Reload the page.");
        }
        let passphrase = form.value("passphrase");
        if passphrase.is_empty() {
            return self.page_unlock(Some("A passphrase is required.".to_string()));
        }
        if self.vault_path.exists() {
            let blob = match std::fs::read_to_string(&self.vault_path) {
                Ok(blob) => blob,
                Err(error) => {
                    return self.page_unlock(Some(format!(
                        "Cannot read {}: {}",
                        self.vault_path.display(),
                        error
                    )))
                }
            };
            // Both files are read and both passphrases are tried every time, so a
            // real unlock, a decoy unlock, and a vault with no decoy all pay the
            // same key-derivation cost. That is what hides whether a second vault
            // exists from someone holding the keyboard. The two vaults hold
            // different amounts of data, so validation after a match costs slightly
            // more for the larger one, and the files themselves are right there on
            // disk for anyone who can list the folder.
            let decoy_blob = decrypt_probe_blob(&self.decoy_path);
            let mut candidate = Engine::new();
            let real_ok = candidate.import_vault_quiet(blob.trim(), &passphrase);
            let mut decoy = Engine::new();
            let decoy_ok = decoy.import_vault_quiet(decoy_blob.trim(), &passphrase);
            if real_ok && decoy_ok {
                // The same passphrase opened both files. That happens when one file
                // is a copy of the other, and guessing which is the real one would
                // either write a decoy over the real vault or show the real vault in
                // a session that thinks it cannot write.
                std::thread::sleep(std::time::Duration::from_millis(250));
                return self.page_unlock(Some(
                    "That passphrase opened more than one vault file in this folder, so nothing \
                     was opened. Move the extra file out of the folder and try again."
                        .to_string(),
                ));
            }
            if real_ok {
                self.engine = Some(candidate);
                self.duress_session = false;
            } else if decoy_ok {
                self.engine = Some(decoy);
                self.duress_session = true;
            } else {
                std::thread::sleep(std::time::Duration::from_millis(250));
                return self.page_unlock(Some(
                    "That passphrase did not unlock the vault.".to_string(),
                ));
            }
            self.passphrase = passphrase;
        } else {
            let confirm = form.value("confirm");
            if passphrase.len() < 8 {
                return self.page_unlock(Some(
                    "Use at least 8 characters for the vault passphrase.".to_string(),
                ));
            }
            if passphrase != confirm {
                return self.page_unlock(Some("The two passphrases do not match.".to_string()));
            }
            let alternate = form.value("alternate");
            if !alternate.is_empty() {
                if alternate.len() < 8 {
                    return self.page_unlock(Some(
                        "The second passphrase needs at least 8 characters.".to_string(),
                    ));
                }
                if alternate == passphrase {
                    return self.page_unlock(Some(
                        "Use a different passphrase for the second vault.".to_string(),
                    ));
                }
            }
            // Creating a fresh vault beside an existing second vault file is the one
            // path that could invert the mapping: typing the alternate passphrase in
            // the normal field would make it a real vault and orphan the decoy.
            if self.decoy_path.exists() {
                let existing = std::fs::read_to_string(&self.decoy_path).unwrap_or_default();
                if !looks_like_vault_blob(&existing) {
                    return self.page_unlock(Some(format!(
                        "The file at {} is not a readable vault, so a new vault was not created. \
                         Move that file out of this folder and try again.",
                        self.decoy_path.display()
                    )));
                }
                let mut real_probe = Engine::new();
                if real_probe.import_vault_quiet(existing.trim(), &passphrase) {
                    return self.page_unlock(Some(
                        "That passphrase opens the second vault file in this folder. Put it in \
                         the second passphrase field to replace that file, or move the file out \
                         of this folder first."
                            .to_string(),
                    ));
                }
                let alternate_opens = {
                    let mut decoy_probe = Engine::new();
                    !alternate.is_empty()
                        && decoy_probe.import_vault_quiet(existing.trim(), &alternate)
                };
                if !alternate_opens {
                    // Losing the second vault means losing the passphrase that opens
                    // it, so this is never overwritten on a guess.
                    return self.page_unlock(Some(format!(
                        "A second vault file already exists at {}. Enter the passphrase that \
                         opens it in the second passphrase field, or move that file out of this \
                         folder first.",
                        self.decoy_path.display()
                    )));
                }
            }
            self.engine = Some(Engine::new());
            self.passphrase = passphrase.clone();
            if let Err(error) = self.persist() {
                self.engine = None;
                self.passphrase.clear();
                return self.page_unlock(Some(format!("Cannot create the vault: {}", error)));
            }
            if !alternate.is_empty() {
                let decoy_blob = match Engine::new_decoy().export_vault(&alternate) {
                    Ok(blob) => blob,
                    Err(error) => {
                        return self.page_unlock(Some(format!(
                            "Cannot create the second vault: {}",
                            error
                        )))
                    }
                };
                if let Err(error) = write_atomic(&self.decoy_path, &decoy_blob) {
                    // The main vault is already on disk, so this session must not
                    // stay in memory pretending creation failed outright.
                    self.engine = None;
                    self.passphrase.clear();
                    return self.page_unlock(Some(format!(
                        "The main vault was created, but the second vault could not be \
                         written: {}. Unlock with the main passphrase and set a second one \
                         later.",
                        error
                    )));
                }
            }
        }
        self.session = Some(random_hex(32));
        self.csrf = random_hex(32);
        self.verdicts.clear();
        self.flash.push("Vault unlocked.".to_string());
        HttpResponse::redirect("/wallet").with_cookie(format!(
            "dv_session={}; Path=/; HttpOnly; SameSite=Strict",
            self.session.clone().unwrap_or_default()
        ))
    }

    fn post_lock(&mut self) -> HttpResponse {
        if let Err(error) = self.persist() {
            self.flash.push(error);
        }
        self.engine = None;
        self.passphrase.clear();
        self.duress_session = false;
        self.session = None;
        self.csrf.clear();
        self.verdicts.clear();
        HttpResponse::redirect("/unlock").with_cookie(
            "dv_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0".to_string(),
        )
    }

    fn page_wallet(&mut self) -> HttpResponse {
        let flash = self.take_flash();
        let body = render_wallet(self.engine(), &self.csrf);
        HttpResponse::html(shell("Wallet", &nav(), &flash, &body))
    }

    fn page_credentials(&mut self) -> HttpResponse {
        let flash = self.take_flash();
        let body = render_credentials(self.engine());
        HttpResponse::html(shell("Credentials", &nav(), &flash, &body))
    }

    fn page_new_credential(&mut self) -> HttpResponse {
        let flash = self.take_flash();
        let body = render_new_credential(&self.csrf);
        HttpResponse::html(shell("Issue a credential", &nav(), &flash, &body))
    }

    fn post_issue(&mut self, request: &HttpRequest) -> HttpResponse {
        let form = request.form();
        let cred_type = form.value("type");
        let issuer = form.value("issuer");
        let claims = form.value("claims");
        let age = match form.value("age").as_str() {
            "" => None,
            value => match value.parse::<u32>() {
                Ok(age) => Some(age),
                Err(_) => {
                    self.flash.push("Age must be a non-negative integer.".to_string());
                    return HttpResponse::redirect("/credentials/new");
                }
            },
        };
        if cred_type.is_empty() || issuer.is_empty() {
            self.flash
                .push("Credential type and issuer are required.".to_string());
            return HttpResponse::redirect("/credentials/new");
        }
        match self
            .engine_mut()
            .issue_credential(&cred_type, &issuer, &claims, age)
        {
            Ok(id) => self.flash.push(format!("Issued {}.", id)),
            Err(error) => self.flash.push(format!("Issue failed: {}", error)),
        }
        if let Err(error) = self.persist() {
            self.flash.push(error);
        }
        HttpResponse::redirect("/credentials")
    }

    fn page_claims_confirm(&mut self, query: &str) -> HttpResponse {
        let flash = self.take_flash();
        let id = query_param(query, "id").unwrap_or_default();
        let credential = self
            .engine()
            .snapshot()
            .credentials
            .into_iter()
            .find(|credential| credential.id == id);
        let credential = match credential {
            Some(credential) => credential,
            None => return HttpResponse::error(404, "Credential not found."),
        };
        let body = format!(
            "<p>Show claims for <code>{}</code> ({})?</p>\
             <p>Anyone who can see this screen will be able to read these values. \
             In a shared room, a partner, family member, or border officer may be watching. \
             Do not continue unless you want those values visible now.</p>\
             <form method=\"post\" action=\"/credentials/reveal\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
             <input type=\"hidden\" name=\"id\" value=\"{}\">\
             <input type=\"submit\" value=\"Show claims on this screen\">\
             </form>\
             <p><a href=\"/credentials\">Cancel</a></p>",
            esc(&credential.id),
            esc(&credential.cred_type),
            esc(&self.csrf),
            esc(&credential.id)
        );
        HttpResponse::html(shell("Show claims", &nav(), &flash, &body))
    }

    fn post_reveal_claims(&mut self, request: &HttpRequest) -> HttpResponse {
        let form = request.form();
        let id = form.value("id");
        let credential = self
            .engine()
            .snapshot()
            .credentials
            .into_iter()
            .find(|credential| credential.id == id);
        let credential = match credential {
            Some(credential) => credential,
            None => return HttpResponse::error(404, "Credential not found."),
        };
        let claims = serde_json::to_string_pretty(&credential.claims).unwrap_or_default();
        let body = format!(
            "<p>Claims for <code>{}</code>. These are now visible on this screen.</p>\
             <pre>{}</pre>\
             <p><a href=\"/credentials\">Return to credentials</a></p>",
            esc(&credential.id),
            esc(&claims)
        );
        let flash = self.take_flash();
        HttpResponse::html(shell("Credential claims", &nav(), &flash, &body))
    }

    fn page_revoke_confirm(&mut self, query: &str) -> HttpResponse {
        let flash = self.take_flash();
        let id = query_param(query, "id").unwrap_or_default();
        let credential = self
            .engine()
            .snapshot()
            .credentials
            .into_iter()
            .find(|credential| credential.id == id);
        let credential = match credential {
            Some(credential) => credential,
            None => return HttpResponse::error(404, "Credential not found."),
        };
        let body = format!(
            "<p>Revoke <code>{}</code> ({})?</p>\
             <p>The credential stays in the vault but every future presentation will fail \
             the status check until a new credential is issued. This cannot be undone.</p>\
             <form method=\"post\" action=\"/credentials/revoke\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
             <input type=\"hidden\" name=\"id\" value=\"{}\">\
             <input type=\"submit\" value=\"Revoke permanently\">\
             </form>\
             <p><a href=\"/credentials\">Cancel</a></p>",
            esc(&credential.id),
            esc(&credential.cred_type),
            esc(&self.csrf),
            esc(&credential.id)
        );
        HttpResponse::html(shell("Revoke credential", &nav(), &flash, &body))
    }

    fn post_revoke(&mut self, request: &HttpRequest) -> HttpResponse {
        let form = request.form();
        let id = form.value("id");
        match self.engine_mut().revoke_credential(&id) {
            Ok(()) => self.flash.push(format!("Revoked {}.", id)),
            Err(error) => self.flash.push(format!("Revoke failed: {}", error)),
        }
        if let Err(error) = self.persist() {
            self.flash.push(error);
        }
        HttpResponse::redirect("/credentials")
    }

    fn page_contexts(&mut self) -> HttpResponse {
        let flash = self.take_flash();
        let body = render_contexts(self.engine(), &self.csrf);
        HttpResponse::html(shell("Identity wardrobe", &nav(), &flash, &body))
    }

    fn post_context_present(&mut self, request: &HttpRequest) -> HttpResponse {
        let form = request.form();
        let context_id = form.value("context");
        let presentation = match self.engine_mut().context_presentation(&context_id) {
            Ok((presentation, _, _)) => presentation,
            Err(error) => {
                self.flash.push(format!("Presentation failed: {}", error));
                return HttpResponse::redirect("/contexts");
            }
        };
        match self.engine_mut().verify_presentation(&presentation.id) {
            Ok((valid, checks)) => {
                self.verdicts
                    .insert(presentation.id.clone(), (valid, checks));
            }
            Err(error) => self
                .flash
                .push(format!("The self-check did not run: {}", error)),
        }
        if let Err(error) = self.persist() {
            self.flash.push(error);
        }
        HttpResponse::redirect(&format!(
            "/presentations/view?id={}",
            percent_encode(&presentation.id)
        ))
    }

    fn page_request_form(&mut self) -> HttpResponse {
        let flash = self.take_flash();
        let body = render_request_form(self.engine(), &self.csrf);
        HttpResponse::html(shell("New request", &nav(), &flash, &body))
    }

    fn post_request(&mut self, request: &HttpRequest) -> HttpResponse {
        let form = request.form();
        let scenario = form.value("scenario");
        let verifier_name = form.value("verifier");
        let verifier_did = form.value("verifier_did");
        let lines: Vec<String> = form
            .value("propositions")
            .lines()
            .map(|line| line.trim().to_string())
            .filter(|line| !line.is_empty())
            .collect();
        if scenario.is_empty() || verifier_name.is_empty() || verifier_did.is_empty() {
            return HttpResponse::error(400, "Scenario, verifier name, and verifier DID are required.");
        }
        if lines.is_empty() || lines.len() > 5 {
            return HttpResponse::error(400, "Give between one and five propositions, one per line.");
        }
        let mut propositions = Vec::new();
        for line in lines {
            let mut parts = line.splitn(3, '|');
            let credential_type = parts.next().unwrap_or("").trim().to_string();
            let predicate = parts.next().unwrap_or("").trim().to_string();
            let mode = parts.next().unwrap_or("").trim().to_string();
            if credential_type.is_empty() || predicate.is_empty() {
                return HttpResponse::error(400, "Each proposition needs Type|predicate|mode.");
            }
            if !matches!(mode.as_str(), "zkp" | "pseudonymous" | "sdjwt") {
                return HttpResponse::error(
                    400,
                    "Mode must be zkp, pseudonymous, or sdjwt.",
                );
            }
            propositions.push((credential_type, predicate, mode));
        }
        let request = self
            .engine_mut()
            .create_request(&scenario, &verifier_name, &verifier_did, propositions);
        if let Err(error) = self.persist() {
            self.flash.push(error);
        }
        HttpResponse::redirect(&format!(
            "/request/view?id={}",
            percent_encode(&request.id)
        ))
    }

    fn page_request_view(&mut self, query: &str) -> HttpResponse {
        let flash = self.take_flash();
        let id = query_param(query, "id").unwrap_or_default();
        let body = render_request_result(self.engine(), &id, &self.csrf);
        HttpResponse::html(shell("Request findings", &nav(), &flash, &body))
    }

    fn post_request_present(&mut self, request: &HttpRequest) -> HttpResponse {
        let form = request.form();
        let id = form.value("request");
        let presentation = match self.engine_mut().present(&id) {
            Ok(presentation) => presentation,
            Err(error) => {
                self.flash.push(format!("Presentation failed: {}", error));
                return HttpResponse::redirect(&format!(
                    "/request/view?id={}",
                    percent_encode(&id)
                ));
            }
        };
        match self.engine_mut().verify_presentation(&presentation.id) {
            Ok((valid, checks)) => {
                self.verdicts
                    .insert(presentation.id.clone(), (valid, checks));
            }
            Err(error) => self
                .flash
                .push(format!("The self-check did not run: {}", error)),
        }
        if let Err(error) = self.persist() {
            self.flash.push(error);
        }
        HttpResponse::redirect(&format!(
            "/presentations/view?id={}",
            percent_encode(&presentation.id)
        ))
    }

    fn page_presentations(&mut self) -> HttpResponse {
        let flash = self.take_flash();
        let body = render_presentations(self.engine(), &self.csrf);
        HttpResponse::html(shell("Presentations", &nav(), &flash, &body))
    }

    fn page_presentation_view(&mut self, query: &str) -> HttpResponse {
        let flash = self.take_flash();
        let id = query_param(query, "id").unwrap_or_default();
        let verdict = self.verdicts.get(&id).cloned();
        match self.engine().presentation_detail(&id) {
            Some(presentation) => {
                let pretty = serde_json::to_string_pretty(&presentation).unwrap_or_default();
                let mut body = String::new();
                if let Some((valid, checks)) = verdict {
                    body.push_str(&render_verdict(valid, &checks));
                }
                body.push_str(&format!(
                    "<p><code>{}</code></p>\
                     <form method=\"post\" action=\"/presentations/verify\">\
                     <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
                     <input type=\"hidden\" name=\"id\" value=\"{}\">\
                     <input type=\"submit\" value=\"Run local self-check\">\
                     </form>\
                     <h2>Presentation record</h2>\
                     <pre>{}</pre>",
                    esc(&presentation.id),
                    esc(&self.csrf),
                    esc(&presentation.id),
                    esc(&pretty)
                ));
                HttpResponse::html(shell("Presentation record", &nav(), &flash, &body))
            }
            None => HttpResponse::error(404, "Presentation not found."),
        }
    }

    fn post_presentation_verify(&mut self, request: &HttpRequest) -> HttpResponse {
        let form = request.form();
        let id = form.value("id");
        match self.engine_mut().verify_presentation(&id) {
            Ok((valid, checks)) => {
                self.verdicts.insert(id.clone(), (valid, checks));
            }
            Err(error) => self.flash.push(format!("Self-check failed: {}", error)),
        }
        if let Err(error) = self.persist() {
            self.flash.push(error);
        }
        HttpResponse::redirect(&format!(
            "/presentations/view?id={}",
            percent_encode(&id)
        ))
    }

    fn page_audit(&mut self) -> HttpResponse {
        let flash = self.take_flash();
        let audit = self.engine().export_audit();
        let valid = self.engine().consent_chain_valid();
        let body = format!(
            "<p>Chain valid: <strong>{}</strong>. The chain is HMAC-keyed with a key inside \
             this vault, so editing a receipt without the key breaks it. It is not a \
             third-party proof.</p>\
             <pre>{}</pre>",
            if valid { "yes" } else { "NO" },
            esc(&audit)
        );
        HttpResponse::html(shell("Consent ledger", &nav(), &flash, &body))
    }

    fn page_status(&mut self) -> HttpResponse {
        let flash = self.take_flash();
        let mut body = String::from(
            "<p>Status lists live in this vault. Revocation is checked locally; no issuer \
             is contacted.</p><table border=\"1\" cellpadding=\"4\">\n\
             <tr><th>List</th><th>Issuer</th><th>Version</th><th>Bits</th><th>Revoked</th></tr>\n",
        );
        for list in self.engine().status_summaries() {
            body.push_str(&format!(
                "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
                esc(&list.id),
                esc(&list.issuer),
                list.version,
                list.total,
                list.revoked
            ));
        }
        body.push_str("</table>\n");
        HttpResponse::html(shell("Status lists", &nav(), &flash, &body))
    }

    fn page_location(&mut self) -> HttpResponse {
        let flash = self.take_flash();
        let mut body = format!(
            "<h2>Fog a location</h2>\
             <p>Returns a geohash and a distance bucket. \
             Inside a blind zone only a coarse region prefix is returned.</p>\
             <form method=\"post\" action=\"/location/fog\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
             <p><label for=\"lat\">Latitude</label> <input id=\"lat\" name=\"lat\" value=\"31.2304\" size=\"12\"></p>\
             <p><label for=\"lon\">Longitude</label> <input id=\"lon\" name=\"lon\" value=\"121.4737\" size=\"12\"></p>\
             <p><label for=\"hint\">Verifier hint</label> <input id=\"hint\" name=\"hint\" value=\"did:web:clinic.example.org:issuer\" size=\"48\"></p>\
             <p><input type=\"submit\" value=\"Fog location\"></p>\
             </form>",
            esc(&self.csrf)
        );
        body.push_str(
            "<h2>Blind zones</h2>\n<table border=\"1\" cellpadding=\"4\">\n\
             <tr><th>Name</th><th>Latitude</th><th>Longitude</th><th>Radius (m)</th></tr>\n",
        );
        for zone in self.engine().blind_zones() {
            body.push_str(&format!(
                "<tr><td>{}</td><td>{:.4}</td><td>{:.4}</td><td>{:.0}</td></tr>\n",
                esc(&zone.name),
                zone.lat,
                zone.lon,
                zone.radius_meters
            ));
        }
        body.push_str("</table>\n");
        body.push_str(&format!(
            "<h2>Add a blind zone</h2>\
             <form method=\"post\" action=\"/location/blindzone\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
             <p><label for=\"zname\">Name</label> <input id=\"zname\" name=\"name\" size=\"24\"></p>\
             <p><label for=\"zlat\">Latitude</label> <input id=\"zlat\" name=\"lat\" size=\"12\"></p>\
             <p><label for=\"zlon\">Longitude</label> <input id=\"zlon\" name=\"lon\" size=\"12\"></p>\
             <p><label for=\"zradius\">Radius in meters</label> <input id=\"zradius\" name=\"radius\" size=\"12\"></p>\
             <p><input type=\"submit\" value=\"Add blind zone\"></p>\
             </form>",
            esc(&self.csrf)
        ));
        HttpResponse::html(shell("Location fog", &nav(), &flash, &body))
    }

    fn post_fog(&mut self, request: &HttpRequest) -> HttpResponse {
        let form = request.form();
        let lat = match form.value("lat").parse::<f64>() {
            Ok(value) if value.is_finite() => value,
            _ => return HttpResponse::error(400, "Latitude must be a number."),
        };
        let lon = match form.value("lon").parse::<f64>() {
            Ok(value) if value.is_finite() => value,
            _ => return HttpResponse::error(400, "Longitude must be a number."),
        };
        let hint = form.value("hint");
        if hint.is_empty() {
            return HttpResponse::error(400, "A verifier hint is required.");
        }
        let result = self.engine_mut().fog_location(lat, lon, &hint);
        self.flash.push(format!(
            "Geohash {}, bucket {}, inside blind zone: {}",
            result.geohash, result.bucket, result.inside_blind_zone
        ));
        if let Err(error) = self.persist() {
            self.flash.push(error);
        }
        HttpResponse::redirect("/location")
    }

    fn post_blind_zone(&mut self, request: &HttpRequest) -> HttpResponse {
        let form = request.form();
        let name = form.value("name");
        let lat = form.value("lat").parse::<f64>().unwrap_or(f64::NAN);
        let lon = form.value("lon").parse::<f64>().unwrap_or(f64::NAN);
        let radius = form.value("radius").parse::<f64>().unwrap_or(f64::NAN);
        if name.is_empty() {
            return HttpResponse::error(400, "A blind zone needs a name.");
        }
        match self.engine_mut().add_blind_zone(&name, lat, lon, radius) {
            Ok(()) => {
                self.flash.push(format!("Blind zone \"{}\" added.", name));
                if let Err(error) = self.persist() {
                    self.flash.push(error);
                }
                HttpResponse::redirect("/location")
            }
            Err(error) => HttpResponse::error(400, &error),
        }
    }

    fn page_safety(&mut self) -> HttpResponse {
        let flash = self.take_flash();
        let body = render_safety(self.engine(), &self.csrf);
        HttpResponse::html(shell("Safety", &nav(), &flash, &body))
    }

    fn page_will_trigger(&mut self) -> HttpResponse {
        let flash = self.take_flash();
        let will = self.engine().will_detail();
        let overdue = self.engine().is_overdue();
        let body = format!(
            "<p>Triggering the will compares the last check-in against the configured interval. \
             Overdue now: <strong>{}</strong>.</p>\
             <p>Beneficiaries: {}. Credentials selected for release: {}. Biological family \
             excluded: {}. The release is a local payload in this prototype; nothing is sent.</p>\
             <form method=\"post\" action=\"/safety/will/trigger\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
             <input type=\"submit\" value=\"Trigger the will\">\
             </form>\
             <p><a href=\"/safety\">Cancel</a></p>",
            if overdue { "yes" } else { "no" },
            will.beneficiary_dids.len(),
            will.credential_ids.len(),
            if will.exclude_blood_family { "yes" } else { "no" },
            esc(&self.csrf)
        );
        HttpResponse::html(shell("Trigger the digital will", &nav(), &flash, &body))
    }

    fn post_checkin(&mut self) -> HttpResponse {
        self.engine_mut().check_in();
        self.flash.push("Check-in recorded.".to_string());
        if let Err(error) = self.persist() {
            self.flash.push(error);
        }
        HttpResponse::redirect("/safety")
    }

    fn post_distress(&mut self, request: &HttpRequest) -> HttpResponse {
        let form = request.form();
        let lat = form.value("lat").parse::<f64>().unwrap_or(31.2304);
        let lon = form.value("lon").parse::<f64>().unwrap_or(121.4737);
        let packets = self.engine_mut().distress_packet(lat, lon);
        for packet in packets {
            self.flash.push(format!(
                "Held for {} at geohash {} (bucket {}). Nothing was sent: this prototype has no \
                 delivery path, so call your contact yourself.",
                packet.recipient_label, packet.fogged_geohash, packet.bucket
            ));
        }
        if let Err(error) = self.persist() {
            self.flash.push(error);
        }
        HttpResponse::redirect("/safety")
    }

    fn post_will(&mut self, request: &HttpRequest) -> HttpResponse {
        let form = request.form();
        let selected = form.all("credential");
        let message = form.value("message");
        let exclude = form.has("exclude_blood_family");
        match self
            .engine_mut()
            .configure_will(&message, exclude, &selected)
        {
            Ok(()) => self.flash.push(format!(
                "Will enabled for {} selected credential(s).",
                selected.len()
            )),
            Err(error) => self.flash.push(format!("Will not enabled: {}", error)),
        }
        if let Err(error) = self.persist() {
            self.flash.push(error);
        }
        HttpResponse::redirect("/safety")
    }

    fn post_will_trigger(&mut self) -> HttpResponse {
        match self.engine_mut().trigger_will() {
            Ok(_) => self.flash.push(
                "The dead-man switch conditions are met locally. No payload was built and \
                 nothing was sent. Contact your chosen person yourself if you need help."
                    .to_string(),
            ),
            Err(error) => self.flash.push(format!("Will stays sealed: {}", error)),
        }
        if let Err(error) = self.persist() {
            self.flash.push(error);
        }
        HttpResponse::redirect("/safety")
    }

    fn post_recover(&mut self, request: &HttpRequest) -> HttpResponse {
        let form = request.form();
        let shares = form.all("share");
        match self.engine_mut().recover_with_guardians(&shares) {
            Ok(did) => self.flash.push(format!(
                "Recovery succeeded. Root identity {} restored.",
                did
            )),
            Err(error) => self.flash.push(format!("Recovery failed: {}", error)),
        }
        if let Err(error) = self.persist() {
            self.flash.push(error);
        }
        HttpResponse::redirect("/safety")
    }

    fn page_events(&mut self) -> HttpResponse {
        let flash = self.take_flash();
        let mut body = String::from(
            "<table border=\"1\" cellpadding=\"4\">\n\
             <tr><th>Time</th><th>Type</th><th>Message</th></tr>\n",
        );
        for event in self.engine().events(80) {
            body.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td></tr>\n",
                esc(&event.time),
                esc(&event.event_type),
                esc(&event.message)
            ));
        }
        body.push_str("</table>\n");
        HttpResponse::html(shell("Event log", &nav(), &flash, &body))
    }

    fn page_backup(&mut self) -> HttpResponse {
        let flash = self.take_flash();
        if self.read_only() {
            return HttpResponse::html(shell(
                "Backup",
                &nav(),
                &flash,
                "<p>The vault file is open without write access, so export, restore, and \
                 passphrase changes are unavailable.</p><p><a href=\"/wallet\">Return to the \
                 wallet</a></p>",
            ));
        }
        let body = format!(
            "<h2>Download an encrypted copy</h2>\
             <p><a href=\"/backup/download\">Download the encrypted vault</a>. \
             It is AES-256-GCM under the current passphrase. There is no plaintext export.</p>\
             <h2>Restore from a backup</h2>\
             <p>Restoring replaces the entire vault in this session and on disk.</p>\
             <form method=\"post\" action=\"/backup/import\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
             <p><label for=\"blob\">Backup blob</label><br>\
             <textarea id=\"blob\" name=\"blob\" rows=\"6\" cols=\"80\"></textarea></p>\
             <p><label for=\"import_pass\">Passphrase of that backup</label> \
             <input id=\"import_pass\" name=\"passphrase\" type=\"password\" size=\"40\"></p>\
             <p><input type=\"submit\" value=\"Restore backup\"></p>\
             </form>\
             <h2>Change the vault passphrase</h2>\
             <form method=\"post\" action=\"/backup/passphrase\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
             <p><label for=\"current_pass\">Current passphrase</label> \
             <input id=\"current_pass\" name=\"current\" type=\"password\" size=\"40\"></p>\
             <p><label for=\"new_pass\">New passphrase</label> \
             <input id=\"new_pass\" name=\"new\" type=\"password\" size=\"40\"></p>\
             <p><label for=\"confirm_pass\">Repeat it</label> \
             <input id=\"confirm_pass\" name=\"confirm\" type=\"password\" size=\"40\"></p>\
             <p><input type=\"submit\" value=\"Change passphrase\"></p>\
             </form>",
            esc(&self.csrf),
            esc(&self.csrf)
        );
        HttpResponse::html(shell("Backup", &nav(), &flash, &body))
    }

    fn get_backup_download(&mut self) -> HttpResponse {
        if self.read_only() {
            let flash = self.take_flash();
            return HttpResponse::html(shell(
                "Backup",
                &nav(),
                &flash,
                "<p>The vault file is open without write access, so there is no copy to \
                 download.</p><p><a href=\"/wallet\">Return to the wallet</a></p>",
            ));
        }
        let passphrase = self.passphrase.clone();
        let blob = match self.engine().export_vault_quiet(&passphrase) {
            Ok(blob) => blob,
            Err(error) => return HttpResponse::error(500, &error),
        };
        HttpResponse {
            status: 200,
            headers: vec![
                (
                    "Content-Type".to_string(),
                    "application/json; charset=utf-8".to_string(),
                ),
                (
                    "Content-Disposition".to_string(),
                    "attachment; filename=\"deathvalley-vault.json\"".to_string(),
                ),
                ("Cache-Control".to_string(), "no-store".to_string()),
                ("X-Content-Type-Options".to_string(), "nosniff".to_string()),
            ],
            body: blob,
        }
    }

    fn post_backup_import(&mut self, request: &HttpRequest) -> HttpResponse {
        let form = request.form();
        let blob = form.value("blob");
        let passphrase = form.value("passphrase");
        if blob.is_empty() || passphrase.is_empty() {
            return HttpResponse::error(400, "Both the backup blob and its passphrase are required.");
        }
        match self.engine_mut().restore_vault(&blob, &passphrase) {
            Ok(()) => {}
            Err(error) => return HttpResponse::error(400, &format!("Restore refused: {}", error)),
        }
        if let Err(error) = self.persist() {
            return HttpResponse::error(500, &error);
        }
        self.flash
            .push("Backup restored and re-encrypted under the current passphrase.".to_string());
        HttpResponse::redirect("/wallet")
    }

    fn post_change_passphrase(&mut self, request: &HttpRequest) -> HttpResponse {
        let form = request.form();
        // Without this, anyone at an unlocked session can re-key the vault and
        // lock its owner out of her own file. That is the coercion case. The
        // check opens the file, so a wrong guess costs the same PBKDF2 work as an
        // unlock rather than a string compare.
        let current = form.value("current");
        let blob = match std::fs::read_to_string(&self.vault_path) {
            Ok(blob) => blob,
            Err(error) => {
                return HttpResponse::error(
                    500,
                    &format!("The vault file cannot be read, so nothing was changed: {}", error),
                )
            }
        };
        if !Engine::new().import_vault_quiet(blob.trim(), &current) {
            std::thread::sleep(std::time::Duration::from_millis(250));
            return HttpResponse::error(
                400,
                "The current passphrase is wrong, so nothing was changed.",
            );
        }
        let new = form.value("new");
        let confirm = form.value("confirm");
        if new.len() < 8 {
            return HttpResponse::error(400, "Use at least 8 characters.");
        }
        if new != confirm {
            return HttpResponse::error(400, "The two passphrases do not match.");
        }
        if self.decoy_path.exists() {
            let decoy_blob = match std::fs::read_to_string(&self.decoy_path) {
                Ok(blob) => blob,
                Err(_) => {
                    return HttpResponse::error(
                        400,
                        "The second vault file cannot be read, so the passphrase was not changed.",
                    )
                }
            };
            // The session holds the real passphrase, never the alternate one, so the
            // only useful check is that the new passphrase does not open the second
            // file. If that file cannot be read at all, refuse rather than skip the
            // check and risk making the two passphrases collide.
            let mut probe = Engine::new();
            if probe.import_vault_quiet(decoy_blob.trim(), &new) {
                return HttpResponse::error(
                    400,
                    "That passphrase already opens the second vault. Choose another.",
                );
            }
        }
        let previous = std::mem::replace(&mut self.passphrase, new);
        match self.persist() {
            Ok(()) => self.flash.push("Passphrase changed and vault re-encrypted.".to_string()),
            Err(error) => {
                self.passphrase = previous;
                self.flash.push(format!(
                    "The passphrase was not changed: {}",
                    error
                ));
            }
        }
        HttpResponse::redirect("/backup")
    }

    fn page_docs(&mut self) -> HttpResponse {
        let flash = self.take_flash();
        HttpResponse::html(shell("Documentation", &nav(), &flash, &render_docs()))
    }
}

fn shell(title: &str, nav: &str, flash: &str, body: &str) -> String {
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <title>{} - DeathValley wallet</title>\n</head>\n<body>\n<h1>{}</h1>\n{}\n{}{}\
         <hr>\n<p>Local wallet. Issuers, status lists, and verifiers are simulated in this \
         process. Nothing here is a third-party attestation.</p>\n</body>\n</html>\n",
        esc(title),
        esc(title),
        nav,
        flash,
        body
    )
}

fn nav() -> String {
    "<p><a href=\"/wallet\">wallet</a> | <a href=\"/credentials\">credentials</a> | \
     <a href=\"/contexts\">wardrobe</a> | <a href=\"/request\">request</a> | \
     <a href=\"/presentations\">presentations</a> | <a href=\"/audit\">audit</a> | \
     <a href=\"/status\">status</a> | <a href=\"/location\">location</a> | \
     <a href=\"/safety\">safety</a> | <a href=\"/events\">events</a> | \
     <a href=\"/backup\">backup</a> | <a href=\"/docs\">docs</a></p>\n<hr>\n"
        .to_string()
}

fn write_atomic(path: &std::path::Path, contents: &str) -> Result<(), String> {
    use std::io::Write;
    // Append rather than replace the extension: `wallet` and `wallet.dv` would
    // otherwise share `wallet.dv.tmp` and overwrite each other's temp file.
    let mut temp = path.as_os_str().to_os_string();
    temp.push(".tmp");
    let temp = std::path::PathBuf::from(temp);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    // Only the owner may read the vault: the salt is in the clear, and a second
    // local account with read access gets an unlimited offline guessing oracle.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let written = (|| -> std::io::Result<()> {
        let mut file = options.open(&temp)?;
        file.write_all(contents.as_bytes())?;
        file.sync_all()
    })();
    if let Err(error) = written {
        let _ = std::fs::remove_file(&temp);
        return Err(format!("cannot write vault file: {}", error));
    }
    if let Err(error) = std::fs::rename(&temp, path) {
        let _ = std::fs::remove_file(&temp);
        return Err(format!("cannot replace vault file: {}", error));
    }
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => std::path::Path::new("."),
    };
    if let Ok(directory) = std::fs::File::open(parent) {
        let _ = directory.sync_all();
    }
    Ok(())
}

/// Compare two secrets without returning early on the first differing byte.
fn ct_eq(left: &str, right: &str) -> bool {
    let (left, right) = (left.as_bytes(), right.as_bytes());
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right) {
        difference |= a ^ b;
    }
    difference == 0
}

/// A well-formed vault blob that cannot decrypt to anything. It is tried when no
/// decoy file exists, so the unlock cost is the same whether or not one does.
fn placeholder_blob() -> String {
    format!(
        "{{\"ciphertext\":\"\",\"iv\":\"{}\",\"created\":\"1970-01-01T00:00:00.000Z\",\
         \"kind\":\"vault\",\"iterations\":600000}}",
        "0".repeat(56)
    )
}

/// The second vault lives in a dot-prefixed sibling named from the vault name, so a
/// directory listing does not announce that a panic vault exists. It is derived
/// from the path, so it is found again without storing the name.
fn decoy_path_for(vault_path: &std::path::Path) -> PathBuf {
    let parent = match vault_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let name = vault_path
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_default();
    let digest = sha256_hex(format!("deathvalley/decoy-path|{}", name).as_bytes());
    parent.join(format!(".{}.dv", digest.get(..12).unwrap_or(&digest)))
}

/// Only a blob that `decrypt_vault` can actually take to key derivation is worth
/// one. Anything else fails earlier and would make the probe cheaper than a real
/// vault, which is a stopwatch signal for whoever is watching the unlock.
fn looks_like_vault_blob(text: &str) -> bool {
    let value: serde_json::Value = match serde_json::from_str(text.trim()) {
        Ok(value) => value,
        Err(_) => return false,
    };
    let iv = value.get("iv").and_then(|item| item.as_str()).unwrap_or("");
    let ciphertext = value
        .get("ciphertext")
        .and_then(|item| item.as_str())
        .unwrap_or("");
    // The iteration count is read before the salt is derived, and a blob without
    // one is a legacy file that used 210_000 rounds.
    let iterations = value
        .get("iterations")
        .and_then(|item| item.as_u64())
        .unwrap_or(210_000);
    iv.len() == 56
        && iv.chars().all(|c| c.is_ascii_hexdigit())
        && ciphertext.len() >= 32
        && ciphertext.len() % 2 == 0
        && ciphertext.chars().all(|c| c.is_ascii_hexdigit())
        && (100_000..=2_400_000).contains(&iterations)
}

/// The blob to try as the second vault. A missing, unreadable, or malformed file
/// becomes the placeholder, so the unlock costs the same either way.
fn decrypt_probe_blob(path: &std::path::Path) -> String {
    std::fs::read_to_string(path)
        .ok()
        .filter(|text| looks_like_vault_blob(text))
        .unwrap_or_else(placeholder_blob)
}

fn esc(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(character),
        }
    }
    out
}

fn parse_form(body: &str) -> Form {
    let mut form = Form::default();
    for pair in body.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = match pair.split_once('=') {
            Some((key, value)) => (key, value),
            None => (pair, ""),
        };
        form.fields
            .push((percent_decode(key), percent_decode(value)));
    }
    form
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            b'%' if index + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(byte) => {
                        out.push(byte);
                        index += 3;
                    }
                    Err(_) => {
                        out.push(bytes[index]);
                        index += 1;
                    }
                }
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

fn query_param(query: &str, name: &str) -> Option<String> {
    let form = parse_form(query);
    form.get(name).map(str::to_string)
}

fn split_host_port(authority: &str) -> Option<(&str, Option<u16>)> {
    if authority.is_empty() {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = match tail {
            "" => None,
            _ => Some(tail.strip_prefix(':')?.parse::<u16>().ok()?),
        };
        return Some((host, port));
    }
    match authority.split_once(':') {
        Some((host, port)) if !host.is_empty() && !port.is_empty() => {
            Some((host, Some(port.parse::<u16>().ok()?)))
        }
        Some(_) => None,
        None => Some((authority, None)),
    }
}

fn ports_match(header_port: Option<u16>, server_port: Option<u16>) -> bool {
    match (header_port, server_port) {
        (_, None) => true,
        (Some(actual), Some(expected)) => actual == expected,
        // A header without a port means the scheme default. That can only be the
        // listener when the console happens to run on port 80.
        (None, Some(expected)) => expected == 80,
    }
}

fn host_is_loopback(host: Option<&str>, server_port: Option<u16>) -> bool {
    let host = match host {
        Some(value) => value,
        None => return false,
    };
    let (bare, header_port) = match split_host_port(host.trim()) {
        Some(pair) => pair,
        None => return false,
    };
    matches!(bare, "127.0.0.1" | "localhost" | "::1") && ports_match(header_port, server_port)
}

fn origin_is_loopback(origin: Option<&str>, server_port: Option<u16>) -> bool {
    let origin = match origin {
        Some(value) => value,
        None => return true,
    };
    let (scheme, rest) = match origin.split_once("://") {
        Some(pair) => pair,
        None => return false,
    };
    if scheme != "http" {
        return false;
    }
    let authority = rest.split('/').next().unwrap_or("");
    let (bare, header_port) = match split_host_port(authority) {
        Some(pair) => pair,
        None => return false,
    };
    matches!(bare, "127.0.0.1" | "localhost" | "::1") && ports_match(header_port, server_port)
}

fn percent_encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        let safe = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~');
        if safe {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{:02X}", byte));
        }
    }
    out
}

fn render_unlock(login_token: &str, creating: bool, error: Option<&str>) -> String {
    let mut body = String::new();
    if let Some(error) = error {
        body.push_str(&format!("<p><strong>{}</strong></p>\n", esc(error)));
    }
    if creating {
        body.push_str(
            "<p>No vault exists at the configured path. Choose a passphrase. It encrypts the \
             vault file. There is no recovery if you forget it: the guardian shares are stored \
             inside this vault, so they cannot open it from outside.</p>\n",
        );
    } else {
        body.push_str("<p>Enter the vault passphrase.</p>\n");
    }
    body.push_str(&format!(
        "<form method=\"post\" action=\"/unlock\">\
         <input type=\"hidden\" name=\"login\" value=\"{}\">\
         <p><label for=\"passphrase\">Passphrase</label> \
         <input id=\"passphrase\" name=\"passphrase\" type=\"password\" size=\"40\" autofocus></p>",
        esc(login_token)
    ));
    if creating {
        body.push_str(
            "<p><label for=\"confirm\">Repeat passphrase</label> \
             <input id=\"confirm\" name=\"confirm\" type=\"password\" size=\"40\"></p>\
             <p><label for=\"alternate\">Second passphrase (optional)</label> \
             <input id=\"alternate\" name=\"alternate\" type=\"password\" size=\"40\"></p>\
             <p>If a second encrypted file already exists in this folder, enter its passphrase \
             here. Entering it replaces that file, so anything in it is lost. Leave this empty \
             when no second file is present. This value is not derived from the first \
             passphrase.</p>",
        );
    }
    body.push_str("<p><input type=\"submit\" value=\"Unlock\"></p></form>\n");
    body.push_str(
        "<p>The interface has no CSS and no JavaScript on purpose. It is a local console, \
         not a public website.</p>\n",
    );
    body
}

fn render_wallet(engine: &Engine, csrf: &str) -> String {
    let snapshot = engine.snapshot();
    let mut body = String::new();
    body.push_str("<h2>Identity</h2>\n<table border=\"1\" cellpadding=\"4\">\n");
    for (label, value) in [
        ("Root DID", snapshot.root_did.clone()),
        ("Key version", snapshot.key_version.to_string()),
        ("DID document hash", snapshot.did_hash.clone()),
        ("Credentials", snapshot.credentials.len().to_string()),
        (
            "Revoked",
            snapshot
                .credentials
                .iter()
                .filter(|credential| credential.revoked)
                .count()
                .to_string(),
        ),
        ("Pairwise DIDs", snapshot.pairwise_count.to_string()),
        ("Consent receipts", snapshot.consent_count.to_string()),
        (
            "Ledger integrity",
            if snapshot.consent_chain_valid {
                "valid".to_string()
            } else {
                "BROKEN".to_string()
            },
        ),
        ("Guardian shares", snapshot.guardian_count.to_string()),
        (
            "Weekly quota",
            format!("{}/{}", snapshot.rate_spent, snapshot.rate_limit),
        ),
        (
            "Digital will",
            if snapshot.will_enabled {
                format!("enabled, {} credentials", snapshot.will_credential_count)
            } else {
                "not enabled".to_string()
            },
        ),
        ("Events", snapshot.event_count.to_string()),
    ] {
        body.push_str(&format!(
            "<tr><th align=\"left\">{}</th><td>{}</td></tr>\n",
            esc(label),
            esc(&value)
        ));
    }
    body.push_str("</table>\n");
    body.push_str(&format!(
        "<h2>Common actions</h2>\n<ul>\n\
         <li><a href=\"/credentials/new\">Issue a credential</a></li>\n\
         <li><a href=\"/contexts\">Present inside a wardrobe context</a></li>\n\
         <li><a href=\"/request\">Build a verifier request</a></li>\n\
         <li><a href=\"/audit\">Read the consent ledger</a></li>\n\
         <li><a href=\"/safety\">Safety controls</a></li>\n</ul>\n\
         <form method=\"post\" action=\"/lock\"><input type=\"hidden\" name=\"csrf\" value=\"{}\">\
         <input type=\"submit\" value=\"Lock the vault\"></form>",
        esc(csrf)
    ));
    body
}

fn render_credentials(engine: &Engine) -> String {
    let mut body = String::from(
        "<p><a href=\"/credentials/new\">Issue a new credential</a></p>\n\
         <table border=\"1\" cellpadding=\"4\">\n\
         <tr><th>Type</th><th>Issuer</th><th>Status</th><th>Expires</th><th>Actions</th></tr>\n",
    );
    for credential in engine.snapshot().credentials {
        let status = if credential.revoked { "REVOKED" } else { "ACTIVE" };
        let mut actions = format!(
            "<a href=\"/credentials/claims?id={}\">show claims on this screen</a>",
            esc(&credential.id)
        );
        if !credential.revoked {
            actions.push_str(&format!(
                " | <a href=\"/credentials/revoke?id={}\">revoke</a>",
                esc(&credential.id)
            ));
        }
        body.push_str(&format!(
            "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td>\
             <td>{}</td></tr>\n",
            esc(&credential.cred_type),
            esc(&credential.issuer),
            status,
            esc(&expiry_label(credential.expiration_date.as_deref())),
            actions
        ));
    }
    body.push_str("</table>\n");
    body.push_str(
        "<p>Claims are hidden here so a glance at this page does not reveal health, gender, or \
         other sensitive values. Opening the claims link has its own warning. Revoke a credential \
         from its own confirmation page.</p>\n\
         <p>Credentials marked with a <code>did:web</code> issuer are signed by the \
         simulated issuers inside this process. They are demo material, not clinic records.</p>\n",
    );
    body
}

fn render_new_credential(csrf: &str) -> String {
    format!(
        "<p>Issuers and status lists are local simulations. A credential issued here is \
         signed by a key in this vault.</p>\
         <form method=\"post\" action=\"/credentials/issue\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
         <p><label for=\"type\">Credential type</label><br>\
         <select id=\"type\" name=\"type\">\
         <option>AgeAttestation</option><option>PrEPStatus</option>\
         <option>TransStatusVerified</option><option>CommunityStanding</option>\
         <option>GenderIdentitySelfAssert</option></select></p>\
         <p><label for=\"issuer\">Issuer</label><br>\
         <select id=\"issuer\" name=\"issuer\">\
         <option value=\"age\">age</option><option value=\"clinic\">clinic</option>\
         <option value=\"community\">community</option><option value=\"self\">self</option>\
         </select></p>\
         <p><label for=\"claims\">Claims as a JSON object</label><br>\
         <textarea id=\"claims\" name=\"claims\" rows=\"4\" cols=\"60\">{}</textarea></p>\
         <p><label for=\"age\">Attested age for a zero-knowledge binding (optional)</label> \
         <input id=\"age\" name=\"age\" size=\"6\"></p>\
         <p><input type=\"submit\" value=\"Issue credential\"></p>\
         </form>",
        esc(csrf),
        esc("{\"prepCurrent\":true}")
    )
}

fn render_contexts(engine: &Engine, csrf: &str) -> String {
    let mut body = String::from(
        "<p>A context caps which credential types may be requested and how many fields \
         leave the wallet.</p>\n<table border=\"1\" cellpadding=\"4\">\n\
         <tr><th>Context</th><th>Allowed credentials</th><th>Field cap</th>\
         <th>Threat labels</th><th></th></tr>\n",
    );
    for context in engine.identity_contexts() {
        let action = if context.allowed_credentials.is_empty() {
            "<em>sealed</em>".to_string()
        } else {
            format!(
                "<form method=\"post\" action=\"/contexts/present\">\
                 <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
                 <input type=\"hidden\" name=\"context\" value=\"{}\">\
                 <input type=\"submit\" value=\"Present\"></form>",
                esc(csrf),
                esc(&context.id)
            )
        };
        body.push_str(&format!(
            "<tr><td>{}<br>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
            esc(&context.name),
            esc(&context.description),
            esc(&context.allowed_credentials.join(", ")),
            context.max_fields,
            esc(&context.threat_labels.join(", ")),
            action
        ));
    }
    body.push_str("</table>\n");
    body
}

fn render_request_form(engine: &Engine, csrf: &str) -> String {
    let mut scenarios = String::new();
    for context in engine.identity_contexts() {
        if context.allowed_credentials.is_empty() {
            continue;
        }
        scenarios.push_str(&format!(
            "<option value=\"{}\">{}</option>",
            esc(&context.id),
            esc(&context.name)
        ));
    }
    for (value, label) in [
        ("healthcare", "healthcare"),
        ("community", "community"),
        ("dating", "dating"),
    ] {
        scenarios.push_str(&format!(
            "<option value=\"{}\">{}</option>",
            value, label
        ));
    }
    format!(
        "<p>The Minimality Guard checks each proposition before any proof is generated.</p>\
         <form method=\"post\" action=\"/request\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
         <p><label for=\"scenario\">Scenario</label><br>\
         <select id=\"scenario\" name=\"scenario\">{}</select></p>\
         <p><label for=\"verifier\">Verifier name</label> \
         <input id=\"verifier\" name=\"verifier\" size=\"40\" value=\"Community gate\"></p>\
         <p><label for=\"verifier_did\">Verifier DID</label> \
         <input id=\"verifier_did\" name=\"verifier_did\" size=\"60\" value=\"did:web:community.example.org:issuer\"></p>\
         <p><label for=\"propositions\">Propositions, one per line as \
         <code>CredentialType|predicate|mode</code></label><br>\
         <textarea id=\"propositions\" name=\"propositions\" rows=\"5\" cols=\"80\">AgeAttestation|age &gt;= 18|zkp\nPrEPStatus|recent testing confirmed|sdjwt</textarea></p>\
         <p>Modes: <code>zkp</code> (age range proof), <code>pseudonymous</code> (pairwise \
         signed claim digest), <code>sdjwt</code> (selective disclosure).</p>\
         <p><input type=\"submit\" value=\"Create request\"></p>\
         </form>",
        esc(csrf),
        scenarios
    )
}

fn render_request_result(engine: &Engine, request_id: &str, csrf: &str) -> String {
    let request = match engine.request_detail(request_id) {
        Some(request) => request,
        None => return "<p>Request no longer exists.</p>".to_string(),
    };
    let findings = engine.evaluate_request(request_id).unwrap_or_default();
    let blocked = findings.iter().any(|finding| finding.level == "blocked");
    let mut body = format!(
        "<p>Request <code>{}</code> from {} (<code>{}</code>), scenario {}.</p>\n\
         <table border=\"1\" cellpadding=\"4\">\n\
         <tr><th>Proposition</th><th>Credential</th><th>Predicate</th><th>Mode</th>\
         <th>Guard</th><th>Message</th></tr>\n",
        esc(&request.id),
        esc(&request.verifier_name),
        esc(&request.verifier_did),
        esc(&request.scenario)
    );
    for proposition in &request.propositions {
        let finding = findings
            .iter()
            .filter(|finding| finding.proposition_id == proposition.id)
            .max_by_key(|finding| match finding.level.as_str() {
                "blocked" => 2,
                "warning" => 1,
                _ => 0,
            });
        body.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
            esc(&proposition.id),
            esc(&proposition.credential_type),
            esc(&proposition.predicate),
            esc(&proposition.mode),
            esc(finding.map(|finding| finding.level.as_str()).unwrap_or("ok")),
            esc(finding.map(|finding| finding.message.as_str()).unwrap_or(""))
        ));
    }
    for finding in findings
        .iter()
        .filter(|finding| finding.proposition_id == "request")
    {
        body.push_str(&format!(
            "<tr><td>request</td><td></td><td></td><td></td><td>{}</td><td>{}</td></tr>\n",
            esc(&finding.level),
            esc(&finding.message)
        ));
    }
    body.push_str("</table>\n");
    if blocked {
        body.push_str(
            "<p><strong>The Minimality Guard refuses this request.</strong> No proof will be \
             generated.</p>\n",
        );
    } else {
        body.push_str(&format!(
            "<form method=\"post\" action=\"/request/present\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
             <input type=\"hidden\" name=\"request\" value=\"{}\">\
             <input type=\"submit\" value=\"Present and run local self-check\"></form>",
            esc(csrf),
            esc(&request.id)
        ));
    }
    body
}

fn render_verdict(valid: bool, checks: &[String]) -> String {
    let mut body = format!(
        "<p>Local self-check result: <strong>{}</strong></p>\n",
        if valid { "PASS" } else { "FAIL" }
    );
    body.push_str(
        "<p>This check ran inside the same process that built the presentation. It is not a \
         statement from an independent verifier.</p>\n<ul>\n",
    );
    for check in checks {
        body.push_str(&format!("<li>{}</li>\n", esc(check)));
    }
    body.push_str("</ul>\n");
    body
}

fn render_presentations(engine: &Engine, csrf: &str) -> String {
    let mut body = String::from(
        "<table border=\"1\" cellpadding=\"4\">\n\
         <tr><th>Presentation</th><th>Mode</th><th>Proofs</th><th>Created</th><th></th></tr>\n",
    );
    for presentation in engine.presentation_summaries() {
        body.push_str(&format!(
            "<tr><td><a href=\"/presentations/view?id={}\"><code>{}</code></a></td>\
             <td>{}</td><td>{}</td><td>{}</td>\
             <td><form method=\"post\" action=\"/presentations/verify\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
             <input type=\"hidden\" name=\"id\" value=\"{}\">\
             <input type=\"submit\" value=\"Self-check\"></form></td></tr>\n",
            esc(&presentation.id),
            esc(&presentation.id),
            esc(&presentation.mode),
            presentation.proof_count,
            esc(&presentation.created),
            esc(csrf),
            esc(&presentation.id)
        ));
    }
    body.push_str("</table>\n");
    body
}

fn render_safety(engine: &Engine, csrf: &str) -> String {
    let snapshot = engine.snapshot();
    let mut body = String::new();

    let recovery = engine.recovery_summary();
    body.push_str("<h2>Dead-man switch</h2>\n");
    body.push_str(&format!(
        "<p>Last check-in: <code>{}</code>. Interval: {} hours. Overdue: <strong>{}</strong>.</p>\n\
         <form method=\"post\" action=\"/safety/checkin\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
         <input type=\"submit\" value=\"Check in now\"></form>",
        esc(&recovery.last_check_in),
        recovery.interval_hours,
        if engine.is_overdue() { "yes" } else { "no" },
        esc(csrf)
    ));
    body.push_str(
        "<p><a href=\"/safety/will/trigger\">Evaluate and release the will</a>. \
         Releasing asks for confirmation first.</p>\n",
    );

    body.push_str("<h2>Distress routing</h2>\n");
    body.push_str(
        "<p>Queues a fogged-location packet to each chosen contact over their pairwise DID. \
         Nothing leaves this process.</p>\n<table border=\"1\" cellpadding=\"4\">\n\
         <tr><th>Contact</th><th>Pairwise DID</th><th>Channel</th></tr>\n",
    );
    for contact in engine.safety_contacts() {
        body.push_str(&format!(
            "<tr><td>{}</td><td><code>{}</code></td><td>{}</td></tr>\n",
            esc(&contact.label),
            esc(&contact.pairwise_did),
            esc(&contact.channel)
        ));
    }
    body.push_str("</table>\n");
    body.push_str(&format!(
        "<form method=\"post\" action=\"/safety/distress\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
         <p><label for=\"dlat\">Latitude</label> <input id=\"dlat\" name=\"lat\" value=\"31.2304\" size=\"12\">\
         <label for=\"dlon\">Longitude</label> <input id=\"dlon\" name=\"lon\" value=\"121.4737\" size=\"12\"></p>\
         <p><input type=\"submit\" value=\"Queue locally (nothing is sent)\"></p></form>",
        esc(csrf)
    ));

    body.push_str("<h2>Digital will</h2>\n");
    let will = engine.will_detail();
    body.push_str(&format!(
        "<p>Enabled: <strong>{}</strong>. Beneficiaries: {}. \
         Biological family excluded: {}.</p>\n",
        if will.enabled { "yes" } else { "no" },
        will.beneficiary_dids.len(),
        if will.exclude_blood_family { "yes" } else { "no" }
    ));
    body.push_str(&format!(
        "<form method=\"post\" action=\"/safety/will\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
         <p><label for=\"message\">Message</label><br>\
         <textarea id=\"message\" name=\"message\" rows=\"3\" cols=\"60\">{}</textarea></p>\
         <fieldset><legend>Credentials to release</legend><ul>",
        esc(csrf),
        esc(&will.message)
    ));
    for credential in &snapshot.credentials {
        let checked = if will.credential_ids.contains(&credential.id) {
            " checked"
        } else {
            ""
        };
        body.push_str(&format!(
            "<li><label><input type=\"checkbox\" name=\"credential\" value=\"{}\"{}> \
             {} ({})</label></li>\n",
            esc(&credential.id),
            checked,
            esc(&credential.cred_type),
            esc(&credential.id)
        ));
    }
    body.push_str("</ul></fieldset>\n");
    body.push_str(
        "<p><label><input type=\"checkbox\" name=\"exclude_blood_family\" checked> \
         Exclude biological family</label></p>\
         <p><input type=\"submit\" value=\"Save the will\"></p></form>",
    );

    body.push_str("<h2>Guardian recovery</h2>\n");
    body.push_str(&format!(
        "<p>Threshold {}/{}.</p>\n<form method=\"post\" action=\"/safety/recover\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{}\">\n<ul>\n",
        recovery.threshold,
        recovery.total,
        esc(csrf)
    ));
    for (id, label) in engine.guardian_labels() {
        body.push_str(&format!(
            "<li><label><input type=\"checkbox\" name=\"share\" value=\"{}\"> {}</label></li>\n",
            esc(&id),
            esc(&label)
        ));
    }
    body.push_str("</ul>\n<p><input type=\"submit\" value=\"Recover with selected shares\"></p></form>");
    body.push_str(
        "<p>Shamir shares are stored in this vault. In a real deployment each guardian would \
         hold one share on their own device.</p>\n",
    );
    body
}

fn render_docs() -> String {
    // The page must read the same in every session. A paragraph that disappears
    // is a stronger signal than one that stays.
    "<h2>What this console does</h2>\n\
     <p>It reads and writes the encrypted vault file. It issues demo credentials, builds \
     presentations, checks status lists, records receipts, and keeps safety controls.</p>\n\
     <h2>What it does not do</h2>\n\
     <ul>\n\
     <li>It does not contact an issuer, a status list host, or a verifier. Those are \
     simulated inside this process.</li>\n\
     <li>It has no BBS+ signature. The pseudonymous mode signs a claim digest with a \
     pairwise key; it is not a pairing-based unlinkable credential.</li>\n\
     <li>The location fog reports a geohash and a distance bucket. It has not been \
     calibrated against a formal epsilon budget.</li>\n\
     <li>An encrypted file stays on this device. This console does not hide files from \
     anyone who can list the folder or take an image of the machine.</li>\n\
     <li>The consent ledger is HMAC-chained inside this vault. It detects edits made without \
     the vault key, nothing more.</li>\n\
     <li>A backup that would shorten the consent ledger or roll back a status list is \
     refused rather than restored. A revoked or expired credential cannot be presented \
     again.</li>\n\
     </ul>\n\
     <h2>Verification</h2>\n\
     <p>The Rust test suite covers pairwise DIDs, issuer signatures, status revocation, \
     selective disclosure, range proofs, guardian recovery, vault isolation, snapshot \
     redaction, and malformed vault imports.</p>\n"
        .to_string()
}

fn expiry_label(value: Option<&str>) -> String {
    match value {
        Some(raw) => match raw.parse::<i64>() {
            Ok(millis) => chrono::DateTime::from_timestamp_millis(millis)
                .map(|date| date.to_rfc3339())
                .unwrap_or_else(|| raw.to_string()),
            Err(_) => raw.to_string(),
        },
        None => "never".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> HttpRequest {
        HttpRequest {
            method: method.to_string(),
            path: path.to_string(),
            headers: headers
                .iter()
                .map(|(key, value)| (key.to_string(), value.to_string()))
                .collect(),
            body: body.to_string(),
        }
    }

    fn temp_vault() -> PathBuf {
        std::env::temp_dir().join(format!("deathvalley-test-{}.dv", random_hex(8)))
    }

    #[test]
    fn html_escape_covers_the_five_characters() {
        assert_eq!(esc("<b>&\"'"), "&lt;b&gt;&amp;&quot;&#39;");
    }

    #[test]
    fn form_decoding_handles_plus_and_percent() {
        let form = parse_form("a=1&b=hello+world&c=%3C%2Fscript%3E");
        assert_eq!(form.value("a"), "1");
        assert_eq!(form.value("b"), "hello world");
        assert_eq!(form.value("c"), "</script>");
    }

    #[test]
    fn unlock_creates_a_vault_and_requires_a_session() {
        let path = temp_vault();
        let mut app = App::new(path.clone()).with_port(8787);
        let login = app.login_token().to_string();
        let body = format!(
            "login={}&passphrase=correct-horse&confirm=correct-horse",
            login
        );
        let response = app.handle(&request(
            "POST",
            "/unlock",
            &[("host", "127.0.0.1:8787")],
            &body,
        ));
        assert_eq!(response.status, 303);
        assert!(path.exists());
        let cookie = response
            .header("set-cookie")
            .and_then(|value| value.split(';').next())
            .unwrap_or("")
            .to_string();
        assert!(cookie.starts_with("dv_session="));

        let denied = app.handle(&request("GET", "/wallet", &[("host", "127.0.0.1:8787")], ""));
        assert_eq!(denied.status, 303);

        let allowed = app.handle(&request(
            "GET",
            "/wallet",
            &[("host", "127.0.0.1:8787"), ("cookie", &cookie)],
            "",
        ));
        assert_eq!(allowed.status, 200);
        assert!(allowed.body.contains("Root DID"));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn post_requires_the_session_csrf_token() {
        let path = temp_vault();
        let mut app = App::new(path.clone()).with_port(8787);
        let login = app.login_token().to_string();
        let response = app.handle(&request(
            "POST",
            "/unlock",
            &[("host", "localhost:8787")],
            &format!("login={}&passphrase=correct-horse&confirm=correct-horse", login),
        ));
        let cookie = response
            .header("set-cookie")
            .and_then(|value| value.split(';').next())
            .unwrap_or("")
            .to_string();
        let denied = app.handle(&request(
            "POST",
            "/credentials/issue",
            &[("host", "localhost:8787"), ("cookie", &cookie)],
            "type=PrEPStatus&issuer=clinic&claims=%7B%7D",
        ));
        assert_eq!(denied.status, 400);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn foreign_origin_is_refused() {
        let path = temp_vault();
        let mut app = App::new(path);
        let response = app.handle(&request(
            "POST",
            "/unlock",
            &[("host", "127.0.0.1:8787"), ("origin", "https://evil.example")],
            "login=x&passphrase=abcdefgh&confirm=abcdefgh",
        ));
        assert_eq!(response.status, 403);
    }

    fn unlock(app: &mut App, passphrase: &str) -> String {
        let login = app.login_token().to_string();
        let response = app.handle(&request(
            "POST",
            "/unlock",
            &[("host", "127.0.0.1:8787")],
            &format!(
                "login={}&passphrase={}&confirm={}",
                login,
                percent_encode(passphrase),
                percent_encode(passphrase)
            ),
        ));
        assert_eq!(response.status, 303, "unlock was refused");
        response
            .header("set-cookie")
            .and_then(|value| value.split(';').next())
            .unwrap_or("")
            .to_string()
    }

    fn csrf_from(app: &mut App, cookie: &str) -> String {
        let page = app.handle(&request(
            "GET",
            "/wallet",
            &[("host", "127.0.0.1:8787"), ("cookie", cookie)],
            "",
        ));
        let marker = "name=\"csrf\" value=\"";
        let start = page.body.find(marker).expect("csrf token") + marker.len();
        page.body[start..].split('"').next().unwrap_or("").to_string()
    }

    #[test]
    fn claims_are_hidden_until_explicitly_confirmed() {
        let path = temp_vault();
        let mut app = App::new(path.clone()).with_port(8787);
        let cookie = unlock(&mut app, "correct-horse");
        let csrf = csrf_from(&mut app, &cookie);
        let list = app.handle(&request(
            "GET",
            "/credentials",
            &[("host", "127.0.0.1:8787"), ("cookie", &cookie)],
            "",
        ));
        assert_eq!(list.status, 200);
        assert!(!list.body.contains("pronouns"), "the list must not reveal gender claims");
        assert!(!list.body.contains("hormone-therapy"), "the list must not reveal care claims");
        assert!(list.body.contains("show claims on this screen"));

        let id = app.engine.as_ref().unwrap().snapshot().credentials[0].id.clone();
        let confirm = app.handle(&request(
            "GET",
            &format!("/credentials/claims?id={}", percent_encode(&id)),
            &[("host", "127.0.0.1:8787"), ("cookie", &cookie)],
            "",
        ));
        assert_eq!(confirm.status, 200);
        assert!(confirm.body.contains("Anyone who can see this screen"));

        let reveal = app.handle(&request(
            "POST",
            "/credentials/reveal",
            &[("host", "127.0.0.1:8787"), ("cookie", &cookie)],
            &format!("csrf={}&id={}", csrf, percent_encode(&id)),
        ));
        assert_eq!(reveal.status, 200);
        assert!(reveal.body.contains("These are now visible on this screen"));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn app_docs_do_not_announce_the_second_vault() {
        let docs = render_docs();
        assert!(!docs.to_ascii_lowercase().contains("decoy"));
        assert!(!docs.to_ascii_lowercase().contains("duress"));
        assert!(!docs.to_ascii_lowercase().contains("alternate passphrase"));
        assert!(!docs.to_ascii_lowercase().contains("second, separate"));
    }

    #[test]
    fn creation_errors_use_neutral_second_passphrase_wording() {
        let path = temp_vault();
        let mut app = App::new(path).with_port(8787);
        let login = app.login_token().to_string();
        let refused = app.handle(&request(
            "POST",
            "/unlock",
            &[("host", "127.0.0.1:8787")],
            &format!(
                "login={}&passphrase=correct-horse&confirm=correct-horse&alternate=short",
                login
            ),
        ));
        assert_eq!(refused.status, 200);
        assert!(refused.body.contains("second passphrase"));
        assert!(!refused.body.to_ascii_lowercase().contains("alternate passphrase"));
        assert!(!refused.body.to_ascii_lowercase().contains("decoy"));
    }

    #[test]
    fn changing_the_passphrase_requires_the_current_one() {
        let path = temp_vault();
        let mut app = App::new(path.clone()).with_port(8787);
        let cookie = unlock(&mut app, "correct-horse");
        let csrf = csrf_from(&mut app, &cookie);
        let refused = app.handle(&request(
            "POST",
            "/backup/passphrase",
            &[("host", "127.0.0.1:8787"), ("cookie", &cookie)],
            &format!("csrf={}&current=guess&new=other-horse&confirm=other-horse", csrf),
        ));
        assert_eq!(
            refused.status, 400,
            "a session alone must not be enough to re-key the vault"
        );
        // The original passphrase still opens the file.
        let mut reopened = App::new(path.clone()).with_port(8787);
        let _ = unlock(&mut reopened, "correct-horse");
        let accepted = app.handle(&request(
            "POST",
            "/backup/passphrase",
            &[("host", "127.0.0.1:8787"), ("cookie", &cookie)],
            &format!(
                "csrf={}&current=correct-horse&new=other-horse&confirm=other-horse",
                csrf
            ),
        ));
        assert_eq!(accepted.status, 303);
        let mut stale = App::new(path.clone()).with_port(8787);
        let page = stale.handle(&request(
            "POST",
            "/unlock",
            &[("host", "127.0.0.1:8787")],
            &format!(
                "login={}&passphrase=correct-horse&confirm=correct-horse",
                stale.login_token()
            ),
        ));
        assert_eq!(page.status, 200, "the old passphrase must stop working");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn re_keying_works_while_a_second_vault_exists() {
        let path = temp_vault();
        let decoy = decoy_path_for(&path);
        let mut app = App::new(path.clone()).with_port(8787);
        let login = app.login_token().to_string();
        app.handle(&request(
            "POST",
            "/unlock",
            &[("host", "127.0.0.1:8787")],
            &format!(
                "login={}&passphrase=correct-horse&confirm=correct-horse&alternate=decoy-horse",
                login
            ),
        ));
        let cookie = format!("dv_session={}", app.session.clone().unwrap_or_default());
        let csrf = csrf_from(&mut app, &cookie);
        let response = app.handle(&request(
            "POST",
            "/backup/passphrase",
            &[("host", "127.0.0.1:8787"), ("cookie", &cookie)],
            &format!(
                "csrf={}&current=correct-horse&new=another-horse&confirm=another-horse",
                csrf
            ),
        ));
        assert_eq!(
            response.status, 303,
            "a second vault must not block re-keying the first"
        );
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(decoy);
    }

    #[test]
    fn a_copy_of_the_real_vault_in_the_second_slot_blocks_the_unlock() {
        let path = temp_vault();
        let mut app = App::new(path.clone()).with_port(8787);
        let _ = unlock(&mut app, "correct-horse");
        let decoy = decoy_path_for(&path);
        std::fs::copy(&path, &decoy).expect("copy the real file into the second slot");
        let mut fresh = App::new(path.clone()).with_port(8787);
        let login = fresh.login_token().to_string();
        let page = fresh.handle(&request(
            "POST",
            "/unlock",
            &[("host", "127.0.0.1:8787")],
            &format!(
                "login={}&passphrase=correct-horse&confirm=correct-horse",
                login
            ),
        ));
        assert_eq!(page.status, 200, "the unlock must be refused, not resolved");
        assert!(
            page.body.contains("more than one vault file"),
            "the page must say why nothing opened"
        );
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(decoy);
    }

    #[test]
    fn a_corrupt_second_file_gives_an_actionable_message() {
        let path = temp_vault();
        let decoy = decoy_path_for(&path);
        std::fs::write(&decoy, "").expect("write an empty file");
        let mut app = App::new(path.clone()).with_port(8787);
        let login = app.login_token().to_string();
        let page = app.handle(&request(
            "POST",
            "/unlock",
            &[("host", "127.0.0.1:8787")],
            &format!(
                "login={}&passphrase=correct-horse&confirm=correct-horse",
                login
            ),
        ));
        assert_eq!(page.status, 200);
        assert!(
            page.body.contains("not a readable vault"),
            "an empty file must not be described as a vault to unlock"
        );
        let _ = std::fs::remove_file(decoy);
    }

    #[test]
    fn host_header_must_match_the_listening_port() {
        let mut app = App::new(temp_vault()).with_port(8787);
        let wrong_port = app.handle(&request("GET", "/unlock", &[("host", "127.0.0.1:9999")], ""));
        assert_eq!(wrong_port.status, 400);
        let missing = app.handle(&request("GET", "/unlock", &[], ""));
        assert_eq!(missing.status, 400);
        let right_port = app.handle(&request("GET", "/unlock", &[("host", "127.0.0.1:8787")], ""));
        assert_eq!(right_port.status, 200);
    }

    #[test]
    fn request_submission_redirects_with_303() {
        let path = temp_vault();
        let mut app = App::new(path.clone()).with_port(8787);
        let cookie = unlock(&mut app, "correct-horse");
        let csrf = csrf_from(&mut app, &cookie);
        let body = format!(
            "csrf={}&scenario=community&verifier=Gate&verifier_did=did%3Aweb%3Agate.example&\
             propositions=PrEPStatus%7Crecent%20testing%20confirmed%7Csdjwt",
            csrf
        );
        let response = app.handle(&request(
            "POST",
            "/request",
            &[("host", "127.0.0.1:8787"), ("cookie", &cookie)],
            &body,
        ));
        assert_eq!(response.status, 303);
        let location = response.header("location").unwrap_or("").to_string();
        assert!(location.starts_with("/request/view?id="));
        let page = app.handle(&request(
            "GET",
            &location,
            &[("host", "127.0.0.1:8787"), ("cookie", &cookie)],
            "",
        ));
        assert_eq!(page.status, 200);
        assert!(page.body.contains("Minimality Guard"));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn alternate_passphrase_opens_an_independent_vault() {
        let path = temp_vault();
        let decoy_path = decoy_path_for(&path);
        let mut app = App::new(path.clone()).with_port(8787);
        let login = app.login_token().to_string();
        let created = app.handle(&request(
            "POST",
            "/unlock",
            &[("host", "127.0.0.1:8787")],
            &format!(
                "login={}&passphrase=correct-horse&confirm=correct-horse&alternate=decoy-pass",
                login
            ),
        ));
        assert_eq!(created.status, 303);
        assert!(decoy_path.exists(), "the alternate vault file was not written");
        let cookie = created
            .header("set-cookie")
            .and_then(|value| value.split(';').next())
            .unwrap_or("")
            .to_string();
        let csrf = csrf_from(&mut app, &cookie);
        let lock = app.handle(&request(
            "POST",
            "/lock",
            &[("host", "127.0.0.1:8787"), ("cookie", &cookie)],
            &format!("csrf={}", csrf),
        ));
        assert_eq!(lock.status, 303);
        let baseline = std::fs::read(&path).expect("vault file");

        let decoy = unlock(&mut app, "decoy-pass");
        let credentials = app.handle(&request(
            "GET",
            "/credentials",
            &[("host", "127.0.0.1:8787"), ("cookie", &decoy)],
            "",
        ));
        assert_eq!(credentials.status, 200);
        assert!(credentials.body.contains("LibraryCard"));
        assert!(!credentials.body.contains("PrEPStatus"));

        let download = app.handle(&request(
            "GET",
            "/backup/download",
            &[("host", "127.0.0.1:8787"), ("cookie", &decoy)],
            "",
        ));
        assert_eq!(download.status, 200);
        assert!(download.body.contains("without write access"));
        assert!(!download.body.contains("deathvalley-vault"));

        let decoy_csrf = csrf_from(&mut app, &decoy);
        let blocked = app.handle(&request(
            "POST",
            "/credentials/issue",
            &[("host", "127.0.0.1:8787"), ("cookie", &decoy)],
            &format!(
                "csrf={}&type=PrEPStatus&issuer=clinic&claims=%7B%7D",
                decoy_csrf
            ),
        ));
        assert_eq!(blocked.status, 303);
        let credentials_after = app.handle(&request(
            "GET",
            "/credentials",
            &[("host", "127.0.0.1:8787"), ("cookie", &decoy)],
            "",
        ));
        assert!(!credentials_after.body.contains("PrEPStatus"));

        let leave = app.handle(&request(
            "POST",
            "/lock",
            &[("host", "127.0.0.1:8787"), ("cookie", &decoy)],
            &format!("csrf={}", decoy_csrf),
        ));
        assert_eq!(leave.status, 303);
        let after = std::fs::read(&path).expect("vault file");
        assert_eq!(baseline, after);
        // The real passphrase must not open the alternate vault and vice versa.
        let real_again = unlock(&mut app, "correct-horse");
        let real_page = app.handle(&request(
            "GET",
            "/credentials",
            &[("host", "127.0.0.1:8787"), ("cookie", &real_again)],
            "",
        ));
        assert!(!real_page.body.contains("LibraryCard"));
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(decoy_path);
    }

    #[test]
    fn decoy_file_name_does_not_announce_itself() {
        let path = PathBuf::from("wallet.dv");
        let decoy = decoy_path_for(&path);
        let name = decoy
            .file_name()
            .map(|value| value.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        assert!(name.starts_with('.'), "{}", name);
        assert!(!name.contains("decoy"), "{}", name);
        assert!(!name.contains("duress"), "{}", name);
        assert_eq!(decoy, decoy_path_for(&path), "the name must be stable");
        assert_ne!(
            decoy,
            decoy_path_for(&PathBuf::from("other.dv")),
            "two vaults must not share a second file"
        );
    }

    #[test]
    fn the_decoy_probe_costs_the_same_without_a_vault_file() {
        let directory = std::env::temp_dir();
        let decoy = directory.join(format!("dv-probe-{}.dv", random_hex(6)));
        let placeholder = placeholder_blob();
        // Missing, non-JSON, and header-less files all get the placeholder, so the
        // second derivation happens every time.
        assert_eq!(decrypt_probe_blob(&decoy), placeholder);
        std::fs::write(&decoy, "{}").expect("write junk");
        assert_eq!(decrypt_probe_blob(&decoy), placeholder);
        std::fs::write(
            &decoy,
            "{\"iv\":\"00\",\"ciphertext\":\"00\",\"iterations\":600000}",
        )
        .expect("write partial");
        assert_eq!(decrypt_probe_blob(&decoy), placeholder);
        std::fs::write(&decoy, &placeholder).expect("write placeholder");
        assert_eq!(decrypt_probe_blob(&decoy), placeholder);

        let value: serde_json::Value =
            serde_json::from_str(&placeholder).expect("placeholder parses");
        assert_eq!(value["iterations"], serde_json::json!(600000));
        let mut engine = Engine::new();
        assert!(
            !engine.import_vault_quiet(&placeholder, "anything"),
            "the placeholder must never open"
        );
        let _ = std::fs::remove_file(decoy);
    }

    #[test]
    fn creating_a_vault_beside_a_decoy_requires_its_passphrase() {
        let path = temp_vault();
        let decoy_path = decoy_path_for(&path);
        let mut app = App::new(path.clone()).with_port(8787);
        let login = app.login_token().to_string();
        let created = app.handle(&request(
            "POST",
            "/unlock",
            &[("host", "127.0.0.1:8787")],
            &format!(
                "login={}&passphrase=correct-horse&confirm=correct-horse&alternate=decoy-pass",
                login
            ),
        ));
        assert_eq!(created.status, 303);
        let cookie = created
            .header("set-cookie")
            .and_then(|value| value.split(';').next())
            .unwrap_or("")
            .to_string();
        let csrf = csrf_from(&mut app, &cookie);
        let _ = app.handle(&request(
            "POST",
            "/lock",
            &[("host", "127.0.0.1:8787"), ("cookie", &cookie)],
            &format!("csrf={}", csrf),
        ));
        std::fs::remove_file(&path).expect("remove the main vault");

        // A different alternate passphrase must not overwrite the existing one.
        let refused = app.handle(&request(
            "POST",
            "/unlock",
            &[("host", "127.0.0.1:8787")],
            &format!(
                "login={}&passphrase=other-pass&confirm=other-pass&alternate=another-pass",
                login
            ),
        ));
        assert_eq!(refused.status, 200);
        assert!(
            refused.body.contains("second vault file already exists"),
            "the refusal must name the reason"
        );
        assert!(!path.exists(), "the main vault must not be created");

        // Typing the alternate passphrase as the main one must not invert the mapping.
        let inverted = app.handle(&request(
            "POST",
            "/unlock",
            &[("host", "127.0.0.1:8787")],
            &format!(
                "login={}&passphrase=decoy-pass&confirm=decoy-pass&alternate=unused-pass",
                login
            ),
        ));
        assert!(inverted.body.contains("opens the second vault file"));
        assert!(!path.exists());
        let _ = std::fs::remove_file(decoy_path);
    }
}
