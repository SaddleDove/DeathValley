# DeathValley

A local-first credential wallet written in Rust. It was built around threats that
queer people actually face: forced outing, diagnosis leakage, location
triangulation, intimate partner coercion, and family search after a disappearance.

The project is a working prototype, not a deployed identity network. Issuers,
status lists, and verifiers are simulated inside one process. Every claim below is
written to match what the code does.

## Quick start

```bash
cargo run --bin dvweb
```

Open <http://127.0.0.1:8787>. The first visit asks you to create a passphrase. The
wallet is stored as one AES-256-GCM encrypted file, `wallet.dv`, in the current
directory. Every mutation re-encrypts it atomically. Stop the server with Ctrl+C.

When you create the vault you may set an alternate passphrase. It encrypts a second,
independent vault file beside the first, in a dot-prefixed sibling named from a hash of
the vault name, so a directory listing does not announce it. The alternate vault has
its own root key and contains a library card, an event pass, one contact, and a
disabled will. It is not derived from the main passphrase, so one passphrase never
reveals the other, and neither vault can be opened with the other's passphrase. The
alternate vault opens without write access and never touches the real file. The only
marker that says so is a plain statement that the file has no write access, on the
backup page and on any refused change; every other page looks like an ordinary wallet.
Applying a change in a session that cannot write is what reveals it, so the console
cannot promise that a careful observer misses the difference.

If the main vault file is gone but a second vault file is still in the folder, the
create page refuses to make a new vault until you either re-enter that file's
passphrase in the alternate field or move the file away. Re-entering it replaces the
file with a fresh decoy, so whatever the old decoy held is lost. Moving the file away
keeps it intact, but the wallet then stops looking for it in that folder. The page
names the file it found, because a rejected creation with no explanation would look
like a bug. Forgetting that passphrase means moving the file, not recovering it.

```bash
cargo run --bin dvweb -- --file ~/wallet.dv --port 8787
```

The console is plain semantic HTML. There is no CSS, no JavaScript, no web font,
no image, and no client-side rendering. It looks like a 1998 university records
page on purpose. The design constraints are in [DESIGN.md](DESIGN.md).

## Screenshots

Taken from a freshly created demo vault at 1100 px wide and 2x scale. Every page
below is server-rendered by `core/src/webui.rs`: no stylesheet, no script, no
image. The browser supplies the type and the link colours.

**Create or unlock** — one passphrase, an optional second one for the decoy vault.

![Create wallet page: passphrase, repeat passphrase, optional second passphrase](docs/screenshots/unlock.png)

**Wallet** — root DID, key version, credential counts, ledger integrity, weekly
quota, will state.

![Wallet page: root DID, key version, DID document hash, credential counts, ledger integrity, quota, and will state](docs/screenshots/wallet.png)

**Identity wardrobe** — five contexts, each with an allowed credential list, a
field cap, and the threats it answers. The emergency context is sealed at cap 0.

![Identity wardrobe page: five contexts with allowed credentials, field caps, and threat labels](docs/screenshots/wardrobe.png)

**Credentials** — type, issuer, status, expiry, and revoke. Claim values stay
hidden behind a link so a glance at the page reveals no health or gender data.

![Credentials page: five simulated credentials with issuer DIDs, expiry dates, and per-row actions](docs/screenshots/credentials.png)

**Request** — build a verifier request from `Type|predicate|mode` lines and see
what the minimality guard refuses before any proof exists.

![New request page: a request form with per-line Type, predicate, and mode fields](docs/screenshots/request.png)

**Location fog** — a coordinate turned into a geohash prefix and a distance
bucket, plus blind zones that emit only a region.

![Location fog page: fogged coordinate, distance bucket, per-verifier pseudonyms, and blind zones](docs/screenshots/location.png)

**Safety** — check-in, distress routing to the chosen-family contacts the wallet
seeds, digital will, and guardian recovery.

![Safety page: check-in, distress routing, digital will, and guardian recovery sections](docs/screenshots/safety.png)

**Docs, in the console itself** — what it protects, what it does not, and the
test coverage, written where the person using it will read it.

![Documentation page inside the console: what it does and does not protect, plus test coverage](docs/screenshots/docs.png)

`web/index.html` is the same material as a static page, for people who have not
built the binary yet. It is documentation, not the application:

![Static overview page: threat model, repository layout, and mechanism table, with no stylesheet](docs/screenshots/overview.png)

## Repository layout

```
Cargo.toml             Workspace root
core/src/engine.rs     State machine: issue, present, verify, revoke, duress, will, recovery
core/src/identity.rs   Ed25519 keys, HKDF pairwise derivation, did:key/did:dv encoding
core/src/sdjwt.rs      Selective disclosure and pseudonymous holder attestation
core/src/rangeproof.rs Pedersen commitments and bit-decomposition age proofs
core/src/status.rs     Bitstring status lists
core/src/vault.rs      Shamir over GF(256), AES-256-GCM, PBKDF2
core/src/features.rs   Minimality guard, location fog, consent ledger, quota tokens
core/src/webui.rs      Server-rendered HTML console (no CSS, no JS)
core/src/bin/dvweb.rs  Loopback HTTP server
core/src/bin/wallet.rs Interactive CLI
core/src/bin/demo.rs   Fixed terminal report
docs/RESEARCH.md       Standards, threat evidence, competitive landscape
docs/screenshots/      Console screenshots used by this README
web/index.html         Static semantic HTML overview (documentation, not the app)
DESIGN.md              Interface rules for the console
```

## Browser console

| Page | What it does |
|---|---|
| Wallet | Root DID, key version, credential counts, ledger integrity, quota, will state |
| Credentials | List, issue, revoke. Issuers are marked as simulated |
| Wardrobe | Five contexts with field caps and threat labels; present inside one |
| Request | Build a verifier request from `Type\|predicate\|mode` lines, see guard findings |
| Presentations | Inspect records and re-run the local self-check |
| Audit | HMAC-chained consent receipts |
| Status | Bitstring status lists and revocation counts |
| Location | Fog a coordinate, manage blind zones |
| Safety | Check-in, distress routing, digital will with a confirmation page, guardian recovery |
| Backup | Download the encrypted vault, restore, change passphrase |
| Events | Local event log |
| Docs | What the console does and does not protect, and the test coverage |

Security properties of the console: it binds `127.0.0.1` only, rejects non-loopback
`Host` headers and mismatched loopback ports on every request, and cross-origin
`Origin` headers on every POST, sets `HttpOnly` and `SameSite=Strict` session cookies,
requires a CSRF token on every authenticated POST (the unlock form is bound to a
per-process login token instead), asks for the current passphrase before re-keying the
vault, answers a successful mutation with a 303 redirect, escapes all user text, sets a
`default-src 'none'` content security policy and `nosniff`, caps request headers and
body size, applies a socket timeout, and never renders private keys, blinding factors,
guardian share values, or the recovery secret. There is no plaintext export.

## CLI

```bash
cargo run --bin wallet
dv> contexts
dv> context dating-safety
dv> issue PrEPStatus clinic {"prepCurrent":true,"lastTestedDaysAgo":1}
dv> request healthcare CommunityHealth did:web:clinic.example.org:issuer PrEPStatus|recent-testing-confirmed-disclose:prepCurrent|sdjwt
dv> present <request-id>
dv> revoke <credential-id>
dv> audit
dv> backup export <passphrase>
```

Plaintext `save` and `load` were removed. Use `backup export` and `backup import`,
or the browser console, which always encrypts.

## Verify it yourself

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo run --bin demo
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/console_e2e.ps1
```

The console script drives `dvweb` over loopback HTTP and checks 49 user-visible
behaviours, including creation, CSRF, request/presentation, backup, lock, and the
second-vault session. The `request` CLI command separates propositions with `;`
when a predicate contains spaces, as in
`AgeAttestation|age >= 18|zkp;PrEPStatus|…|sdjwt`.

Seventy-eight tests pass. `cargo clippy --all-targets -- -D warnings` exits clean. The
demo prints seventeen sections; twelve of them compute their own pass or fail, and the
rest print a status line.

The suite covers pairwise DID separation, holder keys being the ones this vault
derived, issuer signature checks, status lists signed by
their issuer, selective disclosure, the per-type disclosure allowlist, range proofs
bound to a request nonce and to the holder's pairwise DID, pseudonymous holder
signatures, presentation transcript signing, rejection of dropped proofs and forged
status references, refusal of an age floor the issuer never attested, refusal of age
predicates the wallet cannot read, malformed vault imports, stale backup
restores, unsupported schema versions, snapshot redaction, guardian recovery
thresholds, tampered shares, decoy-vault isolation including its own contexts, duress
key separation, truncated consent ledgers, a pre-rotation backup, an oversized claim,
and the web console's session, CSRF, origin, port, alternate-passphrase, re-keying, and
ambiguous-unlock checks.

## Mechanisms

- **Identity Wardrobe** — five contexts, each with allowed credential types, a field
  ceiling, a default presentation mode, and threat labels. The emergency context is
  sealed.
- **Minimality Guard** — refuses over-broad requests before a proof exists. Unknown
  scenarios are denied, and `disclose:` clauses may only name claims on a per-type
  allowlist.
- **Selective disclosure** — each credential gets an SD-JWT-style bundle. Only the
  requested claims are disclosed, and the verifier re-checks the bundle.
- **Age range proof** — a sigma protocol over bit commitments. The second Pedersen
  generator is produced by try-and-increment hashing, so its discrete logarithm is
  unknown. The seeded credential attests a fixed band of 18 and over, so a request for
  a higher floor fails even for a holder well past it; the band is the issuer's, not
  the verifier's. The proof is bound to the request nonce, the threshold, the commitment,
  and the holder's pairwise DID, and the verifier checks that the DID is the one the
  presentation advertises.
- **Pseudonymous attestation** — the holder signs a credential claim digest with the
  pairwise key that the presentation advertises. It is not BBS and does not claim
  pairing-based unlinkability.
- **Pairwise DIDs** — `did:dv` keys in multibase base58btc with the `0xed01`
  multicodec prefix, derived per verifier. Presentations are signed by the pairwise
  key over a transcript of the request, nonce, and proof digests.
- **Bitstring status lists** — each list is signed by its issuer over the id, issuer,
  version, bits, and creation time, and the signature is checked before any bit is
  trusted. No issuer callback.
- **Consent ledger** — HMAC-chained receipts. Editing a receipt without the vault key
  breaks the chain.
- **Duress decoy** — an optional alternate passphrase at creation encrypts a second,
  independent vault with its own root key. Neither passphrase opens the other vault,
  and an unlock where one passphrase opens both files is refused rather than guessed
  at. The decoy session cannot write, so the real file is never rewritten, and no page
  marks the view as a decoy. The CLI's in-memory `duress` switch swaps state and root
  key together and does not leak the real key on export.
- **Chosen-family routing** — distress packets are prepared locally for the two
  contacts the wallet seeds, a chosen-family contact and a community buddy. Nothing
  is transmitted; blood family is never a fallback.
- **Digital will** — after a missed check-in, the switch marks local conditions as
  met and can build a local payload from explicitly selected credentials. Nothing
  is transmitted. Blood family is excluded by default.
- **Guardian recovery** — Shamir shares reconstruct a random recovery secret that
  unwraps the root key. The plaintext secret is not stored.
- **Weekly quota token** — a per-week spend proof whose nullifier includes the proof
  nonce. It is a quota token, not an anonymous credential; see the boundaries below.
- **Location fog** — geohash, distance buckets, per-verifier pseudonyms, and blind
  zones that emit only a region prefix.

## Security boundaries

These are limitations of the current code, not aspirations.

- Issuers, status lists, and verifiers are simulated in one process. The console
  labels a passing check as a local self-check.
- The pseudonymous mode is a derived-key signature over a claim digest. It is
  forgeable by anyone who holds the credential claims. Real BBS+ needs a pairing
  library and a different credential format.
- The age proof hides the exact age but keeps the issuer's commitment, so two
  presentations that reuse the same credential can be told apart from presentations of
  another one. It carries no DID of its own; the pairwise DID is named in the proof
  transcript, and the verifier checks that it is the DID the presentation advertises.
  It is not a general-purpose ZK system.
- Quota tokens use a deterministic per-week id and a verifier-local nullifier. They
  prevent reuse in this wallet, not correlation across independent verifiers.
- Location fog has an epsilon parameter but no formal sensitivity analysis. Blind
  zones are geometric checks, not cryptographic guarantees.
- Duress protects the vault file and the interface. It does not protect against
  process-memory inspection, a forensic disk image, or someone who watches the
  passphrase being typed. An alternate vault also means a second file exists in the
  folder. Its name is a hash of the vault name and starts with a dot, which defeats a
  casual listing but not anyone who knows the scheme, since the hash is unkeyed.
- Guardian shares live in the same vault in this prototype. In a real deployment each
  guardian holds one share on their own device.
- Recovery restores the root key. Credentials already presented, screenshotted, or
  copied cannot be recalled.
- The consent ledger is tamper-evident with a key stored in the vault. It is not a
  third-party proof.
- The age parser reads an explicit minimum and nothing else. A band, a decimal, an
  age written in words, a non-ASCII numeral, or a negated bound is refused rather than
  guessed at, and so is any age sentence attached to a credential that is not an age
  credential. A refusal costs a rewrite; a wrong pass costs more.
- Key rotation keeps the previous self-issuer in the registry so old signatures still
  verify. It does not revoke credentials already in the wild. Presentations made
  before a rotation may still be signed by a retired pairwise key; newer ones may not.
- A claim is capped at 4096 bytes of JSON, and a vault file may declare at most 2.4
  million PBKDF2 rounds. The first keeps a vault inside the size the console's own
  restore form accepts; the second stops a hostile file from pinning a thread for days.
- No secure enclave, WebAuthn binding, or network transport. The console is loopback
  only, enforces a 15-second deadline for a whole request, and caps a body at 8 MiB.

## Competitive position

The cryptography is commodity. Yivi, the EUDI wallet, Microsoft Entra Verified ID, and
Privado ID already do selective disclosure and age predicates at production or pilot
scale, and most of them also carry status lists. What is not commodity is the policy
layer: the wardrobe,
the minimality guard, the duress decoy, chosen-family-only routing, and a will that
cannot fall back to blood family. The evidence and sources are in
[docs/RESEARCH.md](docs/RESEARCH.md).

The defensible product is not a consumer wallet. It is a local policy engine for
community organizations that must verify eligibility without keeping a member list.

## License

MIT. See [LICENSE](LICENSE).
