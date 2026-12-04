# DeathValley Research Report

Research date: 2026-12-02. Sources were read on that date. Numbers below are copied
from the cited documents, not estimated.

## 1. Standards landscape

| Standard | Status | Implication |
|---|---|---|
| VC Data Model 2.0 | W3C Recommendation, 2025-05-15 | Credential data model baseline |
| VC-JOSE-COSE 1.0 | W3C Recommendation, 2026-10-13; first Recommendation 2025-05-15 | SD-JWT VC is stable |
| Bitstring Status List 1.0 | W3C Recommendation, 2025-05-15 | Revocation without issuer callback |
| Bitstring Status List 1.1 | Working Draft, 2026-11-11; first public draft 2026-09-24 | Status list extensions; this project does not use them |
| Data Integrity BBS Cryptosuites 1.0 | Candidate Recommendation Draft, 2026-09-10 | BBS gives unlinkable derived proofs; SD-JWT alone is linkable |
| Privacy Pass | RFC 9576, 9577, 9578 (2024-06); batched tokens draft in IESG review | Anonymous rate-limited issuance |
| SyRA | ACM CCS 2025, "SyRA: Sybil-Resilient Anonymous Signatures with Applications to Decentralized Identity", DOI 10.1145/3719027.3744806 | Sybil-resistant anonymous signatures |

The project does not implement BBS. It implements a pairwise-key attestation over a
claim digest, and the documentation says so.

## 2. Threat evidence

- Norway's data protection authority fined Grindr NOK 65 million for disclosing
  special-category data to advertising partners. The Borgarting Court of Appeal upheld
  the fine on 2025-10-21. The authority's 2021 decision had proposed NOK 100 million
  before reducing it. <https://www.datatilsynet.no/en/news/news-2025/the-court-of-appeal-upholds-the-fine-against-grindr/>
- In May 2025 the Raw dating app exposed street-level coordinates, birth dates, and
  dating and sexual preferences through an unauthenticated endpoint; its Play Store
  listing showed more than 500,000 Android downloads at the time.
  <https://techcrunch.com/2025/05/02/dating-app-raw-exposed-users-location-data-personal-information/>
- In July 2025 the Tea app leaked roughly 72,000 images, including about 13,000
  selfies or identity documents.
  <https://apnews.com/article/tea-app-data-breach-leak-4chan-c95d5bb2cabe9d1b8ec0ca8903503b29>
- Queer users already practice context separation on platforms. A CHI 2025 survey of
  100 LGBTQ+ participants in the UK found 62 restricted who could see their posts, 38
  maintained separate accounts for different identities, and 43 restricted who could
  interact with their posts.
  <https://dl.acm.org/doi/full/10.1145/3706598.3713592>
- Precise location plus timing infers home or workplace, which enables offline
  harassment. This is an inference from the leak patterns above, not a measured result,
  and it is the mechanism behind blind zones.
- Self-assertion alone is weak; community endorsement with verifier-set thresholds is
  the practical pattern. This is a design judgement, not a finding.
- Panic mode cannot recall screenshots. No technical system can.

## 3. Queer-native mechanisms

### Identity Wardrobe

Coming out is continuous, not binary. Five contexts in `core/src/engine.rs`:

| Context | Threat labels |
|---|---|
| Gender-affirming care | medical discrimination, diagnosis leakage |
| Queer community gate | attendee-list harvesting, outing |
| Dating safety layer | location triangulation, screenshot forwarding |
| Trusted partner | intimate partner coercion |
| Emergency / chosen family | forced outing by biological family |

Each context has its own allowed credentials, field ceiling, and default presentation
mode. The emergency context is sealed by default.

### Weak trust circle

Self-assertion plus community endorsement. Verifiers choose their own threshold; there
is no global identity truth.

### Chosen-family safety routing

Duress uses an alternate passphrase set at creation that encrypts a second, independent
vault file with its own root key. The decoy holds a library card and an event pass, one
contact, and a disabled will. No passphrase opens the other vault, the decoy session is
read-only, and the real file is never rewritten. Distress packets are prepared locally
for chosen contacts; nothing is transmitted. Biological family is never a fallback.

### Digital will

A dead-man switch marks local conditions as met after a missed check-in and can build
a local payload from explicitly selected credentials. `exclude_blood_family` is true
by default. The payload is local;
no transport is implemented.

### Location Fog

Geohash downsampling, a distance-bucket mechanism, blind zones, and pairwise
pseudonyms. The epsilon parameter is exposed but has no formal sensitivity analysis.

### Weekly quota token

A per-week spend proof whose nullifier includes the proof nonce, so each spend within
the week is distinct. The verifier sees a quota state, not an identity. Correlation
across independent verifiers is still possible because the token id is stable within
the week.

### Consent ledger and Minimality Guard

HMAC-chained local receipts. Over-broad verification requests are blocked before
proof generation. Unknown scenarios are denied, and each credential type has an
allowlist of claims that a `disclose:` clause may name.

## 4. Competitive landscape

| Product | Status as of 2026-12 | License | Overlap |
|---|---|---|---|
| Yivi (formerly IRMA) | Production; municipal use reported in Nijmegen; 8.0 (2026-06-22) implements OpenID4VCI/VP and SD-JWT VC against the DIIP v5 profile, with mdoc and W3C VCDM 2.0 listed as future work | Open source | Selective disclosure, status lists, age predicates |
| walt.id | Commercial and community stacks; national deployment in Thailand | Open-source community stack, paid enterprise | Issuer, wallet, verifier infrastructure |
| MATTR | Commercial, government and finance | Proprietary | mDoc selective disclosure, age over 18 without a date of birth |
| Microsoft Entra Verified ID | Product GA 2022-08; account recovery with Verified ID GA 2026-05; identity-verification partner gallery expanded in 2026-10 and 2026-11 | Proprietary SaaS | did:web, verifiable credentials, recovery |
| Privado ID (formerly Polygon ID) | Developer stack, KYC and age use cases | MIT/Apache | ZK queries for age and identity attributes |
| EUDI reference wallet | Member states must offer a wallet by 2026-12-24 | Open reference | PID, age proof, SD-JWT and mDoc |
| Human Passport | More than 2M users and 35M credentials as reported in the 2024-12 update; part of the human.tech suite | — | Community and personhood aggregation |

Dock shipped the Truvera web wallet in 2026-04 and SpruceID reports a California mDL
programme with more than 4 million credentials; no date for that figure is visible on
the page, so none is given here. Both are adjacent to this project rather than direct
competitors. Lissi is omitted; no recent public update was found in this review, which
is an absence of evidence rather than evidence of inactivity.

### Demand evidence

1. Age assurance is a demand created by regulation, and supply is moving from
   specialist vendors into operating systems and wallets. Ofcom records 32 services
   completing more than 69 million age checks between July and December 2025, and
   reports that all of the UK's top 10 and the majority of the top 100 pornographic
   sites had age checks in place.
   <https://www.ofcom.org.uk/siteassets/resources/documents/online-safety/information-for-industry/age-assurance-report-2026/report-on-the-use-of-age-assurance.pdf>
   Google Wallet added age and identity verification in 2025-04, Apple Wallet added
   Digital ID in 2025-11, and the Commission made an age-verification blueprint
   available in July 2025 that is designed to interoperate with future EUDI wallets.
   <https://blog.google/products-and-platforms/platforms/google-pay/google-wallet-age-identity-verifications/>
   <https://www.apple.com/newsroom/2025/11/apple-introduces-digital-id-a-new-way-to-create-and-present-an-id-in-apple-wallet/>
   <https://digital-strategy.ec.europa.eu/en/news/commission-makes-available-age-verification-blueprint>
2. The historical unit price is low. A 2022-05-18 G-Cloud 13 listing prices Yoti age
   assurance at up to £0.25 a transaction, and lists "Age Verification with IDV" at
   £1.00, roughly four times as much, which is the price of turning an age check into
   an identity check. The lower bound in an earlier draft of this note could not be
   found in the pricing pages retrieved, so it is dropped rather than repeated. It is
   not the 2026 rate.
   <https://assets.applytosupply.digitalmarketplace.service.gov.uk/g-cloud-13/documents/702818/615862164889583-service-definition-document-2022-05-18-1345.pdf>
3. Governments are distributing the rail for free. Member states must provide at least
   one EUDI wallet by 2026-12-24, and private relying parties that the law or a contract
   requires to use strong user authentication, except micro and small enterprises, must
   accept it by 2027-12-24 (Regulation (EU) 2024/1183, Articles 5a and 5f).
   <https://eur-lex.europa.eu/eli/reg/2024/1183/oj/eng>
4. Community endorsement products have users but thin, grant-scale revenue. Human
   Passport reported just under $1M of revenue at the time of its spring-2024
   fundraising round, when it had 1.25M passports, and reported more than 2 million
   users and 35 million credentials when it joined the human.tech suite in 2024-12.
   <https://gov.gitcoin.co/t/passport-update/19966>
5. Queer users separate contexts, but they use platform features, not wallets. The CHI
   2025 survey above is evidence for the wardrobe intuition, not for wallet adoption.
6. The harm is concentrated in apps, not credentials. Grindr's fine, Raw's coordinate
   leak, and Tea's image leak are platform failures.

## 5. Verdict

Commodity: selective disclosure, status lists, pairwise identifiers, age predicates,
and anonymous rate limiting. Yivi 8.0, the EUDI wallet, Entra, and Privacy Pass already
cover these. Presenting them as the product would be claiming to reinvent a railway.

Differentiated, if and only if the threat model holds: the decoy vault, chosen-family
routing with no blood-family fallback, a will that cannot fall back, and an auditable
minimality guard. None of the seven products in the table, nor the two adjacent pages
mentioned below, advertises these mechanisms on the pages reviewed, which is a
statement about those pages and not about the products. Two
caveats keep this honest. Coercion storage is not new: BlueWallet ships a duress
storage with a separate passphrase and no in-app switch. The one mechanism with no
shipped analogue found in this review is the pre-generation minimality gate that
refuses an over-broad request before any proof exists.
<https://bluewallet.io/docs/plausible-deniability/>

Unverifiable and therefore removed from product copy: "self-sovereign identity
infrastructure", "unlinkable presentation", "BBS-style", "anonymous rate-limit token",
"differential privacy" without a budget, and "seventeen tests" as a security argument.

Recommended narrow positioning: do not sell a personal wallet. Sell a local policy
engine to trans mutual-aid funds, community centres, and harm-reduction NGOs that must
verify residency, age, or existing-member endorsement without holding a member list
that becomes a liability under a leak, a subpoena, or a change of government. The
policy layer is the product; the cryptography can come from Yivi or EUDI.

Three conditions would have to hold. A funding organization must be willing to issue
trans-status or PrEP-adjacent credentials in its jurisdiction. A member-list leak must
be a real, budgeted pain, or the organization will keep using a free form. The decoy
vault must survive physical device control, or the coercion value proposition
collapses.

## 6. Sources

All accessed 2026-12-02.

- <https://docs.yivi.app/blog/2026-yivi-8-0-crypto-agility/>
- <https://yivi.app/en/blog/>
- <https://walt.id/wallet>
- <https://walt.id/case-studies/building-national-digital-identity-platform>
- <https://www.dock.io/post/introducing-the-truvera-web-wallet-reusable-digital-id-without-a-mobile-app>
- <https://spruceid.com/success-stories/california-dmv-mobile-driver-license>
- <https://learn.mattr.global/docs/verification>
- <https://learn.microsoft.com/en-us/entra/verified-id/whats-new>
- <https://privado.id/>
- <https://digital-strategy.ec.europa.eu/en/policies/eudi-wallet-toolbox>
- <https://digital-strategy.ec.europa.eu/en/policies/eudi-regulation>
- <https://ec.europa.eu/digital-building-blocks/sites/spaces/EUDIGITALIDENTITYWALLET/pages/930450954/The+Age+Verification+Manual>
- <https://www.w3.org/standards/history/vc-jose-cose/>
- <https://www.w3.org/standards/history/vc-bitstring-status-list-1.1/>
- <https://www.w3.org/standards/history/vc-data-model-2.0/>
- <https://www.w3.org/standards/history/vc-bitstring-status-list/>
- <https://eur-lex.europa.eu/eli/reg/2024/1183/oj/eng>
- <https://www.w3.org/TR/vc-di-bbs/>
- <https://datatracker.ietf.org/wg/privacypass/documents/>
- <https://dl.acm.org/doi/10.1145/3719027.3744806>
- <https://www.ofcom.org.uk/siteassets/resources/documents/online-safety/information-for-industry/age-assurance-report-2026/report-on-the-use-of-age-assurance.pdf>
- <https://www.datatilsynet.no/en/news/news-2025/the-court-of-appeal-upholds-the-fine-against-grindr/>
- <https://www.datatilsynet.no/en/regulations-and-tools/regulations/avgjorelser-fra-datatilsynet/2021/gebyr-til-grindr/>
- <https://techcrunch.com/2025/05/02/dating-app-raw-exposed-users-location-data-personal-information/>
- <https://apnews.com/article/tea-app-data-breach-leak-4chan-c95d5bb2cabe9d1b8ec0ca8903503b29>
- <https://dl.acm.org/doi/full/10.1145/3706598.3713592>
- <https://gov.gitcoin.co/t/passport-update/19966>
- <https://bluewallet.io/docs/plausible-deniability/>
- <https://blog.google/products-and-platforms/platforms/google-pay/google-wallet-age-identity-verifications/>
- <https://www.apple.com/newsroom/2025/11/apple-introduces-digital-id-a-new-way-to-create-and-present-an-id-in-apple-wallet/>
- <https://digital-strategy.ec.europa.eu/en/news/commission-makes-available-age-verification-blueprint>
