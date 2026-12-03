# Scope

This is the single reference for what `pq-inventory` is, what v0.1 must do, and whether it does it yet. Update the status columns as work lands.

Last updated: 2026-12-02

## 1. Problem

Organizations have been told to move off RSA and elliptic-curve cryptography quickly. They cannot, because they do not know where they use it. Existing open-source tools each cover one layer (mostly network probes), score against the older 2030/2035 timeline, and report problems without fixes.

### What is known and what is inferred

| Claim | Status | Source |
|---|---|---|
| NSA advises National Security Systems to accelerate the PQC transition now | Confirmed | NSA press release and advisory PP-26-4956, 2026-12-02 |
| Frontier AI companies disclosed findings affecting some cryptography in use | Confirmed, details not public | NSA press release |
| The government assesses no "immediate and widespread threat" | Confirmed | Joint ONCD/NSA/CISA statement |
| 256-bit elliptic curves (P-256, X25519, Ed25519) are weakened by a classical attack | **Inference**, not confirmed | Filippo Valsorda's reading of the advisory's non-approved list |
| RSA-2048 has been broken | False as of 2026-12-02 | Multiple fact-checks |
| ML-KEM and ML-DSA remain the migration target | Confirmed | NSA advisory, CNSA 2.0 |

The tool must keep this distinction visible. Each policy rule cites its source and says whether it rests on published guidance or on inference.

## 2. Goal

Give a team a ranked list of every place it depends on public-key cryptography, with the fix for each, in minutes, using a tool it runs itself.

## 3. Users

| User | Main exposure | Default profile |
|---|---|---|
| Startup on managed cloud | JWT signing, SSH and deploy keys, service account keys, CI signing, self-terminated TLS | `interim-2026-12` |
| Enterprise security team | The above plus internal PKI, VPNs, appliances, vendors | `interim-2026-12` |
| Federal contractor | The above, measured against CNSA 2.0 | `cnsa-2.0` |

## 4. In scope for v0.1

### Inputs (all optional)

- Domains
- Local repository path
- GitHub organization (read-only token)
- GCP project (read-only credentials)

### Collectors

| Collector | Finds | Access needed |
|---|---|---|
| `external` | Negotiated TLS key exchange, whether hybrid PQ is supported, certificate chain algorithms, SSH host key and KEX algorithms, JWKS signing algorithms | None |
| `repo` | Crypto API calls, JWT `alg` settings, hardcoded public/private key material by type, runtime and TLS-library versions | Local files |
| `github` | Deploy keys, signing keys, workflow signing steps | Read-only token |
| `gcp` | KMS key algorithms, load balancer SSL policies, service account keys, managed certificates | Read-only credentials |

### Policy profiles

| Profile | Meaning |
|---|---|
| `interim-2026-12` | 256-bit ECC is highest risk. RSA-3072+ and P-384 are acceptable stopgaps. Hybrid PQ key exchange expected. |
| `cnsa-2.0` | Only CNSA 2.0 algorithms pass. CNSA 1.0 algorithms are marked interim. |
| `nist-ir-8547` | Standard deprecation timeline (deprecated after 2030, disallowed after 2035). |

Profiles are data files, versioned, with a source citation per rule.

### Outputs

- Markdown report (ranked findings with fixes)
- JSON (full inventory)
- CycloneDX CBOM
- SARIF (for GitHub code scanning)
- Exit code for CI gating

## 5. Out of scope for v0.1

- Hosted service, dashboard, or account connection to us
- Automatic remediation or pull requests
- AWS, Azure, Vercel collectors (v0.2)
- Container image and binary scanning (v0.2)
- Internal network traffic sensors, endpoints, OT, firmware
- Vendor and SaaS attestations
- Any claim about whether a specific algorithm is broken beyond what cited sources say

## 6. Acceptance checklist

| # | Requirement | Status |
|---|---|---|
| 1 | Domains-only scan runs with no credentials and finishes in under 60 seconds for 10 domains | Not started |
| 2 | `external` detects whether a server supports X25519MLKEM768, including when it supports it but negotiates classical | Not started |
| 3 | `external` reports certificate chain key and signature algorithms | Not started |
| 4 | `external` reports SSH host key types and KEX algorithms | Not started |
| 5 | `external` reports JWKS key types and algorithms from OIDC discovery | Not started |
| 6 | `repo` finds crypto usage in Python, JavaScript/TypeScript, and Go | Not started |
| 7 | `github` lists deploy keys by algorithm | Not started |
| 8 | `gcp` lists KMS key algorithms, SSL policies, and user-managed service account keys | Not started |
| 9 | Three policy profiles ship, each rule with a citation | Not started |
| 10 | Every finding has a status, a priority, and a fix | Not started |
| 11 | Markdown, JSON, CBOM, and SARIF outputs validate against their schemas | Not started |
| 12 | CI gate fails on new findings above a chosen severity | Not started |
| 13 | No private key bytes or secrets appear in any output (tested) | Not started |
| 14 | Unit tests for the policy engine and each collector's parser | Not started |
| 15 | Run against a real test project (domains, repos, GCP) and review results for false positives | Not started |
| 16 | README quick start works on a clean machine | Not started |

## 7. Open decisions

| Decision | Proposal | Status |
|---|---|---|
| Language | Go: single static binary, and the standard library supports X25519MLKEM768 from Go 1.24 | Needs confirmation |
| Name | `pq-inventory` (`pqinv` is already used by another project) | Needs confirmation |
| License | Apache-2.0 | Needs confirmation |
| GitHub location | `mvdmanish4/pq-inventory`, public | Repo not created yet |

## 8. Risks

- **The 256-bit ECC claim may change.** Mitigation: profiles are versioned data, with sources.
- **False positives in code scanning** (test fixtures, vendored code). Mitigation: path exclusions, confidence field.
- **Crowded network-probe space.** Mitigation: differentiate on cloud and CI coverage, current policy, and fixes.
- **Scanning targets you do not own.** Mitigation: README states the tool is for your own assets; probes are single handshakes, not floods.

## 9. Sources

- NSA press release, 2026-12-02: https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/
- Joint industry statement: https://www.anthropic.com/news/joint-statement-post-quantum-cryptography
- Filippo Valsorda, "What to Make of the NSA Advisory": https://words.filippo.io/nsa-advisory/
- CSA, "Eroding Lattice Confidence: The Case for Crypto-Agility": https://labs.cloudsecurityalliance.org/research/csa-research-note-lattice-confidence-crypto-agility-20261202/
