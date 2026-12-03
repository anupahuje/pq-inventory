# Scope

This is the single reference for what `pq-inventory` is, what each version must do, and whether it does it yet. Sections 4 to 6 are v0.1; section 10 is v0.2, the first version for public launch. Update the status columns as work lands.

Last updated: 2026-12-03 (v0.2)

## 1. Problem

Organizations have been told to move off RSA and elliptic-curve cryptography quickly. They cannot, because they do not know where they use it. Existing open-source tools each cover one layer (mostly network probes), score against the older 2030/2035 timeline, and report problems without fixes.

The NSA advisory of December 2026 makes inventory the first action: "Inventory where cryptography is currently used" (PP-26-4956, p.1). `pq-inventory` is built to produce that inventory, ranked, with the fix for each item.

### What is known and what is inferred

Page numbers refer to NSA Cybersecurity Advisory PP-26-4956, "Immediate Actions to Push Toward Post-Quantum", Ver 1.0, December 2026.

| Claim | Status | Source |
|---|---|---|
| NSA advises accelerating the PQC transition now, starting with an inventory | Confirmed | PP-26-4956 p.1; NSA press release 2026-12-02 |
| The advisory is written for National Security Systems, the Department of War and the Defense Industrial Base | Confirmed | PP-26-4956 p.7 (Purpose). Applying it to commercial organizations is this tool's choice, and reports say so |
| Elliptic curves other than P-384/P-521 for ECDH or ECDSA, EdDSA, DSA, deprecated DH groups and pairing-based cryptography are not approved in CNSA 2.0 or CNSA 1.0 | Confirmed (guidance) | PP-26-4956 p.1 |
| TLS servers should remove "all weaker elliptic-curve and deprecated DH options" | Confirmed (guidance) | PP-26-4956 p.2 |
| The reason is that 256-bit elliptic curves (P-256, X25519, Ed25519) are weakened by a classical attack | **Inference**, not confirmed. The advisory gives no reason | Filippo Valsorda's reading of the non-approved list |
| Frontier AI companies disclosed findings affecting some cryptography in use | Confirmed, details not public. Not mentioned in the advisory itself | NSA press release |
| The government assesses no "immediate and widespread threat" | Confirmed | Joint ONCD/NSA/CISA statement |
| RSA-2048 has been broken | False as of 2026-12-02 | Multiple fact-checks |
| Roots should use RSA-3072 or P-384; RSA-2048 may be needed for legacy support | Confirmed (guidance) | PP-26-4956 p.2, footnote 3 |
| P-521 status | **Ambiguous.** Not in the p.1 non-approved list, but not in the CNSA 1.0 table either (only P-384) | PP-26-4956 p.1, p.7. Treated as a stopgap and flagged |
| ML-KEM-1024 and ML-DSA-87 are the CNSA 2.0 targets; LMS/XMSS only for firmware and software signing | Confirmed | PP-26-4956 p.6 (Table I) |
| Hybrid key exchange should follow RFC 10024 | Confirmed (guidance) | PP-26-4956 p.2 |

The tool must keep this distinction visible. Each policy rule cites its source and says whether its status rests on published guidance or on inference. Where the status is guidance but the explanation is inference (the 256-bit curves), the rule carries both, and reports show both.

## 2. Goal

Give a team a ranked list of every place it depends on public-key cryptography, with the fix for each, in minutes, using a tool it runs itself. The report should read as the advisory's action list, filled in for that team.

## 3. Users

| User | Main exposure | Default profile |
|---|---|---|
| Startup on managed cloud | JWT signing, SSH and deploy keys, service account keys, CI signing, self-terminated TLS | `interim-2026-12` |
| Enterprise security team | The above plus internal PKI, VPNs, appliances, vendors | `interim-2026-12` |
| Federal contractor | The above, measured against CNSA 2.0 | `cnsa-2.0` |

## 4. In scope for v0.1

### User journey

1. **Install:** prebuilt binary from GitHub Releases (macOS, Linux, Windows) or `go install`.
2. **First scan, no credentials:** `pq-inventory scan --domains a.example,b.example` prints a terminal summary and writes `report.md` and `inventory.json` to `./pq-report/`.
3. **Read the report:** verdict first, then ranked findings, each with status, a guidance/inference badge, the cited source, and the fix.
4. **Check access:** `pq-inventory doctor` reuses existing `gh` and `gcloud` logins and lists the read-only permissions each collector needs, without scanning.
5. **Add inputs:** `--repo`, `--github`, `--gcp`. Missing credentials skip a collector with a note, never fail the run.
6. **Save for the team:** `pq-inventory init` writes `pq-inventory.yaml` (inputs, profile, exclusions, owners, criticality tags).
7. **Gate CI:** a GitHub Action uploads SARIF and fails on findings at or above `--fail-on` that are not in a committed baseline.

### Inputs (all optional)

- Domains
- Local repository path
- GitHub organization (read-only token)
- GCP project (read-only credentials)
- `pq-inventory.yaml`: owners and tags (`critical`, `long-lived-data`, `widely-depended-on`) per asset pattern, which raise priority (PP-26-4956 p.1)

### Collectors

| Collector | Finds | Access needed |
|---|---|---|
| `external` | Every key-exchange group a TLS server accepts, the one a current client negotiates, whether hybrid PQ is supported but not chosen, TLS version (below 1.3 is a finding), certificate chain and root key algorithms, renewal dates, SSH host keys, KEX algorithms and server version, JWKS signing algorithms | None |
| `repo` | Crypto API calls, JWT `alg` settings, hardcoded public/private key material by type (never the bytes), runtime and TLS-library versions | Local files |
| `github` | Deploy keys, signing keys, workflow signing steps (code signing) | Read-only token |
| `gcp` | KMS key algorithms, load balancer SSL policies, service account keys, managed certificates | Read-only credentials |

### Policy profiles

| Profile | Meaning |
|---|---|
| `interim-2026-12` | Follows PP-26-4956: curves other than P-384/P-521, EdDSA, DSA, deprecated DH and pairing-based crypto are at risk (guidance; the "classical break" explanation is inference). RSA-3072+ and P-384 are stopgaps. RSA-2048 is legacy-support only. Hybrid PQ key exchange expected. |
| `cnsa-2.0` | Only CNSA 2.0 algorithms pass (ML-KEM-1024, ML-DSA-87; LMS/XMSS for code signing only). CNSA 1.0 algorithms are interim stopgaps. |
| `nist-ir-8547` | Standard deprecation timeline (deprecated after 2030, disallowed after 2035). |

Profiles are data files, versioned, with a source citation per rule.

### Outputs

- Terminal summary
- Markdown report: verdict, findings grouped by the advisory's actions (TLS configuration, certificates and PKI, software upgrades, cannot fix yet), each with a fix, and a mitigation-plan table (product, algorithm, criticality, path) for what cannot be fixed yet (PP-26-4956 p.4)
- JSON (full inventory, including product, owner and tags)
- CycloneDX CBOM
- SARIF (for GitHub code scanning)
- Exit code for CI gating, with a baseline file so only new findings fail

## 5. Out of scope for v0.1

Several of these are in v0.2 (section 10).

- Hosted service, dashboard, or account connection to us
- Automatic remediation or pull requests
- AWS, Azure, Vercel collectors (v0.2)
- Container image and binary scanning (v0.2)
- IPsec/IKE and Wi-Fi probing (v0.2; named in PP-26-4956 p.1)
- Live traffic detection of weak cryptography (PP-26-4956 p.4), internal network sensors, endpoints, OT, firmware
- TLS 1.3 finite-field DH group probing (not supported by the Go TLS stack)
- Vendor and SaaS attestations (the report links the joint "questions to ask your vendors" guidance instead)
- Homebrew tap and Docker image (v0.2)
- Any claim about whether a specific algorithm is broken beyond what cited sources say

## 6. Acceptance checklist

| # | Requirement | Status |
|---|---|---|
| 1 | Domains-only scan runs with no credentials and finishes in under 60 seconds for 10 domains | Done, with a limit: one real domain finishes in 8 to 35 seconds (the SSH probe's timeout dominates), and probes run 8 at a time, so 10 domains is about 40 seconds. Not measured on 10 real domains, since we only scan domains we own |
| 2 | `external` detects whether a server supports X25519MLKEM768, including when it supports it but negotiates classical | Done: per-group probes; tested with live local servers and a synthetic classical-preferring server |
| 3 | `external` reports certificate chain key and signature algorithms, including the root | Done: root comes from the local trust store when the server does not send it |
| 4 | `external` reports SSH host key types and KEX algorithms | Done: tested against a local SSH server; stops before authentication |
| 5 | `external` reports JWKS key types and algorithms from OIDC discovery | Done: falls back to /.well-known/jwks.json |
| 6 | `repo` finds crypto usage in Python, JavaScript/TypeScript, and Go | Done: Go, Python, JavaScript/TypeScript code rules, key material (PEM, SSH, JWK), go.mod; tested on fixtures and on a real multi-repo project |
| 7 | `github` lists deploy keys by algorithm | Done: deploy keys by algorithm, plus member SSH/GPG signing keys and workflow signing steps; tested against a fake API and a real org |
| 8 | `gcp` lists KMS key algorithms, SSL policies, and user-managed service account keys | Done: KMS keys, SSL policies, user-managed service account keys, Compute and Certificate Manager certificates; tested against a fake API and a real project |
| 9 | Three policy profiles ship, each rule with a citation | Done: profiles load and validate in tests; rules without a source or basis are rejected |
| 10 | Every finding has a status, a priority, and a fix | Done for `external` findings; generic recipes cover the rest (tested end to end) |
| 11 | Markdown, JSON, CBOM, and SARIF outputs validate against their schemas | Done: SARIF 2.1.0 and CycloneDX 1.6 CBOM validate against their published schemas in tests. JSON is our own format and is round-trip tested; Markdown has no schema |
| 12 | CI gate fails on new findings above a chosen severity | Done: `--fail-on` with `--baseline` (tested) and the composite GitHub Action (`action.yml`) |
| 13 | No private key bytes or secrets appear in any output (tested) | Done: Markdown, JSON, SARIF and CBOM all covered by `internal/report/nosecrets_test.go`; the repo collector has its own test with real private keys |
| 14 | Unit tests for the policy engine and each collector's parser | Done: policy, normalization, recipes, config, reports and all four collectors |
| 15 | Run against a real test project (domains, repos, GCP) and review results for false positives | Done: domains, 19 GitHub repos, 5 cloned repos and a GCP project. No false inventory entries; three fixes changed after review (fallback-group ranking, Google service-account JWT advice, test-harness paths) |
| 16 | README quick start works on a clean machine | Done: clean clone builds, installs with `go install` and passes tests; release binaries come from the v0.1.0 tag |
| 17 | `external` lists every accepted TLS key-exchange group and flags TLS below 1.3 | Done |
| 18 | `doctor` reports missing permissions for GitHub and GCP without scanning | Done: calls each collector's read-only Check (token scopes, org visibility, deploy-key access, rate limit; GCP permissions via testIamPermissions) |
| 19 | `init` writes a config file that `scan` reads | Done (tested) |
| 20 | Markdown report has the advisory-action grouping and the mitigation-plan table | Done |

## 7. Decisions

| Decision | Choice | Status |
|---|---|---|
| Language | Go: single static binary; the standard library negotiates and detects X25519MLKEM768, SecP384r1MLKEM1024 and parses ML-DSA certificates | Confirmed 2026-12-03 |
| Name | `pq-inventory` (`pqinv` is already used by another project) | Confirmed 2026-12-03 |
| License | Apache-2.0 | Confirmed 2026-12-03 |
| GitHub location | `mvdmanish4/pq-inventory`, public | Created 2026-12-03 |
| Install for v0.1 | GitHub Releases binaries and `go install` | Confirmed 2026-12-03 |

## 8. Risks

- **The 256-bit ECC claim may change.** Mitigation: profiles are versioned data, with sources, and status basis is kept apart from the explanation's basis.
- **The advisory targets National Security Systems.** Mitigation: reports state that applying it elsewhere is a choice; the `nist-ir-8547` profile gives the conventional view.
- **False positives in code scanning** (test fixtures, vendored code). Mitigation: path exclusions, confidence field.
- **Crowded network-probe space.** Mitigation: differentiate on cloud and CI coverage, current policy, and fixes.
- **Scanning targets you do not own.** Mitigation: README states the tool is for your own assets; probes are single handshakes, not floods.

## 9. Sources

- NSA Cybersecurity Advisory PP-26-4956, "Immediate Actions to Push Toward Post-Quantum", Ver 1.0, December 2026: https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF
- NSA press release, 2026-12-02: https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/
- NSA, CNSA 2.0 and Quantum Computing FAQ v2.2, October 2026: https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF
- IETF RFC 10024, PQ/T Hybrid Key Agreement Mechanisms for TLS 1.3: https://datatracker.ietf.org/doc/rfc10024/
- CISA/NSA/NIST, Strategy for Migrating to Automated PQC Discovery and Inventory Tools: https://www.cisa.gov/resources-tools/resources/quantum-readiness-migration-post-quantum-cryptography
- ASD's ACSC/CISA/NSA, Post-quantum questions to ask your vendors: https://www.cyber.gov.au/publication/post-quantum-questions-to-ask-your-vendors
- Joint industry statement: https://www.anthropic.com/news/joint-statement-post-quantum-cryptography
- Filippo Valsorda, "What to Make of the NSA Advisory": https://words.filippo.io/nsa-advisory/
- CSA, "Eroding Lattice Confidence: The Case for Crypto-Agility": https://labs.cloudsecurityalliance.org/research/csa-research-note-lattice-confidence-crypto-agility-20261202/

## 10. v0.2: local, continuous, full advisory inventory

v0.2 is a local tool people clone and run on a laptop or VM. It is not a hosted service. It connects once to the user's own GitHub organization, Google Cloud scope and domains, and scans on a schedule. AWS and Vercel come later through the same connector contract.

### What changed from v0.1

| Area | v0.1 | v0.2 |
|---|---|---|
| Running | One-off `scan` | `serve`: local dashboard on 127.0.0.1, SQLite store, per-connection schedules, change history. `scan` stays for CI |
| GitHub | Personal token or `gh` login; local clones for code | The user's own private, read-only GitHub App (manifest flow), installation tokens, code and lockfiles read as archives in memory. Token fallback stays |
| Google Cloud | ADC or `gcloud` login, per-service APIs | A reader service account, impersonated (no key files), reading Cloud Asset Inventory at project, folder or organization scope |
| Domains | Listed by hand | Apexes plus Cloud DNS records, load balancer IPs, certificate SANs, CIDR ranges, optional Certificate Transparency. Only names under a confirmed apex or found in the user's own accounts are probed |
| Coverage | TLS, SSH, PKI, code signing (workflows), JWKS, code | Adds IPsec (IKEv2 probe and Cloud VPN), SAML, TLS 1.2 suites and DHE, libraries and runtimes from lockfiles, release signatures, workload identity, Wi-Fi and appliances by import |
| Prioritization | Score | The advisory's order: not approved with a factor, not approved, stopgap, unknown, ready. Factors carry their source; inferred ones are marked |
| TLS | Findings per group and version | Plus a per-endpoint verdict against advisory action 2 (TLS 1.3 readiness) |

### Decisions (2026-12-03)

| Decision | Choice |
|---|---|
| Users | Single user on localhost; no sign-in. `--allow-remote` exists and warns |
| GitHub without an App | Personal token fallback allowed |
| Certificate Transparency lookup | Off by default (it tells a third party which domains you care about) |
| IKE probe | Opt-in per domains connection (it leaves half-open IKE SAs until the gateway times them out) |
| Owners | Deferred; filled where labels, topics or `pq-inventory.yaml` give them |

### Advisory action 2: TLS 1.3 readiness

For each TLS server and load balancer the report and the dashboard's TLS page give: TLS 1.3 support, post-quantum or hybrid key exchange (negotiated, supported but not preferred, or none), weaker groups still accepted (including deprecated DH and IKE groups 22 to 24), legacy versions, whether TLS 1.2 is limited to CNSA 1.0 suites (RFC 9151), the configured SSL policy for Google Cloud load balancers, the steps for that server, and how to validate by scanning again. Servers that cannot reach TLS 1.3 or a CNSA 1.0 TLS 1.2 profile go to the mitigation plan.

### v0.2 acceptance checklist

| # | Requirement | Status |
|---|---|---|
| 1 | `serve` runs a local dashboard bound to loopback, refuses other Host headers, CSRF on every change | Done (tested; smoke-tested: 200 on localhost, 421 for a foreign Host) |
| 2 | Connections persist; secrets in the OS keychain or a 0600 file, never in the database | Done (tested, including raw database bytes) |
| 3 | Scheduled scans with change history (new, changed, gone) and trend | Done (tested) |
| 4 | GitHub App created by manifest flow, read-only permissions, installation tokens, code and packages read in memory | Done: confirmed on a real organization (manifest accepted, App installed, Check passed, first scan matched the token-based scan) |
| 5 | GCP via impersonated reader and Cloud Asset Inventory, with a setup script | Done: confirmed on a real project (setup script, impersonated reader, one Cloud Asset Inventory call; findings matched the CLI scan) |
| 6 | Domain enumeration with the ownership rule | Done (tested) |
| 7 | Inventory section coverage: TLS, IPsec, SSH, PKI, code signing, Wi-Fi (import), identity, algorithm classes, internal vs internet-facing, criticality, make/model/patch | Done; see the README coverage table |
| 8 | Dashboard ranks and filters by the advisory's factors and tiers, using the AlwaysOn visual system without its branding | Done |
| 9 | TLS 1.3 readiness view and mitigation-plan rows | Done (tested) |
| 10 | Library and runtime versions checked against a cited table of first post-quantum versions | Done: 86 rows, each with a source; unverified rows report unknown |
| 11 | No private key bytes or secrets in any output, database or log | Done (tests per collector, store, server, dashboard and report) |
| 12 | Every rule cites a source and states guidance or inference | Done; library rules are inference |
| 13 | Real run on our own assets with a false-positive review | Done: domains, a GitHub organization through the App, a GCP project through the reader; four fixes from the review |
| 14 | Read-only MCP server so coding agents can read findings, fixes and policies (v0.2.2) | Done: `pq-inventory mcp` (stdio) and `/mcp` on `serve` (HTTP); tested with an MCP client in memory, over HTTP and against the built binary; redaction tested |
